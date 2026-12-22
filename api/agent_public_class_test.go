package api

import (
	"account/internal/agentproto"
	"account/internal/agentserver"
	"account/internal/store"
	"bufio"
	"context"
	"encoding/json"
	"github.com/gin-gonic/gin"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"
)

func TestManagedAgentPublicClassReconcilesStaleRegistration(t *testing.T) {
	gin.SetMode(gin.TestMode)
	ctx := context.Background()
	st := store.NewMemoryStore()
	teams := st.(store.NetworkTeamStore)
	now := time.Now().UTC()
	start := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	end := start.AddDate(0, 1, 0)
	for _, id := range []string{"acme", "other"} {
		if err := teams.PutNetworkTeam(ctx, store.NetworkTeam{ID: id, Name: id, MemberLimit: 10, Active: true, ValidFrom: now.Add(-time.Hour), ValidUntil: now.Add(time.Hour)}, &store.AuditLog{}); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"free", "plus", "pro", "free-blocked", "plus-blocked", "pro-blocked", "registered", "sandbox-blocked"} {
		group := store.MonthlyFreeQuotaLimitGroup
		if strings.HasPrefix(name, "plus") || strings.HasPrefix(name, "pro") {
			group = store.MonthlyPlusQuotaLimitGroup
		}
		groups := []string{group}
		if name == "registered" {
			groups = nil
		}
		u := &store.User{Name: name, Email: name + "@example.invalid", Active: true, EmailVerified: true, ProxyUUID: "proxy-" + name, Role: store.RoleUser, Groups: groups}
		if name == "sandbox-blocked" {
			u.Email = sandboxUserEmail
		}
		if err := st.CreateUser(ctx, u); err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(name, "pro") {
			if err := st.UpsertAccountBillingProfile(ctx, &store.AccountBillingProfile{AccountUUID: u.ID, PackageName: "pro", IncludedQuotaBytes: 50 << 30}); err != nil {
				t.Fatal(err)
			}
		}
		quota := &store.AccountQuotaState{AccountUUID: u.ID, RemainingIncludedQuota: 1 << 30, PeriodStart: &start, PeriodEnd: &end, SuspendState: "active"}
		if strings.HasSuffix(name, "blocked") {
			quota.ProxyAccessState = "paused"
		}
		if err := st.UpsertAccountQuotaState(ctx, quota); err != nil {
			t.Fatal(err)
		}
		if name == "member" || name == "admin" || name == "team-blocked" || name == "other" {
			team := "acme"
			if name == "other" {
				team = "other"
			}
			role := "member"
			if name == "admin" {
				role = "admin"
			}
			for _, id := range []string{"", team} {
				if err := teams.PutNetworkMembership(ctx, store.NetworkMembership{UserID: u.ID, TeamID: id, DedicatedOnly: true, Role: role}, &store.AuditLog{}); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	registry, err := agentserver.NewRegistry(agentserver.Config{Credentials: []agentserver.Credential{
		{ID: "*", Token: "deployment-secret", Groups: []string{"internal"}},
		{ID: "restricted", Token: "restricted-secret", Groups: []string{"resource:free"}},
		{ID: "team-agent", Token: "team-secret", Groups: []string{"team:acme"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	// This is the production failure: a public alias persisted as Free even
	// though the installer now explicitly declares shared or plus.
	registry.RegisterAgent("node-with-arbitrary-pool", []string{"resource:free"})
	registry.SetStore(st)
	router := gin.New()
	RegisterRoutes(router, WithStore(st), WithAgentRegistry(registry))
	server := httptest.NewServer(router)
	defer server.Close()
	client := &http.Client{Timeout: 3 * time.Second}
	request := func(token, id, class, team, path string) *http.Request {
		method, body := http.MethodGet, ""
		if path == "/status" {
			method = http.MethodPost
			body = `{"agentId":"` + id + `","healthy":true}`
		}
		req, _ := http.NewRequest(method, server.URL+"/api/agent-server/v1"+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("X-Agent-ID", id)
		req.Header.Set("X-Agent-Resource-Class", class)
		req.Header.Set("X-Agent-Team-ID", team)
		req.Header.Set("Content-Type", "application/json")
		return req
	}
	t.Run("custom requires and filters the allowlist", func(t *testing.T) {
		req := request("deployment-secret", "custom-node", "custom", "", "/users")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 400 {
			t.Fatalf("missing list status=%d", resp.StatusCode)
		}
		req = request("deployment-secret", "custom-node", "custom", "", "/users")
		req.Header.Set("X-Agent-Allowed-Emails", `["plus@example.invalid","free@example.invalid"]`)
		resp, err = client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var payload agentproto.ClientListResponse
		err = json.NewDecoder(resp.Body).Decode(&payload)
		resp.Body.Close()
		if err != nil || resp.StatusCode != 200 || payload.Scope == nil || payload.Scope.ResourceClass != "custom" || len(payload.Clients) != 1 || payload.Clients[0].Email != "plus@example.invalid" {
			t.Fatalf("custom response %d %+v %v", resp.StatusCode, payload, err)
		}
		req = request("deployment-secret", "custom-node", "custom", "", "/users/events")
		req.Header.Set("X-Agent-Allowed-Emails", `["plus@example.invalid","free@example.invalid"]`)
		resp, err = client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		scanner := bufio.NewScanner(resp.Body)
		matched := false
		for scanner.Scan() {
			if strings.HasPrefix(scanner.Text(), "data: ") {
				matched = strings.TrimPrefix(scanner.Text(), "data: ") == payload.Revision
				break
			}
		}
		resp.Body.Close()
		if !matched {
			t.Fatal("custom event revision differs from filtered snapshot")
		}
	})
	t.Run("custom Free opt-in and opt-out preserve allowlist and pauses", func(t *testing.T) {
		for _, enabled := range []string{"true", "false", "true", ""} {
			req := request("deployment-secret", "custom-free-node", "custom", "", "/users")
			req.Header.Set("X-Agent-Allowed-Emails", `["free@example.invalid","free-blocked@example.invalid","plus@example.invalid"]`)
			if enabled != "" {
				req.Header.Set("X-Agent-Custom-Allow-Free", enabled)
			}
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			var got agentproto.ClientListResponse
			err = json.NewDecoder(resp.Body).Decode(&got)
			resp.Body.Close()
			want := 1
			if enabled == "true" {
				want = 2
			}
			if err != nil || resp.StatusCode != 200 || got.Scope == nil || got.Scope.CustomAllowFree != (enabled == "true") || len(got.Clients) != want {
				t.Fatalf("flag=%q status=%d response=%+v err=%v", enabled, resp.StatusCode, got, err)
			}
		}
		for _, tc := range []struct {
			token, id, class, flag string
			status                 int
		}{
			{"restricted-secret", "restricted", "free", "true", 403},
			{"team-secret", "team-agent", "team", "true", 403},
			{"deployment-secret", "custom-free-node", "custom", "yes", 400},
		} {
			req := request(tc.token, tc.id, tc.class, "", "/users")
			if tc.class == "team" {
				req.Header.Set("X-Agent-Team-ID", "acme")
			}
			req.Header.Set("X-Agent-Custom-Allow-Free", tc.flag)
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != tc.status {
				t.Fatalf("%+v status=%d", tc, resp.StatusCode)
			}
		}
	})
	for _, tc := range []struct {
		class string
		names []string
	}{
		{"shared", []string{"free@example.invalid", "plus@example.invalid", "pro@example.invalid", "registered@example.invalid"}},
		{"free", []string{"free@example.invalid", "plus@example.invalid", "pro@example.invalid", "registered@example.invalid"}},
		{"plus", []string{"plus@example.invalid", "pro@example.invalid"}},
		{"pro", []string{"pro@example.invalid"}},
		{"shared", []string{"free@example.invalid", "plus@example.invalid", "pro@example.invalid", "registered@example.invalid"}},
	} {
		t.Run(tc.class, func(t *testing.T) {
			resp, err := client.Do(request("deployment-secret", "node-with-arbitrary-pool", tc.class, "", "/users"))
			if err != nil {
				t.Fatal(err)
			}
			var payload agentproto.ClientListResponse
			err = json.NewDecoder(resp.Body).Decode(&payload)
			resp.Body.Close()
			if err != nil || resp.StatusCode != 200 || payload.Scope == nil || payload.Scope.ResourceClass != tc.class {
				t.Fatalf("scope response: %d %+v %v", resp.StatusCode, payload, err)
			}
			names := []string{}
			for _, c := range payload.Clients {
				names = append(names, c.Email)
			}
			sort.Strings(names)
			if !reflect.DeepEqual(names, tc.names) {
				t.Fatalf("clients=%v want=%v", names, tc.names)
			}
			resp, err = client.Do(request("deployment-secret", "node-with-arbitrary-pool", tc.class, "", "/users/events"))
			if err != nil {
				t.Fatal(err)
			}
			scanner := bufio.NewScanner(resp.Body)
			matched := false
			for scanner.Scan() {
				if strings.HasPrefix(scanner.Text(), "data: ") {
					matched = strings.TrimPrefix(scanner.Text(), "data: ") == payload.Revision
					break
				}
			}
			resp.Body.Close()
			if !matched {
				t.Fatal("SSE did not use the same public scope")
			}
			resp, err = client.Do(request("deployment-secret", "node-with-arbitrary-pool", tc.class, "", "/status"))
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != 204 {
				t.Fatalf("status=%d", resp.StatusCode)
			}
			deadline := time.Now().Add(time.Second)
			for {
				persisted, err := st.GetAgent(ctx, "node-with-arbitrary-pool")
				if err == nil {
					scope, valid := agentResourceScope(persisted.Groups)
					if valid && scope.ResourceClass == tc.class {
						break
					}
				}
				if time.Now().After(deadline) {
					t.Fatal("status did not persist the configured public class")
				}
				time.Sleep(time.Millisecond)
			}
			for _, identity := range registry.Agents() {
				if identity.ID == "node-with-arbitrary-pool" {
					scope, ok := agentResourceScope(identity.Groups)
					if !ok || scope.ResourceClass != tc.class {
						t.Fatalf("inventory scope=%+v", scope)
					}
				}
			}
		})
	}
	resp, err := client.Do(request("team-secret", "team-agent", "team", "acme", "/users"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 400 && resp.StatusCode != 403 {
		t.Fatalf("retired team agent got %d", resp.StatusCode)
	}
	for _, tc := range []struct{ token, id, class, team string }{
		{"deployment-secret", "team-agent", "shared", ""},
		{"restricted-secret", "restricted", "shared", ""},
		{"restricted-secret", "restricted", "plus", ""},
		{"restricted-secret", "node-with-arbitrary-pool", "shared", ""},
		{"team-secret", "team-agent", "shared", ""},
	} {
		for _, path := range []string{"/users", "/users/events", "/status"} {
			resp, err := client.Do(request(tc.token, tc.id, tc.class, tc.team, path))
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != 403 {
				t.Fatalf("unauthorized scope %s/%s %s: HTTP %d", tc.id, tc.class, path, resp.StatusCode)
			}
		}
	}
}

func TestAgentRevisionIncludesScopeForEmptyPools(t *testing.T) {
	h := &handler{store: store.NewMemoryStore()}
	_, free, err := h.authorizedAgentClients(context.Background(), []string{"resource:free"})
	if err != nil {
		t.Fatal(err)
	}
	_, shared, err := h.authorizedAgentClients(context.Background(), []string{"resource:shared"})
	if err != nil {
		t.Fatal(err)
	}
	if free == shared {
		t.Fatal("distinct scopes require distinct revisions, including empty pools")
	}
}
