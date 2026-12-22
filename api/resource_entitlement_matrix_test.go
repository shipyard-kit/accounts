package api

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"reflect"
	"sort"
	"testing"
	"time"

	"account/internal/agentproto"
	"account/internal/agentserver"
	"account/internal/store"
	"github.com/gin-gonic/gin"
)

func TestPublicTierAndTeamPermissionMatrix(t *testing.T) {
	now := time.Now().UTC()
	reader := stubAgentStatusReader{}
	for _, class := range []string{"shared", "free", "plus", "pro"} {
		reader.statuses = append(reader.statuses, agentserver.StatusSnapshot{
			Agent: agentserver.Identity{ID: class, Groups: []string{"resource:" + class}}, UpdatedAt: now,
			Report: agentproto.StatusReport{Role: "agent-proxy", Healthy: true, Xray: agentproto.XrayStatus{Running: true, Region: "jp", EntryPoint: class + ".example"}},
		})
	}
	for _, team := range []string{"alpha", "beta"} {
		reader.statuses = append(reader.statuses, agentserver.StatusSnapshot{
			Agent: agentserver.Identity{ID: team, Groups: []string{"team:" + team}}, UpdatedAt: now,
			Report: agentproto.StatusReport{Role: "agent-proxy", Healthy: true, Xray: agentproto.XrayStatus{Running: true, Region: "jp", EntryPoint: team + ".example"}},
		})
	}
	for _, tc := range []struct {
		name, pkg, group string
		want             []string
	}{
		{"free", "free", store.MonthlyFreeQuotaLimitGroup, []string{"free.example", "shared.example"}},
		{"plus", "plus", store.MonthlyPlusQuotaLimitGroup, []string{"free.example", "plus.example", "shared.example"}},
		{"pro", "pro", store.MonthlyPlusQuotaLimitGroup, []string{"free.example", "plus.example", "pro.example", "shared.example"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u := &store.User{Groups: []string{tc.group}}
			access := networkAccess{Mode: "personal", Allowed: true}
			pools := regionalPoolsForUser(reader, access, u, tc.pkg, now)
			got := []string{}
			for _, p := range pools {
				got = append(got, p.Entry)
			}
			sort.Strings(got)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("discovery=%v want=%v", got, tc.want)
			}
			for _, snapshot := range reader.statuses {
				scope, valid := agentResourceScope(snapshot.Agent.Groups)
				allowed := valid && networkScopeAllows(access, snapshot.Agent.Groups) && agentResourceScopeAllowsUser(scope, access, u, tc.pkg)
				want := false
				for _, entry := range tc.want {
					want = want || entry == snapshot.Report.Xray.EntryPoint
				}
				if allowed != want {
					t.Fatalf("configuration scope %+v allowed=%v want=%v", scope, allowed, want)
				}
			}
		})
	}
	for _, class := range []string{"team", "", "unknown"} {
		if publicAgentResourceClassAllows(class, "pro") || publicAgentResourceClassAllows("shared", class) {
			t.Fatalf("unexpected public inheritance for %q", class)
		}
	}
}

func TestProNodeAPIUsesPlusAndFreeWithoutPhysicalProPool(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	now := time.Now().UTC()
	u := &store.User{Name: "pro-union", Email: "pro-union@example.test", Active: true, EmailVerified: true, ProxyUUID: "fixture-proxy", Groups: []string{store.MonthlyPlusQuotaLimitGroup}}
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateSession(ctx, "pro-union-session", u.ID, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertAccountBillingProfile(ctx, &store.AccountBillingProfile{AccountUUID: u.ID, PackageName: "pro", IncludedQuotaBytes: 50 << 30}); err != nil {
		t.Fatal(err)
	}
	start := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	end := start.AddDate(0, 1, 0)
	if err := st.UpsertAccountQuotaState(ctx, &store.AccountQuotaState{AccountUUID: u.ID, RemainingIncludedQuota: 50 << 30, PeriodStart: &start, PeriodEnd: &end, SuspendState: "active"}); err != nil {
		t.Fatal(err)
	}
	reader := stubAgentStatusReader{}
	for _, class := range []string{"shared", "free", "plus"} {
		reader.statuses = append(reader.statuses, agentserver.StatusSnapshot{
			Agent: agentserver.Identity{ID: class, Groups: []string{"resource:" + class}}, UpdatedAt: now,
			Report: agentproto.StatusReport{Role: "agent-proxy", Healthy: true, Xray: agentproto.XrayStatus{Running: true, Region: "jp", EntryPoint: class + ".example"}},
		})
	}
	router := gin.New()
	RegisterRoutes(router, WithStore(st), WithAgentStatusReader(reader))
	request := httptest.NewRequest("GET", "/api/agent-server/v1/nodes", nil)
	request.Header.Set("Authorization", "Bearer pro-union-session")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != 200 {
		t.Fatalf("node status=%d body=%s", response.Code, response.Body.String())
	}
	var nodes []VlessNode
	if err := json.Unmarshal(response.Body.Bytes(), &nodes); err != nil {
		t.Fatal(err)
	}
	got := []string{}
	for _, node := range nodes {
		got = append(got, node.Address)
	}
	sort.Strings(got)
	if !reflect.DeepEqual(got, []string{"free.example", "plus.example", "shared.example"}) {
		t.Fatalf("nodes=%v", got)
	}
}

func TestOnlyExplicitRootRoleCanInspectCrossTeamInventory(t *testing.T) {
	for _, role := range []string{store.RoleUser, store.RoleAdmin, store.RoleOperator, store.RoleRoot} {
		for _, level := range []int{store.LevelAdmin, store.LevelOperator, store.LevelUser} {
			got := canViewRegionalPoolInventory(&store.User{Role: role, Level: level})
			if got != (role == store.RoleRoot) {
				t.Fatalf("role=%s level=%d cross-team=%v", role, level, got)
			}
		}
	}
	if canViewRegionalPoolInventory(nil) {
		t.Fatal("anonymous cross-team inventory")
	}
}

func TestTeamManagementEndpointsRetired(t *testing.T) {
	gin.SetMode(gin.TestMode)
	ctx := context.Background()
	now := time.Now().UTC()
	st := store.NewMemoryStore()
	for _, tc := range []struct{ name, role string }{
		{"root", store.RoleRoot},
		{"member", store.RoleUser},
	} {
		u := &store.User{Name: tc.name, Email: tc.name + "@example.test", Role: tc.role, Active: true, EmailVerified: true}
		if err := st.CreateUser(ctx, u); err != nil {
			t.Fatal(err)
		}
		if err := st.CreateSession(ctx, tc.name, u.ID, now.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	router := gin.New()
	RegisterRoutes(router, WithStore(st))

	req := httptest.NewRequest("GET", "/api/auth/admin/agents/team-enrollments", nil)
	req.Header.Set("Authorization", "Bearer root")
	rr := httptest.NewRecorder()
	router.ServeHTTP(rr, req)
	if rr.Code != 410 {
		t.Fatalf("root team-enrollments=%d %s, want 410", rr.Code, rr.Body.String())
	}

	req = httptest.NewRequest("GET", "/api/auth/admin/agents/team-enrollments", nil)
	req.Header.Set("Authorization", "Bearer member")
	rr = httptest.NewRecorder()
	router.ServeHTTP(rr, req)
	if rr.Code != 403 {
		t.Fatalf("member team-enrollments=%d, want 403", rr.Code)
	}
}
