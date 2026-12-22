package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"account/internal/agentserver"
	"account/internal/store"
	"github.com/gin-gonic/gin"
)

func TestTeamAgentEnrollmentRetired(t *testing.T) {
	gin.SetMode(gin.TestMode)
	ctx := context.Background()
	st := store.NewMemoryStore()
	root := &store.User{Name: "root", Email: "root@example.invalid", Role: store.RoleRoot, Active: true, EmailVerified: true}
	if err := st.CreateUser(ctx, root); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateSession(ctx, "root-session", root.ID, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	registry, err := agentserver.NewRegistry(agentserver.Config{Credentials: []agentserver.Credential{
		{ID: "*", Token: "deploy-test", Groups: []string{"internal"}},
		{ID: "pinned", Token: "pinned-test", Groups: []string{"team:alpha"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	router := gin.New()
	RegisterRoutes(router, WithStore(st), WithAgentRegistry(registry), WithAgentStatusReader(registry))

	req := httptest.NewRequest(http.MethodGet, "/api/agent-server/v1/users", nil)
	req.Header.Set("Authorization", "Bearer deploy-test")
	req.Header.Set("X-Agent-ID", "team.example.invalid")
	req.Header.Set("X-Agent-Resource-Class", "team")
	req.Header.Set("X-Agent-Team-ID", "alpha")
	rr := httptest.NewRecorder()
	router.ServeHTTP(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("deploy-test team request=%d %s, want 400", rr.Code, rr.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/api/agent-server/v1/users", nil)
	req.Header.Set("Authorization", "Bearer pinned-test")
	rr = httptest.NewRecorder()
	router.ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("pinned team credential=%d %s, want 403", rr.Code, rr.Body.String())
	}

	for _, method := range []string{http.MethodGet, http.MethodPut} {
		req = httptest.NewRequest(method, "/api/auth/admin/agents/team-enrollments", strings.NewReader(`{}`))
		req.Header.Set("Authorization", "Bearer root-session")
		rr = httptest.NewRecorder()
		router.ServeHTTP(rr, req)
		if rr.Code != http.StatusGone {
			t.Fatalf("%s admin team-enrollments=%d %s, want 410", method, rr.Code, rr.Body.String())
		}
	}
}
