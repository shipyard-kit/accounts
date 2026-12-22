package api

import (
	"account/internal/store"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

func TestRootTeamHierarchyRetired(t *testing.T) {
	gin.SetMode(gin.TestMode)
	ctx := context.Background()
	st := store.NewMemoryStore()
	now := time.Now()
	users := map[string]*store.User{}
	for _, role := range []string{store.RoleRoot, store.RoleAdmin, store.RoleUser} {
		u := &store.User{Name: role, Email: role + "@example.invalid", Role: role, Active: true, EmailVerified: true, Groups: []string{store.MonthlyPlusQuotaLimitGroup}}
		if err := st.CreateUser(ctx, u); err != nil {
			t.Fatal(err)
		}
		if err := st.CreateSession(ctx, role, u.ID, now.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		users[role] = u
	}
	r := gin.New()
	RegisterRoutes(r, WithStore(st))
	call := func(role, method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+role)
		req.Header.Set("Content-Type", "application/json")
		rr := httptest.NewRecorder()
		r.ServeHTTP(rr, req)
		return rr
	}
	path := "/api/auth/admin/users/" + users[store.RoleUser].ID + "/network-access"
	if rr := call(store.RoleRoot, "GET", path, ""); rr.Code != http.StatusGone {
		t.Fatalf("GET %s = %d %s, want 410", path, rr.Code, rr.Body.String())
	}
	if rr := call(store.RoleRoot, "PUT", path, `{"mode":"dedicated","teamId":"alpha","role":"admin","reason":"retired"}`); rr.Code != http.StatusGone {
		t.Fatalf("PUT %s = %d %s, want 410", path, rr.Code, rr.Body.String())
	}
	if rr := call(store.RoleUser, "GET", "/api/auth/network-team", ""); rr.Code != http.StatusGone {
		t.Fatalf("GET /api/auth/network-team = %d %s, want 410", rr.Code, rr.Body.String())
	}
	if rr := call(store.RoleRoot, "GET", "/api/auth/admin/network-teams", ""); rr.Code != http.StatusGone {
		t.Fatalf("GET /api/auth/admin/network-teams = %d %s, want 410", rr.Code, rr.Body.String())
	}
}
