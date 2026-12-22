package api

import (
	"account/internal/store"
	"context"
	"github.com/gin-gonic/gin"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestLegacyTeamChainRetired(t *testing.T) {
	gin.SetMode(gin.TestMode)
	ctx := context.Background()
	st := store.NewMemoryStore()
	now := time.Now()
	u := &store.User{Name: "owner", Email: "owner@example.invalid", Role: store.RoleUser, Active: true, EmailVerified: true}
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateSession(ctx, "audit-owner", u.ID, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	r := gin.New()
	RegisterRoutes(r, WithStore(st))
	req := httptest.NewRequest(http.MethodPost, "/api/auth/network-team/members", strings.NewReader(`{"email":"member@example.invalid"}`))
	req.Header.Set("Authorization", "Bearer audit-owner")
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	r.ServeHTTP(rr, req)
	if rr.Code != http.StatusGone {
		t.Fatalf("legacy team endpoint=%d %s, want 410", rr.Code, rr.Body.String())
	}
	h := &handler{store: st}
	if _, _, err := h.authorizedAgentClients(ctx, []string{"team:alpha"}); err == nil {
		t.Fatal("expected retired team scope to fail")
	}
}
