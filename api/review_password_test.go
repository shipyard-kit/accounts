package api

import (
	"account/internal/store"
	"context"
	"encoding/json"
	"github.com/gin-gonic/gin"
	"golang.org/x/crypto/bcrypt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestManualReviewRotation(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	r := gin.New()
	RegisterRoutes(r, WithStore(st), WithEmailVerification(false))
	setReviewPin(t, "review")
	for _, id := range []string{"admin", "review", "other"} {
		u := &store.User{ID: id, Name: id, Email: id + "@svc.plus", Active: true, EmailVerified: true, Role: store.RoleUser}
		if id == "admin" {
			u.Role = store.RoleAdmin
		}
		if err := st.CreateUser(ctx, u); err != nil {
			t.Fatal(err)
		}
		if err := st.CreateSession(ctx, id, id, time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	rotate := func(actor, target string, want int) string {
		req := httptest.NewRequest("POST", "/api/auth/admin/users/"+target+"/rotate-review-password", nil)
		req.Header.Set("Authorization", "Bearer "+actor)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("status %d, want %d", w.Code, want)
		}
		if want != 200 {
			return ""
		}
		var out struct{ Password string }
		if json.Unmarshal(w.Body.Bytes(), &out) != nil || len(out.Password) < 24 || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("invalid response")
		}
		return out.Password
	}
	editGroups := func(actor, groups string, want int) {
		req := httptest.NewRequest("PUT", "/api/auth/admin/users/review/groups", strings.NewReader(`{"reason":"review access test","groups":`+groups+`}`))
		req.Header.Set("Authorization", "Bearer "+actor)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("group update %d: %s", w.Code, w.Body.String())
		}
	}
	editGroups("other", `["Review"]`, 403)
	editGroups("admin", `["Review"]`, 200)
	target, _ := st.GetUserByID(ctx, "review")
	if !store.HasReviewAccess(target) {
		t.Fatal("admin grant failed")
	}
	editGroups("admin", "[]", 200)
	target, _ = st.GetUserByID(ctx, "review")
	if store.HasReviewAccess(target) {
		t.Fatal("admin revoke failed")
	}
	rotate("other", "review", 403)
	setReviewPin(t, "other")
	rotate("admin", "other", 403)
	rotate("admin", "review", 403)
	setReviewPin(t, "review")
	rotate("admin", "other", 403)
	first := rotate("admin", "review", 200)
	if _, _, err := st.GetSession(ctx, "review"); err == nil {
		t.Fatal("session survived")
	}
	second := rotate("admin", "review", 200)
	u, _ := st.GetUserByID(ctx, "review")
	if bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(second)) != nil || bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(first)) == nil {
		t.Fatal("rotation failed")
	}
}
func TestReviewNodeBinding(t *testing.T) {

	if !reviewNodeAllowed(reviewEntry, "plus") || reviewNodeAllowed("jp", "plus") || reviewNodeAllowed(reviewEntry, "team") || reviewNodeAllowed("", "pro") {
		t.Fatal("unexpected node access")
	}
}
