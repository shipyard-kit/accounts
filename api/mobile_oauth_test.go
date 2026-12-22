package api

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"account/internal/auth"
	"account/internal/store"
	"github.com/gin-gonic/gin"
)

func TestMobileOAuth(t *testing.T) {
	t.Setenv("XWORKMATE_SHARED_TENANT_DOMAIN", "console.svc.plus")
	for _, provider := range []string{"google", "github"} {
		t.Run(provider, func(t *testing.T) {
			st := store.NewMemoryStore()
			profile := &auth.OAuthUserProfile{ID: "example", Email: "mobile@example.org", Verified: true}
			existing := provider == "google"
			if existing {
				if err := st.CreateUser(context.Background(), &store.User{Name: "mobile", Email: profile.Email, EmailVerified: true, Active: true, Role: store.RoleUser, Level: store.LevelUser}); err != nil {
					t.Fatal(err)
				}
			}
			router := gin.New()
			RegisterRoutes(router, WithStore(st), WithOAuthProviders(map[string]auth.OAuthProvider{provider: &stubOAuthProvider{profile: profile}}))
			start := "/api/auth/oauth/mobile/" + provider
			get := func(path string) *httptest.ResponseRecorder {
				w := httptest.NewRecorder()
				router.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
				return w
			}
			if get(start).Code != 400 || get(start+"?availability=1").Code != 200 {
				t.Fatal("challenge or availability")
			}
			hash := sha256.Sum256([]byte(mockOAuthBrowserKey))
			state := strings.Repeat("b", 64)
			opened := get(start + "?state=" + state + "&code_challenge_method=S256&code_challenge=" + base64.RawURLEncoding.EncodeToString(hash[:]) + "&return_to=https://example.org")
			loc, _ := url.Parse(opened.Header().Get("Location"))
			if opened.Code != 307 || loc.Query().Get("state") == state {
				t.Fatal("missing independent provider state")
			}
			callback := "/api/auth/oauth/callback/" + provider + "?code=stub&state=" + loc.Query().Get("state")
			if get(callback).Code != 400 {
				t.Fatal("missing state cookie accepted")
			}
			req := httptest.NewRequest("GET", callback, nil)
			for _, cookie := range opened.Result().Cookies() {
				req.AddCookie(cookie)
			}
			result := httptest.NewRecorder()
			router.ServeHTTP(result, req)
			redirect, _ := url.Parse(result.Header().Get("Location"))
			if result.Code != 303 || redirect.Scheme != "plus.svc.xconnect.auth" || redirect.Host != "oauth" || redirect.Path != "/callback" || redirect.Query().Get("state") != state || len(redirect.Query()) != 2 {
				t.Fatalf("unexpected callback status %d", result.Code)
			}
			body := map[string]string{"exchange_code": redirect.Query().Get("exchange_code")}
			postOAuthExchange(t, router, body, "", 401)
			postOAuthExchange(t, router, body, strings.Repeat("f", 64), 401)
			data := postOAuthExchange(t, router, body, mockOAuthBrowserKey, 200)
			if existing && data["token"] == nil || !existing && data["requiresEmailBinding"] != true {
				t.Fatal("incorrect enrollment state")
			}
			postOAuthExchange(t, router, body, mockOAuthBrowserKey, 401)
		})
	}
}
