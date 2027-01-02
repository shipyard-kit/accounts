package api

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"golang.org/x/oauth2"

	"account/internal/auth"
	"account/internal/ofrep"
	"account/internal/store"
)

type stubZitadelProvider struct {
	auth.OAuthProvider
	profile *auth.OAuthUserProfile
	err     error
}

func (s *stubZitadelProvider) Name() string { return "zitadel" }
func (s *stubZitadelProvider) AuthCodeURL(state string) string {
	return "https://idp.example.invalid/authorize?state=" + url.QueryEscape(state)
}
func (s *stubZitadelProvider) Exchange(context.Context, string) (*oauth2.Token, error) {
	return &oauth2.Token{AccessToken: "stub-access"}, nil
}
func (s *stubZitadelProvider) FetchProfile(context.Context, *oauth2.Token) (*auth.OAuthUserProfile, error) {
	return nil, errors.New("state required")
}
func (s *stubZitadelProvider) FetchProfileWithState(context.Context, *oauth2.Token, string) (*auth.OAuthUserProfile, error) {
	return s.profile, s.err
}

func newZitadelTestRouter(t *testing.T, st store.Store, provider auth.OAuthProvider, flagdClient *ofrep.FlagdClient) *gin.Engine {
	t.Helper()
	t.Setenv("XWORKMATE_SHARED_TENANT_DOMAIN", "svc.plus")
	gin.SetMode(gin.TestMode)
	r := gin.New()
	opts := []Option{
		WithStore(st),
		WithOAuthFrontendURL("https://console.svc.plus"),
		WithOAuthProviders(map[string]auth.OAuthProvider{"zitadel": provider}),
	}
	if flagdClient != nil {
		opts = append(opts, WithFlagdClient(flagdClient))
	}
	RegisterRoutes(r, opts...)
	return r
}

func runZitadelLoginAndCallback(t *testing.T, r *gin.Engine) *httptest.ResponseRecorder {
	t.Helper()
	loginReq := httptest.NewRequest(http.MethodGet, "/api/auth/oauth/login/zitadel?frontend_url="+url.QueryEscape("https://console.svc.plus"), nil)
	loginRec := httptest.NewRecorder()
	r.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusTemporaryRedirect {
		t.Fatalf("login status = %d, body = %s", loginRec.Code, loginRec.Body.String())
	}
	loc, err := url.Parse(loginRec.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse login redirect: %v", err)
	}
	state := loc.Query().Get("state")
	if state == "" {
		t.Fatalf("missing state in redirect %s", loc.String())
	}

	cbReq := httptest.NewRequest(http.MethodGet, "/api/auth/oauth/callback/zitadel?code=test-code&state="+url.QueryEscape(state), nil)
	for _, ck := range loginRec.Result().Cookies() {
		cbReq.AddCookie(ck)
	}
	cbRec := httptest.NewRecorder()
	r.ServeHTTP(cbRec, cbReq)
	return cbRec
}

func TestZitadelOAuthCallbackFeatureGate(t *testing.T) {
	now := time.Now().UTC()

	t.Run("admin@svc.plus allowed and creates exchange code", func(t *testing.T) {
		st := store.NewMemoryStore()
		admin := &store.User{Name: "Admin", Email: "admin@svc.plus", EmailVerified: true, Role: store.RoleAdmin, Active: true, CreatedAt: now, UpdatedAt: now}
		if err := st.CreateUser(context.Background(), admin); err != nil {
			t.Fatal(err)
		}
		prov := &stubZitadelProvider{profile: &auth.OAuthUserProfile{ID: "z-admin", Email: "admin@svc.plus", Name: "Admin", Verified: true}}
		r := newZitadelTestRouter(t, st, prov, nil)

		rec := runZitadelLoginAndCallback(t, r)
		if rec.Code != http.StatusTemporaryRedirect {
			t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
		}
		loc, _ := url.Parse(rec.Header().Get("Location"))
		code := loc.Query().Get("exchange_code")
		if code == "" || strings.HasPrefix(code, "bind_") {
			t.Fatalf("expected direct session exchange_code, got %q", code)
		}
	})

	t.Run("dev@svc.plus allowed via domain rule", func(t *testing.T) {
		st := store.NewMemoryStore()
		dev := &store.User{Name: "Dev", Email: "dev@svc.plus", EmailVerified: true, Role: store.RoleUser, Active: true, CreatedAt: now, UpdatedAt: now}
		if err := st.CreateUser(context.Background(), dev); err != nil {
			t.Fatal(err)
		}
		prov := &stubZitadelProvider{profile: &auth.OAuthUserProfile{ID: "z-dev", Email: "dev@svc.plus", Name: "Dev", Verified: true}}
		r := newZitadelTestRouter(t, st, prov, nil)

		rec := runZitadelLoginAndCallback(t, r)
		if rec.Code != http.StatusTemporaryRedirect {
			t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
		}
		loc, _ := url.Parse(rec.Header().Get("Location"))
		if loc.Query().Get("exchange_code") == "" {
			t.Fatalf("expected exchange_code in redirect %s", loc.String())
		}
	})

	for _, role := range []string{store.RoleAdmin, store.RoleOperator} {
		t.Run("external email with local role "+role+" allowed", func(t *testing.T) {
			st := store.NewMemoryStore()
			u := &store.User{Name: "Staff", Email: "staff@example.org", EmailVerified: true, Role: role, Active: true, CreatedAt: now, UpdatedAt: now}
			if err := st.CreateUser(context.Background(), u); err != nil {
				t.Fatal(err)
			}
			prov := &stubZitadelProvider{profile: &auth.OAuthUserProfile{ID: "z-staff-" + role, Email: "staff@example.org", Name: "Staff", Verified: true}}
			r := newZitadelTestRouter(t, st, prov, nil)

			rec := runZitadelLoginAndCallback(t, r)
			if rec.Code != http.StatusTemporaryRedirect {
				t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
			}
		})
	}

	t.Run("external@gmail.com new user rejected 403 fail-closed without auto-create", func(t *testing.T) {
		st := store.NewMemoryStore()
		prov := &stubZitadelProvider{profile: &auth.OAuthUserProfile{ID: "z-ext", Email: "external@gmail.com", Name: "External", Verified: true}}
		r := newZitadelTestRouter(t, st, prov, nil)

		rec := runZitadelLoginAndCallback(t, r)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("status = %d, body = %s, want 403", rec.Code, rec.Body.String())
		}
		if _, err := st.GetUserByEmail(context.Background(), "external@gmail.com"); !errors.Is(err, store.ErrUserNotFound) {
			t.Fatalf("expected no user created, got err=%v", err)
		}
		if _, err := st.GetOAuthIdentityUserID(context.Background(), "zitadel", "z-ext"); !errors.Is(err, store.ErrUserNotFound) {
			t.Fatalf("expected no oauth identity bound, got err=%v", err)
		}
	})

	t.Run("external@gmail.com existing tenant user rejected 403", func(t *testing.T) {
		st := store.NewMemoryStore()
		u := &store.User{Name: "Ext", Email: "external@gmail.com", EmailVerified: true, Role: store.RoleUser, Active: true, CreatedAt: now, UpdatedAt: now}
		if err := st.CreateUser(context.Background(), u); err != nil {
			t.Fatal(err)
		}
		prov := &stubZitadelProvider{profile: &auth.OAuthUserProfile{ID: "z-ext-user", Email: "external@gmail.com", Name: "Ext", Verified: true}}
		r := newZitadelTestRouter(t, st, prov, nil)

		rec := runZitadelLoginAndCallback(t, r)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("status = %d, body = %s, want 403", rec.Code, rec.Body.String())
		}
	})

	t.Run("unverified email rejected 403", func(t *testing.T) {
		st := store.NewMemoryStore()
		prov := &stubZitadelProvider{profile: &auth.OAuthUserProfile{ID: "z-unverified", Email: "admin@svc.plus", Name: "Admin", Verified: false}}
		r := newZitadelTestRouter(t, st, prov, nil)

		rec := runZitadelLoginAndCallback(t, r)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("status = %d, body = %s, want 403", rec.Code, rec.Body.String())
		}
	})

	t.Run("live flagd true allows external@gmail.com", func(t *testing.T) {
		flagdSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"key":    ofrep.FlagZitadelSSOEnabled,
				"value":  true,
				"reason": ofrep.ReasonTargetingMatch,
			})
		}))
		defer flagdSrv.Close()

		fc, err := ofrep.NewFlagdClient(flagdSrv.URL, ofrep.WithFlagdHTTPClient(flagdSrv.Client()))
		if err != nil {
			t.Fatal(err)
		}
		st := store.NewMemoryStore()
		u := &store.User{Name: "Ext", Email: "external@gmail.com", EmailVerified: true, Role: store.RoleUser, Active: true, CreatedAt: now, UpdatedAt: now}
		if err := st.CreateUser(context.Background(), u); err != nil {
			t.Fatal(err)
		}
		prov := &stubZitadelProvider{profile: &auth.OAuthUserProfile{ID: "z-ext-remote", Email: "external@gmail.com", Name: "Ext", Verified: true}}
		r := newZitadelTestRouter(t, st, prov, fc)

		rec := runZitadelLoginAndCallback(t, r)
		if rec.Code != http.StatusTemporaryRedirect {
			t.Fatalf("status = %d, body = %s, want 307", rec.Code, rec.Body.String())
		}
	})

	t.Run("live flagd false blocks admin@svc.plus with 403", func(t *testing.T) {
		flagdSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"key":    ofrep.FlagZitadelSSOEnabled,
				"value":  false,
				"reason": ofrep.ReasonDisabled,
			})
		}))
		defer flagdSrv.Close()

		fc, err := ofrep.NewFlagdClient(flagdSrv.URL, ofrep.WithFlagdHTTPClient(flagdSrv.Client()))
		if err != nil {
			t.Fatal(err)
		}
		st := store.NewMemoryStore()
		admin := &store.User{Name: "Admin", Email: "admin@svc.plus", EmailVerified: true, Role: store.RoleAdmin, Active: true, CreatedAt: now, UpdatedAt: now}
		if err := st.CreateUser(context.Background(), admin); err != nil {
			t.Fatal(err)
		}
		prov := &stubZitadelProvider{profile: &auth.OAuthUserProfile{ID: "z-admin-off", Email: "admin@svc.plus", Name: "Admin", Verified: true}}
		r := newZitadelTestRouter(t, st, prov, fc)

		rec := runZitadelLoginAndCallback(t, r)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("status = %d, body = %s, want 403", rec.Code, rec.Body.String())
		}
	})

	t.Run("unreachable flagd falls back fail-closed for external@gmail.com", func(t *testing.T) {
		deadSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		deadURL := deadSrv.URL
		deadSrv.Close()

		fc, err := ofrep.NewFlagdClient(deadURL, ofrep.WithFlagdTimeout(150*time.Millisecond))
		if err != nil {
			t.Fatal(err)
		}
		st := store.NewMemoryStore()
		prov := &stubZitadelProvider{profile: &auth.OAuthUserProfile{ID: "z-ext-fb", Email: "external@gmail.com", Name: "Ext", Verified: true}}
		r := newZitadelTestRouter(t, st, prov, fc)

		rec := runZitadelLoginAndCallback(t, r)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("status = %d, body = %s, want 403", rec.Code, rec.Body.String())
		}
	})
}

func TestZitadelOAuthEndToEndWithLocalOIDCServer(t *testing.T) {
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: private}, (&jose.SignerOptions{}).WithHeader("kid", "z-kid"))
	if err != nil {
		t.Fatal(err)
	}
	jwks := jose.JSONWebKeySet{
		Keys: []jose.JSONWebKey{{Key: &private.PublicKey, KeyID: "z-kid", Algorithm: string(jose.RS256), Use: "sig"}},
	}

	var idpSrv *httptest.Server
	var issuedNonce string
	const clientID = "accounts-zitadel-e2e"
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                idpSrv.URL,
			"authorization_endpoint":                idpSrv.URL + "/oauth/v2/authorize",
			"token_endpoint":                        idpSrv.URL + "/oauth/v2/token",
			"jwks_uri":                              idpSrv.URL + "/oauth/v2/keys",
			"id_token_signing_alg_values_supported": []string{string(jose.RS256)},
		})
	})
	mux.HandleFunc("/oauth/v2/keys", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jwks)
	})
	mux.HandleFunc("/oauth/v2/token", func(w http.ResponseWriter, r *http.Request) {
		now := time.Now()
		idTok, err := jwt.Signed(signer).Claims(map[string]any{
			"iss": idpSrv.URL, "aud": clientID, "sub": "z-e2e-sub", "nonce": issuedNonce,
			"email": "admin@svc.plus", "name": "E2E Admin", "email_verified": true,
			"iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
		}).Serialize()
		if err != nil {
			t.Errorf("sign token: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "e2e-access",
			"token_type":   "Bearer",
			"id_token":     idTok,
		})
	})
	idpSrv = httptest.NewServer(mux)
	defer idpSrv.Close()

	t.Setenv("ZITADEL_ISSUER_URL", idpSrv.URL)
	t.Setenv("ZITADEL_CLIENT_ID", clientID)
	t.Setenv("ZITADEL_CLIENT_SECRET", "e2e-secret")
	t.Setenv("ZITADEL_REDIRECT_URL", "https://accounts.example.invalid/api/auth/oauth/callback/zitadel")
	t.Setenv("FLAGD_OFREP_URL", "")
	t.Setenv("XWORKMATE_SHARED_TENANT_DOMAIN", "svc.plus")

	st := store.NewMemoryStore()
	admin := &store.User{Name: "E2E Admin", Email: "admin@svc.plus", EmailVerified: true, Role: store.RoleAdmin, Active: true, CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}
	if err := st.CreateUser(context.Background(), admin); err != nil {
		t.Fatal(err)
	}

	gin.SetMode(gin.TestMode)
	r := gin.New()
	RegisterRoutes(r, WithStore(st), WithOAuthFrontendURL("https://console.svc.plus"))

	loginReq := httptest.NewRequest(http.MethodGet, "/api/auth/oauth/login/zitadel?frontend_url="+url.QueryEscape("https://console.svc.plus"), nil)
	loginRec := httptest.NewRecorder()
	r.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusTemporaryRedirect {
		t.Fatalf("login status = %d, body = %s", loginRec.Code, loginRec.Body.String())
	}
	loc, _ := url.Parse(loginRec.Header().Get("Location"))
	state := loc.Query().Get("state")
	sum := sha256.Sum256([]byte("zitadel-oidc:" + state))
	issuedNonce = hex.EncodeToString(sum[:])

	cbReq := httptest.NewRequest(http.MethodGet, "/api/auth/oauth/callback/zitadel?code=abc&state="+url.QueryEscape(state), nil)
	for _, ck := range loginRec.Result().Cookies() {
		cbReq.AddCookie(ck)
	}
	cbRec := httptest.NewRecorder()
	r.ServeHTTP(cbRec, cbReq)
	if cbRec.Code != http.StatusTemporaryRedirect {
		t.Fatalf("callback status = %d, body = %s", cbRec.Code, cbRec.Body.String())
	}
	cbLoc, _ := url.Parse(cbRec.Header().Get("Location"))
	if cbLoc.Query().Get("exchange_code") == "" {
		t.Fatalf("expected exchange_code, got %s", cbLoc.String())
	}
}
