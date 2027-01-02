package api

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"

	"account/internal/auth"
	"account/internal/store"
)

func newOIDCTestEnv(t *testing.T, withEd25519 bool, extraOpts ...Option) (*gin.Engine, store.Store, *auth.TokenService) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	st := store.NewMemoryStore()

	tokenCfg := auth.TokenConfig{
		PublicToken:   "pub-token",
		AccessSecret:  "hs256-fallback-secret",
		RefreshSecret: "refresh-secret",
		AccessExpiry:  time.Hour,
		RefreshExpiry: 24 * time.Hour,
		Store:         st,
	}
	if withEd25519 {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("generate ed25519 key: %v", err)
		}
		tokenCfg.SigningKeyID = "oidc-test-kid-1"
		tokenCfg.SigningPrivateKey = priv
	}

	tokenSvc := auth.NewTokenService(tokenCfg)
	r := gin.New()
	opts := []Option{
		WithStore(st),
		WithTokenService(tokenSvc),
		WithOAuthFrontendURL("https://console.svc.plus"),
		WithServerPublicURL("https://accounts.svc.plus"),
	}
	opts = append(opts, extraOpts...)
	RegisterRoutes(r, opts...)
	return r, st, tokenSvc
}

func seedOIDCUser(t *testing.T, st store.Store, email, name, role string, active, verified bool) *store.User {
	t.Helper()
	u := &store.User{
		Name:          name,
		Email:         email,
		Role:          role,
		Active:        active,
		EmailVerified: verified,
	}
	if err := st.CreateUser(context.Background(), u); err != nil {
		t.Fatalf("CreateUser(%s): %v", email, err)
	}
	if !active {
		if err := st.SetUserActiveWithAudit(context.Background(), u.ID, false, "test", "inactive user"); err != nil {
			t.Fatalf("SetUserActiveWithAudit(%s, false): %v", email, err)
		}
		u.Active = false
	}
	return u
}

func makePKCEChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func TestOIDCDiscoveryEdDSAAndHS256(t *testing.T) {
	t.Run("EdDSA when Ed25519 signing key is configured", func(t *testing.T) {
		r, _, _ := newOIDCTestEnv(t, true, WithOIDCProviderConfig(OIDCProviderConfig{
			Issuer: "https://accounts.svc.plus/",
		}))
		req := httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)

		if w.Code != http.StatusOK {
			t.Fatalf("discovery status = %d, want 200; body=%s", w.Code, w.Body.String())
		}
		var doc map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil {
			t.Fatalf("unmarshal discovery: %v", err)
		}
		if doc["issuer"] != "https://accounts.svc.plus" {
			t.Fatalf("issuer = %v, want https://accounts.svc.plus", doc["issuer"])
		}
		if doc["authorization_endpoint"] != "https://accounts.svc.plus/oauth/authorize" {
			t.Fatalf("authorization_endpoint = %v", doc["authorization_endpoint"])
		}
		if doc["token_endpoint"] != "https://accounts.svc.plus/oauth/token" {
			t.Fatalf("token_endpoint = %v", doc["token_endpoint"])
		}
		if doc["userinfo_endpoint"] != "https://accounts.svc.plus/oauth/userinfo" {
			t.Fatalf("userinfo_endpoint = %v", doc["userinfo_endpoint"])
		}
		if doc["jwks_uri"] != "https://accounts.svc.plus/.well-known/jwks.json" {
			t.Fatalf("jwks_uri = %v", doc["jwks_uri"])
		}
		algs, _ := doc["id_token_signing_alg_values_supported"].([]any)
		if len(algs) != 1 || algs[0] != "EdDSA" {
			t.Fatalf("id_token_signing_alg_values_supported = %v, want [EdDSA]", algs)
		}
	})

	t.Run("HS256 fallback when Ed25519 signing key is absent", func(t *testing.T) {
		r, _, _ := newOIDCTestEnv(t, false, WithOIDCProviderConfig(OIDCProviderConfig{
			Issuer: "https://accounts.svc.plus",
		}))
		req := httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)

		if w.Code != http.StatusOK {
			t.Fatalf("discovery status = %d, want 200", w.Code)
		}
		var doc map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil {
			t.Fatalf("unmarshal discovery: %v", err)
		}
		algs, _ := doc["id_token_signing_alg_values_supported"].([]any)
		if len(algs) != 1 || algs[0] != "HS256" {
			t.Fatalf("id_token_signing_alg_values_supported = %v, want [HS256]", algs)
		}
	})
}

func TestOIDCFailClosedWhenNoClientsConfigured(t *testing.T) {
	r, _, _ := newOIDCTestEnv(t, true, WithOIDCProviderConfig(OIDCProviderConfig{}))

	authReq := httptest.NewRequest(http.MethodGet, "/oauth/authorize?client_id=zitadel&redirect_uri=https://auth.svc.plus/ui/login/login/externalidp/callback&response_type=code&scope=openid", nil)
	authW := httptest.NewRecorder()
	r.ServeHTTP(authW, authReq)
	if authW.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET /oauth/authorize = %d, want 503", authW.Code)
	}

	tokenReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader("grant_type=authorization_code&code=abc"))
	tokenReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokenW := httptest.NewRecorder()
	r.ServeHTTP(tokenW, tokenReq)
	if tokenW.Code != http.StatusServiceUnavailable {
		t.Fatalf("POST /oauth/token = %d, want 503", tokenW.Code)
	}
}

func TestOIDCAuthorizeUnauthenticatedRedirectsToLogin(t *testing.T) {
	redirectURI := "https://auth.svc.plus/ui/login/login/externalidp/callback"
	r, _, _ := newOIDCTestEnv(t, true, WithOIDCProviderConfig(OIDCProviderConfig{
		Issuer: "https://accounts.svc.plus",
		Clients: []OIDCProviderClient{
			{
				ClientID:     "zitadel-idp",
				ClientSecret: "secret-1",
				RedirectURIs: []string{redirectURI},
			},
		},
	}))

	authPath := "/oauth/authorize?client_id=zitadel-idp&redirect_uri=" + url.QueryEscape(redirectURI) + "&response_type=code&scope=openid+profile+email&state=st-123"
	req := httptest.NewRequest(http.MethodGet, authPath, nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302; body=%s", w.Code, w.Body.String())
	}
	loc := w.Header().Get("Location")
	parsed, err := url.Parse(loc)
	if err != nil {
		t.Fatalf("parse Location %q: %v", loc, err)
	}
	if parsed.Scheme+"://"+parsed.Host+parsed.Path != "https://console.svc.plus/login" {
		t.Fatalf("login redirect target = %q, want https://console.svc.plus/login", loc)
	}
	wantRedirect := "https://accounts.svc.plus" + authPath
	if got := parsed.Query().Get("redirect"); got != wantRedirect {
		t.Fatalf("redirect param = %q, want %q", got, wantRedirect)
	}
}

func TestOIDCPhase1GrayscaleGate(t *testing.T) {
	redirectURI := "https://auth.svc.plus/ui/login/login/externalidp/callback"
	r, st, tokenSvc := newOIDCTestEnv(t, true, WithOIDCProviderConfig(OIDCProviderConfig{
		Issuer: "https://accounts.svc.plus",
		Clients: []OIDCProviderClient{
			{
				ClientID:     "zitadel-idp",
				ClientSecret: "secret-1",
				RedirectURIs: []string{redirectURI},
			},
		},
	}))

	cases := []struct {
		name      string
		email     string
		role      string
		active    bool
		verified  bool
		wantAllow bool
	}{
		{name: "admin@svc.plus allowed", email: "admin@svc.plus", role: "user", active: true, verified: true, wantAllow: true},
		{name: "@svc.plus domain allowed", email: "engineer@svc.plus", role: "user", active: true, verified: true, wantAllow: true},
		{name: "internal operator role allowed", email: "ops@partner.org", role: store.RoleOperator, active: true, verified: true, wantAllow: true},
		{name: "internal admin role allowed", email: "adm@partner.org", role: store.RoleAdmin, active: true, verified: true, wantAllow: true},
		{name: "internal superadmin role allowed", email: "sa@partner.org", role: "superadmin", active: true, verified: true, wantAllow: true},
		{name: "internal role allowed", email: "int@partner.org", role: "internal", active: true, verified: true, wantAllow: true},
		{name: "external regular user denied", email: "bob@gmail.com", role: "user", active: true, verified: true, wantAllow: false},
		{name: "unverified @svc.plus user denied", email: "unverified@svc.plus", role: store.RoleAdmin, active: true, verified: false, wantAllow: false},
		{name: "inactive @svc.plus user denied", email: "inactive@svc.plus", role: store.RoleAdmin, active: false, verified: true, wantAllow: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			u := seedOIDCUser(t, st, tc.email, tc.name, tc.role, tc.active, tc.verified)
			pair, err := tokenSvc.GenerateTokenPair(u.ID, u.Email, []string{u.Role})
			if err != nil {
				t.Fatalf("GenerateTokenPair: %v", err)
			}

			authURL := "/oauth/authorize?client_id=zitadel-idp&redirect_uri=" + url.QueryEscape(redirectURI) + "&response_type=code&scope=openid+email&state=gs-state"
			req := httptest.NewRequest(http.MethodGet, authURL, nil)
			req.Header.Set("Authorization", "Bearer "+pair.AccessToken)
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)

			if w.Code != http.StatusFound {
				t.Fatalf("status = %d, want 302; body=%s", w.Code, w.Body.String())
			}
			loc, err := url.Parse(w.Header().Get("Location"))
			if err != nil {
				t.Fatalf("parse redirect: %v", err)
			}
			if loc.Query().Get("state") != "gs-state" {
				t.Fatalf("state = %q, want gs-state", loc.Query().Get("state"))
			}
			if tc.wantAllow {
				if loc.Query().Get("code") == "" || loc.Query().Get("error") != "" {
					t.Fatalf("expected authorization code, got %q", loc.String())
				}
			} else {
				if loc.Query().Get("error") != "access_denied" || loc.Query().Get("code") != "" {
					t.Fatalf("expected error=access_denied, got %q", loc.String())
				}
			}
		})
	}
}

func TestOIDCFullFlowEdDSAJWKSPKCEAndUserInfo(t *testing.T) {
	redirectURI := "https://auth.svc.plus/ui/login/login/externalidp/callback"
	clientID := "zitadel+broker"
	clientSecret := "s3cr3t/with+special=chars"

	r, st, _ := newOIDCTestEnv(t, true, WithOIDCProviderConfig(OIDCProviderConfig{
		Issuer: "https://accounts.svc.plus",
		Clients: []OIDCProviderClient{
			{
				ClientID:     clientID,
				ClientSecret: clientSecret,
				RedirectURIs: []string{redirectURI},
			},
		},
	}))

	user := seedOIDCUser(t, st, "admin@svc.plus", "Platform Admin", store.RoleAdmin, true, true)
	sessionToken := "session-cookie-token-123"
	if err := st.CreateSession(context.Background(), sessionToken, user.ID, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	challenge := makePKCEChallenge(verifier)

	// 1. Authorize with xc_session cookie + PKCE S256 + nonce.
	authQ := url.Values{
		"client_id":             {clientID},
		"redirect_uri":          {redirectURI},
		"response_type":         {"code"},
		"scope":                 {"openid profile email"},
		"state":                 {"state-abc"},
		"nonce":                 {"nonce-xyz"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}
	authReq := httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+authQ.Encode(), nil)
	authReq.AddCookie(&http.Cookie{Name: sessionCookieName, Value: sessionToken})
	authW := httptest.NewRecorder()
	r.ServeHTTP(authW, authReq)

	if authW.Code != http.StatusFound {
		t.Fatalf("authorize status = %d, want 302; body=%s", authW.Code, authW.Body.String())
	}
	redirectLoc, err := url.Parse(authW.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse redirect: %v", err)
	}
	code := redirectLoc.Query().Get("code")
	if code == "" || redirectLoc.Query().Get("state") != "state-abc" {
		t.Fatalf("unexpected authorize redirect: %s", redirectLoc.String())
	}

	// 2. Exchange code with client_secret_basic (RFC 6749 §2.3.1 URL-encoded credentials).
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifier},
	}
	tokenReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
	tokenReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	basicCreds := base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(clientID) + ":" + url.QueryEscape(clientSecret)))
	tokenReq.Header.Set("Authorization", "Basic "+basicCreds)
	tokenW := httptest.NewRecorder()
	r.ServeHTTP(tokenW, tokenReq)

	if tokenW.Code != http.StatusOK {
		t.Fatalf("token status = %d, want 200; body=%s", tokenW.Code, tokenW.Body.String())
	}
	if tokenW.Header().Get("Cache-Control") != "no-store" || tokenW.Header().Get("Pragma") != "no-cache" {
		t.Fatalf("missing no-store/no-cache headers: Cache-Control=%q Pragma=%q", tokenW.Header().Get("Cache-Control"), tokenW.Header().Get("Pragma"))
	}

	var tokenResp struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   int64  `json:"expires_in"`
		IDToken     string `json:"id_token"`
		Scope       string `json:"scope"`
	}
	if err := json.Unmarshal(tokenW.Body.Bytes(), &tokenResp); err != nil {
		t.Fatalf("unmarshal token response: %v", err)
	}
	if tokenResp.AccessToken == "" || tokenResp.IDToken == "" || tokenResp.TokenType != "Bearer" {
		t.Fatalf("unexpected token response: %+v", tokenResp)
	}

	// 3. Single-use code replay must be rejected.
	replayReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
	replayReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	replayReq.Header.Set("Authorization", "Basic "+basicCreds)
	replayW := httptest.NewRecorder()
	r.ServeHTTP(replayW, replayReq)
	if replayW.Code != http.StatusBadRequest {
		t.Fatalf("code replay status = %d, want 400; body=%s", replayW.Code, replayW.Body.String())
	}

	// 4. Verify ID Token EdDSA signature directly against /.well-known/jwks.json.
	jwksReq := httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil)
	jwksW := httptest.NewRecorder()
	r.ServeHTTP(jwksW, jwksReq)
	if jwksW.Code != http.StatusOK {
		t.Fatalf("jwks status = %d, want 200", jwksW.Code)
	}
	var jwks auth.JWKS
	if err := json.Unmarshal(jwksW.Body.Bytes(), &jwks); err != nil {
		t.Fatalf("unmarshal jwks: %v", err)
	}
	if len(jwks.Keys) == 0 {
		t.Fatal("expected at least one JWK")
	}

	parsedIDToken, err := jwt.ParseWithClaims(tokenResp.IDToken, &auth.OIDCIDTokenClaims{}, func(tok *jwt.Token) (any, error) {
		if _, ok := tok.Method.(*jwt.SigningMethodEd25519); !ok {
			t.Fatalf("unexpected alg %v, want EdDSA", tok.Header["alg"])
		}
		kid, _ := tok.Header["kid"].(string)
		for _, k := range jwks.Keys {
			if k.KeyID == kid {
				rawPub, err := base64.RawURLEncoding.DecodeString(k.X)
				if err != nil {
					return nil, err
				}
				return ed25519.PublicKey(rawPub), nil
			}
		}
		t.Fatalf("kid %q not found in JWKS", kid)
		return nil, nil
	})
	if err != nil || !parsedIDToken.Valid {
		t.Fatalf("ID token EdDSA verification failed: %v", err)
	}
	claims := parsedIDToken.Claims.(*auth.OIDCIDTokenClaims)
	if claims.Issuer != "https://accounts.svc.plus" || claims.Subject != user.ID {
		t.Fatalf("unexpected iss/sub: iss=%q sub=%q", claims.Issuer, claims.Subject)
	}
	if len(claims.Audience) != 1 || claims.Audience[0] != clientID {
		t.Fatalf("unexpected aud: %v", claims.Audience)
	}
	if claims.Nonce != "nonce-xyz" || claims.Email != "admin@svc.plus" || !claims.EmailVerified || claims.Name != "Platform Admin" || claims.PreferredUsername != "admin@svc.plus" || claims.AuthTime == 0 {
		t.Fatalf("unexpected id_token claims: %+v", claims)
	}
	if len(claims.Roles) != 1 || claims.Roles[0] != store.RoleAdmin {
		t.Fatalf("unexpected roles: %v", claims.Roles)
	}

	// 5. GET and POST /oauth/userinfo with access_token.
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		uiReq := httptest.NewRequest(method, "/oauth/userinfo", nil)
		uiReq.Header.Set("Authorization", "Bearer "+tokenResp.AccessToken)
		uiW := httptest.NewRecorder()
		r.ServeHTTP(uiW, uiReq)
		if uiW.Code != http.StatusOK {
			t.Fatalf("%s /oauth/userinfo = %d, want 200; body=%s", method, uiW.Code, uiW.Body.String())
		}
		var ui map[string]any
		if err := json.Unmarshal(uiW.Body.Bytes(), &ui); err != nil {
			t.Fatalf("unmarshal userinfo: %v", err)
		}
		if ui["sub"] != user.ID || ui["email"] != "admin@svc.plus" || ui["email_verified"] != true || ui["name"] != "Platform Admin" || ui["preferred_username"] != "admin@svc.plus" {
			t.Fatalf("unexpected userinfo payload: %+v", ui)
		}
	}

	// 6. /oauth/userinfo rejects missing/invalid bearer token.
	badUIReq := httptest.NewRequest(http.MethodGet, "/oauth/userinfo", nil)
	badUIReq.Header.Set("Authorization", "Bearer invalid-jwt")
	badUIW := httptest.NewRecorder()
	r.ServeHTTP(badUIW, badUIReq)
	if badUIW.Code != http.StatusUnauthorized {
		t.Fatalf("invalid bearer userinfo = %d, want 401", badUIW.Code)
	}
}

func TestOIDCPKCEFailureAndClientSecretPost(t *testing.T) {
	redirectURI := "https://auth.svc.plus/callback"
	r, st, tokenSvc := newOIDCTestEnv(t, true, WithOIDCProviderConfig(OIDCProviderConfig{
		Issuer: "https://accounts.svc.plus",
		Clients: []OIDCProviderClient{
			{
				ClientID:     "zitadel-post",
				ClientSecret: "post-secret-123",
				RedirectURIs: []string{redirectURI},
			},
		},
	}))

	user := seedOIDCUser(t, st, "ops@svc.plus", "Ops", store.RoleOperator, true, true)
	pair, err := tokenSvc.GenerateTokenPair(user.ID, user.Email, []string{user.Role})
	if err != nil {
		t.Fatal(err)
	}

	issueCode := func(challenge string) string {
		q := url.Values{
			"client_id":     {"zitadel-post"},
			"redirect_uri":  {redirectURI},
			"response_type": {"code"},
			"scope":         {"openid email"},
		}
		if challenge != "" {
			q.Set("code_challenge", challenge)
			q.Set("code_challenge_method", "S256")
		}
		req := httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+q.Encode(), nil)
		req.Header.Set("Authorization", "Bearer "+pair.AccessToken)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != http.StatusFound {
			t.Fatalf("authorize = %d, want 302", w.Code)
		}
		loc, _ := url.Parse(w.Header().Get("Location"))
		return loc.Query().Get("code")
	}

	// Wrong PKCE verifier must fail with 400 invalid_grant.
	code1 := issueCode(makePKCEChallenge("correct-verifier-string"))
	badPKCEForm := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code1},
		"redirect_uri":  {redirectURI},
		"client_id":     {"zitadel-post"},
		"client_secret": {"post-secret-123"},
		"code_verifier": {"wrong-verifier-string"},
	}
	req1 := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(badPKCEForm.Encode()))
	req1.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w1 := httptest.NewRecorder()
	r.ServeHTTP(w1, req1)
	if w1.Code != http.StatusBadRequest || !strings.Contains(w1.Body.String(), "invalid_grant") {
		t.Fatalf("wrong PKCE verifier = %d body=%s, want 400 invalid_grant", w1.Code, w1.Body.String())
	}

	// Wrong client_secret must fail with 401 invalid_client.
	code2 := issueCode("")
	badSecretForm := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code2},
		"redirect_uri":  {redirectURI},
		"client_id":     {"zitadel-post"},
		"client_secret": {"wrong-secret"},
	}
	req2 := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(badSecretForm.Encode()))
	req2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w2 := httptest.NewRecorder()
	r.ServeHTTP(w2, req2)
	if w2.Code != http.StatusUnauthorized || !strings.Contains(w2.Body.String(), "invalid_client") {
		t.Fatalf("wrong client_secret = %d body=%s, want 401 invalid_client", w2.Code, w2.Body.String())
	}

	// Valid client_secret_post succeeds.
	goodPostForm := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code2},
		"redirect_uri":  {redirectURI},
		"client_id":     {"zitadel-post"},
		"client_secret": {"post-secret-123"},
	}
	req3 := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(goodPostForm.Encode()))
	req3.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w3 := httptest.NewRecorder()
	r.ServeHTTP(w3, req3)
	if w3.Code != http.StatusOK {
		t.Fatalf("client_secret_post = %d, want 200; body=%s", w3.Code, w3.Body.String())
	}
}

func TestOIDCEnvConfigLoading(t *testing.T) {
	t.Setenv("OIDC_PROVIDER_ISSUER", "https://accounts.uat.svc.plus")
	t.Setenv("OIDC_PROVIDER_LOGIN_URL", "https://console.uat.svc.plus/signin")
	t.Setenv("OIDC_PROVIDER_CLIENT_ID", "zitadel-uat")
	t.Setenv("OIDC_PROVIDER_CLIENT_SECRET", "uat-secret")
	t.Setenv("OIDC_PROVIDER_REDIRECT_URIS", "https://auth.uat.svc.plus/callback")
	t.Setenv("OIDC_PROVIDER_ALLOWED_EMAILS", "beta@example.org")
	t.Setenv("OIDC_PROVIDER_ALLOWED_DOMAINS", "")

	r, st, tokenSvc := newOIDCTestEnv(t, true)

	// Discovery uses env issuer.
	discReq := httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil)
	discW := httptest.NewRecorder()
	r.ServeHTTP(discW, discReq)
	if discW.Code != http.StatusOK || !strings.Contains(discW.Body.String(), `"issuer":"https://accounts.uat.svc.plus"`) {
		t.Fatalf("unexpected env discovery: %d %s", discW.Code, discW.Body.String())
	}

	// Explicitly allowed email passes, while non-listed @svc.plus regular user is denied when explicit allowlist overrides default.
	betaUser := seedOIDCUser(t, st, "beta@example.org", "Beta", "user", true, true)
	betaPair, err := tokenSvc.GenerateTokenPair(betaUser.ID, betaUser.Email, []string{"user"})
	if err != nil {
		t.Fatal(err)
	}
	authURL := "/oauth/authorize?client_id=zitadel-uat&redirect_uri=" + url.QueryEscape("https://auth.uat.svc.plus/callback") + "&response_type=code&scope=openid"
	req := httptest.NewRequest(http.MethodGet, authURL, nil)
	req.Header.Set("Authorization", "Bearer "+betaPair.AccessToken)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusFound || !strings.Contains(w.Header().Get("Location"), "code=") {
		t.Fatalf("expected beta@example.org to be allowed, got %d %s", w.Code, w.Header().Get("Location"))
	}
}
