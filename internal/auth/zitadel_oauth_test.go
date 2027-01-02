package auth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"golang.org/x/oauth2"
)

type testOIDCIssuer struct {
	server *httptest.Server
	signer jose.Signer
}

func newTestOIDCIssuer(t *testing.T) *testOIDCIssuer {
	t.Helper()
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: private}, (&jose.SignerOptions{}).WithHeader("kid", "test-kid"))
	if err != nil {
		t.Fatal(err)
	}
	jwks := jose.JSONWebKeySet{
		Keys: []jose.JSONWebKey{{
			Key:       &private.PublicKey,
			KeyID:     "test-kid",
			Algorithm: string(jose.RS256),
			Use:       "sig",
		}},
	}

	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                 srv.URL,
			"authorization_endpoint": srv.URL + "/oauth/v2/authorize",
			"token_endpoint":         srv.URL + "/oauth/v2/token",
			"jwks_uri":               srv.URL + "/oauth/v2/keys",
			"id_token_signing_alg_values_supported": []string{
				string(jose.RS256),
			},
		})
	})
	mux.HandleFunc("/oauth/v2/keys", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jwks)
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	return &testOIDCIssuer{server: srv, signer: signer}
}

func (i *testOIDCIssuer) sign(t *testing.T, claims map[string]any) string {
	t.Helper()
	raw, err := jwt.Signed(i.signer).Claims(claims).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestNewZitadelProviderFailsFastOnMissingConfig(t *testing.T) {
	cases := []struct {
		name string
		cfg  ZitadelConfig
	}{
		{name: "empty issuer", cfg: ZitadelConfig{ClientID: "cid", ClientSecret: "sec"}},
		{name: "whitespace issuer", cfg: ZitadelConfig{IssuerURL: "   ", ClientID: "cid", ClientSecret: "sec"}},
		{name: "invalid issuer scheme", cfg: ZitadelConfig{IssuerURL: "ftp://example.invalid", ClientID: "cid", ClientSecret: "sec"}},
		{name: "issuer missing host", cfg: ZitadelConfig{IssuerURL: "https://", ClientID: "cid", ClientSecret: "sec"}},
		{name: "empty client id", cfg: ZitadelConfig{IssuerURL: "https://idp.example.invalid", ClientSecret: "sec"}},
		{name: "empty client secret", cfg: ZitadelConfig{IssuerURL: "https://idp.example.invalid", ClientID: "cid"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewZitadelProvider(context.Background(), tc.cfg); err == nil {
				t.Fatalf("expected fail-fast error for %s", tc.name)
			}
		})
	}
}

func TestZitadelOIDCDiscoveryAndIDTokenVerification(t *testing.T) {
	issuer := newTestOIDCIssuer(t)
	const clientID = "zitadel-test-client"
	const state = "zitadel-state-123"

	provider, err := NewZitadelProvider(context.Background(), ZitadelConfig{
		IssuerURL:    issuer.server.URL + "/",
		ClientID:     clientID,
		ClientSecret: "zitadel-secret",
		RedirectURL:  "https://accounts.example.invalid/api/auth/oauth/callback/zitadel",
		HTTPClient:   issuer.server.Client(),
	})
	if err != nil {
		t.Fatalf("NewZitadelProvider: %v", err)
	}
	if provider.Name() != "zitadel" {
		t.Fatalf("Name() = %q, want zitadel", provider.Name())
	}
	if provider.IssuerURL() != issuer.server.URL {
		t.Fatalf("IssuerURL() = %q, want %q", provider.IssuerURL(), issuer.server.URL)
	}
	if provider.ClientID() != clientID {
		t.Fatalf("ClientID() = %q, want %q", provider.ClientID(), clientID)
	}

	target, err := url.Parse(provider.AuthCodeURL(state))
	if err != nil {
		t.Fatalf("parse AuthCodeURL: %v", err)
	}
	if !strings.Contains(target.Query().Get("scope"), "openid") ||
		!strings.Contains(target.Query().Get("scope"), "email") ||
		target.Query().Get("nonce") != zitadelNonce(state) {
		t.Fatalf("AuthCodeURL missing openid/email scope or nonce: %s", target.String())
	}

	if _, err := provider.FetchProfile(context.Background(), &oauth2.Token{}); err == nil {
		t.Fatal("expected FetchProfile without state to fail")
	}
	if _, err := provider.FetchProfileWithState(context.Background(), &oauth2.Token{}, state); err == nil {
		t.Fatal("expected missing id_token to fail")
	}

	now := time.Now()
	cases := []struct {
		name      string
		claims    map[string]any
		wantErr   bool
		wantEmail string
		wantName  string
	}{
		{
			name: "valid token with name",
			claims: map[string]any{
				"iss": issuer.server.URL, "aud": clientID, "sub": "z-sub-1", "nonce": zitadelNonce(state),
				"email": "Admin@SVC.PLUS", "name": "Admin User", "email_verified": true,
				"iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
			},
			wantEmail: "admin@svc.plus",
			wantName:  "Admin User",
		},
		{
			name: "valid token with preferred_username fallback",
			claims: map[string]any{
				"iss": issuer.server.URL, "aud": clientID, "sub": "z-sub-2", "nonce": zitadelNonce(state),
				"email": "dev@svc.plus", "preferred_username": "dev-user", "email_verified": true,
				"iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
			},
			wantEmail: "dev@svc.plus",
			wantName:  "dev-user",
		},
		{
			name: "unverified email rejected",
			claims: map[string]any{
				"iss": issuer.server.URL, "aud": clientID, "sub": "z-sub-3", "nonce": zitadelNonce(state),
				"email": "admin@svc.plus", "email_verified": false,
				"iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
			},
			wantErr: true,
		},
		{
			name: "nonce mismatch rejected",
			claims: map[string]any{
				"iss": issuer.server.URL, "aud": clientID, "sub": "z-sub-4", "nonce": zitadelNonce("other"),
				"email": "admin@svc.plus", "email_verified": true,
				"iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
			},
			wantErr: true,
		},
		{
			name: "wrong issuer rejected",
			claims: map[string]any{
				"iss": "https://other.example.invalid", "aud": clientID, "sub": "z-sub-5", "nonce": zitadelNonce(state),
				"email": "admin@svc.plus", "email_verified": true,
				"iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
			},
			wantErr: true,
		},
		{
			name: "wrong audience rejected",
			claims: map[string]any{
				"iss": issuer.server.URL, "aud": "other-client", "sub": "z-sub-6", "nonce": zitadelNonce(state),
				"email": "admin@svc.plus", "email_verified": true,
				"iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
			},
			wantErr: true,
		},
		{
			name: "wrong azp rejected",
			claims: map[string]any{
				"iss": issuer.server.URL, "aud": []string{clientID, "other-aud"}, "azp": "other-aud",
				"sub": "z-sub-7", "nonce": zitadelNonce(state),
				"email": "admin@svc.plus", "email_verified": true,
				"iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
			},
			wantErr: true,
		},
		{
			name: "expired token rejected",
			claims: map[string]any{
				"iss": issuer.server.URL, "aud": clientID, "sub": "z-sub-8", "nonce": zitadelNonce(state),
				"email": "admin@svc.plus", "email_verified": true,
				"iat": now.Add(-2 * time.Hour).Unix(), "exp": now.Add(-time.Hour).Unix(),
			},
			wantErr: true,
		},
		{
			name: "future iat rejected",
			claims: map[string]any{
				"iss": issuer.server.URL, "aud": clientID, "sub": "z-sub-9", "nonce": zitadelNonce(state),
				"email": "admin@svc.plus", "email_verified": true,
				"iat": now.Add(5 * time.Minute).Unix(), "exp": now.Add(time.Hour).Unix(),
			},
			wantErr: true,
		},
		{
			name: "missing subject rejected",
			claims: map[string]any{
				"iss": issuer.server.URL, "aud": clientID, "sub": "", "nonce": zitadelNonce(state),
				"email": "admin@svc.plus", "email_verified": true,
				"iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
			},
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := issuer.sign(t, tc.claims)
			tok := (&oauth2.Token{}).WithExtra(map[string]any{"id_token": raw})
			profile, err := provider.FetchProfileWithState(context.Background(), tok, state)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got profile=%+v", profile)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if profile.Email != tc.wantEmail || profile.Name != tc.wantName || !profile.Verified || profile.ID == "" {
				t.Fatalf("unexpected profile: %+v", profile)
			}
		})
	}
}
