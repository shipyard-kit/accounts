package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	jose "github.com/go-jose/go-jose/v4"
	josejwt "github.com/go-jose/go-jose/v4/jwt"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"golang.org/x/oauth2"
)

func generateTestP256PEMs(t *testing.T) (*ecdsa.PrivateKey, string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8PEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}))
	sec1, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	sec1PEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: sec1}))
	return key, pkcs8PEM, sec1PEM
}

func signTestAppleIDToken(t *testing.T, key *rsa.PrivateKey, claims map[string]any) string {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := josejwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestParseApplePrivateKeyFormats(t *testing.T) {
	orig, pkcs8PEM, sec1PEM := generateTestP256PEMs(t)
	escaped := strings.ReplaceAll(pkcs8PEM, "\n", `\n`)
	b64 := base64.StdEncoding.EncodeToString([]byte(pkcs8PEM))

	cases := []struct {
		name string
		raw  string
		want bool
	}{
		{"raw pkcs8 pem", pkcs8PEM, true},
		{"literal newline escaped pem", escaped, true},
		{"base64 encoded pem", b64, true},
		{"sec1 ec pem", sec1PEM, true},
		{"empty", "", false},
		{"garbage", "not-a-key", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			parsed, err := ParseApplePrivateKey(tc.raw)
			if tc.want {
				if err != nil {
					t.Fatalf("expected success, got %v", err)
				}
				if !parsed.PublicKey.Equal(&orig.PublicKey) {
					t.Fatal("parsed public key does not match original")
				}
			} else if err == nil {
				t.Fatal("expected parse error")
			}
		})
	}

	t.Run("rejects P-384 curve", func(t *testing.T) {
		p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.MarshalPKCS8PrivateKey(p384)
		if err != nil {
			t.Fatal(err)
		}
		p384PEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
		if _, err := ParseApplePrivateKey(p384PEM); err == nil {
			t.Fatal("expected P-384 key to be rejected")
		}
	})

	t.Run("rejects RSA key", func(t *testing.T) {
		rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.MarshalPKCS8PrivateKey(rsaKey)
		if err != nil {
			t.Fatal(err)
		}
		rsaPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
		if _, err := ParseApplePrivateKey(rsaPEM); err == nil {
			t.Fatal("expected RSA key to be rejected")
		}
	})
}

func TestAppleOAuthAuthCodeURLAndClientSecretExchange(t *testing.T) {
	ecKey, pkcs8PEM, _ := generateTestP256PEMs(t)
	clientID := "plus.svc.console.web"
	teamID := "TEAM123456"
	keyID := "KEY9876543"
	redirectURL := "https://accounts.example.invalid/api/auth/oauth/callback/apple"
	state := uuid.NewString()

	provider, err := NewAppleProvider(clientID, teamID, keyID, pkcs8PEM, redirectURL)
	if err != nil {
		t.Fatal(err)
	}
	if provider.Name() != "apple" {
		t.Fatalf("got name %q want apple", provider.Name())
	}

	target, err := url.Parse(provider.AuthCodeURL(state))
	if err != nil {
		t.Fatal(err)
	}
	q := target.Query()
	if target.Scheme != "https" || target.Host != "appleid.apple.com" || target.Path != "/auth/authorize" {
		t.Fatalf("unexpected authorize endpoint: %s", target)
	}
	if q.Get("response_mode") != "form_post" {
		t.Fatalf("expected response_mode=form_post, got %q", q.Get("response_mode"))
	}
	if q.Get("nonce") != appleNonce(state) {
		t.Fatalf("unexpected nonce %q", q.Get("nonce"))
	}
	scopes := strings.Fields(q.Get("scope"))
	if len(scopes) != 2 || scopes[0] != "name" || scopes[1] != "email" {
		t.Fatalf("unexpected scopes: %v", scopes)
	}

	var capturedSecret string
	var capturedCode string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Errorf("parse form: %v", err)
		}
		capturedSecret = r.PostForm.Get("client_secret")
		capturedCode = r.PostForm.Get("code")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "apple-access",
			"token_type":   "bearer",
			"id_token":     "stub-id-token",
		})
	}))
	defer srv.Close()

	provider.config.Endpoint.TokenURL = srv.URL
	provider.httpClient = srv.Client()

	tok, err := provider.Exchange(context.Background(), "auth-code-123")
	if err != nil {
		t.Fatalf("exchange failed: %v", err)
	}
	if capturedCode != "auth-code-123" || tok.Extra("id_token") != "stub-id-token" {
		t.Fatalf("unexpected exchange result: code=%q id_token=%v", capturedCode, tok.Extra("id_token"))
	}

	parsed, err := jwt.Parse(capturedSecret, func(token *jwt.Token) (any, error) {
		if token.Method != jwt.SigningMethodES256 {
			t.Fatalf("expected ES256 signing method, got %v", token.Header["alg"])
		}
		if token.Header["kid"] != keyID {
			t.Fatalf("expected kid %q, got %v", keyID, token.Header["kid"])
		}
		return &ecKey.PublicKey, nil
	}, jwt.WithAudience(AppleIssuer), jwt.WithIssuer(teamID), jwt.WithSubject(clientID))
	if err != nil || !parsed.Valid {
		t.Fatalf("invalid client_secret JWT: %v", err)
	}
	claims := parsed.Claims.(jwt.MapClaims)
	iat := int64(claims["iat"].(float64))
	exp := int64(claims["exp"].(float64))
	if exp-iat != int64(appleClientSecretTTL.Seconds()) {
		t.Fatalf("expected 5m client_secret TTL, got %ds", exp-iat)
	}

	if _, err := NewAppleProvider("", teamID, keyID, pkcs8PEM, redirectURL); err == nil {
		t.Fatal("expected error for missing clientID")
	}
	if _, err := provider.FetchProfile(context.Background(), tok); err == nil {
		t.Fatal("FetchProfile without state must fail")
	}
}

func TestAppleOIDCVerification(t *testing.T) {
	_, pkcs8PEM, _ := generateTestP256PEMs(t)
	idKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	clientID := "plus.svc.console.web"
	state := uuid.NewString()
	subject := "apple-sub-" + uuid.NewString()

	provider, err := NewAppleProvider(clientID, "TEAM123456", "KEY9876543", pkcs8PEM, "https://accounts.example.invalid/callback")
	if err != nil {
		t.Fatal(err)
	}
	provider.verifier = oidc.NewVerifier(
		AppleIssuer,
		&oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{&idKey.PublicKey}},
		&oidc.Config{ClientID: clientID},
	)

	cases := []struct {
		name     string
		issuer   string
		audience string
		nonce    string
		sub      string
		email    string
		verified any
		expiry   time.Duration
		want     bool
	}{
		{"valid bool true", AppleIssuer, clientID, appleNonce(state), subject, "user@example.invalid", true, time.Hour, true},
		{"valid string true", AppleIssuer, clientID, appleNonce(state), subject, "USER@example.invalid", "true", time.Hour, true},
		{"reject bool false", AppleIssuer, clientID, appleNonce(state), subject, "user@example.invalid", false, time.Hour, false},
		{"reject string false", AppleIssuer, clientID, appleNonce(state), subject, "user@example.invalid", "false", time.Hour, false},
		{"reject nonce mismatch", AppleIssuer, clientID, appleNonce("other-state"), subject, "user@example.invalid", true, time.Hour, false},
		{"reject wrong issuer", "https://evil.example.invalid", clientID, appleNonce(state), subject, "user@example.invalid", true, time.Hour, false},
		{"reject wrong aud", AppleIssuer, "other.client", appleNonce(state), subject, "user@example.invalid", true, time.Hour, false},
		{"reject expired", AppleIssuer, clientID, appleNonce(state), subject, "user@example.invalid", true, -time.Hour, false},
		{"reject empty sub", AppleIssuer, clientID, appleNonce(state), "", "user@example.invalid", true, time.Hour, false},
		{"reject empty email", AppleIssuer, clientID, appleNonce(state), subject, "", true, time.Hour, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := signTestAppleIDToken(t, idKey, map[string]any{
				"iss":            tc.issuer,
				"aud":            tc.audience,
				"sub":            tc.sub,
				"nonce":          tc.nonce,
				"email":          tc.email,
				"email_verified": tc.verified,
				"iat":            time.Now().Unix(),
				"exp":            time.Now().Add(tc.expiry).Unix(),
			})
			profile, err := provider.FetchProfileWithState(
				context.Background(),
				(&oauth2.Token{}).WithExtra(map[string]any{"id_token": raw}),
				state,
			)
			if tc.want {
				if err != nil || profile.ID != subject || profile.Email != "user@example.invalid" || !profile.Verified {
					t.Fatalf("unexpected profile=%+v err=%v", profile, err)
				}
			} else if err == nil {
				t.Fatal("accepted invalid Apple ID token")
			}
		})
	}

	if _, err := provider.FetchProfileWithState(context.Background(), &oauth2.Token{}, state); err == nil {
		t.Fatal("accepted token response missing id_token")
	}
}

func TestVerifyAppleNativeIDToken(t *testing.T) {
	idKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	verifier := oidc.NewVerifier(
		AppleIssuer,
		&oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{&idKey.PublicKey}},
		&oidc.Config{ClientID: DefaultAppleIOSBundleID},
	)
	rawNonce := uuid.NewString()
	subject := "apple-native-" + uuid.NewString()

	validTok := signTestAppleIDToken(t, idKey, map[string]any{
		"iss":            AppleIssuer,
		"aud":            DefaultAppleIOSBundleID,
		"sub":            subject,
		"nonce":          sha256Hex(rawNonce),
		"email":          "ios@example.invalid",
		"email_verified": "true",
		"iat":            time.Now().Unix(),
		"exp":            time.Now().Add(time.Hour).Unix(),
	})

	profile, err := VerifyAppleNativeIDToken(context.Background(), verifier, validTok, rawNonce)
	if err != nil || profile.ID != subject || profile.Email != "ios@example.invalid" || !profile.Verified {
		t.Fatalf("valid native token failed: profile=%+v err=%v", profile, err)
	}

	if _, err := VerifyAppleNativeIDToken(context.Background(), verifier, validTok, ""); err != nil {
		t.Fatalf("valid native token with empty rawNonce failed: %v", err)
	}

	if _, err := VerifyAppleNativeIDToken(context.Background(), verifier, validTok, "wrong-nonce"); err == nil {
		t.Fatal("expected nonce mismatch to fail")
	}

	wrongAudTok := signTestAppleIDToken(t, idKey, map[string]any{
		"iss":            AppleIssuer,
		"aud":            "plus.svc.console.web",
		"sub":            subject,
		"nonce":          sha256Hex(rawNonce),
		"email":          "ios@example.invalid",
		"email_verified": true,
		"iat":            time.Now().Unix(),
		"exp":            time.Now().Add(time.Hour).Unix(),
	})
	if _, err := VerifyAppleNativeIDToken(context.Background(), verifier, wrongAudTok, rawNonce); err == nil {
		t.Fatal("expected wrong audience to fail")
	}

	wrongIssVerifier := oidc.NewVerifier(
		"https://other.example.invalid",
		&oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{&idKey.PublicKey}},
		&oidc.Config{ClientID: DefaultAppleIOSBundleID},
	)
	wrongIssTok := signTestAppleIDToken(t, idKey, map[string]any{
		"iss":            "https://other.example.invalid",
		"aud":            DefaultAppleIOSBundleID,
		"sub":            subject,
		"nonce":          sha256Hex(rawNonce),
		"email":          "ios@example.invalid",
		"email_verified": true,
		"iat":            time.Now().Unix(),
		"exp":            time.Now().Add(time.Hour).Unix(),
	})
	if _, err := VerifyAppleNativeIDToken(context.Background(), wrongIssVerifier, wrongIssTok, rawNonce); err == nil {
		t.Fatal("expected non-Apple issuer to fail even if verifier issuer matches")
	}

	if _, err := VerifyAppleNativeIDToken(context.Background(), nil, validTok, rawNonce); err == nil {
		t.Fatal("expected nil verifier to fail")
	}
}
