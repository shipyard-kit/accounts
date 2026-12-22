package auth

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"golang.org/x/oauth2"
)

func TestGoogleOIDCVerifiesIdentity(t *testing.T) {
	const clientID = "example-google-client"
	const issuer = "https://accounts.google.com"
	const state = "fixture-state"
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: private}, nil)
	if err != nil {
		t.Fatal(err)
	}
	provider := NewGoogleProvider(clientID, "fixture", "https://accounts.example.invalid/callback")
	provider.verifier = oidc.NewVerifier(issuer, &oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{&private.PublicKey}}, &oidc.Config{ClientID: clientID})
	target, err := url.Parse(provider.AuthCodeURL(state))
	if err != nil || !strings.Contains(target.Query().Get("scope"), "openid") || target.Query().Get("nonce") != googleNonce(state) {
		t.Fatal("authorization URL missing OIDC scope or nonce")
	}
	cases := []struct {
		name, issuer, audience, nonce string
		expiry                        time.Duration
		verified                      bool
		want                          bool
	}{
		{"valid", issuer, clientID, googleNonce(state), time.Hour, true, true},
		{"nonce mismatch", issuer, clientID, googleNonce("another"), time.Hour, true, false},
		{"wrong issuer", "https://other.example", clientID, googleNonce(state), time.Hour, true, false},
		{"wrong audience", issuer, "other", googleNonce(state), time.Hour, true, false},
		{"expired", issuer, clientID, googleNonce(state), -time.Hour, true, false},
		{"email unverified", issuer, clientID, googleNonce(state), time.Hour, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := jwt.Signed(signer).Claims(map[string]any{
				"iss": tc.issuer, "aud": tc.audience, "sub": "stable-google-subject", "nonce": tc.nonce,
				"email": "friend@example.invalid", "email_verified": tc.verified, "iat": time.Now().Unix(), "exp": time.Now().Add(tc.expiry).Unix(),
			}).Serialize()
			if err != nil {
				t.Fatal(err)
			}
			profile, err := provider.FetchProfileWithState(context.Background(), (&oauth2.Token{}).WithExtra(map[string]any{"id_token": raw}), state)
			if tc.want {
				if err != nil || profile.ID != "stable-google-subject" || !profile.Verified {
					t.Fatalf("profile=%+v err=%v", profile, err)
				}
			} else if err == nil {
				t.Fatal("accepted invalid ID token")
			}
		})
	}
	if _, err := provider.FetchProfileWithState(context.Background(), &oauth2.Token{}, state); err == nil {
		t.Fatal("accepted token response missing ID token")
	}
}

func TestVerifyGoogleNativeIDToken(t *testing.T) {
	const clientID = " web-google-client.apps.googleusercontent.com "
	const trimmedClientID = "web-google-client.apps.googleusercontent.com"
	const androidClientID = "android-google-client.apps.googleusercontent.com"
	const issuer = "https://accounts.google.com"
	const rawNonce = "native-raw-nonce-123"
	nonceSum := sha256.Sum256([]byte(rawNonce))
	hashedNonce := hex.EncodeToString(nonceSum[:])

	private, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: private}, nil)
	if err != nil {
		t.Fatal(err)
	}
	provider := NewGoogleProvider(clientID, "fixture", "https://accounts.example.invalid/callback")
	if got := provider.ClientID(); got != trimmedClientID {
		t.Fatalf("ClientID() = %q, want %q", got, trimmedClientID)
	}
	provider.verifier = oidc.NewVerifier(issuer, &oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{&private.PublicKey}}, &oidc.Config{ClientID: trimmedClientID})

	sign := func(claims map[string]any) string {
		t.Helper()
		raw, err := jwt.Signed(signer).Claims(claims).Serialize()
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}

	now := time.Now()
	cases := []struct {
		name        string
		rawNonce    string
		allowedAZPs []string
		claims      map[string]any
		wantErr     bool
	}{
		{
			name:     "valid single audience and sha256 nonce",
			rawNonce: rawNonce,
			claims: map[string]any{
				"iss": issuer, "aud": trimmedClientID, "sub": "google-native-sub-1",
				"nonce": hashedNonce, "email": "android@example.invalid", "name": "Android User",
				"email_verified": true, "iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
			},
		},
		{
			name:     "bad nonce",
			rawNonce: "wrong-nonce",
			claims: map[string]any{
				"iss": issuer, "aud": trimmedClientID, "sub": "google-native-sub-1",
				"nonce": hashedNonce, "email": "android@example.invalid",
				"email_verified": true, "iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
			},
			wantErr: true,
		},
		{
			name:     "missing nonce",
			rawNonce: "",
			claims: map[string]any{
				"iss": issuer, "aud": trimmedClientID, "sub": "google-native-sub-1",
				"nonce": hashedNonce, "email": "android@example.invalid",
				"email_verified": true, "iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
			},
			wantErr: true,
		},
		{
			name:     "whitespace nonce",
			rawNonce: "   ",
			claims: map[string]any{
				"iss": issuer, "aud": trimmedClientID, "sub": "google-native-sub-1",
				"nonce": hashedNonce, "email": "android@example.invalid",
				"email_verified": true, "iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
			},
			wantErr: true,
		},
		{
			name:     "wrong audience",
			rawNonce: rawNonce,
			claims: map[string]any{
				"iss": issuer, "aud": "other-client", "sub": "google-native-sub-1",
				"nonce": hashedNonce, "email": "android@example.invalid",
				"email_verified": true, "iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
			},
			wantErr: true,
		},
		{
			name:     "multi audience rejected without allowedAZPs",
			rawNonce: rawNonce,
			claims: map[string]any{
				"iss": issuer, "aud": []string{trimmedClientID, androidClientID}, "azp": androidClientID,
				"sub": "google-native-sub-1", "nonce": hashedNonce, "email": "android@example.invalid",
				"email_verified": true, "iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
			},
			wantErr: true,
		},
		{
			name:     "unverified email",
			rawNonce: rawNonce,
			claims: map[string]any{
				"iss": issuer, "aud": trimmedClientID, "sub": "google-native-sub-1",
				"nonce": hashedNonce, "email": "android@example.invalid",
				"email_verified": false, "iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
			},
			wantErr: true,
		},
		{
			name:     "future iat",
			rawNonce: rawNonce,
			claims: map[string]any{
				"iss": issuer, "aud": trimmedClientID, "sub": "google-native-sub-1",
				"nonce": hashedNonce, "email": "android@example.invalid",
				"email_verified": true, "iat": now.Add(5 * time.Minute).Unix(), "exp": now.Add(time.Hour).Unix(),
			},
			wantErr: true,
		},
		{
			name:     "missing iat",
			rawNonce: rawNonce,
			claims: map[string]any{
				"iss": issuer, "aud": trimmedClientID, "sub": "google-native-sub-1",
				"nonce": hashedNonce, "email": "android@example.invalid",
				"email_verified": true, "exp": now.Add(time.Hour).Unix(),
			},
			wantErr: true,
		},
		{
			name:        "allowed azp match",
			rawNonce:    rawNonce,
			allowedAZPs: []string{androidClientID, trimmedClientID},
			claims: map[string]any{
				"iss": issuer, "aud": []string{trimmedClientID, androidClientID}, "azp": androidClientID,
				"sub": "google-native-sub-1", "nonce": hashedNonce, "email": "android@example.invalid",
				"name": "Android User", "email_verified": true, "iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
			},
		},
		{
			name:        "allowed azp mismatch",
			rawNonce:    rawNonce,
			allowedAZPs: []string{androidClientID},
			claims: map[string]any{
				"iss": issuer, "aud": trimmedClientID, "azp": "rogue-client",
				"sub": "google-native-sub-1", "nonce": hashedNonce, "email": "android@example.invalid",
				"email_verified": true, "iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
			},
			wantErr: true,
		},
		{
			name:        "missing azp rejected when allowedAZPs configured",
			rawNonce:    rawNonce,
			allowedAZPs: []string{androidClientID},
			claims: map[string]any{
				"iss": issuer, "aud": trimmedClientID,
				"sub": "google-native-sub-1", "nonce": hashedNonce, "email": "android@example.invalid",
				"email_verified": true, "iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
			},
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			token := sign(tc.claims)
			profile, err := provider.VerifyNativeIDToken(context.Background(), token, tc.rawNonce, tc.allowedAZPs)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got profile=%+v", profile)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if profile.ID != "google-native-sub-1" || profile.Email != "android@example.invalid" || profile.Name != "Android User" || !profile.Verified {
				t.Fatalf("unexpected profile: %+v", profile)
			}
		})
	}

	if _, err := VerifyGoogleNativeIDToken(context.Background(), nil, "tok", rawNonce, nil); err == nil {
		t.Fatal("expected error for nil verifier")
	}
	if _, err := provider.VerifyNativeIDToken(context.Background(), "  ", rawNonce, nil); err == nil {
		t.Fatal("expected error for empty ID token")
	}
}
