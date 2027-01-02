package auth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const defaultZitadelHTTPTimeout = 10 * time.Second

// ZitadelConfig configures the Zitadel OpenID Connect provider.
// IssuerURL, ClientID, and ClientSecret are mandatory; there are no
// production URL fallbacks.
type ZitadelConfig struct {
	IssuerURL    string
	ClientID     string
	ClientSecret string
	RedirectURL  string
	HTTPClient   *http.Client
}

// ZitadelProvider implements OAuthProvider against a Zitadel OIDC issuer
// using OIDC Discovery and strict ID token verification.
type ZitadelProvider struct {
	baseProvider
	issuerURL  string
	verifier   *oidc.IDTokenVerifier
	httpClient *http.Client
}

// NewZitadelProvider performs OIDC discovery against cfg.IssuerURL and builds
// a verified Zitadel OAuthProvider. It fails fast if IssuerURL, ClientID, or
// ClientSecret is empty or if IssuerURL is not a valid http(s) URL.
func NewZitadelProvider(ctx context.Context, cfg ZitadelConfig) (*ZitadelProvider, error) {
	issuerURL := strings.TrimRight(strings.TrimSpace(cfg.IssuerURL), "/")
	if issuerURL == "" {
		return nil, errors.New("zitadel oauth: IssuerURL is required")
	}
	parsedIssuer, err := url.Parse(issuerURL)
	if err != nil || (parsedIssuer.Scheme != "http" && parsedIssuer.Scheme != "https") || parsedIssuer.Host == "" {
		return nil, fmt.Errorf("zitadel oauth: invalid IssuerURL %q", issuerURL)
	}
	clientID := strings.TrimSpace(cfg.ClientID)
	if clientID == "" {
		return nil, errors.New("zitadel oauth: ClientID is required")
	}
	clientSecret := strings.TrimSpace(cfg.ClientSecret)
	if clientSecret == "" {
		return nil, errors.New("zitadel oauth: ClientSecret is required")
	}
	redirectURL := strings.TrimSpace(cfg.RedirectURL)

	if ctx == nil {
		ctx = context.Background()
	}
	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: defaultZitadelHTTPTimeout}
	}

	discoveryCtx := oidc.ClientContext(ctx, httpClient)
	oidcProvider, err := oidc.NewProvider(discoveryCtx, issuerURL)
	if err != nil {
		return nil, fmt.Errorf("zitadel oauth: OIDC discovery failed for %s: %w", issuerURL, err)
	}

	return &ZitadelProvider{
		issuerURL:  issuerURL,
		verifier:   oidcProvider.Verifier(&oidc.Config{ClientID: clientID}),
		httpClient: httpClient,
		baseProvider: baseProvider{
			name: "zitadel",
			config: &oauth2.Config{
				ClientID:     clientID,
				ClientSecret: clientSecret,
				RedirectURL:  redirectURL,
				Endpoint:     oidcProvider.Endpoint(),
				Scopes:       []string{oidc.ScopeOpenID, "email", "profile"},
			},
		},
	}, nil
}

func zitadelNonce(state string) string {
	sum := sha256.Sum256([]byte("zitadel-oidc:" + state))
	return hex.EncodeToString(sum[:])
}

// IssuerURL returns the normalized Zitadel issuer URL.
func (p *ZitadelProvider) IssuerURL() string {
	if p == nil {
		return ""
	}
	return p.issuerURL
}

// ClientID returns the configured Zitadel OIDC client ID.
func (p *ZitadelProvider) ClientID() string {
	if p == nil || p.config == nil {
		return ""
	}
	return strings.TrimSpace(p.config.ClientID)
}

// AuthCodeURL builds the Zitadel authorization URL with a state-bound OIDC nonce.
func (p *ZitadelProvider) AuthCodeURL(state string) string {
	return p.config.AuthCodeURL(state, oidc.Nonce(zitadelNonce(state)))
}

// Exchange exchanges an authorization code using the provider's configured HTTP client.
func (p *ZitadelProvider) Exchange(ctx context.Context, code string) (*oauth2.Token, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if p.httpClient != nil {
		ctx = context.WithValue(ctx, oauth2.HTTPClient, p.httpClient)
	}
	return p.config.Exchange(ctx, code)
}

// FetchProfile refuses unverified state-less profile fetches.
func (p *ZitadelProvider) FetchProfile(context.Context, *oauth2.Token) (*OAuthUserProfile, error) {
	return nil, errors.New("zitadel login requires verified OAuth state")
}

// FetchProfileWithState verifies the Zitadel ID token (signature, issuer,
// audience, expiry, issue time, nonce, and email_verified) and extracts the
// normalized sub/email/name profile.
func (p *ZitadelProvider) FetchProfileWithState(ctx context.Context, token *oauth2.Token, state string) (*OAuthUserProfile, error) {
	if p == nil || p.verifier == nil {
		return nil, errors.New("zitadel ID token verifier is not configured")
	}
	if strings.TrimSpace(state) == "" || token == nil {
		return nil, errors.New("missing zitadel OIDC context")
	}
	raw, ok := token.Extra("id_token").(string)
	if !ok || strings.TrimSpace(raw) == "" {
		return nil, errors.New("zitadel did not return an ID token")
	}
	id, err := p.verifier.Verify(ctx, raw)
	if err != nil {
		return nil, fmt.Errorf("invalid zitadel ID token: %w", err)
	}
	if subtle.ConstantTimeCompare([]byte(id.Nonce), []byte(zitadelNonce(state))) != 1 {
		return nil, errors.New("zitadel ID token nonce mismatch")
	}
	if id.IssuedAt.IsZero() || id.IssuedAt.After(time.Now().Add(time.Minute)) {
		return nil, errors.New("invalid zitadel ID token issue time")
	}

	var claims struct {
		Email             string `json:"email"`
		Name              string `json:"name"`
		PreferredUsername string `json:"preferred_username"`
		EmailVerified     bool   `json:"email_verified"`
		AuthorizedParty   string `json:"azp"`
	}
	if err := id.Claims(&claims); err != nil {
		return nil, fmt.Errorf("decode zitadel ID token claims: %w", err)
	}
	if (claims.AuthorizedParty != "" || len(id.Audience) > 1) && claims.AuthorizedParty != p.config.ClientID {
		return nil, errors.New("zitadel ID token authorized party mismatch")
	}

	email := strings.ToLower(strings.TrimSpace(claims.Email))
	if strings.TrimSpace(id.Subject) == "" || email == "" || !claims.EmailVerified {
		return nil, errors.New("zitadel ID token has no verified email or subject")
	}
	name := strings.TrimSpace(claims.Name)
	if name == "" {
		name = strings.TrimSpace(claims.PreferredUsername)
	}
	return &OAuthUserProfile{
		ID:       id.Subject,
		Email:    email,
		Name:     name,
		Verified: true,
	}, nil
}
