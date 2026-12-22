package auth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/coreos/go-oidc/v3/oidc"
	"net/http"
	"strings"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/github"
	"golang.org/x/oauth2/google"
)

// OAuthUserProfile represents the unified user profile info from OAuth providers.
type OAuthUserProfile struct {
	ID       string `json:"id"`
	Email    string `json:"email"`
	Name     string `json:"name"`
	Verified bool   `json:"verified"`
}

// OAuthProvider defines the interface for different OAuth2 providers.
type OAuthProvider interface {
	AuthCodeURL(state string) string
	Exchange(ctx context.Context, code string) (*oauth2.Token, error)
	FetchProfile(ctx context.Context, token *oauth2.Token) (*OAuthUserProfile, error)
	Name() string
}

type baseProvider struct {
	config *oauth2.Config
	name   string
}

func (p *baseProvider) AuthCodeURL(state string) string {
	return p.config.AuthCodeURL(state)
}

func (p *baseProvider) Exchange(ctx context.Context, code string) (*oauth2.Token, error) {
	return p.config.Exchange(ctx, code)
}

func (p *baseProvider) Name() string {
	return p.name
}

// GitHubProvider implements GitHub OAuth2.
type GitHubProvider struct {
	baseProvider
}

func NewGitHubProvider(clientID, clientSecret, redirectURL string) *GitHubProvider {
	return &GitHubProvider{
		baseProvider: baseProvider{
			name: "github",
			config: &oauth2.Config{
				ClientID:     clientID,
				ClientSecret: clientSecret,
				RedirectURL:  redirectURL,
				Endpoint:     github.Endpoint,
				Scopes:       []string{"user:email", "read:user"},
			},
		},
	}
}

func (p *GitHubProvider) FetchProfile(ctx context.Context, token *oauth2.Token) (*OAuthUserProfile, error) {
	client := p.config.Client(ctx, token)
	resp, err := client.Get("https://api.github.com/user")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var user struct {
		ID    int    `json:"id"`
		Email string `json:"email"`
		Name  string `json:"name"`
		Login string `json:"login"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&user); err != nil {
		return nil, err
	}

	profile := &OAuthUserProfile{
		ID:    fmt.Sprintf("%d", user.ID),
		Email: user.Email,
		Name:  user.Name,
	}
	if profile.Name == "" {
		profile.Name = user.Login
	}

	// GitHub may return empty email if it's private.
	if profile.Email == "" {
		resp, err := client.Get("https://api.github.com/user/emails")
		if err == nil {
			defer resp.Body.Close()
			var emails []struct {
				Email    string `json:"email"`
				Primary  bool   `json:"primary"`
				Verified bool   `json:"verified"`
			}
			if err := json.NewDecoder(resp.Body).Decode(&emails); err == nil {
				for _, e := range emails {
					if e.Primary {
						profile.Email = e.Email
						profile.Verified = e.Verified
						break
					}
				}
			}
		}
	} else {
		// If we got email from /user, we still want to know if it's verified.
		// GitHub /user doesn't return verification status, usually it's better
		// to always fetch from /user/emails for accuracy if verification is required.
		resp, err := client.Get("https://api.github.com/user/emails")
		if err == nil {
			defer resp.Body.Close()
			var emails []struct {
				Email    string `json:"email"`
				Verified bool   `json:"verified"`
			}
			if err := json.NewDecoder(resp.Body).Decode(&emails); err == nil {
				for _, e := range emails {
					if e.Email == profile.Email {
						profile.Verified = e.Verified
						break
					}
				}
			}
		}
	}

	return profile, nil
}

// GoogleProvider verifies Google OpenID Connect ID tokens.
type GoogleProvider struct {
	baseProvider
	verifier *oidc.IDTokenVerifier
}

func NewGoogleProvider(clientID, clientSecret, redirectURL string) *GoogleProvider {
	keys := oidc.NewRemoteKeySet(oidc.ClientContext(context.Background(), &http.Client{Timeout: 10 * time.Second}), "https://www.googleapis.com/oauth2/v3/certs")
	return &GoogleProvider{
		verifier: oidc.NewVerifier("https://accounts.google.com", keys, &oidc.Config{ClientID: clientID}),
		baseProvider: baseProvider{
			name: "google",
			config: &oauth2.Config{
				ClientID:     clientID,
				ClientSecret: clientSecret,
				RedirectURL:  redirectURL,
				Endpoint:     google.Endpoint,
				Scopes:       []string{"openid", "email", "profile"},
			},
		},
	}
}

func googleNonce(state string) string {
	sum := sha256.Sum256([]byte("google-oidc:" + state))
	return hex.EncodeToString(sum[:])
}

func (p *GoogleProvider) AuthCodeURL(state string) string {
	return p.config.AuthCodeURL(state, oidc.Nonce(googleNonce(state)))
}

func (p *GoogleProvider) FetchProfile(context.Context, *oauth2.Token) (*OAuthUserProfile, error) {
	return nil, fmt.Errorf("Google login requires verified OAuth state")
}

func (p *GoogleProvider) ClientID() string {
	if p == nil || p.config == nil {
		return ""
	}
	return strings.TrimSpace(p.config.ClientID)
}

func (p *GoogleProvider) VerifyNativeIDToken(ctx context.Context, rawIDToken, rawNonce string, allowedAZPs []string) (*OAuthUserProfile, error) {
	if p == nil {
		return nil, fmt.Errorf("Google ID token verifier is not configured")
	}
	return VerifyGoogleNativeIDToken(ctx, p.verifier, rawIDToken, rawNonce, allowedAZPs)
}

// VerifyGoogleNativeIDToken verifies a Google OIDC ID token issued to a native
// client (e.g. Android Credential Manager). rawNonce is mandatory and
// id_token.nonce must match hex(sha256(rawNonce)) in constant time.
func VerifyGoogleNativeIDToken(ctx context.Context, verifier *oidc.IDTokenVerifier, rawIDToken, rawNonce string, allowedAZPs []string) (*OAuthUserProfile, error) {
	if verifier == nil {
		return nil, fmt.Errorf("Google ID token verifier is not configured")
	}
	rawIDToken = strings.TrimSpace(rawIDToken)
	if rawIDToken == "" {
		return nil, fmt.Errorf("missing Google ID token")
	}
	if strings.TrimSpace(rawNonce) == "" {
		return nil, fmt.Errorf("missing Google ID token nonce")
	}
	id, err := verifier.Verify(ctx, rawIDToken)
	if err != nil {
		return nil, fmt.Errorf("invalid Google ID token: %w", err)
	}
	nonceSum := sha256.Sum256([]byte(rawNonce))
	expectedNonce := hex.EncodeToString(nonceSum[:])
	if subtle.ConstantTimeCompare([]byte(id.Nonce), []byte(expectedNonce)) != 1 {
		return nil, fmt.Errorf("Google ID token nonce mismatch")
	}
	if id.IssuedAt.IsZero() || id.IssuedAt.After(time.Now().Add(time.Minute)) {
		return nil, fmt.Errorf("invalid Google ID token issue time")
	}
	var claims struct {
		Email           string `json:"email"`
		Name            string `json:"name"`
		Verified        bool   `json:"email_verified"`
		AuthorizedParty string `json:"azp"`
	}
	if err := id.Claims(&claims); err != nil {
		return nil, err
	}
	if id.Subject == "" || claims.Email == "" || !claims.Verified {
		return nil, fmt.Errorf("Google ID token has no verified email or subject")
	}
	if len(allowedAZPs) > 0 {
		matched := false
		for _, allowed := range allowedAZPs {
			if candidate := strings.TrimSpace(allowed); candidate != "" && claims.AuthorizedParty == candidate {
				matched = true
				break
			}
		}
		if !matched {
			return nil, fmt.Errorf("Google ID token authorized party mismatch")
		}
	} else if len(id.Audience) != 1 {
		return nil, fmt.Errorf("Google ID token must have a single audience when no authorized parties are configured")
	}
	return &OAuthUserProfile{ID: id.Subject, Email: claims.Email, Name: claims.Name, Verified: true}, nil
}

func (p *GoogleProvider) FetchProfileWithState(ctx context.Context, token *oauth2.Token, state string) (*OAuthUserProfile, error) {
	if state == "" || token == nil {
		return nil, fmt.Errorf("missing Google OIDC context")
	}
	raw, ok := token.Extra("id_token").(string)
	if !ok || raw == "" {
		return nil, fmt.Errorf("Google did not return an ID token")
	}
	id, err := p.verifier.Verify(ctx, raw)
	if err != nil {
		return nil, fmt.Errorf("invalid Google ID token: %w", err)
	}
	if subtle.ConstantTimeCompare([]byte(id.Nonce), []byte(googleNonce(state))) != 1 {
		return nil, fmt.Errorf("Google ID token nonce mismatch")
	}
	var claims struct {
		Email           string `json:"email"`
		Name            string `json:"name"`
		Verified        bool   `json:"email_verified"`
		AuthorizedParty string `json:"azp"`
	}
	if err := id.Claims(&claims); err != nil {
		return nil, err
	}
	if (claims.AuthorizedParty != "" || len(id.Audience) > 1) && claims.AuthorizedParty != p.config.ClientID {
		return nil, fmt.Errorf("Google ID token authorized party mismatch")
	}
	if id.IssuedAt.IsZero() || id.IssuedAt.After(time.Now().Add(time.Minute)) {
		return nil, fmt.Errorf("invalid Google ID token issue time")
	}
	if id.Subject == "" || claims.Email == "" || !claims.Verified {
		return nil, fmt.Errorf("Google ID token has no verified email or subject")
	}
	return &OAuthUserProfile{ID: id.Subject, Email: claims.Email, Name: claims.Name, Verified: true}, nil
}
