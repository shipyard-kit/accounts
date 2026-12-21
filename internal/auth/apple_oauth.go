package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/oauth2"
)

const (
	// AppleIssuer is the expected iss claim for Sign in with Apple ID tokens
	// and the aud claim for Apple client_secret JWTs.
	AppleIssuer = "https://appleid.apple.com"
	// AppleAuthURL is the Sign in with Apple authorization endpoint.
	AppleAuthURL = "https://appleid.apple.com/auth/authorize"
	// AppleTokenURL is the Sign in with Apple token exchange endpoint.
	AppleTokenURL = "https://appleid.apple.com/auth/token"
	// AppleKeysURL is Apple's public JWKS endpoint.
	AppleKeysURL = "https://appleid.apple.com/auth/keys"
	// DefaultAppleIOSBundleID is the default audience for native iOS tokens.
	DefaultAppleIOSBundleID = "plus.svc.xconnect"

	appleClientSecretTTL = 5 * time.Minute
)

// AppleProvider implements Sign in with Apple OAuth2 / OIDC for Web flows.
type AppleProvider struct {
	baseProvider
	teamID     string
	keyID      string
	privateKey *ecdsa.PrivateKey
	verifier   *oidc.IDTokenVerifier
	httpClient *http.Client
}

// NewAppleIDTokenVerifier returns an OIDC ID token verifier pinned to Apple's
// issuer and public JWKS for the supplied clientID (Services ID for Web, or
// Bundle ID such as plus.svc.xconnect for native iOS).
func NewAppleIDTokenVerifier(clientID string) *oidc.IDTokenVerifier {
	keys := oidc.NewRemoteKeySet(
		oidc.ClientContext(context.Background(), &http.Client{Timeout: 10 * time.Second}),
		AppleKeysURL,
	)
	return oidc.NewVerifier(AppleIssuer, keys, &oidc.Config{ClientID: clientID})
}

// ParseApplePrivateKey parses an ECDSA P-256 private key from raw PEM,
// literal "\n"-escaped PEM, or base64-encoded PEM. Both PKCS#8 and SEC1
// encodings are accepted.
func ParseApplePrivateKey(raw string) (*ecdsa.PrivateKey, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("apple private key is empty")
	}

	candidates := [][]byte{[]byte(trimmed)}
	normalized := strings.ReplaceAll(strings.ReplaceAll(trimmed, `\r\n`, "\n"), `\n`, "\n")
	if normalized != trimmed {
		candidates = append(candidates, []byte(normalized))
	}

	var block *pem.Block
	for _, candidate := range candidates {
		if decoded, _ := pem.Decode(candidate); decoded != nil {
			block = decoded
			break
		}
	}
	if block == nil {
		compact := strings.Map(func(r rune) rune {
			switch r {
			case ' ', '\t', '\r', '\n':
				return -1
			default:
				return r
			}
		}, trimmed)
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding} {
			decodedBytes, err := enc.DecodeString(compact)
			if err != nil {
				continue
			}
			decodedStr := strings.ReplaceAll(strings.ReplaceAll(string(decodedBytes), `\r\n`, "\n"), `\n`, "\n")
			if decoded, _ := pem.Decode([]byte(decodedStr)); decoded != nil {
				block = decoded
				break
			}
		}
	}
	if block == nil {
		return nil, errors.New("apple private key is not valid PEM")
	}

	var ecKey *ecdsa.PrivateKey
	if parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		var ok bool
		ecKey, ok = parsed.(*ecdsa.PrivateKey)
		if !ok {
			return nil, errors.New("apple private key must be ECDSA P-256")
		}
	} else if parsedEC, ecErr := x509.ParseECPrivateKey(block.Bytes); ecErr == nil {
		ecKey = parsedEC
	} else {
		return nil, fmt.Errorf("parse apple private key (pkcs8: %w; sec1: %v)", err, ecErr)
	}

	if ecKey.Curve != elliptic.P256() {
		return nil, errors.New("apple private key must use curve P-256")
	}
	return ecKey, nil
}

// NewAppleProvider builds a Sign in with Apple Web OAuth2 provider.
func NewAppleProvider(clientID, teamID, keyID, privateKeyPEM, redirectURL string) (*AppleProvider, error) {
	clientID = strings.TrimSpace(clientID)
	teamID = strings.TrimSpace(teamID)
	keyID = strings.TrimSpace(keyID)
	redirectURL = strings.TrimSpace(redirectURL)

	var missing []string
	if clientID == "" {
		missing = append(missing, "clientID")
	}
	if teamID == "" {
		missing = append(missing, "teamID")
	}
	if keyID == "" {
		missing = append(missing, "keyID")
	}
	if strings.TrimSpace(privateKeyPEM) == "" {
		missing = append(missing, "privateKey")
	}
	if redirectURL == "" {
		missing = append(missing, "redirectURL")
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("apple oauth missing required fields: %s", strings.Join(missing, ", "))
	}

	privateKey, err := ParseApplePrivateKey(privateKeyPEM)
	if err != nil {
		return nil, err
	}

	return &AppleProvider{
		teamID:     teamID,
		keyID:      keyID,
		privateKey: privateKey,
		verifier:   NewAppleIDTokenVerifier(clientID),
		httpClient: &http.Client{Timeout: 10 * time.Second},
		baseProvider: baseProvider{
			name: "apple",
			config: &oauth2.Config{
				ClientID:    clientID,
				RedirectURL: redirectURL,
				Endpoint: oauth2.Endpoint{
					AuthURL:   AppleAuthURL,
					TokenURL:  AppleTokenURL,
					AuthStyle: oauth2.AuthStyleInParams,
				},
				Scopes: []string{"name", "email"},
			},
		},
	}, nil
}

func sha256Hex(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func appleNonce(state string) string {
	return sha256Hex("apple-oidc:" + state)
}

// clientSecret mints a short-lived (5 minute) ES256 client_secret JWT for Apple.
func (p *AppleProvider) clientSecret(now time.Time) (string, error) {
	claims := jwt.MapClaims{
		"iss": p.teamID,
		"sub": p.config.ClientID,
		"aud": AppleIssuer,
		"iat": now.Unix(),
		"exp": now.Add(appleClientSecretTTL).Unix(),
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	tok.Header["kid"] = p.keyID
	return tok.SignedString(p.privateKey)
}

// AuthCodeURL returns the Apple authorization URL using response_mode=form_post
// (required by Apple whenever name or email scopes are requested) and a
// state-bound nonce.
func (p *AppleProvider) AuthCodeURL(state string) string {
	return p.config.AuthCodeURL(
		state,
		oauth2.SetAuthURLParam("response_mode", "form_post"),
		oidc.Nonce(appleNonce(state)),
	)
}

// Exchange exchanges an authorization code for tokens using a dynamically
// signed 5-minute ES256 client_secret JWT.
func (p *AppleProvider) Exchange(ctx context.Context, code string) (*oauth2.Token, error) {
	secret, err := p.clientSecret(time.Now().UTC())
	if err != nil {
		return nil, fmt.Errorf("sign apple client_secret: %w", err)
	}
	cfg := *p.config
	cfg.ClientSecret = secret
	if ctx.Value(oauth2.HTTPClient) == nil && p.httpClient != nil {
		ctx = context.WithValue(ctx, oauth2.HTTPClient, p.httpClient)
	}
	return cfg.Exchange(ctx, code)
}

// FetchProfile always fails because Apple ID token verification requires the
// verified OAuth state to validate the nonce claim.
func (p *AppleProvider) FetchProfile(context.Context, *oauth2.Token) (*OAuthUserProfile, error) {
	return nil, errors.New("Apple login requires verified OAuth state")
}

// FetchProfileWithState verifies the Apple ID token returned during the Web
// OAuth code exchange and checks its state-bound nonce claim.
func (p *AppleProvider) FetchProfileWithState(ctx context.Context, token *oauth2.Token, state string) (*OAuthUserProfile, error) {
	if state == "" || token == nil {
		return nil, errors.New("missing Apple OIDC context")
	}
	raw, ok := token.Extra("id_token").(string)
	if !ok || strings.TrimSpace(raw) == "" {
		return nil, errors.New("Apple did not return an ID token")
	}
	return verifyAppleIDTokenClaims(ctx, p.verifier, raw, appleNonce(state), true)
}

// VerifyAppleNativeIDToken verifies an ID token obtained from native iOS
// ASAuthorizationAppleIDProvider. When rawNonce is non-empty, id_token.nonce
// must match hex(sha256(rawNonce)) in constant time.
func VerifyAppleNativeIDToken(ctx context.Context, verifier *oidc.IDTokenVerifier, rawIDToken, rawNonce string) (*OAuthUserProfile, error) {
	if verifier == nil {
		return nil, errors.New("Apple ID token verifier is not configured")
	}
	rawIDToken = strings.TrimSpace(rawIDToken)
	if rawIDToken == "" {
		return nil, errors.New("missing Apple ID token")
	}
	expectedNonce := ""
	requireNonce := false
	if rawNonce != "" {
		expectedNonce = sha256Hex(rawNonce)
		requireNonce = true
	}
	return verifyAppleIDTokenClaims(ctx, verifier, rawIDToken, expectedNonce, requireNonce)
}

// appleBool decodes Apple's email_verified / is_private_email claims, which
// Apple may encode as either a JSON boolean or a JSON string ("true"/"false").
type appleBool bool

func (b *appleBool) UnmarshalJSON(data []byte) error {
	var boolVal bool
	if err := json.Unmarshal(data, &boolVal); err == nil {
		*b = appleBool(boolVal)
		return nil
	}
	var strVal string
	if err := json.Unmarshal(data, &strVal); err == nil {
		switch strings.ToLower(strings.TrimSpace(strVal)) {
		case "true":
			*b = true
			return nil
		case "false":
			*b = false
			return nil
		}
	}
	return fmt.Errorf("invalid apple boolean claim: %s", string(data))
}

func verifyAppleIDTokenClaims(
	ctx context.Context,
	verifier *oidc.IDTokenVerifier,
	rawIDToken string,
	expectedNonce string,
	requireNonce bool,
) (*OAuthUserProfile, error) {
	id, err := verifier.Verify(ctx, rawIDToken)
	if err != nil {
		return nil, fmt.Errorf("invalid Apple ID token: %w", err)
	}
	if id.Issuer != AppleIssuer {
		return nil, errors.New("Apple ID token issuer mismatch")
	}
	if requireNonce || expectedNonce != "" {
		if subtle.ConstantTimeCompare([]byte(id.Nonce), []byte(expectedNonce)) != 1 {
			return nil, errors.New("Apple ID token nonce mismatch")
		}
	}
	if id.IssuedAt.IsZero() || id.IssuedAt.After(time.Now().Add(time.Minute)) {
		return nil, errors.New("invalid Apple ID token issue time")
	}
	var claims struct {
		Email         string    `json:"email"`
		EmailVerified appleBool `json:"email_verified"`
	}
	if err := id.Claims(&claims); err != nil {
		return nil, err
	}
	subject := strings.TrimSpace(id.Subject)
	email := strings.ToLower(strings.TrimSpace(claims.Email))
	if subject == "" || email == "" || !bool(claims.EmailVerified) {
		return nil, errors.New("Apple ID token has no verified email or subject")
	}
	return &OAuthUserProfile{
		ID:       subject,
		Email:    email,
		Verified: true,
	}, nil
}
