package api

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"

	"account/internal/auth"
	"account/internal/store"
)

const (
	defaultOIDCAuthCodeTTL = 5 * time.Minute
	defaultOIDCIDTokenTTL  = time.Hour
	defaultOIDCIssuer      = "https://accounts.svc.plus"
)

// OIDCProviderClient defines a registered confidential OIDC relying party
// (for example ZITADEL acting as an OIDC broker).
type OIDCProviderClient struct {
	ClientID     string   `json:"client_id"`
	ClientSecret string   `json:"client_secret"`
	RedirectURIs []string `json:"redirect_uris"`
}

// OIDCProviderConfig configures the built-in OIDC Provider endpoints on
// accounts.svc.plus (/.well-known/openid-configuration, /oauth/authorize,
// /oauth/token, /oauth/userinfo).
type OIDCProviderConfig struct {
	Issuer         string
	LoginURL       string
	Clients        []OIDCProviderClient
	AllowedEmails  []string
	AllowedDomains []string
	AllowedRoles   []string
	CodeTTL        time.Duration
	IDTokenTTL     time.Duration
}

type oidcAuthCode struct {
	UserID              string
	ClientID            string
	RedirectURI         string
	Scope               string
	Nonce               string
	CodeChallenge       string
	CodeChallengeMethod string
	AuthTime            time.Time
	ExpiresAt           time.Time
}

type oidcProviderState struct {
	issuer         string
	loginURL       string
	clients        map[string]OIDCProviderClient
	allowedEmails  map[string]struct{}
	allowedDomains map[string]struct{}
	allowedRoles   map[string]struct{}
	codeTTL        time.Duration
	idTokenTTL     time.Duration

	mu    sync.Mutex
	codes map[string]oidcAuthCode
}

// WithOIDCProviderConfig configures the built-in OIDC Provider endpoints.
func WithOIDCProviderConfig(cfg OIDCProviderConfig) Option {
	return func(h *handler) {
		h.oidcProviderConfigured = true
		h.oidcProvider = newOIDCProviderState(cfg)
	}
}

func newOIDCProviderState(cfg OIDCProviderConfig) *oidcProviderState {
	clients := make(map[string]OIDCProviderClient, len(cfg.Clients))
	for _, raw := range cfg.Clients {
		id := strings.TrimSpace(raw.ClientID)
		secret := strings.TrimSpace(raw.ClientSecret)
		if id == "" || secret == "" {
			continue
		}
		uris := make([]string, 0, len(raw.RedirectURIs))
		seen := make(map[string]struct{}, len(raw.RedirectURIs))
		for _, u := range raw.RedirectURIs {
			trimmed := strings.TrimSpace(u)
			if trimmed == "" {
				continue
			}
			if _, dup := seen[trimmed]; dup {
				continue
			}
			seen[trimmed] = struct{}{}
			uris = append(uris, trimmed)
		}
		if len(uris) == 0 {
			continue
		}
		clients[id] = OIDCProviderClient{
			ClientID:     id,
			ClientSecret: secret,
			RedirectURIs: uris,
		}
	}

	allowedEmails := normalizeStringSet(cfg.AllowedEmails, false)
	allowedDomains := normalizeStringSet(cfg.AllowedDomains, true)
	if len(allowedEmails) == 0 && len(allowedDomains) == 0 {
		// Default Phase-1 grayscale allowlist (fail-closed for external users).
		allowedEmails["admin@svc.plus"] = struct{}{}
		allowedDomains["svc.plus"] = struct{}{}
	}

	allowedRoles := normalizeStringSet(cfg.AllowedRoles, false)
	if len(allowedRoles) == 0 {
		for _, role := range []string{
			store.RoleRoot,
			store.RoleAdmin,
			store.RoleOperator,
			"superadmin",
			"internal",
		} {
			allowedRoles[role] = struct{}{}
		}
	}

	codeTTL := cfg.CodeTTL
	if codeTTL <= 0 {
		codeTTL = defaultOIDCAuthCodeTTL
	}
	idTokenTTL := cfg.IDTokenTTL
	if idTokenTTL <= 0 {
		idTokenTTL = defaultOIDCIDTokenTTL
	}

	return &oidcProviderState{
		issuer:         strings.TrimRight(strings.TrimSpace(cfg.Issuer), "/"),
		loginURL:       strings.TrimSpace(cfg.LoginURL),
		clients:        clients,
		allowedEmails:  allowedEmails,
		allowedDomains: allowedDomains,
		allowedRoles:   allowedRoles,
		codeTTL:        codeTTL,
		idTokenTTL:     idTokenTTL,
		codes:          make(map[string]oidcAuthCode),
	}
}

func normalizeStringSet(items []string, stripLeadingAt bool) map[string]struct{} {
	out := make(map[string]struct{}, len(items))
	for _, item := range items {
		v := strings.ToLower(strings.TrimSpace(item))
		if stripLeadingAt {
			v = strings.TrimPrefix(v, "@")
		}
		if v != "" {
			out[v] = struct{}{}
		}
	}
	return out
}

func splitCSVEnv(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func (h *handler) initOIDCProviderFromEnv() {
	if h.oidcProviderConfigured {
		if h.oidcProvider == nil {
			h.oidcProvider = newOIDCProviderState(OIDCProviderConfig{})
		}
		return
	}

	cfg := OIDCProviderConfig{
		Issuer:         strings.TrimSpace(os.Getenv("OIDC_PROVIDER_ISSUER")),
		LoginURL:       strings.TrimSpace(os.Getenv("OIDC_PROVIDER_LOGIN_URL")),
		AllowedEmails:  splitCSVEnv(os.Getenv("OIDC_PROVIDER_ALLOWED_EMAILS")),
		AllowedDomains: splitCSVEnv(os.Getenv("OIDC_PROVIDER_ALLOWED_DOMAINS")),
	}

	if rawClients := strings.TrimSpace(os.Getenv("OIDC_PROVIDER_CLIENTS_JSON")); rawClients != "" {
		var parsed []OIDCProviderClient
		if err := json.Unmarshal([]byte(rawClients), &parsed); err != nil {
			slog.Warn("invalid OIDC_PROVIDER_CLIENTS_JSON; OIDC provider will fail closed", "err", err)
		} else {
			cfg.Clients = append(cfg.Clients, parsed...)
		}
	}

	singleClientID := strings.TrimSpace(os.Getenv("OIDC_PROVIDER_CLIENT_ID"))
	singleClientSecret := strings.TrimSpace(os.Getenv("OIDC_PROVIDER_CLIENT_SECRET"))
	singleRedirectURIs := splitCSVEnv(os.Getenv("OIDC_PROVIDER_REDIRECT_URIS"))
	if singleClientID != "" || singleClientSecret != "" || len(singleRedirectURIs) > 0 {
		if singleClientID != "" && singleClientSecret != "" && len(singleRedirectURIs) > 0 {
			cfg.Clients = append(cfg.Clients, OIDCProviderClient{
				ClientID:     singleClientID,
				ClientSecret: singleClientSecret,
				RedirectURIs: singleRedirectURIs,
			})
		} else {
			slog.Warn("incomplete OIDC_PROVIDER_CLIENT_ID/SECRET/REDIRECT_URIS; ignoring single-client entry")
		}
	}

	h.oidcProvider = newOIDCProviderState(cfg)
}

func (h *handler) oidcIssuer(c *gin.Context) string {
	if h.oidcProvider != nil && h.oidcProvider.issuer != "" {
		return h.oidcProvider.issuer
	}
	if pub := strings.TrimRight(strings.TrimSpace(h.publicURL), "/"); pub != "" {
		return pub
	}
	if c != nil && c.Request != nil && strings.TrimSpace(c.Request.Host) != "" {
		scheme := "https"
		if proto := strings.TrimSpace(c.GetHeader("X-Forwarded-Proto")); proto != "" {
			if idx := strings.Index(proto, ","); idx > 0 {
				proto = proto[:idx]
			}
			scheme = strings.ToLower(strings.TrimSpace(proto))
		} else if c.Request.TLS == nil {
			scheme = "http"
		}
		return scheme + "://" + strings.TrimSpace(c.Request.Host)
	}
	return defaultOIDCIssuer
}

func (h *handler) oidcLoginURL(c *gin.Context) string {
	if h.oidcProvider != nil && h.oidcProvider.loginURL != "" {
		return h.oidcProvider.loginURL
	}
	if frontend := strings.TrimRight(strings.TrimSpace(h.oauthFrontendURL), "/"); frontend != "" {
		return frontend + "/login"
	}
	return h.oidcIssuer(c) + "/login"
}

func (s *oidcProviderState) hasClients() bool {
	return s != nil && len(s.clients) > 0
}

func (s *oidcProviderState) lookupClient(clientID string) (OIDCProviderClient, bool) {
	if s == nil {
		return OIDCProviderClient{}, false
	}
	client, ok := s.clients[strings.TrimSpace(clientID)]
	return client, ok
}

func (c OIDCProviderClient) allowsRedirectURI(redirectURI string) bool {
	if redirectURI == "" {
		return false
	}
	for _, allowed := range c.RedirectURIs {
		if allowed == redirectURI {
			return true
		}
	}
	return false
}

func (s *oidcProviderState) isGrayscaleAllowed(user *store.User) bool {
	if s == nil || user == nil {
		return false
	}
	if !user.Active || user.ArchivedAt != nil || !user.EmailVerified {
		return false
	}
	role := strings.ToLower(strings.TrimSpace(user.Role))
	if _, ok := s.allowedRoles[role]; ok {
		return true
	}
	email := strings.ToLower(strings.TrimSpace(user.Email))
	if email == "" {
		return false
	}
	if _, ok := s.allowedEmails[email]; ok {
		return true
	}
	if at := strings.LastIndex(email, "@"); at > 0 && at < len(email)-1 {
		domain := email[at+1:]
		if _, ok := s.allowedDomains[domain]; ok {
			return true
		}
	}
	return false
}

func (s *oidcProviderState) issueCode(rec oidcAuthCode) (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	code := base64.RawURLEncoding.EncodeToString(buf)
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, existing := range s.codes {
		if now.After(existing.ExpiresAt) {
			delete(s.codes, k)
		}
	}
	s.codes[code] = rec
	return code, nil
}

func (s *oidcProviderState) consumeCode(code string, now time.Time) (oidcAuthCode, bool) {
	if s == nil || code == "" {
		return oidcAuthCode{}, false
	}
	s.mu.Lock()
	rec, ok := s.codes[code]
	if ok {
		delete(s.codes, code)
	}
	s.mu.Unlock()
	if !ok || now.After(rec.ExpiresAt) {
		return oidcAuthCode{}, false
	}
	return rec, true
}

func (h *handler) oidcDiscovery(c *gin.Context) {
	issuer := h.oidcIssuer(c)
	signingAlgs := []string{"HS256"}
	if h.tokenService != nil && h.tokenService.HasAsymmetricSigningKey() {
		signingAlgs = []string{"EdDSA"}
	}

	c.Header("Cache-Control", "public, max-age=300")
	c.JSON(http.StatusOK, gin.H{
		"issuer":                                issuer,
		"authorization_endpoint":                issuer + "/oauth/authorize",
		"token_endpoint":                        issuer + "/oauth/token",
		"userinfo_endpoint":                     issuer + "/oauth/userinfo",
		"jwks_uri":                              issuer + "/.well-known/jwks.json",
		"response_types_supported":              []string{"code"},
		"grant_types_supported":                 []string{"authorization_code"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": signingAlgs,
		"scopes_supported":                      []string{"openid", "profile", "email"},
		"token_endpoint_auth_methods_supported": []string{"client_secret_basic", "client_secret_post"},
		"claims_supported": []string{
			"sub",
			"iss",
			"aud",
			"exp",
			"iat",
			"auth_time",
			"nonce",
			"email",
			"email_verified",
			"name",
			"preferred_username",
			"roles",
		},
		"code_challenge_methods_supported": []string{"S256"},
	})
}

func (h *handler) oidcAuthorize(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	c.Header("Pragma", "no-cache")

	if !h.oidcProvider.hasClients() {
		c.JSON(http.StatusServiceUnavailable, gin.H{
			"error":             "oidc_provider_not_configured",
			"error_description": "OIDC provider has no registered clients",
		})
		return
	}

	clientID := strings.TrimSpace(c.Query("client_id"))
	redirectURI := strings.TrimSpace(c.Query("redirect_uri"))
	responseType := strings.TrimSpace(c.Query("response_type"))
	scope := strings.TrimSpace(c.Query("scope"))
	state := c.Query("state")
	nonce := c.Query("nonce")
	codeChallenge := strings.TrimSpace(c.Query("code_challenge"))
	codeChallengeMethod := strings.TrimSpace(c.Query("code_challenge_method"))

	client, ok := h.oidcProvider.lookupClient(clientID)
	if !ok {
		c.JSON(http.StatusBadRequest, gin.H{
			"error":             "invalid_request",
			"error_description": "unknown client_id",
		})
		return
	}
	if !client.allowsRedirectURI(redirectURI) {
		c.JSON(http.StatusBadRequest, gin.H{
			"error":             "invalid_request",
			"error_description": "invalid redirect_uri",
		})
		return
	}

	if responseType != "code" {
		redirectOIDCError(c, redirectURI, "unsupported_response_type", "only response_type=code is supported", state)
		return
	}
	if !scopeContains(scope, "openid") {
		redirectOIDCError(c, redirectURI, "invalid_scope", "scope must include openid", state)
		return
	}
	if codeChallenge != "" || codeChallengeMethod != "" {
		if codeChallenge == "" || codeChallengeMethod != "S256" {
			redirectOIDCError(c, redirectURI, "invalid_request", "PKCE requires code_challenge with code_challenge_method=S256", state)
			return
		}
	}

	user := h.extractAuthenticatedOIDCUser(c)
	if user == nil {
		currentURL := h.oidcIssuer(c) + "/oauth/authorize"
		if rawQuery := c.Request.URL.RawQuery; rawQuery != "" {
			currentURL += "?" + rawQuery
		}
		loginRedirect := appendQueryParam(h.oidcLoginURL(c), "redirect", currentURL)
		c.Redirect(http.StatusFound, loginRedirect)
		return
	}

	if !h.oidcProvider.isGrayscaleAllowed(user) {
		redirectOIDCError(c, redirectURI, "access_denied", "account is not enabled for OIDC federation", state)
		return
	}

	now := time.Now()
	code, err := h.oidcProvider.issueCode(oidcAuthCode{
		UserID:              user.ID,
		ClientID:            client.ClientID,
		RedirectURI:         redirectURI,
		Scope:               scope,
		Nonce:               nonce,
		CodeChallenge:       codeChallenge,
		CodeChallengeMethod: codeChallengeMethod,
		AuthTime:            now,
		ExpiresAt:           now.Add(h.oidcProvider.codeTTL),
	})
	if err != nil {
		redirectOIDCError(c, redirectURI, "server_error", "failed to issue authorization code", state)
		return
	}

	params := url.Values{}
	params.Set("code", code)
	if state != "" {
		params.Set("state", state)
	}
	c.Redirect(http.StatusFound, appendQueryValues(redirectURI, params))
}

func (h *handler) oidcToken(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	c.Header("Pragma", "no-cache")

	if !h.oidcProvider.hasClients() {
		c.JSON(http.StatusServiceUnavailable, gin.H{
			"error":             "oidc_provider_not_configured",
			"error_description": "OIDC provider has no registered clients",
		})
		return
	}

	if err := c.Request.ParseForm(); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"error":             "invalid_request",
			"error_description": "invalid form body",
		})
		return
	}

	client, usedBasic, ok := h.authenticateOIDCClient(c)
	if !ok {
		if usedBasic {
			c.Header("WWW-Authenticate", `Basic realm="accounts-oidc"`)
		}
		c.JSON(http.StatusUnauthorized, gin.H{
			"error":             "invalid_client",
			"error_description": "client authentication failed",
		})
		return
	}

	grantType := strings.TrimSpace(c.PostForm("grant_type"))
	if grantType != "authorization_code" {
		c.JSON(http.StatusBadRequest, gin.H{
			"error":             "unsupported_grant_type",
			"error_description": "only authorization_code is supported",
		})
		return
	}

	code := strings.TrimSpace(c.PostForm("code"))
	if code == "" {
		c.JSON(http.StatusBadRequest, gin.H{
			"error":             "invalid_request",
			"error_description": "missing code",
		})
		return
	}

	now := time.Now()
	rec, ok := h.oidcProvider.consumeCode(code, now)
	if !ok {
		c.JSON(http.StatusBadRequest, gin.H{
			"error":             "invalid_grant",
			"error_description": "authorization code is invalid or expired",
		})
		return
	}

	if rec.ClientID != client.ClientID {
		c.JSON(http.StatusBadRequest, gin.H{
			"error":             "invalid_grant",
			"error_description": "authorization code does not belong to client",
		})
		return
	}

	redirectURI := strings.TrimSpace(c.PostForm("redirect_uri"))
	if redirectURI != rec.RedirectURI {
		c.JSON(http.StatusBadRequest, gin.H{
			"error":             "invalid_grant",
			"error_description": "redirect_uri mismatch",
		})
		return
	}

	if rec.CodeChallenge != "" {
		verifier := c.PostForm("code_verifier")
		if !verifyPKCES256(verifier, rec.CodeChallenge) {
			c.JSON(http.StatusBadRequest, gin.H{
				"error":             "invalid_grant",
				"error_description": "PKCE code_verifier verification failed",
			})
			return
		}
	}

	if h.store == nil || h.tokenService == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{
			"error":             "server_error",
			"error_description": "token service unavailable",
		})
		return
	}

	user, err := h.store.GetUserByID(c.Request.Context(), rec.UserID)
	if err != nil || user == nil || !h.oidcProvider.isGrayscaleAllowed(user) {
		c.JSON(http.StatusBadRequest, gin.H{
			"error":             "invalid_grant",
			"error_description": "user is inactive or not permitted",
		})
		return
	}

	roles := oidcUserRoles(user)
	pair, err := h.tokenService.GenerateTokenPair(user.ID, user.Email, roles)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"error":             "server_error",
			"error_description": "failed to mint access token",
		})
		return
	}

	idTokenTTL := h.oidcProvider.idTokenTTL
	if idTokenTTL <= 0 {
		idTokenTTL = defaultOIDCIDTokenTTL
	}
	idClaims := auth.OIDCIDTokenClaims{
		Nonce:             rec.Nonce,
		AuthTime:          rec.AuthTime.Unix(),
		Email:             user.Email,
		EmailVerified:     user.EmailVerified,
		Name:              oidcUserDisplayName(user),
		PreferredUsername: oidcPreferredUsername(user),
		Roles:             roles,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    h.oidcIssuer(c),
			Subject:   user.ID,
			Audience:  jwt.ClaimStrings{client.ClientID},
			ExpiresAt: jwt.NewNumericDate(now.Add(idTokenTTL)),
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now),
		},
	}

	idToken, err := h.tokenService.SignOIDCIDToken(idClaims)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"error":             "server_error",
			"error_description": "failed to sign id_token",
		})
		return
	}

	expiresIn := pair.ExpiresIn
	if expiresIn <= 0 {
		expiresIn = int64(idTokenTTL.Seconds())
	}

	c.JSON(http.StatusOK, gin.H{
		"access_token": pair.AccessToken,
		"token_type":   "Bearer",
		"expires_in":   expiresIn,
		"id_token":     idToken,
		"scope":        rec.Scope,
	})
}

func (h *handler) oidcUserInfo(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	c.Header("Pragma", "no-cache")

	token, ok := extractBearerToken(c.GetHeader("Authorization"))
	if !ok || token == "" {
		c.Header("WWW-Authenticate", `Bearer error="invalid_token"`)
		c.JSON(http.StatusUnauthorized, gin.H{
			"error":             "invalid_token",
			"error_description": "missing bearer token",
		})
		return
	}

	if h.tokenService == nil || h.store == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{
			"error":             "server_error",
			"error_description": "token service unavailable",
		})
		return
	}

	claims, err := h.tokenService.ValidateAccessToken(token)
	if err != nil || claims == nil || strings.TrimSpace(claims.UserID) == "" {
		c.Header("WWW-Authenticate", `Bearer error="invalid_token"`)
		c.JSON(http.StatusUnauthorized, gin.H{
			"error":             "invalid_token",
			"error_description": "invalid or expired access token",
		})
		return
	}

	user, err := h.store.GetUserByID(c.Request.Context(), claims.UserID)
	if err != nil || user == nil || !user.Active || user.ArchivedAt != nil {
		c.Header("WWW-Authenticate", `Bearer error="invalid_token"`)
		c.JSON(http.StatusUnauthorized, gin.H{
			"error":             "invalid_token",
			"error_description": "user not found or inactive",
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"sub":                user.ID,
		"email":              user.Email,
		"email_verified":     user.EmailVerified,
		"name":               oidcUserDisplayName(user),
		"preferred_username": oidcPreferredUsername(user),
		"roles":              oidcUserRoles(user),
	})
}

func (h *handler) extractAuthenticatedOIDCUser(c *gin.Context) *store.User {
	if h.store == nil {
		return nil
	}

	var token string
	if bearer, ok := extractBearerToken(c.GetHeader("Authorization")); ok && bearer != "" {
		token = bearer
	} else if cookie, err := c.Cookie(sessionCookieName); err == nil && strings.TrimSpace(cookie) != "" {
		token = strings.TrimSpace(cookie)
	}
	if token == "" {
		return nil
	}

	if h.tokenService != nil {
		if claims, err := h.tokenService.ValidateAccessToken(token); err == nil && claims != nil && claims.UserID != "" {
			if user, err := h.store.GetUserByID(c.Request.Context(), claims.UserID); err == nil && user != nil {
				return user
			}
		}
	}

	if userID, expiresAt, err := h.store.GetSession(c.Request.Context(), token); err == nil && time.Now().Before(expiresAt) {
		if user, err := h.store.GetUserByID(c.Request.Context(), userID); err == nil && user != nil {
			return user
		}
	}

	return nil
}

func (h *handler) authenticateOIDCClient(c *gin.Context) (OIDCProviderClient, bool, bool) {
	authHeader := strings.TrimSpace(c.GetHeader("Authorization"))
	usedBasic := len(authHeader) >= 6 && strings.EqualFold(authHeader[:6], "Basic ")

	var clientID, clientSecret string
	if usedBasic {
		rawID, rawSecret, ok := c.Request.BasicAuth()
		if !ok {
			return OIDCProviderClient{}, true, false
		}
		unescapedID, err := url.QueryUnescape(rawID)
		if err != nil {
			return OIDCProviderClient{}, true, false
		}
		unescapedSecret, err := url.QueryUnescape(rawSecret)
		if err != nil {
			return OIDCProviderClient{}, true, false
		}
		// RFC 6749 §2.3: reject conflicting or duplicate client authentication.
		if formID := c.PostForm("client_id"); formID != "" && formID != unescapedID {
			return OIDCProviderClient{}, true, false
		}
		if c.PostForm("client_secret") != "" {
			return OIDCProviderClient{}, true, false
		}
		clientID = unescapedID
		clientSecret = unescapedSecret
	} else {
		clientID = c.PostForm("client_id")
		clientSecret = c.PostForm("client_secret")
	}

	client, ok := h.oidcProvider.lookupClient(clientID)
	if !ok || client.ClientSecret == "" || clientSecret == "" {
		return OIDCProviderClient{}, usedBasic, false
	}
	if subtle.ConstantTimeCompare([]byte(clientSecret), []byte(client.ClientSecret)) != 1 {
		return OIDCProviderClient{}, usedBasic, false
	}
	return client, usedBasic, true
}

func extractBearerToken(header string) (string, bool) {
	trimmed := strings.TrimSpace(header)
	if len(trimmed) < 7 || !strings.EqualFold(trimmed[:7], "Bearer ") {
		return "", false
	}
	token := strings.TrimSpace(trimmed[7:])
	return token, token != ""
}

func scopeContains(scope, target string) bool {
	for _, field := range strings.Fields(scope) {
		if field == target {
			return true
		}
	}
	return false
}

func verifyPKCES256(verifier, expectedChallenge string) bool {
	if verifier == "" || expectedChallenge == "" {
		return false
	}
	sum := sha256.Sum256([]byte(verifier))
	computed := base64.RawURLEncoding.EncodeToString(sum[:])
	return subtle.ConstantTimeCompare([]byte(computed), []byte(expectedChallenge)) == 1
}

func oidcUserRoles(user *store.User) []string {
	if user == nil {
		return nil
	}
	role := strings.TrimSpace(user.Role)
	if role == "" {
		return []string{"user"}
	}
	return []string{role}
}

func oidcUserDisplayName(user *store.User) string {
	if user == nil {
		return ""
	}
	if name := strings.TrimSpace(user.Name); name != "" {
		return name
	}
	return strings.TrimSpace(user.Email)
}

func oidcPreferredUsername(user *store.User) string {
	if user == nil {
		return ""
	}
	if email := strings.TrimSpace(user.Email); email != "" {
		return email
	}
	return strings.TrimSpace(user.Name)
}

func redirectOIDCError(c *gin.Context, redirectURI, code, description, state string) {
	params := url.Values{}
	params.Set("error", code)
	if description != "" {
		params.Set("error_description", description)
	}
	if state != "" {
		params.Set("state", state)
	}
	c.Redirect(http.StatusFound, appendQueryValues(redirectURI, params))
}

func appendQueryParam(rawURL, key, val string) string {
	params := url.Values{}
	params.Set(key, val)
	return appendQueryValues(rawURL, params)
}

func appendQueryValues(rawURL string, extra url.Values) string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		sep := "?"
		if strings.Contains(rawURL, "?") {
			sep = "&"
		}
		return rawURL + sep + extra.Encode()
	}
	q := parsed.Query()
	for k, vals := range extra {
		for _, v := range vals {
			q.Set(k, v)
		}
	}
	parsed.RawQuery = q.Encode()
	return parsed.String()
}
