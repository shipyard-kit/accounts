package api

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"account/internal/auth"
	"account/internal/store"
	"golang.org/x/oauth2"
)

const (
	oauthStateCookie      = "xc_oauth_state"
	oauthStateTTL         = 10 * time.Minute
	oauthEnrollmentTTL    = 15 * time.Minute
	oauthEmailCodeTTL     = 5 * time.Minute
	oauthEmailResend      = time.Minute
	oauthEmailMaxAttempts = 5

	mobileOAuthClientXConnect       = "xconnect"
	mobileOAuthClientXWorkmate      = "xworkmate-mobile"
	mobileOAuthRedirectModeScheme   = "scheme"
	mobileOAuthRedirectModeUnivLink = "universal_link"
	xconnectMobileCallbackScheme    = "plus.svc.xconnect.auth://oauth/callback"
	xworkmateMobileCallbackScheme   = "plus.svc.xworkmate.auth://oauth/callback"
	xworkmateMobileUniversalLink    = "https://accounts.svc.plus/app/xworkmate/oauth/callback"
)

type oauthIntent struct {
	MobileState  string
	BrowserHash  string
	Provider     string
	Frontend     string
	ReturnTo     string
	Referral     string
	LoopbackPort int    `json:",omitempty"`
	LinkUserID   string `json:",omitempty"`
	ClientID     string `json:",omitempty"`
	RedirectMode string `json:",omitempty"`
}

func resolveMobileOAuthClient(clientID, redirectMode string) (resolvedClient, resolvedMode, callbackBase string, ok bool) {
	id := strings.TrimSpace(clientID)
	mode := strings.TrimSpace(redirectMode)
	if id == "" {
		id = mobileOAuthClientXConnect
	}
	switch id {
	case mobileOAuthClientXConnect:
		if mode == "" || mode == mobileOAuthRedirectModeScheme {
			return id, mobileOAuthRedirectModeScheme, xconnectMobileCallbackScheme, true
		}
		return "", "", "", false
	case mobileOAuthClientXWorkmate:
		switch mode {
		case "", mobileOAuthRedirectModeUnivLink:
			return id, mobileOAuthRedirectModeUnivLink, xworkmateMobileUniversalLink, true
		case mobileOAuthRedirectModeScheme:
			return id, mobileOAuthRedirectModeScheme, xworkmateMobileCallbackScheme, true
		default:
			return "", "", "", false
		}
	default:
		return "", "", "", false
	}
}

type oauthEnrollment struct {
	Intent         oauthIntent
	ExternalID     string
	Email          string
	Name           string
	CodeDigest     string
	SentAt         time.Time
	FailedAttempts int
	Claimed        bool
}

func validOAuthToken(value string) bool {
	if len(value) != 64 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func oauthRecordKey(kind, token string) string {
	sum := sha256.Sum256([]byte(token))
	return "oauth:" + kind + ":" + hex.EncodeToString(sum[:])
}

const allowedCrossOriginOAuthReturnHost = "xworkmate-remote-desktop.svc.plus"

func hasWhitespaceOrControl(value string) bool {
	return strings.IndexFunc(value, func(r rune) bool {
		return unicode.IsSpace(r) || r < 0x20 || r == 0x7f
	}) >= 0
}

func oauthReturnPath(value string) string {
	if len(value) > 1024 || strings.ContainsRune(value, '\\') || hasWhitespaceOrControl(value) {
		return ""
	}
	if strings.HasPrefix(value, "/") {
		if strings.HasPrefix(value, "//") {
			return ""
		}
		parsed, err := url.Parse(value)
		if err != nil || parsed.Host != "" || parsed.IsAbs() || strings.HasPrefix(parsed.Path, "//") || strings.ContainsRune(parsed.Path, '\\') {
			return ""
		}
		return value
	}
	parsed, err := url.Parse(value)
	if err != nil || !strings.EqualFold(parsed.Scheme, "https") || !strings.EqualFold(parsed.Host, allowedCrossOriginOAuthReturnHost) ||
		parsed.User != nil || parsed.Opaque != "" || strings.HasPrefix(parsed.Path, "//") || strings.ContainsRune(parsed.Path, '\\') {
		return ""
	}
	parsed.Scheme = "https"
	parsed.Host = allowedCrossOriginOAuthReturnHost
	return parsed.String()
}

func (h *handler) newOAuthRecord(ctx context.Context, kind string, value any, ttl time.Duration, browserHash string) (string, error) {
	payload, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	token, err := h.newRandomToken()
	if err != nil {
		return "", err
	}
	expires := time.Now().Add(ttl)
	err = h.store.CreateOAuthExchangeCode(ctx, oauthRecordKey(kind, token+browserHash), string(payload), expires, expires)
	return token, err
}

func oauthBrowserHash(c *gin.Context) string {
	browserKey := c.GetHeader("X-OAuth-Browser-Key")
	if !validOAuthToken(browserKey) {
		return ""
	}
	sum := sha256.Sum256([]byte(browserKey))
	return hex.EncodeToString(sum[:])
}

func (h *handler) validateOAuthFrontend(origin string) string {
	if store.SharedTenantDomain() == "svc.plus" {
		// These production Portal hosts share the Accounts backend; keep this
		// allowlist scoped to OAuth and never accept sibling domains by suffix.
		switch origin {
		case "https://xconnect.svc.plus", "https://xworktech.com", "https://console.svc.plus", "https://xworkmate.svc.plus":
			return origin
		}
	}
	return h.validateFrontendURL(origin)
}

func (h *handler) initAppleOAuthFromEnv() {
	// Read here rather than in cmd/accountsvc so the native schema source
	// manifest (which hashes cmd/accountsvc/main.go) stays untouched.
	if h.appleNativeVerifier == nil {
		iosBundleID := strings.TrimSpace(os.Getenv("APPLE_OAUTH_IOS_BUNDLE_ID"))
		if iosBundleID == "" {
			iosBundleID = auth.DefaultAppleIOSBundleID
		}
		h.appleNativeVerifier = auth.NewAppleIDTokenVerifier(iosBundleID)
	}

	if h.oauthProviders != nil {
		if _, exists := h.oauthProviders["apple"]; exists {
			return
		}
	}

	clientID := strings.TrimSpace(os.Getenv("APPLE_OAUTH_CLIENT_ID"))
	teamID := strings.TrimSpace(os.Getenv("APPLE_OAUTH_TEAM_ID"))
	keyID := strings.TrimSpace(os.Getenv("APPLE_OAUTH_KEY_ID"))
	privateKey := strings.TrimSpace(os.Getenv("APPLE_OAUTH_PRIVATE_KEY"))
	privateKeyFile := strings.TrimSpace(os.Getenv("APPLE_OAUTH_PRIVATE_KEY_FILE"))
	redirectURL := strings.TrimSpace(os.Getenv("OAUTH_APPLE_REDIRECT_URL"))

	if privateKey == "" && privateKeyFile != "" {
		raw, err := os.ReadFile(privateKeyFile)
		if err != nil {
			slog.Warn("apple oauth disabled: failed to read private key file", "err", err)
			return
		}
		privateKey = strings.TrimSpace(string(raw))
	}

	var missing []string
	if clientID == "" {
		missing = append(missing, "APPLE_OAUTH_CLIENT_ID")
	}
	if teamID == "" {
		missing = append(missing, "APPLE_OAUTH_TEAM_ID")
	}
	if keyID == "" {
		missing = append(missing, "APPLE_OAUTH_KEY_ID")
	}
	if privateKey == "" {
		missing = append(missing, "APPLE_OAUTH_PRIVATE_KEY")
	}
	if redirectURL == "" {
		missing = append(missing, "OAUTH_APPLE_REDIRECT_URL")
	}
	if len(missing) > 0 {
		if len(missing) < 5 || h.oauthProviders != nil {
			slog.Warn("apple web oauth not configured; skipping provider registration", "missing", missing)
		}
		return
	}

	provider, err := auth.NewAppleProvider(clientID, teamID, keyID, privateKey, redirectURL)
	if err != nil {
		slog.Warn("apple oauth disabled due to invalid configuration", "err", err)
		return
	}
	providers := make(map[string]auth.OAuthProvider, len(h.oauthProviders)+1)
	for k, v := range h.oauthProviders {
		providers[k] = v
	}
	providers["apple"] = provider
	h.oauthProviders = providers
}

func oauthParam(c *gin.Context, key string) string {
	if c.Request.Method == http.MethodPost {
		return c.PostForm(key)
	}
	return c.Query(key)
}

func setOAuthStateCookie(c *gin.Context, intent oauthIntent, state string, maxAge int) {
	secure := intent.MobileState != "" || strings.HasPrefix(intent.Frontend, "https://")
	if intent.Provider == "apple" && secure {
		c.SetSameSite(http.SameSiteNoneMode)
	} else {
		c.SetSameSite(http.SameSiteLaxMode)
	}
	c.SetCookie(oauthStateCookie, state, maxAge, "/api/auth/oauth", "", secure, true)
}

func parseAppleUserName(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	var payload struct {
		Name struct {
			FirstName string `json:"firstName"`
			LastName  string `json:"lastName"`
		} `json:"name"`
	}
	if err := json.Unmarshal([]byte(raw), &payload); err != nil {
		return ""
	}
	var parts []string
	if first := strings.TrimSpace(payload.Name.FirstName); first != "" {
		parts = append(parts, first)
	}
	if last := strings.TrimSpace(payload.Name.LastName); last != "" {
		parts = append(parts, last)
	}
	return strings.Join(parts, " ")
}

// mobileOAuthLogin uses a fixed return scheme, or an optional RFC 8252
// loopback redirect on 127.0.0.1:<redirect_port>/oauth/callback for desktop.
// The browser never receives the verifier. Exchange reuses X-OAuth-Browser-Key
// (64 lowercase hex chars).
func (h *handler) mobileOAuthLogin(c *gin.Context) {
	provider := c.Param("provider")
	if (provider != "github" && provider != "google" && provider != "apple") || h.oauthProviders[provider] == nil {
		respondError(c, http.StatusNotFound, "provider_not_found", "oauth provider not found")
		return
	}
	c.Header("Cache-Control", "no-store")
	c.Header("Referrer-Policy", "no-referrer")
	if c.Query("availability") == "1" {
		resp := gin.H{
			"mobileOAuth": "S256",
			"loopback":    true,
			"clients":     []string{mobileOAuthClientXConnect, mobileOAuthClientXWorkmate},
		}
		if provider == "google" {
			if gp, ok := h.oauthProviders["google"].(interface{ ClientID() string }); ok && gp.ClientID() != "" {
				resp["nativeClientId"] = gp.ClientID()
			} else if cid := strings.TrimSpace(os.Getenv("GOOGLE_CLIENT_ID")); cid != "" {
				resp["nativeClientId"] = cid
			}
		}
		c.JSON(http.StatusOK, resp)
		return
	}
	rawClientID := c.Query("client_id")
	rawRedirectMode := c.Query("redirect_mode")
	clientID, redirectMode, _, clientOK := resolveMobileOAuthClient(rawClientID, rawRedirectMode)
	if !clientOK {
		if raw := strings.TrimSpace(rawClientID); raw != "" && raw != mobileOAuthClientXConnect && raw != mobileOAuthClientXWorkmate {
			respondError(c, http.StatusBadRequest, "invalid_client", "unsupported mobile OAuth client_id")
			return
		}
		respondError(c, http.StatusBadRequest, "invalid_request", "invalid redirect_mode for client_id")
		return
	}
	state := c.Query("state")
	challenge := c.Query("code_challenge")
	raw, err := base64.RawURLEncoding.Strict().DecodeString(challenge)
	if !validOAuthToken(state) || len(challenge) != 43 || err != nil || len(raw) != sha256.Size || c.Query("code_challenge_method") != "S256" {
		respondError(c, http.StatusBadRequest, "invalid_request", "invalid mobile OAuth parameters")
		return
	}
	var loopbackPort int
	if rawPort := c.Query("redirect_port"); rawPort != "" {
		port, err := strconv.Atoi(rawPort)
		if err != nil || strconv.Itoa(port) != rawPort || port < 1024 || port > 65535 {
			respondError(c, http.StatusBadRequest, "invalid_request", "invalid redirect_port")
			return
		}
		loopbackPort = port
	}
	h.startOAuth(c, oauthIntent{
		Provider:     provider,
		MobileState:  state,
		BrowserHash:  hex.EncodeToString(raw),
		LoopbackPort: loopbackPort,
		ClientID:     clientID,
		RedirectMode: redirectMode,
	})
}

func (h *handler) oauthLogin(c *gin.Context) {
	providerName := c.Param("provider")
	_, ok := h.oauthProviders[providerName]
	if !ok {
		respondError(c, http.StatusNotFound, "provider_not_found", "oauth provider not found")
		return
	}
	frontend := h.resolveFrontendURL(c)
	if requested := c.Query("frontend_url"); requested != "" {
		frontend = h.validateOAuthFrontend(requested)
	}
	if frontend == "" {
		respondError(c, http.StatusBadRequest, "invalid_frontend", "OAuth return origin is unavailable")
		return
	}
	referral := strings.ToUpper(strings.TrimSpace(c.Query("ref")))
	if !validReferralCodeFormat(referral) {
		referral = ""
	}
	intent := oauthIntent{BrowserHash: oauthBrowserHash(c), Provider: providerName, Frontend: frontend, ReturnTo: oauthReturnPath(c.Query("return_to")), Referral: referral}
	if c.Query("mode") == "link" {
		user, ok := h.requireAuthenticatedUser(c)
		if !ok {
			return
		}
		if !user.EmailVerified {
			respondError(c, http.StatusForbidden, "email_not_verified", "verify your account email before linking a provider")
			return
		}
		if h.isReadOnlyAccount(user) {
			respondError(c, http.StatusForbidden, "read_only_account", "read-only accounts cannot link providers")
			return
		}
		if providerName == "zitadel" && !h.evaluateZitadelSSOGate(c, user.ID, user.Email, normalizeOFREPRole(user.Role)) {
			return
		}
		if intent.ReturnTo == "" {
			intent.ReturnTo = "/panel"
		}
		intent.LinkUserID = user.ID
		intent.Referral = ""
	}
	h.startOAuth(c, intent)
}

func (h *handler) startOAuth(c *gin.Context, intent oauthIntent) {
	providerName := intent.Provider
	provider := h.oauthProviders[providerName]
	state, err := h.newOAuthRecord(c.Request.Context(), "state", intent, oauthStateTTL, "")
	if err != nil {
		respondError(c, http.StatusServiceUnavailable, "oauth_state_unavailable", "could not start OAuth")
		return
	}
	setOAuthStateCookie(c, intent, state, int(oauthStateTTL.Seconds()))
	c.Header("Cache-Control", "no-store")
	c.Header("Referrer-Policy", "no-referrer")
	c.Redirect(http.StatusTemporaryRedirect, provider.AuthCodeURL(state))
}

func (h *handler) oauthCallback(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	c.Header("Referrer-Policy", "no-referrer")
	providerName := c.Param("provider")
	provider, ok := h.oauthProviders[providerName]
	if !ok {
		respondError(c, http.StatusNotFound, "provider_not_found", "oauth provider not found")
		return
	}
	state := oauthParam(c, "state")
	cookie, _ := c.Cookie(oauthStateCookie)
	if !validOAuthToken(state) {
		respondError(c, http.StatusBadRequest, "invalid_oauth_state", "restart OAuth to continue")
		return
	}
	ctx := c.Request.Context()
	key := oauthRecordKey("state", state)
	raw, _, found, err := h.store.ReadOAuthEnrollment(ctx, key)
	var intent oauthIntent
	if err != nil || !found || json.Unmarshal([]byte(raw), &intent) != nil || intent.Provider != providerName {
		respondError(c, http.StatusBadRequest, "invalid_oauth_state", "restart OAuth to continue")
		return
	}
	if intent.MobileState != "" {
		validPort := intent.LoopbackPort == 0 || (intent.LoopbackPort >= 1024 && intent.LoopbackPort <= 65535)
		_, _, _, validClient := resolveMobileOAuthClient(intent.ClientID, intent.RedirectMode)
		if !validOAuthToken(intent.MobileState) || intent.BrowserHash == "" || !validPort || !validClient {
			respondError(c, http.StatusBadRequest, "invalid_oauth_state", "restart OAuth to continue")
			return
		}
	} else if h.validateOAuthFrontend(intent.Frontend) == "" {
		respondError(c, http.StatusBadRequest, "invalid_oauth_state", "restart OAuth to continue")
		return
	}
	// Portal binds the exchange to its own host-only cookie, including when
	// the provider calls back on a different Accounts host.
	// Apple mobile form_post uses an ephemeral ASWebAuthenticationSession where
	// iOS/Safari ITP can strip the cookie on the cross-site POST; it remains
	// bound by single-use server state, Apple OIDC nonce, and S256 verifier.
	appleMobileITP := intent.MobileState != "" && intent.Provider == "apple" && intent.BrowserHash != ""
	if appleMobileITP {
		if cookie != "" && subtle.ConstantTimeCompare([]byte(cookie), []byte(state)) != 1 {
			respondError(c, http.StatusBadRequest, "invalid_oauth_state", "restart OAuth to continue")
			return
		}
	} else if (intent.MobileState != "" || intent.BrowserHash == "") && subtle.ConstantTimeCompare([]byte(cookie), []byte(state)) != 1 {
		respondError(c, http.StatusBadRequest, "invalid_oauth_state", "restart OAuth to continue")
		return
	}
	if _, _, consumed, err := h.store.ConsumeOAuthExchangeCode(ctx, key); err != nil || !consumed {
		respondError(c, http.StatusBadRequest, "invalid_oauth_state", "restart OAuth to continue")
		return
	}
	setOAuthStateCookie(c, intent, "", -1)
	if strings.TrimSpace(oauthParam(c, "error")) != "" {
		if intent.LinkUserID != "" {
			redirectOAuthLinkResult(c, intent, url.Values{"oauth_link_error": {"oauth_cancelled"}})
			return
		}
		redirectOAuthError(c, intent, "oauth_cancelled")
		return
	}
	code := oauthParam(c, "code")
	if code == "" {
		respondError(c, http.StatusBadRequest, "code_missing", "oauth code missing")
		return
	}
	token, err := provider.Exchange(ctx, code)
	if err != nil {
		if intent.LinkUserID != "" {
			redirectOAuthLinkResult(c, intent, url.Values{"oauth_link_error": {"oauth_exchange_failed"}})
			return
		}
		respondError(c, http.StatusBadGateway, "oauth_exchange_failed", "failed to exchange oauth code")
		return
	}
	var profile *auth.OAuthUserProfile
	if oidcProvider, ok := provider.(interface {
		FetchProfileWithState(context.Context, *oauth2.Token, string) (*auth.OAuthUserProfile, error)
	}); ok {
		profile, err = oidcProvider.FetchProfileWithState(ctx, token, state)
	} else {
		profile, err = provider.FetchProfile(ctx, token)
	}
	if err != nil || profile == nil || strings.TrimSpace(profile.ID) == "" {
		if intent.LinkUserID != "" {
			redirectOAuthLinkResult(c, intent, url.Values{"oauth_link_error": {"fetch_profile_failed"}})
			return
		}
		respondError(c, http.StatusBadGateway, "fetch_profile_failed", "failed to fetch user profile")
		return
	}
	if providerName == "apple" && strings.TrimSpace(profile.Name) == "" {
		profile.Name = parseAppleUserName(oauthParam(c, "user"))
	}
	if providerName == "zitadel" && !h.enforceZitadelSSOGate(c, profile) {
		return
	}
	if intent.LinkUserID != "" {
		h.completeOAuthLink(c, intent, providerName, profile)
		return
	}
	email := strings.ToLower(strings.TrimSpace(profile.Email))
	if email == "" || !profile.Verified {
		respondError(c, http.StatusUnauthorized, "email_not_verified", "OAuth email must be verified")
		return
	}
	if !h.oauthEmailAllowed(c, email) {
		return
	}

	id, err := h.store.GetOAuthIdentityUserID(ctx, providerName, profile.ID)
	var user *store.User
	switch {
	case err == nil:
		user, err = h.store.GetUserByID(ctx, id)
	case errors.Is(err, store.ErrUserNotFound):
		user, err = h.store.GetUserByEmail(ctx, email)
		if errors.Is(err, store.ErrUserNotFound) {
			enrollment := oauthEnrollment{Intent: intent, ExternalID: profile.ID, Email: email, Name: profile.Name}
			handoff, err := h.newOAuthRecord(ctx, "handoff", enrollment, defaultOAuthExchangeCodeTTL, intent.BrowserHash)
			if err != nil {
				respondError(c, http.StatusServiceUnavailable, "exchange_code_creation_failed", "failed to issue exchange code")
				return
			}
			redirectOAuth(c, intent, "bind_"+oauthBrowserCode(handoff, intent.BrowserHash))
			return
		}
		if err == nil && user.EmailVerified && user.Active && user.ArchivedAt == nil {
			err = h.store.CreateIdentity(ctx, &store.Identity{UserID: user.ID, Provider: providerName, ExternalID: profile.ID})
		}
	}
	if err != nil {
		respondError(c, http.StatusInternalServerError, "oauth_user_unavailable", "failed to load OAuth account")
		return
	}
	if !user.Active || user.ArchivedAt != nil {
		respondError(c, http.StatusForbidden, "account_suspended", "account is disabled")
		return
	}
	if !user.EmailVerified {
		respondError(c, http.StatusForbidden, "email_not_verified", "verify the local account email before signing in")
		return
	}
	if !strings.EqualFold(user.Email, email) && !h.oauthEmailAllowed(c, user.Email) {
		return
	}
	if !store.HasReviewAccess(user) && h.rejectIfBillingSuspended(c, user.ID) {
		return
	}
	sessionToken, expires, err := h.createSession(user.ID)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "session_creation_failed", "failed to create session")
		return
	}
	exchange, _, err := h.issueOAuthExchangeCode(ctx, sessionToken, expires, intent.BrowserHash)
	if err != nil {
		h.removeSession(sessionToken)
		respondError(c, http.StatusInternalServerError, "exchange_code_creation_failed", "failed to issue exchange code")
		return
	}
	redirectOAuth(c, intent, oauthBrowserCode(exchange, intent.BrowserHash))
}

func redirectOAuthLinkResult(c *gin.Context, intent oauthIntent, query url.Values) {
	returnPath := intent.ReturnTo
	if returnPath == "" {
		returnPath = "/panel"
	}
	target, err := url.Parse(returnPath)
	if err != nil {
		target = &url.URL{Path: "/panel"}
	}
	values := target.Query()
	values.Del("oauth_linked")
	values.Del("oauth_link_error")
	for key, items := range query {
		for _, item := range items {
			values.Set(key, item)
		}
	}
	target.RawQuery = values.Encode()
	destination := intent.Frontend + target.String()
	if target.IsAbs() {
		destination = target.String()
	}
	c.Redirect(oauthRedirectStatus(c), destination)
}

// completeOAuthLink binds an OAuth identity to the already-authenticated web
// user captured in the intent. It never creates a session, never enrolls a new
// user and never moves an identity away from another account. The provider
// email may differ from the account email (Apple Hide My Email, multi-email
// accounts); ownership is proven by the authenticated session plus the
// provider's verified subject.
func (h *handler) completeOAuthLink(c *gin.Context, intent oauthIntent, providerName string, profile *auth.OAuthUserProfile) {
	ctx := c.Request.Context()
	fail := func(code string) {
		redirectOAuthLinkResult(c, intent, url.Values{"oauth_link_error": {code}})
	}
	if !profile.Verified {
		fail("email_not_verified")
		return
	}
	user, err := h.store.GetUserByID(ctx, intent.LinkUserID)
	if err != nil || user == nil {
		fail("oauth_user_unavailable")
		return
	}
	if !user.Active || user.ArchivedAt != nil {
		fail("account_suspended")
		return
	}
	if !user.EmailVerified {
		fail("email_not_verified")
		return
	}
	if h.isReadOnlyAccount(user) {
		fail("read_only_account")
		return
	}
	owner, err := h.store.GetOAuthIdentityUserID(ctx, providerName, profile.ID)
	switch {
	case err == nil:
		if owner != user.ID {
			fail("identity_already_linked")
			return
		}
	case errors.Is(err, store.ErrUserNotFound):
		if err := h.store.CreateIdentity(ctx, &store.Identity{UserID: user.ID, Provider: providerName, ExternalID: profile.ID}); err != nil {
			// A concurrent bind may have won the race; never overwrite it.
			if owner, lookupErr := h.store.GetOAuthIdentityUserID(ctx, providerName, profile.ID); lookupErr == nil && owner == user.ID {
				break
			} else if lookupErr == nil {
				fail("identity_already_linked")
				return
			}
			fail("oauth_link_failed")
			return
		}
	default:
		fail("oauth_link_failed")
		return
	}
	redirectOAuthLinkResult(c, intent, url.Values{"oauth_linked": {providerName}})
}

func (h *handler) listOAuthIdentities(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	user, ok := h.requireAuthenticatedUser(c)
	if !ok {
		return
	}
	identities, err := h.store.ListOAuthIdentitiesByUser(c.Request.Context(), user.ID)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "oauth_identities_unavailable", "failed to load linked providers")
		return
	}
	linked := map[string]bool{}
	for _, identity := range identities {
		linked[identity.Provider] = true
	}
	available := make([]string, 0, len(h.oauthProviders))
	for name := range h.oauthProviders {
		available = append(available, name)
	}
	sort.Strings(available)
	providers := make([]string, 0, len(linked))
	for name := range linked {
		providers = append(providers, name)
	}
	sort.Strings(providers)
	out := make([]gin.H, 0, len(providers))
	for _, name := range providers {
		out = append(out, gin.H{"provider": name, "linked": true})
	}
	c.JSON(http.StatusOK, gin.H{"identities": out, "availableProviders": available})
}

func oauthBrowserCode(code, browserHash string) string {
	if browserHash != "" {
		return "web_" + code
	}
	return code
}

func parseOAuthBrowserCode(c *gin.Context, code string) (string, string, bool) {
	raw, bound := strings.CutPrefix(code, "web_")
	browserHash := ""
	if bound {
		browserHash = oauthBrowserHash(c)
		if browserHash == "" {
			return "", "", false
		}
	}
	return raw, browserHash, validOAuthToken(raw)
}

func oauthRedirectStatus(c *gin.Context) int {
	if c.Request.Method == http.MethodPost {
		return http.StatusSeeOther
	}
	return http.StatusTemporaryRedirect
}

func redirectOAuth(c *gin.Context, intent oauthIntent, exchange string) {
	redirectOAuthResult(c, intent, url.Values{"exchange_code": {exchange}})
}

func redirectOAuthError(c *gin.Context, intent oauthIntent, errCode string) {
	redirectOAuthResult(c, intent, url.Values{"error": {errCode}})
}

func redirectOAuthResult(c *gin.Context, intent oauthIntent, query url.Values) {
	if intent.MobileState != "" {
		query.Set("state", intent.MobileState)
		if intent.LoopbackPort >= 1024 && intent.LoopbackPort <= 65535 {
			c.Redirect(http.StatusSeeOther, fmt.Sprintf("http://127.0.0.1:%d/oauth/callback?%s", intent.LoopbackPort, query.Encode()))
			return
		}
		_, _, callbackBase, ok := resolveMobileOAuthClient(intent.ClientID, intent.RedirectMode)
		if !ok {
			respondError(c, http.StatusBadRequest, "invalid_oauth_state", "restart OAuth to continue")
			return
		}
		c.Redirect(http.StatusSeeOther, callbackBase+"?"+query.Encode())
		return
	}
	if intent.ReturnTo != "" {
		query.Set("redirect", intent.ReturnTo)
	}
	c.Redirect(oauthRedirectStatus(c), intent.Frontend+"/login?"+query.Encode())
}

type appleNativeLoginRequest struct {
	IdentityToken string `json:"identityToken"`
	Nonce         string `json:"nonce"`
	FirstName     string `json:"firstName"`
	LastName      string `json:"lastName"`
}

func (h *handler) appleNativeLogin(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	c.Header("Referrer-Policy", "no-referrer")

	if h.loginAttemptsByIP != nil && !h.loginAttemptsByIP.Allow(clientIP(c)) {
		respondError(c, http.StatusTooManyRequests, "rate_limited", "too many attempts, please try again later")
		return
	}
	if h.appleNativeVerifier == nil {
		respondError(c, http.StatusServiceUnavailable, "apple_oauth_unavailable", "native Apple sign-in is not configured")
		return
	}

	limitReferralRequestBody(c, 16*1024)
	var req appleNativeLoginRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		if referralBodyTooLarge(err) {
			respondError(c, http.StatusRequestEntityTooLarge, "request_too_large", "request body exceeds 16 KiB")
			return
		}
		respondError(c, http.StatusBadRequest, "invalid_request", "invalid request payload")
		return
	}
	identityToken := strings.TrimSpace(req.IdentityToken)
	if identityToken == "" {
		respondError(c, http.StatusBadRequest, "invalid_request", "identityToken is required")
		return
	}

	ctx := c.Request.Context()
	profile, err := auth.VerifyAppleNativeIDToken(ctx, h.appleNativeVerifier, identityToken, strings.TrimSpace(req.Nonce))
	if err != nil || profile == nil || strings.TrimSpace(profile.ID) == "" {
		respondError(c, http.StatusUnauthorized, "invalid_apple_token", "invalid Apple identity token")
		return
	}
	email := strings.ToLower(strings.TrimSpace(profile.Email))
	if email == "" || !profile.Verified {
		respondError(c, http.StatusUnauthorized, "email_not_verified", "OAuth email must be verified")
		return
	}
	if !h.oauthEmailAllowed(c, email) {
		return
	}

	id, err := h.store.GetOAuthIdentityUserID(ctx, "apple", profile.ID)
	var user *store.User
	switch {
	case err == nil:
		user, err = h.store.GetUserByID(ctx, id)
	case errors.Is(err, store.ErrUserNotFound):
		user, err = h.store.GetUserByEmail(ctx, email)
		if errors.Is(err, store.ErrUserNotFound) {
			var parts []string
			if first := strings.TrimSpace(req.FirstName); first != "" {
				parts = append(parts, first)
			}
			if last := strings.TrimSpace(req.LastName); last != "" {
				parts = append(parts, last)
			}
			enrollment := oauthEnrollment{
				Intent:     oauthIntent{Provider: "apple"},
				ExternalID: profile.ID,
				Email:      email,
				Name:       strings.Join(parts, " "),
			}
			token, err := h.newOAuthRecord(ctx, "enrollment", enrollment, oauthEnrollmentTTL, "")
			if err != nil {
				respondError(c, http.StatusServiceUnavailable, "oauth_enrollment_unavailable", "retry Apple sign-in to continue")
				return
			}
			c.JSON(http.StatusOK, gin.H{
				"requiresEmailBinding": true,
				"enrollmentToken":      token,
				"email":                email,
			})
			return
		}
		if err == nil && user.EmailVerified && user.Active && user.ArchivedAt == nil {
			err = h.store.CreateIdentity(ctx, &store.Identity{UserID: user.ID, Provider: "apple", ExternalID: profile.ID})
		}
	}
	if err != nil {
		respondError(c, http.StatusInternalServerError, "oauth_user_unavailable", "failed to load OAuth account")
		return
	}
	if !user.Active || user.ArchivedAt != nil {
		respondError(c, http.StatusForbidden, "account_suspended", "account is disabled")
		return
	}
	if !user.EmailVerified {
		respondError(c, http.StatusForbidden, "email_not_verified", "verify the local account email before signing in")
		return
	}
	if !strings.EqualFold(user.Email, email) && !h.oauthEmailAllowed(c, user.Email) {
		return
	}
	if !store.HasReviewAccess(user) && h.rejectIfBillingSuspended(c, user.ID) {
		return
	}

	h.touchUserActivity(ctx, user)
	token, expiresAt, err := h.createSession(user.ID)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "session_creation_failed", "failed to create session")
		return
	}
	h.setSessionCookie(c, token, expiresAt)

	c.JSON(http.StatusOK, gin.H{
		"message":      "login successful",
		"token":        token,
		"access_token": token,
		"expiresAt":    expiresAt.UTC(),
		"expires_in":   int64(time.Until(expiresAt).Seconds()),
		"mfaRequired":  false,
		"mfa_required": false,
		"user":         sanitizeUser(user, nil),
	})
}

type googleNativeLoginRequest struct {
	IDToken string `json:"idToken"`
	Nonce   string `json:"nonce"`
}

func googleNativeAllowedAZPs() []string {
	rawList := strings.TrimSpace(os.Getenv("GOOGLE_OAUTH_ANDROID_CLIENT_IDS"))
	if rawList == "" {
		return nil
	}
	var allowed []string
	seen := make(map[string]struct{})
	for _, entry := range strings.Split(rawList, ",") {
		if cid := strings.TrimSpace(entry); cid != "" {
			if _, ok := seen[cid]; !ok {
				seen[cid] = struct{}{}
				allowed = append(allowed, cid)
			}
		}
	}
	if len(allowed) == 0 {
		return nil
	}
	if webCID := strings.TrimSpace(os.Getenv("GOOGLE_CLIENT_ID")); webCID != "" {
		if _, ok := seen[webCID]; !ok {
			allowed = append(allowed, webCID)
		}
	}
	return allowed
}

func (h *handler) googleNativeLogin(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	c.Header("Referrer-Policy", "no-referrer")

	if h.loginAttemptsByIP != nil && !h.loginAttemptsByIP.Allow(clientIP(c)) {
		respondError(c, http.StatusTooManyRequests, "rate_limited", "too many attempts, please try again later")
		return
	}
	type googleNativeTokenVerifier interface {
		VerifyNativeIDToken(context.Context, string, string, []string) (*auth.OAuthUserProfile, error)
	}
	providerVerifier, hasProviderVerifier := h.oauthProviders["google"].(googleNativeTokenVerifier)
	if h.googleNativeVerifier == nil && !hasProviderVerifier {
		respondError(c, http.StatusServiceUnavailable, "google_oauth_unavailable", "native Google sign-in is not configured")
		return
	}

	limitReferralRequestBody(c, 16*1024)
	var req googleNativeLoginRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		if referralBodyTooLarge(err) {
			respondError(c, http.StatusRequestEntityTooLarge, "request_too_large", "request body exceeds 16 KiB")
			return
		}
		respondError(c, http.StatusBadRequest, "invalid_request", "invalid request payload")
		return
	}
	idToken := strings.TrimSpace(req.IDToken)
	if idToken == "" {
		respondError(c, http.StatusBadRequest, "invalid_request", "idToken is required")
		return
	}

	ctx := c.Request.Context()
	allowedAZPs := googleNativeAllowedAZPs()
	var (
		profile *auth.OAuthUserProfile
		err     error
	)
	if h.googleNativeVerifier != nil {
		profile, err = auth.VerifyGoogleNativeIDToken(ctx, h.googleNativeVerifier, idToken, strings.TrimSpace(req.Nonce), allowedAZPs)
	} else {
		profile, err = providerVerifier.VerifyNativeIDToken(ctx, idToken, strings.TrimSpace(req.Nonce), allowedAZPs)
	}
	if err != nil || profile == nil || strings.TrimSpace(profile.ID) == "" {
		respondError(c, http.StatusUnauthorized, "invalid_google_token", "invalid Google ID token")
		return
	}
	email := strings.ToLower(strings.TrimSpace(profile.Email))
	if email == "" || !profile.Verified {
		respondError(c, http.StatusUnauthorized, "email_not_verified", "OAuth email must be verified")
		return
	}
	if !h.oauthEmailAllowed(c, email) {
		return
	}

	id, err := h.store.GetOAuthIdentityUserID(ctx, "google", profile.ID)
	var user *store.User
	switch {
	case err == nil:
		user, err = h.store.GetUserByID(ctx, id)
	case errors.Is(err, store.ErrUserNotFound):
		user, err = h.store.GetUserByEmail(ctx, email)
		if errors.Is(err, store.ErrUserNotFound) {
			enrollment := oauthEnrollment{
				Intent:     oauthIntent{Provider: "google"},
				ExternalID: profile.ID,
				Email:      email,
				Name:       strings.TrimSpace(profile.Name),
			}
			token, err := h.newOAuthRecord(ctx, "enrollment", enrollment, oauthEnrollmentTTL, "")
			if err != nil {
				respondError(c, http.StatusServiceUnavailable, "oauth_enrollment_unavailable", "retry Google sign-in to continue")
				return
			}
			c.JSON(http.StatusOK, gin.H{
				"requiresEmailBinding": true,
				"enrollmentToken":      token,
				"email":                email,
			})
			return
		}
		if err == nil && user.EmailVerified && user.Active && user.ArchivedAt == nil {
			err = h.store.CreateIdentity(ctx, &store.Identity{UserID: user.ID, Provider: "google", ExternalID: profile.ID})
		}
	}
	if err != nil {
		respondError(c, http.StatusInternalServerError, "oauth_user_unavailable", "failed to load OAuth account")
		return
	}
	if !user.Active || user.ArchivedAt != nil {
		respondError(c, http.StatusForbidden, "account_suspended", "account is disabled")
		return
	}
	if !user.EmailVerified {
		respondError(c, http.StatusForbidden, "email_not_verified", "verify the local account email before signing in")
		return
	}
	if !strings.EqualFold(user.Email, email) && !h.oauthEmailAllowed(c, user.Email) {
		return
	}
	if !store.HasReviewAccess(user) && h.rejectIfBillingSuspended(c, user.ID) {
		return
	}

	h.touchUserActivity(ctx, user)
	token, expiresAt, err := h.createSession(user.ID)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "session_creation_failed", "failed to create session")
		return
	}
	h.setSessionCookie(c, token, expiresAt)

	c.JSON(http.StatusOK, gin.H{
		"message":      "login successful",
		"token":        token,
		"access_token": token,
		"expiresAt":    expiresAt.UTC(),
		"expires_in":   int64(time.Until(expiresAt).Seconds()),
		"mfaRequired":  false,
		"mfa_required": false,
		"user":         sanitizeUser(user, nil),
	})
}

func (h *handler) oauthEmailAllowed(c *gin.Context, email string) bool {
	blocked, err := h.store.IsBlacklisted(c.Request.Context(), email)
	if err != nil {
		respondError(c, http.StatusServiceUnavailable, "blacklist_check_failed", "failed to verify email status")
		return false
	}
	if blocked {
		respondError(c, http.StatusForbidden, "email_blacklisted", "this email address is blocked")
		return false
	}
	return true
}

func (h *handler) exchangeOAuthEnrollment(c *gin.Context, handoff string) {
	handoff, browserHash, ok := parseOAuthBrowserCode(c, handoff)
	if !ok {
		respondError(c, http.StatusUnauthorized, "invalid_exchange_code", "restart OAuth to continue")
		return
	}
	ctx := c.Request.Context()
	raw, _, found, err := h.store.ConsumeOAuthExchangeCode(ctx, oauthRecordKey("handoff", handoff+browserHash))
	var pending oauthEnrollment
	if err != nil || !found || json.Unmarshal([]byte(raw), &pending) != nil {
		respondError(c, http.StatusUnauthorized, "invalid_exchange_code", "restart OAuth to continue")
		return
	}
	token, err := h.newOAuthRecord(ctx, "enrollment", pending, oauthEnrollmentTTL, "")
	if err != nil {
		respondError(c, http.StatusServiceUnavailable, "oauth_enrollment_unavailable", "restart OAuth to continue")
		return
	}
	c.JSON(http.StatusOK, gin.H{"requiresEmailBinding": true, "enrollmentToken": token, "email": pending.Email})
}

func (h *handler) oauthEnrollmentAction(c *gin.Context, req tokenExchangeRequest) {
	if !validOAuthToken(req.EnrollmentToken) {
		respondError(c, http.StatusUnauthorized, "oauth_enrollment_expired", "restart OAuth to continue")
		return
	}
	ctx := c.Request.Context()
	key := oauthRecordKey("enrollment", req.EnrollmentToken)
	raw, _, found, err := h.store.ReadOAuthEnrollment(ctx, key)
	var pending oauthEnrollment
	if err != nil || !found || json.Unmarshal([]byte(raw), &pending) != nil || pending.Claimed {
		respondError(c, http.StatusUnauthorized, "oauth_enrollment_expired", "restart OAuth to continue")
		return
	}
	switch req.Action {
	case "email_status":
		c.JSON(http.StatusOK, gin.H{"requiresEmailBinding": true, "email": pending.Email, "emailSent": pending.CodeDigest != "" && time.Since(pending.SentAt) < oauthEmailCodeTTL})
	case "send_email", "confirm_email":
		if pending.FailedAttempts >= oauthEmailMaxAttempts {
			respondError(c, http.StatusTooManyRequests, "verification_locked", "restart OAuth to continue")
			return
		}
		if !allowAuthProbe(c, h.registrationProbeByIP, h.registrationProbeByEmail, pending.Email) || !h.oauthEmailAllowed(c, pending.Email) {
			return
		}
		if req.Action == "send_email" {
			h.sendOAuthEmail(c, req.EnrollmentToken, key, raw, pending)
		} else {
			h.confirmOAuthEmail(c, req, key, raw, pending)
		}
	default:
		respondError(c, http.StatusBadRequest, "invalid_request", "unknown OAuth enrollment action")
	}
}

func oauthCodeDigest(token, code string) string {
	mac := hmac.New(sha256.New, []byte(token))
	mac.Write([]byte(code))
	return hex.EncodeToString(mac.Sum(nil))
}

func (h *handler) updateOAuthEnrollment(c *gin.Context, key, raw string, pending oauthEnrollment) (string, bool) {
	next, err := json.Marshal(pending)
	if err == nil {
		var updated bool
		updated, err = h.store.UpdateOAuthEnrollment(c.Request.Context(), key, raw, string(next))
		if err == nil && updated {
			return string(next), true
		}
	}
	if err != nil {
		respondError(c, http.StatusServiceUnavailable, "oauth_enrollment_unavailable", "could not update email verification")
	} else {
		respondError(c, http.StatusConflict, "oauth_enrollment_changed", "retry email verification")
	}
	return "", false
}

func (h *handler) sendOAuthEmail(c *gin.Context, token, key, raw string, pending oauthEnrollment) {
	if time.Since(pending.SentAt) < oauthEmailResend {
		respondError(c, http.StatusTooManyRequests, "verification_resend_limit", "wait before requesting another code")
		return
	}
	code, err := h.newVerificationCode()
	if err != nil {
		respondError(c, http.StatusServiceUnavailable, "verification_failed", "verification email could not be sent")
		return
	}
	pending.SentAt = time.Now().UTC()
	pending.CodeDigest = oauthCodeDigest(token, code)
	next, ok := h.updateOAuthEnrollment(c, key, raw, pending)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 10*time.Second)
	defer cancel()
	locale := requestLocale(c)
	copy := copyFor(locale)
	plain, html := renderTransactionalEmail(transactionalEmail{
		Locale: locale, Greeting: copy.greetingPlain, Intro: copy.introRegister,
		CodeLabel: copy.labelCode, Code: code, CodeStyle: codeStyleDigits,
		Expiry: expiryLine(locale, pending.SentAt.Add(oauthEmailCodeTTL), oauthEmailCodeTTL), Reassure: copy.reassureIgnore,
	})
	if err := h.deliverEmail(ctx, EmailMessage{To: []string{pending.Email}, Subject: copy.subjectRegister, PlainBody: plain, HTMLBody: html}); err != nil {
		// Permit an immediate retry when delivery itself failed.
		recovery, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer cancel()
		if _, restoreErr := h.store.UpdateOAuthEnrollment(recovery, key, next, raw); restoreErr != nil {
			slog.Warn("failed to restore OAuth verification after email delivery failed")
		}
		respondError(c, http.StatusServiceUnavailable, "verification_failed", "verification email could not be sent")
		return
	}
	c.JSON(http.StatusOK, gin.H{"emailSent": true})
}

func (h *handler) confirmOAuthEmail(c *gin.Context, req tokenExchangeRequest, key, raw string, pending oauthEnrollment) {
	if pending.CodeDigest == "" || time.Since(pending.SentAt) >= oauthEmailCodeTTL {
		respondError(c, http.StatusBadRequest, "verification_required", "request an email verification code")
		return
	}
	if len(req.Code) != 6 || subtle.ConstantTimeCompare([]byte(pending.CodeDigest), []byte(oauthCodeDigest(req.EnrollmentToken, req.Code))) != 1 {
		pending.FailedAttempts++
		if _, ok := h.updateOAuthEnrollment(c, key, raw, pending); ok {
			respondError(c, http.StatusBadRequest, "invalid_code", "verification code is invalid or expired")
		}
		return
	}
	referral, ok := h.registrationReferral(c, pending.Intent.Referral, pending.Email)
	if !ok {
		return
	}
	pending.Claimed = true
	claimed, ok := h.updateOAuthEnrollment(c, key, raw, pending)
	if !ok {
		return
	}
	ctx := c.Request.Context()
	name := strings.TrimSpace(pending.Name)
	if name == "" {
		name = strings.SplitN(pending.Email, "@", 2)[0]
	}
	user := &store.User{
		Name: name, Email: pending.Email, EmailVerified: true, Active: true,
		Level: store.LevelUser, Role: store.RoleUser, Groups: []string{"User", store.OneTimeTrialQuotaGroup},
	}
	identity := &store.Identity{Provider: pending.Intent.Provider, ExternalID: pending.ExternalID}
	err := h.store.CreateOAuthUser(ctx, user, identity, referral)
	if errors.Is(err, store.ErrNameExists) {
		user.Name = "user-" + uuid.NewString()[:12]
		err = h.store.CreateOAuthUser(ctx, user, identity, referral)
	}
	if err != nil {
		recovery, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer cancel()
		if _, restoreErr := h.store.UpdateOAuthEnrollment(recovery, key, claimed, raw); restoreErr != nil {
			slog.Warn("failed to restore OAuth verification after account creation failed")
		}
		if errors.Is(err, store.ErrEmailExists) {
			respondError(c, http.StatusConflict, "email_already_exists", "restart OAuth to sign in to the existing account")
		} else {
			respondError(c, http.StatusServiceUnavailable, "user_creation_failed", "could not create local account")
		}
		return
	}
	if err := h.provisionOnboardingEntitlement(ctx, user.ID); err != nil {
		respondError(c, http.StatusServiceUnavailable, "default_entitlement_unavailable", "local account created; restart sign-in")
		return
	}
	if err := h.enrollEmailOnboarding(ctx, user); err != nil {
		// The existing reconciler delivers any onboarding mail that was deferred.
		slog.Error("OAuth welcome enrollment deferred to reconciler")
	}
	if user.ID != "" {
		h.touchUserActivity(ctx, user)
	}
	token, expiry, err := h.createSession(user.ID)
	if err != nil {
		respondError(c, http.StatusServiceUnavailable, "session_creation_failed", "local account created; restart sign-in")
		return
	}
	_, _, _, _ = h.store.ConsumeOAuthExchangeCode(ctx, key)
	expiresIn := int64(time.Until(expiry).Seconds())
	if expiresIn < 0 {
		expiresIn = 0
	}
	c.JSON(http.StatusOK, gin.H{
		"token":        token,
		"access_token": token,
		"token_type":   "Bearer",
		"expiresAt":    expiry.UTC(),
		"expires_in":   expiresIn,
		"user":         sanitizeUser(user, nil),
		"redirectTo":   pending.Intent.ReturnTo,
	})
}
