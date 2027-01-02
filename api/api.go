package api

import (
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"

	"account/internal/agentproto"
	"account/internal/agentserver"
	"account/internal/auth"
	"account/internal/ofrep"
	"account/internal/service"
	"account/internal/store"
	"account/internal/tasksession"
)

const defaultSessionTTL = 24 * time.Hour
const defaultMFAChallengeTTL = 10 * time.Minute
const defaultTOTPIssuer = "XWorkmate"
const defaultEmailVerificationTTL = 10 * time.Minute
const defaultPasswordResetTTL = 30 * time.Minute
const maxMFAVerificationAttempts = 5
const defaultMFALockoutDuration = 5 * time.Minute

// Email verification codes are six decimal digits, so the space is 10^6 --
// small enough to sweep well inside the 10 minute TTL without a limit on
// guesses. The registration path merely gates signup, but the
// already-registered path hands back a session on success, which makes an
// unbounded guess loop a way into an existing account. Same budget and
// lockout as MFA above, for the same reason.
//
// A resend does not refill the budget: sendEmailVerification reuses the
// existing code while it is unexpired, so resetting the counter there would
// hand an attacker a free reset. The record is replaced -- and the counter
// naturally cleared -- only once the TTL lapses and a new code is issued.
const maxEmailVerificationAttempts = 5
const emailVerificationLockoutDuration = 5 * time.Minute
const defaultOAuthExchangeCodeTTL = 5 * time.Minute

// Enumeration-resistance budgets for register/send, register, and login.
// Each pair bounds one axis (source IP, target email/identifier)
// independently -- see the handler struct's registrationProbe*/login*
// fields. Numbers are generous enough for a genuine user's retries (a typo
// on the third try, a resend after a slow inbox) while making a dictionary
// sweep of emails take hours instead of seconds.
const (
	registrationProbeIPLimit           = 20
	registrationProbeIPWindow          = time.Hour
	registrationProbeEmailLimit        = 5
	registrationProbeEmailWindow       = time.Hour
	passwordRecoveryIPLimit            = 20
	passwordRecoveryIPWindow           = time.Hour
	passwordRecoveryEmailLimit         = 5
	passwordRecoveryEmailWindow        = time.Hour
	passwordRecoveryCodeCooldown       = time.Minute
	passwordRecoveryConfirmIPLimit     = 30
	passwordRecoveryConfirmIPWindow    = 5 * time.Minute
	passwordRecoveryConfirmEmailLimit  = 10
	passwordRecoveryConfirmEmailWindow = 15 * time.Minute
	mfaRecoveryAttemptLimit            = 20
	mfaRecoveryAttemptWindow           = 15 * time.Minute
	loginIPAttemptLimit                = 30
	loginIPAttemptWindow               = 5 * time.Minute
	loginIdentifierAttemptLimit        = 10
	loginIdentifierAttemptWindow       = 5 * time.Minute
)

const sessionCookieName = "xc_session"

type imageVersionInfo struct {
	ImageRef string `json:"image_ref"`
	Tag      string `json:"tag,omitempty"`
	Commit   string `json:"commit,omitempty"`
	Version  string `json:"version,omitempty"`
}

type session struct {
	userID    string
	expiresAt time.Time
}

type handler struct {
	store                             store.Store
	mu                                sync.RWMutex
	sessionTTL                        time.Duration
	mfaChallenges                     map[string]mfaChallenge
	mfaMu                             sync.RWMutex
	mfaChallengeTTL                   time.Duration
	totpIssuer                        string
	emailSender                       EmailSender
	emailSenderConfigured             bool
	emailWorkerContext                context.Context
	emailVerificationEnabled          bool
	registrationMode                  string
	verificationTTL                   time.Duration
	verifications                     map[string]emailVerification
	verificationMu                    sync.RWMutex
	registrationVerifications         map[string]registrationVerification
	registrationMu                    sync.RWMutex
	resetTTL                          time.Duration
	reactivationCodes                 map[string]accountReactivationCode
	reactivationCodeMu                sync.RWMutex
	oauthExchangeTTL                  time.Duration
	metricsProvider                   service.UserMetricsProvider
	agentStatusReader                 agentStatusReader
	tokenService                      *auth.TokenService
	oauthProviders                    map[string]auth.OAuthProvider
	flagdClient                       *ofrep.FlagdClient
	oidcProvider                      *oidcProviderState
	oidcProviderConfigured            bool
	appleNativeVerifier               *oidc.IDTokenVerifier
	googleNativeVerifier              *oidc.IDTokenVerifier
	oauthFrontendURL                  string
	publicURL                         string
	xworkmateVaultService             xworkmateVaultService
	xrayConfigRenderer                func(*store.User) (string, string, []string, error)
	agentRegistry                     agentRegistry
	agentManagedConfigPath            string
	disableLegacyAgentServerRoutes    bool
	disableLegacyMarketingEmailRoutes bool
	disableLegacyTaskSessionRoutes    bool
	disableLegacyBillingRoutes        bool
	agentUsersCacheTTL                time.Duration
	agentUsersCacheMu                 sync.Mutex
	agentUsersCache                   map[string]cachedAgentUsersEntry
	adTierCacheTTL                    time.Duration
	adTierCacheMu                     sync.RWMutex
	adTierCache                       map[string]cachedAdTierEntry
	usageSummaryCacheTTL              time.Duration
	usageSummaryCacheMu               sync.Mutex
	usageSummaryCache                 map[string]cachedUsageSummaryEntry
	db                                *gorm.DB
	dbHealth                          func(context.Context) error
	stripe                            *stripeClient
	stripeDefaultProfile              string
	stripeProfiles                    map[string]*stripeClient
	bridgeCredentials                 map[string]memoryBridgeCredential
	taskSessions                      tasksession.Store

	// Enumeration resistance for login and registration. Both flows tell an
	// anonymous caller whether an email is already registered
	// (email_already_exists / user_not_found); these limiters don't hide
	// that signal -- the copy stays -- they bound how fast it can be
	// harvested. Each pair is checked by IP and by the email/identifier in
	// the request, independently, so neither axis alone can be starved by
	// the other filling up first. See internal/auth.RateLimiter.
	registrationProbeByIP          *auth.RateLimiter
	registrationProbeByEmail       *auth.RateLimiter
	passwordRecoveryByIP           *auth.RateLimiter
	passwordRecoveryByEmail        *auth.RateLimiter
	passwordRecoveryConfirmByIP    *auth.RateLimiter
	passwordRecoveryConfirmByEmail *auth.RateLimiter
	mfaRecoveryByIP                *auth.RateLimiter
	mfaRecoveryByUser              *auth.RateLimiter
	qrCreateByIP                   *auth.RateLimiter
	loginAttemptsByIP              *auth.RateLimiter
	loginAttemptsByIdentifier      *auth.RateLimiter

	accountDeletionRequestsEnabled bool
	deletionProofByIP              *auth.RateLimiter
	deletionProofByUser            *auth.RateLimiter
}

type memoryBridgeCredential struct {
	CredentialUUID string
	Token          string
	AccountID      string
	TenantID       string
}

type agentRegistry interface {
	IsSandboxAgent(agentID string) bool
	SetSandboxAgent(agentID string, enabled bool)
	ClearSandboxAgents()

	Authenticate(token string) (*agentserver.Identity, bool)
	EnrolledNode(nodeID string) (agentserver.Identity, bool)
	RegisterAgent(agentID string, groups []string) agentserver.Identity
	ReportStatus(agent agentserver.Identity, report agentproto.StatusReport)
}

type mfaChallenge struct {
	userID         string
	expiresAt      time.Time
	totpSecret     string
	totpIssuer     string
	totpAccount    string
	totpIssuedAt   time.Time
	failedAttempts int
	lockedUntil    time.Time
}

type emailVerification struct {
	userID         string
	email          string
	code           string
	expiresAt      time.Time
	failedAttempts int
	lockedUntil    time.Time
}

type accountReactivationCode struct {
	userID         string
	email          string
	code           string
	expiresAt      time.Time
	failedAttempts int
	lockedUntil    time.Time
}

type registrationVerification struct {
	email          string
	code           string
	expiresAt      time.Time
	verified       bool
	failedAttempts int
	lockedUntil    time.Time
}

// Option configures handler behaviour when registering routes.
type Option func(*handler)

// WithStore overrides the default in-memory store with the provided implementation.
func WithStore(st store.Store) Option {
	return func(h *handler) {
		if st != nil {
			h.store = st
		}
	}
}

// WithTaskSessionStore overrides the lightweight shared-session control plane.
// Production wiring can provide a Postgres-backed implementation; tests and
// local development use the in-memory implementation by default.
func WithTaskSessionStore(st tasksession.Store) Option {
	return func(h *handler) {
		if st != nil {
			h.taskSessions = st
		}
	}
}

// WithSessionTTL sets the TTL used for issued sessions.
func WithSessionTTL(ttl time.Duration) Option {
	return func(h *handler) {
		if ttl > 0 {
			h.sessionTTL = ttl
		}
	}
}

// WithEmailSender configures the handler to use the provided EmailSender for outbound notifications.
func WithEmailSender(sender EmailSender) Option {
	return func(h *handler) {
		if sender != nil {
			h.emailSender = sender
			h.emailSenderConfigured = true
		}
	}
}

// WithEmailVerification configures whether user registration requires email verification.
func WithEmailVerification(enabled bool) Option {
	return func(h *handler) {
		h.emailVerificationEnabled = enabled
	}
}

// WithRegistrationMode changes only newly created self-service accounts.
func WithRegistrationMode(mode string) Option { return func(h *handler) { h.registrationMode = mode } }

// WithEmailVerificationTTL overrides the default TTL for email verification tokens.
func WithEmailVerificationTTL(ttl time.Duration) Option {
	return func(h *handler) {
		if ttl > 0 {
			h.verificationTTL = ttl
		}
	}
}

// WithUserMetricsProvider configures the handler with the provided metrics provider.
func WithUserMetricsProvider(provider service.UserMetricsProvider) Option {
	return func(h *handler) {
		if provider != nil {
			h.metricsProvider = provider
		}
	}
}

// WithAgentStatusReader wires the agent status reader used by admin endpoints.
func WithAgentStatusReader(reader agentStatusReader) Option {
	return func(h *handler) {
		if reader != nil {
			h.agentStatusReader = reader
		}
	}
}

// WithPasswordResetTTL overrides the default TTL for password reset tokens.
func WithPasswordResetTTL(ttl time.Duration) Option {
	return func(h *handler) {
		if ttl > 0 {
			h.resetTTL = ttl
		}
	}
}

// WithTokenService configures the handler with the provided token service.
func WithTokenService(tokenService *auth.TokenService) Option {
	return func(h *handler) {
		if tokenService != nil {
			h.tokenService = tokenService
		}
	}
}

// WithOAuthProviders configures the handler with the provided OAuth2 providers.
func WithOAuthProviders(providers map[string]auth.OAuthProvider) Option {
	return func(h *handler) {
		h.oauthProviders = providers
	}
}

// WithFlagdClient overrides the flagd/OFREP client used for server-side
// feature-flag gates such as iam.zitadel_sso_enabled.
func WithFlagdClient(client *ofrep.FlagdClient) Option {
	return func(h *handler) {
		h.flagdClient = client
	}
}

// WithAppleNativeVerifier configures the OIDC ID token verifier for native
// Sign in with Apple authentication (audience = iOS bundle ID).
func WithAppleNativeVerifier(verifier *oidc.IDTokenVerifier) Option {
	return func(h *handler) {
		h.appleNativeVerifier = verifier
	}
}

// WithGoogleNativeVerifier configures the OIDC ID token verifier for native
// Sign in with Google authentication (e.g. Android Credential Manager).
func WithGoogleNativeVerifier(verifier *oidc.IDTokenVerifier) Option {
	return func(h *handler) {
		h.googleNativeVerifier = verifier
	}
}

// WithServerPublicURL configures the public URL of the account service.
func WithServerPublicURL(url string) Option {
	return func(h *handler) {
		h.publicURL = url
	}
}

// WithXrayConfigRenderer overrides sync config rendering.
// It exists primarily to make sync endpoint behavior testable.
func WithXrayConfigRenderer(renderer func(*store.User) (string, string, []string, error)) Option {
	return func(h *handler) {
		if renderer != nil {
			h.xrayConfigRenderer = renderer
		}
	}
}

// WithOAuthFrontendURL configures the frontend URL for OAuth2 redirects.
func WithOAuthFrontendURL(url string) Option {
	return func(h *handler) {
		h.oauthFrontendURL = url
	}
}

// WithXWorkmateVaultService configures the Vault-backed secret service used by
// xworkmate integration endpoints.
func WithXWorkmateVaultService(vaultService xworkmateVaultService) Option {
	return func(h *handler) {
		h.xworkmateVaultService = vaultService
	}
}

// WithAgentRegistry configures the handler with the provided agent registry.
func WithAgentRegistry(registry agentRegistry) Option {
	return func(h *handler) {
		if isNilAgentRegistry(registry) {
			return
		}
		h.agentRegistry = registry
	}
}

func isNilAgentRegistry(registry agentRegistry) bool {
	if registry == nil {
		return true
	}
	value := reflect.ValueOf(registry)
	switch value.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return value.IsNil()
	default:
		return false
	}
}

// WithGormDB configures the handler with the provided GORM database for admin settings.
func WithGormDB(db *gorm.DB) Option {
	return func(h *handler) {
		h.db = db
	}
}

// WithDBHealth configures the readiness probe for the single active database.
// It deliberately accepts one probe rather than a list of endpoints: account
// writes must always go to one configured primary, never to an in-process
// failover or dual-write set.
func WithDBHealth(probe func(context.Context) error) Option {
	return func(h *handler) {
		h.dbHealth = probe
	}
}

// WithDisableLegacyAgentServerRoutes disables legacy Agent-Server node
// control-plane endpoints once routed to external xconnect-controller / Workers.
func WithDisableLegacyAgentServerRoutes(disabled bool) Option {
	return func(h *handler) {
		h.disableLegacyAgentServerRoutes = disabled
	}
}

// WithDisableLegacyMarketingEmailRoutes disables legacy marketing campaign,
// onboarding, and email preference endpoints once delegated to marketing-email-service.
func WithDisableLegacyMarketingEmailRoutes(disabled bool) Option {
	return func(h *handler) {
		h.disableLegacyMarketingEmailRoutes = disabled
	}
}

// WithDisableLegacyTaskSessionRoutes disables legacy task-session and
// task-scheduler endpoints once delegated to standalone task-session-orchestrator.
func WithDisableLegacyTaskSessionRoutes(disabled bool) Option {
	return func(h *handler) {
		h.disableLegacyTaskSessionRoutes = disabled
	}
}

// WithDisableLegacyBillingRoutes disables legacy billing, subscription,
// Stripe, Apple IAP, and referral HTTP routes once single-writer ownership
// cuts over to billing-service. Default is false (legacy billing routes enabled).
func WithDisableLegacyBillingRoutes(disabled bool) Option {
	return func(h *handler) {
		h.disableLegacyBillingRoutes = disabled
	}
}

// WithAgentUsersCacheTTL configures short-lived response caching for agent client lookups.
func WithAgentUsersCacheTTL(ttl time.Duration) Option {
	return func(h *handler) {
		if ttl > 0 {
			h.agentUsersCacheTTL = ttl
		}
	}
}

// WithStripeConfig configures Stripe billing integration.
func WithStripeConfig(cfg StripeConfig) Option {
	return func(h *handler) {
		h.configureStripe(cfg)
	}
}

// RegisterRoutes attaches account service endpoints to the router.
func RegisterRoutes(r *gin.Engine, opts ...Option) {
	h := &handler{
		store:                          store.NewMemoryStore(),
		taskSessions:                   tasksession.NewMemoryStore(),
		sessionTTL:                     defaultSessionTTL,
		mfaChallenges:                  make(map[string]mfaChallenge),
		mfaChallengeTTL:                defaultMFAChallengeTTL,
		totpIssuer:                     defaultTOTPIssuer,
		emailSender:                    noopEmailSender,
		emailVerificationEnabled:       true,
		verificationTTL:                defaultEmailVerificationTTL,
		verifications:                  make(map[string]emailVerification),
		registrationVerifications:      make(map[string]registrationVerification),
		resetTTL:                       defaultPasswordResetTTL,
		reactivationCodes:              make(map[string]accountReactivationCode),
		oauthExchangeTTL:               defaultOAuthExchangeCodeTTL,
		adTierCacheTTL:                 defaultAdTierCacheTTL,
		adTierCache:                    make(map[string]cachedAdTierEntry),
		bridgeCredentials:              make(map[string]memoryBridgeCredential),
		registrationProbeByIP:          auth.NewRateLimiter(registrationProbeIPLimit, registrationProbeIPWindow),
		registrationProbeByEmail:       auth.NewRateLimiter(registrationProbeEmailLimit, registrationProbeEmailWindow),
		passwordRecoveryByIP:           auth.NewRateLimiter(passwordRecoveryIPLimit, passwordRecoveryIPWindow),
		passwordRecoveryByEmail:        auth.NewRateLimiter(passwordRecoveryEmailLimit, passwordRecoveryEmailWindow),
		passwordRecoveryConfirmByIP:    auth.NewRateLimiter(passwordRecoveryConfirmIPLimit, passwordRecoveryConfirmIPWindow),
		passwordRecoveryConfirmByEmail: auth.NewRateLimiter(passwordRecoveryConfirmEmailLimit, passwordRecoveryConfirmEmailWindow),
		mfaRecoveryByIP:                auth.NewRateLimiter(mfaRecoveryAttemptLimit, mfaRecoveryAttemptWindow),
		mfaRecoveryByUser:              auth.NewRateLimiter(mfaRecoveryAttemptLimit, mfaRecoveryAttemptWindow),
		qrCreateByIP:                   auth.NewRateLimiter(30, time.Minute),
		deletionProofByIP:              auth.NewRateLimiter(30, time.Minute),
		deletionProofByUser:            auth.NewRateLimiter(5, time.Minute),
		loginAttemptsByIP:              auth.NewRateLimiter(loginIPAttemptLimit, loginIPAttemptWindow),
		loginAttemptsByIdentifier:      auth.NewRateLimiter(loginIdentifierAttemptLimit, loginIdentifierAttemptWindow),
	}

	for _, opt := range opts {
		opt(h)
	}
	h.initAppleOAuthFromEnv()
	h.initZitadelOAuthFromEnv()
	h.initFlagdClientFromEnv()
	h.initOIDCProviderFromEnv()

	if h.tokenService != nil && h.store != nil {
		h.tokenService.SetStore(h.store)
	}

	r.GET("/healthz", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"status": "ok"})
	})

	r.GET("/.well-known/jwks.json", func(c *gin.Context) {
		jwks := auth.JWKS{Keys: []auth.JWK{}}
		if h.tokenService != nil {
			jwks = h.tokenService.JWKS()
		}
		payload, err := json.Marshal(jwks)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "jwks_marshal_failed"})
			return
		}
		sum := sha256.Sum256(payload)
		etag := `"` + hex.EncodeToString(sum[:]) + `"`
		c.Header("Cache-Control", "public, max-age=300")
		c.Header("ETag", etag)
		if trimMatch := strings.TrimSpace(c.GetHeader("If-None-Match")); trimMatch == etag || trimMatch == "W/"+etag {
			c.Status(http.StatusNotModified)
			return
		}
		c.Data(http.StatusOK, "application/json", payload)
	})

	r.GET("/.well-known/openid-configuration", h.oidcDiscovery)
	r.GET("/.well-known/xworkmate-ecosystem.json", h.getXWorkmateEcosystem)
	r.GET("/oauth/authorize", h.oidcAuthorize)
	r.POST("/oauth/token", h.oidcToken)
	r.GET("/oauth/userinfo", h.oidcUserInfo)
	r.POST("/oauth/userinfo", h.oidcUserInfo)

	r.GET("/readyz", func(c *gin.Context) {
		if h.dbHealth == nil {
			c.JSON(http.StatusServiceUnavailable, gin.H{
				"status":   "not_ready",
				"database": "not_configured",
			})
			return
		}
		probeCtx, cancel := context.WithTimeout(c.Request.Context(), 2*time.Second)
		defer cancel()
		if err := h.dbHealth(probeCtx); err != nil {
			c.JSON(http.StatusServiceUnavailable, gin.H{
				"status":   "not_ready",
				"database": "unavailable",
			})
			return
		}
		c.JSON(http.StatusOK, gin.H{
			"status":   "ready",
			"database": "ok",
		})
	})

	r.GET("/api/ping", func(c *gin.Context) {
		c.JSON(http.StatusOK, RuntimeImageMetadata())
	})
	r.GET("/api/public/ads-config", h.getPublicAdsConfig)

	authGroup := r.Group("/api/auth")
	authGroup.GET("/ad-tier", h.getAdTier)

	authGroup.POST("/register", h.register)
	authGroup.POST("/register/verify", h.verifyEmail)
	authGroup.POST("/register/send", h.sendEmailVerification)
	authGroup.GET("/registration-policy", h.registrationPolicy)

	// Public password recovery (forgot password): no session required, since a
	// locked-out user cannot authenticate. requestPasswordReset is
	// enumeration-safe (always 202) and confirmPasswordReset is reset-token
	// based. Login still enforces MFA afterwards, so an email reset cannot
	// bypass MFA on a protected account. The authenticated aliases under
	// /password/reset remain for the logged-in "change password" case.
	authGroup.POST("/password/forgot", h.requestPasswordReset)
	authGroup.POST("/password/forgot/confirm", h.confirmPasswordReset)
	authGroup.POST("/password/forgot/send-code", h.requestPasswordResetCode)
	authGroup.POST("/password/forgot/confirm-code", h.confirmPasswordResetCode)
	authGroup.POST("/mfa/recovery/request", h.requestMFAReset)
	authGroup.POST("/mfa/recovery/confirm", h.confirmMFAReset)
	authGroup.POST("/account/reactivate", h.reactivateAccount)

	authGroup.POST("/login", h.login)
	authGroup.POST("/mfa/verify", h.verifyMFALogin)

	// Cross-device QR login authorization transactions (A-2 / Gap-A2).
	authGroup.POST("/qr/tx", h.createQRAuthTx)
	authGroup.GET("/qr/tx/:txId", h.getQRAuthTx)
	authGroup.POST("/qr/tx/:txId/approve", h.approveQRAuthTx)
	authGroup.POST("/qr/tx/:txId/reject", h.rejectQRAuthTx)
	authGroup.POST("/qr/tx/:txId/redeem", h.redeemQRAuthTx)

	// Token exchange endpoint - converts one-time OAuth exchange code to a real session token.
	authGroup.POST("/token/exchange", h.exchangeToken)

	// OAuth2 routes
	authGroup.GET("/oauth/login/:provider", h.oauthLogin)
	authGroup.GET("/oauth/mobile/:provider", h.mobileOAuthLogin)
	authGroup.GET("/oauth/callback/:provider", h.oauthCallback)
	authGroup.POST("/oauth/callback/:provider", h.oauthCallback)
	authGroup.POST("/oauth/apple/native", h.appleNativeLogin)
	authGroup.POST("/oauth/google/native", h.googleNativeLogin)

	// Token refresh endpoint - generates new access token using refresh token
	authGroup.POST("/token/refresh", h.refreshToken)
	authGroup.POST("/refresh", h.refreshToken)

	authGroup.GET("/mfa/status", h.mfaStatus)
	authGroup.GET("/sync/config", h.syncConfigSnapshot)
	authGroup.GET("/sync/subscription", h.getSubscription)
	authGroup.GET("/sync/subscription/:format", h.getSubscription)
	authGroup.POST("/sync/ack", h.syncConfigAck)
	if !h.disableLegacyMarketingEmailRoutes {
		// These endpoints accept a scoped opaque email capability; no login required.
		authGroup.GET("/email-preferences", emailPreferencePrivacy, h.getEmailPreferences)
		authGroup.PUT("/email-preferences", emailPreferencePrivacy, h.putEmailPreferences)
		authGroup.POST("/email-unsubscribe", emailPreferencePrivacy, h.unsubscribeEmail)
	}

	// Sandbox binding read endpoint.
	// Used by the Console Guest/Demo experience. Must be readable either via a
	// normal user session or via the internal service token.
	authGroup.GET("/sandbox/binding", h.getSandboxBindingPublic)

	// Protected routes requiring authentication
	authProtected := authGroup.Group("")
	if h.tokenService != nil {
		authProtected.Use(h.tokenService.AuthMiddleware())
		authProtected.Use(auth.RequireActiveUser(h.store))
	}

	authProtected.GET("/network-access", h.getNetworkAccess)
	authProtected.GET("/network-team", h.getNetworkTeam)
	authProtected.POST("/network-team/members", h.addNetworkTeamMember)
	authProtected.PUT("/network-team/members/:userId", h.updateNetworkTeamMember)
	authProtected.DELETE("/network-team/members/:userId", h.removeNetworkTeamMember)
	authProtected.GET("/admin/network-teams", h.adminListNetworkTeams)
	authProtected.PUT("/admin/network-teams/:teamId", h.adminPutNetworkTeam)
	authProtected.GET("/admin/agents/inventory", h.adminAgentInventory)
	authProtected.GET("/admin/agents/grants", h.adminListAgentFreeGrants)
	authProtected.POST("/admin/agents/grants", h.adminUpsertAgentFreeGrant)
	authProtected.PUT("/admin/agents/grants", h.adminUpsertAgentFreeGrant)
	authProtected.DELETE("/admin/agents/grants", h.adminRevokeAgentFreeGrant)
	authProtected.GET("/admin/agents/team-enrollments", h.adminListTeamAgents)
	authProtected.PUT("/admin/agents/team-enrollments", h.adminDecideTeamAgent)
	authProtected.GET("/admin/users/:userId/network-access", h.adminGetNetworkMembership)
	authProtected.PUT("/admin/users/:userId/network-access", h.adminPutNetworkMembership)
	authProtected.GET("/session", h.session)
	authProtected.POST("/portal/handoff", h.createPortalHandoff)
	authProtected.GET("/oauth/identities", h.listOAuthIdentities)
	authProtected.DELETE("/session", h.deleteSession)
	authProtected.GET("/xworkmate/profile", h.getXWorkmateProfile)
	authProtected.GET("/xworkmate/profile/sync", h.getXWorkmateProfileSync)
	authProtected.PUT("/xworkmate/profile", h.updateXWorkmateProfile)
	authProtected.GET("/xworkmate/secrets", h.getXWorkmateSecrets)
	authProtected.PUT("/xworkmate/secrets/:target", h.putXWorkmateSecret)
	authProtected.DELETE("/xworkmate/secrets/:target", h.deleteXWorkmateSecret)

	authProtected.POST("/mfa/totp/provision", h.provisionTOTP)
	authProtected.POST("/mfa/totp/verify", h.verifyTOTP)
	authProtected.POST("/mfa/disable", h.disableMFA)
	authProtected.GET("/admin/mfa-recovery", h.adminListMFAResets)
	authProtected.POST("/admin/mfa-recovery/:requestId", h.adminDecideMFAReset)
	authProtected.GET("/mfa/recovery-codes", h.getMFARecoveryCodeStatus)
	authProtected.POST("/mfa/recovery-codes", h.rotateMFARecoveryCodes)
	authProtected.DELETE("/mfa/recovery-codes", h.revokeMFARecoveryCodes)

	authProtected.POST("/password/set", h.setPassword)
	authProtected.POST("/password/reset", h.requestPasswordReset)
	authProtected.POST("/password/reset/confirm", h.confirmPasswordReset)
	authProtected.POST("/password/reset/mfa", h.resetPasswordWithMFA)
	authProtected.DELETE("/account", h.selfCancelFreeAccount)
	if h.accountDeletionRequestsEnabled {
		authGroup.POST("/account/deletion-request", h.requestAccountDeletion)
		authGroup.POST("/account/deletion-request/email-code", h.issueAccountDeletionEmailCode)
	}

	if !h.disableLegacyBillingRoutes {
		authProtected.GET("/subscriptions", h.listSubscriptions)
		authProtected.POST("/subscriptions", h.upsertSubscription)
		authProtected.POST("/subscriptions/cancel", h.cancelSubscription)
		authProtected.POST("/subscriptions/resume", h.resumeSubscription)
		authProtected.POST("/subscriptions/refresh", h.refreshSubscriptionState)
		authProtected.POST("/subscriptions/refund", h.refundSubscription)
		authProtected.GET("/subscriptions/refund", h.subscriptionRefundStatus)
		authProtected.POST("/stripe/checkout", h.stripeCheckout)
		authProtected.GET("/stripe/subscription/renewal", h.stripeRenewalStatus)
		authProtected.POST("/stripe/subscription/renewal/preview", h.stripeRenewalPreview)
		authProtected.POST("/stripe/subscription/renewal", h.stripeRenewalApply)
		authProtected.POST("/stripe/subscription/preview", h.stripeSubscriptionPreview)
		authProtected.GET("/stripe/subscription/pending", h.stripeSubscriptionPending)
		authProtected.POST("/stripe/subscription/retry", h.stripeSubscriptionRetry)
		authProtected.POST("/stripe/portal", h.stripePortal)
		authProtected.GET("/referrals", h.getReferralOverview)
		authProtected.GET("/admin/referrals/campaign", h.adminGetReferralCampaign)
		authProtected.POST("/admin/referrals/reconcile", h.adminReconcileReferralInvoices)
		authProtected.PUT("/admin/referrals/campaign", h.adminConfigureReferralCampaign)
		authProtected.POST("/admin/referrals/campaign/open", h.adminOpenReferralCampaign)
		authProtected.POST("/admin/referrals/campaign/close", h.adminCloseReferralCampaign)
		authProtected.POST("/referrals/settlements", h.requestReferralSettlement)
		authProtected.POST("/admin/referrals/settlements/:settlementId/complete", h.adminCompleteReferralSettlement)
		authProtected.POST("/admin/referrals/settlements/:settlementId/reconcile-paid", h.adminReconcileReferralSettlement)
		authProtected.POST("/admin/referrals/settlements/:settlementId/reject", h.adminRejectReferralSettlement)
		authProtected.POST("/admin/referrals/rewards/:rewardId/reverse", h.adminReverseReferralReward)
	}

	authProtected.GET("/admin/settings", h.getAdminSettings)
	authProtected.POST("/admin/settings", h.updateAdminSettings)
	if !h.disableLegacyMarketingEmailRoutes {
		authProtected.GET("/admin/email-campaigns", h.listEmailCampaigns)
		authProtected.POST("/admin/email-campaigns", h.createEmailCampaign)
		authProtected.PUT("/admin/email-campaigns/:campaignId", h.updateEmailCampaign)
		authProtected.POST("/admin/email-campaigns/:campaignId/preview", h.previewEmailCampaign)
		authProtected.POST("/admin/email-campaigns/:campaignId/launch", h.launchEmailCampaign)
		authProtected.POST("/admin/email-campaigns/:campaignId/cancel", h.cancelEmailCampaign)
		authProtected.GET("/admin/email-campaigns/:campaignId/deliveries", h.emailCampaignDeliveries)
		authProtected.POST("/admin/email-deliveries/:deliveryId/retry", h.retryEmailDelivery)
		authProtected.POST("/admin/email-deliveries/:deliveryId/confirm-accepted", h.confirmEmailAcceptance)
		authProtected.POST("/admin/email-dispatch", h.dispatchEmails)
		authProtected.GET("/admin/email-onboarding", h.getEmailOnboarding)
		authProtected.PUT("/admin/email-onboarding/:stepId", h.putEmailOnboarding)
		authProtected.POST("/admin/email-onboarding/:stepId/test-send", h.testSendEmailOnboarding)
		authProtected.POST("/admin/email-onboarding-batch/preview", h.previewEmailOnboardingBatch)
		authProtected.POST("/admin/email-onboarding-batch/send", h.sendEmailOnboardingBatch)
		authProtected.GET("/admin/email-suppressions", h.manageEmailSuppressions)
		authProtected.PUT("/admin/email-suppressions", h.manageEmailSuppressions)
		authProtected.GET("/admin/email-management", emailPreferencePrivacy, h.getEmailManagement)
		authProtected.PUT("/admin/email-management", emailPreferencePrivacy, h.putEmailManagement)
		authProtected.POST("/admin/email-management/preview", emailPreferencePrivacy, h.previewMarketingFooter)
	}
	authProtected.GET("/admin/homepage-video", h.getHomepageVideoSettings)
	authProtected.PUT("/admin/homepage-video", h.updateHomepageVideoSettings)
	authProtected.GET("/admin/ads-config", h.getAdsProviderConfig)
	authProtected.PUT("/admin/ads-config", h.updateAdsProviderConfig)

	if !h.disableLegacyBillingRoutes {
		// Billing plan catalog CRUD (billing P1); reuses admin settings permissions.
		authProtected.GET("/admin/billing/plans", h.adminListBillingPlans)
		authProtected.GET("/admin/billing/stripe-profiles", h.adminListStripeProfiles)
		authProtected.PUT("/admin/billing/plans/:planId", h.adminUpsertBillingPlan)
		authProtected.DELETE("/admin/billing/plans/:planId", h.adminDeleteBillingPlan)
		authProtected.GET("/admin/billing/whitelist-groups", h.adminListWhitelistGroups)
		authProtected.PUT("/admin/billing/whitelist-groups/:groupId", h.adminUpdateWhitelistGroup)
		authProtected.POST("/admin/billing/whitelist-groups/:groupId/members", h.adminAddWhitelistGroupMember)
		authProtected.DELETE("/admin/billing/whitelist-groups/:groupId/members/:userId", h.adminRemoveWhitelistGroupMember)
		// Manual dunning recovery (billing P1.5): clear arrears + lift suspension.
		authProtected.POST("/admin/billing/accounts/:accountUUID/clear-arrears", h.adminClearArrears)
		// Operations console (ops P0). Every write here records an audit entry
		// with a mandatory reason; see api/audit.go.
		authProtected.GET("/admin/billing/overview", h.adminBillingOverview)
		authProtected.GET("/admin/billing/ledger", h.adminBillingLedger)
		authProtected.GET("/admin/billing/reconciliation", h.adminBillingReconciliation)
		authProtected.GET("/admin/billing/accounts", h.listUsers)
		authProtected.GET("/admin/billing/accounts/:accountUUID", h.adminGetBillingAccount)
		authProtected.POST("/admin/billing/accounts/:accountUUID/reconcile-subscriptions", h.adminReconcileAccountSubscriptions)
		authProtected.POST("/admin/billing/accounts/:accountUUID/plan", h.adminAssignPlan)
		authProtected.PUT("/admin/users/:userId/plan-group", h.adminAssignPlanGroup)
		authProtected.PUT("/admin/users/plan-groups/batch", h.adminAssignPlanGroupsBatch)
		authProtected.GET("/admin/users/subscription-records", h.adminListSubscriptionRecords)
		authProtected.POST("/admin/billing/accounts/:accountUUID/quota", h.adminAdjustQuota)
		authProtected.POST("/admin/billing/accounts/:accountUUID/reset-monthly-usage", h.adminResetMonthlyUsage)
		authProtected.POST("/admin/billing/accounts/:accountUUID/balance", h.adminAdjustBalance)
	}
	authProtected.GET("/admin/audit", h.adminListAuditLogs)

	// Backward-compatible auth-scoped admin routes consumed by the dashboard BFF.
	authProtected.GET("/admin/users/metrics", h.adminUsersMetrics)
	authProtected.POST("/admin/users", h.createCustomUser)
	authProtected.POST("/admin/users/:userId/role", h.updateUserRole)
	authProtected.DELETE("/admin/users/:userId/role", h.resetUserRole)
	authProtected.PUT("/admin/users/groups/batch", h.updateUserGroupsBatch)
	authProtected.PUT("/admin/users/:userId/groups", h.updateUserGroups)
	authProtected.PUT("/admin/users/:userId/subscription-validity", h.updateSubscriptionValidity)
	authProtected.POST("/admin/users/:userId/pause", h.pauseUser)
	authProtected.POST("/admin/users/:userId/resume", h.resumeUser)
	// pause/resume above gate VLESS (AccountQuotaState.ProxyAccessState);
	// activate/deactivate gate users.active, which RequireActiveUser checks
	// on every protected endpoint. Different switches, deliberately named
	// apart -- conflating them is how an inactive account looked unfixable.
	authProtected.POST("/admin/users/:userId/activate", h.activateUser)
	authProtected.POST("/admin/users/:userId/reactivate", h.activateUser)
	authProtected.POST("/admin/users/:userId/deactivate", h.deactivateUser)
	authProtected.DELETE("/admin/users/:userId", h.deleteUser)
	authProtected.POST("/admin/users/:userId/rotate-review-password", h.rotateReviewPassword)
	authProtected.POST("/admin/users/:userId/renew-uuid", h.renewProxyUUID)
	authProtected.POST("/admin/tenants/bootstrap", h.bootstrapTenant)
	authProtected.GET("/admin/blacklist", h.listBlacklist)
	authProtected.POST("/admin/blacklist", h.addToBlacklist)
	authProtected.DELETE("/admin/blacklist/:email", h.removeFromBlacklist)

	// Sandbox node binding (root-only via permissions guard).
	authProtected.GET("/admin/sandbox/binding", h.getSandboxBinding)
	authProtected.POST("/admin/sandbox/bind", h.bindSandboxNode)

	// Root-only identity switch to sandbox@svc.plus (hard-coded allowlist).
	authProtected.POST("/admin/assume", h.adminAssume)
	authProtected.POST("/admin/assume/revert", h.adminAssumeRevert)
	authProtected.GET("/admin/assume/status", h.adminAssumeStatus)

	authProtected.GET("/users", h.listUsers)

	if !h.disableLegacyTaskSessionRoutes {
		// Shared task-session control plane. This is intentionally outside
		// /api/auth so Web and Desktop clients can share one stable resource path.
		taskProtected := r.Group("/api/task-sessions")
		if h.tokenService != nil {
			taskProtected.Use(h.tokenService.AuthMiddleware())
			taskProtected.Use(auth.RequireActiveUser(h.store))
		}
		taskProtected.POST("", h.createTaskSession)
		taskProtected.GET("/:sessionID", h.getTaskSession)
		taskProtected.POST("/:sessionID/events", h.appendTaskSessionEvent)

		// Accounts is the durable owner of shared XWorkmate sessions. Bridge stays
		// stateless and consumes this user-scoped facade instead of owning a second
		// session database.
		taskV1 := r.Group("/api/v1")
		taskV1.Use(func(c *gin.Context) {
			c.Header("Cache-Control", "no-store")
			c.Next()
		})
		if h.tokenService != nil {
			taskV1.Use(h.tokenService.AuthMiddleware())
			taskV1.Use(auth.RequireActiveUser(h.store))
		}
		taskV1.GET("/namespaces", h.listTaskNamespacesV1)
		taskV1.GET("/namespaces/:namespaceID/sessions", h.listTaskSessionsV1)
		taskV1.POST("/namespaces/:namespaceID/sessions", h.createTaskSessionV1)
		taskV1.GET("/sessions/:sessionID", h.getTaskSessionV1)
		taskV1.GET("/sessions/:sessionID/events", h.listTaskSessionEventsV1)
		taskV1.POST("/sessions/:sessionID/messages", h.appendTaskSessionMessageV1)
		taskV1.POST("/sessions/:sessionID/runs/:runID/cancel", h.cancelTaskRunV1)

		// Task scheduler for the orchestrator worker: its own credential and
		// account allowlist, separate from the general internal service token.
		scheduler := r.Group("/api/internal/task-scheduler")
		scheduler.Use(func(c *gin.Context) {
			c.Header("Cache-Control", "no-store")
			c.Next()
		})
		scheduler.Use(taskSchedulerAuth())
		scheduler.POST("/claim", h.claimTaskRun)
		scheduler.POST("/runs/:runID/renew", h.renewTaskRunLease)
		scheduler.POST("/runs/:runID/events", h.appendTaskRunEvent)
	}

	// Internal routes for service-to-service reads.
	internalGroup := r.Group("/api/internal")
	if !h.disableLegacyAgentServerRoutes {
		// The observability identity resolver has a dedicated narrowly scoped
		// credential so Grafana never receives the general internal service token.
		r.POST("/api/observability/internal/xconnect/identity", xconnectObservabilitySearchAuth(), h.resolveXConnectTelemetryIdentity)
	}

	if !h.disableLegacyBillingRoutes {
		r.POST("/api/billing/stripe/webhook", h.stripeWebhook)
		r.POST("/api/billing/stripe/webhook/:profile", h.stripeWebhookByProfile)
		r.GET("/api/referrals/campaign", h.publicReferralCampaign)
		// Public plan catalog for the pricing page (billing P1).
		r.GET("/api/billing/plans", h.listPublicBillingPlans)
	}
	internalGroup.Use(auth.InternalAuthMiddleware())
	internalGroup.GET("/public-overview", h.internalPublicOverview)
	internalGroup.GET("/sandbox/guest", h.internalSandboxGuest)
	internalGroup.GET("/network/identities", h.internalNetworkIdentities)
	internalGroup.POST("/portal/handoff/redeem", h.redeemPortalHandoff)
	internalGroup.POST("/bridge/credentials/introspect", h.introspectBridgeCredential)
	internalGroup.GET("/policy/:accountUUID", h.internalAccountPolicy)
	if !h.disableLegacyAgentServerRoutes {
		internalGroup.POST("/nodes/heartbeat", h.internalNodeHeartbeat)
	}

	r.POST("/api/admin/migration/authorize", h.authorizeMigration)

	// Public /api routes for admin/management (expected by frontend at /api/admin/...)
	apiGroup := r.Group("/api")
	if h.tokenService != nil {
		apiGroup.Use(h.tokenService.AuthMiddleware())
		apiGroup.Use(auth.RequireActiveUser(h.store))
	}
	// The Console Frontend Router forwards non-auth /api/* requests to the
	// Accounts API. Keep the user-list endpoint available at that boundary as
	// well as its canonical /api/auth/users path so the management page can
	// read migrated users without bypassing the normal admin permission check.
	apiGroup.GET("/users", h.listUsers)
	registerAdminRoutes(apiGroup, h)

	if !h.disableLegacyAgentServerRoutes {
		// Canonical user-facing agent routes.
		// These endpoints use session-based auth in handler logic and intentionally
		// stay outside token middleware to support dashboard session tokens.
		agentServerGroup := r.Group("/api/agent-server/v1")
		agentServerGroup.GET("/nodes", h.listAgentNodes)
		agentServerGroup.GET("/subscription", h.getSubscription)
		agentServerGroup.GET("/regional-pools", h.listRegionalPools)
		agentServerGroup.GET("/managed-config", h.getAgentManagedConfig)
		agentServerGroup.GET("/users", h.listAgentUsers)
		agentServerGroup.GET("/users/events", h.watchAgentUsers)
		agentServerGroup.POST("/status", h.reportAgentStatus)
	}

	if !h.disableLegacyBillingRoutes {
		r.POST("/api/billing/apple/notifications", h.appleNotification)
	}
	accountGroup := r.Group("/api/account")
	if !h.disableLegacyBillingRoutes {
		accountGroup.GET("/apple/catalog", h.appleCatalog)
		accountGroup.POST("/apple/sync", h.appleSync)
		accountGroup.GET("/billing/summary", h.accountBillingSummary)
	}
	accountGroup.GET("/usage/summary", h.accountUsageSummary)
	accountGroup.GET("/usage/buckets", h.accountUsageBuckets)
	accountGroup.GET("/policy", h.accountPolicy)
	accountGroup.GET("/service-readiness", h.serviceReadiness)

	if !h.disableLegacyAgentServerRoutes {
		// Legacy alias kept for backward compatibility.
		agentGroup := r.Group("/api/agent")
		agentGroup.GET("/nodes", h.listAgentNodes)
	}

	h.registerCoreV1Routes(r)
	h.registerOFREPRoutes(r)

	h.startEmailWorker()
}

type registerRequest struct {
	Name         string `json:"name"`
	Email        string `json:"email"`
	Password     string `json:"password"`
	Code         string `json:"code"`
	ReferralCode string `json:"referralCode"`
}

type loginRequest struct {
	Identifier string `json:"identifier"`
	Account    string `json:"account"`
	Username   string `json:"username"`
	Email      string `json:"email"`
	Password   string `json:"password"`
	TOTPCode   string `json:"totpCode"`
}

type verificationCodeRequest struct {
	Email string `json:"email"`
	Code  string `json:"code"`
}

type verificationSendRequest struct {
	Email string `json:"email"`
}

type passwordResetRequestBody struct {
	Email string `json:"email"`
}

type passwordResetConfirmRequest struct {
	Token    string `json:"token"`
	Password string `json:"password"`
}

type subscriptionUpsertRequest struct {
	ExternalID    string         `json:"externalId"`
	Provider      string         `json:"provider"`
	PaymentMethod string         `json:"paymentMethod"`
	PaymentQRCode string         `json:"paymentQr"`
	Kind          string         `json:"kind"`
	PlanID        string         `json:"planId"`
	Status        string         `json:"status"`
	Meta          map[string]any `json:"meta"`
}

type subscriptionCancelRequest struct {
	ExternalID string `json:"externalId"`
}

func hasQueryParameter(c *gin.Context, keys ...string) bool {
	if len(keys) == 0 {
		return false
	}

	values := c.Request.URL.Query()
	for _, key := range keys {
		if _, ok := values[key]; ok {
			return true
		}
	}

	return false
}

// clientIP resolves the caller's address for rate-limit keying.
// CF-Connecting-IP is set by Cloudflare's edge on every request that
// reaches this service and cannot be supplied by the client itself, so it
// is trusted first; gin's ClientIP (X-Forwarded-For/X-Real-Ip, falling
// back to the socket peer) covers direct calls such as local development
// or an internal health check.
func clientIP(c *gin.Context) string {
	if ip := strings.TrimSpace(c.GetHeader("CF-Connecting-IP")); ip != "" {
		return ip
	}
	return c.ClientIP()
}

// allowAuthProbe checks a per-IP and a per-key budget together, so an
// enumeration sweep is capped whichever axis it concentrates on: many
// emails from one IP, or one email retried from many IPs. It denies with a
// generic rate_limited response before either limiter is consulted for its
// individual reason, since surfacing which axis tripped would itself leak
// information to the caller. key is expected already normalized
// (lowercased/trimmed) by the caller.
func allowAuthProbe(c *gin.Context, byIP, byKey *auth.RateLimiter, key string) bool {
	ipAllowed := byIP.Allow(clientIP(c))
	keyAllowed := byKey.Allow(key)
	if ipAllowed && keyAllowed {
		return true
	}
	respondError(c, http.StatusTooManyRequests, "rate_limited", "too many attempts, please try again later")
	return false
}

func (h *handler) register(c *gin.Context) {
	if hasQueryParameter(c, "password", "email", "confirmPassword") {
		respondError(c, http.StatusBadRequest, "credentials_in_query", "sensitive credentials must not be sent in the query string")
		return
	}

	var req registerRequest
	limitReferralRequestBody(c, 16*1024)
	if err := c.ShouldBindJSON(&req); err != nil {
		if referralBodyTooLarge(err) {
			respondError(c, http.StatusRequestEntityTooLarge, "request_too_large", "request body exceeds 16 KiB")
			return
		}
		respondError(c, http.StatusBadRequest, "invalid_request", "invalid request payload")
		return
	}

	name := strings.TrimSpace(req.Name)
	email := strings.ToLower(strings.TrimSpace(req.Email))
	password := strings.TrimSpace(req.Password)
	code := strings.TrimSpace(req.Code)

	if name == "" {
		respondError(c, http.StatusBadRequest, "name_required", "name is required")
		return
	}

	if email == "" || password == "" {
		respondError(c, http.StatusBadRequest, "missing_credentials", "email and password are required")
		return
	}

	if !allowAuthProbe(c, h.registrationProbeByIP, h.registrationProbeByEmail, email) {
		return
	}

	blacklisted, err := h.store.IsBlacklisted(c.Request.Context(), email)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "blacklist_check_failed", "failed to verify email status")
		return
	}
	if blacklisted {
		respondError(c, http.StatusForbidden, "email_blacklisted", "this email address is blocked")
		return
	}

	if !strings.Contains(email, "@") {
		respondError(c, http.StatusBadRequest, "invalid_email", "email must be a valid address")
		return
	}

	if len(password) < 8 {
		respondError(c, http.StatusBadRequest, "password_too_short", "password must be at least 8 characters")
		return
	}

	if h.emailVerificationEnabled && h.registrationMode != "open" {
		if code == "" {
			respondError(c, http.StatusBadRequest, "verification_required", "verification code is required")
			return
		}

		verification, ok := h.lookupRegistrationVerification(email)
		if !ok {
			respondError(c, http.StatusBadRequest, "verification_required", "verification code is required")
			return
		}

		if verification.code != code {
			respondError(c, http.StatusBadRequest, "invalid_code", "verification code is invalid or expired")
			return
		}
	}

	referralCode, ok := h.registrationReferral(c, req.ReferralCode, email)
	if !ok {
		return
	}

	hashed, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "hash_failure", "failed to secure password")
		return
	}

	user := &store.User{
		Name:         name,
		Email:        email,
		PasswordHash: string(hashed),
		Level:        store.LevelUser,
		Role:         store.RoleUser,
		Groups:       []string{"User", store.OneTimeTrialQuotaGroup},
		// Active must be set explicitly. The column defaults to TRUE in the
		// schema, but CreateUser always writes it, so the zero value would
		// persist an account that login accepts and every protected endpoint
		// then rejects with account_suspended.
		Active: true,
	}

	if h.registrationMode == "open" {
		user.Groups = append(user.Groups, store.EmailOptionalRegistrationGroup)
	}
	if h.registrationMode != "open" && (!h.emailVerificationEnabled || code != "") {
		user.EmailVerified = true
	}

	var createErr error
	if referralCode != "" {
		createErr = h.store.CreateUserWithReferral(c.Request.Context(), user, referralCode)
	} else {
		createErr = h.store.CreateUser(c.Request.Context(), user)
	}
	if err := createErr; err != nil {
		switch {
		case errors.Is(err, store.ErrEmailExists):
			respondError(c, http.StatusConflict, "email_already_exists", "user with this email already exists")
			return
		case errors.Is(err, store.ErrNameExists):
			respondError(c, http.StatusConflict, "name_already_exists", "user with this name already exists")
			return
		case errors.Is(err, store.ErrInvalidName):
			respondError(c, http.StatusBadRequest, "invalid_name", "name is invalid")
			return
		default:
			respondError(c, http.StatusInternalServerError, "user_creation_failed", "failed to create user")
			return
		}
	}
	if err := h.provisionOnboardingEntitlement(c.Request.Context(), user.ID); err != nil {
		slog.Error("failed to provision onboarding entitlement for new account", "err", err, "userID", user.ID)
		respondError(c, http.StatusInternalServerError, "default_entitlement_unavailable", "account was created but its default plan could not be initialized")
		return
	}
	if h.emailVerificationEnabled && h.registrationMode != "open" {
		h.removeRegistrationVerification(email)
	}

	if err := h.enrollEmailOnboarding(c.Request.Context(), user); err != nil {
		slog.Error("welcome enrollment deferred to reconciler")
	}
	message := "registration successful"

	response := gin.H{
		"message": message,
		"user":    sanitizeUser(user, nil),
	}
	c.JSON(http.StatusCreated, response)
}

// respondVerificationLocked reports a spent guess budget. It mirrors the MFA
// lockout response: 429 with the deadline, so a client can say how long to
// wait instead of looking like a rejected code.
func respondVerificationLocked(c *gin.Context, retryAt time.Time) {
	c.JSON(http.StatusTooManyRequests, gin.H{
		"error":   "verification_locked",
		"message": "too many invalid verification attempts, try again later",
		"retryAt": retryAt.UTC(),
	})
}

func (h *handler) verifyEmail(c *gin.Context) {
	if hasQueryParameter(c, "token", "code") {
		respondError(c, http.StatusBadRequest, "token_in_query", "verification code must be sent in the request body")
		return
	}

	var req verificationCodeRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, "invalid_request", "invalid request payload")
		return
	}

	email := strings.ToLower(strings.TrimSpace(req.Email))
	code := strings.TrimSpace(req.Code)

	if email == "" || code == "" {
		respondError(c, http.StatusBadRequest, "invalid_request", "email and verification code are required")
		return
	}

	if len(code) != 6 {
		respondError(c, http.StatusBadRequest, "invalid_code", "verification code must be 6 digits")
		return
	}

	for _, r := range code {
		if r < '0' || r > '9' {
			respondError(c, http.StatusBadRequest, "invalid_code", "verification code must be 6 digits")
			return
		}
	}

	if verification, ok := h.lookupEmailVerification(email); ok {
		// This branch returns a session on success, so an unbounded guess loop
		// is a way into an existing account. Check the lockout before comparing.
		if now := time.Now(); now.Before(verification.lockedUntil) {
			respondVerificationLocked(c, verification.lockedUntil)
			return
		}

		if verification.code != code {
			if lockedUntil := h.recordEmailVerificationFailure(email); !lockedUntil.IsZero() && time.Now().Before(lockedUntil) {
				respondVerificationLocked(c, lockedUntil)
				return
			}
			respondError(c, http.StatusBadRequest, "invalid_code", "verification code is invalid or expired")
			return
		}

		user, err := h.store.GetUserByID(c.Request.Context(), verification.userID)
		if err != nil {
			slog.Error("failed to load user for email verification", "err", err, "userID", verification.userID)
			respondError(c, http.StatusInternalServerError, "verification_failed", "failed to verify email")
			return
		}

		if !user.Active {
			respondError(c, http.StatusForbidden, "account_suspended", "account is disabled")
			return
		}
		if !strings.EqualFold(strings.TrimSpace(user.Email), verification.email) {
			h.removeEmailVerification(email)
			respondError(c, http.StatusBadRequest, "invalid_code", "verification code is invalid or expired")
			return
		}

		if !user.EmailVerified {
			user.EmailVerified = true
			if err := h.store.UpdateUser(c.Request.Context(), user); err != nil {
				slog.Error("failed to update user during email verification", "err", err, "userID", user.ID)
				respondError(c, http.StatusInternalServerError, "verification_failed", "failed to verify email")
				return
			}
			// Verification authenticates the account only. New accounts remain on
			// the limited FREE plan until they explicitly select Pro or a custom
			// team arrangement; there is no onboarding trial.
		}

		h.removeEmailVerification(email)

		sessionToken, expiresAt, err := h.createSession(user.ID)
		if err != nil {
			respondError(c, http.StatusInternalServerError, "session_creation_failed", "failed to create session")
			return
		}

		h.setSessionCookie(c, sessionToken, expiresAt)

		c.JSON(http.StatusOK, gin.H{
			"message":   "email verified",
			"token":     sessionToken,
			"expiresAt": expiresAt.UTC(),
			"user":      sanitizeUser(user, nil),
		})
		return
	}

	pending, ok := h.lookupRegistrationVerification(email)
	if ok {
		if now := time.Now(); now.Before(pending.lockedUntil) {
			respondVerificationLocked(c, pending.lockedUntil)
			return
		}
	}
	if !ok || pending.code != code {
		if lockedUntil := h.recordRegistrationVerificationFailure(email); !lockedUntil.IsZero() && time.Now().Before(lockedUntil) {
			respondVerificationLocked(c, lockedUntil)
			return
		}
		respondError(c, http.StatusBadRequest, "invalid_code", "verification code is invalid or expired")
		return
	}

	if !h.markRegistrationVerified(email) {
		respondError(c, http.StatusBadRequest, "invalid_code", "verification code is invalid or expired")
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "verification successful", "verified": true})
}

func (h *handler) sendEmailVerification(c *gin.Context) {
	if h.registrationMode == "open" {
		respondError(c, http.StatusConflict, "email_verification_disabled", "registration email verification is temporarily disabled")
		return
	}
	if hasQueryParameter(c, "email") {
		respondError(c, http.StatusBadRequest, "email_in_query", "email must be sent in the request body")
		return
	}

	if !h.emailVerificationEnabled {
		c.JSON(http.StatusOK, gin.H{"message": "verification email sent"})
		return
	}

	var req verificationSendRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, "invalid_request", "invalid request payload")
		return
	}

	email := strings.ToLower(strings.TrimSpace(req.Email))
	if email == "" {
		respondError(c, http.StatusBadRequest, "invalid_email", "email must be a valid address")
		return
	}

	// 与线上 SMTP 配置对齐：统一使用 10s 的超时控制
	ctx, cancel := context.WithTimeout(c.Request.Context(), 10*time.Second)
	defer cancel()

	// 基础邮箱校验，避免明显无效地址触发外发
	if !strings.Contains(email, "@") {
		respondError(c, http.StatusBadRequest, "invalid_email", "email must be a valid address")
		return
	}

	// Shares register()'s limiter pair: send and register both answer
	// email_already_exists, so a caller working around one endpoint's
	// budget by switching to the other must not get a fresh one.
	if !allowAuthProbe(c, h.registrationProbeByIP, h.registrationProbeByEmail, email) {
		return
	}

	blacklisted, err := h.store.IsBlacklisted(c.Request.Context(), email)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "blacklist_check_failed", "failed to verify email status")
		return
	}
	if blacklisted {
		respondError(c, http.StatusForbidden, "email_blacklisted", "this email address is blocked")
		return
	}

	user, err := h.store.GetUserByEmail(ctx, email)
	if err == nil {
		if strings.TrimSpace(user.Email) == "" {
			respondError(c, http.StatusBadRequest, "invalid_email", "email must be a valid address")
			return
		}

		if user.EmailVerified {
			respondError(c, http.StatusConflict, "email_already_exists", "email is already registered")
			return
		}

		if err := h.enqueueEmailVerification(ctx, requestLocale(c), user); err != nil {
			slog.Error("failed to send verification email", "err", err, "email", user.Email)
			if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
				respondError(c, http.StatusGatewayTimeout, "smtp_timeout", "email sending timed out")
			} else {
				respondError(c, http.StatusInternalServerError, "verification_failed", "verification email could not be sent")
			}
			return
		}

		c.JSON(http.StatusOK, gin.H{"message": "verification email sent"})
		return
	}

	if err != nil && !errors.Is(err, store.ErrUserNotFound) {
		respondError(c, http.StatusInternalServerError, "verification_failed", "verification email could not be sent")
		return
	}

	if _, err := h.issueRegistrationVerification(ctx, requestLocale(c), email); err != nil {
		slog.Error("failed to issue registration verification", "err", err, "email", email)
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			respondError(c, http.StatusGatewayTimeout, "smtp_timeout", "email sending timed out")
		} else {
			respondError(c, http.StatusInternalServerError, "verification_failed", "verification email could not be sent")
		}
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "verification email sent"})
}

func (h *handler) requestPasswordReset(c *gin.Context) {
	if hasQueryParameter(c, "email") {
		respondError(c, http.StatusBadRequest, "email_in_query", "email must be sent in the request body")
		return
	}

	var req passwordResetRequestBody
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, "invalid_request", "invalid request payload")
		return
	}

	email := strings.ToLower(strings.TrimSpace(req.Email))
	if email == "" {
		respondError(c, http.StatusBadRequest, "email_required", "email is required")
		return
	}

	user, err := h.store.GetUserByEmail(c.Request.Context(), email)
	if err != nil {
		if errors.Is(err, store.ErrUserNotFound) {
			c.JSON(http.StatusAccepted, gin.H{"message": "if the account exists a reset email will be sent"})
			return
		}
		respondError(c, http.StatusInternalServerError, "password_reset_failed", "failed to initiate password reset")
		return
	}

	if strings.TrimSpace(user.Email) == "" || !user.EmailVerified {
		c.JSON(http.StatusAccepted, gin.H{"message": "if the account exists a reset email will be sent"})
		return
	}
	if h.isReadOnlyAccount(user) {
		respondError(c, http.StatusForbidden, "read_only_account", "demo account cannot change password")
		return
	}

	if err := h.enqueuePasswordReset(c.Request.Context(), requestLocale(c), user); err != nil {
		slog.Error("failed to send password reset email", "err", err, "email", user.Email)
		respondError(c, http.StatusInternalServerError, "password_reset_failed", "failed to initiate password reset")
		return
	}

	c.JSON(http.StatusAccepted, gin.H{"message": "if the account exists a reset email will be sent"})
}

func (h *handler) confirmPasswordReset(c *gin.Context) {
	if hasQueryParameter(c, "token", "password") {
		respondError(c, http.StatusBadRequest, "credentials_in_query", "sensitive credentials must not be sent in the query string")
		return
	}

	var req passwordResetConfirmRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, "invalid_request", "invalid request payload")
		return
	}

	token := strings.TrimSpace(req.Token)
	password := strings.TrimSpace(req.Password)

	if token == "" || password == "" {
		respondError(c, http.StatusBadRequest, "invalid_request", "token and password are required")
		return
	}

	if len(password) < 8 {
		respondError(c, http.StatusBadRequest, "password_too_short", "password must be at least 8 characters")
		return
	}

	challenge, err := h.store.GetPasswordRecoveryChallengeByTokenHash(c.Request.Context(), passwordResetTokenHash(token))
	if errors.Is(err, store.ErrPasswordRecoveryInvalid) {
		respondError(c, http.StatusBadRequest, "invalid_token", "reset token is invalid or expired")
		return
	}
	if err != nil {
		respondError(c, http.StatusInternalServerError, "password_reset_failed", "failed to load password reset challenge")
		return
	}
	if challenge == nil || !challenge.ExpiresAt.After(time.Now()) || !challenge.LockedUntil.IsZero() && time.Now().Before(challenge.LockedUntil) {
		respondError(c, http.StatusBadRequest, "invalid_token", "reset token is invalid or expired")
		return
	}

	user, err := h.store.GetUserByID(c.Request.Context(), challenge.UserID)
	if err != nil {
		slog.Error("failed to load user for password reset", "err", err, "userID", challenge.UserID)
		respondError(c, http.StatusInternalServerError, "password_reset_failed", "failed to reset password")
		return
	}

	if !user.Active {
		respondError(c, http.StatusForbidden, "account_suspended", "account is disabled")
		return
	}
	if !strings.EqualFold(strings.TrimSpace(user.Email), challenge.Email) {
		_ = h.store.InvalidatePasswordRecoveryChallenge(c.Request.Context(), challenge.ID, time.Now().UTC())
		respondError(c, http.StatusBadRequest, "invalid_token", "reset token is invalid or expired")
		return
	}
	if h.isReadOnlyAccount(user) {
		_ = h.store.InvalidatePasswordRecoveryChallenge(c.Request.Context(), challenge.ID, time.Now().UTC())
		respondError(c, http.StatusForbidden, "read_only_account", "demo account cannot change password")
		return
	}

	hashed, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "password_reset_failed", "failed to reset password")
		return
	}

	if err := h.store.CompletePasswordRecovery(c.Request.Context(), challenge.ID, string(hashed), time.Now().UTC()); err != nil {
		if errors.Is(err, store.ErrPasswordRecoveryInvalid) {
			respondError(c, http.StatusBadRequest, "invalid_token", "reset token is invalid or expired")
			return
		}
		slog.Error("failed to update user during password reset", "err", err, "userID", user.ID)
		respondError(c, http.StatusInternalServerError, "password_reset_failed", "failed to reset password")
		return
	}

	sessionToken, expiresAt, err := h.createSession(user.ID)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "session_creation_failed", "failed to create session")
		return
	}

	h.setSessionCookie(c, sessionToken, expiresAt)

	c.JSON(http.StatusOK, gin.H{
		"message":   "password reset successful",
		"token":     sessionToken,
		"expiresAt": expiresAt.UTC(),
		"user":      sanitizeUser(user, nil),
	})
}

var allowedPermissionMatrixRoles = map[string]struct{}{
	store.RoleRoot:     {},
	store.RoleOperator: {},
	store.RoleUser:     {},
	store.RoleReadOnly: {},
	store.RoleAdmin:    {},
}

var assignableUserRoles = map[string]struct{}{
	store.RoleAdmin:    {},
	store.RoleOperator: {},
	store.RoleUser:     {},
	store.RoleReadOnly: {},
}

func (h *handler) getAdminSettings(c *gin.Context) {
	if _, ok := h.requireAdminPermission(c, permissionAdminSettingsRead); !ok {
		return
	}
	settings, err := service.GetAdminSettings(c.Request.Context())
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, service.ErrServiceDBNotInitialized) {
			status = http.StatusServiceUnavailable
		}
		c.JSON(status, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"version": settings.Version,
		"matrix":  settings.Matrix,
	})
}

func (h *handler) updateAdminSettings(c *gin.Context) {
	adminUser, ok := h.requireAdminPermission(c, permissionAdminSettingsWrite)
	if !ok {
		return
	}
	if h.isReadOnlyAccount(adminUser) {
		respondError(c, http.StatusForbidden, "read_only_account", "demo account is read-only")
		return
	}

	var req struct {
		Version uint64                     `json:"version"`
		Matrix  map[string]map[string]bool `json:"matrix"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	normalized, err := normalizeAdminMatrix(req.Matrix)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	updated, err := service.SaveAdminSettings(c.Request.Context(), service.AdminSettings{
		Version: req.Version,
		Matrix:  normalized,
	})
	if err != nil {
		if errors.Is(err, service.ErrAdminSettingsVersionConflict) {
			c.JSON(http.StatusConflict, gin.H{
				"error":   err.Error(),
				"version": updated.Version,
				"matrix":  updated.Matrix,
			})
			return
		}
		status := http.StatusInternalServerError
		if errors.Is(err, service.ErrServiceDBNotInitialized) {
			status = http.StatusServiceUnavailable
		}
		c.JSON(status, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"version": updated.Version,
		"matrix":  updated.Matrix,
	})
}

func normalizeAdminMatrix(in map[string]map[string]bool) (map[string]map[string]bool, error) {
	if in == nil {
		return make(map[string]map[string]bool), nil
	}
	out := make(map[string]map[string]bool, len(in))
	for module, roles := range in {
		moduleKey := strings.TrimSpace(module)
		if moduleKey == "" {
			return nil, errors.New("module key cannot be empty")
		}
		if roles == nil {
			out[moduleKey] = make(map[string]bool)
			continue
		}
		normalizedRoles := make(map[string]bool, len(roles))
		for role, enabled := range roles {
			key := strings.ToLower(strings.TrimSpace(role))
			if key == "" {
				return nil, errors.New("role cannot be empty")
			}
			if _, ok := allowedPermissionMatrixRoles[key]; !ok {
				return nil, fmt.Errorf("unsupported role: %s", role)
			}
			normalizedRoles[key] = enabled
		}
		out[moduleKey] = normalizedRoles
	}
	return out, nil
}

func (h *handler) login(c *gin.Context) {
	if hasQueryParameter(c, "username", "password", "identifier", "totp") {
		respondError(c, http.StatusBadRequest, "credentials_in_query", "sensitive credentials must not be sent in the query string")
		return
	}

	var req loginRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, "invalid_request", "invalid request payload")
		return
	}

	identifier := strings.TrimSpace(req.Identifier)
	if identifier == "" {
		identifier = strings.TrimSpace(req.Account)
	}
	if identifier == "" {
		identifier = strings.TrimSpace(req.Username)
	}
	if identifier == "" {
		identifier = strings.TrimSpace(req.Email)
	}

	password := strings.TrimSpace(req.Password)
	totpCode := strings.TrimSpace(req.TOTPCode)

	if identifier == "" {
		respondError(c, http.StatusBadRequest, "missing_credentials", "identifier is required")
		return
	}

	// Case-fold only for the rate-limit key: findUserByIdentifier below
	// keeps its existing exact-identifier lookup semantics unchanged.
	if !allowAuthProbe(c, h.loginAttemptsByIP, h.loginAttemptsByIdentifier, strings.ToLower(identifier)) {
		return
	}

	user, err := h.findUserByIdentifier(c.Request.Context(), identifier)
	if err != nil {
		if errors.Is(err, store.ErrUserNotFound) {
			respondError(c, http.StatusNotFound, "user_not_found", "user not found")
			return
		}
		respondError(c, http.StatusInternalServerError, "authentication_failed", "failed to authenticate user")
		return
	}
	if err := h.ensureReviewProxyUUID(c.Request.Context(), user); err != nil {
		respondError(c, http.StatusInternalServerError, "proxy_uuid_provision_failed", "failed to provision proxy UUID")
		return
	}
	if !store.HasReviewAccess(user) && h.rejectIfBillingSuspended(c, user.ID) {
		return
	}

	if password != "" {
		if bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(password)) != nil {
			respondError(c, http.StatusUnauthorized, "invalid_credentials", "invalid credentials")
			return
		}
	} else {
		if totpCode == "" {
			respondError(c, http.StatusBadRequest, "missing_credentials", "totp code is required")
			return
		}
		if !strings.EqualFold(strings.TrimSpace(user.Email), identifier) {
			respondError(c, http.StatusUnauthorized, "password_required", "password required for this identifier")
			return
		}
	}

	if !user.Active {
		respondError(c, http.StatusForbidden, "account_suspended", "account is disabled")
		return
	}
	if strings.TrimSpace(user.Email) != "" && !store.AccountAccessVerified(user) {
		respondError(c, http.StatusUnauthorized, "email_not_verified", "email must be verified before login")
		return
	}
	if user.ArchivedAt != nil {
		if err := h.enqueueReactivationCode(c.Request.Context(), user, requestLocale(c)); err != nil {
			respondError(c, http.StatusInternalServerError, "reactivation_failed", "failed to send account reactivation email")
			return
		}
		c.JSON(http.StatusForbidden, gin.H{"error": "account_archived", "message": "account archived; check email to reactivate", "reactivationRequired": true})
		return
	}

	// Demo/read-only account explicitly disables MFA to keep the roaming
	// experience simple while write operations remain blocked by policy.
	if h.isReadOnlyAccount(user) {
		if user.MFAEnabled || strings.TrimSpace(user.MFATOTPSecret) != "" || !user.MFASecretIssuedAt.IsZero() || !user.MFAConfirmedAt.IsZero() {
			user.MFATOTPSecret = ""
			user.MFAEnabled = false
			user.MFASecretIssuedAt = time.Time{}
			user.MFAConfirmedAt = time.Time{}
			if err := h.store.UpdateUser(c.Request.Context(), user); err != nil {
				slog.Warn("failed to reset mfa state for read-only account", "err", err, "userID", user.ID)
			}
		}
	}

	if user.MFAEnabled {
		if totpCode == "" {
			mfaTicket, err := h.createMFAChallenge(user.ID)
			if err != nil {
				respondError(c, http.StatusInternalServerError, "mfa_challenge_creation_failed", "failed to create mfa challenge")
				return
			}
			c.JSON(http.StatusOK, gin.H{
				"message":      "mfa required",
				"mfaRequired":  true,
				"mfa_required": true,
				"mfaMethod":    "totp",
				"mfa_method":   "totp",
				"mfaTicket":    mfaTicket,
				"mfa_ticket":   mfaTicket,
				// Kept for backward compatibility with existing clients.
				"mfaToken": mfaTicket,
			})
			return
		}

		valid, err := totp.ValidateCustom(totpCode, user.MFATOTPSecret, time.Now().UTC(), totp.ValidateOpts{
			Period:    30,
			Skew:      1,
			Digits:    otp.DigitsSix,
			Algorithm: otp.AlgorithmSHA1,
		})
		if err != nil {
			respondError(c, http.StatusInternalServerError, "invalid_mfa_code", "invalid totp code")
			return
		}
		if !valid {
			respondError(c, http.StatusUnauthorized, "invalid_mfa_code", "invalid totp code")
			return
		}

		h.touchUserActivity(c.Request.Context(), user)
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
		return
	}

	h.touchUserActivity(c.Request.Context(), user)
	token, expiresAt, err := h.createSession(user.ID)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "session_creation_failed", "failed to create session")
		return
	}

	h.setSessionCookie(c, token, expiresAt)

	response := gin.H{
		"message":      "login successful",
		"token":        token,
		"access_token": token,
		"expiresAt":    expiresAt.UTC(),
		"expires_in":   int64(time.Until(expiresAt).Seconds()),
		"mfaRequired":  false,
		"mfa_required": false,
		"user":         sanitizeUser(user, nil),
	}

	if !h.isReadOnlyAccount(user) {
		if challengeToken, err := h.createMFAChallenge(user.ID); err != nil {
			slog.Error("failed to create mfa challenge during login", "err", err, "userID", user.ID)
		} else {
			response["mfaToken"] = challengeToken
		}
	}

	c.JSON(http.StatusOK, response)
}

func (h *handler) verifyMFALogin(c *gin.Context) {
	var req struct {
		MFATicket string `json:"mfa_ticket"`
		MFAToken  string `json:"mfaToken"`
		Code      string `json:"code"`
		TOTPCode  string `json:"totpCode"`
		Method    string `json:"method"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, "invalid_request", "invalid request payload")
		return
	}

	mfaTicket := strings.TrimSpace(req.MFATicket)
	if mfaTicket == "" {
		mfaTicket = strings.TrimSpace(req.MFAToken)
	}
	if mfaTicket == "" {
		respondError(c, http.StatusBadRequest, "mfa_ticket_required", "mfa ticket is required")
		return
	}

	code := strings.TrimSpace(req.Code)
	if code == "" {
		code = strings.TrimSpace(req.TOTPCode)
	}
	if code == "" {
		respondError(c, http.StatusBadRequest, "mfa_code_required", "totp code is required")
		return
	}

	method := strings.ToLower(strings.TrimSpace(req.Method))
	if method == "" {
		method = "totp"
	}
	if method != "totp" && method != "recovery_code" {
		respondError(c, http.StatusBadRequest, "unsupported_mfa_method", "unsupported mfa method")
		return
	}

	challenge, ok := h.lookupMFAChallenge(mfaTicket)
	if !ok {
		respondError(c, http.StatusUnauthorized, "invalid_mfa_ticket", "mfa ticket is invalid or expired")
		return
	}

	user, err := h.store.GetUserByID(c.Request.Context(), challenge.userID)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "authentication_failed", "failed to authenticate user")
		return
	}
	if !user.Active {
		respondError(c, http.StatusForbidden, "account_suspended", "account is disabled")
		return
	}
	if !user.MFAEnabled {
		respondError(c, http.StatusBadRequest, "mfa_not_enabled", "multi-factor authentication is not enabled")
		return
	}

	switch method {
	case "totp":
		valid, err := totp.ValidateCustom(code, user.MFATOTPSecret, time.Now().UTC(), totp.ValidateOpts{
			Period:    30,
			Skew:      1,
			Digits:    otp.DigitsSix,
			Algorithm: otp.AlgorithmSHA1,
		})
		if err != nil {
			respondError(c, http.StatusInternalServerError, "invalid_mfa_code", "invalid totp code")
			return
		}
		if !valid {
			respondError(c, http.StatusUnauthorized, "invalid_mfa_code", "invalid totp code")
			return
		}
	case "recovery_code":
		if !allowAuthProbe(c, h.mfaRecoveryByIP, h.mfaRecoveryByUser, user.ID) {
			return
		}
		normalized := normalizeMFARecoveryCode(code)
		if len(normalized) < minMFARecoveryCodeLength {
			respondError(c, http.StatusUnauthorized, "invalid_mfa_code", "invalid recovery code")
			return
		}
		now := time.Now().UTC()
		codes, err := h.store.ListMFARecoveryCodes(c.Request.Context(), user.ID, now)
		if err != nil {
			respondError(c, http.StatusInternalServerError, "mfa_recovery_unavailable", "failed to verify recovery code")
			return
		}
		for _, recoveryCode := range codes {
			if now.Before(recoveryCode.LockedUntil) {
				respondError(c, http.StatusTooManyRequests, "rate_limited", "too many attempts, please try again later")
				return
			}
		}
		var recoveryCodeID string
		for _, recoveryCode := range codes {
			if bcrypt.CompareHashAndPassword([]byte(recoveryCode.CodeHash), []byte(normalized)) == nil {
				recoveryCodeID = recoveryCode.ID
				break
			}
		}
		if recoveryCodeID == "" {
			lockedUntil, err := h.store.RecordMFARecoveryCodeFailure(c.Request.Context(), user.ID, now, maxMFAVerificationAttempts, mfaRecoveryCodeLockout)
			if err != nil && !errors.Is(err, store.ErrMFARecoveryCodeInvalid) {
				respondError(c, http.StatusInternalServerError, "mfa_recovery_unavailable", "failed to record recovery attempt")
				return
			}
			if !lockedUntil.IsZero() {
				respondError(c, http.StatusTooManyRequests, "rate_limited", "too many attempts, please try again later")
				return
			}
			respondError(c, http.StatusUnauthorized, "invalid_mfa_code", "invalid recovery code")
			return
		}
		if err := h.store.ConsumeMFARecoveryCode(c.Request.Context(), user.ID, recoveryCodeID, now); err != nil {
			if errors.Is(err, store.ErrMFARecoveryCodeInvalid) {
				respondError(c, http.StatusUnauthorized, "invalid_mfa_code", "invalid recovery code")
				return
			}
			respondError(c, http.StatusInternalServerError, "mfa_recovery_unavailable", "failed to consume recovery code")
			return
		}
	}

	h.removeMFAChallenge(mfaTicket)

	token, expiresAt, err := h.createSession(user.ID, store.MFAFingerprint(user.MFATOTPSecret))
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

type tokenRefreshRequest struct {
	RefreshToken string `json:"refresh_token"`
}

func (h *handler) refreshToken(c *gin.Context) {
	if h.tokenService == nil {
		respondError(c, http.StatusServiceUnavailable, "token_service_unavailable", "token service is not configured")
		return
	}

	var req tokenRefreshRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, "invalid_request", "invalid request payload")
		return
	}

	// Refresh access token
	accessToken, err := h.tokenService.RefreshAccessToken(req.RefreshToken)
	if err != nil {
		respondError(c, http.StatusUnauthorized, "invalid_refresh_token", "invalid or expired refresh token")
		return
	}

	claims, err := h.tokenService.ValidateAccessToken(accessToken)
	if err != nil {
		respondError(c, http.StatusUnauthorized, "invalid_refresh_token", "invalid or expired refresh token")
		return
	}
	user, err := h.store.GetUserByID(c.Request.Context(), claims.UserID)
	if err != nil {
		respondError(c, http.StatusUnauthorized, "invalid_refresh_token", "account is unavailable")
		return
	}
	if !user.Active || user.ArchivedAt != nil {
		respondError(c, http.StatusForbidden, "account_suspended", "account is disabled")
		return
	}
	if err := h.ensureReviewProxyUUID(c.Request.Context(), user); err != nil {
		respondError(c, http.StatusInternalServerError, "proxy_uuid_provision_failed", "failed to provision proxy UUID")
		return
	}
	if !store.HasReviewAccess(user) && h.rejectIfBillingSuspended(c, user.ID) {
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"access_token": accessToken,
		"token_type":   "Bearer",
		"expires_in":   int64(h.tokenService.GetAccessTokenExpiry().Seconds()),
	})
}

type tokenExchangeRequest struct {
	ExchangeCode    string `json:"exchange_code"`
	Action          string `json:"action"`
	EnrollmentToken string `json:"enrollment_token"`
	Code            string `json:"code"`
}

func (h *handler) exchangeToken(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	var req tokenExchangeRequest
	limitReferralRequestBody(c, 4096)
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, "invalid_request", "invalid request payload")
		return
	}

	if req.Action != "" {
		h.oauthEnrollmentAction(c, req)
		return
	}
	if handoff, ok := strings.CutPrefix(req.ExchangeCode, "bind_"); ok {
		h.exchangeOAuthEnrollment(c, handoff)
		return
	}
	key, browserHash, valid := parseOAuthBrowserCode(c, req.ExchangeCode)
	if !valid {
		respondError(c, http.StatusUnauthorized, "invalid_exchange_code", "invalid or expired exchange code")
		return
	}

	if browserHash != "" {
		key = oauthRecordKey("session", key+browserHash)
	}
	sessionToken, _, ok, err := h.consumeOAuthExchangeCode(c.Request.Context(), key)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "exchange_code_lookup_failed", "failed to load exchange code")
		return
	}
	if !ok {
		respondError(c, http.StatusUnauthorized, "invalid_exchange_code", "invalid or expired exchange code")
		return
	}

	sess, ok := h.lookupSession(sessionToken)
	if !ok {
		respondError(c, http.StatusUnauthorized, "invalid_exchange_code", "exchange session is invalid or expired")
		return
	}

	user, err := h.store.GetUserByID(c.Request.Context(), sess.userID)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "session_user_lookup_failed", "failed to load session user")
		return
	}
	if !user.Active || user.ArchivedAt != nil {
		respondError(c, http.StatusForbidden, "account_suspended", "account is disabled")
		return
	}
	if err := h.ensureReviewProxyUUID(c.Request.Context(), user); err != nil {
		respondError(c, http.StatusInternalServerError, "proxy_uuid_provision_failed", "failed to provision proxy UUID")
		return
	}
	if !store.HasReviewAccess(user) && h.rejectIfBillingSuspended(c, user.ID) {
		return
	}

	expiresIn := int64(time.Until(sess.expiresAt).Seconds())
	if expiresIn < 0 {
		expiresIn = 0
	}

	c.JSON(http.StatusOK, gin.H{
		"token":        sessionToken,
		"access_token": sessionToken,
		"token_type":   "Bearer",
		"expiresAt":    sess.expiresAt.UTC(),
		"expires_in":   expiresIn,
		"user":         sanitizeUser(user, nil),
	})
}

func (h *handler) findUserByIdentifier(ctx context.Context, identifier string) (*store.User, error) {
	user, err := h.store.GetUserByName(ctx, identifier)
	if err == nil {
		return user, nil
	}
	if err != nil && !errors.Is(err, store.ErrUserNotFound) {
		return nil, err
	}
	return h.store.GetUserByEmail(ctx, identifier)
}

func (h *handler) session(c *gin.Context) {
	token := extractToken(c.GetHeader("Authorization"))
	if token == "" {
		if value := c.Query("token"); value != "" {
			token = value
		}
	}
	if token == "" {
		if cookie, err := c.Cookie(sessionCookieName); err == nil {
			cookie = strings.TrimSpace(cookie)
			if cookie != "" {
				token = cookie
			}
		}
	}
	if token == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "session token required"})
		return
	}

	sess, ok := h.lookupSession(token)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "session not found"})
		return
	}

	user, err := h.store.GetUserByID(c.Request.Context(), sess.userID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load session user"})
		return
	}
	if err := h.ensureReviewProxyUUID(c.Request.Context(), user); err != nil {
		respondError(c, http.StatusInternalServerError, "proxy_uuid_provision_failed", "failed to provision proxy UUID")
		return
	}
	if !store.HasReviewAccess(user) && h.rejectIfBillingSuspended(c, user.ID) {
		return
	}

	sanitized, err := h.buildSessionUser(c.Request.Context(), h.resolveTenantHost(c), user)
	if err != nil {
		if errors.Is(err, store.ErrTenantNotFound) {
			c.JSON(http.StatusOK, gin.H{"user": sanitizeUser(user, nil)})
			return
		}
		respondError(c, http.StatusInternalServerError, "session_tenant_resolution_failed", "failed to resolve tenant session context")
		return
	}

	c.JSON(http.StatusOK, gin.H{"user": sanitized})
}

func (h *handler) deleteSession(c *gin.Context) {
	token := extractToken(c.GetHeader("Authorization"))
	if token == "" {
		if value := c.Query("token"); value != "" {
			token = value
		}
	}
	if token == "" {
		if cookie, err := c.Cookie(sessionCookieName); err == nil {
			cookie = strings.TrimSpace(cookie)
			if cookie != "" {
				token = cookie
			}
		}
	}
	if token == "" {
		c.Status(http.StatusNoContent)
		return
	}

	h.removeSession(token)
	c.Status(http.StatusNoContent)
}

func (h *handler) requireAuthenticatedUser(c *gin.Context) (*store.User, bool) {
	token := extractToken(c.GetHeader("Authorization"))
	if token == "" {
		if value := c.Query("token"); value != "" {
			token = value
		}
	}
	if token == "" {
		if cookie, err := c.Cookie(sessionCookieName); err == nil {
			candidate := strings.TrimSpace(cookie)
			if candidate != "" {
				token = candidate
			}
		}
	}

	if token == "" {
		respondError(c, http.StatusUnauthorized, "session_token_required", "session token is required")
		return nil, false
	}

	sess, ok := h.lookupSession(token)
	if !ok {
		respondError(c, http.StatusUnauthorized, "invalid_session", "session token is invalid or expired")
		return nil, false
	}

	user, err := h.store.GetUserByID(c.Request.Context(), sess.userID)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "session_user_lookup_failed", "failed to load session user")
		return nil, false
	}
	if !store.HasReviewAccess(user) && h.rejectIfBillingSuspended(c, user.ID) {
		return nil, false
	}

	// Accounts disabled after login may still hold a valid session, but
	// every authenticated feature is locked, matching auth.RequireActiveUser on
	// the token-middleware groups. This is the single choke point for handlers
	// that authenticate in-handler (account usage/billing, config sync, etc.).
	if !user.Active {
		respondError(c, http.StatusForbidden, "account_suspended", "your account has been suspended")
		return nil, false
	}
	h.touchUserActivity(c.Request.Context(), user)

	return user, true
}

// rejectIfBillingSuspended enforces the same billing-arrears suspension
// (suspend_state, promoted by billing-service's SuspendSyncer after a 3-day
// grace — P1.5) as auth.RequireActiveUser, for handlers that authenticate
// in-handler via requireAuthenticatedUser rather than the token middleware.
func (h *handler) rejectIfBillingSuspended(c *gin.Context, userID string) bool {
	quota, err := h.store.GetAccountQuotaState(c.Request.Context(), userID)
	if err != nil && !errors.Is(err, store.ErrUserNotFound) {
		respondError(c, http.StatusServiceUnavailable, "billing_state_unavailable", "failed to load billing suspension state")
		return true
	}
	if quota != nil && quota.SuspendState == "suspended" {
		respondError(c, http.StatusForbidden, "account_suspended", "your account has been suspended")
		return true
	}
	return false
}

func (h *handler) createSession(userID string, factorFingerprint ...string) (string, time.Time, error) {
	token, err := h.newRandomToken()
	if err != nil {
		return "", time.Time{}, err
	}
	ttl := h.sessionTTL
	if ttl <= 0 {
		ttl = defaultSessionTTL
	}
	expiresAt := time.Now().Add(ttl)

	if len(factorFingerprint) > 0 {
		if err := h.store.CreateMFASession(context.Background(), token, userID, factorFingerprint[0], expiresAt); err != nil {
			return "", time.Time{}, err
		}
	} else if err := h.store.CreateSession(context.Background(), token, userID, expiresAt); err != nil {
		return "", time.Time{}, err
	}
	return token, expiresAt, nil
}

func (h *handler) setSessionCookie(c *gin.Context, token string, expiresAt time.Time) {
	maxAge := int(time.Until(expiresAt).Seconds())
	if maxAge < 0 {
		maxAge = 0
	}
	secure := requestIsHTTPS(c)
	c.SetSameSite(http.SameSiteLaxMode)

	domain := h.cookieDomainFor(c)
	c.SetCookie(sessionCookieName, token, maxAge, "/", domain, secure, true)
}

func requestIsHTTPS(c *gin.Context) bool {
	if c == nil || c.Request == nil {
		return false
	}
	if c.Request.TLS != nil {
		return true
	}
	forwardedProto := strings.TrimSpace(strings.Split(c.GetHeader("X-Forwarded-Proto"), ",")[0])
	return strings.EqualFold(forwardedProto, "https")
}

// cookieDomainFor returns the Domain attribute for the session cookie, or the
// empty string for a host-only cookie.
//
// The registrable domain of publicUrl is only usable when the request actually
// came through a host under it. A browser silently discards a cookie whose
// Domain does not domain-match the host that served the response, so an
// environment reached under a different domain than the one publicUrl names --
// UAT answers on *.onwalk.net while the config template still says
// accounts.svc.plus -- would sign the user in and hand back a cookie the
// browser drops on the floor, leaving every later request unauthenticated.
// Falling back to a host-only cookie keeps that environment working instead of
// depending on the config being right.
func (h *handler) cookieDomainFor(c *gin.Context) string {
	domain := h.getCookieDomain()
	if domain == "" {
		return ""
	}
	host := requestHost(c)
	if host == "" {
		return ""
	}
	if !domainMatches(host, domain) {
		return ""
	}
	return domain
}

// requestHost is the host the browser addressed, which behind the edge gateway
// is the forwarded host rather than the upstream one this process was reached
// on.
func requestHost(c *gin.Context) string {
	if c == nil || c.Request == nil {
		return ""
	}
	for _, headerName := range []string{"X-Forwarded-Host", "X-Original-Host", "X-Host"} {
		if candidate := normalizeCookieHost(c.GetHeader(headerName)); candidate != "" {
			return candidate
		}
	}
	return normalizeCookieHost(c.Request.Host)
}

func normalizeCookieHost(raw string) string {
	host := strings.TrimSpace(raw)
	if host == "" {
		return ""
	}
	// A forwarded header may carry a comma-separated chain; the first entry is
	// the host the browser used.
	if comma := strings.Index(host, ","); comma >= 0 {
		host = strings.TrimSpace(host[:comma])
	}
	if withoutPort, _, err := net.SplitHostPort(host); err == nil {
		host = withoutPort
	}
	return strings.ToLower(strings.Trim(host, "."))
}

func domainMatches(host, domain string) bool {
	suffix := strings.ToLower(strings.TrimPrefix(domain, "."))
	if suffix == "" {
		return false
	}
	return host == suffix || strings.HasSuffix(host, "."+suffix)
}

func (h *handler) getCookieDomain() string {
	if h.publicURL == "" {
		return ""
	}
	u, err := url.Parse(h.publicURL)
	if err != nil {
		return ""
	}
	host := strings.Split(u.Hostname(), ":")[0]
	if host == "localhost" || host == "127.0.0.1" {
		return ""
	}
	parts := strings.Split(host, ".")
	if len(parts) >= 2 {
		return "." + strings.Join(parts[len(parts)-2:], ".")
	}
	return ""
}

func (h *handler) lookupSession(token string) (session, bool) {
	userID, expiresAt, err := h.store.GetSession(context.Background(), token)
	if err != nil {
		return session{}, false
	}
	return session{userID: userID, expiresAt: expiresAt}, true
}

func (h *handler) removeSession(token string) {
	h.store.DeleteSession(context.Background(), token)
}

func (h *handler) issueOAuthExchangeCode(ctx context.Context, sessionToken string, sessionExpiresAt time.Time, browserHash string) (string, time.Time, error) {
	code, err := h.newRandomToken()
	if err != nil {
		return "", time.Time{}, err
	}

	expiresAt := time.Now().Add(h.oauthExchangeTTL)
	if h.oauthExchangeTTL <= 0 {
		expiresAt = time.Now().Add(defaultOAuthExchangeCodeTTL)
	}
	if !sessionExpiresAt.IsZero() && sessionExpiresAt.Before(expiresAt) {
		expiresAt = sessionExpiresAt
	}

	key := code
	if browserHash != "" {
		key = oauthRecordKey("session", key+browserHash)
	}
	if err := h.store.CreateOAuthExchangeCode(ctx, key, sessionToken, sessionExpiresAt, expiresAt); err != nil {
		return "", time.Time{}, err
	}
	return code, expiresAt, nil
}

func (h *handler) consumeOAuthExchangeCode(ctx context.Context, code string) (string, time.Time, bool, error) {
	return h.store.ConsumeOAuthExchangeCode(ctx, code)
}

func (h *handler) newRandomToken() (string, error) {
	buffer := make([]byte, 32)
	if _, err := rand.Read(buffer); err != nil {
		return "", err
	}
	return hex.EncodeToString(buffer), nil
}

func (h *handler) newVerificationCode() (string, error) {
	max := big.NewInt(1000000)
	n, err := rand.Int(rand.Reader, max)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%06d", n.Int64()), nil
}

func (h *handler) effectiveMFAChallengeTTL() time.Duration {
	ttl := h.mfaChallengeTTL
	if ttl <= 0 {
		ttl = defaultMFAChallengeTTL
	}
	return ttl
}

func clearMFAChallenge(ch *mfaChallenge) {
	if ch == nil {
		return
	}
	ch.totpSecret = ""
	ch.totpIssuer = ""
	ch.totpAccount = ""
	ch.totpIssuedAt = time.Time{}
	ch.failedAttempts = 0
	ch.lockedUntil = time.Time{}
}

func (h *handler) updateMFAChallenge(token string, update func(*mfaChallenge) bool) (mfaChallenge, bool) {
	h.mfaMu.Lock()
	defer h.mfaMu.Unlock()

	challenge, ok := h.mfaChallenges[token]
	if !ok {
		return mfaChallenge{}, false
	}

	if time.Now().After(challenge.expiresAt) {
		clearMFAChallenge(&challenge)
		delete(h.mfaChallenges, token)
		return mfaChallenge{}, false
	}

	if update != nil {
		if !update(&challenge) {
			clearMFAChallenge(&challenge)
			delete(h.mfaChallenges, token)
			return mfaChallenge{}, false
		}
		h.mfaChallenges[token] = challenge
	}

	return challenge, true
}

func (h *handler) createMFAChallenge(userID string) (string, error) {
	token, err := h.newRandomToken()
	if err != nil {
		return "", err
	}
	ttl := h.effectiveMFAChallengeTTL()
	challenge := mfaChallenge{userID: userID, expiresAt: time.Now().Add(ttl)}
	h.mfaMu.Lock()
	h.mfaChallenges[token] = challenge
	h.mfaMu.Unlock()
	return token, nil
}

func (h *handler) lookupMFAChallenge(token string) (mfaChallenge, bool) {
	return h.updateMFAChallenge(token, nil)
}

func (h *handler) refreshMFAChallenge(token string) (mfaChallenge, bool) {
	ttl := h.effectiveMFAChallengeTTL()
	return h.updateMFAChallenge(token, func(ch *mfaChallenge) bool {
		ch.expiresAt = time.Now().Add(ttl)
		return true
	})
}

func (h *handler) enqueueEmailVerification(ctx context.Context, locale mailLocale, user *store.User) error {
	email := strings.TrimSpace(user.Email)
	if email == "" {
		return errors.New("user email is empty")
	}

	normalizedEmail := strings.ToLower(email)
	ttl := h.verificationTTL
	if ttl <= 0 {
		ttl = defaultEmailVerificationTTL
	}

	h.verificationMu.Lock()
	var code string
	var expiresAt time.Time
	if existing, ok := h.verifications[normalizedEmail]; ok && time.Now().Before(existing.expiresAt) {
		code = existing.code
		expiresAt = existing.expiresAt
	} else {
		var err error
		code, err = h.newVerificationCode()
		if err != nil {
			h.verificationMu.Unlock()
			return err
		}
		expiresAt = time.Now().Add(ttl)
		h.verifications[normalizedEmail] = emailVerification{
			userID:    user.ID,
			email:     normalizedEmail,
			code:      code,
			expiresAt: expiresAt,
		}
	}
	h.verificationMu.Unlock()

	name := strings.TrimSpace(user.Name)
	if name == "" {
		name = "there"
	}

	c := copyFor(locale)
	subject := c.subjectVerify
	plainBody, htmlBody := renderTransactionalEmail(transactionalEmail{
		Locale:    locale,
		Greeting:  fmt.Sprintf(c.greetingNamed, name),
		Intro:     c.introVerify,
		CodeLabel: c.labelCode,
		Code:      code,
		CodeStyle: codeStyleDigits,
		Expiry:    expiryLine(locale, expiresAt, ttl),
		Reassure:  c.reassureIgnore,
	})

	msg := EmailMessage{
		To:        []string{email},
		Subject:   subject,
		PlainBody: plainBody,
		HTMLBody:  htmlBody,
	}

	if err := h.deliverEmail(ctx, msg); err != nil {
		// Log but don't delete immediately to allow retries with same code
		slog.Error("failed to send verification email", "err", err, "email", email)
		return err
	}

	return nil
}

func (h *handler) lookupEmailVerification(email string) (emailVerification, bool) {
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" {
		return emailVerification{}, false
	}

	h.verificationMu.RLock()
	verification, ok := h.verifications[email]
	h.verificationMu.RUnlock()
	if !ok {
		return emailVerification{}, false
	}

	if time.Now().After(verification.expiresAt) {
		h.removeEmailVerification(email)
		return emailVerification{}, false
	}

	return verification, true
}

// recordEmailVerificationFailure counts one wrong code against the pending
// verification for email and reports the lockout deadline once the budget is
// spent. A zero deadline means the caller may keep going.
func (h *handler) recordEmailVerificationFailure(email string) time.Time {
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" {
		return time.Time{}
	}

	now := time.Now()

	h.verificationMu.Lock()
	defer h.verificationMu.Unlock()

	verification, ok := h.verifications[email]
	if !ok {
		return time.Time{}
	}
	if now.Before(verification.lockedUntil) {
		return verification.lockedUntil
	}

	verification.failedAttempts++
	if verification.failedAttempts >= maxEmailVerificationAttempts {
		verification.failedAttempts = 0
		verification.lockedUntil = now.Add(emailVerificationLockoutDuration)
	}
	h.verifications[email] = verification
	return verification.lockedUntil
}

// recordRegistrationVerificationFailure is the same counter for the
// pre-registration code, which gates signup rather than an existing account.
func (h *handler) recordRegistrationVerificationFailure(email string) time.Time {
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" {
		return time.Time{}
	}

	now := time.Now()

	h.registrationMu.Lock()
	defer h.registrationMu.Unlock()

	verification, ok := h.registrationVerifications[email]
	if !ok {
		return time.Time{}
	}
	if now.Before(verification.lockedUntil) {
		return verification.lockedUntil
	}

	verification.failedAttempts++
	if verification.failedAttempts >= maxEmailVerificationAttempts {
		verification.failedAttempts = 0
		verification.lockedUntil = now.Add(emailVerificationLockoutDuration)
	}
	h.registrationVerifications[email] = verification
	return verification.lockedUntil
}

func (h *handler) removeEmailVerification(email string) {
	h.verificationMu.Lock()
	delete(h.verifications, strings.ToLower(strings.TrimSpace(email)))
	h.verificationMu.Unlock()
}

func (h *handler) issueRegistrationVerification(ctx context.Context, locale mailLocale, email string) (registrationVerification, error) {
	normalized := strings.ToLower(strings.TrimSpace(email))
	if normalized == "" {
		return registrationVerification{}, errors.New("email is empty")
	}

	ttl := h.verificationTTL
	if ttl <= 0 {
		ttl = defaultEmailVerificationTTL
	}

	h.registrationMu.Lock()
	var verification registrationVerification
	if existing, ok := h.registrationVerifications[normalized]; ok && time.Now().Before(existing.expiresAt) {
		verification = existing
	} else {
		code, err := h.newVerificationCode()
		if err != nil {
			h.registrationMu.Unlock()
			return registrationVerification{}, err
		}
		verification = registrationVerification{
			email:     normalized,
			code:      code,
			expiresAt: time.Now().Add(ttl),
		}
		h.registrationVerifications[normalized] = verification
	}
	h.registrationMu.Unlock()

	trimmedEmail := strings.TrimSpace(email)
	if trimmedEmail == "" {
		trimmedEmail = normalized
	}

	c := copyFor(locale)
	subject := c.subjectRegister
	plainBody, htmlBody := renderTransactionalEmail(transactionalEmail{
		Locale:    locale,
		Greeting:  c.greetingPlain,
		Intro:     c.introRegister,
		CodeLabel: c.labelCode,
		Code:      verification.code,
		CodeStyle: codeStyleDigits,
		Expiry:    expiryLine(locale, verification.expiresAt, ttl),
		Reassure:  c.reassureIgnore,
	})

	msg := EmailMessage{
		To:        []string{trimmedEmail},
		Subject:   subject,
		PlainBody: plainBody,
		HTMLBody:  htmlBody,
	}

	if err := h.deliverEmail(ctx, msg); err != nil {
		// Log but don't delete to allow reuse/resend attempts
		slog.Error("failed to send registration verification email", "err", err, "email", email)
		return registrationVerification{}, err
	}

	return verification, nil
}

func (h *handler) lookupRegistrationVerification(email string) (registrationVerification, bool) {
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" {
		return registrationVerification{}, false
	}

	h.registrationMu.RLock()
	verification, ok := h.registrationVerifications[email]
	h.registrationMu.RUnlock()
	if !ok {
		return registrationVerification{}, false
	}

	if time.Now().After(verification.expiresAt) {
		h.removeRegistrationVerification(email)
		return registrationVerification{}, false
	}

	return verification, true
}

func (h *handler) markRegistrationVerified(email string) bool {
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" {
		return false
	}

	h.registrationMu.Lock()
	defer h.registrationMu.Unlock()

	verification, ok := h.registrationVerifications[email]
	if !ok {
		return false
	}

	if time.Now().After(verification.expiresAt) {
		delete(h.registrationVerifications, email)
		return false
	}

	verification.verified = true
	h.registrationVerifications[email] = verification
	return true
}

func (h *handler) removeRegistrationVerification(email string) {
	h.registrationMu.Lock()
	delete(h.registrationVerifications, strings.ToLower(strings.TrimSpace(email)))
	h.registrationMu.Unlock()
}

func (h *handler) enqueuePasswordReset(ctx context.Context, locale mailLocale, user *store.User) error {
	email := strings.TrimSpace(user.Email)
	if email == "" {
		return errors.New("user email is empty")
	}

	token, err := h.newRandomToken()
	if err != nil {
		return err
	}

	ttl := h.resetTTL
	if ttl <= 0 {
		ttl = defaultPasswordResetTTL
	}

	expiresAt := time.Now().Add(ttl)
	challenge := &store.PasswordRecoveryChallenge{
		ID: uuid.NewString(), UserID: user.ID, Email: strings.ToLower(email),
		Kind: "token", SecretHash: passwordResetTokenHash(token), ExpiresAt: expiresAt,
		CreatedAt: time.Now().UTC(),
	}
	if err := h.store.CreatePasswordRecoveryChallenge(ctx, challenge); err != nil {
		return err
	}

	name := strings.TrimSpace(user.Name)
	if name == "" {
		name = "there"
	}

	c := copyFor(locale)
	subject := c.subjectReset
	plainBody, htmlBody := renderTransactionalEmail(transactionalEmail{
		Locale:    locale,
		Greeting:  fmt.Sprintf(c.greetingNamed, name),
		Intro:     c.introReset,
		CodeLabel: c.labelToken,
		Code:      token,
		CodeStyle: codeStyleToken,
		Expiry:    fmt.Sprintf(c.expiry, expiresAt.UTC().Format(time.RFC3339)),
		Reassure:  c.reassureReset,
	})

	msg := EmailMessage{
		To:        []string{email},
		Subject:   subject,
		PlainBody: plainBody,
		HTMLBody:  htmlBody,
	}

	if err := h.deliverEmail(ctx, msg); err != nil {
		_ = h.store.InvalidatePasswordRecoveryChallenge(ctx, challenge.ID, time.Now().UTC())
		return err
	}

	return nil
}

func passwordResetTokenHash(token string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(token)))
	return hex.EncodeToString(sum[:])
}

func (h *handler) removeMFAChallenge(token string) {
	h.mfaMu.Lock()
	if challenge, ok := h.mfaChallenges[token]; ok {
		clearMFAChallenge(&challenge)
		delete(h.mfaChallenges, token)
	}
	h.mfaMu.Unlock()
}

func (h *handler) removeMFAChallengesForUser(userID string) {
	if userID == "" {
		return
	}
	h.mfaMu.Lock()
	for token, challenge := range h.mfaChallenges {
		if challenge.userID == userID {
			clearMFAChallenge(&challenge)
			delete(h.mfaChallenges, token)
		}
	}
	h.mfaMu.Unlock()
}

func (h *handler) provisionTOTP(c *gin.Context) {
	var req struct {
		Token   string `json:"token"`
		Issuer  string `json:"issuer"`
		Account string `json:"account"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, "invalid_request", "invalid request payload")
		return
	}

	token := strings.TrimSpace(req.Token)
	ctx := c.Request.Context()
	var (
		user      *store.User
		err       error
		challenge mfaChallenge
		ok        bool
	)

	if token != "" {
		challenge, ok = h.refreshMFAChallenge(token)
		if !ok {
			respondError(c, http.StatusUnauthorized, "invalid_mfa_token", "mfa token is invalid or expired")
			return
		}

		user, err = h.store.GetUserByID(ctx, challenge.userID)
		if err != nil {
			respondError(c, http.StatusInternalServerError, "mfa_user_lookup_failed", "failed to load user for mfa provisioning")
			return
		}
	} else {
		sessionToken := extractToken(c.GetHeader("Authorization"))
		if sessionToken == "" {
			respondError(c, http.StatusBadRequest, "mfa_token_required", "mfa token or valid session is required")
			return
		}

		sess, ok := h.lookupSession(sessionToken)
		if !ok {
			respondError(c, http.StatusUnauthorized, "invalid_session", "session token is invalid or expired")
			return
		}

		user, err = h.store.GetUserByID(ctx, sess.userID)
		if err != nil {
			respondError(c, http.StatusInternalServerError, "mfa_user_lookup_failed", "failed to load user for mfa provisioning")
			return
		}

		challengeToken, err := h.createMFAChallenge(user.ID)
		if err != nil {
			respondError(c, http.StatusInternalServerError, "mfa_challenge_creation_failed", "failed to create mfa challenge")
			return
		}

		token = challengeToken
		challenge, ok = h.refreshMFAChallenge(token)
		if !ok {
			respondError(c, http.StatusInternalServerError, "mfa_challenge_creation_failed", "failed to initialize mfa challenge")
			return
		}
	}

	if user.MFAEnabled {
		respondError(c, http.StatusBadRequest, "mfa_already_enabled", "mfa already enabled for this account")
		return
	}
	if h.isReadOnlyAccount(user) {
		respondError(c, http.StatusForbidden, "read_only_account", "demo account is read-only")
		return
	}

	issuer := strings.TrimSpace(req.Issuer)
	if issuer == "" {
		issuer = strings.TrimSpace(h.totpIssuer)
		if issuer == "" {
			issuer = defaultTOTPIssuer
		}
	}

	accountName := strings.TrimSpace(req.Account)
	if accountName == "" {
		accountName = deriveDefaultAccountLabel(user, issuer)
	}

	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      issuer,
		AccountName: accountName,
		Period:      30,
		Digits:      otp.DigitsSix,
		Algorithm:   otp.AlgorithmSHA1,
	})
	if err != nil {
		respondError(c, http.StatusInternalServerError, "mfa_secret_generation_failed", "failed to generate totp secret")
		return
	}

	issuedAt := time.Now().UTC()
	ttl := h.effectiveMFAChallengeTTL()

	pendingChallenge, ok := h.refreshMFAChallenge(token)
	if !ok || pendingChallenge.userID != user.ID {
		respondError(c, http.StatusUnauthorized, "invalid_mfa_token", "mfa token is invalid or expired")
		return
	}

	secret := strings.TrimSpace(key.Secret())
	previousSecret := user.MFATOTPSecret
	previousIssuedAt := user.MFASecretIssuedAt
	previousConfirmedAt := user.MFAConfirmedAt
	previousEnabled := user.MFAEnabled

	user.MFATOTPSecret = secret
	user.MFASecretIssuedAt = issuedAt
	user.MFAConfirmedAt = time.Time{}
	user.MFAEnabled = false

	if err := h.store.UpdateUser(ctx, user); err != nil {
		user.MFATOTPSecret = previousSecret
		user.MFASecretIssuedAt = previousIssuedAt
		user.MFAConfirmedAt = previousConfirmedAt
		user.MFAEnabled = previousEnabled
		respondError(c, http.StatusInternalServerError, "mfa_setup_failed", "failed to persist mfa provisioning state")
		return
	}

	pendingChallenge, ok = h.updateMFAChallenge(token, func(ch *mfaChallenge) bool {
		if ch.userID != user.ID {
			return false
		}
		ch.totpSecret = secret
		ch.totpIssuer = issuer
		ch.totpAccount = accountName
		ch.totpIssuedAt = issuedAt
		ch.failedAttempts = 0
		ch.lockedUntil = time.Time{}
		ch.expiresAt = time.Now().Add(ttl)
		return true
	})
	if !ok {
		user.MFATOTPSecret = previousSecret
		user.MFASecretIssuedAt = previousIssuedAt
		user.MFAConfirmedAt = previousConfirmedAt
		user.MFAEnabled = previousEnabled
		if err := h.store.UpdateUser(ctx, user); err != nil {
			slog.Error("failed to revert mfa provisioning state", "err", err, "userID", user.ID)
		}
		respondError(c, http.StatusInternalServerError, "mfa_challenge_creation_failed", "failed to initialize mfa challenge")
		return
	}

	state := buildMFAState(user, &pendingChallenge)
	sanitized := sanitizeUser(user, &pendingChallenge)
	c.JSON(http.StatusOK, gin.H{
		"secret":      secret,
		"otpauth_url": key.URL(),
		"issuer":      issuer,
		"account":     accountName,
		"mfaToken":    token,
		"mfa":         state,
		"user":        sanitized,
	})
}

func deriveDefaultAccountLabel(user *store.User, issuer string) string {
	if user == nil {
		if issuer == "" {
			return "account"
		}
		return fmt.Sprintf("%s account", issuer)
	}

	identifier := strings.TrimSpace(user.ID)
	if identifier == "" {
		if issuer == "" {
			return "account"
		}
		return fmt.Sprintf("%s account", issuer)
	}

	sum := sha1.Sum([]byte(identifier))
	encoder := base32.StdEncoding.WithPadding(base32.NoPadding)
	encoded := strings.ToLower(encoder.EncodeToString(sum[:]))
	if len(encoded) > 10 {
		encoded = encoded[:10]
	}
	return fmt.Sprintf("user-%s", encoded)
}

func (h *handler) verifyTOTP(c *gin.Context) {
	var req struct {
		Token string `json:"token"`
		Code  string `json:"code"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, "invalid_request", "invalid request payload")
		return
	}

	token := strings.TrimSpace(req.Token)
	if token == "" {
		respondError(c, http.StatusBadRequest, "mfa_token_required", "mfa token is required")
		return
	}

	challenge, ok := h.lookupMFAChallenge(token)
	if !ok {
		respondError(c, http.StatusUnauthorized, "invalid_mfa_token", "mfa token is invalid or expired")
		return
	}

	ctx := c.Request.Context()
	user, err := h.store.GetUserByID(ctx, challenge.userID)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "mfa_user_lookup_failed", "failed to load user for verification")
		return
	}
	if h.isReadOnlyAccount(user) {
		respondError(c, http.StatusForbidden, "read_only_account", "demo account is read-only")
		return
	}

	challenge, ok = h.updateMFAChallenge(token, func(ch *mfaChallenge) bool {
		if ch.userID != user.ID {
			return false
		}
		ch.expiresAt = time.Now().Add(h.effectiveMFAChallengeTTL())
		return true
	})
	if !ok {
		respondError(c, http.StatusUnauthorized, "invalid_mfa_token", "mfa token is invalid or expired")
		return
	}

	now := time.Now()
	if !challenge.lockedUntil.IsZero() && now.Before(challenge.lockedUntil) {
		retryAt := challenge.lockedUntil.UTC()
		c.JSON(http.StatusTooManyRequests, gin.H{
			"error":    "mfa_challenge_locked",
			"message":  "too many invalid mfa attempts, try again later",
			"retryAt":  retryAt,
			"mfaToken": token,
		})
		return
	}

	secret := strings.TrimSpace(user.MFATOTPSecret)
	if secret == "" {
		secret = strings.TrimSpace(challenge.totpSecret)
	}
	if secret == "" {
		respondError(c, http.StatusBadRequest, "mfa_secret_missing", "mfa secret has not been provisioned")
		return
	}

	code := strings.TrimSpace(req.Code)
	if code == "" {
		respondError(c, http.StatusBadRequest, "mfa_code_required", "totp code is required")
		return
	}

	valid, err := totp.ValidateCustom(code, secret, time.Now().UTC(), totp.ValidateOpts{
		Period:    30,
		Skew:      1,
		Digits:    otp.DigitsSix,
		Algorithm: otp.AlgorithmSHA1,
	})
	if err != nil {
		respondError(c, http.StatusInternalServerError, "invalid_mfa_code", "invalid totp code")
		return
	}
	if !valid {
		ttl := h.effectiveMFAChallengeTTL()
		updatedChallenge, ok := h.updateMFAChallenge(token, func(ch *mfaChallenge) bool {
			if ch.userID != user.ID {
				return false
			}
			if now.Before(ch.lockedUntil) {
				return true
			}
			ch.failedAttempts++
			if ch.failedAttempts >= maxMFAVerificationAttempts {
				ch.failedAttempts = 0
				ch.lockedUntil = now.Add(defaultMFALockoutDuration)
			}
			ch.expiresAt = time.Now().Add(ttl)
			return true
		})
		if ok {
			challenge = updatedChallenge
		}

		if !challenge.lockedUntil.IsZero() && now.Before(challenge.lockedUntil) {
			retryAt := challenge.lockedUntil.UTC()
			c.JSON(http.StatusTooManyRequests, gin.H{
				"error":    "mfa_challenge_locked",
				"message":  "too many invalid mfa attempts, try again later",
				"retryAt":  retryAt,
				"mfaToken": token,
			})
			return
		}

		respondError(c, http.StatusUnauthorized, "invalid_mfa_code", "invalid totp code")
		return
	}

	confirmationTime := time.Now().UTC()
	issuedAt := challenge.totpIssuedAt
	if issuedAt.IsZero() {
		issuedAt = confirmationTime
	}

	if strings.TrimSpace(user.MFATOTPSecret) == "" {
		user.MFATOTPSecret = secret
	}
	if user.MFASecretIssuedAt.IsZero() {
		user.MFASecretIssuedAt = issuedAt
	}
	user.MFAEnabled = true
	user.MFAConfirmedAt = confirmationTime

	if err := h.store.UpdateUser(ctx, user); err != nil {
		respondError(c, http.StatusInternalServerError, "mfa_update_failed", "failed to enable mfa")
		return
	}

	h.removeMFAChallenge(token)

	sessionToken, expiresAt, err := h.createSession(user.ID)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "session_creation_failed", "failed to create session")
		return
	}

	h.setSessionCookie(c, sessionToken, expiresAt)

	c.JSON(http.StatusOK, gin.H{
		"message":   "mfa_verified",
		"token":     sessionToken,
		"expiresAt": expiresAt.UTC(),
		"user":      sanitizeUser(user, nil),
	})
}

func (h *handler) mfaStatus(c *gin.Context) {
	token := strings.TrimSpace(c.Query("token"))
	if token == "" {
		token = strings.TrimSpace(c.GetHeader("X-MFA-Token"))
	}

	identifier := strings.TrimSpace(c.Query("identifier"))
	if identifier == "" {
		identifier = strings.TrimSpace(c.Query("email"))
	}

	authToken := extractToken(c.GetHeader("Authorization"))

	var (
		user      *store.User
		err       error
		challenge *mfaChallenge
	)

	ctx := c.Request.Context()

	if authToken != "" {
		if sess, ok := h.lookupSession(authToken); ok {
			user, err = h.store.GetUserByID(ctx, sess.userID)
			if err != nil {
				respondError(c, http.StatusInternalServerError, "mfa_status_failed", "failed to load user for status")
				return
			}
		} else if token == "" {
			token = authToken
		}
	}

	if token != "" {
		if refreshed, ok := h.refreshMFAChallenge(token); ok {
			if user != nil && user.ID != refreshed.userID {
				challenge = nil
			} else {
				challenge = &refreshed
				if user == nil {
					user, err = h.store.GetUserByID(ctx, refreshed.userID)
					if err != nil {
						respondError(c, http.StatusInternalServerError, "mfa_status_failed", "failed to load user for status")
						return
					}
				}
			}
		}
	}

	if user == nil && identifier != "" {
		user, err = h.findUserByIdentifier(ctx, identifier)
		if err != nil {
			if errors.Is(err, store.ErrUserNotFound) {
				c.JSON(http.StatusOK, gin.H{
					"mfa_enabled": false,
				})
				return
			}
			respondError(c, http.StatusInternalServerError, "mfa_status_failed", "failed to load user for status")
			return
		}
	}

	if user == nil {
		respondError(c, http.StatusUnauthorized, "mfa_token_required", "valid session or mfa token is required")
		return
	}

	state := buildMFAState(user, challenge)
	c.JSON(http.StatusOK, gin.H{
		"enabled": user.MFAEnabled,
		"mfa":     state,
		"user":    sanitizeUser(user, challenge),
	})
}

func (h *handler) listSubscriptions(c *gin.Context) {
	user, ok := h.requireAuthenticatedUser(c)
	if !ok {
		return
	}

	if err := h.reconcileSubscriptionAccessAt(c.Request.Context(), user, time.Now().UTC()); err != nil {
		slog.Warn("list subscriptions reconcile failed", "userID", user.ID, "err", err)
	}
	subscriptions, err := h.store.ListSubscriptionsByUser(c.Request.Context(), user.ID)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "subscriptions_unavailable", "failed to load subscriptions")
		return
	}

	sanitized := make([]gin.H, 0, len(subscriptions))
	for i := range subscriptions {
		sanitized = append(sanitized, sanitizeSubscription(&subscriptions[i]))
	}

	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{"subscriptions": sanitized})
}

func (h *handler) upsertSubscription(c *gin.Context) {
	user, ok := h.requireAuthenticatedUser(c)
	if !ok {
		return
	}
	if h.isReadOnlyAccount(user) {
		respondError(c, http.StatusForbidden, "read_only_account", "demo account is read-only")
		return
	}

	var req subscriptionUpsertRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, "invalid_request", "invalid request payload")
		return
	}

	externalID := strings.TrimSpace(req.ExternalID)
	if externalID == "" {
		respondError(c, http.StatusBadRequest, "external_id_required", "externalId is required")
		return
	}

	provider := strings.TrimSpace(req.Provider)
	if strings.EqualFold(provider, "stripe") || strings.HasPrefix(externalID, "sub_") {
		respondError(c, 403, "stripe_managed", "use Stripe checkout")
		return
	}
	if strings.EqualFold(provider, "apple") || strings.HasPrefix(externalID, "apple:") {
		respondError(c, 403, "apple_managed", "use Apple transaction sync")
		return
	}
	if provider == "" {
		provider = "paypal"
	}
	paymentMethod := strings.TrimSpace(req.PaymentMethod)
	if paymentMethod == "" {
		paymentMethod = provider
	}
	paymentQRCode := strings.TrimSpace(req.PaymentQRCode)
	kind := strings.TrimSpace(req.Kind)
	if kind == "" {
		kind = "subscription"
	}
	status := strings.TrimSpace(req.Status)
	if status == "" {
		status = "active"
	}

	sub := &store.Subscription{
		UserID:        user.ID,
		Provider:      provider,
		PaymentMethod: paymentMethod,
		PaymentQRCode: paymentQRCode,
		Kind:          kind,
		PlanID:        strings.TrimSpace(req.PlanID),
		ExternalID:    externalID,
		Status:        status,
		Meta:          req.Meta,
	}

	if err := h.store.UpsertSubscription(c.Request.Context(), sub); err != nil {
		respondError(c, http.StatusInternalServerError, "subscription_upsert_failed", "failed to persist subscription state")
		return
	}

	h.invalidateAgentUsersCache()
	c.JSON(http.StatusOK, gin.H{"subscription": sanitizeSubscription(sub)})
}

func (h *handler) cancelSubscription(c *gin.Context) {
	user, ok := h.requireAuthenticatedUser(c)
	if !ok {
		return
	}
	if h.isReadOnlyAccount(user) {
		respondError(c, http.StatusForbidden, "read_only_account", "demo account is read-only")
		return
	}
	if !user.MFAEnabled {
		respondError(c, http.StatusForbidden, "mfa_required", "multi-factor authentication is required before changing a subscription")
		return
	}

	var req subscriptionCancelRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, "invalid_request", "invalid request payload")
		return
	}

	externalID := strings.TrimSpace(req.ExternalID)
	if externalID == "" {
		respondError(c, http.StatusBadRequest, "external_id_required", "externalId is required")
		return
	}

	subscriptions, err := h.store.ListSubscriptionsByUser(c.Request.Context(), user.ID)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "subscriptions_unavailable", "failed to load subscriptions")
		return
	}
	var sub *store.Subscription
	for i := range subscriptions {
		if strings.TrimSpace(subscriptions[i].ExternalID) == externalID {
			sub = &subscriptions[i]
			break
		}
	}
	if sub == nil {
		respondError(c, http.StatusNotFound, "subscription_not_found", "subscription not found")
		return
	}
	if sub.Provider == "apple" {
		respondError(c, 403, "apple_managed", "manage this subscription through Apple")
		return
	}
	now := time.Now().UTC()
	if strings.EqualFold(strings.TrimSpace(sub.Provider), "stripe") && strings.EqualFold(strings.TrimSpace(sub.Kind), "subscription") {
		stripeClient, _ := h.stripeClientForSubscriptionContext(c.Request.Context(), sub)
		if stripeClient == nil || !stripeClient.enabled() {
			respondError(c, http.StatusServiceUnavailable, "stripe_not_configured", "stripe is not configured")
			return
		}
		if err := h.cancelStripeSubscription(c.Request.Context(), sub); err != nil {
			slog.Warn("failed to cancel stripe subscription", "userID", user.ID, "externalID", sub.ExternalID, "err", err)
			if errors.Is(err, store.ErrFinanceOperationInProgress) {
				respondError(c, http.StatusConflict, "subscription_operation_pending", "another subscription operation is in progress; please retry shortly")
				return
			}
			respondError(c, http.StatusBadGateway, "stripe_cancel_failed", "failed to schedule cancellation at period end")
			return
		}
	} else {
		sub, err = h.store.CancelSubscription(c.Request.Context(), user.ID, externalID, now)
		if err != nil {
			respondError(c, http.StatusInternalServerError, "subscription_cancel_failed", "failed to update subscription")
			return
		}
	}

	h.invalidateAgentUsersCache()
	c.JSON(http.StatusOK, gin.H{"subscription": sanitizeSubscription(sub)})
}

func (h *handler) resumeSubscription(c *gin.Context) {
	user, ok := h.requireAuthenticatedUser(c)
	if !ok {
		return
	}
	if h.isReadOnlyAccount(user) {
		respondError(c, http.StatusForbidden, "read_only_account", "demo account is read-only")
		return
	}
	if !user.MFAEnabled {
		respondError(c, http.StatusForbidden, "mfa_required", "multi-factor authentication is required before changing a subscription")
		return
	}

	var req subscriptionCancelRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, "invalid_request", "invalid request payload")
		return
	}

	externalID := strings.TrimSpace(req.ExternalID)
	if externalID == "" {
		respondError(c, http.StatusBadRequest, "external_id_required", "externalId is required")
		return
	}

	subscriptions, err := h.store.ListSubscriptionsByUser(c.Request.Context(), user.ID)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "subscriptions_unavailable", "failed to load subscriptions")
		return
	}
	var sub *store.Subscription
	for i := range subscriptions {
		if strings.TrimSpace(subscriptions[i].ExternalID) == externalID {
			sub = &subscriptions[i]
			break
		}
	}
	if sub == nil {
		respondError(c, http.StatusNotFound, "subscription_not_found", "subscription not found")
		return
	}
	if !strings.EqualFold(strings.TrimSpace(sub.Provider), "stripe") || !strings.EqualFold(strings.TrimSpace(sub.Kind), "subscription") {
		respondError(c, http.StatusConflict, "subscription_not_resumable", "only Stripe subscriptions can be resumed")
		return
	}

	stripeClient, _ := h.stripeClientForSubscriptionContext(c.Request.Context(), sub)
	if stripeClient == nil || !stripeClient.enabled() {
		respondError(c, http.StatusServiceUnavailable, "stripe_not_configured", "stripe is not configured")
		return
	}
	if err := h.resumeStripeSubscription(c.Request.Context(), sub); err != nil {
		slog.Warn("failed to resume stripe subscription", "userID", user.ID, "externalID", sub.ExternalID, "err", err)
		switch {
		case errors.Is(err, errSubscriptionAlreadyEnded):
			respondError(c, http.StatusConflict, "subscription_already_ended", "subscription has already ended; choose a plan to start a new subscription")
		case errors.Is(err, errSubscriptionRefundReviewPending), errors.Is(err, store.ErrSubscriptionChangePending):
			respondError(c, http.StatusConflict, "refund_review_pending", "cannot resume subscription while a refund review is pending")
		case errors.Is(err, store.ErrFinanceOperationInProgress):
			respondError(c, http.StatusConflict, "subscription_operation_pending", "another subscription operation is in progress; please retry shortly")
		case errors.Is(err, errSubscriptionNotResumable):
			respondError(c, http.StatusConflict, "subscription_not_resumable", "subscription cannot be resumed in its current state")
		default:
			respondError(c, http.StatusBadGateway, "stripe_resume_failed", "failed to resume subscription renewal")
		}
		return
	}

	h.invalidateAgentUsersCache()
	c.JSON(http.StatusOK, gin.H{"subscription": sanitizeSubscription(sub)})
}

func sanitizeUser(user *store.User, challenge *mfaChallenge) gin.H {
	identifier := strings.TrimSpace(user.ID)
	proxyUUID := strings.TrimSpace(user.ProxyUUID)
	groups := store.WithoutAgentFreeGrantGroups(user.Groups)
	if len(groups) == 0 {
		groups = []string{}
	} else {
		cloned := make([]string, len(groups))
		copy(cloned, groups)
		groups = cloned
	}
	permissions := user.Permissions
	if len(permissions) == 0 {
		permissions = []string{}
	} else {
		cloned := make([]string, len(permissions))
		copy(cloned, permissions)
		permissions = cloned
	}
	return gin.H{
		"id":                     identifier,
		"uuid":                   identifier,
		"name":                   user.Name,
		"username":               user.Name,
		"email":                  user.Email,
		"emailVerified":          user.EmailVerified,
		"active":                 user.Active,
		"passwordSet":            strings.TrimSpace(user.PasswordHash) != "",
		"mfaEnabled":             user.MFAEnabled,
		"mfa":                    buildMFAState(user, challenge),
		"serviceReadiness":       computeServiceReadiness(user),
		"role":                   user.Role,
		"groups":                 groups,
		"permissions":            permissions,
		"proxyUuid":              proxyUUID,
		"proxyUuidExpiresAt":     user.ProxyUUIDExpiresAt,
		"subscriptionValidFrom":  subscriptionDateString(user.SubscriptionValidFrom),
		"subscriptionValidUntil": subscriptionDateString(user.SubscriptionValidUntil),
		"lastActiveAt":           user.LastActiveAt,
		"archivedAt":             user.ArchivedAt,
	}
}

func parseAppleEnvironment(sub *store.Subscription) string {
	if sub == nil {
		return ""
	}
	if env := strings.TrimSpace(subscriptionMetaString(sub.Meta, "environment")); env != "" {
		switch strings.ToLower(env) {
		case "production":
			return "Production"
		case "sandbox":
			return "Sandbox"
		default:
			return env
		}
	}
	if strings.EqualFold(strings.TrimSpace(sub.Provider), "apple") && strings.HasPrefix(sub.ExternalID, "apple:") {
		parts := strings.SplitN(sub.ExternalID, ":", 3)
		if len(parts) >= 2 {
			switch strings.ToLower(strings.TrimSpace(parts[1])) {
			case "production":
				return "Production"
			case "sandbox":
				return "Sandbox"
			}
		}
	}
	return ""
}

func isAppStoreProvider(provider string) bool {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "apple", "google_play", "google":
		return true
	default:
		return false
	}
}

func sanitizeSubscription(sub *store.Subscription) gin.H {
	if sub == nil {
		return gin.H{}
	}

	meta := map[string]any{}
	for key, value := range sub.Meta {
		meta[key] = value
	}

	payload := gin.H{
		"id":            sub.ID,
		"userId":        sub.UserID,
		"provider":      sub.Provider,
		"paymentMethod": sub.PaymentMethod,
		"paymentQr":     strings.TrimSpace(sub.PaymentQRCode),
		"kind":          sub.Kind,
		"planId":        sub.PlanID,
		"externalId":    sub.ExternalID,
		"status":        sub.Status,
		"meta":          meta,
		"createdAt":     sub.CreatedAt.UTC(),
		"updatedAt":     sub.UpdatedAt.UTC(),
	}

	if start := subscriptionMetaString(sub.Meta, "purchaseDate"); start != "" {
		payload["currentPeriodStart"] = start
	} else if start := subscriptionMetaString(sub.Meta, "startsAt"); start != "" {
		payload["currentPeriodStart"] = start
	}
	if end := subscriptionMetaString(sub.Meta, "expiresAt"); end != "" {
		payload["currentPeriodEnd"] = end
	}
	if env := parseAppleEnvironment(sub); env != "" {
		payload["environment"] = env
	}
	if isAppStoreProvider(sub.Provider) {
		payload["granted"] = sub.Meta["granted"] == true
	}

	if sub.CancelledAt != nil {
		payload["cancelledAt"] = sub.CancelledAt.UTC()
	}

	return payload
}

func buildMFAState(user *store.User, challenge *mfaChallenge) gin.H {
	pending := strings.TrimSpace(user.MFATOTPSecret) != "" && !user.MFAEnabled
	issuedAt := user.MFASecretIssuedAt

	if challenge != nil && !user.MFAEnabled {
		if strings.TrimSpace(challenge.totpSecret) != "" {
			pending = true
		}
		if issuedAt.IsZero() && !challenge.totpIssuedAt.IsZero() {
			issuedAt = challenge.totpIssuedAt
		}
	}

	state := gin.H{
		"totpEnabled": user.MFAEnabled,
		"totpPending": pending,
	}
	if !issuedAt.IsZero() {
		state["totpSecretIssuedAt"] = issuedAt.UTC()
	}
	if !user.MFAConfirmedAt.IsZero() {
		state["totpConfirmedAt"] = user.MFAConfirmedAt.UTC()
	}
	if challenge != nil && !challenge.lockedUntil.IsZero() && time.Now().Before(challenge.lockedUntil) {
		state["totpLockedUntil"] = challenge.lockedUntil.UTC()
	}
	return state
}

func (h *handler) disableMFA(c *gin.Context) {
	var req struct {
		Code string `json:"code"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, "invalid_request", "invalid request payload")
		return
	}

	token := extractToken(c.GetHeader("Authorization"))
	if token == "" {
		token = strings.TrimSpace(c.Query("token"))
	}
	if token == "" {
		respondError(c, http.StatusUnauthorized, "session_token_required", "session token is required")
		return
	}

	sess, ok := h.lookupSession(token)
	if !ok {
		respondError(c, http.StatusUnauthorized, "invalid_session", "session token is invalid or expired")
		return
	}

	ctx := c.Request.Context()
	user, err := h.store.GetUserByID(ctx, sess.userID)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "mfa_disable_failed", "failed to load user for mfa disable")
		return
	}
	if h.isReadOnlyAccount(user) {
		respondError(c, http.StatusForbidden, "read_only_account", "demo account is read-only")
		return
	}

	hasSecret := strings.TrimSpace(user.MFATOTPSecret) != ""
	if !user.MFAEnabled && !hasSecret {
		respondError(c, http.StatusBadRequest, "mfa_not_enabled", "multi-factor authentication is not enabled")
		return
	}
	if !hasSecret {
		respondError(c, http.StatusBadRequest, "mfa_secret_missing", "mfa secret has not been provisioned")
		return
	}

	code := strings.TrimSpace(req.Code)
	if code == "" {
		respondError(c, http.StatusBadRequest, "mfa_code_required", "totp code is required")
		return
	}
	if !allowAuthProbe(c, h.mfaRecoveryByIP, h.mfaRecoveryByUser, user.ID) {
		return
	}
	if !verifyTOTPCode(user.MFATOTPSecret, code, time.Now().UTC()) {
		respondError(c, http.StatusUnauthorized, "invalid_mfa_code", "invalid totp code")
		return
	}

	user.MFATOTPSecret = ""
	user.MFAEnabled = false
	user.MFASecretIssuedAt = time.Time{}
	user.MFAConfirmedAt = time.Time{}

	if err := h.store.UpdateUser(ctx, user); err != nil {
		respondError(c, http.StatusInternalServerError, "mfa_disable_failed", "failed to disable mfa")
		return
	}

	h.removeMFAChallengesForUser(user.ID)

	c.JSON(http.StatusOK, gin.H{
		"message": "mfa_disabled",
		"user":    sanitizeUser(user, nil),
	})
}

func (h *handler) registrationReferral(c *gin.Context, raw, email string) (string, bool) {
	referralCode := strings.ToUpper(strings.TrimSpace(raw))
	if referralCode != "" {
		access := currentReferralAccess()
		if !access.permits(email) {
			return "", true
		}
		if !validReferralCodeFormat(referralCode) {
			respondError(c, http.StatusBadRequest, "invalid_referral_code", "referral code is invalid")
			return "", false
		}
		code, err := h.store.GetReferralCode(c.Request.Context(), referralCode)
		if err != nil {
			respondError(c, http.StatusBadRequest, "invalid_referral_code", "referral code is invalid")
			return "", false
		}
		if access.internal {
			referrer, err := h.store.GetUserByID(c.Request.Context(), code.UserUUID)
			if err != nil || referrer == nil || !access.permits(referrer.Email) {
				return "", true
			}
		}
		campaign, campaignErr := h.referralCampaignAt(c.Request.Context(), time.Now().UTC())
		if campaignErr != nil {
			h.respondReferralCampaignUnavailable(c, campaignErr)
			return "", false
		}
		if campaign == nil || !campaign.Active(time.Now().UTC()) {
			// Old share links can outlive the campaign. Keep ordinary signup
			// available while ignoring attribution outside the reward window.
			referralCode = ""
		}
	}

	return referralCode, true
}

func (h *handler) listUsers(c *gin.Context) {
	actor, ok := h.requireAdminPermission(c, permissionAdminUsersListRead)
	if !ok {
		return
	}

	users, err := h.store.ListUsers(c.Request.Context())
	if err != nil {
		respondError(c, http.StatusInternalServerError, "list_users_failed", "failed to fetch users")
		return
	}

	sanitized := make([]gin.H, 0, len(users))
	recordsByID := map[string]store.SubscriptionRecord{}
	if subscriptionImportRoleAllowed(actor) {
		records, err := h.store.ListSubscriptionRecords(c.Request.Context())
		if err != nil {
			respondError(c, 503, "subscription_records_unavailable", "failed to load subscription records")
			return
		}
		for _, record := range records {
			recordsByID[record.UserID] = record
		}
	}
	plansByID := map[string]store.BillingPlan{}
	if plans, err := h.store.ListBillingPlans(c.Request.Context(), true); err == nil {
		for _, plan := range plans {
			plansByID[plan.PlanID] = plan
		}
	}
	userIDs := make([]string, len(users))
	for i := range users {
		if err := h.archiveInactiveFreeUser(c.Request.Context(), &users[i]); err != nil {
			respondError(c, http.StatusInternalServerError, "user_archive_failed", "failed to archive inactive user")
			return
		}
		if err := h.ensureExpiredSubscriptionDowngrade(c.Request.Context(), &users[i]); err != nil {
			respondError(c, http.StatusInternalServerError, "user_downgrade_failed", "failed to apply expired subscription downgrade")
			return
		}
		userIDs[i] = users[i].ID
	}

	var (
		quotasByID     map[string]*store.AccountQuotaState
		subsByID       map[string][]store.Subscription
		hasBatchLoader bool
	)
	if batchStore, ok := h.store.(store.AdminUserBatchStore); ok {
		var batchErr error
		quotasByID, batchErr = batchStore.ListAccountQuotaStates(c.Request.Context(), userIDs)
		if batchErr != nil {
			respondError(c, http.StatusServiceUnavailable, "quota_state_unavailable", "failed to load user proxy state")
			return
		}
		if loadedSubs, subErr := batchStore.ListSubscriptionsByUsers(c.Request.Context(), userIDs); subErr == nil {
			subsByID = loadedSubs
		}
		hasBatchLoader = true
	}

	now := time.Now()
	nowUTC := now.UTC()
	for i := range users {
		u := users[i]
		payload := sanitizeUser(&u, nil)
		var quota *store.AccountQuotaState
		if hasBatchLoader {
			quota = quotasByID[u.ID]
		} else {
			var qErr error
			quota, qErr = h.store.GetAccountQuotaState(c.Request.Context(), u.ID)
			if qErr != nil && !errors.Is(qErr, store.ErrUserNotFound) {
				respondError(c, http.StatusServiceUnavailable, "quota_state_unavailable", "failed to load user proxy state")
				return
			}
		}
		payload["proxyAccessState"] = "active"
		if quota != nil && quota.ProxyPaused() {
			payload["proxyAccessState"] = "paused"
		}
		payload["temporaryUnlimited"] = store.HasSubscriptionUnlimitedOverride(&u, now)
		record, hasRecord := recordsByID[u.ID]
		if hasRecord {
			payload["subscriptionRecord"] = record
		}
		var subs []store.Subscription
		if hasBatchLoader {
			subs = subsByID[u.ID]
		} else if loadedSubs, subErr := h.store.ListSubscriptionsByUser(c.Request.Context(), u.ID); subErr == nil {
			subs = loadedSubs
		}
		subActive, subKind := h.resolveUserSubscriptionSummaryWithSubs(c.Request.Context(), &u, &record, hasRecord, plansByID, subs)
		payload["subscriptionActive"] = subActive
		if subKind != "" {
			payload["subscriptionKind"] = subKind
		}
		if len(subs) > 0 {
			if summary := h.summarizeAdminChannelSubscription(c.Request.Context(), subs, plansByID, nowUTC); summary != nil {
				if summary.active {
					payload["subscriptionActive"] = true
					if summary.kind != "" {
						payload["subscriptionKind"] = summary.kind
					}
				}
				payload["subscriptionProvider"] = summary.provider
				if summary.planID != "" {
					payload["subscriptionPlanId"] = summary.planID
				}
				payload["subscriptionStatus"] = summary.status
				if !summary.startsAt.IsZero() {
					payload["subscriptionStartsAt"] = summary.startsAt.UTC().Format(time.RFC3339)
				}
				if !summary.expiresAt.IsZero() {
					payload["subscriptionExpiresAt"] = summary.expiresAt.UTC().Format(time.RFC3339)
				}
				if summary.environment != "" {
					payload["subscriptionEnvironment"] = summary.environment
				}
				if isAppStoreProvider(summary.provider) {
					payload["subscriptionGranted"] = summary.granted
				}
			}
		}
		sanitized = append(sanitized, payload)
	}

	c.JSON(http.StatusOK, sanitized)
}

func normalizeSubscriptionKind(raw string) string {
	val := strings.ToLower(strings.TrimSpace(raw))
	switch {
	case strings.Contains(val, "year") || strings.Contains(val, "annual"):
		return "year"
	case strings.Contains(val, "month"):
		return "month"
	case strings.Contains(val, "payg") || strings.Contains(val, "pay_as_you_go") || strings.Contains(val, "topup") || strings.Contains(val, "top_up"):
		return "payg"
	default:
		return ""
	}
}

func inferSubscriptionKind(sub store.Subscription, plansByID map[string]store.BillingPlan) string {
	for _, key := range []string{"subscriptionType", "billingCycle", "interval"} {
		if raw, ok := sub.Meta[key].(string); ok {
			if kind := normalizeSubscriptionKind(raw); kind != "" {
				return kind
			}
		}
	}
	if plan, ok := plansByID[sub.PlanID]; ok {
		if kind := normalizeSubscriptionKind(plan.PriceUnit); kind != "" {
			return kind
		}
	}
	if kind := normalizeSubscriptionKind(sub.PlanID); kind != "" {
		return kind
	}
	return normalizeSubscriptionKind(sub.Kind)
}

type adminChannelSubscriptionSummary struct {
	active      bool
	provider    string
	planID      string
	kind        string
	status      string
	startsAt    time.Time
	expiresAt   time.Time
	environment string
	granted     bool
	tierRank    int
	updatedAt   time.Time
}

func (h *handler) summarizeAdminChannelSubscription(
	ctx context.Context,
	subs []store.Subscription,
	plansByID map[string]store.BillingPlan,
	now time.Time,
) *adminChannelSubscriptionSummary {
	var bestActive *adminChannelSubscriptionSummary
	var latest *adminChannelSubscriptionSummary
	for i := range subs {
		sub := &subs[i]
		provider := strings.ToLower(strings.TrimSpace(sub.Provider))
		if provider != "apple" && provider != "google_play" && provider != "google" &&
			!(provider == "stripe" && strings.EqualFold(strings.TrimSpace(sub.Kind), "subscription")) {
			continue
		}
		var start, end time.Time
		var active bool
		rawStatus := strings.ToLower(strings.TrimSpace(sub.Status))
		effectiveStatus := rawStatus
		switch provider {
		case "apple":
			start = subscriptionMetaTime(sub.Meta, "purchaseDate")
			end = subscriptionMetaTime(sub.Meta, "expiresAt")
			if isAppleSandboxSubscription(sub) {
				if trial, err := h.store.GetSandboxTrial(ctx, sub.UserID); err == nil && trial != nil {
					start = trial.StartedAt
					end = trial.ExpiresAt
				}
			}
			active, _ = h.isAppleSubscriptionActive(ctx, sub, now)
			if !active && rawStatus == "active" && !end.IsZero() && !now.Before(end) {
				effectiveStatus = "expired"
			}
		case "google_play", "google":
			start = subscriptionMetaTime(sub.Meta, "purchaseDate")
			if start.IsZero() {
				start = subscriptionMetaTime(sub.Meta, "startsAt")
			}
			end = subscriptionMetaTime(sub.Meta, "expiresAt")
			active = rawStatus == "active" && (end.IsZero() || now.Before(end))
			if !active && rawStatus == "active" && !end.IsZero() && !now.Before(end) {
				effectiveStatus = "expired"
			}
		case "stripe":
			start = subscriptionMetaTime(sub.Meta, "startsAt")
			if periodEnd, err := h.subscriptionEffectivePeriodEnd(ctx, sub); err == nil {
				end = periodEnd
			} else {
				end = subscriptionMetaTime(sub.Meta, "expiresAt")
			}
			if rawStatus == "active" || rawStatus == "trialing" || rawStatus == "canceling" {
				active = end.IsZero() || now.Before(end)
				if !active && !end.IsZero() && !now.Before(end) {
					effectiveStatus = "expired"
				}
			}
		}
		if active {
			effectiveStatus = "active"
		}
		var tier int
		if plan, ok := plansByID[sub.PlanID]; ok {
			p := plan
			tier = planTierRank(&p)
		}
		candidate := &adminChannelSubscriptionSummary{
			active:      active,
			provider:    provider,
			planID:      sub.PlanID,
			kind:        inferSubscriptionKind(*sub, plansByID),
			status:      effectiveStatus,
			startsAt:    start,
			expiresAt:   end,
			environment: parseAppleEnvironment(sub),
			granted:     sub.Meta["granted"] == true,
			tierRank:    tier,
			updatedAt:   sub.UpdatedAt,
		}
		if active {
			if bestActive == nil ||
				(candidate.granted && !bestActive.granted) ||
				(candidate.granted == bestActive.granted && candidate.tierRank > bestActive.tierRank) ||
				(candidate.granted == bestActive.granted && candidate.tierRank == bestActive.tierRank && candidate.expiresAt.After(bestActive.expiresAt)) {
				bestActive = candidate
			}
		}
		if latest == nil || candidate.updatedAt.After(latest.updatedAt) {
			latest = candidate
		}
	}
	if bestActive != nil {
		return bestActive
	}
	return latest
}

// resolveUserSubscriptionSummary mirrors metricsAdapter.FetchSubscriptionStates
// so /api/auth/admin/users matches /api/auth/admin/users/metrics overview counts.
func (h *handler) resolveUserSubscriptionSummary(
	ctx context.Context,
	user *store.User,
	record *store.SubscriptionRecord,
	hasRecord bool,
	plansByID map[string]store.BillingPlan,
) (bool, string) {
	var subs []store.Subscription
	if user != nil {
		if loaded, err := h.store.ListSubscriptionsByUser(ctx, user.ID); err == nil {
			subs = loaded
		}
	}
	return h.resolveUserSubscriptionSummaryWithSubs(ctx, user, record, hasRecord, plansByID, subs)
}

func (h *handler) resolveUserSubscriptionSummaryWithSubs(
	ctx context.Context,
	user *store.User,
	record *store.SubscriptionRecord,
	hasRecord bool,
	plansByID map[string]store.BillingPlan,
	subs []store.Subscription,
) (bool, string) {
	if user == nil {
		return false, ""
	}
	if len(subs) > 0 {
		if summary := h.summarizeAdminChannelSubscription(ctx, subs, plansByID, time.Now().UTC()); summary != nil && summary.active {
			return true, summary.kind
		}
	}
	if !hasRecord || record == nil {
		return false, ""
	}
	status := strings.ToLower(strings.TrimSpace(record.PaymentStatus))
	paid := status == "paid" || status == "已付费" || status == "已支付"
	now := time.Now().UTC()
	starts := record.ValidFrom == nil || !now.Before(*record.ValidFrom)
	ends := record.ValidUntil == nil || now.Before(record.ValidUntil.UTC().Truncate(24*time.Hour).AddDate(0, 0, 1))
	if paid && starts && ends && store.MonthlyQuotaGroup(user) == store.MonthlyPlusQuotaLimitGroup {
		return true, normalizeSubscriptionKind(record.SubscriptionType)
	}
	return false, ""
}

func (h *handler) updateUserRole(c *gin.Context) {
	if _, ok := h.requireAdminPermission(c, permissionAdminUsersRoleWrite); !ok {
		return
	}

	userId := c.Param("userId")
	if userId == "" {
		respondError(c, http.StatusBadRequest, "userId_required", "userId is required")
		return
	}

	var req struct {
		Role string `json:"role"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, "invalid_request", "invalid request payload")
		return
	}

	role := strings.ToLower(strings.TrimSpace(req.Role))
	if _, ok := assignableUserRoles[role]; !ok {
		respondError(c, http.StatusBadRequest, "invalid_role", "specified role is not allowed")
		return
	}

	user, err := h.store.GetUserByID(c.Request.Context(), userId)
	if err != nil {
		if errors.Is(err, store.ErrUserNotFound) {
			respondError(c, http.StatusNotFound, "user_not_found", "user not found")
			return
		}
		respondError(c, http.StatusInternalServerError, "update_failed", "failed to fetch user")
		return
	}
	if h.isRootAccount(user) {
		respondError(c, http.StatusForbidden, "root_protected", "root account role cannot be modified")
		return
	}

	user.Role = role
	// Role field update will trigger Level update in store if implemented according to plan
	// In store.go, normalizeUserRoleFields handles it.
	if err := h.store.UpdateUser(c.Request.Context(), user); err != nil {
		respondError(c, http.StatusInternalServerError, "update_failed", "failed to update user")
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "role updated", "user": sanitizeUser(user, nil)})
}

// updateUserGroups replaces an existing user's group/segment tags (e.g.
// operator-defined labels like "segment:subscribed", "segment:beta") for an
// already-created account. Creation-time group assignment already existed
// via createCustomUser; this is the missing edit path for accounts that
// already exist — the management console could display groups per user but
// had no way to change them after the fact.
func (h *handler) updateUserGroups(c *gin.Context) {
	actor, ok := h.requireAdminPermission(c, permissionAdminUsersRoleWrite)
	if !ok {
		return
	}

	userId := c.Param("userId")
	if userId == "" {
		respondError(c, http.StatusBadRequest, "userId_required", "userId is required")
		return
	}

	var req struct {
		Groups []string `json:"groups"`
		Reason *string  `json:"reason"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, "invalid_request", "invalid request payload")
		return
	}

	user, err := h.store.GetUserByID(c.Request.Context(), userId)
	if err != nil {
		if errors.Is(err, store.ErrUserNotFound) {
			respondError(c, http.StatusNotFound, "user_not_found", "user not found")
			return
		}
		respondError(c, http.StatusInternalServerError, "update_failed", "failed to fetch user")
		return
	}
	if h.isRootAccount(user) {
		respondError(c, http.StatusForbidden, "root_protected", "root account groups cannot be modified")
		return
	}

	hasWhitelistBefore := store.IsWhitelistFreeMember(user)
	hasTrialBefore := store.IsOneTimeTrialMember(user)
	currentPlanGroup := store.MonthlyQuotaGroup(user)
	if err := h.validateSubscriptionOverride(c.Request.Context(), actor, user, req.Groups); err != nil {
		respondError(c, http.StatusBadRequest, "invalid_subscription_override", err.Error())
		return
	}
	for _, requested := range req.Groups {
		trimmedReq := strings.TrimSpace(requested)
		if (isMonthlyQuotaGroup(trimmedReq) && store.NormalizeMonthlyQuotaGroup(trimmedReq) != currentPlanGroup) ||
			(trimmedReq == store.WhitelistFreeQuotaGroup && !hasWhitelistBefore) ||
			(trimmedReq == store.OneTimeTrialQuotaGroup && !hasTrialBefore) {
			respondError(c, http.StatusBadRequest, "plan_group_requires_plan_id", "managed quota groups must be changed through plan-group operations")
			return
		}
	}
	requestedHasWhitelist := false
	requestedHasTrial := false
	for _, g := range req.Groups {
		switch strings.TrimSpace(g) {
		case store.WhitelistFreeQuotaGroup:
			requestedHasWhitelist = true
		case store.OneTimeTrialQuotaGroup:
			requestedHasTrial = true
		}
	}
	if (hasWhitelistBefore && !requestedHasWhitelist) || (hasTrialBefore && !requestedHasTrial) {
		respondError(c, http.StatusBadRequest, "plan_group_requires_plan_id", "managed quota groups must be changed through plan-group operations")
		return
	}
	reason, ok := operationReason(c, req.Reason)
	if !ok {
		return
	}
	previousGroups := user.Groups
	sourcePlan := store.SubscriptionSourcePlan(user.Groups)
	user.Groups = store.WithSubscriptionSourcePlan(store.PreserveRegistrationGroups(user.Groups, normalizeGroups(req.Groups)), sourcePlan)
	if currentPlanGroup != "" {
		user.Groups = replaceMonthlyQuotaGroup(user.Groups, currentPlanGroup)
	}
	if hasWhitelistBefore {
		user.Groups = normalizeGroups(append(user.Groups, store.WhitelistFreeQuotaGroup))
	}
	if hasTrialBefore {
		user.Groups = normalizeGroups(append(user.Groups, store.OneTimeTrialQuotaGroup))
	}
	audit := &store.AuditLog{Action: "admin.user.groups.update", ActorUUID: actor.ID, Details: auditDetails(user.ID, reason, nil, nil)}
	if err := h.store.UpdateUserGroupsWithAudit(c.Request.Context(), user, previousGroups, audit); err != nil {
		if errors.Is(err, store.ErrUserGroupsChanged) {
			respondError(c, http.StatusConflict, "groups_changed", "account groups changed; refresh and review again")
			return
		}
		if errors.Is(err, store.ErrUserProtected) {
			respondError(c, http.StatusForbidden, "root_protected", "root account groups cannot be modified")
			return
		}
		respondError(c, http.StatusInternalServerError, "update_failed", "failed to update user")
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "groups updated", "user": sanitizeUser(user, nil)})
}

func (h *handler) resetUserRole(c *gin.Context) {
	if _, ok := h.requireAdminPermission(c, permissionAdminUsersRoleWrite); !ok {
		return
	}

	userId := c.Param("userId")
	if userId == "" {
		respondError(c, http.StatusBadRequest, "userId_required", "userId is required")
		return
	}

	user, err := h.store.GetUserByID(c.Request.Context(), userId)
	if err != nil {
		if errors.Is(err, store.ErrUserNotFound) {
			respondError(c, http.StatusNotFound, "user_not_found", "user not found")
			return
		}
		respondError(c, http.StatusInternalServerError, "update_failed", "failed to fetch user")
		return
	}
	if h.isRootAccount(user) {
		respondError(c, http.StatusForbidden, "root_protected", "root account role cannot be modified")
		return
	}

	user.Role = store.RoleUser
	if err := h.store.UpdateUser(c.Request.Context(), user); err != nil {
		respondError(c, http.StatusInternalServerError, "update_failed", "failed to update user")
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "role reset", "user": sanitizeUser(user, nil)})
}

func (h *handler) isReadOnlyAccount(user *store.User) bool {
	if user == nil {
		return false
	}
	// Root/SuperAdmin is never read-only (unless we want to enforce it for everyone else)
	if isRootUser(user) {
		return false
	}

	// Explicit Read-Only Roles/Groups
	if strings.EqualFold(strings.TrimSpace(user.Role), store.RoleReadOnly) {
		return true
	}
	for _, group := range user.Groups {
		if strings.EqualFold(strings.TrimSpace(group), "ReadOnly Role") {
			return true
		}
	}

	// Default policy: Allow modification for regular users.
	// Only users explicitly assigned to a specific "ReadOnly Role" are read-only.
	return false
}

func isRootUser(user *store.User) bool {
	// Use store.LevelAdmin as the threshold since LevelSuperAdmin is not defined
	// and RoleRoot/RoleAdmin identify admin privileges.
	return user.Level <= store.LevelAdmin || strings.EqualFold(user.Role, store.RoleRoot) || strings.EqualFold(user.Role, store.RoleAdmin)
}

func (h *handler) isRootAccount(user *store.User) bool {
	if user == nil {
		return false
	}
	return store.IsRootRole(user.Role)
}

func parseImageVersionInfo(imageRef string) imageVersionInfo {
	ref := strings.TrimSpace(imageRef)
	info := imageVersionInfo{ImageRef: ref}
	if ref == "" {
		return info
	}

	if idx := strings.LastIndex(ref, "@"); idx >= 0 {
		ref = ref[:idx]
	}

	tag := ref
	if idx := strings.LastIndex(tag, ":"); idx >= 0 && idx > strings.LastIndex(tag, "/") {
		tag = tag[idx+1:]
	}
	tag = strings.TrimSpace(tag)
	info.Tag = tag

	switch {
	case isHexCommit(tag):
		info.Commit = tag
		info.Version = tag
	case strings.HasPrefix(tag, "sha-") && isHexCommit(strings.TrimPrefix(tag, "sha-")):
		info.Commit = strings.TrimPrefix(tag, "sha-")
		info.Version = tag
	case strings.HasPrefix(tag, "v") && len(tag) > 1:
		info.Version = tag
	default:
		info.Version = tag
	}

	return info
}

func isHexCommit(value string) bool {
	if len(value) < 7 || len(value) > 40 {
		return false
	}
	for _, r := range value {
		switch {
		case r >= '0' && r <= '9':
		case r >= 'a' && r <= 'f':
		default:
			return false
		}
	}
	return true
}

func respondError(c *gin.Context, status int, code, message string) {
	if status >= 500 {
		slog.Error("api_error", "status", status, "code", code, "message", message, "path", c.Request.URL.Path, "method", c.Request.Method)
	}

	c.JSON(status, gin.H{
		"error":   code,
		"message": message,
	})
}

func extractToken(header string) string {
	if header == "" {
		return ""
	}
	const prefix = "Bearer "
	if strings.HasPrefix(header, prefix) {
		header = header[len(prefix):]
	}
	return strings.TrimSpace(header)
}
