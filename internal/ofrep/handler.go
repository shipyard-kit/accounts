package ofrep

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
)

const (
	// MaxBodyBytes enforces the 4KB OFREP request body cap.
	MaxBodyBytes = 4096
	// MaxContextDepth limits context nesting depth (flat fields or 1 nested level).
	MaxContextDepth = 2
	// AnonCookieName is the stable anonymous targeting cookie name.
	AnonCookieName = "ofrep_anon_tk"
	// DefaultRateLimitPerMin is the default per-caller sliding-window limit.
	DefaultRateLimitPerMin = 120
)

// IdentityResolver resolves the caller's verified identity from the request.
// It must never redirect unauthenticated callers; return Identity{Role: "anonymous"}.
type IdentityResolver func(c *gin.Context) Identity

// HTTPSChecker reports whether the incoming request arrived over HTTPS.
type HTTPSChecker func(c *gin.Context) bool

// Gateway serves authoritative OFREP v1 endpoints.
type Gateway struct {
	schema           *Schema
	rules            *RuleSet
	router           *StaticRouter
	observer         Observer
	resolveIdentity  IdentityResolver
	isHTTPS          HTTPSChecker
	environment      string
	anonCookieSecret []byte
	limiter          *slidingWindowLimiter
}

// GatewayConfig configures a Gateway instance.
type GatewayConfig struct {
	Schema           *Schema
	Rules            *RuleSet
	Router           *StaticRouter
	Observer         Observer
	ResolveIdentity  IdentityResolver
	IsHTTPS          HTTPSChecker
	Environment      string
	AnonCookieSecret string
	RateLimitPerMin  int
}

// NewGateway constructs a validated OFREP v1 Gateway.
func NewGateway(cfg GatewayConfig) (*Gateway, error) {
	if cfg.Schema == nil || cfg.Rules == nil {
		schema, rules, err := LoadEmbeddedSchema()
		if err != nil {
			return nil, err
		}
		if cfg.Schema == nil {
			cfg.Schema = schema
		}
		if cfg.Rules == nil {
			cfg.Rules = rules
		}
	}
	if cfg.Observer == nil {
		cfg.Observer = NewOTelObserver(nil)
	}
	if cfg.Router == nil {
		cfg.Router = NewStaticRouter(RouterConfig{
			Schema:             cfg.Schema,
			DefaultBackend:     BackendID(strings.ToLower(strings.TrimSpace(os.Getenv("FLAG_BACKEND")))),
			UsePrefixOverrides: strings.EqualFold(strings.TrimSpace(os.Getenv("OFREP_USE_PREFIX_OVERRIDES")), "true"),
			Timeout:            ResolveUpstreamTimeoutFromEnv(),
			Adapters: map[BackendID]FlagBackendAdapter{
				BackendSelfHosted: NewSelfHostedAdapter(cfg.Rules, os.Getenv("FLAGD_OFREP_URL"), nil),
				BackendGuance: NewGuanceAdapter(GuanceConfig{
					Endpoint:    os.Getenv("GFEATURE_ENDPOINT"),
					Environment: os.Getenv("GFEATURE_ENVIRONMENT"),
					Project:     os.Getenv("GFEATURE_PROJECT"),
					ClientToken: os.Getenv("GFEATURE_CLIENT_TOKEN"),
				}),
			},
			Observer: cfg.Observer,
		})
	}
	if cfg.ResolveIdentity == nil {
		cfg.ResolveIdentity = func(*gin.Context) Identity {
			return Identity{Role: "anonymous"}
		}
	}
	if cfg.IsHTTPS == nil {
		cfg.IsHTTPS = func(c *gin.Context) bool {
			return c.Request != nil && c.Request.TLS != nil
		}
	}
	env := strings.TrimSpace(cfg.Environment)
	if env == "" {
		env = strings.TrimSpace(os.Getenv("FLAG_ENV"))
	}
	if env == "" {
		env = "prod"
	}
	limit := cfg.RateLimitPerMin
	if limit <= 0 {
		if raw := strings.TrimSpace(os.Getenv("OFREP_RATE_LIMIT_PER_MIN")); raw != "" {
			if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
				limit = parsed
			}
		}
	}
	if limit <= 0 {
		limit = DefaultRateLimitPerMin
	}
	return &Gateway{
		schema:           cfg.Schema,
		rules:            cfg.Rules,
		router:           cfg.Router,
		observer:         cfg.Observer,
		resolveIdentity:  cfg.ResolveIdentity,
		isHTTPS:          cfg.IsHTTPS,
		environment:      env,
		anonCookieSecret: []byte(strings.TrimSpace(cfg.AnonCookieSecret)),
		limiter:          newSlidingWindowLimiter(limit, time.Minute),
	}, nil
}

// RegisterRoutes mounts the OFREP v1 evaluation endpoints onto r.
func (g *Gateway) RegisterRoutes(r gin.IRouter) {
	group := r.Group("/ofrep/v1/evaluate")
	group.OPTIONS("/flags", g.handlePreflight)
	group.OPTIONS("/flags/:key", g.handlePreflight)
	group.POST("/flags", g.EvaluateBulk)
	group.POST("/flags/:key", g.EvaluateSingle)
}

func (g *Gateway) handlePreflight(c *gin.Context) {
	g.applyCORS(c)
	c.Status(http.StatusNoContent)
}

func (g *Gateway) applyCORS(c *gin.Context) {
	origin := strings.TrimSpace(c.GetHeader("Origin"))
	if origin == "" {
		return
	}
	if !isAllowedOFREPOrigin(origin) {
		return
	}
	c.Header("Access-Control-Allow-Origin", origin)
	c.Header("Access-Control-Allow-Credentials", "true")
	c.Header("Access-Control-Allow-Methods", "POST, OPTIONS")
	c.Header("Access-Control-Allow-Headers", "Content-Type, Authorization, If-None-Match, Accept")
	c.Header("Access-Control-Expose-Headers", "ETag, Retry-After, X-OFREP-Cache")
	c.Header("Vary", "Origin")
}

func isAllowedOFREPOrigin(origin string) bool {
	lower := strings.ToLower(strings.TrimSpace(origin))
	if lower == "https://svc.plus" || strings.HasSuffix(lower, ".svc.plus") || lower == "https://xworktech.com" {
		return true
	}
	return strings.HasPrefix(lower, "http://localhost:") || strings.HasPrefix(lower, "http://127.0.0.1:")
}

// EvaluateBulk handles POST /ofrep/v1/evaluate/flags.
func (g *Gateway) EvaluateBulk(c *gin.Context) {
	start := time.Now()
	g.applyCORS(c)

	if !g.allowRateLimit(c) {
		return
	}

	rawClientCtx, err := readAndValidateContext(c)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"errorCode":    ErrorCodeInvalidContext,
			"errorDetails": err.Error(),
		})
		return
	}

	tc := g.buildTrustedContext(c, rawClientCtx)
	etag := g.computeETag(tc)

	if ifNoneMatchMatches(c.GetHeader("If-None-Match"), etag) {
		c.Header("ETag", etag)
		c.Header("Cache-Control", "private, max-age=15, must-revalidate")
		c.Header("X-OFREP-Cache", "304")
		g.observer.RecordEvaluation(c.Request.Context(), EvaluationEvent{
			FlagKey:          "*",
			Reason:           ReasonCached,
			Backend:          g.router.defaultBackend,
			CacheStatus:      "304",
			LatencyMs:        time.Since(start).Milliseconds(),
			TargetingKeyHash: hashTargetingKey(tc.TargetingKey),
		})
		c.Status(http.StatusNotModified)
		return
	}

	publicFlags := g.schema.PublicFlags()
	start = time.Now()
	results, fallbackReason := g.router.EvaluateAllPublicFlags(c.Request.Context(), publicFlags, tc)

	cacheStatus := "MISS"
	if fallbackReason != "" {
		cacheStatus = "FALLBACK"
		c.Header("Cache-Control", "no-store")
		g.observer.RecordFallback(c.Request.Context(), g.router.defaultBackend, fallbackReason)
	} else {
		c.Header("ETag", etag)
		c.Header("Cache-Control", "private, max-age=15, must-revalidate")
	}
	c.Header("X-OFREP-Cache", cacheStatus)

	elapsed := time.Since(start)
	latency := elapsed.Milliseconds()
	durationMs := float64(elapsed.Microseconds()) / 1000.0
	tkHash := hashTargetingKey(tc.TargetingKey)
	for _, res := range results {
		g.observer.RecordEvaluation(c.Request.Context(), EvaluationEvent{
			FlagKey:          res.Key,
			Variant:          res.Variant,
			Reason:           res.Reason,
			Version:          extractFlagVersion(res.Metadata),
			ErrorType:        extractErrorType(res),
			Backend:          g.router.ResolveBackend(res.Key),
			CacheStatus:      cacheStatus,
			LatencyMs:        latency,
			DurationMs:       durationMs,
			SharedBatch:      len(publicFlags) > 1,
			TargetingKeyHash: tkHash,
		})
	}

	c.JSON(http.StatusOK, gin.H{"flags": results})
}

// EvaluateSingle handles POST /ofrep/v1/evaluate/flags/:key.
func (g *Gateway) EvaluateSingle(c *gin.Context) {
	g.applyCORS(c)

	if !g.allowRateLimit(c) {
		return
	}

	key := strings.TrimSpace(c.Param("key"))
	entry, ok := g.schema.PublicFlag(key)
	if !ok {
		// Identical response for unknown and internal flags (no existence oracle).
		c.JSON(http.StatusNotFound, gin.H{
			"key":          key,
			"errorCode":    ErrorCodeFlagNotFound,
			"errorDetails": "Flag not found",
		})
		return
	}

	rawClientCtx, err := readAndValidateContext(c)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"errorCode":    ErrorCodeInvalidContext,
			"errorDetails": err.Error(),
		})
		return
	}

	tc := g.buildTrustedContext(c, rawClientCtx)
	start := time.Now()
	res, backendID, fallbackReason := g.router.EvaluateFlag(c.Request.Context(), entry, tc)

	cacheStatus := "MISS"
	if fallbackReason != "" {
		cacheStatus = "FALLBACK"
		c.Header("Cache-Control", "no-store")
		g.observer.RecordFallback(c.Request.Context(), backendID, fallbackReason)
	} else {
		c.Header("Cache-Control", "private, max-age=15, must-revalidate")
	}
	c.Header("X-OFREP-Cache", cacheStatus)

	elapsed := time.Since(start)
	g.observer.RecordEvaluation(c.Request.Context(), EvaluationEvent{
		FlagKey:          res.Key,
		Variant:          res.Variant,
		Reason:           res.Reason,
		Version:          extractFlagVersion(res.Metadata),
		ErrorType:        extractErrorType(res),
		Backend:          backendID,
		CacheStatus:      cacheStatus,
		LatencyMs:        elapsed.Milliseconds(),
		DurationMs:       float64(elapsed.Microseconds()) / 1000.0,
		TargetingKeyHash: hashTargetingKey(tc.TargetingKey),
	})

	c.JSON(http.StatusOK, res)
}

func extractFlagVersion(metadata map[string]any) string {
	if metadata == nil {
		return ""
	}
	if v, ok := metadata["gfeature.flag_version"].(string); ok {
		return strings.TrimSpace(v)
	}
	return ""
}

func extractErrorType(res EvaluationResult) string {
	if code := strings.TrimSpace(res.ErrorCode); code != "" {
		return code
	}
	if res.Reason == ReasonError {
		return ErrorCodeGeneral
	}
	return ""
}

func (g *Gateway) allowRateLimit(c *gin.Context) bool {
	clientKey := c.ClientIP()
	if clientKey == "" {
		clientKey = "unknown"
	}
	allowed, retryAfter := g.limiter.Allow(clientKey, time.Now())
	if !allowed {
		c.Header("Retry-After", strconv.Itoa(retryAfter))
		c.JSON(http.StatusTooManyRequests, gin.H{
			"errorCode":    ErrorCodeGeneral,
			"errorDetails": "Rate limit exceeded",
		})
		return false
	}
	return true
}

func (g *Gateway) buildTrustedContext(c *gin.Context, clientCtx map[string]any) TrustedContext {
	id := g.resolveIdentity(c)
	role := normalizeRole(id.Role, id.Authenticated)

	clientAttrs := make(map[string]string)
	for k, v := range clientCtx {
		if !g.schema.IsAllowedClientAttr(k) {
			continue
		}
		if strVal, ok := stringifyPrimitive(v); ok {
			clientAttrs[k] = strVal
		}
	}

	targetingKey := ""
	if id.Authenticated && strings.TrimSpace(id.UserID) != "" {
		targetingKey = strings.TrimSpace(id.UserID)
	} else {
		targetingKey = g.resolveOrIssueAnonKey(c, clientCtx)
	}

	return TrustedContext{
		TargetingKey:  targetingKey,
		Authenticated: id.Authenticated,
		UserID:        strings.TrimSpace(id.UserID),
		TenantID:      strings.TrimSpace(id.TenantID),
		Role:          role,
		Plan:          strings.TrimSpace(id.Plan),
		IsInternal:    id.IsInternal || role == "admin" || role == "operator",
		Environment:   g.environment,
		ClientAttrs:   clientAttrs,
	}
}

func (g *Gateway) resolveOrIssueAnonKey(c *gin.Context, clientCtx map[string]any) string {
	if cookie, err := c.Cookie(AnonCookieName); err == nil {
		if trimmed := strings.TrimSpace(cookie); trimmed != "" && len(trimmed) <= 128 {
			return trimmed
		}
	}
	// If the caller supplied a non-empty anonymous targetingKey, derive a stable HMAC token from it
	// so stateless clients without cookie jars still get consistent buckets.
	var tk string
	if raw, ok := clientCtx["targetingKey"].(string); ok && strings.TrimSpace(raw) != "" && len(raw) <= 128 {
		tk = "anon_" + g.hmacToken(strings.TrimSpace(raw))
	} else {
		var buf [16]byte
		_, _ = rand.Read(buf[:])
		tk = "anon_" + hex.EncodeToString(buf[:])
	}
	c.SetSameSite(http.SameSiteLaxMode)
	c.SetCookie(AnonCookieName, tk, 86400*30, "/", "", g.isHTTPS(c), true)
	return tk
}

func (g *Gateway) hmacToken(input string) string {
	if len(g.anonCookieSecret) > 0 {
		mac := hmac.New(sha256.New, g.anonCookieSecret)
		mac.Write([]byte(input))
		return hex.EncodeToString(mac.Sum(nil)[:12])
	}
	sum := sha256.Sum256([]byte("ofrep-anon:" + input))
	return hex.EncodeToString(sum[:12])
}

func (g *Gateway) computeETag(tc TrustedContext) string {
	payload, _ := json.Marshal(tc)
	sum := sha256.Sum256(payload)
	return fmt.Sprintf(`W/"%s-%s-%s"`, g.schema.Revision, g.rules.Revision, hex.EncodeToString(sum[:8]))
}

func ifNoneMatchMatches(headerVal, etag string) bool {
	if strings.TrimSpace(headerVal) == "" {
		return false
	}
	for _, candidate := range strings.Split(headerVal, ",") {
		c := strings.TrimSpace(candidate)
		if c == etag || c == "*" {
			return true
		}
	}
	return false
}

func normalizeRole(raw string, authenticated bool) string {
	if !authenticated {
		return "anonymous"
	}
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "root", "admin":
		return "admin"
	case "operator":
		return "operator"
	default:
		return "tenant"
	}
}

func readAndValidateContext(c *gin.Context) (map[string]any, error) {
	if c.Request == nil || c.Request.Body == nil {
		return map[string]any{}, nil
	}
	limited := io.LimitReader(c.Request.Body, MaxBodyBytes+1)
	raw, err := io.ReadAll(limited)
	if err != nil {
		return nil, errors.New("failed to read request body")
	}
	if len(raw) > MaxBodyBytes {
		return nil, errors.New("Context exceeds 4KB limit")
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return map[string]any{}, nil
	}
	var envelope struct {
		Context map[string]any `json:"context"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return nil, errors.New("invalid JSON request body")
	}
	if envelope.Context == nil {
		return map[string]any{}, nil
	}
	if jsonDepth(envelope.Context) > MaxContextDepth {
		return nil, errors.New("Context exceeds max nesting depth 2")
	}
	return envelope.Context, nil
}

func jsonDepth(value any) int {
	switch typed := value.(type) {
	case map[string]any:
		maxChild := 0
		for _, v := range typed {
			if d := jsonDepth(v); d > maxChild {
				maxChild = d
			}
		}
		return 1 + maxChild
	case []any:
		maxChild := 0
		for _, v := range typed {
			if d := jsonDepth(v); d > maxChild {
				maxChild = d
			}
		}
		return 1 + maxChild
	default:
		return 0
	}
}

func stringifyPrimitive(v any) (string, bool) {
	switch typed := v.(type) {
	case string:
		return typed, true
	case bool:
		return strconv.FormatBool(typed), true
	case float64:
		return strconv.FormatFloat(typed, 'f', -1, 64), true
	default:
		return "", false
	}
}

type slidingWindowLimiter struct {
	mu     sync.Mutex
	limit  int
	window time.Duration
	hits   map[string][]time.Time
}

func newSlidingWindowLimiter(limit int, window time.Duration) *slidingWindowLimiter {
	return &slidingWindowLimiter{
		limit:  limit,
		window: window,
		hits:   make(map[string][]time.Time),
	}
}

func (l *slidingWindowLimiter) Allow(key string, now time.Time) (bool, int) {
	l.mu.Lock()
	defer l.mu.Unlock()

	cutoff := now.Add(-l.window)
	prev := l.hits[key]
	kept := prev[:0]
	for _, ts := range prev {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= l.limit {
		l.hits[key] = kept
		wait := int(kept[0].Add(l.window).Sub(now).Seconds()) + 1
		if wait < 1 {
			wait = 1
		}
		return false, wait
	}
	l.hits[key] = append(kept, now)
	return true, 0
}
