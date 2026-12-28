//go:build !no_apm

package observability

import (
	"crypto/subtle"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"errors"
)

const (
	defaultDebugTracingTTL = 15 * time.Minute
	maxDebugTracingTTL     = 60 * time.Minute
)

var (
	runtimeTracingEnabled atomic.Bool
	runtimeTracingMu      sync.Mutex
	runtimeDefaultEnabled bool
	runtimeActiveProvider = ProviderNone
	runtimeServiceName    string
	runtimeExpiresAt      time.Time
	runtimeRevertTimer    *time.Timer
)

// TracingDebugStatus describes live runtime tracing state for /internal/debug/tracing.
type TracingDebugStatus struct {
	Service          string  `json:"service"`
	Provider         string  `json:"provider"`
	Enabled          bool    `json:"enabled"`
	DefaultEnabled   bool    `json:"defaultEnabled"`
	AgentAddr        string  `json:"agentAddr"`
	ExpiresAt        *string `json:"expiresAt,omitempty"`
	RemainingSeconds int64   `json:"remainingSeconds"`
}

// IsTracingEnabled reports whether live tracing span generation is currently active.
func IsTracingEnabled() bool {
	return runtimeTracingEnabled.Load()
}

func recordConfiguredTracingState(provider, service string) {
	runtimeTracingMu.Lock()
	defer runtimeTracingMu.Unlock()
	runtimeServiceName = service
	runtimeActiveProvider = provider
	enabled := provider != ProviderNone
	runtimeDefaultEnabled = enabled
	runtimeTracingEnabled.Store(enabled)
	if runtimeRevertTimer != nil {
		runtimeRevertTimer.Stop()
		runtimeRevertTimer = nil
	}
	runtimeExpiresAt = time.Time{}
}

// GetTracingDebugStatus returns the current live tracing state.
func GetTracingDebugStatus(defaultService string) TracingDebugStatus {
	runtimeTracingMu.Lock()
	defer runtimeTracingMu.Unlock()
	svc := runtimeServiceName
	if strings.TrimSpace(svc) == "" {
		svc = firstNonEmpty(os.Getenv("OTEL_SERVICE_NAME"), defaultService)
	}
	st := TracingDebugStatus{
		Service:        svc,
		Provider:       runtimeActiveProvider,
		Enabled:        runtimeTracingEnabled.Load(),
		DefaultEnabled: runtimeDefaultEnabled,
	}
	if !runtimeExpiresAt.IsZero() && time.Now().Before(runtimeExpiresAt) {
		iso := runtimeExpiresAt.UTC().Format(time.RFC3339)
		st.ExpiresAt = &iso
		st.RemainingSeconds = int64(time.Until(runtimeExpiresAt).Seconds())
		if st.RemainingSeconds < 0 {
			st.RemainingSeconds = 0
		}
	}
	return st
}

// SetTracingDebugEnabled toggles live tracing via Option C with optional TTL auto-revert.
func SetTracingDebugEnabled(defaultService string, enabled bool, ttl time.Duration) (TracingDebugStatus, error) {
	runtimeTracingMu.Lock()
	defer runtimeTracingMu.Unlock()

	if runtimeRevertTimer != nil {
		runtimeRevertTimer.Stop()
		runtimeRevertTimer = nil
	}
	runtimeExpiresAt = time.Time{}

	svc := firstNonEmpty(os.Getenv("OTEL_SERVICE_NAME"), defaultService)
	runtimeServiceName = svc

	if !enabled {
		runtimeTracingEnabled.Store(false)
		return TracingDebugStatus{
			Service:        svc,
			Provider:       runtimeActiveProvider,
			Enabled:        false,
			DefaultEnabled: runtimeDefaultEnabled,
		}, nil
	}

	if runtimeActiveProvider != ProviderOTel {
		return TracingDebugStatus{}, errors.New("OpenTelemetry is not configured at startup")
	}
	runtimeTracingEnabled.Store(true)

	if ttl <= 0 {
		ttl = defaultDebugTracingTTL
	}
	if ttl > maxDebugTracingTTL {
		ttl = maxDebugTracingTTL
	}
	expires := time.Now().Add(ttl)
	runtimeExpiresAt = expires
	runtimeRevertTimer = time.AfterFunc(ttl, func() {
		runtimeTracingMu.Lock()
		defer runtimeTracingMu.Unlock()
		if !runtimeExpiresAt.IsZero() && !time.Now().Before(runtimeExpiresAt) {
			runtimeTracingEnabled.Store(runtimeDefaultEnabled)
			runtimeExpiresAt = time.Time{}
			runtimeRevertTimer = nil
		}
	})

	iso := expires.UTC().Format(time.RFC3339)
	return TracingDebugStatus{
		Service:          svc,
		Provider:         runtimeActiveProvider,
		Enabled:          true,
		DefaultEnabled:   runtimeDefaultEnabled,
		ExpiresAt:        &iso,
		RemainingSeconds: int64(time.Until(expires).Seconds()),
	}, nil
}

// DebugTracingHandler serves internal GET/POST /internal/debug/tracing protected by INTERNAL_SERVICE_TOKEN.
func DebugTracingHandler(defaultService, internalToken string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		expected := strings.TrimSpace(internalToken)
		if expected == "" {
			expected = strings.TrimSpace(os.Getenv("INTERNAL_SERVICE_TOKEN"))
		}
		if expected == "" {
			writeDebugJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "internal_service_token_not_configured"})
			return
		}
		authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
		const prefix = "Bearer "
		if !strings.HasPrefix(authHeader, prefix) {
			writeDebugJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		provided := strings.TrimSpace(strings.TrimPrefix(authHeader, prefix))
		if subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) != 1 {
			writeDebugJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}

		switch r.Method {
		case http.MethodGet:
			writeDebugJSON(w, http.StatusOK, GetTracingDebugStatus(defaultService))
		case http.MethodPost:
			enabled, ttl, err := parseDebugTracingRequest(r)
			if err != nil {
				writeDebugJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			st, err := SetTracingDebugEnabled(defaultService, enabled, ttl)
			if err != nil {
				writeDebugJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			writeDebugJSON(w, http.StatusOK, st)
		default:
			w.Header().Set("Allow", "GET, POST")
			writeDebugJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		}
	})
}

func parseDebugTracingRequest(r *http.Request) (bool, time.Duration, error) {
	var (
		hasEnabled bool
		enabled    bool
		ttl        time.Duration
	)
	if raw := strings.TrimSpace(r.URL.Query().Get("enabled")); raw != "" {
		v, err := strconv.ParseBool(raw)
		if err != nil {
			return false, 0, err
		}
		enabled = v
		hasEnabled = true
	}
	if rawTTL := strings.TrimSpace(r.URL.Query().Get("ttl")); rawTTL != "" {
		d, err := time.ParseDuration(rawTTL)
		if err != nil {
			return false, 0, err
		}
		ttl = d
	}
	if r.Body != nil {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
		if len(strings.TrimSpace(string(body))) > 0 {
			var payload struct {
				Enabled *bool  `json:"enabled"`
				TTL     string `json:"ttl"`
			}
			if err := json.Unmarshal(body, &payload); err != nil {
				return false, 0, err
			}
			if payload.Enabled != nil {
				enabled = *payload.Enabled
				hasEnabled = true
			}
			if strings.TrimSpace(payload.TTL) != "" {
				d, err := time.ParseDuration(strings.TrimSpace(payload.TTL))
				if err != nil {
					return false, 0, err
				}
				ttl = d
			}
		}
	}
	if !hasEnabled {
		return false, 0, io.ErrUnexpectedEOF
	}
	return enabled, ttl, nil
}

func writeDebugJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
