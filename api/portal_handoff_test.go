package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"account/internal/store"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/pquerna/otp/totp"
	"golang.org/x/crypto/bcrypt"
)

func TestMFALoginWithRecoveryCodeIsSingleUseAndAtomic(t *testing.T) {
	gin.SetMode(gin.TestMode)
	ctx := context.Background()
	st := store.NewMemoryStore()
	secret := "JBSWY3DPEHPK3PXP"
	password := "StrongPass!23"
	hashed, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	user := &store.User{
		ID:             uuid.NewString(),
		Name:           "MFA Recovery Login User",
		Email:          "mfa-login-recovery@example.invalid",
		Role:           store.RoleUser,
		Active:         true,
		EmailVerified:  true,
		PasswordHash:   string(hashed),
		MFAEnabled:     true,
		MFATOTPSecret:  secret,
		MFAConfirmedAt: time.Now().UTC(),
	}
	if err := st.CreateUser(ctx, user); err != nil {
		t.Fatalf("create user: %v", err)
	}
	sessToken := strings.Repeat("s", 64)
	if err := st.CreateSession(ctx, sessToken, user.ID, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("create session: %v", err)
	}
	router := gin.New()
	RegisterRoutes(router, WithStore(st))

	// Issue recovery codes via authenticated TOTP rotation.
	totpCode, err := totp.GenerateCode(secret, time.Now().UTC())
	if err != nil {
		t.Fatalf("generate totp: %v", err)
	}
	rotRec := postAuthJSON(router, "/api/auth/mfa/recovery-codes", map[string]string{"code": totpCode}, sessToken)
	if rotRec.Code != http.StatusCreated {
		t.Fatalf("rotate recovery codes: %d %s", rotRec.Code, rotRec.Body.String())
	}
	var issued struct {
		RecoveryCodes []string `json:"recoveryCodes"`
	}
	if err := json.Unmarshal(rotRec.Body.Bytes(), &issued); err != nil || len(issued.RecoveryCodes) < 2 {
		t.Fatalf("decode issued codes: %v %+v", err, issued)
	}

	// Start password login to receive MFA ticket.
	loginRec := postAuthJSON(router, "/api/auth/login", map[string]string{
		"email":    user.Email,
		"password": password,
	}, "")
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login: %d %s", loginRec.Code, loginRec.Body.String())
	}
	var loginPayload struct {
		MFATicket string `json:"mfa_ticket"`
	}
	_ = json.Unmarshal(loginRec.Body.Bytes(), &loginPayload)
	if loginPayload.MFATicket == "" {
		t.Fatalf("expected mfa_ticket, got %s", loginRec.Body.String())
	}

	// Concurrent verification with the same recovery code: exactly 1 succeeds.
	var wg sync.WaitGroup
	start := make(chan struct{})
	var wins atomic.Int32
	var denies atomic.Int32
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			rec := postAuthJSON(router, "/api/auth/mfa/verify", map[string]string{
				"mfa_ticket": loginPayload.MFATicket,
				"method":     "recovery_code",
				"code":       issued.RecoveryCodes[0],
			}, "")
			switch rec.Code {
			case http.StatusOK:
				wins.Add(1)
			case http.StatusUnauthorized:
				denies.Add(1)
			default:
				t.Errorf("unexpected status %d: %s", rec.Code, rec.Body.String())
			}
		}()
	}
	close(start)
	wg.Wait()
	if wins.Load() != 1 || denies.Load() != 3 {
		t.Fatalf("expected 1 win / 3 denies for concurrent recovery_code login, got wins=%d denies=%d", wins.Load(), denies.Load())
	}

	// Second login attempting to reuse the already-consumed recovery code fails.
	loginRec2 := postAuthJSON(router, "/api/auth/login", map[string]string{
		"email":    user.Email,
		"password": password,
	}, "")
	var loginPayload2 struct {
		MFATicket string `json:"mfa_ticket"`
	}
	_ = json.Unmarshal(loginRec2.Body.Bytes(), &loginPayload2)
	reuseRec := postAuthJSON(router, "/api/auth/mfa/verify", map[string]string{
		"mfa_ticket": loginPayload2.MFATicket,
		"method":     "recovery_code",
		"code":       issued.RecoveryCodes[0],
	}, "")
	if reuseRec.Code != http.StatusUnauthorized || !strings.Contains(reuseRec.Body.String(), "invalid_mfa_code") {
		t.Fatalf("expected 401 on reused recovery code, got %d %s", reuseRec.Code, reuseRec.Body.String())
	}

	// Fresh second recovery code still succeeds.
	okRec := postAuthJSON(router, "/api/auth/mfa/verify", map[string]string{
		"mfa_ticket": loginPayload2.MFATicket,
		"method":     "recovery_code",
		"code":       issued.RecoveryCodes[1],
	}, "")
	if okRec.Code != http.StatusOK || !strings.Contains(okRec.Body.String(), `"token"`) {
		t.Fatalf("expected 200 on second unused recovery code, got %d %s", okRec.Code, okRec.Body.String())
	}
}

func TestPortalHandoffFlowAndSecurityGuards(t *testing.T) {
	gin.SetMode(gin.TestMode)
	const internalToken = "test-internal-handoff-token-123456"
	t.Setenv("INTERNAL_SERVICE_TOKEN", internalToken)

	st := store.NewMemoryStore()
	user := seedActiveUser(t, st, "Handoff User", "handoff@example.invalid", uuid.NewString())
	userToken := strings.Repeat("u", 64)
	if err := st.CreateSession(context.Background(), userToken, user.ID, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("create user session: %v", err)
	}
	router := gin.New()
	RegisterRoutes(router, WithStore(st))

	postInternal := func(body any, serviceToken string) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, "/api/internal/portal/handoff/redeem", bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		if serviceToken != "" {
			req.Header.Set("X-Service-Token", serviceToken)
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w
	}

	// Unauthenticated create rejected.
	if rec := postAuthJSON(router, "/api/auth/portal/handoff", map[string]string{
		"targetOrigin": "https://xworkmate-cloud.svc.plus",
		"returnPath":   "/app/hosts",
	}, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated handoff create, got %d %s", rec.Code, rec.Body.String())
	}

	// Disallowed origins rejected.
	for _, badOrigin := range []string{
		"http://xworkmate-cloud.svc.plus",
		"https://evil.example.com",
		"https://console.svc.plus.evil.com",
		"https://console.svc.plus:8443",
		"https://console.svc.plus/path",
	} {
		rec := postAuthJSON(router, "/api/auth/portal/handoff", map[string]string{
			"targetOrigin": badOrigin,
			"returnPath":   "/panel",
		}, userToken)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid_target_origin") {
			t.Fatalf("origin %q: got %d %s, want 400 invalid_target_origin", badOrigin, rec.Code, rec.Body.String())
		}
	}

	// Open-redirect returnPaths rejected.
	for _, badPath := range []string{
		"//evil.com",
		"https://evil.com/steal",
		`/\evil.com`,
		"/panel\r\nSet-Cookie: bad=1",
		"panel",
	} {
		rec := postAuthJSON(router, "/api/auth/portal/handoff", map[string]string{
			"targetOrigin": "https://console.svc.plus",
			"returnPath":   badPath,
		}, userToken)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid_return_path") {
			t.Fatalf("returnPath %q: got %d %s, want 400 invalid_return_path", badPath, rec.Code, rec.Body.String())
		}
	}

	// Valid handoff creation.
	createRec := postAuthJSON(router, "/api/auth/portal/handoff", map[string]string{
		"targetOrigin": "https://xworkmate-cloud.svc.plus",
		"returnPath":   "/app/hosts?tab=active",
	}, userToken)
	if createRec.Code != http.StatusOK {
		t.Fatalf("create handoff: %d %s", createRec.Code, createRec.Body.String())
	}
	var created struct {
		HandoffCode  string `json:"handoffCode"`
		ExchangeURL  string `json:"exchangeUrl"`
		TargetOrigin string `json:"targetOrigin"`
		ReturnPath   string `json:"returnPath"`
		ExpiresAt    string `json:"expiresAt"`
	}
	if err := json.Unmarshal(createRec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode handoff: %v", err)
	}
	if !validOAuthToken(created.HandoffCode) || strings.Contains(created.ExchangeURL, userToken) {
		t.Fatalf("invalid handoff or leaked session token: %+v", created)
	}
	parsedURL, err := url.Parse(created.ExchangeURL)
	if err != nil || parsedURL.Scheme != "https" || parsedURL.Host != "xworkmate-cloud.svc.plus" ||
		parsedURL.Path != "/auth/handoff" || parsedURL.Query().Get("code") != created.HandoffCode ||
		parsedURL.Query().Get("return_path") != "/app/hosts?tab=active" {
		t.Fatalf("unexpected exchangeUrl: %s", created.ExchangeURL)
	}
	exp, err := time.Parse(time.RFC3339, created.ExpiresAt)
	if err != nil || time.Until(exp) <= 15*time.Second || time.Until(exp) > 35*time.Second {
		t.Fatalf("expected ~30s handoff TTL, got %s", created.ExpiresAt)
	}

	// Redeem requires X-Service-Token.
	if rec := postInternal(map[string]string{
		"handoffCode":  created.HandoffCode,
		"targetOrigin": "https://xworkmate-cloud.svc.plus",
	}, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without service token, got %d %s", rec.Code, rec.Body.String())
	}

	// Missing targetOrigin must fail closed with 403 WITHOUT burning the code.
	missingTargetRec := postInternal(map[string]string{
		"handoffCode": created.HandoffCode,
	}, internalToken)
	if missingTargetRec.Code != http.StatusForbidden || !strings.Contains(missingTargetRec.Body.String(), "target_origin_mismatch") {
		t.Fatalf("expected 403 target_origin_mismatch when targetOrigin omitted, got %d %s", missingTargetRec.Code, missingTargetRec.Body.String())
	}

	// Mismatched targetOrigin returns 403 WITHOUT burning the code.
	mismatchRec := postInternal(map[string]string{
		"handoffCode":  created.HandoffCode,
		"targetOrigin": "https://console.svc.plus",
	}, internalToken)
	if mismatchRec.Code != http.StatusForbidden || !strings.Contains(mismatchRec.Body.String(), "target_origin_mismatch") {
		t.Fatalf("expected 403 target_origin_mismatch, got %d %s", mismatchRec.Code, mismatchRec.Body.String())
	}

	// Concurrent redeem: exactly 1 succeeds with verified claims + fresh session token.
	var wg sync.WaitGroup
	start := make(chan struct{})
	var okCount atomic.Int32
	var denyCount atomic.Int32
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			rec := postInternal(map[string]string{
				"handoffCode":  created.HandoffCode,
				"targetOrigin": "https://xworkmate-cloud.svc.plus",
			}, internalToken)
			switch rec.Code {
			case http.StatusOK:
				okCount.Add(1)
				var payload struct {
					Valid        bool           `json:"valid"`
					TargetOrigin string         `json:"targetOrigin"`
					ReturnPath   string         `json:"returnPath"`
					SessionToken string         `json:"sessionToken"`
					User         map[string]any `json:"user"`
				}
				if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
					t.Errorf("decode redeem: %v", err)
				}
				if !payload.Valid || payload.TargetOrigin != "https://xworkmate-cloud.svc.plus" ||
					payload.ReturnPath != "/app/hosts?tab=active" || payload.SessionToken == "" ||
					payload.SessionToken == userToken || payload.User["id"] != user.ID || payload.User["email"] != user.Email {
					t.Errorf("unexpected redeem payload: %+v", payload)
				}
			case http.StatusUnauthorized:
				denyCount.Add(1)
			default:
				t.Errorf("unexpected status %d: %s", rec.Code, rec.Body.String())
			}
		}()
	}
	close(start)
	wg.Wait()
	if okCount.Load() != 1 || denyCount.Load() != 7 {
		t.Fatalf("expected 1 ok / 7 unauthorized on concurrent handoff redeem, got ok=%d deny=%d", okCount.Load(), denyCount.Load())
	}

	// Console handoff uses /api/auth/portal-handoff exchange path.
	consoleRec := postAuthJSON(router, "/api/auth/portal/handoff", map[string]string{
		"targetOrigin": "https://console.svc.plus",
	}, userToken)
	if consoleRec.Code != http.StatusOK || !strings.Contains(consoleRec.Body.String(), "https://console.svc.plus/api/auth/portal-handoff?code=") {
		t.Fatalf("unexpected console handoff response: %d %s", consoleRec.Code, consoleRec.Body.String())
	}
}

func TestXWorkmateEcosystemWellKnown(t *testing.T) {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	RegisterRoutes(router, WithStore(store.NewMemoryStore()))

	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/.well-known/xworkmate-ecosystem.json", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d %s", w.Code, w.Body.String())
	}
	if w.Header().Get("Cache-Control") != "public, max-age=300" {
		t.Fatalf("expected public cache header, got %q", w.Header().Get("Cache-Control"))
	}
	var doc struct {
		Origins      map[string]string `json:"origins"`
		OAuth        map[string]string `json:"oauth"`
		Capabilities map[string]bool   `json:"capabilities"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil {
		t.Fatalf("decode ecosystem json: %v", err)
	}
	for _, key := range []string{"accounts", "cloud", "console", "portal", "xconnect", "xconnectZero", "bridge"} {
		origin := doc.Origins[key]
		if !strings.HasPrefix(origin, "https://") {
			t.Fatalf("origin %q must be strict https://, got %q", key, origin)
		}
	}
	if doc.OAuth["mobileClientId"] != "xworkmate-mobile" {
		t.Fatalf("expected oauth.mobileClientId=xworkmate-mobile, got %q", doc.OAuth["mobileClientId"])
	}
	if !doc.Capabilities["qrLogin"] || !doc.Capabilities["portalHandoff"] || !doc.Capabilities["mfaRecoveryCodeLogin"] {
		t.Fatalf("expected capability flags true, got %+v", doc.Capabilities)
	}
}
