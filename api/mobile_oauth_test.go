package api

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"account/internal/auth"
	"account/internal/store"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

func mobileChallenge(verifier string) string {
	hash := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(hash[:])
}

func mobileStartURL(provider, state, verifier string) string {
	return "/api/auth/oauth/mobile/" + provider +
		"?state=" + url.QueryEscape(state) +
		"&code_challenge_method=S256" +
		"&code_challenge=" + url.QueryEscape(mobileChallenge(verifier)) +
		"&return_to=https://example.org"
}

func findCookie(cookies []*http.Cookie, name string) *http.Cookie {
	for _, ck := range cookies {
		if ck.Name == name {
			return ck
		}
	}
	return nil
}

func TestMobileOAuthAvailabilityAndParameterValidation(t *testing.T) {
	gin.SetMode(gin.TestMode)
	st := store.NewMemoryStore()
	router := gin.New()
	RegisterRoutes(router, WithStore(st), WithOAuthProviders(map[string]auth.OAuthProvider{
		"google": &stubOAuthProvider{},
	}))

	get := func(path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		return w
	}

	// Unconfigured github, unconfigured apple, and unknown providers return 404.
	for _, p := range []string{"github", "apple", "unknown"} {
		for _, suffix := range []string{"?availability=1", ""} {
			w := get("/api/auth/oauth/mobile/" + p + suffix)
			if w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), "provider_not_found") {
				t.Fatalf("provider %s%s: got %d %s, want 404 provider_not_found", p, suffix, w.Code, w.Body.String())
			}
		}
	}

	// Configured google advertises S256 and loopback with no-store cache headers.
	avail := get("/api/auth/oauth/mobile/google?availability=1")
	if avail.Code != http.StatusOK {
		t.Fatalf("availability: got %d %s", avail.Code, avail.Body.String())
	}
	if avail.Header().Get("Cache-Control") != "no-store" || avail.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("expected no-store and no-referrer headers, got %v", avail.Header())
	}
	var payload map[string]any
	if err := json.Unmarshal(avail.Body.Bytes(), &payload); err != nil || payload["mobileOAuth"] != "S256" || payload["loopback"] != true {
		t.Fatalf("unexpected availability body: %s", avail.Body.String())
	}
	if _, hasNative := payload["nativeClientId"]; hasNative {
		t.Fatalf("did not expect nativeClientId when unconfigured: %s", avail.Body.String())
	}

	// GOOGLE_CLIENT_ID env var advertises nativeClientId when provider lacks ClientID().
	t.Setenv("GOOGLE_CLIENT_ID", "env-google-client.apps.googleusercontent.com")
	envAvail := get("/api/auth/oauth/mobile/google?availability=1")
	if envAvail.Code != http.StatusOK {
		t.Fatalf("env google availability: got %d %s", envAvail.Code, envAvail.Body.String())
	}
	var envPayload map[string]any
	if err := json.Unmarshal(envAvail.Body.Bytes(), &envPayload); err != nil || envPayload["nativeClientId"] != "env-google-client.apps.googleusercontent.com" {
		t.Fatalf("expected env nativeClientId, got %s", envAvail.Body.String())
	}

	// Provider ClientID() takes precedence over GOOGLE_CLIENT_ID env var.
	gpRouter := gin.New()
	RegisterRoutes(gpRouter, WithStore(st), WithOAuthProviders(map[string]auth.OAuthProvider{
		"google": auth.NewGoogleProvider("provider-google-client.apps.googleusercontent.com", "secret", "https://accounts.example.invalid/callback"),
	}))
	gpAvail := httptest.NewRecorder()
	gpRouter.ServeHTTP(gpAvail, httptest.NewRequest(http.MethodGet, "/api/auth/oauth/mobile/google?availability=1", nil))
	if gpAvail.Code != http.StatusOK {
		t.Fatalf("provider google availability: got %d %s", gpAvail.Code, gpAvail.Body.String())
	}
	var gpPayload map[string]any
	if err := json.Unmarshal(gpAvail.Body.Bytes(), &gpPayload); err != nil || gpPayload["nativeClientId"] != "provider-google-client.apps.googleusercontent.com" {
		t.Fatalf("expected provider nativeClientId, got %s", gpAvail.Body.String())
	}

	// Configured apple advertises S256 and loopback while unknown providers still return 404.
	appleRouter := gin.New()
	RegisterRoutes(appleRouter, WithStore(st), WithOAuthProviders(map[string]auth.OAuthProvider{
		"apple": &stubOAuthProvider{},
	}))
	appleAvail := httptest.NewRecorder()
	appleRouter.ServeHTTP(appleAvail, httptest.NewRequest(http.MethodGet, "/api/auth/oauth/mobile/apple?availability=1", nil))
	if appleAvail.Code != http.StatusOK {
		t.Fatalf("apple availability: got %d %s", appleAvail.Code, appleAvail.Body.String())
	}
	var applePayload map[string]any
	if err := json.Unmarshal(appleAvail.Body.Bytes(), &applePayload); err != nil || applePayload["mobileOAuth"] != "S256" || applePayload["loopback"] != true {
		t.Fatalf("unexpected apple availability body: %s", appleAvail.Body.String())
	}
	unknownAvail := httptest.NewRecorder()
	appleRouter.ServeHTTP(unknownAvail, httptest.NewRequest(http.MethodGet, "/api/auth/oauth/mobile/unknown?availability=1", nil))
	if unknownAvail.Code != http.StatusNotFound || !strings.Contains(unknownAvail.Body.String(), "provider_not_found") {
		t.Fatalf("unknown provider: got %d %s, want 404 provider_not_found", unknownAvail.Code, unknownAvail.Body.String())
	}

	validState := strings.Repeat("b", 64)
	validChallenge := mobileChallenge(mockOAuthBrowserKey)
	badQueries := []string{
		"",
		"?state=short&code_challenge_method=S256&code_challenge=" + validChallenge,
		"?state=" + strings.Repeat("z", 64) + "&code_challenge_method=S256&code_challenge=" + validChallenge,
		"?state=" + validState + "&code_challenge=" + validChallenge,
		"?state=" + validState + "&code_challenge_method=plain&code_challenge=" + validChallenge,
		"?state=" + validState + "&code_challenge_method=S256&code_challenge=short",
		"?state=" + validState + "&code_challenge_method=S256&code_challenge=" + validChallenge + "=",
		"?state=" + validState + "&code_challenge_method=S256&code_challenge=" + strings.Repeat("!", 43),
	}
	for _, q := range badQueries {
		w := get("/api/auth/oauth/mobile/google" + q)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "invalid_request") {
			t.Fatalf("query %q: got %d %s, want 400 invalid_request", q, w.Code, w.Body.String())
		}
	}
}

func TestMobileOAuthWorksInIsolatedEnvironmentWithoutProdDomain(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Setenv("XWORKMATE_SHARED_TENANT_DOMAIN", "isolated.example.invalid")

	ctx := context.Background()
	st := store.NewMemoryStore()
	profile := &auth.OAuthUserProfile{ID: "iso-google-1", Email: "iso@example.invalid", Verified: true}
	user := seedActiveUser(t, st, "Iso User", profile.Email, uuid.NewString())

	router := gin.New()
	RegisterRoutes(router, WithStore(st), WithOAuthProviders(map[string]auth.OAuthProvider{
		"google": &stubOAuthProvider{profile: profile},
	}))

	state := strings.Repeat("a", 64)
	startReq := httptest.NewRequest(http.MethodGet, mobileStartURL("google", state, mockOAuthBrowserKey), nil)
	opened := httptest.NewRecorder()
	router.ServeHTTP(opened, startReq)
	if opened.Code != http.StatusTemporaryRedirect {
		t.Fatalf("expected 307 start redirect, got %d %s", opened.Code, opened.Body.String())
	}
	stateCookie := findCookie(opened.Result().Cookies(), oauthStateCookie)
	if stateCookie == nil || !stateCookie.Secure || !stateCookie.HttpOnly || stateCookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("expected Secure HttpOnly Lax state cookie for mobile OAuth, got %+v", stateCookie)
	}
	loc, _ := url.Parse(opened.Header().Get("Location"))
	if loc == nil || loc.Query().Get("state") == "" || loc.Query().Get("state") == state {
		t.Fatalf("expected independent provider state, got %s", opened.Header().Get("Location"))
	}

	cbReq := httptest.NewRequest(http.MethodGet, "/api/auth/oauth/callback/google?code=stub&state="+loc.Query().Get("state"), nil)
	cbReq.AddCookie(stateCookie)
	cbRec := httptest.NewRecorder()
	router.ServeHTTP(cbRec, cbReq)
	if cbRec.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 mobile callback in isolated env, got %d %s", cbRec.Code, cbRec.Body.String())
	}
	cleared := findCookie(cbRec.Result().Cookies(), oauthStateCookie)
	if cleared == nil || cleared.MaxAge != -1 || !cleared.Secure {
		t.Fatalf("expected cleared Secure state cookie on callback, got %+v", cleared)
	}
	redirect, _ := url.Parse(cbRec.Header().Get("Location"))
	if redirect == nil || redirect.Scheme != "plus.svc.xconnect.auth" || redirect.Host != "oauth" || redirect.Path != "/callback" ||
		redirect.Query().Get("state") != state || len(redirect.Query()) != 2 {
		t.Fatalf("unexpected mobile redirect: %s", cbRec.Header().Get("Location"))
	}

	data := postOAuthExchange(t, router, map[string]string{"exchange_code": redirect.Query().Get("exchange_code")}, mockOAuthBrowserKey, http.StatusOK)
	if data["token"] == nil {
		t.Fatalf("expected session token, got %+v", data)
	}
	linkedID, err := st.GetOAuthIdentityUserID(ctx, "google", profile.ID)
	if err != nil || linkedID != user.ID {
		t.Fatalf("expected identity linked to %s, got %q err=%v", user.ID, linkedID, err)
	}
}

func TestMobileOAuthCookieStateReplayCancelAndExpiry(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Setenv("XWORKMATE_SHARED_TENANT_DOMAIN", "isolated.example.invalid")

	ctx := context.Background()
	st := store.NewMemoryStore()
	profile := &auth.OAuthUserProfile{ID: "edge-gh-1", Email: "edge@example.invalid", Verified: true}
	seedActiveUser(t, st, "Edge User", profile.Email, uuid.NewString())

	router := gin.New()
	RegisterRoutes(router, WithStore(st), WithOAuthProviders(map[string]auth.OAuthProvider{
		"github": &stubOAuthProvider{profile: profile},
	}))

	// 1. Missing and mismatched cookie, callback replay, wrong/missing verifier, exchange replay.
	state := strings.Repeat("c", 64)
	opened := httptest.NewRecorder()
	router.ServeHTTP(opened, httptest.NewRequest(http.MethodGet, mobileStartURL("github", state, mockOAuthBrowserKey), nil))
	if opened.Code != http.StatusTemporaryRedirect {
		t.Fatalf("start failed: %d", opened.Code)
	}
	loc, _ := url.Parse(opened.Header().Get("Location"))
	providerState := loc.Query().Get("state")
	stateCookie := findCookie(opened.Result().Cookies(), oauthStateCookie)
	cbPath := "/api/auth/oauth/callback/github?code=stub&state=" + providerState

	// Missing cookie.
	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, cbPath, nil))
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "invalid_oauth_state") {
		t.Fatalf("missing cookie: got %d %s", w.Code, w.Body.String())
	}
	// Mismatched cookie.
	wrongCookieReq := httptest.NewRequest(http.MethodGet, cbPath, nil)
	wrongCookieReq.AddCookie(&http.Cookie{Name: oauthStateCookie, Value: strings.Repeat("0", 64)})
	w = httptest.NewRecorder()
	router.ServeHTTP(w, wrongCookieReq)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "invalid_oauth_state") {
		t.Fatalf("mismatched cookie: got %d %s", w.Code, w.Body.String())
	}
	// Valid callback succeeds once.
	validReq := httptest.NewRequest(http.MethodGet, cbPath, nil)
	validReq.AddCookie(stateCookie)
	cbRec := httptest.NewRecorder()
	router.ServeHTTP(cbRec, validReq)
	if cbRec.Code != http.StatusSeeOther {
		t.Fatalf("valid callback: got %d %s", cbRec.Code, cbRec.Body.String())
	}
	// Provider callback replay rejected.
	replayReq := httptest.NewRequest(http.MethodGet, cbPath, nil)
	replayReq.AddCookie(stateCookie)
	w = httptest.NewRecorder()
	router.ServeHTTP(w, replayReq)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "invalid_oauth_state") {
		t.Fatalf("callback replay: got %d %s", w.Code, w.Body.String())
	}

	redirect, _ := url.Parse(cbRec.Header().Get("Location"))
	codeBody := map[string]string{"exchange_code": redirect.Query().Get("exchange_code")}
	postOAuthExchange(t, router, codeBody, "", http.StatusUnauthorized)
	postOAuthExchange(t, router, codeBody, strings.Repeat("f", 64), http.StatusUnauthorized)
	postOAuthExchange(t, router, codeBody, mockOAuthBrowserKey, http.StatusOK)
	postOAuthExchange(t, router, codeBody, mockOAuthBrowserKey, http.StatusUnauthorized)

	// 2. Provider cancel redirects with oauth_cancelled, clears cookie, and consumes state.
	cancelState := strings.Repeat("d", 64)
	cancelOpen := httptest.NewRecorder()
	router.ServeHTTP(cancelOpen, httptest.NewRequest(http.MethodGet, mobileStartURL("github", cancelState, mockOAuthBrowserKey), nil))
	cancelLoc, _ := url.Parse(cancelOpen.Header().Get("Location"))
	cancelProviderState := cancelLoc.Query().Get("state")
	cancelCookie := findCookie(cancelOpen.Result().Cookies(), oauthStateCookie)
	cancelCB := "/api/auth/oauth/callback/github?error=access_denied&state=" + cancelProviderState
	cancelReq := httptest.NewRequest(http.MethodGet, cancelCB, nil)
	cancelReq.AddCookie(cancelCookie)
	cancelRec := httptest.NewRecorder()
	router.ServeHTTP(cancelRec, cancelReq)
	if cancelRec.Code != http.StatusSeeOther {
		t.Fatalf("cancel callback: got %d %s", cancelRec.Code, cancelRec.Body.String())
	}
	cleared := findCookie(cancelRec.Result().Cookies(), oauthStateCookie)
	if cleared == nil || cleared.MaxAge != -1 || !cleared.Secure {
		t.Fatalf("cancel callback did not clear Secure cookie: %+v", cleared)
	}
	cTarget, _ := url.Parse(cancelRec.Header().Get("Location"))
	if cTarget == nil || cTarget.Scheme != "plus.svc.xconnect.auth" || cTarget.Host != "oauth" || cTarget.Path != "/callback" ||
		cTarget.Query().Get("error") != "oauth_cancelled" || cTarget.Query().Get("state") != cancelState || len(cTarget.Query()) != 2 {
		t.Fatalf("unexpected cancel redirect: %s", cancelRec.Header().Get("Location"))
	}
	cancelReplay := httptest.NewRequest(http.MethodGet, cancelCB, nil)
	cancelReplay.AddCookie(cancelCookie)
	w = httptest.NewRecorder()
	router.ServeHTTP(w, cancelReplay)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "invalid_oauth_state") {
		t.Fatalf("cancel replay accepted: %d %s", w.Code, w.Body.String())
	}

	// 3. Expired state, expired exchange code, and expired enrollment token are rejected.
	expiredTime := time.Now().Add(-time.Minute)
	expiredState := strings.Repeat("e", 64)
	intentJSON, _ := json.Marshal(oauthIntent{
		Provider:    "github",
		MobileState: strings.Repeat("1", 64),
		BrowserHash: hex.EncodeToString(func() []byte { s := sha256.Sum256([]byte(mockOAuthBrowserKey)); return s[:] }()),
	})
	if err := st.CreateOAuthExchangeCode(ctx, oauthRecordKey("state", expiredState), string(intentJSON), expiredTime, expiredTime); err != nil {
		t.Fatal(err)
	}
	expStateReq := httptest.NewRequest(http.MethodGet, "/api/auth/oauth/callback/github?code=stub&state="+expiredState, nil)
	expStateReq.AddCookie(&http.Cookie{Name: oauthStateCookie, Value: expiredState})
	w = httptest.NewRecorder()
	router.ServeHTTP(w, expStateReq)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "invalid_oauth_state") {
		t.Fatalf("expired state accepted: %d %s", w.Code, w.Body.String())
	}

	expiredCode := strings.Repeat("2", 64)
	browserSum := sha256.Sum256([]byte(mockOAuthBrowserKey))
	if err := st.CreateOAuthExchangeCode(ctx, oauthRecordKey("session", expiredCode+hex.EncodeToString(browserSum[:])), "sess-expired", expiredTime, expiredTime); err != nil {
		t.Fatal(err)
	}
	postOAuthExchange(t, router, map[string]string{"exchange_code": "web_" + expiredCode}, mockOAuthBrowserKey, http.StatusUnauthorized)

	expiredEnrollment := strings.Repeat("3", 64)
	if err := st.CreateOAuthExchangeCode(ctx, oauthRecordKey("enrollment", expiredEnrollment), `{}`, expiredTime, expiredTime); err != nil {
		t.Fatal(err)
	}
	postOAuthExchange(t, router, map[string]string{"action": "send_email", "enrollment_token": expiredEnrollment}, "", http.StatusUnauthorized)
	postOAuthExchange(t, router, map[string]string{"action": "confirm_email", "enrollment_token": expiredEnrollment, "code": "123456"}, "", http.StatusUnauthorized)
}

func TestMobileOAuthFirstEnrollmentEmailOTPAndUnverifiedLocalGuard(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Setenv("XWORKMATE_SHARED_TENANT_DOMAIN", "isolated.example.invalid")

	for _, provider := range []string{"google", "github"} {
		t.Run(provider, func(t *testing.T) {
			ctx := context.Background()
			st := store.NewMemoryStore()
			mail := &testEmailSender{}
			profile := &auth.OAuthUserProfile{ID: "new-" + provider + "-id", Name: "New " + provider, Email: "new-" + provider + "@example.invalid", Verified: true}
			stub := &stubOAuthProvider{profile: profile}

			router := gin.New()
			RegisterRoutes(router, WithStore(st), WithEmailSender(mail), WithEmailVerification(false),
				WithOAuthProviders(map[string]auth.OAuthProvider{provider: stub}))

			// First enrollment flow requires S256 verifier and 6-digit email OTP.
			state := strings.Repeat("4", 64)
			opened := httptest.NewRecorder()
			router.ServeHTTP(opened, httptest.NewRequest(http.MethodGet, mobileStartURL(provider, state, mockOAuthBrowserKey), nil))
			loc, _ := url.Parse(opened.Header().Get("Location"))
			cbReq := httptest.NewRequest(http.MethodGet, "/api/auth/oauth/callback/"+provider+"?code=stub&state="+loc.Query().Get("state"), nil)
			cbReq.AddCookie(findCookie(opened.Result().Cookies(), oauthStateCookie))
			cbRec := httptest.NewRecorder()
			router.ServeHTTP(cbRec, cbReq)
			if cbRec.Code != http.StatusSeeOther {
				t.Fatalf("callback: got %d %s", cbRec.Code, cbRec.Body.String())
			}
			redirect, _ := url.Parse(cbRec.Header().Get("Location"))
			handoff := redirect.Query().Get("exchange_code")
			if !strings.HasPrefix(handoff, "bind_web_") {
				t.Fatalf("expected bind_web_ exchange code, got %q", handoff)
			}
			if _, err := st.GetUserByEmail(ctx, profile.Email); !errors.Is(err, store.ErrUserNotFound) {
				t.Fatalf("account created before OTP: %v", err)
			}

			postOAuthExchange(t, router, map[string]string{"exchange_code": handoff}, "", http.StatusUnauthorized)
			postOAuthExchange(t, router, map[string]string{"exchange_code": handoff}, strings.Repeat("f", 64), http.StatusUnauthorized)
			pending := postOAuthExchange(t, router, map[string]string{"exchange_code": handoff}, mockOAuthBrowserKey, http.StatusOK)
			postOAuthExchange(t, router, map[string]string{"exchange_code": handoff}, mockOAuthBrowserKey, http.StatusUnauthorized)

			enrollmentToken, _ := pending["enrollmentToken"].(string)
			if pending["requiresEmailBinding"] != true || enrollmentToken == "" || pending["email"] != profile.Email {
				t.Fatalf("unexpected pending payload: %+v", pending)
			}

			postOAuthExchange(t, router, map[string]string{"action": "send_email", "enrollment_token": enrollmentToken}, "", http.StatusOK)
			msg, ok := mail.last()
			if !ok || len(msg.To) != 1 || msg.To[0] != profile.Email {
				t.Fatal("OTP email not delivered to expected address")
			}
			otp := extractVerificationCodeFromMessage(t, msg)
			wrongOTP := "000000"
			if otp == wrongOTP {
				wrongOTP = "000001"
			}
			postOAuthExchange(t, router, map[string]string{"action": "confirm_email", "enrollment_token": enrollmentToken, "code": wrongOTP}, "", http.StatusBadRequest)
			if _, err := st.GetUserByEmail(ctx, profile.Email); !errors.Is(err, store.ErrUserNotFound) {
				t.Fatalf("account created on wrong OTP: %v", err)
			}

			confirmBody := map[string]string{"action": "confirm_email", "enrollment_token": enrollmentToken, "code": otp}
			session := postOAuthExchange(t, router, confirmBody, "", http.StatusOK)
			if session["token"] == nil || session["access_token"] != session["token"] || session["token_type"] != "Bearer" {
				t.Fatalf("expected consistent token payload, got %+v", session)
			}
			userMap, ok := session["user"].(map[string]any)
			if !ok || userMap["email"] != profile.Email || userMap["uuid"] == "" {
				t.Fatalf("expected sanitized user in confirm_email response, got %+v", session["user"])
			}
			postOAuthExchange(t, router, confirmBody, "", http.StatusUnauthorized)

			created, err := st.GetUserByEmail(ctx, profile.Email)
			if err != nil || !created.EmailVerified || created.ID != userMap["uuid"] {
				t.Fatalf("created user mismatch: %+v err=%v", created, err)
			}
			linkedID, err := st.GetOAuthIdentityUserID(ctx, provider, profile.ID)
			if err != nil || linkedID != created.ID {
				t.Fatalf("expected linked identity %s, got %q err=%v", created.ID, linkedID, err)
			}

			// Returning bound identity resolves to same user even when provider email changes.
			stub.profile = &auth.OAuthUserProfile{ID: profile.ID, Email: "changed-" + provider + "@example.invalid", Verified: true}
			reOpen := httptest.NewRecorder()
			router.ServeHTTP(reOpen, httptest.NewRequest(http.MethodGet, mobileStartURL(provider, strings.Repeat("5", 64), mockOAuthBrowserKey), nil))
			reLoc, _ := url.Parse(reOpen.Header().Get("Location"))
			reCB := httptest.NewRequest(http.MethodGet, "/api/auth/oauth/callback/"+provider+"?code=stub&state="+reLoc.Query().Get("state"), nil)
			reCB.AddCookie(findCookie(reOpen.Result().Cookies(), oauthStateCookie))
			reRec := httptest.NewRecorder()
			router.ServeHTTP(reRec, reCB)
			if reRec.Code != http.StatusSeeOther {
				t.Fatalf("returning login callback failed: %d %s", reRec.Code, reRec.Body.String())
			}
			reRedirect, _ := url.Parse(reRec.Header().Get("Location"))
			reSession := postOAuthExchange(t, router, map[string]string{"exchange_code": reRedirect.Query().Get("exchange_code")}, mockOAuthBrowserKey, http.StatusOK)
			reUser, _ := reSession["user"].(map[string]any)
			if reUser["uuid"] != created.ID {
				t.Fatalf("returning identity resolved to %v, want %s", reUser["uuid"], created.ID)
			}
			if _, err := st.GetUserByEmail(ctx, stub.profile.Email); !errors.Is(err, store.ErrUserNotFound) {
				t.Fatalf("unexpected duplicate user created for changed email: %v", err)
			}

			// Existing unverified local account is rejected with 403 email_not_verified and never linked.
			unverified := &store.User{
				Name:          "unv-" + provider,
				Email:         "unv-" + provider + "@example.invalid",
				EmailVerified: false,
				Active:        true,
				Level:         store.LevelUser,
				Role:          store.RoleUser,
				Groups:        []string{"User"},
			}
			if err := st.CreateUser(ctx, unverified); err != nil {
				t.Fatal(err)
			}
			stub.profile = &auth.OAuthUserProfile{ID: "unv-ext-" + provider, Email: unverified.Email, Verified: true}
			uOpen := httptest.NewRecorder()
			router.ServeHTTP(uOpen, httptest.NewRequest(http.MethodGet, mobileStartURL(provider, strings.Repeat("6", 64), mockOAuthBrowserKey), nil))
			uLoc, _ := url.Parse(uOpen.Header().Get("Location"))
			uCB := httptest.NewRequest(http.MethodGet, "/api/auth/oauth/callback/"+provider+"?code=stub&state="+uLoc.Query().Get("state"), nil)
			uCB.AddCookie(findCookie(uOpen.Result().Cookies(), oauthStateCookie))
			uRec := httptest.NewRecorder()
			router.ServeHTTP(uRec, uCB)
			if uRec.Code != http.StatusForbidden || !strings.Contains(uRec.Body.String(), "email_not_verified") {
				t.Fatalf("expected 403 email_not_verified for unverified local user, got %d %s", uRec.Code, uRec.Body.String())
			}
			if _, err := st.GetOAuthIdentityUserID(ctx, provider, stub.profile.ID); !errors.Is(err, store.ErrUserNotFound) {
				t.Fatalf("unverified local account must not be linked: %v", err)
			}
		})
	}
}

func TestCrossProviderIdentityAndEntitlementConsistency(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Setenv("XWORKMATE_SHARED_TENANT_DOMAIN", "isolated.example.invalid")

	ctx := context.Background()
	st := store.NewMemoryStore()
	h := &handler{store: st}
	user := seedActiveUser(t, st, "Unified User", "unified@example.invalid", uuid.NewString())
	if err := st.UpsertBillingPlan(ctx, &store.BillingPlan{
		PlanID:             store.BillingPlanPlusMonthly2026,
		PackageName:        "plus",
		IncludedQuotaBytes: 600,
		Active:             true,
	}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	end := now.Add(30 * 24 * time.Hour)

	// Reject cross-account Apple IAP claim.
	foreignTx := appleTransaction{
		TransactionID:         "tx-foreign",
		OriginalTransactionID: "orig-foreign",
		ProductID:             appleProducts[1].ProductID,
		Environment:           "Production",
		PurchaseDate:          now.Add(-time.Minute).UnixMilli(),
		ExpiresDate:           end.UnixMilli(),
		SignedDate:            now.UnixMilli(),
		AppAccountToken:       uuid.NewString(),
	}
	if err := h.syncAppleTransaction(ctx, user, foreignTx); !errors.Is(err, errAppleClaim) {
		t.Fatalf("expected errAppleClaim for foreign appAccountToken, got %v", err)
	}

	// Sync valid Apple IAP subscription onto the unified user.
	validTx := foreignTx
	validTx.TransactionID = "tx-unified-1"
	validTx.OriginalTransactionID = "orig-unified-1"
	validTx.AppAccountToken = user.ID
	if err := h.syncAppleTransaction(ctx, user, validTx); err != nil {
		t.Fatalf("syncAppleTransaction failed: %v", err)
	}

	idKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	verifier := oidc.NewVerifier(
		auth.AppleIssuer,
		&oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{&idKey.PublicKey}},
		&oidc.Config{ClientID: auth.DefaultAppleIOSBundleID},
	)
	router := gin.New()
	RegisterRoutes(router, WithStore(st), WithAppleNativeVerifier(verifier), WithOAuthProviders(map[string]auth.OAuthProvider{
		"google": &stubOAuthProvider{profile: &auth.OAuthUserProfile{ID: "g-unified", Email: user.Email, Verified: true}},
		"github": &stubOAuthProvider{profile: &auth.OAuthUserProfile{ID: "gh-unified", Email: user.Email, Verified: true}},
	}))

	// Acquire sessions via Apple native, Google mobile, and GitHub mobile.
	tokens := map[string]string{}

	nonce := uuid.NewString()
	appleJWT := signAppleIDTokenForTest(t, idKey, map[string]any{
		"iss":            auth.AppleIssuer,
		"aud":            auth.DefaultAppleIOSBundleID,
		"sub":            "apple-unified",
		"nonce":          sha256HexForTest(nonce),
		"email":          user.Email,
		"email_verified": true,
		"iat":            now.Unix(),
		"exp":            now.Add(time.Hour).Unix(),
	})
	rawBody, _ := json.Marshal(map[string]string{"identityToken": appleJWT, "nonce": nonce})
	appleReq := httptest.NewRequest(http.MethodPost, "/api/auth/oauth/apple/native", bytes.NewReader(rawBody))
	appleReq.Header.Set("Content-Type", "application/json")
	appleRec := httptest.NewRecorder()
	router.ServeHTTP(appleRec, appleReq)
	if appleRec.Code != http.StatusOK {
		t.Fatalf("apple native login failed: %d %s", appleRec.Code, appleRec.Body.String())
	}
	var appleResp map[string]any
	if err := json.Unmarshal(appleRec.Body.Bytes(), &appleResp); err != nil {
		t.Fatal(err)
	}
	tokens["apple"], _ = appleResp["token"].(string)

	for _, provider := range []string{"google", "github"} {
		openRec := httptest.NewRecorder()
		router.ServeHTTP(openRec, httptest.NewRequest(http.MethodGet, mobileStartURL(provider, strings.Repeat("7", 64), mockOAuthBrowserKey), nil))
		loc, _ := url.Parse(openRec.Header().Get("Location"))
		cbReq := httptest.NewRequest(http.MethodGet, "/api/auth/oauth/callback/"+provider+"?code=stub&state="+loc.Query().Get("state"), nil)
		cbReq.AddCookie(findCookie(openRec.Result().Cookies(), oauthStateCookie))
		cbRec := httptest.NewRecorder()
		router.ServeHTTP(cbRec, cbReq)
		if cbRec.Code != http.StatusSeeOther {
			t.Fatalf("%s mobile callback failed: %d %s", provider, cbRec.Code, cbRec.Body.String())
		}
		redir, _ := url.Parse(cbRec.Header().Get("Location"))
		ex := postOAuthExchange(t, router, map[string]string{"exchange_code": redir.Query().Get("exchange_code")}, mockOAuthBrowserKey, http.StatusOK)
		tokens[provider], _ = ex["token"].(string)
	}

	for provider, tok := range tokens {
		if tok == "" {
			t.Fatalf("missing session token for %s", provider)
		}
		// Session resolves to exact same user ID.
		sessReq := httptest.NewRequest(http.MethodGet, "/api/auth/session", nil)
		sessReq.Header.Set("Authorization", "Bearer "+tok)
		sessRec := httptest.NewRecorder()
		router.ServeHTTP(sessRec, sessReq)
		if sessRec.Code != http.StatusOK {
			t.Fatalf("%s session lookup failed: %d %s", provider, sessRec.Code, sessRec.Body.String())
		}
		var sessResp struct {
			User struct {
				UUID string `json:"uuid"`
			} `json:"user"`
		}
		if err := json.Unmarshal(sessRec.Body.Bytes(), &sessResp); err != nil || sessResp.User.UUID != user.ID {
			t.Fatalf("%s resolved uuid %q, want %q (%s)", provider, sessResp.User.UUID, user.ID, sessRec.Body.String())
		}

		// Apple catalog returns exact same appAccountToken == user.ID and 3 products.
		catReq := httptest.NewRequest(http.MethodGet, "/api/account/apple/catalog", nil)
		catReq.Header.Set("Authorization", "Bearer "+tok)
		catRec := httptest.NewRecorder()
		router.ServeHTTP(catRec, catReq)
		if catRec.Code != http.StatusOK {
			t.Fatalf("%s catalog failed: %d %s", provider, catRec.Code, catRec.Body.String())
		}
		var catResp struct {
			AppAccountToken string `json:"appAccountToken"`
			Products        []any  `json:"products"`
		}
		if err := json.Unmarshal(catRec.Body.Bytes(), &catResp); err != nil || catResp.AppAccountToken != user.ID || len(catResp.Products) != 3 {
			t.Fatalf("%s unexpected catalog: %s", provider, catRec.Body.String())
		}
	}

	subs, err := st.ListSubscriptionsByUser(ctx, user.ID)
	if err != nil || len(subs) != 1 || subs[0].Status != "active" || subs[0].PlanID != store.BillingPlanPlusMonthly2026 {
		t.Fatalf("unexpected unified subscriptions: %+v err=%v", subs, err)
	}
	quota, err := st.GetAccountQuotaState(ctx, user.ID)
	if err != nil || quota == nil || quota.RemainingIncludedQuota != 600 || quota.ProxyAccessState != "active" {
		t.Fatalf("unexpected unified quota state: %+v err=%v", quota, err)
	}

	// Unverified account can use Apple In-App Purchase endpoints without extra
	// email verification, while Web Stripe checkout remains strictly gated.
	unverified := &store.User{
		Name:          "unv-buyer",
		Email:         "unv-buyer@example.invalid",
		EmailVerified: false,
		Active:        true,
		Level:         store.LevelUser,
		Role:          store.RoleUser,
		Groups:        []string{"User"},
		ProxyUUID:     uuid.NewString(),
	}
	if err := st.CreateUser(ctx, unverified); err != nil {
		t.Fatal(err)
	}
	unvSess := "sess-unv-" + uuid.NewString()
	if err := st.CreateSession(ctx, unvSess, unverified.ID, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	catReq := httptest.NewRequest(http.MethodGet, "/api/account/apple/catalog", nil)
	catReq.Header.Set("Authorization", "Bearer "+unvSess)
	catRec := httptest.NewRecorder()
	router.ServeHTTP(catRec, catReq)
	if catRec.Code != http.StatusOK {
		t.Fatalf("GET /api/account/apple/catalog: expected 200 OK for unverified user, got %d %s", catRec.Code, catRec.Body.String())
	}
	var catResp struct {
		AppAccountToken string `json:"appAccountToken"`
		Products        []any  `json:"products"`
	}
	if err := json.Unmarshal(catRec.Body.Bytes(), &catResp); err != nil || catResp.AppAccountToken != unverified.ID || len(catResp.Products) != 3 {
		t.Fatalf("GET /api/account/apple/catalog unexpected response: %s", catRec.Body.String())
	}

	syncReq := httptest.NewRequest(http.MethodPost, "/api/account/apple/sync", strings.NewReader(`{"signedTransactionInfo":"dummy"}`))
	syncReq.Header.Set("Authorization", "Bearer "+unvSess)
	syncReq.Header.Set("Content-Type", "application/json")
	syncRec := httptest.NewRecorder()
	router.ServeHTTP(syncRec, syncReq)
	if syncRec.Code != http.StatusBadRequest || !strings.Contains(syncRec.Body.String(), "invalid_transaction") {
		t.Fatalf("POST /api/account/apple/sync: expected 400 invalid_transaction for unverified user, got %d %s", syncRec.Code, syncRec.Body.String())
	}

	stripeReq := httptest.NewRequest(http.MethodPost, "/api/auth/stripe/checkout", strings.NewReader(`{}`))
	stripeReq.Header.Set("Authorization", "Bearer "+unvSess)
	stripeReq.Header.Set("Content-Type", "application/json")
	stripeRec := httptest.NewRecorder()
	router.ServeHTTP(stripeRec, stripeReq)
	if stripeRec.Code != http.StatusForbidden || !strings.Contains(stripeRec.Body.String(), "email_not_verified") {
		t.Fatalf("POST /api/auth/stripe/checkout: expected 403 email_not_verified, got %d %s", stripeRec.Code, stripeRec.Body.String())
	}
}

func TestWebOAuthFlowUnchangedRegression(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Setenv("XWORKMATE_SHARED_TENANT_DOMAIN", "console.svc.plus")

	st := store.NewMemoryStore()
	profile := &auth.OAuthUserProfile{ID: "web-g-1", Email: "web@example.invalid", Verified: true}
	seedActiveUser(t, st, "Web User", profile.Email, uuid.NewString())
	router := gin.New()
	RegisterRoutes(router, WithStore(st), WithOAuthProviders(map[string]auth.OAuthProvider{
		"google": &stubOAuthProvider{profile: profile},
	}))

	req := startOAuthCallbackRequest(t, router, "google", "stub", url.Values{"return_to": {"/panel"}}, "")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusTemporaryRedirect {
		t.Fatalf("expected 307 web redirect, got %d %s", rec.Code, rec.Body.String())
	}
	loc, _ := url.Parse(rec.Header().Get("Location"))
	if loc == nil || loc.Scheme != "https" || loc.Host != "console.svc.plus" || loc.Path != "/login" ||
		loc.Query().Get("exchange_code") == "" || loc.Query().Get("redirect") != "/panel" {
		t.Fatalf("unexpected web redirect location: %s", rec.Header().Get("Location"))
	}
}

func TestExchangeTokenRejectsArchivedUser(t *testing.T) {
	gin.SetMode(gin.TestMode)
	ctx := context.Background()
	st := store.NewMemoryStore()
	archivedAt := time.Now().UTC().Add(-time.Hour)
	user := seedActiveUser(t, st, "Archived User", "archived@example.invalid", uuid.NewString())
	user.ArchivedAt = &archivedAt
	if err := st.UpdateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	sessionToken := "sess-archived-" + uuid.NewString()
	if err := st.CreateSession(ctx, sessionToken, user.ID, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	code := strings.Repeat("8", 64)
	if err := st.CreateOAuthExchangeCode(ctx, code, sessionToken, time.Now().Add(time.Hour), time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	router := gin.New()
	RegisterRoutes(router, WithStore(st))
	postOAuthExchange(t, router, map[string]string{"exchange_code": code}, "", http.StatusForbidden)
}

func TestMobileOAuthAppleFormPostCallback(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Setenv("XWORKMATE_SHARED_TENANT_DOMAIN", "isolated.example.invalid")

	ctx := context.Background()
	st := store.NewMemoryStore()
	mail := &testEmailSender{}
	profile := &auth.OAuthUserProfile{
		ID:       "apple-mobile-1",
		Email:    "apple-mobile@example.invalid",
		Verified: true,
	}

	router := gin.New()
	RegisterRoutes(router, WithStore(st), WithEmailSender(mail), WithEmailVerification(false),
		WithOAuthProviders(map[string]auth.OAuthProvider{
			"apple": &stubOAuthProvider{profile: profile},
		}))

	// 1. First login via Apple form_post callback carries user JSON name and requires OTP enrollment.
	state := strings.Repeat("a", 64)
	opened := httptest.NewRecorder()
	router.ServeHTTP(opened, httptest.NewRequest(http.MethodGet, mobileStartURL("apple", state, mockOAuthBrowserKey), nil))
	if opened.Code != http.StatusTemporaryRedirect {
		t.Fatalf("expected 307 start redirect, got %d %s", opened.Code, opened.Body.String())
	}
	stateCookie := findCookie(opened.Result().Cookies(), oauthStateCookie)
	if stateCookie == nil || !stateCookie.Secure || !stateCookie.HttpOnly || stateCookie.SameSite != http.SameSiteNoneMode {
		t.Fatalf("expected SameSite=None Secure HttpOnly state cookie for Apple mobile OAuth, got %+v", stateCookie)
	}
	loc, _ := url.Parse(opened.Header().Get("Location"))
	providerState := loc.Query().Get("state")
	if providerState == "" || providerState == state {
		t.Fatalf("expected independent provider state, got %s", opened.Header().Get("Location"))
	}

	form := url.Values{
		"code":  {"apple-code"},
		"state": {providerState},
		"user":  {`{"name":{"firstName":"Ada","lastName":"Lovelace"},"email":"apple-mobile@example.invalid"}`},
	}
	cbReq := httptest.NewRequest(http.MethodPost, "/api/auth/oauth/callback/apple", strings.NewReader(form.Encode()))
	cbReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	cbReq.AddCookie(stateCookie)
	cbRec := httptest.NewRecorder()
	router.ServeHTTP(cbRec, cbReq)
	if cbRec.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 See Other for Apple mobile form_post callback, got %d %s", cbRec.Code, cbRec.Body.String())
	}
	cleared := findCookie(cbRec.Result().Cookies(), oauthStateCookie)
	if cleared == nil || cleared.MaxAge != -1 || !cleared.Secure || cleared.SameSite != http.SameSiteNoneMode {
		t.Fatalf("expected cleared SameSite=None Secure state cookie, got %+v", cleared)
	}
	redirect, _ := url.Parse(cbRec.Header().Get("Location"))
	if redirect == nil || redirect.Scheme != "plus.svc.xconnect.auth" || redirect.Host != "oauth" || redirect.Path != "/callback" ||
		redirect.Query().Get("state") != state || !strings.HasPrefix(redirect.Query().Get("exchange_code"), "bind_web_") {
		t.Fatalf("unexpected Apple mobile redirect: %s", cbRec.Header().Get("Location"))
	}
	if _, err := st.GetUserByEmail(ctx, profile.Email); !errors.Is(err, store.ErrUserNotFound) {
		t.Fatalf("account created before OTP: %v", err)
	}

	pending := postOAuthExchange(t, router, map[string]string{"exchange_code": redirect.Query().Get("exchange_code")}, mockOAuthBrowserKey, http.StatusOK)
	enrollmentToken, _ := pending["enrollmentToken"].(string)
	if pending["requiresEmailBinding"] != true || enrollmentToken == "" || pending["email"] != profile.Email {
		t.Fatalf("unexpected pending payload: %+v", pending)
	}
	postOAuthExchange(t, router, map[string]string{"action": "send_email", "enrollment_token": enrollmentToken}, "", http.StatusOK)
	msg, ok := mail.last()
	if !ok || len(msg.To) != 1 || msg.To[0] != profile.Email {
		t.Fatal("OTP email not delivered to expected address")
	}
	otp := extractVerificationCodeFromMessage(t, msg)
	session := postOAuthExchange(t, router, map[string]string{"action": "confirm_email", "enrollment_token": enrollmentToken, "code": otp}, "", http.StatusOK)
	if session["token"] == nil {
		t.Fatalf("expected session token after OTP, got %+v", session)
	}
	created, err := st.GetUserByEmail(ctx, profile.Email)
	if err != nil || !created.EmailVerified || created.Name != "Ada Lovelace" {
		t.Fatalf("unexpected created Apple user: %+v err=%v", created, err)
	}
	linkedID, err := st.GetOAuthIdentityUserID(ctx, "apple", profile.ID)
	if err != nil || linkedID != created.ID {
		t.Fatalf("expected apple identity linked to %s, got %q err=%v", created.ID, linkedID, err)
	}

	// 2. Cancel via form_post error=user_cancelled_authorize redirects with oauth_cancelled and clears cookie.
	cancelState := strings.Repeat("b", 64)
	cancelOpen := httptest.NewRecorder()
	router.ServeHTTP(cancelOpen, httptest.NewRequest(http.MethodGet, mobileStartURL("apple", cancelState, mockOAuthBrowserKey), nil))
	cancelCookie := findCookie(cancelOpen.Result().Cookies(), oauthStateCookie)
	cancelLoc, _ := url.Parse(cancelOpen.Header().Get("Location"))
	cancelForm := url.Values{
		"error": {"user_cancelled_authorize"},
		"state": {cancelLoc.Query().Get("state")},
	}
	cancelReq := httptest.NewRequest(http.MethodPost, "/api/auth/oauth/callback/apple", strings.NewReader(cancelForm.Encode()))
	cancelReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	cancelReq.AddCookie(cancelCookie)
	cancelRec := httptest.NewRecorder()
	router.ServeHTTP(cancelRec, cancelReq)
	if cancelRec.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 on Apple mobile cancel, got %d %s", cancelRec.Code, cancelRec.Body.String())
	}
	cancelCleared := findCookie(cancelRec.Result().Cookies(), oauthStateCookie)
	if cancelCleared == nil || cancelCleared.MaxAge != -1 || !cancelCleared.Secure || cancelCleared.SameSite != http.SameSiteNoneMode {
		t.Fatalf("expected cleared SameSite=None Secure state cookie on cancel, got %+v", cancelCleared)
	}
	cancelRedirect, _ := url.Parse(cancelRec.Header().Get("Location"))
	if cancelRedirect == nil || cancelRedirect.Scheme != "plus.svc.xconnect.auth" || cancelRedirect.Host != "oauth" || cancelRedirect.Path != "/callback" ||
		cancelRedirect.Query().Get("error") != "oauth_cancelled" || cancelRedirect.Query().Get("state") != cancelState || len(cancelRedirect.Query()) != 2 {
		t.Fatalf("unexpected Apple mobile cancel redirect: %s", cancelRec.Header().Get("Location"))
	}
}

func TestMobileOAuthAppleFormPostAllowsMissingCookieForITP(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Setenv("XWORKMATE_SHARED_TENANT_DOMAIN", "isolated.example.invalid")

	st := store.NewMemoryStore()
	appleProfile := &auth.OAuthUserProfile{
		ID:       "apple-itp-1",
		Email:    "apple-itp@example.invalid",
		Verified: true,
	}
	googleProfile := &auth.OAuthUserProfile{
		ID:       "google-itp-1",
		Email:    "google-itp@example.invalid",
		Verified: true,
	}
	githubProfile := &auth.OAuthUserProfile{
		ID:       "github-itp-1",
		Email:    "github-itp@example.invalid",
		Verified: true,
	}
	user := seedActiveUser(t, st, "ITP User", appleProfile.Email, uuid.NewString())
	seedActiveUser(t, st, "Google ITP", googleProfile.Email, uuid.NewString())
	seedActiveUser(t, st, "GitHub ITP", githubProfile.Email, uuid.NewString())

	router := gin.New()
	RegisterRoutes(router, WithStore(st), WithOAuthProviders(map[string]auth.OAuthProvider{
		"apple":  &stubOAuthProvider{profile: appleProfile},
		"google": &stubOAuthProvider{profile: googleProfile},
		"github": &stubOAuthProvider{profile: githubProfile},
	}))

	// 1. Apple mobile form_post succeeds without xc_oauth_state cookie (ephemeral ASWebAuthenticationSession / ITP).
	state := strings.Repeat("a", 64)
	opened := httptest.NewRecorder()
	router.ServeHTTP(opened, httptest.NewRequest(http.MethodGet, mobileStartURL("apple", state, mockOAuthBrowserKey), nil))
	if opened.Code != http.StatusTemporaryRedirect {
		t.Fatalf("expected 307 start redirect, got %d %s", opened.Code, opened.Body.String())
	}
	loc, _ := url.Parse(opened.Header().Get("Location"))
	providerState := loc.Query().Get("state")
	if providerState == "" || providerState == state {
		t.Fatalf("expected independent provider state, got %s", opened.Header().Get("Location"))
	}

	form := url.Values{
		"code":  {"apple-code"},
		"state": {providerState},
	}
	postApple := func(ck *http.Cookie) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/auth/oauth/callback/apple", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if ck != nil {
			req.AddCookie(ck)
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}

	// Mismatched cookie must still be rejected with 400 invalid_oauth_state (without consuming state).
	mismatchRec := postApple(&http.Cookie{Name: oauthStateCookie, Value: strings.Repeat("0", 64)})
	if mismatchRec.Code != http.StatusBadRequest || !strings.Contains(mismatchRec.Body.String(), "invalid_oauth_state") {
		t.Fatalf("mismatched cookie on Apple mobile form_post: got %d %s, want 400 invalid_oauth_state", mismatchRec.Code, mismatchRec.Body.String())
	}

	// Missing cookie succeeds once.
	cbRec := postApple(nil)
	if cbRec.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 See Other for Apple mobile form_post without cookie, got %d %s", cbRec.Code, cbRec.Body.String())
	}
	redirect, _ := url.Parse(cbRec.Header().Get("Location"))
	if redirect == nil || redirect.Scheme != "plus.svc.xconnect.auth" || redirect.Host != "oauth" || redirect.Path != "/callback" ||
		redirect.Query().Get("state") != state || redirect.Query().Get("exchange_code") == "" || len(redirect.Query()) != 2 {
		t.Fatalf("unexpected Apple mobile redirect: %s", cbRec.Header().Get("Location"))
	}

	// Callback replay is still rejected with 400.
	replayRec := postApple(nil)
	if replayRec.Code != http.StatusBadRequest || !strings.Contains(replayRec.Body.String(), "invalid_oauth_state") {
		t.Fatalf("Apple callback replay without cookie: got %d %s, want 400 invalid_oauth_state", replayRec.Code, replayRec.Body.String())
	}

	// Exchange still requires matching X-OAuth-Browser-Key and rejects replay.
	codeBody := map[string]string{"exchange_code": redirect.Query().Get("exchange_code")}
	postOAuthExchange(t, router, codeBody, "", http.StatusUnauthorized)
	postOAuthExchange(t, router, codeBody, strings.Repeat("f", 64), http.StatusUnauthorized)
	session := postOAuthExchange(t, router, codeBody, mockOAuthBrowserKey, http.StatusOK)
	postOAuthExchange(t, router, codeBody, mockOAuthBrowserKey, http.StatusUnauthorized)
	sessionUser, _ := session["user"].(map[string]any)
	if session["token"] == nil || sessionUser["uuid"] != user.ID {
		t.Fatalf("unexpected Apple ITP exchange session: %+v", session)
	}

	// 2. Google and GitHub mobile callbacks still reject missing cookie with 400.
	for _, provider := range []string{"google", "github"} {
		pState := strings.Repeat("c", 64)
		pOpen := httptest.NewRecorder()
		router.ServeHTTP(pOpen, httptest.NewRequest(http.MethodGet, mobileStartURL(provider, pState, mockOAuthBrowserKey), nil))
		if pOpen.Code != http.StatusTemporaryRedirect {
			t.Fatalf("%s start failed: %d %s", provider, pOpen.Code, pOpen.Body.String())
		}
		pLoc, _ := url.Parse(pOpen.Header().Get("Location"))
		cbReq := httptest.NewRequest(http.MethodGet, "/api/auth/oauth/callback/"+provider+"?code=stub&state="+pLoc.Query().Get("state"), nil)
		pRec := httptest.NewRecorder()
		router.ServeHTTP(pRec, cbReq)
		if pRec.Code != http.StatusBadRequest || !strings.Contains(pRec.Body.String(), "invalid_oauth_state") {
			t.Fatalf("%s missing cookie: got %d %s, want 400 invalid_oauth_state", provider, pRec.Code, pRec.Body.String())
		}
	}
}

func TestMobileOAuthDesktopLoopbackRedirect(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Setenv("XWORKMATE_SHARED_TENANT_DOMAIN", "isolated.example.invalid")

	ctx := context.Background()
	st := store.NewMemoryStore()
	profile := &auth.OAuthUserProfile{ID: "desktop-g-1", Email: "desktop@example.invalid", Verified: true}
	user := seedActiveUser(t, st, "Desktop User", profile.Email, uuid.NewString())

	router := gin.New()
	RegisterRoutes(router, WithStore(st), WithOAuthProviders(map[string]auth.OAuthProvider{
		"google": &stubOAuthProvider{profile: profile},
	}))

	// 1. Valid redirect_port redirects 303 to http://127.0.0.1:<port>/oauth/callback.
	state := strings.Repeat("d", 64)
	opened := httptest.NewRecorder()
	router.ServeHTTP(opened, httptest.NewRequest(http.MethodGet, mobileStartURL("google", state, mockOAuthBrowserKey)+"&redirect_port=45678", nil))
	if opened.Code != http.StatusTemporaryRedirect {
		t.Fatalf("expected 307 start redirect, got %d %s", opened.Code, opened.Body.String())
	}
	stateCookie := findCookie(opened.Result().Cookies(), oauthStateCookie)
	loc, _ := url.Parse(opened.Header().Get("Location"))
	cbReq := httptest.NewRequest(http.MethodGet, "/api/auth/oauth/callback/google?code=stub&state="+loc.Query().Get("state"), nil)
	cbReq.AddCookie(stateCookie)
	cbRec := httptest.NewRecorder()
	router.ServeHTTP(cbRec, cbReq)
	if cbRec.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 loopback callback, got %d %s", cbRec.Code, cbRec.Body.String())
	}
	redirect, _ := url.Parse(cbRec.Header().Get("Location"))
	if redirect == nil || redirect.Scheme != "http" || redirect.Host != "127.0.0.1:45678" || redirect.Path != "/oauth/callback" ||
		redirect.Query().Get("state") != state || redirect.Query().Get("exchange_code") == "" || len(redirect.Query()) != 2 {
		t.Fatalf("unexpected loopback redirect: %s", cbRec.Header().Get("Location"))
	}
	data := postOAuthExchange(t, router, map[string]string{"exchange_code": redirect.Query().Get("exchange_code")}, mockOAuthBrowserKey, http.StatusOK)
	if data["token"] == nil {
		t.Fatalf("expected session token, got %+v", data)
	}
	linkedID, err := st.GetOAuthIdentityUserID(ctx, "google", profile.ID)
	if err != nil || linkedID != user.ID {
		t.Fatalf("expected identity linked to %s, got %q err=%v", user.ID, linkedID, err)
	}

	// 2. Cancel redirects 303 to loopback callback with error=oauth_cancelled.
	cancelState := strings.Repeat("e", 64)
	cancelOpen := httptest.NewRecorder()
	router.ServeHTTP(cancelOpen, httptest.NewRequest(http.MethodGet, mobileStartURL("google", cancelState, mockOAuthBrowserKey)+"&redirect_port=45678", nil))
	cancelLoc, _ := url.Parse(cancelOpen.Header().Get("Location"))
	cancelReq := httptest.NewRequest(http.MethodGet, "/api/auth/oauth/callback/google?error=access_denied&state="+cancelLoc.Query().Get("state"), nil)
	cancelReq.AddCookie(findCookie(cancelOpen.Result().Cookies(), oauthStateCookie))
	cancelRec := httptest.NewRecorder()
	router.ServeHTTP(cancelRec, cancelReq)
	if cancelRec.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 loopback cancel redirect, got %d %s", cancelRec.Code, cancelRec.Body.String())
	}
	cancelRedirect, _ := url.Parse(cancelRec.Header().Get("Location"))
	if cancelRedirect == nil || cancelRedirect.Scheme != "http" || cancelRedirect.Host != "127.0.0.1:45678" || cancelRedirect.Path != "/oauth/callback" ||
		cancelRedirect.Query().Get("error") != "oauth_cancelled" || cancelRedirect.Query().Get("state") != cancelState || len(cancelRedirect.Query()) != 2 {
		t.Fatalf("unexpected loopback cancel redirect: %s", cancelRec.Header().Get("Location"))
	}

	// 3. Invalid redirect_port values are rejected with 400 invalid_request.
	for _, badPort := range []string{"0", "80", "1023", "65536", "-1", "abc", "8080@evil.com", "04567", "+4567"} {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, mobileStartURL("google", state, mockOAuthBrowserKey)+"&redirect_port="+url.QueryEscape(badPort), nil))
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "invalid_request") {
			t.Fatalf("redirect_port=%q: got %d %s, want 400 invalid_request", badPort, w.Code, w.Body.String())
		}
	}

	// 4. Stored intent with out-of-range LoopbackPort is rejected on callback.
	tamperedState := strings.Repeat("f", 64)
	browserSum := sha256.Sum256([]byte(mockOAuthBrowserKey))
	intentJSON, _ := json.Marshal(oauthIntent{
		Provider:     "google",
		MobileState:  strings.Repeat("9", 64),
		BrowserHash:  hex.EncodeToString(browserSum[:]),
		LoopbackPort: 80,
	})
	exp := time.Now().Add(time.Minute)
	if err := st.CreateOAuthExchangeCode(ctx, oauthRecordKey("state", tamperedState), string(intentJSON), exp, exp); err != nil {
		t.Fatal(err)
	}
	tamperedReq := httptest.NewRequest(http.MethodGet, "/api/auth/oauth/callback/google?code=stub&state="+tamperedState, nil)
	tamperedReq.AddCookie(&http.Cookie{Name: oauthStateCookie, Value: tamperedState})
	tamperedRec := httptest.NewRecorder()
	router.ServeHTTP(tamperedRec, tamperedReq)
	if tamperedRec.Code != http.StatusBadRequest || !strings.Contains(tamperedRec.Body.String(), "invalid_oauth_state") {
		t.Fatalf("tampered LoopbackPort callback: got %d %s, want 400 invalid_oauth_state", tamperedRec.Code, tamperedRec.Body.String())
	}
}

func TestGoogleNativeLoginFlowAndGuards(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Setenv("XWORKMATE_SHARED_TENANT_DOMAIN", "isolated.example.invalid")

	const googleIssuer = "https://accounts.google.com"
	const webClientID = "web-google-client.apps.googleusercontent.com"
	const androidClientID = "android-google-client.apps.googleusercontent.com"

	ctx := context.Background()
	st := store.NewMemoryStore()
	mail := &testEmailSender{}

	// 1. Returns 503 google_oauth_unavailable when neither verifier nor GoogleProvider is configured.
	unconfiguredRouter := gin.New()
	RegisterRoutes(unconfiguredRouter, WithStore(st))
	unconfReq := httptest.NewRequest(http.MethodPost, "/api/auth/oauth/google/native", strings.NewReader(`{"idToken":"abc","nonce":"n"}`))
	unconfReq.Header.Set("Content-Type", "application/json")
	unconfRec := httptest.NewRecorder()
	unconfiguredRouter.ServeHTTP(unconfRec, unconfReq)
	if unconfRec.Code != http.StatusServiceUnavailable || !strings.Contains(unconfRec.Body.String(), "google_oauth_unavailable") {
		t.Fatalf("unconfigured google native: got %d %s, want 503 google_oauth_unavailable", unconfRec.Code, unconfRec.Body.String())
	}

	idKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	verifier := oidc.NewVerifier(
		googleIssuer,
		&oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{&idKey.PublicKey}},
		&oidc.Config{ClientID: webClientID},
	)
	router := gin.New()
	RegisterRoutes(router, WithStore(st), WithEmailSender(mail), WithEmailVerification(false), WithGoogleNativeVerifier(verifier))

	postNative := func(body map[string]string) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, "/api/auth/oauth/google/native", bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}

	now := time.Now().UTC()
	makeToken := func(aud any, sub, email, name, nonce string, verified bool, extra map[string]any) string {
		claims := map[string]any{
			"iss":            googleIssuer,
			"aud":            aud,
			"sub":            sub,
			"nonce":          sha256HexForTest(nonce),
			"email":          email,
			"name":           name,
			"email_verified": verified,
			"iat":            now.Unix(),
			"exp":            now.Add(time.Hour).Unix(),
		}
		for k, v := range extra {
			claims[k] = v
		}
		return signAppleIDTokenForTest(t, idKey, claims)
	}

	// 2. Missing idToken -> 400 invalid_request; bad nonce / wrong aud / unverified email -> 401 invalid_google_token.
	missingRec := postNative(map[string]string{"nonce": "n1"})
	if missingRec.Code != http.StatusBadRequest || !strings.Contains(missingRec.Body.String(), "invalid_request") {
		t.Fatalf("missing idToken: got %d %s", missingRec.Code, missingRec.Body.String())
	}
	if missingRec.Header().Get("Cache-Control") != "no-store" || missingRec.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("expected no-store and no-referrer headers, got %v", missingRec.Header())
	}

	badNonceRec := postNative(map[string]string{
		"idToken": makeToken(webClientID, "g-bad-nonce", "bad@example.invalid", "Bad", "expected-nonce", true, nil),
		"nonce":   "different-nonce",
	})
	if badNonceRec.Code != http.StatusUnauthorized || !strings.Contains(badNonceRec.Body.String(), "invalid_google_token") {
		t.Fatalf("bad nonce: got %d %s, want 401 invalid_google_token", badNonceRec.Code, badNonceRec.Body.String())
	}

	wrongAudRec := postNative(map[string]string{
		"idToken": makeToken("other-client", "g-bad-aud", "bad@example.invalid", "Bad", "n-aud", true, nil),
		"nonce":   "n-aud",
	})
	if wrongAudRec.Code != http.StatusUnauthorized || !strings.Contains(wrongAudRec.Body.String(), "invalid_google_token") {
		t.Fatalf("wrong aud: got %d %s, want 401 invalid_google_token", wrongAudRec.Code, wrongAudRec.Body.String())
	}

	unverifiedEmailClaimRec := postNative(map[string]string{
		"idToken": makeToken(webClientID, "g-unv-claim", "unvclaim@example.invalid", "Unv", "n-unv", false, nil),
		"nonce":   "n-unv",
	})
	if unverifiedEmailClaimRec.Code != http.StatusUnauthorized || !strings.Contains(unverifiedEmailClaimRec.Body.String(), "invalid_google_token") {
		t.Fatalf("unverified email claim: got %d %s, want 401 invalid_google_token", unverifiedEmailClaimRec.Code, unverifiedEmailClaimRec.Body.String())
	}

	// 3. New user requires 6-digit email OTP enrollment before local account creation.
	newNonce := uuid.NewString()
	newEmail := "new-google-native@example.invalid"
	newSub := "google-native-sub-new"
	enrollRec := postNative(map[string]string{
		"idToken": makeToken(webClientID, newSub, newEmail, "Native Google User", newNonce, true, nil),
		"nonce":   newNonce,
	})
	if enrollRec.Code != http.StatusOK {
		t.Fatalf("new user enrollment: got %d %s", enrollRec.Code, enrollRec.Body.String())
	}
	var pending map[string]any
	if err := json.Unmarshal(enrollRec.Body.Bytes(), &pending); err != nil {
		t.Fatal(err)
	}
	enrollmentToken, _ := pending["enrollmentToken"].(string)
	if pending["requiresEmailBinding"] != true || enrollmentToken == "" || pending["email"] != newEmail {
		t.Fatalf("unexpected pending enrollment response: %s", enrollRec.Body.String())
	}
	if _, err := st.GetUserByEmail(ctx, newEmail); !errors.Is(err, store.ErrUserNotFound) {
		t.Fatalf("user created before OTP verification: %v", err)
	}

	postOAuthExchange(t, router, map[string]string{"action": "send_email", "enrollment_token": enrollmentToken}, "", http.StatusOK)
	msg, ok := mail.last()
	if !ok || len(msg.To) != 1 || msg.To[0] != newEmail {
		t.Fatal("OTP email not delivered to new Google native user")
	}
	otp := extractVerificationCodeFromMessage(t, msg)
	confirmResp := postOAuthExchange(t, router, map[string]string{"action": "confirm_email", "enrollment_token": enrollmentToken, "code": otp}, "", http.StatusOK)
	if confirmResp["token"] == nil {
		t.Fatalf("expected session token after OTP, got %+v", confirmResp)
	}
	created, err := st.GetUserByEmail(ctx, newEmail)
	if err != nil || !created.EmailVerified || created.Name != "Native Google User" {
		t.Fatalf("unexpected created user: %+v err=%v", created, err)
	}
	linkedID, err := st.GetOAuthIdentityUserID(ctx, "google", newSub)
	if err != nil || linkedID != created.ID {
		t.Fatalf("expected google identity linked to %s, got %q err=%v", created.ID, linkedID, err)
	}

	// 4. Returning sub resolves to same user.ID even when email changes.
	retNonce := uuid.NewString()
	retRec := postNative(map[string]string{
		"idToken": makeToken(webClientID, newSub, "renamed-google-native@example.invalid", "Renamed", retNonce, true, nil),
		"nonce":   retNonce,
	})
	if retRec.Code != http.StatusOK {
		t.Fatalf("returning sub login: got %d %s", retRec.Code, retRec.Body.String())
	}
	var retResp map[string]any
	if err := json.Unmarshal(retRec.Body.Bytes(), &retResp); err != nil {
		t.Fatal(err)
	}
	retUser, _ := retResp["user"].(map[string]any)
	if retResp["token"] == nil || retResp["access_token"] != retResp["token"] || retResp["mfaRequired"] != false || retResp["mfa_required"] != false || retUser["uuid"] != created.ID {
		t.Fatalf("unexpected returning sub response: %s", retRec.Body.String())
	}
	if _, err := st.GetUserByEmail(ctx, "renamed-google-native@example.invalid"); !errors.Is(err, store.ErrUserNotFound) {
		t.Fatalf("unexpected duplicate user created on changed email: %v", err)
	}

	// 5. Existing verified email auto-links google identity and matches user.ID.
	existing := seedActiveUser(t, st, "Existing Verified", "existing-google-native@example.invalid", uuid.NewString())
	linkNonce := uuid.NewString()
	linkSub := "google-native-sub-existing"
	linkRec := postNative(map[string]string{
		"idToken": makeToken(webClientID, linkSub, existing.Email, "Ignored", linkNonce, true, nil),
		"nonce":   linkNonce,
	})
	if linkRec.Code != http.StatusOK {
		t.Fatalf("existing verified auto-link: got %d %s", linkRec.Code, linkRec.Body.String())
	}
	var linkResp map[string]any
	if err := json.Unmarshal(linkRec.Body.Bytes(), &linkResp); err != nil {
		t.Fatal(err)
	}
	linkUser, _ := linkResp["user"].(map[string]any)
	if linkUser["uuid"] != existing.ID || findCookie(linkRec.Result().Cookies(), sessionCookieName) == nil {
		t.Fatalf("expected existing user %s and session cookie, got %s", existing.ID, linkRec.Body.String())
	}
	autoLinkedID, err := st.GetOAuthIdentityUserID(ctx, "google", linkSub)
	if err != nil || autoLinkedID != existing.ID {
		t.Fatalf("expected auto-linked google identity for %s, got %q err=%v", existing.ID, autoLinkedID, err)
	}

	// 6. Existing unverified local account returns 403 email_not_verified without linking.
	unverified := &store.User{
		Name:          "unv-google-native",
		Email:         "unv-google-native@example.invalid",
		EmailVerified: false,
		Active:        true,
		Level:         store.LevelUser,
		Role:          store.RoleUser,
		Groups:        []string{"User"},
	}
	if err := st.CreateUser(ctx, unverified); err != nil {
		t.Fatal(err)
	}
	unvNonce := uuid.NewString()
	unvSub := "google-native-sub-unv"
	unvRec := postNative(map[string]string{
		"idToken": makeToken(webClientID, unvSub, unverified.Email, "Unv", unvNonce, true, nil),
		"nonce":   unvNonce,
	})
	if unvRec.Code != http.StatusForbidden || !strings.Contains(unvRec.Body.String(), "email_not_verified") {
		t.Fatalf("unverified local account: got %d %s, want 403 email_not_verified", unvRec.Code, unvRec.Body.String())
	}
	if _, err := st.GetOAuthIdentityUserID(ctx, "google", unvSub); !errors.Is(err, store.ErrUserNotFound) {
		t.Fatalf("unverified local account must not be linked: %v", err)
	}

	// 7. Disabled and archived accounts return 403 account_suspended.
	disabled := seedActiveUser(t, st, "Disabled Google", "disabled-google-native@example.invalid", uuid.NewString())
	disabled.Active = false
	if err := st.UpdateUser(ctx, disabled); err != nil {
		t.Fatal(err)
	}
	disNonce := uuid.NewString()
	disRec := postNative(map[string]string{
		"idToken": makeToken(webClientID, "google-native-sub-dis", disabled.Email, "Disabled", disNonce, true, nil),
		"nonce":   disNonce,
	})
	if disRec.Code != http.StatusForbidden || !strings.Contains(disRec.Body.String(), "account_suspended") {
		t.Fatalf("disabled account: got %d %s, want 403 account_suspended", disRec.Code, disRec.Body.String())
	}

	archivedAt := now.Add(-time.Hour)
	archived := seedActiveUser(t, st, "Archived Google", "archived-google-native@example.invalid", uuid.NewString())
	archived.ArchivedAt = &archivedAt
	if err := st.UpdateUser(ctx, archived); err != nil {
		t.Fatal(err)
	}
	archNonce := uuid.NewString()
	archRec := postNative(map[string]string{
		"idToken": makeToken(webClientID, "google-native-sub-arch", archived.Email, "Archived", archNonce, true, nil),
		"nonce":   archNonce,
	})
	if archRec.Code != http.StatusForbidden || !strings.Contains(archRec.Body.String(), "account_suspended") {
		t.Fatalf("archived account: got %d %s, want 403 account_suspended", archRec.Code, archRec.Body.String())
	}

	// 8. GOOGLE_OAUTH_ANDROID_CLIENT_IDS enforces AZP allowlist (including GOOGLE_CLIENT_ID when set).
	t.Setenv("GOOGLE_OAUTH_ANDROID_CLIENT_IDS", androidClientID)
	t.Setenv("GOOGLE_CLIENT_ID", webClientID)

	badAZPNonce := uuid.NewString()
	badAZPRec := postNative(map[string]string{
		"idToken": makeToken(webClientID, linkSub, existing.Email, "AZP", badAZPNonce, true, map[string]any{"azp": "rogue-android-client"}),
		"nonce":   badAZPNonce,
	})
	if badAZPRec.Code != http.StatusUnauthorized || !strings.Contains(badAZPRec.Body.String(), "invalid_google_token") {
		t.Fatalf("mismatched AZP: got %d %s, want 401 invalid_google_token", badAZPRec.Code, badAZPRec.Body.String())
	}

	okAZPNonce := uuid.NewString()
	okAZPRec := postNative(map[string]string{
		"idToken": makeToken([]string{webClientID, androidClientID}, linkSub, existing.Email, "AZP", okAZPNonce, true, map[string]any{"azp": androidClientID}),
		"nonce":   okAZPNonce,
	})
	if okAZPRec.Code != http.StatusOK {
		t.Fatalf("allowed android AZP: got %d %s", okAZPRec.Code, okAZPRec.Body.String())
	}

	okWebAZPNonce := uuid.NewString()
	okWebAZPRec := postNative(map[string]string{
		"idToken": makeToken(webClientID, linkSub, existing.Email, "AZP", okWebAZPNonce, true, map[string]any{"azp": webClientID}),
		"nonce":   okWebAZPNonce,
	})
	if okWebAZPRec.Code != http.StatusOK {
		t.Fatalf("allowed web GOOGLE_CLIENT_ID AZP: got %d %s", okWebAZPRec.Code, okWebAZPRec.Body.String())
	}
}

func TestMobileOAuthXWorkmateClientAndRedirectModes(t *testing.T) {
	gin.SetMode(gin.TestMode)
	ctx := context.Background()
	st := store.NewMemoryStore()
	profile := &auth.OAuthUserProfile{ID: "xwm-google-1", Email: "xwm@example.invalid", Verified: true}
	user := seedActiveUser(t, st, "XWorkmate Mobile User", profile.Email, uuid.NewString())

	router := gin.New()
	RegisterRoutes(router, WithStore(st), WithOAuthProviders(map[string]auth.OAuthProvider{
		"google": &stubOAuthProvider{profile: profile},
	}))

	// 1. Availability advertises both xconnect and xworkmate-mobile clients.
	avail := httptest.NewRecorder()
	router.ServeHTTP(avail, httptest.NewRequest(http.MethodGet, "/api/auth/oauth/mobile/google?availability=1", nil))
	if avail.Code != http.StatusOK || !strings.Contains(avail.Body.String(), `"xworkmate-mobile"`) || !strings.Contains(avail.Body.String(), `"xconnect"`) {
		t.Fatalf("expected clients list in availability, got %d %s", avail.Code, avail.Body.String())
	}

	// 2. Unknown client_id rejected with 400 invalid_client.
	state := strings.Repeat("1", 64)
	badClient := httptest.NewRecorder()
	router.ServeHTTP(badClient, httptest.NewRequest(http.MethodGet, mobileStartURL("google", state, mockOAuthBrowserKey)+"&client_id=unknown-app", nil))
	if badClient.Code != http.StatusBadRequest || !strings.Contains(badClient.Body.String(), "invalid_client") {
		t.Fatalf("expected 400 invalid_client, got %d %s", badClient.Code, badClient.Body.String())
	}

	// 3. Invalid redirect_mode for each client rejected with 400 invalid_request.
	for _, extra := range []string{
		"&client_id=xconnect&redirect_mode=universal_link",
		"&client_id=xworkmate-mobile&redirect_mode=evil",
	} {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, mobileStartURL("google", state, mockOAuthBrowserKey)+extra, nil))
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "invalid_request") {
			t.Fatalf("extra %q: got %d %s, want 400 invalid_request", extra, w.Code, w.Body.String())
		}
	}

	// 4. Verify callback destinations and full PKCE exchange for all valid client/mode combinations.
	cases := []struct {
		name       string
		extraQuery string
		wantScheme string
		wantHost   string
		wantPath   string
	}{
		{
			name:       "default omitted client preserves xconnect scheme",
			extraQuery: "",
			wantScheme: "plus.svc.xconnect.auth",
			wantHost:   "oauth",
			wantPath:   "/callback",
		},
		{
			name:       "explicit xconnect scheme",
			extraQuery: "&client_id=xconnect&redirect_mode=scheme",
			wantScheme: "plus.svc.xconnect.auth",
			wantHost:   "oauth",
			wantPath:   "/callback",
		},
		{
			name:       "xworkmate-mobile default universal link",
			extraQuery: "&client_id=xworkmate-mobile",
			wantScheme: "https",
			wantHost:   "accounts.svc.plus",
			wantPath:   "/app/xworkmate/oauth/callback",
		},
		{
			name:       "xworkmate-mobile explicit universal_link",
			extraQuery: "&client_id=xworkmate-mobile&redirect_mode=universal_link",
			wantScheme: "https",
			wantHost:   "accounts.svc.plus",
			wantPath:   "/app/xworkmate/oauth/callback",
		},
		{
			name:       "xworkmate-mobile explicit dedicated scheme",
			extraQuery: "&client_id=xworkmate-mobile&redirect_mode=scheme",
			wantScheme: "plus.svc.xworkmate.auth",
			wantHost:   "oauth",
			wantPath:   "/callback",
		},
	}

	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			caseState := strings.Repeat(string(rune('a'+i)), 64)
			opened := httptest.NewRecorder()
			router.ServeHTTP(opened, httptest.NewRequest(http.MethodGet, mobileStartURL("google", caseState, mockOAuthBrowserKey)+tc.extraQuery, nil))
			if opened.Code != http.StatusTemporaryRedirect {
				t.Fatalf("start: got %d %s", opened.Code, opened.Body.String())
			}
			stateCookie := findCookie(opened.Result().Cookies(), oauthStateCookie)
			loc, _ := url.Parse(opened.Header().Get("Location"))
			cbReq := httptest.NewRequest(http.MethodGet, "/api/auth/oauth/callback/google?code=stub&state="+loc.Query().Get("state"), nil)
			cbReq.AddCookie(stateCookie)
			cbRec := httptest.NewRecorder()
			router.ServeHTTP(cbRec, cbReq)
			if cbRec.Code != http.StatusSeeOther {
				t.Fatalf("callback: got %d %s", cbRec.Code, cbRec.Body.String())
			}
			redirect, _ := url.Parse(cbRec.Header().Get("Location"))
			if redirect == nil || redirect.Scheme != tc.wantScheme || redirect.Host != tc.wantHost || redirect.Path != tc.wantPath ||
				redirect.Query().Get("state") != caseState || redirect.Query().Get("exchange_code") == "" || len(redirect.Query()) != 2 {
				t.Fatalf("unexpected callback URL: %s", cbRec.Header().Get("Location"))
			}
			data := postOAuthExchange(t, router, map[string]string{"exchange_code": redirect.Query().Get("exchange_code")}, mockOAuthBrowserKey, http.StatusOK)
			if data["token"] == nil {
				t.Fatalf("expected session token, got %+v", data)
			}
		})
	}

	// 5. Tampered stored ClientID rejected on callback.
	tamperedState := strings.Repeat("7", 64)
	browserSum := sha256.Sum256([]byte(mockOAuthBrowserKey))
	intentJSON, _ := json.Marshal(oauthIntent{
		Provider:     "google",
		MobileState:  strings.Repeat("8", 64),
		BrowserHash:  hex.EncodeToString(browserSum[:]),
		ClientID:     "rogue-client",
		RedirectMode: "scheme",
	})
	exp := time.Now().Add(time.Minute)
	if err := st.CreateOAuthExchangeCode(ctx, oauthRecordKey("state", tamperedState), string(intentJSON), exp, exp); err != nil {
		t.Fatal(err)
	}
	tamperedReq := httptest.NewRequest(http.MethodGet, "/api/auth/oauth/callback/google?code=stub&state="+tamperedState, nil)
	tamperedReq.AddCookie(&http.Cookie{Name: oauthStateCookie, Value: tamperedState})
	tamperedRec := httptest.NewRecorder()
	router.ServeHTTP(tamperedRec, tamperedReq)
	if tamperedRec.Code != http.StatusBadRequest || !strings.Contains(tamperedRec.Body.String(), "invalid_oauth_state") {
		t.Fatalf("tampered ClientID callback: got %d %s, want 400 invalid_oauth_state", tamperedRec.Code, tamperedRec.Body.String())
	}

	_ = user
}
