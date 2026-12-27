package api

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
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
	jose "github.com/go-jose/go-jose/v4"
	josejwt "github.com/go-jose/go-jose/v4/jwt"
	"github.com/google/uuid"
)

const mockOAuthBrowserKey = "add4c0deadd4c0deadd4c0deadd4c0deadd4c0deadd4c0deadd4c0deadd4c0de"

func startOAuthCallbackRequest(t *testing.T, router *gin.Engine, provider, code string, params url.Values, browserKey string) *http.Request {
	t.Helper()
	if params == nil {
		params = url.Values{}
	}
	params.Set("frontend_url", "https://console.svc.plus")
	start := httptest.NewRequest(http.MethodGet, "/api/auth/oauth/login/"+provider+"?"+params.Encode(), nil)
	start.Header.Set("X-OAuth-Browser-Key", browserKey)
	opened := httptest.NewRecorder()
	router.ServeHTTP(opened, start)
	if opened.Code != http.StatusTemporaryRedirect {
		t.Fatalf("initiate OAuth: %d %s", opened.Code, opened.Body.String())
	}
	location, err := url.Parse(opened.Header().Get("Location"))
	if err != nil || location.Query().Get("state") == "" {
		t.Fatal("OAuth initiation did not supply state")
	}
	q := url.Values{"code": {code}, "state": {location.Query().Get("state")}}
	callback := httptest.NewRequest(http.MethodGet, "/api/auth/oauth/callback/"+provider+"?"+q.Encode(), nil)
	if browserKey == "" {
		for _, cookie := range opened.Result().Cookies() {
			callback.AddCookie(cookie)
		}
	}
	return callback
}

func postOAuthExchange(t *testing.T, router *gin.Engine, payload map[string]string, browserKey string, want int) map[string]any {
	t.Helper()
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/auth/token/exchange", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-OAuth-Browser-Key", browserKey)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != want {
		t.Fatalf("OAuth exchange action %q: got %d want %d: %s", payload["action"], rec.Code, want, rec.Body.String())
	}
	var data map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &data); err != nil {
		t.Fatal(err)
	}
	return data
}

func TestOAuthFirstEnrollmentRequiresEmailAndPreservesReferral(t *testing.T) {
	for _, provider := range []string{"github", "google"} {
		t.Run(provider, func(t *testing.T) {
			gin.SetMode(gin.TestMode)
			t.Setenv("XWORKMATE_SHARED_TENANT_DOMAIN", "console.svc.plus")
			ctx := context.Background()
			st := store.NewMemoryStore()
			inviter := &store.User{Name: "inviter", Email: "inviter@example.com", Active: true}
			if err := st.CreateUser(ctx, inviter); err != nil {
				t.Fatal(err)
			}
			invite, err := st.EnsureReferralCode(ctx, inviter.ID, "REFCODE2026")
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			start, end := now.Add(-time.Hour), now.Add(time.Hour)
			if _, err := st.(store.ReferralCampaignStore).ConfigureReferralCampaign(ctx, &store.ReferralCampaign{
				Enabled: true, StartsAt: &start, EndsAt: &end, Reason: "test campaign",
			}); err != nil {
				t.Fatal(err)
			}
			profile := &auth.OAuthUserProfile{ID: "provider-user", Name: "new friend", Email: "friend@example.com", Verified: true}
			mail := &testEmailSender{}
			router := gin.New()
			RegisterRoutes(router, WithStore(st), WithEmailSender(mail), WithEmailVerification(false),
				WithOAuthProviders(map[string]auth.OAuthProvider{provider: &stubOAuthProvider{profile: profile}}))
			req := startOAuthCallbackRequest(t, router, provider, "stub", url.Values{"ref": {invite.Code}, "return_to": {"/referrals"}}, mockOAuthBrowserKey)
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			location, _ := url.Parse(rec.Header().Get("Location"))
			if rec.Code != 307 || location == nil || location.Query().Get("redirect") != "/referrals" {
				t.Fatalf("missing callback or return target: %d %s", rec.Code, rec.Body.String())
			}
			assertNoAccount := func() {
				t.Helper()
				if _, err := st.GetUserByEmail(ctx, profile.Email); !errors.Is(err, store.ErrUserNotFound) {
					t.Fatalf("OAuth callback or bad OTP created an account: %v", err)
				}
			}
			assertNoAccount()
			code := location.Query().Get("exchange_code")
			postOAuthExchange(t, router, map[string]string{"exchange_code": code}, strings.Repeat("f", 64), 401)
			pending := postOAuthExchange(t, router, map[string]string{"exchange_code": code}, mockOAuthBrowserKey, 200)
			postOAuthExchange(t, router, map[string]string{"exchange_code": code}, mockOAuthBrowserKey, 401)
			proof, _ := pending["enrollmentToken"].(string)
			if proof == "" || pending["requiresEmailBinding"] != true || pending["token"] != nil {
				t.Fatal("expected a pending enrollment without a session")
			}
			postOAuthExchange(t, router, map[string]string{"action": "confirm_email", "enrollment_token": proof, "code": "000000"}, "", 400)
			postOAuthExchange(t, router, map[string]string{"action": "send_email", "enrollment_token": proof}, "", 200)
			msg, found := mail.last()
			if !found || len(msg.To) != 1 || msg.To[0] != profile.Email {
				t.Fatal("verification mail was not sent to the provider-verified email")
			}
			otp := extractVerificationCodeFromMessage(t, msg)
			wrong := "000000"
			if otp == wrong {
				wrong = "000001"
			}
			postOAuthExchange(t, router, map[string]string{"action": "confirm_email", "enrollment_token": proof, "code": wrong}, "", 400)
			assertNoAccount()

			confirm := map[string]string{"action": "confirm_email", "enrollment_token": proof, "code": otp}
			session := postOAuthExchange(t, router, confirm, "", 200)
			if session["token"] == nil || session["redirectTo"] != "/referrals" {
				t.Fatal("confirmed enrollment did not create a session and restore destination")
			}
			user, err := st.GetUserByEmail(ctx, profile.Email)
			if err != nil || !user.EmailVerified {
				t.Fatalf("expected verified local account: %v", err)
			}
			referrer, err := st.GetReferralReferrer(ctx, user.ID)
			if err != nil || referrer != inviter.ID {
				t.Fatalf("referral not bound to the new local account: %q %v", referrer, err)
			}
			id, err := st.GetOAuthIdentityUserID(ctx, provider, profile.ID)
			if err != nil || id != user.ID {
				t.Fatalf("OAuth identity not linked: %q %v", id, err)
			}
			postOAuthExchange(t, router, confirm, "", 401)
		})
	}
}

func TestOAuthCallbackRequiresStateFromStart(t *testing.T) {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	RegisterRoutes(router, WithStore(store.NewMemoryStore()),
		WithOAuthProviders(map[string]auth.OAuthProvider{"github": &stubOAuthProvider{}}))
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/auth/oauth/callback/github?code=stub", nil))
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid_oauth_state") {
		t.Fatalf("callback without OAuth state: %d %s", rec.Code, rec.Body.String())
	}
}

func TestOAuthProductionBrandReturnOrigins(t *testing.T) {
	h := &handler{store: store.NewMemoryStore()}
	t.Setenv("XWORKMATE_SHARED_TENANT_DOMAIN", "svc.plus")
	for _, origin := range []string{"https://xconnect.svc.plus", "https://xworktech.com", "https://console.svc.plus", "https://xworkmate.svc.plus"} {
		if h.validateOAuthFrontend(origin) != origin {
			t.Fatalf("approved production Portal origin did not resolve: %s", origin)
		}
	}
	for _, origin := range []string{"http://xconnect.svc.plus", "http://xworkmate.svc.plus", "https://xworkmate.svc.plus.external.invalid", "https://xconnect.svc.plus.external.invalid", "https://xconnect.svc.plus@external.invalid"} {
		if h.validateOAuthFrontend(origin) != "" {
			t.Fatalf("unexpected OAuth origin accepted: %s", origin)
		}
	}
	t.Setenv("XWORKMATE_SHARED_TENANT_DOMAIN", "example.invalid")
	if h.validateOAuthFrontend("https://xconnect.svc.plus") != "" || h.validateOAuthFrontend("https://xworkmate.svc.plus") != "" {
		t.Fatal("non-production Accounts must not use the production Portal handoff")
	}
}

func sha256HexForTest(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func signAppleIDTokenForTest(t *testing.T, key *rsa.PrivateKey, claims map[string]any) string {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := josejwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func startAppleOAuthPOSTCallback(t *testing.T, router *gin.Engine, form url.Values, browserKey string) (*http.Request, *httptest.ResponseRecorder) {
	t.Helper()
	start := httptest.NewRequest(http.MethodGet, "/api/auth/oauth/login/apple?frontend_url=https://console.svc.plus&return_to=/panel", nil)
	if browserKey != "" {
		start.Header.Set("X-OAuth-Browser-Key", browserKey)
	}
	opened := httptest.NewRecorder()
	router.ServeHTTP(opened, start)
	if opened.Code != http.StatusTemporaryRedirect {
		t.Fatalf("initiate Apple OAuth: %d %s", opened.Code, opened.Body.String())
	}
	var stateCookie *http.Cookie
	for _, ck := range opened.Result().Cookies() {
		if ck.Name == oauthStateCookie {
			stateCookie = ck
			break
		}
	}
	if stateCookie == nil || stateCookie.SameSite != http.SameSiteNoneMode || !stateCookie.Secure {
		t.Fatalf("expected SameSite=None Secure state cookie for Apple HTTPS, got %+v", stateCookie)
	}
	location, err := url.Parse(opened.Header().Get("Location"))
	if err != nil || location.Query().Get("state") == "" {
		t.Fatal("Apple OAuth initiation did not supply state")
	}
	if form == nil {
		form = url.Values{}
	}
	form.Set("state", location.Query().Get("state"))
	req := httptest.NewRequest(http.MethodPost, "/api/auth/oauth/callback/apple", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if browserKey == "" {
		req.AddCookie(stateCookie)
	}
	return req, opened
}

func TestAppleOAuthFormPost303AndUserNameParsing(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Setenv("XWORKMATE_SHARED_TENANT_DOMAIN", "console.svc.plus")
	ctx := context.Background()
	st := store.NewMemoryStore()
	mail := &testEmailSender{}
	browserKey := strings.Repeat("a", 64)
	sub := "apple-web-" + uuid.NewString()
	email := "apple-new@example.invalid"

	router := gin.New()
	RegisterRoutes(router, WithStore(st), WithEmailSender(mail), WithEmailVerification(false),
		WithOAuthProviders(map[string]auth.OAuthProvider{
			"apple": &stubOAuthProvider{
				profile: &auth.OAuthUserProfile{ID: sub, Email: email, Name: "", Verified: true},
			},
		}))

	form := url.Values{
		"code": {"apple-code"},
		"user": {`{"name":{"firstName":"Jane","lastName":"Doe"},"email":"apple-new@example.invalid"}`},
	}
	req, _ := startAppleOAuthPOSTCallback(t, router, form, browserKey)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 See Other for Apple POST callback, got %d: %s", rec.Code, rec.Body.String())
	}
	var cleared *http.Cookie
	for _, ck := range rec.Result().Cookies() {
		if ck.Name == oauthStateCookie {
			cleared = ck
		}
	}
	if cleared == nil || cleared.MaxAge != -1 || cleared.SameSite != http.SameSiteNoneMode || !cleared.Secure {
		t.Fatalf("expected cleared SameSite=None Secure state cookie, got %+v", cleared)
	}

	loc, _ := url.Parse(rec.Header().Get("Location"))
	if loc == nil || loc.Path != "/login" || !strings.HasPrefix(loc.Query().Get("exchange_code"), "bind_web_") {
		t.Fatalf("unexpected Apple redirect location: %s", rec.Header().Get("Location"))
	}

	pending := postOAuthExchange(t, router, map[string]string{"exchange_code": loc.Query().Get("exchange_code")}, browserKey, http.StatusOK)
	proof, _ := pending["enrollmentToken"].(string)
	postOAuthExchange(t, router, map[string]string{"action": "send_email", "enrollment_token": proof}, "", http.StatusOK)
	msg, found := mail.last()
	if !found {
		t.Fatal("verification email not sent")
	}
	otp := extractVerificationCodeFromMessage(t, msg)
	postOAuthExchange(t, router, map[string]string{"action": "confirm_email", "enrollment_token": proof, "code": otp}, "", http.StatusOK)

	created, err := st.GetUserByEmail(ctx, email)
	if err != nil {
		t.Fatalf("expected created user: %v", err)
	}
	if created.Name != "Jane Doe" {
		t.Fatalf("expected parsed Apple name 'Jane Doe', got %q", created.Name)
	}
	linkedID, err := st.GetOAuthIdentityUserID(ctx, "apple", sub)
	if err != nil || linkedID != created.ID {
		t.Fatalf("expected apple identity link for %s, got %q err=%v", created.ID, linkedID, err)
	}
}

func TestAppleOAuthFormPostExistingEmailAutoLinkAndCancel(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Setenv("XWORKMATE_SHARED_TENANT_DOMAIN", "console.svc.plus")
	ctx := context.Background()
	st := store.NewMemoryStore()

	existing := &store.User{
		Name:          "existing-user",
		Email:         "existing@example.invalid",
		EmailVerified: true,
		Active:        true,
		Level:         store.LevelUser,
		Role:          store.RoleUser,
		Groups:        []string{"User"},
	}
	if err := st.CreateUser(ctx, existing); err != nil {
		t.Fatal(err)
	}
	sub := "apple-link-" + uuid.NewString()
	router := gin.New()
	RegisterRoutes(router, WithStore(st), WithOAuthProviders(map[string]auth.OAuthProvider{
		"apple": &stubOAuthProvider{
			profile: &auth.OAuthUserProfile{ID: sub, Email: existing.Email, Verified: true},
		},
	}))

	// Cancel path via POST returns 303 to /login?error=oauth_cancelled.
	cancelReq, _ := startAppleOAuthPOSTCallback(t, router, url.Values{"error": {"user_cancelled_authorize"}}, "")
	cancelRec := httptest.NewRecorder()
	router.ServeHTTP(cancelRec, cancelReq)
	if cancelRec.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 for Apple POST cancel, got %d", cancelRec.Code)
	}
	cancelLoc, _ := url.Parse(cancelRec.Header().Get("Location"))
	if cancelLoc == nil || cancelLoc.Query().Get("error") != "oauth_cancelled" || cancelLoc.Query().Get("redirect") != "/panel" {
		t.Fatalf("unexpected cancel redirect: %s", cancelRec.Header().Get("Location"))
	}

	// Cancel path via GET keeps 307.
	getStart := httptest.NewRequest(http.MethodGet, "/api/auth/oauth/login/apple?frontend_url=https://console.svc.plus", nil)
	getOpened := httptest.NewRecorder()
	router.ServeHTTP(getOpened, getStart)
	getLoc, _ := url.Parse(getOpened.Header().Get("Location"))
	getCancel := httptest.NewRequest(http.MethodGet, "/api/auth/oauth/callback/apple?state="+getLoc.Query().Get("state")+"&error=access_denied", nil)
	for _, ck := range getOpened.Result().Cookies() {
		getCancel.AddCookie(ck)
	}
	getCancelRec := httptest.NewRecorder()
	router.ServeHTTP(getCancelRec, getCancel)
	if getCancelRec.Code != http.StatusTemporaryRedirect {
		t.Fatalf("expected 307 for GET cancel, got %d", getCancelRec.Code)
	}
	if !strings.Contains(getCancelRec.Header().Get("Location"), "error=oauth_cancelled") {
		t.Fatalf("unexpected GET cancel redirect: %s", getCancelRec.Header().Get("Location"))
	}

	// Existing verified email auto-links and redirects with 303.
	linkReq, _ := startAppleOAuthPOSTCallback(t, router, url.Values{"code": {"apple-code"}}, "")
	linkRec := httptest.NewRecorder()
	router.ServeHTTP(linkRec, linkReq)
	if linkRec.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 for Apple existing user login, got %d: %s", linkRec.Code, linkRec.Body.String())
	}
	linkedID, err := st.GetOAuthIdentityUserID(ctx, "apple", sub)
	if err != nil || linkedID != existing.ID {
		t.Fatalf("expected apple identity linked to %s, got %q err=%v", existing.ID, linkedID, err)
	}
}

func TestAppleNativeLoginFlow(t *testing.T) {
	gin.SetMode(gin.TestMode)
	ctx := context.Background()
	st := store.NewMemoryStore()

	idKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	verifier := oidc.NewVerifier(
		auth.AppleIssuer,
		&oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{&idKey.PublicKey}},
		&oidc.Config{ClientID: auth.DefaultAppleIOSBundleID},
	)
	mail := &testEmailSender{}
	router := gin.New()
	RegisterRoutes(router, WithStore(st), WithEmailSender(mail), WithAppleNativeVerifier(verifier))

	postNative := func(body map[string]string) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, "/api/auth/oauth/apple/native", bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}

	// 1. Brand-new native Apple user MUST complete local 6-digit email OTP enrollment.
	newSub := "apple-ios-" + uuid.NewString()
	newNonce := uuid.NewString()
	newEmail := "native-new@example.invalid"
	newToken := signAppleIDTokenForTest(t, idKey, map[string]any{
		"iss":            auth.AppleIssuer,
		"aud":            auth.DefaultAppleIOSBundleID,
		"sub":            newSub,
		"nonce":          sha256HexForTest(newNonce),
		"email":          newEmail,
		"email_verified": "true",
		"iat":            time.Now().Unix(),
		"exp":            time.Now().Add(time.Hour).Unix(),
	})
	rec := postNative(map[string]string{
		"identityToken": newToken,
		"nonce":         newNonce,
		"firstName":     "Alice",
		"lastName":      "Smith",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("native new user enrollment failed: %d %s", rec.Code, rec.Body.String())
	}
	var pending map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &pending); err != nil {
		t.Fatal(err)
	}
	proof, _ := pending["enrollmentToken"].(string)
	if proof == "" || pending["requiresEmailBinding"] != true || pending["token"] != nil || pending["email"] != newEmail {
		t.Fatalf("expected pending email binding without session token, got %s", rec.Body.String())
	}
	if _, err := st.GetUserByEmail(ctx, newEmail); !errors.Is(err, store.ErrUserNotFound) {
		t.Fatalf("native Apple login bypassed OTP and created account early: %v", err)
	}

	postOAuthExchange(t, router, map[string]string{"action": "send_email", "enrollment_token": proof}, "", http.StatusOK)
	msg, found := mail.last()
	if !found || len(msg.To) != 1 || msg.To[0] != newEmail {
		t.Fatal("OTP verification email not sent to native Apple user email")
	}
	otp := extractVerificationCodeFromMessage(t, msg)
	enrolled := postOAuthExchange(t, router, map[string]string{"action": "confirm_email", "enrollment_token": proof, "code": otp}, "", http.StatusOK)
	if enrolled["token"] == nil {
		t.Fatalf("OTP confirmation did not issue session token: %+v", enrolled)
	}
	createdUser, err := st.GetUserByEmail(ctx, newEmail)
	if err != nil || !createdUser.EmailVerified || createdUser.Name != "Alice Smith" {
		t.Fatalf("expected verified enrolled user 'Alice Smith', got %+v err=%v", createdUser, err)
	}
	firstUserID := createdUser.ID

	var resp struct {
		Token string `json:"token"`
		User  struct {
			ID    string `json:"uuid"`
			Email string `json:"email"`
			Name  string `json:"name"`
		} `json:"user"`
	}

	// 2. Subsequent login with same sub resolves to exact same user even with different email.
	repeatNonce := uuid.NewString()
	repeatToken := signAppleIDTokenForTest(t, idKey, map[string]any{
		"iss":            auth.AppleIssuer,
		"aud":            auth.DefaultAppleIOSBundleID,
		"sub":            newSub,
		"nonce":          sha256HexForTest(repeatNonce),
		"email":          "relay-changed@privaterelay.appleid.com",
		"email_verified": true,
		"iat":            time.Now().Unix(),
		"exp":            time.Now().Add(time.Hour).Unix(),
	})
	rec = postNative(map[string]string{"identityToken": repeatToken, "nonce": repeatNonce})
	if rec.Code != http.StatusOK {
		t.Fatalf("native repeat sub login failed: %d %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.User.ID != firstUserID {
		t.Fatalf("same sub resolved to different user: got %s want %s", resp.User.ID, firstUserID)
	}

	// 3. Existing verified email auto-links.
	existing := &store.User{
		Name:          "web-user",
		Email:         "shared@example.invalid",
		EmailVerified: true,
		Active:        true,
		Level:         store.LevelUser,
		Role:          store.RoleUser,
		Groups:        []string{"User"},
	}
	if err := st.CreateUser(ctx, existing); err != nil {
		t.Fatal(err)
	}
	linkSub := "apple-ios-link-" + uuid.NewString()
	linkNonce := uuid.NewString()
	linkToken := signAppleIDTokenForTest(t, idKey, map[string]any{
		"iss":            auth.AppleIssuer,
		"aud":            auth.DefaultAppleIOSBundleID,
		"sub":            linkSub,
		"nonce":          sha256HexForTest(linkNonce),
		"email":          existing.Email,
		"email_verified": true,
		"iat":            time.Now().Unix(),
		"exp":            time.Now().Add(time.Hour).Unix(),
	})
	rec = postNative(map[string]string{"identityToken": linkToken, "nonce": linkNonce})
	if rec.Code != http.StatusOK {
		t.Fatalf("native auto-link failed: %d %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.User.ID != existing.ID {
		t.Fatalf("auto-link resolved to %s want %s", resp.User.ID, existing.ID)
	}
	linkedID, err := st.GetOAuthIdentityUserID(ctx, "apple", linkSub)
	if err != nil || linkedID != existing.ID {
		t.Fatalf("identity not linked: %q %v", linkedID, err)
	}

	// 3b. Existing unverified local account MUST NOT auto-link and returns 403 email_not_verified.
	unverifiedUser := &store.User{
		Name:          "unverified-user",
		Email:         "unverified-local@example.invalid",
		EmailVerified: false,
		Active:        true,
		Level:         store.LevelUser,
		Role:          store.RoleUser,
		Groups:        []string{"User"},
	}
	if err := st.CreateUser(ctx, unverifiedUser); err != nil {
		t.Fatal(err)
	}
	unverifiedSub := "apple-ios-unv-" + uuid.NewString()
	unverifiedNonce := uuid.NewString()
	unverifiedToken := signAppleIDTokenForTest(t, idKey, map[string]any{
		"iss":            auth.AppleIssuer,
		"aud":            auth.DefaultAppleIOSBundleID,
		"sub":            unverifiedSub,
		"nonce":          sha256HexForTest(unverifiedNonce),
		"email":          unverifiedUser.Email,
		"email_verified": true,
		"iat":            time.Now().Unix(),
		"exp":            time.Now().Add(time.Hour).Unix(),
	})
	rec = postNative(map[string]string{"identityToken": unverifiedToken, "nonce": unverifiedNonce})
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "email_not_verified") {
		t.Fatalf("expected 403 email_not_verified for unverified local account, got %d %s", rec.Code, rec.Body.String())
	}
	if _, err := st.GetOAuthIdentityUserID(ctx, "apple", unverifiedSub); !errors.Is(err, store.ErrUserNotFound) {
		t.Fatalf("unverified local account must not be auto-linked: %v", err)
	}

	// 4. Bad nonce rejected.
	rec = postNative(map[string]string{"identityToken": linkToken, "nonce": "wrong-nonce"})
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "invalid_apple_token") {
		t.Fatalf("expected 401 for bad nonce, got %d %s", rec.Code, rec.Body.String())
	}

	// 5. Wrong audience rejected.
	wrongAudToken := signAppleIDTokenForTest(t, idKey, map[string]any{
		"iss":            auth.AppleIssuer,
		"aud":            "plus.svc.console.web",
		"sub":            "apple-ios-bad-aud-" + uuid.NewString(),
		"nonce":          sha256HexForTest(linkNonce),
		"email":          "aud@example.invalid",
		"email_verified": true,
		"iat":            time.Now().Unix(),
		"exp":            time.Now().Add(time.Hour).Unix(),
	})
	rec = postNative(map[string]string{"identityToken": wrongAudToken, "nonce": linkNonce})
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "invalid_apple_token") {
		t.Fatalf("expected 401 for wrong audience, got %d %s", rec.Code, rec.Body.String())
	}

	// 6. Disabled account rejected.
	existing.Active = false
	if err := st.UpdateUser(ctx, existing); err != nil {
		t.Fatal(err)
	}
	rec = postNative(map[string]string{"identityToken": linkToken, "nonce": linkNonce})
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "account_suspended") {
		t.Fatalf("expected 403 account_suspended, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestBillingEndpointsRequireVerifiedEmail(t *testing.T) {
	gin.SetMode(gin.TestMode)
	ctx := context.Background()
	st := store.NewMemoryStore()

	user := &store.User{
		Name:          "unverified-buyer",
		Email:         "buyer-unverified@example.invalid",
		EmailVerified: false,
		Active:        true,
		Level:         store.LevelUser,
		Role:          store.RoleUser,
		Groups:        []string{"User"},
		ProxyUUID:     uuid.NewString(),
	}
	if err := st.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	sessionToken := "sess-" + uuid.NewString()
	if err := st.CreateSession(ctx, sessionToken, user.ID, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	router := gin.New()
	RegisterRoutes(router, WithStore(st))

	cases := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPost, "/api/auth/stripe/checkout", `{}`},
		{http.MethodPost, "/api/auth/stripe/portal", `{}`},
		{http.MethodPost, "/api/auth/stripe/subscription/preview", `{}`},
		{http.MethodPost, "/api/auth/stripe/subscription/retry", `{}`},
		{http.MethodPost, "/api/auth/stripe/subscription/renewal/preview", `{}`},
		{http.MethodPost, "/api/auth/stripe/subscription/renewal", `{}`},
	}

	for _, tc := range cases {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			var body *strings.Reader
			if tc.body != "" {
				body = strings.NewReader(tc.body)
			} else {
				body = strings.NewReader("")
			}
			req := httptest.NewRequest(tc.method, tc.path, body)
			req.Header.Set("Authorization", "Bearer "+sessionToken)
			if tc.body != "" {
				req.Header.Set("Content-Type", "application/json")
			}
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "email_not_verified") {
				t.Fatalf("%s %s: expected 403 email_not_verified, got %d %s", tc.method, tc.path, rec.Code, rec.Body.String())
			}
		})
	}

	// Apple In-App Purchase endpoints do not require extra email verification.
	t.Run("GET /api/account/apple/catalog allowed unverified", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/account/apple/catalog", nil)
		req.Header.Set("Authorization", "Bearer "+sessionToken)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "email_not_verified") {
			t.Fatalf("GET /api/account/apple/catalog: expected 200 OK, got %d %s", rec.Code, rec.Body.String())
		}
	})
	t.Run("POST /api/account/apple/sync allowed unverified", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/account/apple/sync", strings.NewReader(`{"signedTransactionInfo":"dummy"}`))
		req.Header.Set("Authorization", "Bearer "+sessionToken)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid_transaction") {
			t.Fatalf("POST /api/account/apple/sync: expected 400 invalid_transaction, got %d %s", rec.Code, rec.Body.String())
		}
	})

	// Server-to-server webhooks must not require user email verification.
	for _, path := range []string{"/api/billing/apple/notifications", "/api/billing/stripe/webhook"} {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{}`)))
		if strings.Contains(rec.Body.String(), "email_not_verified") {
			t.Fatalf("webhook %s must not be blocked by email_not_verified: %d %s", path, rec.Code, rec.Body.String())
		}
	}
}

func TestInitAppleOAuthFromEnv(t *testing.T) {
	t.Setenv("APPLE_OAUTH_CLIENT_ID", "")
	t.Setenv("APPLE_OAUTH_TEAM_ID", "")
	t.Setenv("APPLE_OAUTH_KEY_ID", "")
	t.Setenv("APPLE_OAUTH_PRIVATE_KEY", "")
	t.Setenv("APPLE_OAUTH_PRIVATE_KEY_FILE", "")
	t.Setenv("OAUTH_APPLE_REDIRECT_URL", "")
	t.Setenv("APPLE_OAUTH_IOS_BUNDLE_ID", "")

	// Unset env: native verifier defaults cleanly; web provider skipped without panic/error.
	h := &handler{store: store.NewMemoryStore(), oauthProviders: map[string]auth.OAuthProvider{}}
	h.initAppleOAuthFromEnv()
	if h.appleNativeVerifier == nil {
		t.Fatal("expected default native Apple verifier to be wired")
	}
	if _, ok := h.oauthProviders["apple"]; ok {
		t.Fatal("did not expect apple web provider when env vars are unset")
	}

	// Incomplete env: web provider skipped cleanly.
	t.Setenv("APPLE_OAUTH_CLIENT_ID", "plus.svc.console.web")
	h2 := &handler{store: store.NewMemoryStore(), oauthProviders: map[string]auth.OAuthProvider{}}
	h2.initAppleOAuthFromEnv()
	if _, ok := h2.oauthProviders["apple"]; ok {
		t.Fatal("did not expect apple web provider when env vars are incomplete")
	}

	// Complete env with runtime-generated P-256 key: registers web provider.
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(ecKey)
	if err != nil {
		t.Fatal(err)
	}
	pemStr := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}))
	t.Setenv("APPLE_OAUTH_TEAM_ID", "TEAM123456")
	t.Setenv("APPLE_OAUTH_KEY_ID", "KEY9876543")
	t.Setenv("APPLE_OAUTH_PRIVATE_KEY", pemStr)
	t.Setenv("OAUTH_APPLE_REDIRECT_URL", "https://accounts.example.invalid/api/auth/oauth/callback/apple")
	h3 := &handler{store: store.NewMemoryStore(), oauthProviders: map[string]auth.OAuthProvider{}}
	h3.initAppleOAuthFromEnv()
	if h3.oauthProviders["apple"] == nil {
		t.Fatal("expected apple web provider to be registered when all env vars are set")
	}
}
