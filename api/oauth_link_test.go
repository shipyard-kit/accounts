package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"account/internal/auth"
	"account/internal/store"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

type oauthLinkFixture struct {
	st     store.Store
	router *gin.Engine
}

func newOAuthLinkFixture(t *testing.T, profiles map[string]*auth.OAuthUserProfile) *oauthLinkFixture {
	t.Helper()
	gin.SetMode(gin.TestMode)
	t.Setenv("XWORKMATE_SHARED_TENANT_DOMAIN", "console.svc.plus")
	st := store.NewMemoryStore()
	providers := map[string]auth.OAuthProvider{}
	for name, profile := range profiles {
		providers[name] = &stubOAuthProvider{profile: profile}
	}
	router := gin.New()
	RegisterRoutes(router, WithStore(st), WithOAuthProviders(providers))
	return &oauthLinkFixture{st: st, router: router}
}

func (f *oauthLinkFixture) session(t *testing.T, user *store.User) string {
	t.Helper()
	token := "link-session-" + uuid.NewString()
	if err := f.st.CreateSession(context.Background(), token, user.ID, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	return token
}

func (f *oauthLinkFixture) get(path, bearer string, headers map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	return rec
}

// linkStart begins mode=link and returns the provider state parameter.
func (f *oauthLinkFixture) linkStart(t *testing.T, provider, bearer string) string {
	t.Helper()
	q := url.Values{"mode": {"link"}, "frontend_url": {"https://console.svc.plus"}}
	rec := f.get("/api/auth/oauth/login/"+provider+"?"+q.Encode(), bearer, map[string]string{"X-OAuth-Browser-Key": mockOAuthBrowserKey})
	if rec.Code != http.StatusTemporaryRedirect {
		t.Fatalf("link start %s: %d %s", provider, rec.Code, rec.Body.String())
	}
	loc, err := url.Parse(rec.Header().Get("Location"))
	if err != nil || loc.Query().Get("state") == "" {
		t.Fatal("link start did not supply provider state")
	}
	return loc.Query().Get("state")
}

// link runs a full link flow and returns the callback redirect target.
func (f *oauthLinkFixture) link(t *testing.T, provider, bearer string) *url.URL {
	t.Helper()
	state := f.linkStart(t, provider, bearer)
	rec := f.get("/api/auth/oauth/callback/"+provider+"?code=stub&state="+state, "", nil)
	if rec.Code != http.StatusTemporaryRedirect {
		t.Fatalf("link callback %s: %d %s", provider, rec.Code, rec.Body.String())
	}
	loc, err := url.Parse(rec.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if rec.Result().Header.Get("Set-Cookie") != "" && strings.Contains(rec.Result().Header.Get("Set-Cookie"), "session") {
		t.Fatalf("link callback must not issue a session cookie")
	}
	return loc
}

type oauthIdentitiesResponse struct {
	Identities []struct {
		Provider string `json:"provider"`
		Linked   bool   `json:"linked"`
	} `json:"identities"`
	AvailableProviders []string `json:"availableProviders"`
}

func (f *oauthLinkFixture) identities(t *testing.T, bearer string) (oauthIdentitiesResponse, string) {
	t.Helper()
	rec := f.get("/api/auth/oauth/identities", bearer, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("list identities: %d %s", rec.Code, rec.Body.String())
	}
	var out oauthIdentitiesResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out, rec.Body.String()
}

func TestOAuthLinkBindsGoogleGitHubAppleWithDifferentEmails(t *testing.T) {
	profiles := map[string]*auth.OAuthUserProfile{
		"google": {ID: "link-google-sub", Email: "other-google@example.invalid", Verified: true},
		"github": {ID: "link-github-id", Email: "other-github@example.invalid", Verified: true},
		"apple":  {ID: "link-apple-sub", Email: "relay123@privaterelay.appleid.com", Verified: true},
	}
	f := newOAuthLinkFixture(t, profiles)
	user := seedActiveUser(t, f.st, "Web User", "web-user@example.invalid", uuid.NewString())
	token := f.session(t, user)

	before, _ := f.identities(t, token)
	if len(before.Identities) != 0 || strings.Join(before.AvailableProviders, ",") != "apple,github,google" {
		t.Fatalf("unexpected identities before link: %+v", before)
	}

	for _, provider := range []string{"google", "github", "apple"} {
		loc := f.link(t, provider, token)
		if loc.Host != "console.svc.plus" || loc.Path != "/panel" || loc.Query().Get("oauth_linked") != provider || loc.Query().Get("oauth_link_error") != "" {
			t.Fatalf("%s: unexpected link redirect %s", provider, loc)
		}
		owner, err := f.st.GetOAuthIdentityUserID(context.Background(), provider, profiles[provider].ID)
		if err != nil || owner != user.ID {
			t.Fatalf("%s: identity not bound to web user: %q %v", provider, owner, err)
		}
	}
	// Idempotent re-link of an already bound identity.
	if loc := f.link(t, "google", token); loc.Query().Get("oauth_linked") != "google" {
		t.Fatalf("re-link should be idempotent: %s", loc)
	}

	after, raw := f.identities(t, token)
	if len(after.Identities) != 3 {
		t.Fatalf("expected 3 linked providers, got %+v", after)
	}
	for i, want := range []string{"apple", "github", "google"} {
		if after.Identities[i].Provider != want || !after.Identities[i].Linked {
			t.Fatalf("identity %d: %+v", i, after.Identities[i])
		}
	}
	for _, p := range profiles {
		if strings.Contains(raw, p.ID) {
			t.Fatalf("response leaked external id: %s", raw)
		}
	}
	// Link mode never provisions a new account for the provider email.
	for _, p := range profiles {
		if _, err := f.st.GetUserByEmail(context.Background(), p.Email); err == nil {
			t.Fatalf("link mode created an account for %s", p.Email)
		}
	}
	// Unauthenticated listing is rejected.
	if rec := f.get("/api/auth/oauth/identities", "", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated identities: %d", rec.Code)
	}
}

func TestOAuthLinkRejectsIdentityOwnedByAnotherAccount(t *testing.T) {
	profile := &auth.OAuthUserProfile{ID: "shared-google-sub", Email: "owner@example.invalid", Verified: true}
	f := newOAuthLinkFixture(t, map[string]*auth.OAuthUserProfile{"google": profile})
	ctx := context.Background()
	owner := seedActiveUser(t, f.st, "Owner", "owner@example.invalid", uuid.NewString())
	if err := f.st.CreateIdentity(ctx, &store.Identity{UserID: owner.ID, Provider: "google", ExternalID: profile.ID}); err != nil {
		t.Fatal(err)
	}
	other := seedActiveUser(t, f.st, "Other", "other@example.invalid", uuid.NewString())
	loc := f.link(t, "google", f.session(t, other))
	if loc.Query().Get("oauth_link_error") != "identity_already_linked" || loc.Query().Get("oauth_linked") != "" {
		t.Fatalf("expected identity_already_linked, got %s", loc)
	}
	if id, err := f.st.GetOAuthIdentityUserID(ctx, "google", profile.ID); err != nil || id != owner.ID {
		t.Fatalf("binding was overwritten: %q %v", id, err)
	}
	if ids, _ := f.st.ListOAuthIdentitiesByUser(ctx, other.ID); len(ids) != 0 {
		t.Fatalf("other user must have no identities: %+v", ids)
	}
}

func TestOAuthLinkModeRequiresEligibleSession(t *testing.T) {
	profile := &auth.OAuthUserProfile{ID: "elig-sub", Email: "x@example.invalid", Verified: true}
	f := newOAuthLinkFixture(t, map[string]*auth.OAuthUserProfile{"google": profile})
	ctx := context.Background()
	start := func(bearer string) *httptest.ResponseRecorder {
		q := url.Values{"mode": {"link"}, "frontend_url": {"https://console.svc.plus"}}
		return f.get("/api/auth/oauth/login/google?"+q.Encode(), bearer, map[string]string{"X-OAuth-Browser-Key": mockOAuthBrowserKey})
	}
	if rec := start(""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated link: %d %s", rec.Code, rec.Body.String())
	}
	unverified := &store.User{Name: "unverified", Email: "unverified@example.invalid", EmailVerified: false, Active: true, Level: store.LevelUser, Role: store.RoleUser, ProxyUUID: uuid.NewString()}
	if err := f.st.CreateUser(ctx, unverified); err != nil {
		t.Fatal(err)
	}
	if rec := start(f.session(t, unverified)); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "email_not_verified") {
		t.Fatalf("unverified link: %d %s", rec.Code, rec.Body.String())
	}
	readOnly := &store.User{Name: "readonly", Email: "readonly@example.invalid", EmailVerified: true, Active: true, Level: store.LevelUser, Role: store.RoleReadOnly, ProxyUUID: uuid.NewString()}
	if err := f.st.CreateUser(ctx, readOnly); err != nil {
		t.Fatal(err)
	}
	if rec := start(f.session(t, readOnly)); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "read_only_account") {
		t.Fatalf("read-only link: %d %s", rec.Code, rec.Body.String())
	}
}

func TestOAuthLinkProviderCancelRedirectsBack(t *testing.T) {
	f := newOAuthLinkFixture(t, map[string]*auth.OAuthUserProfile{"github": {ID: "c", Email: "c@example.invalid", Verified: true}})
	user := seedActiveUser(t, f.st, "Cancel User", "cancel@example.invalid", uuid.NewString())
	state := f.linkStart(t, "github", f.session(t, user))
	rec := f.get("/api/auth/oauth/callback/github?error=access_denied&state="+state, "", nil)
	loc, _ := url.Parse(rec.Header().Get("Location"))
	if rec.Code != http.StatusTemporaryRedirect || loc == nil || loc.Host != "console.svc.plus" || loc.Path != "/panel" || loc.Query().Get("oauth_link_error") != "oauth_cancelled" {
		t.Fatalf("unexpected cancel redirect: %d %s", rec.Code, rec.Header().Get("Location"))
	}
}

func TestOAuthLinkedIdentityLogsIntoOriginalAccount(t *testing.T) {
	profiles := map[string]*auth.OAuthUserProfile{
		"google": {ID: "login-google-sub", Email: "g-alt@example.invalid", Verified: true},
		"github": {ID: "login-github-id", Email: "gh-alt@example.invalid", Verified: true},
		"apple":  {ID: "login-apple-sub", Email: "relay456@privaterelay.appleid.com", Verified: true},
	}
	f := newOAuthLinkFixture(t, profiles)
	user := seedActiveUser(t, f.st, "Login User", "login-user@example.invalid", uuid.NewString())
	token := f.session(t, user)
	for provider := range profiles {
		if loc := f.link(t, provider, token); loc.Query().Get("oauth_linked") != provider {
			t.Fatalf("%s link failed: %s", provider, loc)
		}
	}
	for provider := range profiles {
		req := startOAuthCallbackRequest(t, f.router, provider, "stub", nil, mockOAuthBrowserKey)
		rec := httptest.NewRecorder()
		f.router.ServeHTTP(rec, req)
		loc, _ := url.Parse(rec.Header().Get("Location"))
		if rec.Code != http.StatusTemporaryRedirect || loc == nil || loc.Query().Get("exchange_code") == "" {
			t.Fatalf("%s login callback: %d %s", provider, rec.Code, rec.Header().Get("Location"))
		}
		data := postOAuthExchange(t, f.router, map[string]string{"exchange_code": loc.Query().Get("exchange_code")}, mockOAuthBrowserKey, http.StatusOK)
		tok, _ := data["token"].(string)
		if tok == "" {
			t.Fatalf("%s: no session token", provider)
		}
		rec = f.get("/api/auth/session", tok, nil)
		var sess struct {
			User struct {
				UUID string `json:"uuid"`
			} `json:"user"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &sess); err != nil || sess.User.UUID != user.ID {
			t.Fatalf("%s logged into %q, want %q", provider, sess.User.UUID, user.ID)
		}
	}
}

func TestAppleIAPOneWaySubscriptionVisibility(t *testing.T) {
	f := newOAuthLinkFixture(t, nil)
	ctx := context.Background()
	h := &handler{store: f.st}
	user := seedActiveUser(t, f.st, "Sub User", "sub-user@example.invalid", uuid.NewString())
	token := f.session(t, user)
	if err := f.st.UpsertBillingPlan(ctx, &store.BillingPlan{PlanID: store.BillingPlanPlusMonthly2026, PackageName: "plus", IncludedQuotaBytes: 600, Active: true}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Millisecond)

	// A Web Stripe subscription is never an Apple IAP entitlement.
	if err := f.st.UpsertSubscription(ctx, &store.Subscription{UserID: user.ID, ExternalID: "sub_stripe_web_1", Provider: "stripe", Kind: "subscription", PlanID: store.BillingPlanPlusMonthly2026, Status: "active", Meta: map[string]any{
		"startsAt": now.Add(-time.Hour).Format(time.RFC3339), "expiresAt": now.Add(24 * time.Hour).Format(time.RFC3339),
	}}); err != nil {
		t.Fatal(err)
	}
	subs := func() []map[string]any {
		rec := f.get("/api/auth/subscriptions", token, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("subscriptions: %d %s", rec.Code, rec.Body.String())
		}
		var body struct {
			Subscriptions []map[string]any `json:"subscriptions"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		return body.Subscriptions
	}
	for _, s := range subs() {
		if s["provider"] == "apple" {
			t.Fatalf("Stripe subscription surfaced as Apple IAP: %+v", s)
		}
	}
	catalog := f.get("/api/account/apple/catalog", token, nil)
	if catalog.Code != http.StatusOK || strings.Contains(catalog.Body.String(), "sub_stripe_web_1") || strings.Contains(catalog.Body.String(), "\"active\"") {
		t.Fatalf("Apple catalog must not expose Stripe entitlement: %d %s", catalog.Code, catalog.Body.String())
	}

	// App IAP -> accounts: the synced Apple transaction is visible to the panel.
	tx := appleTransaction{
		TransactionID: "tx-link-1", OriginalTransactionID: "orig-link-1", ProductID: appleProducts[1].ProductID, Environment: "Sandbox",
		PurchaseDate: now.Add(-time.Minute).UnixMilli(), ExpiresDate: now.Add(30 * 24 * time.Hour).UnixMilli(), SignedDate: now.UnixMilli(), AppAccountToken: user.ID,
	}
	if err := h.syncAppleTransaction(ctx, user, tx); err != nil {
		t.Fatalf("sync apple: %v", err)
	}
	var apple, stripe int
	for _, s := range subs() {
		switch s["provider"] {
		case "apple":
			apple++
			if s["status"] != "active" || s["externalId"] != "apple:Sandbox:orig-link-1" {
				t.Fatalf("unexpected apple subscription: %+v", s)
			}
		case "stripe":
			stripe++
		}
	}
	if apple != 1 || stripe != 1 {
		t.Fatalf("expected one apple and one untouched stripe subscription, got apple=%d stripe=%d", apple, stripe)
	}
	stored, err := f.st.ListSubscriptionsByUser(ctx, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range stored {
		if s.Provider == "stripe" && s.Status != "active" {
			t.Fatalf("Apple sync mutated the web Stripe subscription: %+v", s)
		}
	}
}
