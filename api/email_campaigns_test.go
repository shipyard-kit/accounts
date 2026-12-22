package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"net/textproto"
	"strings"
	"testing"
	"time"

	"account/internal/model"
	"account/internal/service"
	"account/internal/store"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

type campaignEnv struct {
	db     *gorm.DB
	st     store.Store
	h      *handler
	router *gin.Engine
	root   *store.User
	user   *store.User
	sent   []EmailMessage
}

func campaignTestEnv(t *testing.T) *campaignEnv {
	t.Helper()
	gin.SetMode(gin.TestMode)
	d := emailTestDB(t)
	st := store.NewMemoryStore()
	ctx := context.Background()
	env := &campaignEnv{db: d, st: st}
	makeUser := func(role string) *store.User {
		u := &store.User{ID: uuid.NewString(), Name: role, Email: role + "@example.com", Role: role, Level: store.LevelUser, Active: true, EmailVerified: true}
		if err := st.CreateUser(ctx, u); err != nil {
			t.Fatal(err)
		}
		if err := st.CreateSession(ctx, "test-"+role, u.ID, time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		return u
	}
	env.root = makeUser(store.RoleRoot)
	makeUser(store.RoleAdmin)
	env.user = makeUser(store.RoleUser)
	sender := EmailSenderFunc(func(_ context.Context, msg EmailMessage) error { env.sent = append(env.sent, msg); return nil })
	env.h = &handler{store: st, db: d, emailSender: sender, emailSenderConfigured: true}
	env.router = gin.New()
	RegisterRoutes(env.router, WithStore(st), WithGormDB(d), WithEmailSender(sender), WithEmailVerification(false))
	_, err := service.SaveEmailManagementSettings(ctx, service.EmailManagementSettings{CompanyName: "Example LLC", PostalAddress: "Example street", ContactEmail: "support@example.com", ConsoleURL: "https://console.example"}, env.root.ID)
	if err != nil {
		t.Fatal(err)
	}
	return env
}
func (e *campaignEnv) request(t *testing.T, method, path, role string, body any) *httptest.ResponseRecorder {
	t.Helper()
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(method, "/api/auth/admin/"+path, bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer test-"+role)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	e.router.ServeHTTP(rec, req)
	return rec
}
func (e *campaignEnv) consent(t *testing.T) {
	t.Helper()
	if _, err := service.SaveEmailPreferences(context.Background(), e.user.ID, service.EmailPreferences{ProductUpdates: true, Tutorials: true, Frequency: "important"}, "account_settings"); err != nil {
		t.Fatal(err)
	}
}
func (e *campaignEnv) queue(t *testing.T) model.EmailDelivery {
	t.Helper()
	ctx := context.Background()
	c, err := service.CreateEmailCampaign(ctx, model.EmailCampaign{Kind: "feature", Subject: "New feature", Body: "Use the new feature", Audience: "all", DeliveryMode: "important"}, e.root.ID)
	if err != nil {
		t.Fatal(err)
	}
	row := newEmailDelivery(*e.user, c.ID, "", c.Subject, c.Body, "", "", "productUpdates", "important", "all", time.Now().UTC())
	if err = service.QueueEmailCampaign(ctx, c, []model.EmailDelivery{row}); err != nil {
		t.Fatal(err)
	}
	return row
}
func TestCampaignRootPreviewQueueAndUnsubscribeBeforeSend(t *testing.T) {
	e := campaignTestEnv(t)
	ctx := context.Background()
	for _, role := range []string{store.RoleUser, store.RoleAdmin} {
		rec := e.request(t, "GET", "email-campaigns", role, nil)
		if rec.Code != 403 {
			t.Fatal("non-root campaign access", rec.Code)
		}
	}
	rec := e.request(t, "POST", "email-campaigns", store.RoleRoot, map[string]any{"kind": "app_release", "subject": "App 2.0", "body": "App update details", "audience": "all", "deliveryMode": "important"})
	if rec.Code != 201 {
		t.Fatal(rec.Code, rec.Body.String())
	}
	var campaign model.EmailCampaign
	_ = json.Unmarshal(rec.Body.Bytes(), &campaign)
	rec = e.request(t, "POST", "email-campaigns/"+campaign.ID+"/preview", store.RoleRoot, nil)
	var p struct {
		Version        uint64 `json:"version"`
		Recipients     int    `json:"recipients"`
		AudienceDigest string `json:"audienceDigest"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &p)
	if p.Recipients != 0 {
		t.Fatal("unconsented audience")
	}
	e.consent(t)
	rec = e.request(t, "POST", "email-campaigns/"+campaign.ID+"/preview", store.RoleRoot, nil)
	if rec.Code != 200 {
		t.Fatal(rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &p)
	if p.Recipients != 1 {
		t.Fatal("consented recipient missing", rec.Body.String())
	}
	path := "email-campaigns/" + campaign.ID + "/launch"
	rec = e.request(t, "POST", path, store.RoleRoot, p)
	if rec.Code != 202 {
		t.Fatal(rec.Code, rec.Body.String())
	}
	rec = e.request(t, "POST", path, store.RoleRoot, p)
	if rec.Code != 409 {
		t.Fatal("duplicate campaign queued")
	}
	if err := service.UnsubscribeEmail(ctx, e.user.ID, "unsubscribe_link"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.h.dispatchEmailBatch(ctx, 10); err != nil {
		t.Fatal(err)
	}
	if len(e.sent) != 0 {
		t.Fatal("queued mail ignored unsubscribe")
	}
	stats, _ := service.EmailDeliveryStats(ctx, campaign.ID)
	if stats["suppressed"] != 1 {
		t.Fatal("missing suppressed outcome", stats)
	}
}
func TestCampaignSendAndSafeRetry(t *testing.T) {
	e := campaignTestEnv(t)
	e.consent(t)
	ctx := context.Background()
	row := e.queue(t)
	attempt := 0
	e.h.emailSender = EmailSenderFunc(func(_ context.Context, msg EmailMessage) error {
		attempt++
		if attempt == 1 {
			return &textproto.Error{Code: 451, Msg: "temporary rejection"}
		}
		e.sent = append(e.sent, msg)
		return nil
	})
	if _, err := e.h.dispatchEmailBatch(ctx, 10); err != nil {
		t.Fatal(err)
	}
	var loaded model.EmailDelivery
	e.db.First(&loaded, "id = ?", row.ID)
	if loaded.Status != "retry" || loaded.Attempts != 1 {
		t.Fatal("temporary rejection not queued for retry", loaded.Status)
	}
	e.db.Model(&model.EmailDelivery{}).Where("id = ?", row.ID).Update("due_at", time.Now().UTC().Add(-time.Minute))
	if _, err := e.h.dispatchEmailBatch(ctx, 10); err != nil {
		t.Fatal(err)
	}
	if len(e.sent) != 1 || !strings.HasPrefix(e.sent[0].Subject, "AD:") || e.sent[0].UnsubscribeURL == "" || len(e.sent[0].To) != 1 {
		t.Fatal("missing individual marketing footer or classification")
	}
	if _, err := e.h.dispatchEmailBatch(ctx, 10); err != nil {
		t.Fatal(err)
	}
	if len(e.sent) != 1 {
		t.Fatal("sent mail duplicated")
	}
	available, err := service.EmailFrequencyAvailable(ctx, e.user.ID, "important", time.Now().UTC())
	if err != nil || available {
		t.Fatal("weekly cap ignored", err)
	}
}
func TestCampaignUnknownSMTPOutcomeRequiresExplicitRetry(t *testing.T) {
	e := campaignTestEnv(t)
	e.consent(t)
	ctx := context.Background()
	row := e.queue(t)
	e.h.emailSender = EmailSenderFunc(func(context.Context, EmailMessage) error { return errors.New("connection closed after DATA") })
	if _, err := e.h.dispatchEmailBatch(ctx, 10); err != nil {
		t.Fatal(err)
	}
	var loaded model.EmailDelivery
	e.db.First(&loaded, "id = ?", row.ID)
	if loaded.Status != "uncertain" {
		t.Fatal("unknown SMTP was retried", loaded.Status)
	}
	if err := service.RetryEmailDelivery(ctx, row.ID, false); !errors.Is(err, service.ErrEmailQueueConflict) {
		t.Fatal("unknown result retried without acknowledgment", err)
	}
	if err := service.RetryEmailDelivery(ctx, row.ID, true); err != nil {
		t.Fatal(err)
	}
	e.h.emailSender = EmailSenderFunc(func(_ context.Context, msg EmailMessage) error { e.sent = append(e.sent, msg); return nil })
	if _, err := e.h.dispatchEmailBatch(ctx, 10); err != nil {
		t.Fatal(err)
	}
	if len(e.sent) != 1 {
		t.Fatal("verified retry not processed")
	}
}
func TestRecipientLeaseSerializesCampaignsAndCrashIsUncertain(t *testing.T) {
	e := campaignTestEnv(t)
	e.consent(t)
	ctx := context.Background()
	e.queue(t)
	e.queue(t)
	now := time.Now().UTC()
	row, err := service.ClaimEmailDelivery(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = service.ClaimEmailDelivery(ctx, now); !errors.Is(err, service.ErrNoEmailDelivery) {
		t.Fatal("concurrent recipient send allowed", err)
	}
	if err = service.MarkEmailSending(ctx, row); err != nil {
		t.Fatal(err)
	}
	past := now.Add(-time.Minute)
	e.db.Model(&model.EmailDelivery{}).Where("id = ?", row.ID).Update("lease_until", past)
	e.db.Model(&model.EmailRecipientLease{}).Where("user_id = ?", row.UserID).Update("expires_at", past)
	if _, err = e.h.dispatchEmailBatch(ctx, 10); err != nil {
		t.Fatal(err)
	}
	var loaded model.EmailDelivery
	e.db.First(&loaded, "id = ?", row.ID)
	if loaded.Status != "uncertain" || len(e.sent) != 0 {
		t.Fatal("interrupted SMTP send was replayed")
	}
}
func TestWelcomeRegistrationEnrollmentAndTutorialConsent(t *testing.T) {
	e := campaignTestEnv(t)
	ctx := context.Background()
	for _, id := range []string{"hello", "first_steps", "discover_more"} {
		delay := 24
		if id == "hello" {
			delay = 0
		}
		step := model.EmailOnboardingStep{ID: id, Enabled: true, Subject: "Hello {{name}}", Body: "Account setup guide", DelayHours: delay, SkipPaidSubscribers: id == "discover_more"}
		if err := service.SaveOnboardingStep(ctx, step, e.root.ID); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest("POST", "/api/auth/register", strings.NewReader(`{"name":"new-user","email":"new@example.com","password":"LocalTestOnly123!"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	e.router.ServeHTTP(rec, req)
	if rec.Code != 201 {
		t.Fatal(rec.Code, rec.Body.String())
	}
	u, err := e.st.GetUserByEmail(ctx, "new@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if err = e.h.enrollEmailOnboarding(ctx, u); err != nil {
		t.Fatal(err)
	}
	var count int64
	e.db.Model(&model.EmailDelivery{}).Where("user_id = ?", u.ID).Count(&count)
	if count != 3 {
		t.Fatal("onboarding enrollment duplicated or missing", count)
	}
	if _, err = e.h.dispatchEmailBatch(ctx, 10); err != nil {
		t.Fatal(err)
	}
	if len(e.sent) != 1 || e.sent[0].UnsubscribeURL != "" || strings.HasPrefix(e.sent[0].Subject, "AD:") {
		t.Fatal("welcome missing or treated as promotion")
	}
	e.db.Model(&model.EmailDelivery{}).Where("user_id = ? AND step_id <> ?", u.ID, "hello").Update("due_at", time.Now().UTC().Add(-time.Minute))
	if _, err = e.h.dispatchEmailBatch(ctx, 10); err != nil {
		t.Fatal(err)
	}
	if len(e.sent) != 1 {
		t.Fatal("tutorial sent without consent")
	}
	// Existing users created before activation do not receive the welcome sequence.
	if err = e.h.enrollEmailOnboarding(ctx, e.user); err != nil {
		t.Fatal(err)
	}
	e.db.Model(&model.EmailDelivery{}).Where("user_id = ?", e.user.ID).Count(&count)
	if count != 0 {
		t.Fatal("old account backfilled into onboarding")
	}
}
func TestQueueCancellationAndBounceSuppression(t *testing.T) {
	e := campaignTestEnv(t)
	e.consent(t)
	ctx := context.Background()
	row := e.queue(t)
	if err := service.CancelEmailCampaign(ctx, row.CampaignID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.h.dispatchEmailBatch(ctx, 10); err != nil {
		t.Fatal(err)
	}
	if len(e.sent) != 0 {
		t.Fatal("cancelled campaign sent")
	}
	if err := service.RetryEmailDelivery(ctx, row.ID, true); !errors.Is(err, service.ErrEmailQueueConflict) {
		t.Fatal("cancelled campaign retried")
	}
	row = e.queue(t)
	if err := service.PutEmailSuppression(ctx, e.user.Email, "complaint", e.root.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.h.dispatchEmailBatch(ctx, 10); err != nil {
		t.Fatal(err)
	}
	var loaded model.EmailDelivery
	e.db.First(&loaded, "id = ?", row.ID)
	if loaded.Status != "suppressed" || len(e.sent) != 0 {
		t.Fatal("complaint suppression ignored")
	}
}

func TestFinalSMTPBoundaryRejectsRevokedConsent(t *testing.T) {
	e := campaignTestEnv(t)
	e.consent(t)
	ctx := context.Background()
	e.queue(t)
	row, err := service.ClaimEmailDelivery(ctx, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	p, err := service.GetEmailPreferences(ctx, e.user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err = service.UnsubscribeEmail(ctx, e.user.ID, "unsubscribe_link"); err != nil {
		t.Fatal(err)
	}
	if err = service.MarkEmailSending(ctx, row, p.Version); !errors.Is(err, service.ErrEmailQueueConflict) {
		t.Fatal("revoked consent crossed SMTP boundary", err)
	}
}

func TestResolveUnknownAcceptanceAndStopSequence(t *testing.T) {
	e := campaignTestEnv(t)
	ctx := context.Background()
	row := e.queue(t)
	e.db.Model(&model.EmailDelivery{}).Where("id = ?", row.ID).Update("status", "uncertain")
	if err := service.ConfirmEmailAcceptance(ctx, row.ID); err != nil {
		t.Fatal(err)
	}
	var loaded model.EmailDelivery
	e.db.First(&loaded, "id = ?", row.ID)
	if loaded.Status != "sent" || loaded.SentAt == nil || len(e.sent) != 0 {
		t.Fatal("acceptance resolution must not resend")
	}
	if err := service.ConfirmEmailAcceptance(ctx, row.ID); !errors.Is(err, service.ErrEmailQueueConflict) {
		t.Fatal("resolution must be conditional", err)
	}
	prior := model.EmailDelivery{ID: uuid.NewString(), DedupeKey: uuid.NewString(), UserID: e.user.ID, StepID: "hello", Status: "suppressed"}
	if err := e.db.Create(&prior).Error; err != nil {
		t.Fatal(err)
	}
	_, err := service.OnboardingPredecessorSent(ctx, model.EmailDelivery{UserID: e.user.ID, StepID: "first_steps"})
	if !errors.Is(err, service.ErrOnboardingStopped) {
		t.Fatal("stopped predecessor did not stop sequence", err)
	}
}

func TestOnboardingWindowAndBatchBackfillIdempotent(t *testing.T) {
	e := campaignTestEnv(t)
	ctx := context.Background()
	now := time.Now().UTC()

	// Configure steps: hello (0-24h), first_steps (24-72h), discover_more (72-168h, skipPaid=true)
	steps, err := service.ListOnboardingSteps(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range steps {
		s.Enabled = true
		if s.ID == "discover_more" {
			s.SkipPaidSubscribers = true
		}
		if err := service.SaveOnboardingStep(ctx, s, e.root.ID); err != nil {
			t.Fatal(err)
		}
	}

	// Create 3 users registered 30h ago (outside hello 0-24h, inside first_steps 24-72h):
	// 1. freeUser (consented to tutorials)
	// 2. paidUser (active personal subscription, consented to tutorials)
	// 3. teamUser (active team member, consented to tutorials)
	created30hAgo := now.Add(-30 * time.Hour)
	createAgedUser := func(name, email string) *store.User {
		u := &store.User{
			ID:            uuid.NewString(),
			Name:          name,
			Email:         email,
			Role:          store.RoleUser,
			Level:         store.LevelUser,
			Active:        true,
			EmailVerified: true,
			CreatedAt:     created30hAgo,
		}
		if err := e.st.CreateUser(ctx, u); err != nil {
			t.Fatal(err)
		}
		if _, err := service.SaveEmailPreferences(ctx, u.ID, service.EmailPreferences{Tutorials: true, Offers: true, Frequency: "important"}, "account_settings"); err != nil {
			t.Fatal(err)
		}
		return u
	}

	freeUser := createAgedUser("Free User", "free-30h@example.com")
	paidUser := createAgedUser("Paid User", "paid-30h@example.com")
	teamUser := createAgedUser("Team User", "team-30h@example.com")

	// Backfill ActivatedAt to after created30hAgo to test batch backfill on historical users too,
	// while also verifying auto-enrollment skips hello due to MaxAgeHours=24.
	if err := e.st.UpsertSubscription(ctx, &store.Subscription{
		ID:         uuid.NewString(),
		UserID:     paidUser.ID,
		Provider:   "stripe",
		Kind:       "subscription",
		PlanID:     "PRO-MONTHLY",
		ExternalID: "sub-paid-30h",
		Status:     "active",
		Meta:       map[string]any{"expiresAt": now.Add(24 * time.Hour).Format(time.RFC3339)},
	}); err != nil {
		t.Fatal(err)
	}
	teamUser.Groups = normalizeGroups(append(teamUser.Groups, "segment:custom"))
	if err := e.st.UpdateUser(ctx, teamUser); err != nil {
		t.Fatal(err)
	}

	// Auto-enrollment for freeUser (30h old) must NOT enroll hello (MaxAgeHours=24).
	// Even if hello's ActivatedAt is older than created30hAgo:
	e.db.Model(&model.EmailOnboardingStep{}).Where("id = ?", "hello").Update("activated_at", created30hAgo.Add(-time.Hour))
	e.db.Model(&model.EmailOnboardingStep{}).Where("id = ?", "first_steps").Update("activated_at", created30hAgo.Add(time.Hour))
	if err := e.h.enrollEmailOnboarding(ctx, freeUser); err != nil {
		t.Fatal(err)
	}
	var helloCount int64
	e.db.Model(&model.EmailDelivery{}).Where("user_id = ? AND step_id = ?", freeUser.ID, "hello").Count(&helloCount)
	if helloCount != 0 {
		t.Fatalf("expected 30h-old user not to auto-enroll in hello (0-24h), got %d", helloCount)
	}

	// Preview batch for first_steps: must be read-only (0 deliveries created, 0 emails sent).
	rec := e.request(t, "POST", "email-onboarding-batch/preview", store.RoleRoot, map[string]any{
		"stepIds": []string{"first_steps"},
	})
	if rec.Code != 200 {
		t.Fatalf("preview status=%d body=%s", rec.Code, rec.Body.String())
	}
	var prevResp struct {
		TotalEligible int `json:"totalEligible"`
		Steps         []struct {
			StepID               string `json:"stepId"`
			Enabled              bool   `json:"enabled"`
			WindowConfigured     bool   `json:"windowConfigured"`
			WindowMatched        int    `json:"windowMatched"`
			SkippedPaid          int    `json:"skippedPaid"`
			SkippedAlreadyQueued int    `json:"skippedAlreadyQueued"`
			SkippedIneligible    int    `json:"skippedIneligible"`
			Eligible             int    `json:"eligible"`
		} `json:"steps"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &prevResp); err != nil {
		t.Fatal(err)
	}
	if prevResp.TotalEligible != 1 || len(prevResp.Steps) != 1 {
		t.Fatalf("unexpected preview response: %+v", prevResp)
	}
	st0 := prevResp.Steps[0]
	if !st0.Enabled || !st0.WindowConfigured || st0.WindowMatched != 3 || st0.SkippedPaid != 2 || st0.Eligible != 1 {
		t.Fatalf("unexpected step preview stats: %+v", st0)
	}
	var deliveryCount int64
	e.db.Model(&model.EmailDelivery{}).Count(&deliveryCount)
	if deliveryCount != 0 || len(e.sent) != 0 {
		t.Fatalf("preview mutated DB or sent email: deliveries=%d sent=%d", deliveryCount, len(e.sent))
	}

	// Send without confirm=true -> 400
	rec = e.request(t, "POST", "email-onboarding-batch/send", store.RoleRoot, map[string]any{
		"stepIds": []string{"first_steps"},
		"confirm": false,
	})
	if rec.Code != 400 {
		t.Fatalf("expected 400 when confirm=false, got %d", rec.Code)
	}

	// Send with confirm=true -> enrolls freeUser only (1) and dispatches it (1).
	rec = e.request(t, "POST", "email-onboarding-batch/send", store.RoleRoot, map[string]any{
		"stepIds": []string{"first_steps"},
		"confirm": true,
	})
	if rec.Code != 200 {
		t.Fatalf("send status=%d body=%s", rec.Code, rec.Body.String())
	}
	var sendResp struct {
		Enrolled   int `json:"enrolled"`
		Dispatched int `json:"dispatched"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &sendResp); err != nil {
		t.Fatal(err)
	}
	if sendResp.Enrolled != 1 || sendResp.Dispatched != 1 || len(e.sent) != 1 || e.sent[0].To[0] != freeUser.Email {
		t.Fatalf("unexpected send response: %+v sent=%d", sendResp, len(e.sent))
	}

	// Second send is idempotent: enrolls 0, sends nothing new.
	rec = e.request(t, "POST", "email-onboarding-batch/send", store.RoleRoot, map[string]any{
		"stepIds": []string{"first_steps"},
		"confirm": true,
	})
	if rec.Code != 200 {
		t.Fatalf("second send status=%d body=%s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &sendResp); err != nil {
		t.Fatal(err)
	}
	if sendResp.Enrolled != 0 || len(e.sent) != 1 {
		t.Fatalf("second send was not idempotent: %+v sent=%d", sendResp, len(e.sent))
	}

	// Step with MaxAgeHours == 0 reports windowConfigured=false and skips users.
	loadedSteps, _ := service.ListOnboardingSteps(ctx)
	for _, s := range loadedSteps {
		if s.ID == "hello" {
			s.MaxAgeHours = 0
			if err := service.SaveOnboardingStep(ctx, s, e.root.ID); err != nil {
				t.Fatal(err)
			}
		}
	}
	rec = e.request(t, "POST", "email-onboarding-batch/preview", store.RoleRoot, map[string]any{"stepIds": []string{"hello"}})
	if rec.Code != 200 {
		t.Fatal(rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &prevResp)
	if prevResp.Steps[0].WindowConfigured || prevResp.TotalEligible != 0 {
		t.Fatalf("expected windowConfigured=false when maxAgeHours=0, got %+v", prevResp.Steps[0])
	}
}

func TestOnboardingSendTimePaidSkipAndWindowExpiry(t *testing.T) {
	e := campaignTestEnv(t)
	ctx := context.Background()
	now := time.Now().UTC()

	steps, err := service.ListOnboardingSteps(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range steps {
		s.Enabled = true
		if s.ID == "first_steps" {
			s.SkipPaidSubscribers = true
		}
		if s.ID == "discover_more" {
			s.SkipPaidSubscribers = true
		}
		if err := service.SaveOnboardingStep(ctx, s, e.root.ID); err != nil {
			t.Fatal(err)
		}
	}

	// User 1: enrolled while free in first_steps, then pays before dispatch -> suppressed (paid_subscriber_skipped)
	uPaidLater := &store.User{
		ID: uuid.NewString(), Name: "Paid Later", Email: "paid-later@example.com",
		Role: store.RoleUser, Level: store.LevelUser, Active: true, EmailVerified: true,
		CreatedAt: now.Add(-30 * time.Hour),
	}
	if err := e.st.CreateUser(ctx, uPaidLater); err != nil {
		t.Fatal(err)
	}
	if _, err := service.SaveEmailPreferences(ctx, uPaidLater.ID, service.EmailPreferences{Tutorials: true, Frequency: "important"}, "account_settings"); err != nil {
		t.Fatal(err)
	}
	// Set ActivatedAt slightly before uPaidLater.CreatedAt so enrollEmailOnboarding succeeds
	e.db.Model(&model.EmailOnboardingStep{}).Where("id = ?", "first_steps").Update("activated_at", uPaidLater.CreatedAt.Add(-time.Hour))
	if err := e.h.enrollEmailOnboarding(ctx, uPaidLater); err != nil {
		t.Fatal(err)
	}
	// Now user subscribes before SMTP send
	if err := e.st.UpsertSubscription(ctx, &store.Subscription{
		ID: uuid.NewString(), UserID: uPaidLater.ID, Provider: "stripe", Kind: "subscription",
		PlanID: "PLUS-MONTHLY", ExternalID: "sub-paid-later", Status: "active",
		Meta: map[string]any{"expiresAt": now.Add(24 * time.Hour).Format(time.RFC3339)},
	}); err != nil {
		t.Fatal(err)
	}

	// User 2: enrolled while within window, then window expires before dispatch -> cancelled (window_expired)
	uExpired := &store.User{
		ID: uuid.NewString(), Name: "Expired", Email: "expired@example.com",
		Role: store.RoleUser, Level: store.LevelUser, Active: true, EmailVerified: true,
		CreatedAt: now.Add(-200 * time.Hour),
	}
	if err := e.st.CreateUser(ctx, uExpired); err != nil {
		t.Fatal(err)
	}
	if _, err := service.SaveEmailPreferences(ctx, uExpired.ID, service.EmailPreferences{Offers: true, Frequency: "important"}, "account_settings"); err != nil {
		t.Fatal(err)
	}
	dExpired := newEmailDelivery(*uExpired, "", "discover_more", "Discover", "Body", "", "", "offers", "important", "free", now.Add(-time.Minute))
	dExpired.CreatedAt = time.Now().UTC().Add(time.Second)
	if err := service.InsertEmailDeliveries(ctx, []model.EmailDelivery{dExpired}); err != nil {
		t.Fatal(err)
	}

	if _, err := e.h.dispatchEmailBatch(ctx, 10); err != nil {
		t.Fatal(err)
	}
	if len(e.sent) != 0 {
		t.Fatalf("expected 0 sent emails, got %d", len(e.sent))
	}

	var gotPaid, gotExpired model.EmailDelivery
	e.db.First(&gotPaid, "user_id = ? AND step_id = ?", uPaidLater.ID, "first_steps")
	if gotPaid.Status != "suppressed" || gotPaid.LastError != "paid_subscriber_skipped" {
		t.Fatalf("expected suppressed/paid_subscriber_skipped, got status=%s err=%s", gotPaid.Status, gotPaid.LastError)
	}
	e.db.First(&gotExpired, "id = ?", dExpired.ID)
	if gotExpired.Status != "cancelled" || gotExpired.LastError != "window_expired" {
		t.Fatalf("expected cancelled/window_expired, got status=%s err=%s", gotExpired.Status, gotExpired.LastError)
	}
}

type blankNameStore struct {
	store.Store
	targetID string
}

func (s *blankNameStore) GetUserByID(ctx context.Context, id string) (*store.User, error) {
	u, err := s.Store.GetUserByID(ctx, id)
	if err != nil || u == nil || u.ID != s.targetID {
		return u, err
	}
	copyUser := *u
	copyUser.Name = "   "
	return &copyUser, nil
}

func TestOnboardingBilingualMergeAndVariables(t *testing.T) {
	e := campaignTestEnv(t)
	ctx := context.Background()
	now := time.Now().UTC()

	// 1. Bilingual merge format and >200-byte subject fallback
	shortStep := model.EmailOnboardingStep{
		ID:            "hello",
		Enabled:       true,
		Subject:       "你好 {{name}}",
		Body:          "中文正文\n加入 Slack：{{slack_url}}\n请查看详情",
		ActionLabel:   "打开控制台",
		ActionURL:     "https://console.example/panel",
		SubjectEn:     "Hello {{name}}",
		BodyEn:        "English body\nJoin Slack: {{slack_url}}\nSee details",
		ActionLabelEn: "Open Console",
		DelayHours:    0,
		MaxAgeHours:   24,
	}
	subj, body, label := mergeBilingual(shortStep)
	if subj != "你好 {{name}} | Hello {{name}}" {
		t.Fatalf("unexpected merged subject: %q", subj)
	}
	wantBody := "中文正文\n加入 Slack：{{slack_url}}\n请查看详情\n\n----------------------------------------\nEnglish\n\nEnglish body\nJoin Slack: {{slack_url}}\nSee details"
	if body != wantBody {
		t.Fatalf("unexpected merged body:\ngot:  %q\nwant: %q", body, wantBody)
	}
	if label != "打开控制台 / Open Console" {
		t.Fatalf("unexpected merged actionLabel: %q", label)
	}

	longSubjStep := shortStep
	longSubjStep.Subject = strings.Repeat("中", 40) // 120 bytes
	longSubjStep.SubjectEn = strings.Repeat("a", 90)
	longSubj, _, _ := mergeBilingual(longSubjStep)
	if longSubj != longSubjStep.Subject {
		t.Fatalf("expected fallback to primary subject when > 200 bytes, got %q", longSubj)
	}

	// 2. Save step and send to a user with empty Name -> fallback to email local-part,
	//    first with expired SlackInviteURL (removes lines containing {{slack_url}}),
	//    then with valid SlackInviteURL (substitutes {{slack_url}}).
	steps, _ := service.ListOnboardingSteps(ctx)
	for _, s := range steps {
		if s.ID == "hello" {
			shortStep.Version = s.Version
			if err := service.SaveOnboardingStep(ctx, shortStep, e.root.ID); err != nil {
				t.Fatal(err)
			}
		}
	}

	// Configure expired Slack URL first
	expired := now.Add(-time.Hour)
	settings, err := service.GetEmailManagementSettings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	settings.SlackInviteURL = "https://join.slack.com/t/xworkmate/shared_invite/expired"
	settings.SlackInviteExpiresAt = &expired
	if settings, err = service.SaveEmailManagementSettings(ctx, settings, e.root.ID); err != nil {
		t.Fatal(err)
	}

	uEmptyName := &store.User{
		ID: uuid.NewString(), Name: "alice-placeholder", Email: "alice.local@example.com",
		Role: store.RoleUser, Level: store.LevelUser, Active: true, EmailVerified: true,
		CreatedAt: now,
	}
	if err := e.st.CreateUser(ctx, uEmptyName); err != nil {
		t.Fatal(err)
	}
	// Simulate an account whose persisted Name is empty/whitespace at send time.
	origStore := e.h.store
	e.h.store = &blankNameStore{Store: origStore, targetID: uEmptyName.ID}
	defer func() { e.h.store = origStore }()
	e.db.Model(&model.EmailOnboardingStep{}).Where("id = ?", "hello").Update("activated_at", now.Add(-time.Minute))
	if err := e.h.enrollEmailOnboarding(ctx, uEmptyName); err != nil {
		t.Fatal(err)
	}
	if _, err := e.h.dispatchEmailBatch(ctx, 10); err != nil {
		t.Fatal(err)
	}
	if len(e.sent) != 1 {
		t.Fatalf("expected 1 email sent, got %d", len(e.sent))
	}
	sentExpired := e.sent[0]
	if !strings.Contains(sentExpired.Subject, "alice.local") {
		t.Fatalf("expected email local-part fallback in subject, got %q", sentExpired.Subject)
	}
	if strings.Contains(sentExpired.PlainBody, "{{slack_url}}") || strings.Contains(sentExpired.PlainBody, "加入 Slack") || strings.Contains(sentExpired.PlainBody, "Join Slack") {
		t.Fatalf("expected expired slack lines removed from plain body, got %q", sentExpired.PlainBody)
	}
	if strings.Contains(sentExpired.HTMLBody, "{{slack_url}}") || strings.Contains(sentExpired.HTMLBody, "加入 Slack") || strings.Contains(sentExpired.HTMLBody, "Join Slack") {
		t.Fatalf("expected expired slack lines removed from html body, got %q", sentExpired.HTMLBody)
	}
	if !strings.Contains(sentExpired.PlainBody, "打开控制台 / Open Console: https://console.example/panel") {
		t.Fatalf("expected bilingual action label in plain body, got %q", sentExpired.PlainBody)
	}

	// Now update Slack URL to active (non-expired) and test substitution
	future := now.Add(24 * time.Hour)
	settings.SlackInviteURL = "https://join.slack.com/t/xworkmate/shared_invite/active-123"
	settings.SlackInviteExpiresAt = &future
	if _, err = service.SaveEmailManagementSettings(ctx, settings, e.root.ID); err != nil {
		t.Fatal(err)
	}
	u2 := &store.User{
		ID: uuid.NewString(), Name: "Bob", Email: "bob@example.com",
		Role: store.RoleUser, Level: store.LevelUser, Active: true, EmailVerified: true,
		CreatedAt: now,
	}
	if err := e.st.CreateUser(ctx, u2); err != nil {
		t.Fatal(err)
	}
	if err := e.h.enrollEmailOnboarding(ctx, u2); err != nil {
		t.Fatal(err)
	}
	if _, err := e.h.dispatchEmailBatch(ctx, 10); err != nil {
		t.Fatal(err)
	}
	if len(e.sent) != 2 {
		t.Fatalf("expected 2nd email sent, got %d", len(e.sent))
	}
	sentActive := e.sent[1]
	if !strings.Contains(sentActive.PlainBody, "https://join.slack.com/t/xworkmate/shared_invite/active-123") {
		t.Fatalf("expected active slack url substituted in plain body, got %q", sentActive.PlainBody)
	}
	if !strings.Contains(sentActive.HTMLBody, "https://join.slack.com/t/xworkmate/shared_invite/active-123") {
		t.Fatalf("expected active slack url substituted in html body, got %q", sentActive.HTMLBody)
	}
}

func TestOnboardingFrequencyExemptionAndIndependentDiscoverMore(t *testing.T) {
	e := campaignTestEnv(t)
	ctx := context.Background()
	now := time.Now().UTC()

	steps, err := service.ListOnboardingSteps(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range steps {
		switch s.ID {
		case "hello":
			s.Enabled = true
		case "first_steps":
			// Disabled! discover_more must still send independently.
			s.Enabled = false
		case "discover_more":
			s.Enabled = true
			s.SkipPaidSubscribers = true
		}
		if err := service.SaveOnboardingStep(ctx, s, e.root.ID); err != nil {
			t.Fatal(err)
		}
	}

	u := &store.User{
		ID: uuid.NewString(), Name: "Journey User", Email: "journey@example.com",
		Role: store.RoleUser, Level: store.LevelUser, Active: true, EmailVerified: true,
		CreatedAt: now.Add(-70 * time.Hour),
	}
	if err := e.st.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	if _, err := service.SaveEmailPreferences(ctx, u.ID, service.EmailPreferences{
		ProductUpdates: true, Tutorials: true, Offers: true, Frequency: "monthly",
	}, "account_settings"); err != nil {
		t.Fatal(err)
	}

	// Record a failed/suppressed first_steps delivery AND enable first_steps again to verify
	// both tutorials and offers send within the same week (and discover_more is not blocked by suppressed first_steps).
	dFirst := newEmailDelivery(*u, "", "first_steps", "First Steps", "Tutorial body", "", "", "tutorials", "important", "all", now.Add(-time.Minute))
	dDiscover := newEmailDelivery(*u, "", "discover_more", "Discover More", "Offer body", "Upgrade", "https://xconnect.svc.plus/panel/subscription", "offers", "important", "free", now.Add(-time.Minute))
	if err := service.InsertEmailDeliveries(ctx, []model.EmailDelivery{dFirst, dDiscover}); err != nil {
		t.Fatal(err)
	}
	// Re-enable first_steps with activated_at before dFirst.CreatedAt so both send
	steps, _ = service.ListOnboardingSteps(ctx)
	for _, s := range steps {
		if s.ID == "first_steps" {
			s.Enabled = true
			if err := service.SaveOnboardingStep(ctx, s, e.root.ID); err != nil {
				t.Fatal(err)
			}
		}
	}
	e.db.Model(&model.EmailOnboardingStep{}).Where("id IN ?", []string{"first_steps", "discover_more"}).Update("activated_at", now.Add(-time.Hour))

	if _, err := e.h.dispatchEmailBatch(ctx, 10); err != nil {
		t.Fatal(err)
	}
	if len(e.sent) != 2 {
		t.Fatalf("expected both first_steps (tutorials) and discover_more (offers) to send in same week despite monthly frequency, got %d", len(e.sent))
	}
	for _, msg := range e.sent {
		if !strings.HasPrefix(msg.Subject, "AD:") || msg.UnsubscribeURL == "" {
			t.Fatalf("marketing onboarding message missing AD prefix or unsubscribe URL: %+v", msg)
		}
	}
	// Both counted toward marketing frequency stats for subsequent campaigns.
	avail, err := service.EmailFrequencyAvailable(ctx, u.ID, "monthly", now)
	if err != nil || avail {
		t.Fatalf("expected onboarding marketing emails to count toward campaign frequency cap, avail=%v err=%v", avail, err)
	}

	// Verify discover_more also sends when first_steps is disabled and suppressed
	u2 := &store.User{
		ID: uuid.NewString(), Name: "Offer Only", Email: "offer-only@example.com",
		Role: store.RoleUser, Level: store.LevelUser, Active: true, EmailVerified: true,
		CreatedAt: now.Add(-80 * time.Hour),
	}
	if err := e.st.CreateUser(ctx, u2); err != nil {
		t.Fatal(err)
	}
	if _, err := service.SaveEmailPreferences(ctx, u2.ID, service.EmailPreferences{Offers: true, Frequency: "important"}, "account_settings"); err != nil {
		t.Fatal(err)
	}
	supFirst := newEmailDelivery(*u2, "", "first_steps", "First", "Body", "", "", "tutorials", "important", "all", now.Add(-time.Minute))
	supFirst.Status = "suppressed"
	d2 := newEmailDelivery(*u2, "", "discover_more", "Discover", "Offer", "", "", "offers", "important", "free", now.Add(-time.Minute))
	if err := service.InsertEmailDeliveries(ctx, []model.EmailDelivery{supFirst, d2}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.h.dispatchEmailBatch(ctx, 10); err != nil {
		t.Fatal(err)
	}
	if len(e.sent) != 3 || e.sent[2].To[0] != u2.Email {
		t.Fatalf("expected discover_more to send independently of suppressed first_steps, sent=%d", len(e.sent))
	}
}

func TestOnboardingAndManagementValidationErrors(t *testing.T) {
	e := campaignTestEnv(t)
	ctx := context.Background()

	steps, err := service.ListOnboardingSteps(ctx)
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]model.EmailOnboardingStep{}
	for _, s := range steps {
		byID[s.ID] = s
	}

	// 1. maxAgeHours <= delayHours
	badWindow := byID["first_steps"]
	badWindow.MaxAgeHours = 24
	rec := e.request(t, "PUT", "email-onboarding/first_steps", store.RoleRoot, badWindow)
	if rec.Code != 400 {
		t.Fatalf("expected 400 for maxAgeHours <= delayHours, got %d (%s)", rec.Code, rec.Body.String())
	}

	// 2. discover_more with skipPaidSubscribers=false
	badDiscover := byID["discover_more"]
	badDiscover.SkipPaidSubscribers = false
	rec = e.request(t, "PUT", "email-onboarding/discover_more", store.RoleRoot, badDiscover)
	if rec.Code != 400 {
		t.Fatalf("expected 400 for discover_more skipPaidSubscribers=false, got %d (%s)", rec.Code, rec.Body.String())
	}

	// 3. Unmatched subjectEn / bodyEn
	badBilingual := byID["hello"]
	badBilingual.SubjectEn = "Only English subject"
	badBilingual.BodyEn = ""
	rec = e.request(t, "PUT", "email-onboarding/hello", store.RoleRoot, badBilingual)
	if rec.Code != 400 {
		t.Fatalf("expected 400 for unmatched subjectEn/bodyEn, got %d (%s)", rec.Code, rec.Body.String())
	}

	// 4. actionLabelEn without actionUrl
	badActionEn := byID["hello"]
	badActionEn.ActionLabel = ""
	badActionEn.ActionURL = ""
	badActionEn.ActionLabelEn = "Open"
	rec = e.request(t, "PUT", "email-onboarding/hello", store.RoleRoot, badActionEn)
	if rec.Code != 400 {
		t.Fatalf("expected 400 for actionLabelEn without actionUrl, got %d (%s)", rec.Code, rec.Body.String())
	}

	// 5. Invalid slackInviteUrl cases and valid optional slackInviteUrl
	settings, err := service.GetEmailManagementSettings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, badSlack := range []string{
		"http://join.slack.com/t/abc",
		"https://evil.example.com/t/abc",
		"https://slack.com/t/abc",
		"https://user:pass@join.slack.com/t/abc",
		"https://join.slack.com/t/abc\nfoo",
	} {
		invalid := settings
		invalid.SlackInviteURL = badSlack
		rec = e.request(t, "PUT", "email-management", store.RoleRoot, invalid)
		if rec.Code != 400 {
			t.Fatalf("expected 400 for invalid slackInviteUrl %q, got %d (%s)", badSlack, rec.Code, rec.Body.String())
		}
	}

	// Valid slackInviteUrl + RFC3339 slackInviteExpiresAt
	exp := time.Now().UTC().Add(48 * time.Hour).Truncate(time.Second)
	valid := settings
	valid.SlackInviteURL = "https://workspace.slack.com/join/shared_invite/zt-123"
	valid.SlackInviteExpiresAt = &exp
	rec = e.request(t, "PUT", "email-management", store.RoleRoot, valid)
	if rec.Code != 200 {
		t.Fatalf("expected 200 for valid slackInviteUrl, got %d (%s)", rec.Code, rec.Body.String())
	}
	var savedSettings service.EmailManagementSettings
	if err := json.Unmarshal(rec.Body.Bytes(), &savedSettings); err != nil {
		t.Fatal(err)
	}
	if savedSettings.SlackInviteURL != valid.SlackInviteURL || savedSettings.SlackInviteExpiresAt == nil {
		t.Fatalf("unexpected saved settings: %+v", savedSettings)
	}
}

func TestEmailOnboardingBatchPreviewDetails(t *testing.T) {
	e := campaignTestEnv(t)
	ctx := context.Background()
	now := time.Now().UTC()

	// Configure onboarding steps: enable "hello" with {{name}} and {{slack_url}}, disable "first_steps".
	steps, err := service.ListOnboardingSteps(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range steps {
		switch s.ID {
		case "hello":
			s.Enabled = true
			s.DelayHours = 0
			s.MaxAgeHours = 24
			s.Subject = "欢迎 {{name}}"
			s.Body = "你好 {{name}}，\n加入 Slack：{{slack_url}}\n祝好"
			s.ActionLabel = "开始使用 {{name}}"
			s.ActionURL = "https://example.com/start"
			s.SubjectEn = "Welcome {{name}}"
			s.BodyEn = "Hi {{name}},\nJoin Slack: {{slack_url}}\nCheers"
			s.ActionLabelEn = "Get Started {{name}}"
		case "first_steps":
			s.Enabled = false
		default:
			s.Enabled = false
		}
		if err := service.SaveOnboardingStep(ctx, s, e.root.ID); err != nil {
			t.Fatal(err)
		}
	}

	// Create 105 eligible users within the 0-24h window to verify the 100-recipient cap.
	created2hAgo := now.Add(-2 * time.Hour)
	for i := 0; i < 105; i++ {
		u := &store.User{
			ID:            uuid.NewString(),
			Name:          fmt.Sprintf("Batch User %03d", i),
			Email:         fmt.Sprintf("batch-%03d@example.com", i),
			Role:          store.RoleUser,
			Level:         store.LevelUser,
			Active:        true,
			EmailVerified: true,
			CreatedAt:     created2hAgo,
		}
		if err := e.st.CreateUser(ctx, u); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Valid, unexpired SlackInviteURL -> {{name}} and {{slack_url}} substituted.
	exp := now.Add(48 * time.Hour).Truncate(time.Second)
	settings, err := service.GetEmailManagementSettings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	settings.SlackInviteURL = "https://workspace.slack.com/join/shared_invite/zt-preview"
	settings.SlackInviteExpiresAt = &exp
	rec := e.request(t, "PUT", "email-management", store.RoleRoot, settings)
	if rec.Code != 200 {
		t.Fatalf("expected 200 saving email-management, got %d (%s)", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &settings); err != nil {
		t.Fatal(err)
	}

	rec = e.request(t, "POST", "email-onboarding-batch/preview", store.RoleRoot, map[string]any{
		"stepIds": []string{"hello", "first_steps"},
	})
	if rec.Code != 200 {
		t.Fatalf("expected 200 on preview, got %d (%s)", rec.Code, rec.Body.String())
	}

	var resp struct {
		TotalEligible int                             `json:"totalEligible"`
		Steps         []emailOnboardingBatchStepStats `json:"steps"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Steps) != 2 {
		t.Fatalf("expected 2 steps, got %d", len(resp.Steps))
	}

	helloStep := resp.Steps[0]
	if helloStep.Eligible < 105 {
		t.Fatalf("expected >= 105 eligible, got %d", helloStep.Eligible)
	}
	if len(helloStep.Recipients) != 100 {
		t.Fatalf("expected recipients capped at 100, got %d", len(helloStep.Recipients))
	}
	first := helloStep.Recipients[0]
	if first.UserID == "" || first.Name == "" || first.Email == "" || first.CreatedAt.IsZero() {
		t.Fatalf("recipient missing required fields: %+v", first)
	}
	if helloStep.RenderedPreview == nil {
		t.Fatal("expected renderedPreview for enabled step")
	}
	if !strings.Contains(helloStep.RenderedPreview.Subject, first.Name) {
		t.Fatalf("expected subject to contain %q, got %q", first.Name, helloStep.RenderedPreview.Subject)
	}
	if !strings.Contains(helloStep.RenderedPreview.Body, settings.SlackInviteURL) {
		t.Fatalf("expected body to contain slack URL %q, got %q", settings.SlackInviteURL, helloStep.RenderedPreview.Body)
	}
	if !strings.Contains(helloStep.RenderedPreview.ActionLabel, first.Name) {
		t.Fatalf("expected actionLabel to contain %q, got %q", first.Name, helloStep.RenderedPreview.ActionLabel)
	}
	if helloStep.RenderedPreview.ActionURL != "https://example.com/start" {
		t.Fatalf("unexpected actionUrl: %q", helloStep.RenderedPreview.ActionURL)
	}

	// Disabled step must not have renderedPreview.
	if resp.Steps[1].RenderedPreview != nil {
		t.Fatalf("expected nil renderedPreview for disabled step, got %+v", resp.Steps[1].RenderedPreview)
	}

	// 2. Expired SlackInviteURL -> {{slack_url}} line removed.
	expired := now.Add(-2 * time.Hour).Truncate(time.Second)
	settings.SlackInviteExpiresAt = &expired
	rec = e.request(t, "PUT", "email-management", store.RoleRoot, settings)
	if rec.Code != 200 {
		t.Fatalf("expected 200 saving expired slack settings, got %d (%s)", rec.Code, rec.Body.String())
	}

	rec = e.request(t, "POST", "email-onboarding-batch/preview", store.RoleRoot, map[string]any{
		"stepIds": []string{"hello"},
	})
	if rec.Code != 200 {
		t.Fatalf("expected 200 on preview with expired slack, got %d (%s)", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Steps[0].RenderedPreview == nil {
		t.Fatal("expected renderedPreview for enabled step")
	}
	if strings.Contains(resp.Steps[0].RenderedPreview.Body, "{{slack_url}}") || strings.Contains(resp.Steps[0].RenderedPreview.Body, "Slack") {
		t.Fatalf("expected {{slack_url}} line removed when expired, got %q", resp.Steps[0].RenderedPreview.Body)
	}

	// Verify preview remained strictly read-only.
	var deliveryCount int64
	if err := e.db.Model(&model.EmailDelivery{}).Count(&deliveryCount).Error; err != nil {
		t.Fatal(err)
	}
	if deliveryCount != 0 || len(e.sent) != 0 {
		t.Fatalf("expected preview to be read-only, got %d deliveries and %d sent", deliveryCount, len(e.sent))
	}
}

func TestDefaultOnboardingPresetsAndHandler(t *testing.T) {
	e := campaignTestEnv(t)

	presets := service.DefaultOnboardingSteps(time.Now().UTC())
	if len(presets) != 3 {
		t.Fatalf("expected 3 onboarding presets, got %d", len(presets))
	}
	for _, preset := range presets {
		if err := service.ValidateOnboardingStep(preset); err != nil {
			t.Fatalf("preset %q failed ValidateOnboardingStep: %v", preset.ID, err)
		}
		if strings.TrimSpace(preset.SubjectEn) == "" || strings.TrimSpace(preset.BodyEn) == "" || strings.TrimSpace(preset.ActionLabelEn) == "" {
			t.Fatalf("preset %q missing English fields: %+v", preset.ID, preset)
		}
		if preset.MaxAgeHours <= preset.DelayHours {
			t.Fatalf("preset %q invalid window %d..%d", preset.ID, preset.DelayHours, preset.MaxAgeHours)
		}
	}

	rec := e.request(t, "GET", "email-onboarding", store.RoleRoot, nil)
	if rec.Code != 200 {
		t.Fatalf("expected 200 from GET email-onboarding, got %d (%s)", rec.Code, rec.Body.String())
	}
	var payload struct {
		Steps   []model.EmailOnboardingStep `json:"steps"`
		Presets []model.EmailOnboardingStep `json:"presets"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if len(payload.Steps) != 3 || len(payload.Presets) != 3 {
		t.Fatalf("expected 3 steps and 3 presets, got %d steps, %d presets", len(payload.Steps), len(payload.Presets))
	}
	if payload.Presets[0].ID != "hello" || payload.Presets[0].MaxAgeHours != 24 || payload.Presets[0].SkipPaidSubscribers {
		t.Fatalf("unexpected hello preset: %+v", payload.Presets[0])
	}
	if payload.Presets[1].ID != "first_steps" || payload.Presets[1].MaxAgeHours != 72 || !payload.Presets[1].SkipPaidSubscribers {
		t.Fatalf("unexpected first_steps preset: %+v", payload.Presets[1])
	}
	if payload.Presets[2].ID != "discover_more" || payload.Presets[2].MaxAgeHours != 168 || !payload.Presets[2].SkipPaidSubscribers || payload.Presets[2].ActionURL != "https://xconnect.svc.plus/panel/subscription" {
		t.Fatalf("unexpected discover_more preset: %+v", payload.Presets[2])
	}
}

func TestOnboardingTestSend(t *testing.T) {
	e := campaignTestEnv(t)
	ctx := context.Background()

	// Invalid email returns 400.
	rec := e.request(t, "POST", "email-onboarding/hello/test-send", store.RoleRoot, map[string]any{
		"email": "not-an-email",
	})
	if rec.Code != 400 {
		t.Fatalf("expected 400 for invalid email, got %d (%s)", rec.Code, rec.Body.String())
	}

	// Non-root role rejected.
	rec = e.request(t, "POST", "email-onboarding/hello/test-send", store.RoleAdmin, map[string]any{
		"email": "156405189@qq.com",
	})
	if rec.Code != 403 {
		t.Fatalf("expected 403 for non-root, got %d (%s)", rec.Code, rec.Body.String())
	}

	// Update sender settings with Slack URL.
	settings, err := service.GetEmailManagementSettings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	exp := time.Now().UTC().Add(24 * time.Hour).Truncate(time.Second)
	settings.SlackInviteURL = "https://join.slack.com/share/test-invite"
	settings.SlackInviteExpiresAt = &exp
	if _, err := service.SaveEmailManagementSettings(ctx, settings, e.root.ID); err != nil {
		t.Fatal(err)
	}

	// Valid request sends 1 bilingual [TEST] email without enqueueing email_deliveries.
	rec = e.request(t, "POST", "email-onboarding/hello/test-send", store.RoleRoot, map[string]any{
		"email": "156405189@qq.com",
	})
	if rec.Code != 200 {
		t.Fatalf("expected 200 from test-send, got %d (%s)", rec.Code, rec.Body.String())
	}
	if len(e.sent) != 1 {
		t.Fatalf("expected 1 sent test email, got %d", len(e.sent))
	}
	msg := e.sent[0]
	if len(msg.To) != 1 || msg.To[0] != "156405189@qq.com" {
		t.Fatalf("unexpected recipient: %+v", msg.To)
	}
	if !strings.HasPrefix(msg.Subject, "[TEST] ") {
		t.Fatalf("expected [TEST] subject prefix, got %q", msg.Subject)
	}
	if !strings.Contains(msg.PlainBody, "156405189") || !strings.Contains(msg.PlainBody, "https://join.slack.com/share/test-invite") {
		t.Fatalf("expected resolved name and slack_url in plain body, got %q", msg.PlainBody)
	}
	var deliveryCount int64
	if err := e.db.Model(&model.EmailDelivery{}).Count(&deliveryCount).Error; err != nil {
		t.Fatal(err)
	}
	if deliveryCount != 0 {
		t.Fatalf("expected 0 enqueued deliveries after test-send, got %d", deliveryCount)
	}
}
