package api

import (
	"context"
	"errors"
	"html"
	"io"
	"net/mail"
	"strings"
	"time"

	"account/internal/model"
	"account/internal/service"
	"account/internal/store"
	"github.com/gin-gonic/gin"
)

const (
	maxOnboardingBatchEligible          = 10000
	maxOnboardingBatchPreviewRecipients = 100
)

type emailOnboardingBatchPreviewRequest struct {
	StepIDs             []string `json:"stepIds"`
	SkipPaidSubscribers *bool    `json:"skipPaidSubscribers"`
}

type emailOnboardingBatchSendRequest struct {
	StepIDs             []string `json:"stepIds"`
	SkipPaidSubscribers *bool    `json:"skipPaidSubscribers"`
	Confirm             bool     `json:"confirm"`
	DispatchNow         *bool    `json:"dispatchNow"`
}

type onboardingBatchRecipient struct {
	UserID    string    `json:"userId"`
	Name      string    `json:"name"`
	Email     string    `json:"email"`
	CreatedAt time.Time `json:"createdAt"`
}

type onboardingBatchRenderedPreview struct {
	Subject     string `json:"subject"`
	Body        string `json:"body"`
	ActionLabel string `json:"actionLabel"`
	ActionURL   string `json:"actionUrl"`
}

type emailOnboardingBatchStepStats struct {
	StepID               string                          `json:"stepId"`
	Enabled              bool                            `json:"enabled"`
	WindowConfigured     bool                            `json:"windowConfigured"`
	WindowMatched        int                             `json:"windowMatched"`
	SkippedPaid          int                             `json:"skippedPaid"`
	SkippedAlreadyQueued int                             `json:"skippedAlreadyQueued"`
	SkippedIneligible    int                             `json:"skippedIneligible"`
	Eligible             int                             `json:"eligible"`
	Recipients           []onboardingBatchRecipient      `json:"recipients,omitempty"`
	RenderedPreview      *onboardingBatchRenderedPreview `json:"renderedPreview,omitempty"`
}

type emailOnboardingBatchSendStepStats struct {
	emailOnboardingBatchStepStats
	Enrolled int `json:"enrolled"`
}

type emailOnboardingBatchEval struct {
	steps      []model.EmailOnboardingStep
	stats      []emailOnboardingBatchStepStats
	deliveries [][]model.EmailDelivery
	total      int
}

func selectOnboardingBatchSteps(all []model.EmailOnboardingStep, requested []string) ([]model.EmailOnboardingStep, error) {
	if len(requested) == 0 {
		return all, nil
	}
	byID := make(map[string]model.EmailOnboardingStep, len(all))
	for _, s := range all {
		byID[s.ID] = s
	}
	seen := make(map[string]struct{}, len(requested))
	selected := make([]model.EmailOnboardingStep, 0, len(requested))
	for _, id := range requested {
		id = strings.TrimSpace(id)
		step, ok := byID[id]
		if !ok {
			return nil, errors.New("invalid onboarding step: " + id)
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		selected = append(selected, step)
	}
	return selected, nil
}

func (h *handler) evaluateOnboardingBatch(ctx context.Context, steps []model.EmailOnboardingStep, skipPaid bool, now time.Time, collectDeliveries bool) (emailOnboardingBatchEval, error) {
	eval := emailOnboardingBatchEval{
		steps:      steps,
		stats:      make([]emailOnboardingBatchStepStats, len(steps)),
		deliveries: make([][]model.EmailDelivery, len(steps)),
	}
	hasActiveWindow := false
	type stepWindow struct {
		active     bool
		skipPaid   bool
		category   string
		subject    string
		body       string
		label      string
		minCreated time.Time
		maxCreated time.Time
	}
	windows := make([]stepWindow, len(steps))
	for i, s := range steps {
		eval.stats[i] = emailOnboardingBatchStepStats{
			StepID:           s.ID,
			Enabled:          s.Enabled,
			WindowConfigured: s.MaxAgeHours > 0,
		}
		if !s.Enabled || s.MaxAgeHours <= 0 {
			continue
		}
		hasActiveWindow = true
		subject, body, label := mergeBilingual(s)
		windows[i] = stepWindow{
			active:     true,
			skipPaid:   skipPaid || s.SkipPaidSubscribers || s.ID == "discover_more",
			category:   onboardingCategory(s.ID),
			subject:    subject,
			body:       body,
			label:      label,
			minCreated: now.Add(-time.Duration(s.MaxAgeHours) * time.Hour),
			maxCreated: now.Add(-time.Duration(s.DelayHours) * time.Hour),
		}
	}
	if !hasActiveWindow {
		return eval, nil
	}

	type userEvalCache struct {
		freeChecked       bool
		freeMatch         bool
		suppressedChecked bool
		suppressed        bool
		blockedChecked    bool
		blocked           bool
		prefsChecked      bool
		prefs             service.EmailPreferences
	}

	var after string
	for {
		page, err := h.store.ListUsersPage(ctx, after, 200)
		if err != nil {
			return eval, err
		}
		if len(page) == 0 {
			break
		}
		for idx := range page {
			u := page[idx]
			if !u.Active || !u.EmailVerified || !strings.EqualFold(u.Role, store.RoleUser) || h.isReadOnlyAccount(&u) || u.CreatedAt.IsZero() {
				continue
			}
			var cache userEvalCache
			for i, s := range steps {
				w := windows[i]
				if !w.active {
					continue
				}
				if u.CreatedAt.Before(w.minCreated) || u.CreatedAt.After(w.maxCreated) {
					continue
				}
				eval.stats[i].WindowMatched++

				if w.skipPaid {
					if !cache.freeChecked {
						freeMatch, matchErr := h.emailAudienceMatches(ctx, &u, "free", now)
						if matchErr != nil {
							return eval, matchErr
						}
						cache.freeMatch = freeMatch
						cache.freeChecked = true
					}
					if !cache.freeMatch {
						eval.stats[i].SkippedPaid++
						continue
					}
				}

				exists, existsErr := service.OnboardingDeliveryExists(ctx, s.ID, u.ID)
				if existsErr != nil {
					return eval, existsErr
				}
				if exists {
					eval.stats[i].SkippedAlreadyQueued++
					continue
				}

				if !cache.suppressedChecked {
					suppressed, supErr := service.EmailSuppressed(ctx, u.Email)
					if supErr != nil {
						return eval, supErr
					}
					cache.suppressed = suppressed
					cache.suppressedChecked = true
				}
				if cache.suppressed {
					eval.stats[i].SkippedIneligible++
					continue
				}

				if !cache.blockedChecked {
					blocked, blkErr := h.store.IsBlacklisted(ctx, u.Email)
					if blkErr != nil {
						return eval, blkErr
					}
					cache.blocked = blocked
					cache.blockedChecked = true
				}
				if cache.blocked {
					eval.stats[i].SkippedIneligible++
					continue
				}

				if w.category != "" {
					if !cache.prefsChecked {
						prefs, prefErr := service.GetEmailPreferences(ctx, u.ID)
						if prefErr != nil {
							return eval, prefErr
						}
						cache.prefs = prefs
						cache.prefsChecked = true
					}
					if !service.EmailCategoryAllowed(cache.prefs, w.category) {
						eval.stats[i].SkippedIneligible++
						continue
					}
				}

				eval.stats[i].Eligible++
				eval.total++
				if collectDeliveries {
					audience := "all"
					if w.skipPaid {
						audience = "free"
					}
					eval.deliveries[i] = append(eval.deliveries[i], newEmailDelivery(
						u, "", s.ID, w.subject, w.body, w.label, s.ActionURL,
						w.category, "important", audience, now,
					))
				} else if len(eval.stats[i].Recipients) < maxOnboardingBatchPreviewRecipients {
					eval.stats[i].Recipients = append(eval.stats[i].Recipients, onboardingBatchRecipient{
						UserID:    u.ID,
						Name:      recipientDisplayName(&u),
						Email:     u.Email,
						CreatedAt: u.CreatedAt,
					})
				}
			}
		}
		after = page[len(page)-1].ID
	}
	return eval, nil
}

func (h *handler) previewEmailOnboardingBatch(c *gin.Context) {
	if _, ok := h.requireEmailRoot(c); !ok {
		return
	}
	var req emailOnboardingBatchPreviewRequest
	limitReferralRequestBody(c, 16*1024)
	if err := c.ShouldBindJSON(&req); err != nil && !errors.Is(err, io.EOF) {
		respondError(c, 400, "invalid_request", "invalid onboarding batch preview request")
		return
	}
	skipPaid := true
	if req.SkipPaidSubscribers != nil {
		skipPaid = *req.SkipPaidSubscribers
	}
	allSteps, err := service.ListOnboardingStepsReadOnly(c.Request.Context())
	if err != nil {
		emailCampaignError(c, err)
		return
	}
	steps, err := selectOnboardingBatchSteps(allSteps, req.StepIDs)
	if err != nil {
		respondError(c, 400, "invalid_step", err.Error())
		return
	}
	now := time.Now().UTC()
	eval, err := h.evaluateOnboardingBatch(c.Request.Context(), steps, skipPaid, now, false)
	if err != nil {
		emailCampaignError(c, err)
		return
	}
	settings, _ := service.GetEmailManagementSettings(c.Request.Context())
	for i, step := range steps {
		if !step.Enabled {
			continue
		}
		subject, body, label := mergeBilingual(step)
		sampleName := "示例用户"
		if len(eval.stats[i].Recipients) > 0 {
			sampleName = eval.stats[i].Recipients[0].Name
		}
		eval.stats[i].RenderedPreview = &onboardingBatchRenderedPreview{
			Subject:     applyEmailVariables(subject, sampleName, settings, now),
			Body:        applyEmailVariables(body, sampleName, settings, now),
			ActionLabel: applyEmailVariables(label, sampleName, settings, now),
			ActionURL:   step.ActionURL,
		}
	}
	c.JSON(200, gin.H{
		"generatedAt":   now,
		"totalEligible": eval.total,
		"steps":         eval.stats,
	})
}

func (h *handler) sendEmailOnboardingBatch(c *gin.Context) {
	if _, ok := h.requireEmailRoot(c); !ok {
		return
	}
	var req emailOnboardingBatchSendRequest
	limitReferralRequestBody(c, 16*1024)
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, 400, "invalid_request", "invalid onboarding batch send request")
		return
	}
	if !req.Confirm {
		respondError(c, 400, "confirmation_required", "confirm onboarding batch send before continuing")
		return
	}
	if !h.emailSenderConfigured {
		respondError(c, 503, "smtp_unavailable", "SMTP sender is not configured")
		return
	}
	settings, err := service.GetEmailManagementSettings(c.Request.Context())
	if err != nil {
		emailCampaignError(c, err)
		return
	}
	if _, err = service.ValidateEmailManagementSettings(settings); err != nil {
		respondError(c, 400, "settings_required", err.Error())
		return
	}
	skipPaid := true
	if req.SkipPaidSubscribers != nil {
		skipPaid = *req.SkipPaidSubscribers
	}
	dispatchNow := true
	if req.DispatchNow != nil {
		dispatchNow = *req.DispatchNow
	}
	allSteps, err := service.ListOnboardingSteps(c.Request.Context())
	if err != nil {
		emailCampaignError(c, err)
		return
	}
	steps, err := selectOnboardingBatchSteps(allSteps, req.StepIDs)
	if err != nil {
		respondError(c, 400, "invalid_step", err.Error())
		return
	}
	now := time.Now().UTC()
	eval, err := h.evaluateOnboardingBatch(c.Request.Context(), steps, skipPaid, now, true)
	if err != nil {
		emailCampaignError(c, err)
		return
	}
	if eval.total > maxOnboardingBatchEligible {
		respondError(c, 400, "batch_too_large", "eligible recipients exceed 10000; split the batch by step")
		return
	}
	stepResults := make([]emailOnboardingBatchSendStepStats, len(eval.stats))
	totalEnrolled := 0
	for i := range eval.stats {
		enrolled, insertErr := service.InsertEmailDeliveriesCount(c.Request.Context(), eval.deliveries[i])
		if insertErr != nil {
			emailCampaignError(c, insertErr)
			return
		}
		stepResults[i] = emailOnboardingBatchSendStepStats{
			emailOnboardingBatchStepStats: eval.stats[i],
			Enrolled:                      enrolled,
		}
		totalEnrolled += enrolled
	}
	dispatched := 0
	if dispatchNow {
		dispatchCtx, cancel := context.WithTimeout(c.Request.Context(), 45*time.Second)
		defer cancel()
		dispatched, err = h.dispatchEmailBatch(dispatchCtx, 10)
		if err != nil {
			emailCampaignError(c, err)
			return
		}
	}
	c.JSON(200, gin.H{
		"enrolled":   totalEnrolled,
		"dispatched": dispatched,
		"steps":      stepResults,
	})
}

type emailOnboardingTestSendRequest struct {
	Email string `json:"email"`
	Name  string `json:"name"`
}

func (h *handler) testSendEmailOnboarding(c *gin.Context) {
	if _, ok := h.requireEmailRoot(c); !ok {
		return
	}
	stepID := strings.TrimSpace(c.Param("stepId"))
	if stepID != "hello" && stepID != "first_steps" && stepID != "discover_more" {
		respondError(c, 400, "invalid_step", "invalid onboarding step")
		return
	}
	c.Request.Body = io.NopCloser(io.LimitReader(c.Request.Body, 16*1024))
	var req emailOnboardingTestSendRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, 400, "invalid_request", "invalid test-send request")
		return
	}
	rawEmail := strings.TrimSpace(req.Email)
	if rawEmail == "" || len(rawEmail) > 254 || strings.ContainsAny(rawEmail, "\r\n") {
		respondError(c, 400, "invalid_email", "valid recipient email is required")
		return
	}
	parsed, err := mail.ParseAddress(rawEmail)
	if err != nil || parsed.Address != rawEmail || !strings.Contains(parsed.Address, "@") {
		respondError(c, 400, "invalid_email", "valid recipient email is required")
		return
	}
	if !h.emailSenderConfigured {
		respondError(c, 503, "smtp_unavailable", "SMTP sender is not configured")
		return
	}
	settings, err := service.GetEmailManagementSettings(c.Request.Context())
	if err != nil {
		emailCampaignError(c, err)
		return
	}
	settings, err = service.ValidateEmailManagementSettings(settings)
	if err != nil {
		respondError(c, 400, "settings_required", err.Error())
		return
	}
	allSteps, err := service.ListOnboardingSteps(c.Request.Context())
	if err != nil {
		emailCampaignError(c, err)
		return
	}
	var step *model.EmailOnboardingStep
	for i := range allSteps {
		if allSteps[i].ID == stepID {
			step = &allSteps[i]
			break
		}
	}
	if step == nil {
		respondError(c, 404, "not_found", "onboarding step not found")
		return
	}
	recipientName := strings.TrimSpace(strings.NewReplacer("\r", " ", "\n", " ").Replace(req.Name))
	if recipientName == "" {
		if at := strings.Index(parsed.Address, "@"); at > 0 {
			recipientName = parsed.Address[:at]
		} else {
			recipientName = parsed.Address
		}
	}
	now := time.Now().UTC()
	mergedSubject, mergedBody, mergedLabel := mergeBilingual(*step)
	resolvedSubject := applyEmailVariables(mergedSubject, recipientName, settings, now)
	resolvedBody := applyEmailVariables(mergedBody, recipientName, settings, now)
	resolvedLabel := applyEmailVariables(mergedLabel, recipientName, settings, now)
	plain, htmlBody := renderAnnouncement(resolvedSubject, resolvedBody, resolvedLabel, step.ActionURL, recipientName)
	cleanSubject := "[TEST] " + strings.NewReplacer("\r", " ", "\n", " ").Replace(resolvedSubject)

	panelURL := settings.ConsoleURL + "/panel"
	identity := service.FormatEmailIdentity(settings)
	plain += "\n\n管理邮件偏好：" + panelURL + "\n" + identity
	htmlBody += "<footer><a href=\"" + html.EscapeString(panelURL) + "\">管理邮件偏好</a><p>" + html.EscapeString(identity) + "</p></footer>"

	msg := EmailMessage{
		To:        []string{parsed.Address},
		Subject:   cleanSubject,
		PlainBody: plain,
		HTMLBody:  htmlBody,
	}
	sendCtx, cancel := context.WithTimeout(c.Request.Context(), 30*time.Second)
	defer cancel()
	if err := h.emailSender.Send(sendCtx, msg); err != nil {
		respondError(c, 502, "smtp_send_failed", err.Error())
		return
	}
	c.JSON(200, gin.H{
		"sent":    true,
		"stepId":  step.ID,
		"email":   parsed.Address,
		"subject": cleanSubject,
	})
}
