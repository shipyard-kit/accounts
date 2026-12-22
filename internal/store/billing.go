package store

import (
	"encoding/json"
	"errors"
	"time"
)

// BillingPlan is the data-driven plan catalog entry that maps a Stripe price
// to the entitlements billing-service rates against. Adjusting prices or
// quotas is a catalog edit, never a deploy.
type BillingPlan struct {
	PlanID              string
	StripePriceID       string
	DisplayName         string
	Kind                string // trial | subscription | service | whitelist_group | paygo_topup (retired)
	IncludedQuotaBytes  int64
	HighSpeedQuotaBytes int64
	PackageName         string
	// PriceAmount is the list price in the currency's minor unit (cents, 分).
	// Stripe remains the authority on what is actually charged; this is what
	// the storefront displays and what the ops console audits when the price
	// changes. Zero means "no list price published".
	PriceAmount      int64
	PriceCurrency    string             // ISO 4217, e.g. CNY / USD
	PriceUnit        string             // month | year | once | GB
	PriceMultipliers map[string]float64 // region/line/peak/offpeak, default 1.0
	Features         map[string]any
	TrialDays        int
	Active           bool
	SortOrder        int
	CreatedAt        time.Time
	UpdatedAt        time.Time
}

// Multiplier returns a named price multiplier with a 1.0 fallback.
func (p *BillingPlan) Multiplier(name string) float64 {
	if p == nil || p.PriceMultipliers == nil {
		return 1.0
	}
	if v, ok := p.PriceMultipliers[name]; ok && v > 0 {
		return v
	}
	return 1.0
}

// StripeWebhookEvent is the audit/dedup record for inbound Stripe events.
// Events are persisted before processing so replays are idempotent and
// failures leave an inspectable trail.
type StripeWebhookEvent struct {
	EventID     string
	EventType   string
	Payload     json.RawMessage
	Status      string // received | processed | failed
	LastError   string
	ReceivedAt  time.Time
	ProcessedAt *time.Time
}

const (
	StripeWebhookEventStatusReceived  = "received"
	StripeWebhookEventStatusProcessed = "processed"
	StripeWebhookEventStatusFailed    = "failed"
)

// Well-known catalog plan ids provisioned by the seed and control plane.
const (
	BillingPlanTrial7D                  = "TRIAL-7D"
	BillingPlanFree                     = "FREE"
	BillingPlanWhitelistFree            = "WHITELIST-FREE"
	BillingPlanTrialOnce5GB             = "TRIAL-5GB-ONCE"
	BillingPlanPlus                     = "PLUS"
	BillingPlanPlusMonthly2026          = "PLUS-MONTHLY-2026"
	BillingPlanProMonthlyV2             = "PRO-MONTHLY-V2"
	BillingPlanProYearlyV2              = "PRO-YEARLY-V2"
	BillingPlanUnlimitedBeta            = "UNLIMITED-BETA"
	BillingPlanPaused                   = "PAUSED"
	BillingPlanReview                   = "REVIEW-ACCESS"
	DefaultProHighSpeedQuotaBytes int64 = 30 * 1024 * 1024 * 1024
	DefaultOneTimeTrialQuotaBytes int64 = 5 * 1024 * 1024 * 1024
	DefaultReviewQuotaBytes       int64 = 5 * 1024 * 1024 * 1024
)

var (
	ErrBillingPlanNotFound = errors.New("billing plan not found")
	// ErrDuplicateLedgerEntry is returned when a ledger entry is inserted with
	// an id that already exists. Callers derive that id deterministically from
	// a payment reference to make crediting idempotent, so this error means
	// "already credited" rather than a failure.
	ErrDuplicateLedgerEntry = errors.New("duplicate ledger entry")
)
