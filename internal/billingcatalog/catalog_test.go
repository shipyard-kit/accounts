package billingcatalog

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The plan catalog is described in two places that must not drift:
//
//   - scripts/billing-plans.json  -- the rows seeded into billing_plans, which
//     is what /prices and the user centre read to decide what is purchasable
//     and at what price.
//   - scripts/stripe-catalog.yaml -- the Stripe Products and Prices, which is
//     what the customer is actually charged.
//
// A mismatch between them is the worst kind of billing bug: the storefront
// quotes one number and Stripe charges another, and nothing fails until a
// customer notices. Stripe prices are immutable once created, so the amount
// cannot simply be corrected afterwards either.

type manifestPlan struct {
	PlanID              string             `json:"planId"`
	DisplayName         string             `json:"displayName"`
	Kind                string             `json:"kind"`
	IncludedQuotaBytes  int64              `json:"includedQuotaBytes"`
	HighSpeedQuotaBytes int64              `json:"highSpeedQuotaBytes"`
	PackageName         string             `json:"packageName"`
	PriceAmount         int64              `json:"priceAmount"`
	PriceCurrency       string             `json:"priceCurrency"`
	PriceUnit           string             `json:"priceUnit"`
	PriceMultipliers    map[string]float64 `json:"priceMultipliers"`
	Features            map[string]any     `json:"features"`
	TrialDays           int                `json:"trialDays"`
	Active              bool               `json:"active"`
	SortOrder           int                `json:"sortOrder"`
}

type stripeCatalog struct {
	Products []struct {
		Key    string `yaml:"key"`
		Prices []struct {
			Key               string `yaml:"key"`
			PlanID            string `yaml:"plan_id"`
			UnitAmount        int64  `yaml:"unit_amount"`
			Currency          string `yaml:"currency"`
			RecurringInterval string `yaml:"recurring_interval"`
		} `yaml:"prices"`
	} `yaml:"products"`
}

func scriptsPath(t *testing.T, name string) string {
	t.Helper()
	return filepath.Join("..", "..", "scripts", name)
}

func loadManifest(t *testing.T) []manifestPlan {
	t.Helper()
	raw, err := os.ReadFile(scriptsPath(t, "billing-plans.json"))
	if err != nil {
		t.Fatalf("read plan manifest: %v", err)
	}
	var manifest struct {
		Plans []manifestPlan `json:"plans"`
	}
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatalf("parse plan manifest: %v", err)
	}
	return manifest.Plans
}

func loadStripeCatalog(t *testing.T) stripeCatalog {
	t.Helper()
	raw, err := os.ReadFile(scriptsPath(t, "stripe-catalog.yaml"))
	if err != nil {
		t.Fatalf("read stripe catalog: %v", err)
	}
	var catalog stripeCatalog
	if err := yaml.Unmarshal(raw, &catalog); err != nil {
		t.Fatalf("parse stripe catalog: %v", err)
	}
	return catalog
}

func TestManifestQuotesWhatStripeCharges(t *testing.T) {
	plans := make(map[string]manifestPlan)
	for _, plan := range loadManifest(t) {
		plans[plan.PlanID] = plan
	}

	// A recurring price bills per interval; a one-off top-up bills once.
	unitFor := map[string]string{"month": "month", "year": "year", "": "once"}

	for _, product := range loadStripeCatalog(t).Products {
		for _, price := range product.Prices {
			plan, ok := plans[price.PlanID]
			if !ok {
				t.Errorf("stripe price %q sells plan %q, which the manifest does not define",
					price.Key, price.PlanID)
				continue
			}
			if plan.PriceAmount != price.UnitAmount {
				t.Errorf("plan %s: manifest quotes %d, Stripe charges %d",
					plan.PlanID, plan.PriceAmount, price.UnitAmount)
			}
			if got, want := strings.ToUpper(plan.PriceCurrency), strings.ToUpper(price.Currency); got != want {
				t.Errorf("plan %s: manifest currency %q, Stripe currency %q",
					plan.PlanID, got, price.Currency)
			}
			if want := unitFor[price.RecurringInterval]; plan.PriceUnit != want {
				t.Errorf("plan %s: manifest unit %q, expected %q from Stripe interval %q",
					plan.PlanID, plan.PriceUnit, want, price.RecurringInterval)
			}
		}
	}
}

func TestSellablePlansArePublishable(t *testing.T) {
	sellable := []string{
		"PLUS",
		"PLUS-MONTHLY-2026",
		"PRO-MONTHLY-V2",
		"CUSTOM-AI-CONSULT-2026",
	}

	plans := make(map[string]manifestPlan)
	for _, plan := range loadManifest(t) {
		plans[plan.PlanID] = plan
	}

	for _, planID := range sellable {
		plan, ok := plans[planID]
		if !ok {
			t.Errorf("manifest is missing sellable plan %s", planID)
			continue
		}
		if !plan.Active {
			t.Errorf("plan %s is on the storefront but not active", planID)
		}
		if plan.PriceAmount <= 0 {
			t.Errorf("plan %s has no published price", planID)
		}
		if plan.PriceCurrency == "" {
			t.Errorf("plan %s has an amount but no currency, which accounts rejects", planID)
		}
	}
}

func TestV3CommercialCatalogMatchesApprovedOffers(t *testing.T) {
	plans := make(map[string]manifestPlan)
	for _, plan := range loadManifest(t) {
		plans[plan.PlanID] = plan
	}
	for planID, want := range map[string]struct {
		amount, quota int64
		unit          string
	}{
		"PLUS":                   {2000, 30 * 1024 * 1024 * 1024, "month"},
		"PLUS-MONTHLY-2026":      {3900, 60 * 1024 * 1024 * 1024, "month"},
		"PRO-MONTHLY-V2":         {5900, 60 * 1024 * 1024 * 1024, "month"},
		"CUSTOM-AI-CONSULT-2026": {10000, 0, "once"},
	} {
		plan := plans[planID]
		if !plan.Active || plan.PriceAmount != want.amount || plan.PriceCurrency != "CNY" || plan.PriceUnit != want.unit || plan.IncludedQuotaBytes != want.quota {
			t.Errorf("%s does not match approved offer: %+v", planID, plan)
		}
	}
}

func TestKindsAreAcceptedByTheUpsertEndpoint(t *testing.T) {
	allowed := map[string]bool{"subscription": true, "service": true, "whitelist_group": true}
	allowedFamilies := map[string]bool{"whitelist": true, "plus": true, "pro": true, "custom": true}

	for _, plan := range loadManifest(t) {
		if !allowed[plan.Kind] {
			t.Errorf("plan %s has kind %q, which the upsert endpoint rejects", plan.PlanID, plan.Kind)
		}
		if !allowedFamilies[plan.PackageName] {
			t.Errorf("plan %s has packageName %q, expected whitelist/plus/pro/custom", plan.PlanID, plan.PackageName)
		}
		if plan.TrialDays != 0 {
			t.Errorf("plan %s has trialDays=%d, expected 0 (no trials)", plan.PlanID, plan.TrialDays)
		}
	}
}

func TestWhitelistGroupReplacesPublicFreeTier(t *testing.T) {
	const fiveGiB = int64(5 * 1024 * 1024 * 1024)

	var found bool
	for _, plan := range loadManifest(t) {
		if plan.PlanID == "FREE" || strings.EqualFold(plan.PackageName, "free") {
			t.Fatalf("public FREE plan must be retired, found %+v", plan)
		}
		if plan.PlanID != "WHITELIST-FREE" {
			continue
		}
		found = true
		if plan.IncludedQuotaBytes != fiveGiB || plan.HighSpeedQuotaBytes != 0 {
			t.Errorf("WHITELIST-FREE grants %d/%d bytes, expected %d/0", plan.IncludedQuotaBytes, plan.HighSpeedQuotaBytes, fiveGiB)
		}
		internalOnly, _ := plan.Features["internal_only"].(bool)
		if !internalOnly || plan.Kind != "whitelist_group" {
			t.Errorf("WHITELIST-FREE must be internal_only whitelist_group: %+v", plan)
		}
	}
	if !found {
		t.Fatal("manifest missing configurable WHITELIST-FREE group")
	}
}

func TestQuotaCatalogDefinesThreeCommercialAndWhitelistFamilies(t *testing.T) {
	const (
		fiveGiB   = int64(5 * 1024 * 1024 * 1024)
		thirtyGiB = int64(30 * 1024 * 1024 * 1024)
		sixtyGiB  = int64(60 * 1024 * 1024 * 1024)
	)
	plans := make(map[string]manifestPlan)
	for _, plan := range loadManifest(t) {
		plans[plan.PlanID] = plan
	}

	whitelist := plans["WHITELIST-FREE"]
	if whitelist.IncludedQuotaBytes != fiveGiB || whitelist.HighSpeedQuotaBytes != 0 || whitelist.PackageName != "whitelist" {
		t.Fatalf("WHITELIST-FREE must expose 5GiB VPS / 0 high-speed: %+v", whitelist)
	}
	plus30 := plans["PLUS"]
	if plus30.IncludedQuotaBytes != thirtyGiB || plus30.HighSpeedQuotaBytes != 0 || plus30.PackageName != "plus" || plus30.PriceAmount != 2000 {
		t.Fatalf("PLUS must expose 30GiB VPS / 0 high-speed at 2000 minor CNY: %+v", plus30)
	}
	plus60 := plans["PLUS-MONTHLY-2026"]
	if plus60.IncludedQuotaBytes != sixtyGiB || plus60.HighSpeedQuotaBytes != 0 || plus60.PackageName != "plus" || plus60.PriceAmount != 3900 {
		t.Fatalf("PLUS-MONTHLY-2026 must expose 60GiB VPS / 0 high-speed at 3900 minor CNY: %+v", plus60)
	}
	proMonthly := plans["PRO-MONTHLY-V2"]
	if proMonthly.IncludedQuotaBytes != sixtyGiB || proMonthly.HighSpeedQuotaBytes != thirtyGiB || proMonthly.PackageName != "pro" || proMonthly.PriceAmount != 5900 {
		t.Fatalf("PRO-MONTHLY-V2 must expose 60GiB VPS and 30GiB high-speed at 5900 minor CNY: %+v", proMonthly)
	}
	customConsult := plans["CUSTOM-AI-CONSULT-2026"]
	if customConsult.PackageName != "custom" || customConsult.PriceAmount != 10000 {
		t.Fatalf("CUSTOM-AI-CONSULT-2026 must be 100 CNY/once in custom package: %+v", customConsult)
	}
}

func TestQuotaMigrationIsAdditiveAndIdempotent(t *testing.T) {
	path := filepath.Join("..", "..", "sql", "migrations", "2026092701_quota_plan_groups.up.sql")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read quota migration: %v", err)
	}
	var executableLines []string
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "--") {
			executableLines = append(executableLines, trimmed)
		}
	}
	sql := strings.ToUpper(strings.Join(executableLines, "\n"))
	for _, forbidden := range []string{
		"DROP ", "TRUNCATE ", "DELETE FROM ", "UPDATE PUBLIC.USERS", "UPDATE PUBLIC.SUBSCRIPTIONS",
		"INSERT INTO PUBLIC.USERS", "PUBLIC.PAYMENTS", "PUBLIC.USAGE", "ACCOUNT_BILLING_PROFILES", "ACCOUNT_QUOTA_STATES", "BILLING_LEDGER",
		"STRIPE_PRICE_ID",
	} {
		if strings.Contains(sql, forbidden) {
			t.Fatalf("quota migration must not contain destructive operation %q", forbidden)
		}
	}
	if !strings.Contains(sql, "BEGIN;") || !strings.Contains(sql, "COMMIT;") {
		t.Fatal("quota migration must execute as one explicit transaction")
	}
	if !strings.Contains(sql, "ON CONFLICT (PLAN_ID) DO UPDATE") {
		t.Fatal("quota migration must be idempotent on billing_plans.plan_id")
	}
}

func TestLocalPlanIDIsPrimaryKeyAndStripePriceIsOnlyUniqueAdapterField(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "sql", "schema.sql"))
	if err != nil {
		t.Fatalf("read schema: %v", err)
	}
	schema := strings.ToUpper(string(raw))
	if !strings.Contains(schema, "PLAN_ID TEXT PRIMARY KEY") {
		t.Fatal("billing_plans.plan_id must remain the internal business primary key")
	}
	if !strings.Contains(schema, "STRIPE_PRICE_ID TEXT UNIQUE") {
		t.Fatal("stripe_price_id may map an external Price uniquely but must not replace plan_id")
	}
	if strings.Contains(schema, "STRIPE_PRICE_ID TEXT PRIMARY KEY") {
		t.Fatal("stripe_price_id is an external adapter reference, never a business primary key")
	}
}

func TestDualBucketMigrationIsAdditiveExpandOnlyAndIdempotent(t *testing.T) {
	path := filepath.Join("..", "..", "sql", "migrations", "2026112101_dual_bucket_high_speed_quota.up.sql")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read dual bucket migration: %v", err)
	}
	var executableLines []string
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "--") {
			executableLines = append(executableLines, trimmed)
		}
	}
	sql := strings.ToUpper(strings.Join(executableLines, "\n"))
	for _, forbidden := range []string{
		"DROP ", "TRUNCATE ", "DELETE FROM ", "REMAINING_INCLUDED_QUOTA", "DROP CONSTRAINT", "ADD PRIMARY KEY",
	} {
		if strings.Contains(sql, forbidden) {
			t.Fatalf("dual bucket migration must not contain destructive or VPS-mutating operation %q", forbidden)
		}
	}
	if !strings.Contains(sql, "BEGIN;") || !strings.Contains(sql, "COMMIT;") {
		t.Fatal("dual bucket migration must execute as one explicit transaction")
	}
	for _, required := range []string{
		"ALTER TABLE PUBLIC.BILLING_PLANS",
		"ADD COLUMN IF NOT EXISTS HIGH_SPEED_QUOTA_BYTES BIGINT NOT NULL DEFAULT 0",
		"ALTER TABLE PUBLIC.ACCOUNT_BILLING_PROFILES",
		"ALTER TABLE PUBLIC.ACCOUNT_QUOTA_STATES",
		"ADD COLUMN IF NOT EXISTS REMAINING_HIGH_SPEED_QUOTA BIGINT NOT NULL DEFAULT 0",
		"ALTER TABLE PUBLIC.TRAFFIC_MINUTE_BUCKETS",
		"ADD COLUMN IF NOT EXISTS ROUTING_POOL TEXT NOT NULL DEFAULT ''",
		"32212254720",
		"9223372036854775807",
	} {
		if !strings.Contains(sql, required) {
			t.Fatalf("dual bucket migration missing required statement %q", required)
		}
	}
}
