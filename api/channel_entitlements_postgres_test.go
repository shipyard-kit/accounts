//go:build integration

package api

import (
	"context"
	"testing"

	"account/internal/store"
)

func TestPaidChannelsPostgres(t *testing.T) {
	db, dsn := appleTestCluster(t)
	// Additional reads needed for verified Stripe periods and refund checks.
	if _, err := db.Exec(`GRANT SELECT ON finance_invoices,finance_payments,finance_refunds,referral_verified_invoices,referral_payment_risks,subscription_extension_ledger,subscription_lifecycle_states,finance_operations TO iap_writer`); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	st, closeDB, err := store.New(ctx, store.Config{Driver: "postgres", DSN: dsn, MaxOpenConns: 1, MaxIdleConns: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer closeDB(ctx)
	testPaidChannels(t, st)
}
