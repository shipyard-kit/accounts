package api

import (
	"context"
	"testing"
	"time"

	"account/internal/store"
	"github.com/google/uuid"
)

func TestPaidChannelSelection(t *testing.T) {
	testPaidChannels(t, store.NewMemoryStore())
}

func testPaidChannels(t *testing.T, st store.Store) {
	for _, first := range []string{"web", "apple"} {
		for _, high := range []string{"web", "apple"} {
			for _, ending := range []string{"expiry", "apple-refund", "stripe-refund", "exhausted", "renewal"} {
				t.Run(first+"-first/"+high+"-higher/"+ending, func(t *testing.T) {
					ctx := context.Background()
					key := uuid.NewString()[:8]
					h := &handler{store: st}
					u := seedActiveUser(t, st, "Dual"+key, key+"@example.invalid", uuid.NewString())
					must := func(err error) {
						t.Helper()
						if err != nil {
							t.Fatal(err)
						}
					}
					low := &store.BillingPlan{PlanID: appleProducts[0].PlanID, PackageName: "plus", IncludedQuotaBytes: 100, HighSpeedQuotaBytes: 30, Active: true}
					pro := &store.BillingPlan{PlanID: appleProducts[2].PlanID, PackageName: "pro", IncludedQuotaBytes: 500, HighSpeedQuotaBytes: 150, Active: true}
					must(st.UpsertBillingPlan(ctx, low))
					must(st.UpsertBillingPlan(ctx, pro))
					web, app, product := low, pro, appleProducts[2].ProductID
					if high == "web" {
						web, app, product = pro, low, appleProducts[0].ProductID
					}
					now := time.Now().UTC().Truncate(time.Second)
					start, end := now.Add(-time.Hour), now.Add(time.Hour)
					tx := appleTransaction{TransactionID: key, OriginalTransactionID: key, ProductID: product, Environment: "Production", AppAccountToken: u.ID, PurchaseDate: start.UnixMilli(), ExpiresDate: end.UnixMilli(), SignedDate: now.UnixMilli()}
					source := &stripeSubscription{ID: "sub_paid" + key, Status: "active", CurrentPeriodStart: start.Add(-time.Minute).Unix(), CurrentPeriodEnd: end.Add(time.Hour).Unix(), Metadata: map[string]string{"user_id": u.ID, "plan_id": web.PlanID}}
					stripe := func() {
						must(h.upsertStripeSubscriptionWithClient(ctx, nil, "", source, "cus"))
						must(h.syncSubscriptionEntitlementsWithClient(ctx, nil, source, true))
					}
					apple := func() { must(h.syncAppleTransaction(ctx, u, tx)) }
					check := func(want *store.BillingPlan, used, fast int64) {
						t.Helper()
						p, e := st.GetAccountBillingProfile(ctx, u.ID)
						must(e)
						q, e := st.GetAccountQuotaState(ctx, u.ID)
						must(e)
						if p.PackageName != want.PackageName || q.RemainingIncludedQuota != want.IncludedQuotaBytes-used || q.RemainingHighSpeedQuota != want.HighSpeedQuotaBytes-fast {
							t.Fatalf("want %s minus %d/%d got %s %d/%d", want.PackageName, used, fast, p.PackageName, q.RemainingIncludedQuota, q.RemainingHighSpeedQuota)
						}
					}
					if first == "web" {
						stripe()
						check(web, 0, 0)
					} else {
						apple()
						check(app, 0, 0)
					}
					q, e := st.GetAccountQuotaState(ctx, u.ID)
					must(e)
					q.RemainingIncludedQuota -= 40
					q.RemainingHighSpeedQuota -= 12
					must(st.UpsertAccountQuotaState(ctx, q))
					if first == "web" {
						apple()
					} else {
						stripe()
					}
					check(pro, 40, 12)
					apple()
					stripe()
					check(pro, 40, 12)
					switch ending {
					case "exhausted":
						q, e = st.GetAccountQuotaState(ctx, u.ID)
						must(e)
						q.RemainingIncludedQuota = 1
						q.RemainingHighSpeedQuota = 1
						must(st.UpsertAccountQuotaState(ctx, q))
						if high == "apple" {
							must(h.reconcileSubscriptionAccessAt(ctx, u, end))
						} else {
							must(h.revokeRefundedSubscription(ctx, u.ID, source.ID))
						}
						check(low, 100, 30)
					case "renewal":
						next := time.Unix(source.CurrentPeriodEnd, 0).UTC()
						source.CurrentPeriodStart = next.Unix()
						source.CurrentPeriodEnd = next.Add(time.Hour).Unix()
						must(h.reconcileSubscriptionAccessAt(ctx, u, end))
						stripe()
						check(web, 0, 0)
					case "expiry":
						must(h.reconcileSubscriptionAccessAt(ctx, u, end))
						check(web, 40, 12)
					case "apple-refund":
						tx.SignedDate++
						tx.RevocationDate = tx.SignedDate
						apple()
						apple()
						check(web, 40, 12)
					case "stripe-refund":
						must(h.revokeRefundedSubscription(ctx, u.ID, source.ID))
						apple()
						check(app, 40, 12)
					}
				})
			}
		}
	}
}
