package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"account/internal/store"
)

type spyBatchStore struct {
	store.Store
	batchQuotaCalls atomic.Int32
	batchSubCalls   atomic.Int32
	singleQuota     atomic.Int32
	singleSub       atomic.Int32
	lastBucketStart time.Time
	lastBucketEnd   time.Time
}

func (s *spyBatchStore) ListAccountQuotaStates(ctx context.Context, accountUUIDs []string) (map[string]*store.AccountQuotaState, error) {
	s.batchQuotaCalls.Add(1)
	return s.Store.(store.AdminUserBatchStore).ListAccountQuotaStates(ctx, accountUUIDs)
}

func (s *spyBatchStore) ListSubscriptionsByUsers(ctx context.Context, userIDs []string) (map[string][]store.Subscription, error) {
	s.batchSubCalls.Add(1)
	return s.Store.(store.AdminUserBatchStore).ListSubscriptionsByUsers(ctx, userIDs)
}

func (s *spyBatchStore) GetAccountQuotaState(ctx context.Context, accountUUID string) (*store.AccountQuotaState, error) {
	s.singleQuota.Add(1)
	return s.Store.GetAccountQuotaState(ctx, accountUUID)
}

func (s *spyBatchStore) ListSubscriptionsByUser(ctx context.Context, userID string) ([]store.Subscription, error) {
	s.singleSub.Add(1)
	return s.Store.ListSubscriptionsByUser(ctx, userID)
}

func (s *spyBatchStore) ListTrafficMinuteBucketsByAccount(ctx context.Context, accountUUID string, start, end time.Time) ([]store.TrafficMinuteBucket, error) {
	s.lastBucketStart = start
	s.lastBucketEnd = end
	return s.Store.ListTrafficMinuteBucketsByAccount(ctx, accountUUID, start, end)
}

func setupAdminBatchTestRouter(t *testing.T) (*gin.Engine, *spyBatchStore, *store.User, string) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	base := store.NewMemoryStore()
	ctx := context.Background()
	admin := &store.User{
		Name:          "Batch Admin",
		Email:         "batch-admin@example.com",
		PasswordHash:  "hashed",
		EmailVerified: true,
		Role:          store.RoleAdmin,
		Level:         store.LevelAdmin,
		Permissions:   []string{permissionAdminUsersListRead},
		Active:        true,
		ProxyUUID:     "batch-admin-proxy",
	}
	if err := base.CreateUser(ctx, admin); err != nil {
		t.Fatalf("create admin: %v", err)
	}
	token := "batch-admin-session"
	if err := base.CreateSession(ctx, token, admin.ID, time.Now().UTC().Add(time.Hour)); err != nil {
		t.Fatalf("create session: %v", err)
	}
	spy := &spyBatchStore{Store: base}
	router := gin.New()
	RegisterRoutes(router, WithStore(spy), WithEmailVerification(false))
	return router, spy, admin, token
}

func TestAdminTrafficAccountDefaultsToBoundedRange(t *testing.T) {
	router, spy, admin, token := setupAdminBatchTestRouter(t)

	// No query params -> bounded default lookback window (~30 days).
	req := httptest.NewRequest(http.MethodGet, "/api/admin/traffic/accounts/"+admin.ID, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if spy.lastBucketStart.IsZero() {
		t.Fatalf("expected default bounded start time, got zero")
	}
	if age := time.Since(spy.lastBucketStart); age < 29*24*time.Hour || age > 31*24*time.Hour {
		t.Fatalf("expected ~30d lookback window, got %v", age)
	}

	// Invalid start timestamp -> 400.
	badReq := httptest.NewRequest(http.MethodGet, "/api/admin/traffic/accounts/"+admin.ID+"?start=not-a-time", nil)
	badReq.Header.Set("Authorization", "Bearer "+token)
	badRec := httptest.NewRecorder()
	router.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid start, got %d", badRec.Code)
	}

	// Inverted range -> 400.
	invReq := httptest.NewRequest(http.MethodGet, "/api/admin/traffic/accounts/"+admin.ID+"?start=2026-12-20T00:00:00Z&end=2026-12-10T00:00:00Z", nil)
	invReq.Header.Set("Authorization", "Bearer "+token)
	invRec := httptest.NewRecorder()
	router.ServeHTTP(invRec, invReq)
	if invRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for inverted range, got %d", invRec.Code)
	}

	// Explicit RFC3339 range -> passed through.
	okReq := httptest.NewRequest(http.MethodGet, "/api/admin/traffic/accounts/"+admin.ID+"?start=2026-12-01T00:00:00Z&end=2026-12-02T00:00:00Z", nil)
	okReq.Header.Set("Authorization", "Bearer "+token)
	okRec := httptest.NewRecorder()
	router.ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for explicit range, got %d: %s", okRec.Code, okRec.Body.String())
	}
	if spy.lastBucketStart.Format(time.RFC3339) != "2026-12-01T00:00:00Z" || spy.lastBucketEnd.Format(time.RFC3339) != "2026-12-02T00:00:00Z" {
		t.Fatalf("unexpected bounds passed to store: %v .. %v", spy.lastBucketStart, spy.lastBucketEnd)
	}
}

func TestAdminListUsersUsesBatchStore(t *testing.T) {
	router, spy, _, token := setupAdminBatchTestRouter(t)
	ctx := context.Background()

	u1 := &store.User{
		Name:          "Batch User 1",
		Email:         "batch-u1@example.com",
		PasswordHash:  "hashed",
		EmailVerified: true,
		Role:          store.RoleUser,
		Level:         store.LevelUser,
		Active:        true,
		ProxyUUID:     "batch-u1-proxy",
	}
	if err := spy.Store.CreateUser(ctx, u1); err != nil {
		t.Fatalf("create u1: %v", err)
	}
	if err := spy.Store.UpsertAccountQuotaState(ctx, &store.AccountQuotaState{
		AccountUUID:      u1.ID,
		ProxyAccessState: "paused",
		OperatorPaused:   true,
	}); err != nil {
		t.Fatalf("upsert quota: %v", err)
	}
	if err := spy.Store.UpsertSubscription(ctx, &store.Subscription{
		UserID:     u1.ID,
		Provider:   "stripe",
		Kind:       "subscription",
		PlanID:     "pro_monthly",
		ExternalID: "sub_batch_1",
		Status:     "active",
	}); err != nil {
		t.Fatalf("upsert sub: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/users", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	// Read-path loops (proxyAccessState, resolveUserSubscriptionSummary, channel summary)
	// now hit the batch loader once each. Remaining single-user calls come strictly from
	// the pre-existing ensureExpiredSubscriptionDowngrade reconciliation pass (1 quota + 1 sub per user).
	if spy.batchQuotaCalls.Load() != 1 || spy.batchSubCalls.Load() != 1 {
		t.Fatalf("expected 1 batch quota + 1 batch sub call, got quota=%d sub=%d", spy.batchQuotaCalls.Load(), spy.batchSubCalls.Load())
	}
	if spy.singleQuota.Load() > 2 || spy.singleSub.Load() > 2 {
		t.Fatalf("expected listUsers read path to avoid extra per-user quota/sub calls (<=2 from reconcile), got quota=%d sub=%d", spy.singleQuota.Load(), spy.singleSub.Load())
	}

	var rows []map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &rows); err != nil {
		t.Fatalf("unmarshal users: %v", err)
	}
	var found bool
	for _, row := range rows {
		if row["email"] == "batch-u1@example.com" {
			found = true
			if row["proxyAccessState"] != "paused" {
				t.Fatalf("expected proxyAccessState=paused, got %v", row["proxyAccessState"])
			}
			if row["subscriptionProvider"] != "stripe" {
				t.Fatalf("expected subscriptionProvider=stripe, got %v", row["subscriptionProvider"])
			}
		}
	}
	if !found {
		t.Fatalf("expected batch-u1@example.com in response")
	}
}
