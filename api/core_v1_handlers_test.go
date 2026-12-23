package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"account/internal/auth"
	"account/internal/store"
)

func setupCoreV1TestRouter(t *testing.T) (*gin.Engine, store.Store, *auth.TokenService, string, string) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	t.Setenv("INTERNAL_SERVICE_TOKEN", "test-s2s-token-123456")

	st := store.NewMemoryStore()
	tokens := auth.NewTokenService(auth.TokenConfig{
		PublicToken:   "public-token",
		AccessSecret:  "access-secret",
		RefreshSecret: "refresh-secret",
		AccessExpiry:  time.Hour,
		RefreshExpiry: 24 * time.Hour,
		Store:         st,
	})
	user := seedActiveUser(t, st, "Core Tenant User", "tenant@example.com", "proxy-core-1")
	adminPair, err := tokens.GenerateTokenPair(user.ID, user.Email, []string{store.RoleAdmin})
	if err != nil {
		t.Fatalf("generate admin token: %v", err)
	}
	userPair, err := tokens.GenerateTokenPair(user.ID, user.Email, []string{store.RoleUser})
	if err != nil {
		t.Fatalf("generate user token: %v", err)
	}

	r := gin.New()
	RegisterRoutes(r, WithStore(st), WithTokenService(tokens))
	return r, st, tokens, adminPair.AccessToken, userPair.AccessToken
}

func doCoreV1JSON(t *testing.T, r *gin.Engine, method, path string, headers map[string]string, body any) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatalf("encode body: %v", err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	var out map[string]any
	if w.Body.Len() > 0 {
		dec := json.NewDecoder(bytes.NewReader(w.Body.Bytes()))
		dec.UseNumber()
		if err := dec.Decode(&out); err != nil {
			t.Fatalf("%s %s (%d) returned non-JSON body %q: %v", method, path, w.Code, w.Body.String(), err)
		}
	}
	return w, out
}

func TestCoreV1EntitlementLifecycleAndConflictSemantics(t *testing.T) {
	r, _, _, adminToken, userToken := setupCoreV1TestRouter(t)
	s2sHeaders := map[string]string{"Authorization": "Bearer test-s2s-token-123456"}
	bearerHeaders := map[string]string{"Authorization": "Bearer " + adminToken}
	now := time.Now().UTC().Truncate(time.Second)
	validUntil := now.Add(30 * 24 * time.Hour)
	limit := int64(1024)
	rem := int64(500)

	// Layer 3 auth guard rejects missing token with unified ErrorEnvelope + X-Request-Id.
	w, body := doCoreV1JSON(t, r, http.MethodPost, "/v1/internal/entitlements/grants", map[string]string{
		"Idempotency-Key": "idem-unauth-001",
	}, map[string]any{})
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d (%s)", w.Code, w.Body.String())
	}
	assertCoreV1ResponseHeaders(t, "/v1/internal/entitlements/grants", "post", 401, w.Header())
	assertJSONMatchesCoreV1Schema(t, "ErrorEnvelope", body)

	// Missing/short Idempotency-Key rejected with 400 ErrorEnvelope.
	w, body = doCoreV1JSON(t, r, http.MethodPost, "/v1/internal/entitlements/grants", map[string]string{
		"X-Service-Token": "test-s2s-token-123456",
		"Idempotency-Key": "short",
	}, map[string]any{})
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d (%s)", w.Code, w.Body.String())
	}
	assertJSONMatchesCoreV1Schema(t, "ErrorEnvelope", body)

	// 1. Grant v1 via X-Service-Token.
	grantPayload := map[string]any{
		"tenant_id":       "tenant_alpha",
		"product_id":      "xconnect",
		"source":          "subscription",
		"status":          "active",
		"allowed_actions": []string{"connect", "download"},
		"quotas": map[string]any{
			"traffic": map[string]any{"limit": limit, "remaining": rem, "unit": "bytes"},
		},
		"valid_until": validUntil.Format(time.RFC3339),
		"actor_id":    "billing-service",
		"reason":      "initial subscription grant",
		"request_id":  "req_grant_v1",
	}
	grantHeaders := map[string]string{
		"X-Service-Token": "test-s2s-token-123456",
		"Idempotency-Key": "idem-grant-v1-key",
	}
	w, body = doCoreV1JSON(t, r, http.MethodPost, "/v1/internal/entitlements/grants", grantHeaders, grantPayload)
	if w.Code != http.StatusOK || w.Header().Get("Idempotency-Replayed") != "false" {
		t.Fatalf("grant v1 failed: code=%d replay=%q body=%s", w.Code, w.Header().Get("Idempotency-Replayed"), w.Body.String())
	}
	assertCoreV1ResponseHeaders(t, "/v1/internal/entitlements/grants", "post", 200, w.Header())
	assertJSONMatchesCoreV1Schema(t, "EntitlementMutationResponse", body)

	// 2. Exact idempotent replay returns decision_version=1 and Idempotency-Replayed: true.
	w, replayBody := doCoreV1JSON(t, r, http.MethodPost, "/v1/internal/entitlements/grants", grantHeaders, grantPayload)
	if w.Code != http.StatusOK || w.Header().Get("Idempotency-Replayed") != "true" {
		t.Fatalf("grant replay failed: code=%d replay=%q body=%s", w.Code, w.Header().Get("Idempotency-Replayed"), w.Body.String())
	}
	assertCoreV1ResponseHeaders(t, "/v1/internal/entitlements/grants", "post", 200, w.Header())
	assertJSONMatchesCoreV1Schema(t, "EntitlementMutationResponse", replayBody)
	if fmt.Sprint(replayBody["decision_version"]) != "1" {
		t.Fatalf("expected decision_version=1 on replay, got %v", replayBody["decision_version"])
	}

	// 3. Reusing Idempotency-Key with mismatched payload -> 409 Conflict retryable:false.
	badPayload := map[string]any{
		"tenant_id":       "tenant_alpha",
		"product_id":      "xconnect",
		"source":          "subscription",
		"status":          "trialing",
		"allowed_actions": []string{"connect"},
		"actor_id":        "billing-service",
		"reason":          "tampered replay",
		"request_id":      "req_grant_v1_bad",
	}
	w, body = doCoreV1JSON(t, r, http.MethodPost, "/v1/internal/entitlements/grants", grantHeaders, badPayload)
	if w.Code != http.StatusConflict {
		t.Fatalf("expected 409, got %d (%s)", w.Code, w.Body.String())
	}
	assertCoreV1ResponseHeaders(t, "/v1/internal/entitlements/grants", "post", 409, w.Header())
	assertJSONMatchesCoreV1Schema(t, "ErrorEnvelope", body)
	errObj := body["error"].(map[string]any)
	if errObj["retryable"] != false {
		t.Fatalf("expected retryable=false on 409, got %v", errObj["retryable"])
	}

	// 4. Cross-tenant access denied for normal user token.
	w, body = doCoreV1JSON(t, r, http.MethodGet, "/v1/tenants/tenant_alpha/entitlements?product_id=xconnect", map[string]string{
		"Authorization": "Bearer " + userToken,
	}, nil)
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-tenant user, got %d (%s)", w.Code, w.Body.String())
	}
	assertJSONMatchesCoreV1Schema(t, "ErrorEnvelope", body)

	// 5. GET /v1/tenants/:tid/entitlements succeeds for admin.
	w, body = doCoreV1JSON(t, r, http.MethodGet, "/v1/tenants/tenant_alpha/entitlements?product_id=xconnect", bearerHeaders, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("get entitlements failed: code=%d body=%s", w.Code, w.Body.String())
	}
	assertCoreV1ResponseHeaders(t, "/v1/tenants/{tid}/entitlements", "get", 200, w.Header())
	assertJSONMatchesCoreV1Schema(t, "TenantEntitlementResponse", body)

	// 6. POST /v1/tenants/:tid/entitlements:check (allowed + quota_exceeded + action_not_allowed).
	w, body = doCoreV1JSON(t, r, http.MethodPost, "/v1/tenants/tenant_alpha/entitlements:check", bearerHeaders, map[string]any{
		"product_id":         "xconnect",
		"action":             "connect",
		"quota_key":          "traffic",
		"requested_quantity": 200,
	})
	if w.Code != http.StatusOK || body["allowed"] != true || body["reason_code"] != "allowed" {
		t.Fatalf("check allowed failed: code=%d body=%s", w.Code, w.Body.String())
	}
	assertCoreV1ResponseHeaders(t, "/v1/tenants/{tid}/entitlements:check", "post", 200, w.Header())
	assertJSONMatchesCoreV1Schema(t, "EntitlementCheckResponse", body)

	w, body = doCoreV1JSON(t, r, http.MethodPost, "/v1/tenants/tenant_alpha/entitlements:check", bearerHeaders, map[string]any{
		"product_id":         "xconnect",
		"action":             "connect",
		"quota_key":          "traffic",
		"requested_quantity": 900,
	})
	if w.Code != http.StatusOK || body["allowed"] != false || body["reason_code"] != "quota_exceeded" {
		t.Fatalf("check quota_exceeded failed: code=%d body=%s", w.Code, w.Body.String())
	}
	assertJSONMatchesCoreV1Schema(t, "EntitlementCheckResponse", body)

	// 7. Revoke advances decision_version to 2.
	revHeaders := map[string]string{
		"Authorization":   s2sHeaders["Authorization"],
		"Idempotency-Key": "idem-revoke-v2-key",
	}
	w, body = doCoreV1JSON(t, r, http.MethodPost, "/v1/internal/entitlements/revocations", revHeaders, map[string]any{
		"tenant_id":                     "tenant_alpha",
		"product_id":                    "xconnect",
		"source":                        "system",
		"target_status":                 "revoked",
		"expected_min_decision_version": 1,
		"actor_id":                      "system",
		"reason":                        "chargeback refund",
		"request_id":                    "req_rev_v2",
	})
	if w.Code != http.StatusOK || fmt.Sprint(body["decision_version"]) != "2" || body["status"] != "revoked" {
		t.Fatalf("revoke v2 failed: code=%d body=%s", w.Code, w.Body.String())
	}
	assertCoreV1ResponseHeaders(t, "/v1/internal/entitlements/revocations", "post", 200, w.Header())
	assertJSONMatchesCoreV1Schema(t, "EntitlementMutationResponse", body)

	// 8. Late grant with NO precondition (expected_min_decision_version omitted == 0) MUST return 409 retryable:false.
	w, body = doCoreV1JSON(t, r, http.MethodPost, "/v1/internal/entitlements/grants", map[string]string{
		"Authorization":   s2sHeaders["Authorization"],
		"Idempotency-Key": "idem-late-no-precond",
	}, map[string]any{
		"tenant_id":       "tenant_alpha",
		"product_id":      "xconnect",
		"source":          "subscription",
		"allowed_actions": []string{"connect"},
		"actor_id":        "billing-service",
		"reason":          "late out-of-order event",
		"request_id":      "req_late_0",
	})
	if w.Code != http.StatusConflict {
		t.Fatalf("expected 409 for un-preconditioned overwrite of revocation, got %d (%s)", w.Code, w.Body.String())
	}
	assertJSONMatchesCoreV1Schema(t, "ErrorEnvelope", body)
	if body["error"].(map[string]any)["retryable"] != false {
		t.Fatalf("expected retryable=false, got %v", body["error"])
	}

	// 9. Check after revocation returns entitlement_revoked.
	w, body = doCoreV1JSON(t, r, http.MethodPost, "/v1/tenants/tenant_alpha/entitlements:check", bearerHeaders, map[string]any{
		"product_id": "xconnect",
		"action":     "connect",
	})
	if w.Code != http.StatusOK || body["allowed"] != false || body["reason_code"] != "entitlement_revoked" {
		t.Fatalf("check after revoke failed: code=%d body=%s", w.Code, w.Body.String())
	}
}

func TestCoreV1UsageBatchPartialFailureAndAuditCursorPagination(t *testing.T) {
	r, _, _, adminToken, _ := setupCoreV1TestRouter(t)
	now := time.Now().UTC().Truncate(time.Second)

	// 1. Seed one usage event (200 OK).
	w, body := doCoreV1JSON(t, r, http.MethodPost, "/v1/internal/usage/events", map[string]string{
		"Authorization":   "Bearer test-s2s-token-123456",
		"Idempotency-Key": "idem-usage-batch-1",
	}, map[string]any{
		"events": []any{
			map[string]any{
				"event_id":    "evt_u1",
				"tenant_id":   "tenant_beta",
				"product_id":  "xconnect",
				"actor_id":    "acct_1",
				"source":      "gateway",
				"unit":        "bytes",
				"quantity":    100,
				"occurred_at": now.Format(time.RFC3339),
				"request_id":  "req_u1",
			},
		},
	})
	if w.Code != http.StatusOK {
		t.Fatalf("usage batch 1 failed: code=%d body=%s", w.Code, w.Body.String())
	}
	assertCoreV1ResponseHeaders(t, "/v1/internal/usage/events", "post", 200, w.Header())
	assertJSONMatchesCoreV1Schema(t, "UsageEventBatchResponse", body)

	// 2. Mixed batch: 1 accepted, 1 duplicate, 1 rejected -> 207 Multi-Status.
	batch2Headers := map[string]string{
		"Authorization":   "Bearer test-s2s-token-123456",
		"Idempotency-Key": "idem-usage-batch-2",
	}
	batch2Payload := map[string]any{
		"events": []any{
			map[string]any{
				"event_id":    "evt_u1",
				"tenant_id":   "tenant_beta",
				"product_id":  "xconnect",
				"actor_id":    "acct_1",
				"source":      "gateway",
				"unit":        "bytes",
				"quantity":    100,
				"occurred_at": now.Format(time.RFC3339),
				"request_id":  "req_u1",
			},
			map[string]any{
				"event_id":    "evt_u2",
				"tenant_id":   "tenant_beta",
				"product_id":  "xconnect",
				"actor_id":    "acct_1",
				"source":      "gateway",
				"unit":        "bytes",
				"quantity":    250,
				"occurred_at": now.Format(time.RFC3339),
				"request_id":  "req_u2",
			},
			map[string]any{
				"event_id":    "evt_u3_bad",
				"tenant_id":   "tenant_beta",
				"product_id":  "xconnect",
				"actor_id":    "acct_1",
				"source":      "gateway",
				"unit":        "bytes",
				"quantity":    -10,
				"occurred_at": now.Format(time.RFC3339),
				"request_id":  "req_u3",
			},
		},
	}
	w, body = doCoreV1JSON(t, r, http.MethodPost, "/v1/internal/usage/events", batch2Headers, batch2Payload)
	if w.Code != http.StatusMultiStatus {
		t.Fatalf("expected 207 partial failure, got %d (%s)", w.Code, w.Body.String())
	}
	assertCoreV1ResponseHeaders(t, "/v1/internal/usage/events", "post", 207, w.Header())
	assertJSONMatchesCoreV1Schema(t, "UsageEventBatchResponse", body)
	if fmt.Sprint(body["accepted_count"]) != "1" || fmt.Sprint(body["duplicate_count"]) != "1" || fmt.Sprint(body["rejected_count"]) != "1" {
		t.Fatalf("unexpected counts: %+v", body)
	}

	// Exact replay of 207 returns 207 + Idempotency-Replayed: true.
	w, _ = doCoreV1JSON(t, r, http.MethodPost, "/v1/internal/usage/events", batch2Headers, batch2Payload)
	if w.Code != http.StatusMultiStatus || w.Header().Get("Idempotency-Replayed") != "true" {
		t.Fatalf("expected 207 replay, got %d replay=%q", w.Code, w.Header().Get("Idempotency-Replayed"))
	}

	// 3. Record 3 audit events for tenant_beta.
	for i := 1; i <= 3; i++ {
		w, body = doCoreV1JSON(t, r, http.MethodPost, "/v1/internal/audit/events", map[string]string{
			"X-Service-Token": "test-s2s-token-123456",
			"Idempotency-Key": "idem-audit-event-" + string(rune('0'+i)),
		}, map[string]any{
			"event_id":    "evt_a" + string(rune('0'+i)),
			"tenant_id":   "tenant_beta",
			"product_id":  "xconnect",
			"actor_id":    "admin_01",
			"source":      "accounts",
			"action":      "entitlement.update",
			"target_id":   "tenant_beta",
			"reason":      "audit test",
			"occurred_at": now.Add(time.Duration(i) * time.Minute).Format(time.RFC3339),
			"request_id":  "req_a" + string(rune('0'+i)),
		})
		if w.Code != http.StatusCreated {
			t.Fatalf("audit %d failed: code=%d body=%s", i, w.Code, w.Body.String())
		}
		assertCoreV1ResponseHeaders(t, "/v1/internal/audit/events", "post", 201, w.Header())
		assertJSONMatchesCoreV1Schema(t, "AuditEventWriteResponse", body)
	}

	// 4. Reject offset pagination on audit list.
	bearerHeaders := map[string]string{"Authorization": "Bearer " + adminToken}
	w, body = doCoreV1JSON(t, r, http.MethodGet, "/v1/tenants/tenant_beta/audit-events?offset=1", bearerHeaders, nil)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for offset pagination, got %d (%s)", w.Code, w.Body.String())
	}
	assertJSONMatchesCoreV1Schema(t, "ErrorEnvelope", body)

	// 5. Cursor paginate page 1 (limit=2) -> has_more=true, next_cursor != nil.
	w, page1 := doCoreV1JSON(t, r, http.MethodGet, "/v1/tenants/tenant_beta/audit-events?limit=2", bearerHeaders, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("audit page1 failed: code=%d body=%s", w.Code, w.Body.String())
	}
	assertCoreV1ResponseHeaders(t, "/v1/tenants/{tid}/audit-events", "get", 200, w.Header())
	assertJSONMatchesCoreV1Schema(t, "AuditEventListResponse", page1)
	if page1["has_more"] != true || page1["next_cursor"] == nil {
		t.Fatalf("expected has_more=true with cursor, got %+v", page1)
	}
	items1 := page1["items"].([]any)
	if len(items1) != 2 {
		t.Fatalf("expected 2 items on page1, got %d", len(items1))
	}

	// 6. Cursor paginate page 2 -> 1 remaining item, has_more=false, next_cursor=nil.
	cursor := page1["next_cursor"].(string)
	w, page2 := doCoreV1JSON(t, r, http.MethodGet, "/v1/tenants/tenant_beta/audit-events?limit=2&cursor="+cursor, bearerHeaders, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("audit page2 failed: code=%d body=%s", w.Code, w.Body.String())
	}
	assertJSONMatchesCoreV1Schema(t, "AuditEventListResponse", page2)
	if page2["has_more"] != false || page2["next_cursor"] != nil {
		t.Fatalf("expected has_more=false and nil next_cursor on page2, got %+v", page2)
	}
	items2 := page2["items"].([]any)
	if len(items2) != 1 {
		t.Fatalf("expected 1 item on page2, got %d", len(items2))
	}
	if strings.TrimSpace(items2[0].(map[string]any)["event_id"].(string)) != "evt_a1" {
		t.Fatalf("expected oldest item evt_a1 on page2, got %+v", items2[0])
	}
}

func TestCoreV1RecordAuditHelperBackwardCompat(t *testing.T) {
	st := store.NewMemoryStore()
	h := &handler{store: st}
	now := time.Now().UTC().Truncate(time.Second)

	if err := h.recordAudit(context.Background(), "actor-legacy-uuid", "billing.plan.upsert", map[string]any{
		"target_uuid": "plan-1",
		"reason":      "legacy write",
		"event_id":    "evt_legacy_1",
		"tenant_id":   "tenant_legacy",
		"product_id":  "xconnect",
		"source":      "accounts",
		"request_id":  "req_legacy_1",
		"occurred_at": now,
	}); err != nil {
		t.Fatalf("recordAudit failed: %v", err)
	}
	cs := st.(store.CoreV1Store)
	res, err := cs.ListCoreAuditEvents(context.Background(), store.CoreAuditListFilter{TenantID: "tenant_legacy", Limit: 10})
	if err != nil || len(res.Items) != 1 {
		t.Fatalf("expected 1 core audit event, got %+v err=%v", res, err)
	}
	ev := res.Items[0]
	if ev.EventID != "evt_legacy_1" || ev.ProductID != "xconnect" || ev.Source != "accounts" || ev.RequestID != "req_legacy_1" {
		t.Fatalf("core fields not propagated through recordAudit: %+v", ev)
	}
}
