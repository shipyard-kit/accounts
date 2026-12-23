package api

import (
	"context"
	"io"
	"log/slog"
	"net/http"

	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/gin-gonic/gin"

	"account/internal/store"
)

// Operator writes must say why. Anything that can move entitlements, quota,
// balance or pricing is answerable later, and "who changed this and why" is
// not reconstructable after the fact — so the reason is collected at the
// point of change and rejected at the API boundary when missing. The frontend
// disables the submit button too, but that is UX, not enforcement.
const auditReasonMaxLen = 500

// recordAudit writes one audit entry. Unlike publishBillingEvent it returns
// the error instead of only logging it: an unrecorded change to money or
// entitlements is not an acceptable outcome, so callers fail the request.
// Optional Core API v1 fields (event_id, tenant_id, product_id, actor_id,
// source, request_id, occurred_at) are extracted automatically when present
// in details so existing callers remain source-compatible.
func (h *handler) recordAudit(ctx context.Context, actorUUID, action string, details map[string]any) error {
	if details == nil {
		details = map[string]any{}
	}
	entry := &store.AuditLog{
		Action:    action,
		ActorUUID: strings.TrimSpace(actorUUID),
		Details:   details,
	}
	if v, ok := details["event_id"].(string); ok {
		entry.EventID = strings.TrimSpace(v)
	}
	if v, ok := details["tenant_id"].(string); ok {
		entry.TenantID = strings.TrimSpace(v)
	}
	if v, ok := details["product_id"].(string); ok {
		entry.ProductID = strings.TrimSpace(v)
	}
	if v, ok := details["actor_id"].(string); ok {
		entry.ActorID = strings.TrimSpace(v)
	} else if entry.ActorUUID != "" {
		entry.ActorID = entry.ActorUUID
	}
	if v, ok := details["source"].(string); ok {
		entry.Source = strings.TrimSpace(v)
	}
	if v, ok := details["request_id"].(string); ok {
		entry.RequestID = strings.TrimSpace(v)
	}
	if t, ok := details["occurred_at"].(time.Time); ok && !t.IsZero() {
		utc := t.UTC()
		entry.OccurredAt = &utc
	} else if s, ok := details["occurred_at"].(string); ok {
		if parsed, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(s)); err == nil {
			utc := parsed.UTC()
			entry.OccurredAt = &utc
		}
	}
	return h.recordCoreAudit(ctx, entry)
}

func (h *handler) recordCoreAudit(ctx context.Context, entry *store.AuditLog) error {
	if entry == nil {
		return nil
	}
	if entry.Details == nil {
		entry.Details = map[string]any{}
	}
	if entry.OccurredAt == nil {
		now := time.Now().UTC()
		entry.OccurredAt = &now
	}
	if err := h.store.InsertAuditLog(ctx, entry); err != nil {
		slog.Error("failed to record audit entry", "err", err, "action", entry.Action, "actor", entry.ActorUUID, "tenant_id", entry.TenantID)
		return err
	}
	return nil
}

// auditDetails builds the standard payload shape every entry shares, so the
// audit stream stays queryable rather than becoming a bag of ad-hoc keys.
func auditDetails(targetUUID, reason string, before, after map[string]any) map[string]any {
	details := map[string]any{
		"target_uuid": strings.TrimSpace(targetUUID),
		"reason":      strings.TrimSpace(reason),
	}
	if before != nil {
		details["before"] = before
	}
	if after != nil {
		details["after"] = after
	}
	return details
}

// requireReason validates the operator-supplied justification. Returns the
// trimmed value and false when the request should be rejected.
func requireReason(c *gin.Context, reason string) (string, bool) {
	trimmed := strings.TrimSpace(reason)
	if trimmed == "" {
		respondError(c, http.StatusBadRequest, "reason_required",
			"a reason is required for this change and is recorded in the audit log")
		return "", false
	}
	if len(trimmed) > auditReasonMaxLen {
		respondError(c, http.StatusBadRequest, "reason_too_long",
			"reason must be at most 500 UTF-8 bytes")
		return "", false
	}
	return trimmed, true
}

// Older callers omit reason. Keep their writes compatible and distinguish
// the resulting audit record from a reason supplied by the operator.
func operationReason(c *gin.Context, reason *string) (string, bool) {
	if reason == nil {
		return "reason omitted by caller", true
	}
	if !utf8.ValidString(*reason) || strings.ContainsFunc(*reason, unicode.IsControl) {
		respondError(c, http.StatusBadRequest, "invalid_reason", "operation reason contains invalid characters")
		return "", false
	}
	return requireReason(c, *reason)
}

func readAccessOperationReason(c *gin.Context) (string, bool) {
	var req struct {
		Reason *string `json:"reason"`
	}
	if err := c.ShouldBindJSON(&req); err != nil && err != io.EOF {
		respondError(c, http.StatusBadRequest, "invalid_request", "invalid request payload")
		return "", false
	}
	return operationReason(c, req.Reason)
}

// adminListAuditLogs serves the audit trail. Read-only, so it takes the read
// permission rather than the write one.
func (h *handler) adminListAuditLogs(c *gin.Context) {
	if _, ok := h.requireAdminPermission(c, permissionAdminSettingsRead); !ok {
		return
	}

	if cursor := strings.TrimSpace(c.Query("cursor")); cursor != "" {
		coreStore, ok := h.store.(store.CoreV1Store)
		if !ok {
			respondError(c, http.StatusNotImplemented, "cursor_pagination_unsupported", "cursor pagination is not supported by the active store")
			return
		}
		limit := store.CoreAuditDefaultLimit
		if raw := strings.TrimSpace(c.Query("limit")); raw != "" {
			if parsed, err := strconv.Atoi(raw); err == nil {
				limit = parsed
			}
		}
		res, err := coreStore.ListCoreAuditEvents(c.Request.Context(), store.CoreAuditListFilter{
			TenantID:     strings.TrimSpace(c.Query("tenant_id")),
			ProductID:    strings.TrimSpace(c.Query("product_id")),
			ActorID:      strings.TrimSpace(c.Query("actor")),
			ActionPrefix: strings.TrimSpace(c.Query("action")),
			Cursor:       cursor,
			Limit:        limit,
		})
		if err != nil {
			respondError(c, http.StatusBadRequest, "invalid_cursor", err.Error())
			return
		}
		c.JSON(http.StatusOK, gin.H{
			"entries":     res.Items,
			"items":       res.Items,
			"next_cursor": res.NextCursor,
			"has_more":    res.HasMore,
		})
		return
	}

	filter := store.AuditLogFilter{
		ActionPrefix: strings.TrimSpace(c.Query("action")),
		ActorUUID:    strings.TrimSpace(c.Query("actor")),
		TargetUUID:   strings.TrimSpace(c.Query("target")),
	}
	if raw := strings.TrimSpace(c.Query("limit")); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil {
			filter.Limit = parsed
		}
	}
	if raw := strings.TrimSpace(c.Query("offset")); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil {
			filter.Offset = parsed
		}
	}

	entries, err := h.store.ListAuditLogs(c.Request.Context(), filter)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "audit_logs_unavailable", "failed to load audit logs")
		return
	}
	c.JSON(http.StatusOK, gin.H{"entries": entries})
}
