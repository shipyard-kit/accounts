package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
)

func (s *postgresStore) GetCoreEntitlement(ctx context.Context, tenantID, productID string) (*CoreEntitlementDecision, error) {
	const query = `
		SELECT tenant_id, product_id, status, allowed_actions, quotas, valid_until, source, decision_version, updated_at
		FROM public.core_entitlement_decisions
		WHERE tenant_id = $1 AND product_id = $2`

	var (
		d          CoreEntitlementDecision
		actionsRaw []byte
		quotasRaw  []byte
		validUntil sql.NullTime
	)
	err := s.db.QueryRowContext(ctx, query, strings.TrimSpace(tenantID), strings.TrimSpace(productID)).Scan(
		&d.TenantID, &d.ProductID, &d.Status, &actionsRaw, &quotasRaw, &validUntil, &d.Source, &d.DecisionVersion, &d.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrCoreEntitlementNotFound
	}
	if err != nil {
		return nil, err
	}
	if len(actionsRaw) > 0 {
		if err := json.Unmarshal(actionsRaw, &d.AllowedActions); err != nil {
			return nil, fmt.Errorf("decode allowed_actions: %w", err)
		}
	}
	if d.AllowedActions == nil {
		d.AllowedActions = []string{}
	}
	if len(quotasRaw) > 0 {
		if err := json.Unmarshal(quotasRaw, &d.Quotas); err != nil {
			return nil, fmt.Errorf("decode quotas: %w", err)
		}
	}
	if d.Quotas == nil {
		d.Quotas = map[string]CoreQuotaAllowance{}
	}
	if validUntil.Valid {
		t := validUntil.Time.UTC()
		d.ValidUntil = &t
	}
	d.UpdatedAt = d.UpdatedAt.UTC()
	return &d, nil
}

func (s *postgresStore) GetCoreIdempotencyKey(ctx context.Context, tenantID, operation, key string) (*CoreIdempotencyRecord, error) {
	return getCoreIdempotencyKeyTx(ctx, s.db, tenantID, operation, key)
}

func getCoreIdempotencyKeyTx(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, tenantID, operation, key string) (*CoreIdempotencyRecord, error) {
	const query = `
		SELECT tenant_id, operation, idempotency_key, payload_digest, status_code, response_body, created_at
		FROM public.core_idempotency_keys
		WHERE tenant_id = $1 AND operation = $2 AND idempotency_key = $3`
	var rec CoreIdempotencyRecord
	var body []byte
	err := q.QueryRowContext(ctx, query, strings.TrimSpace(tenantID), strings.TrimSpace(operation), strings.TrimSpace(key)).
		Scan(&rec.TenantID, &rec.Operation, &rec.IdempotencyKey, &rec.PayloadDigest, &rec.StatusCode, &body, &rec.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	rec.ResponseBody = append(json.RawMessage(nil), body...)
	rec.CreatedAt = rec.CreatedAt.UTC()
	return &rec, nil
}

func (s *postgresStore) MutateCoreEntitlement(ctx context.Context, req CoreEntitlementMutationRequest) (*CoreEntitlementDecision, bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, false, err
	}
	defer tx.Rollback()

	tenantID := strings.TrimSpace(req.TenantID)
	productID := strings.TrimSpace(req.ProductID)
	op := strings.TrimSpace(req.Operation)
	idemKey := strings.TrimSpace(req.IdempotencyKey)

	// Serialize concurrent first-time writes for the same (tenant_id, product_id)
	// and idempotency key before checking state.
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "core_ent:"+tenantID+"|"+productID); err != nil {
		return nil, false, err
	}
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "core_idem:"+tenantID+"|"+op+"|"+idemKey); err != nil {
		return nil, false, err
	}

	if prev, err := getCoreIdempotencyKeyTx(ctx, tx, tenantID, op, idemKey); err != nil {
		return nil, false, err
	} else if prev != nil {
		if prev.PayloadDigest != req.PayloadDigest {
			return nil, false, ErrCoreIdempotencyConflict
		}
		var d CoreEntitlementDecision
		if err := json.Unmarshal(prev.ResponseBody, &d); err != nil {
			return nil, false, err
		}
		return &d, true, nil
	}

	var curVersion int64
	var curStatus string
	err = tx.QueryRowContext(ctx, `
		SELECT status, decision_version
		FROM public.core_entitlement_decisions
		WHERE tenant_id = $1 AND product_id = $2
		FOR UPDATE`, tenantID, productID).Scan(&curStatus, &curVersion)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, false, err
	}

	if curVersion > 0 && req.ExpectedMinDecisionVersion < curVersion {
		return nil, false, ErrCoreStaleDecisionVersion
	}

	actions := req.AllowedActions
	if actions == nil {
		actions = []string{}
	}
	quotas := req.Quotas
	if quotas == nil {
		quotas = map[string]CoreQuotaAllowance{}
	}
	actionsRaw, err := json.Marshal(actions)
	if err != nil {
		return nil, false, err
	}
	quotasRaw, err := json.Marshal(quotas)
	if err != nil {
		return nil, false, err
	}
	var validUntil any
	if req.ValidUntil != nil {
		validUntil = req.ValidUntil.UTC()
	}
	nextVersion := curVersion + 1
	now := req.EffectiveAt.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}

	const upsertQuery = `
		INSERT INTO public.core_entitlement_decisions
			(tenant_id, product_id, status, allowed_actions, quotas, valid_until, source, decision_version, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		ON CONFLICT (tenant_id, product_id) DO UPDATE SET
			status = EXCLUDED.status,
			allowed_actions = EXCLUDED.allowed_actions,
			quotas = EXCLUDED.quotas,
			valid_until = EXCLUDED.valid_until,
			source = EXCLUDED.source,
			decision_version = EXCLUDED.decision_version,
			updated_at = EXCLUDED.updated_at
		RETURNING updated_at`

	var updatedAt time.Time
	if err := tx.QueryRowContext(ctx, upsertQuery,
		tenantID, productID, req.Status, actionsRaw, quotasRaw, validUntil, req.Source, nextVersion, now,
	).Scan(&updatedAt); err != nil {
		return nil, false, err
	}

	var before map[string]any
	if curVersion > 0 {
		before = map[string]any{"status": curStatus, "decision_version": curVersion}
	}
	auditAction := req.AuditAction
	if auditAction == "" {
		auditAction = op
	}
	occurred := updatedAt.UTC()
	auditEntry := &AuditLog{
		UUID:       uuid.NewString(),
		Action:     auditAction,
		EventID:    "evt_" + uuid.NewString(),
		TenantID:   tenantID,
		ProductID:  productID,
		ActorID:    req.ActorID,
		Source:     "accounts",
		RequestID:  req.RequestID,
		OccurredAt: &occurred,
		Details: map[string]any{
			"target_id": tenantID,
			"reason":    req.Reason,
			"before":    before,
			"after":     map[string]any{"status": req.Status, "decision_version": nextVersion},
		},
	}
	if err := insertAuditLog(ctx, tx, auditEntry); err != nil {
		return nil, false, err
	}

	decision := &CoreEntitlementDecision{
		TenantID:        tenantID,
		ProductID:       productID,
		Status:          req.Status,
		AllowedActions:  actions,
		Quotas:          quotas,
		ValidUntil:      req.ValidUntil,
		Source:          req.Source,
		DecisionVersion: nextVersion,
		UpdatedAt:       updatedAt.UTC(),
	}
	respBody, err := json.Marshal(decision)
	if err != nil {
		return nil, false, err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO public.core_idempotency_keys
			(tenant_id, operation, idempotency_key, payload_digest, status_code, response_body, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		tenantID, op, idemKey, req.PayloadDigest, http.StatusOK, respBody, updatedAt.UTC(),
	); err != nil {
		return nil, false, err
	}

	if err := tx.Commit(); err != nil {
		return nil, false, err
	}
	return cloneCoreEntitlement(decision), false, nil
}

func (s *postgresStore) IngestCoreUsageEvents(ctx context.Context, idempotencyKey, payloadDigest, requestID string, events []CoreUsageEvent) (*CoreUsageBatchResult, bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, false, err
	}
	defer tx.Rollback()

	scope := coreUsageBatchTenantScope(events)
	idemKey := strings.TrimSpace(idempotencyKey)
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "core_idem:"+scope+"|usage.events|"+idemKey); err != nil {
		return nil, false, err
	}

	if prev, err := getCoreIdempotencyKeyTx(ctx, tx, scope, "usage.events", idemKey); err != nil {
		return nil, false, err
	} else if prev != nil {
		if prev.PayloadDigest != payloadDigest {
			return nil, false, ErrCoreIdempotencyConflict
		}
		var result CoreUsageBatchResult
		if err := json.Unmarshal(prev.ResponseBody, &result); err != nil {
			return nil, false, err
		}
		result.StatusCode = prev.StatusCode
		return &result, true, nil
	}

	res := &CoreUsageBatchResult{
		Results: make([]CoreUsageEventItemResult, 0, len(events)),
	}
	const insertQuery = `
		INSERT INTO public.core_usage_events
			(tenant_id, product_id, event_id, actor_id, source, unit, quantity, occurred_at, request_id, dimensions)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
		ON CONFLICT (tenant_id, product_id, event_id) DO NOTHING`

	for _, ev := range events {
		if detail := validateCoreUsageEventItem(ev, requestID); detail != nil {
			res.RejectedCount++
			res.Results = append(res.Results, CoreUsageEventItemResult{
				EventID: ev.EventID,
				Status:  "rejected",
				Error:   detail,
			})
			continue
		}
		dims := ev.Dimensions
		if dims == nil {
			dims = map[string]string{}
		}
		dimsRaw, err := json.Marshal(dims)
		if err != nil {
			res.RejectedCount++
			res.Results = append(res.Results, CoreUsageEventItemResult{
				EventID: ev.EventID,
				Status:  "rejected",
				Error: &CoreErrorDetail{
					Code:      "invalid_dimensions",
					Message:   "dimensions could not be serialized",
					Retryable: false,
					RequestID: requestID,
					Details:   map[string]any{},
				},
			})
			continue
		}
		tag, err := tx.ExecContext(ctx, insertQuery,
			strings.TrimSpace(ev.TenantID),
			strings.TrimSpace(ev.ProductID),
			strings.TrimSpace(ev.EventID),
			strings.TrimSpace(ev.ActorID),
			strings.TrimSpace(ev.Source),
			strings.TrimSpace(ev.Unit),
			ev.Quantity,
			ev.OccurredAt.UTC(),
			strings.TrimSpace(ev.RequestID),
			dimsRaw,
		)
		if err != nil {
			return nil, false, err
		}
		affected, _ := tag.RowsAffected()
		if affected == 0 {
			res.DuplicateCount++
			res.Results = append(res.Results, CoreUsageEventItemResult{
				EventID: ev.EventID,
				Status:  "duplicate",
			})
		} else {
			res.AcceptedCount++
			res.Results = append(res.Results, CoreUsageEventItemResult{
				EventID: ev.EventID,
				Status:  "accepted",
			})
		}
	}

	if res.RejectedCount > 0 {
		res.StatusCode = http.StatusMultiStatus
	} else {
		res.StatusCode = http.StatusOK
	}
	respBody, err := json.Marshal(res)
	if err != nil {
		return nil, false, err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO public.core_idempotency_keys
			(tenant_id, operation, idempotency_key, payload_digest, status_code, response_body, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, now())`,
		scope, "usage.events", idemKey, payloadDigest, res.StatusCode, respBody,
	); err != nil {
		return nil, false, err
	}
	if err := tx.Commit(); err != nil {
		return nil, false, err
	}
	return res, false, nil
}

func (s *postgresStore) RecordCoreAuditEvent(ctx context.Context, idempotencyKey, payloadDigest string, event *CoreAuditEvent) (*CoreAuditWriteResult, bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, false, err
	}
	defer tx.Rollback()

	tenantID := strings.TrimSpace(event.TenantID)
	eventID := strings.TrimSpace(event.EventID)
	idemKey := strings.TrimSpace(idempotencyKey)

	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "core_idem:"+tenantID+"|audit.events|"+idemKey); err != nil {
		return nil, false, err
	}

	if prev, err := getCoreIdempotencyKeyTx(ctx, tx, tenantID, "audit.events", idemKey); err != nil {
		return nil, false, err
	} else if prev != nil {
		if prev.PayloadDigest != payloadDigest {
			return nil, false, ErrCoreIdempotencyConflict
		}
		var result CoreAuditWriteResult
		if err := json.Unmarshal(prev.ResponseBody, &result); err != nil {
			return nil, false, err
		}
		return &result, true, nil
	}

	details := map[string]any{}
	if event.TargetID != "" {
		details["target_id"] = event.TargetID
	}
	if event.Reason != "" {
		details["reason"] = event.Reason
	}
	if event.Before != nil {
		details["before"] = cloneMapAny(event.Before)
	}
	if event.After != nil {
		details["after"] = cloneMapAny(event.After)
	}
	if event.Metadata != nil {
		details["metadata"] = cloneMapAny(event.Metadata)
	}
	encoded, err := json.Marshal(details)
	if err != nil {
		return nil, false, err
	}
	action := strings.TrimSpace(event.Action)
	if action == "" {
		action = "audit.event"
	}
	occurred := event.OccurredAt.UTC()
	if occurred.IsZero() {
		occurred = time.Now().UTC()
	}

	const insertQuery = `
		INSERT INTO public.audit_logs
			(uuid, action, actor_uuid, details, event_id, tenant_id, product_id, actor_id, source, request_id, occurred_at)
		VALUES ($1, $2, NULL, $3, $4, $5, $6, $7, $8, $9, $10)
		ON CONFLICT (tenant_id, event_id) WHERE tenant_id IS NOT NULL AND event_id IS NOT NULL DO NOTHING
		RETURNING created_at`

	var recordedAt time.Time
	status := "recorded"
	err = tx.QueryRowContext(ctx, insertQuery,
		uuid.NewString(), action, encoded, eventID, tenantID,
		strings.TrimSpace(event.ProductID), strings.TrimSpace(event.ActorID),
		strings.TrimSpace(event.Source), strings.TrimSpace(event.RequestID), occurred,
	).Scan(&recordedAt)
	if errors.Is(err, sql.ErrNoRows) {
		status = "duplicate"
		if qErr := tx.QueryRowContext(ctx, `
			SELECT created_at FROM public.audit_logs
			WHERE tenant_id = $1 AND event_id = $2`, tenantID, eventID).Scan(&recordedAt); qErr != nil {
			return nil, false, qErr
		}
	} else if err != nil {
		return nil, false, err
	}

	res := &CoreAuditWriteResult{
		EventID:    eventID,
		TenantID:   tenantID,
		Status:     status,
		RecordedAt: recordedAt.UTC(),
	}
	respBody, err := json.Marshal(res)
	if err != nil {
		return nil, false, err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO public.core_idempotency_keys
			(tenant_id, operation, idempotency_key, payload_digest, status_code, response_body, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		tenantID, "audit.events", idemKey, payloadDigest, http.StatusCreated, respBody, recordedAt.UTC(),
	); err != nil {
		return nil, false, err
	}

	if err := tx.Commit(); err != nil {
		return nil, false, err
	}
	return res, false, nil
}

func (s *postgresStore) ListCoreAuditEvents(ctx context.Context, filter CoreAuditListFilter) (*CoreAuditListResult, error) {
	cursorTime, cursorID, err := decodeCoreAuditCursor(filter.Cursor)
	if err != nil {
		return nil, err
	}

	limit := filter.Limit
	if limit <= 0 {
		limit = CoreAuditDefaultLimit
	}
	if limit > CoreAuditMaxLimit {
		limit = CoreAuditMaxLimit
	}

	args := make([]any, 0, 9)
	args = append(args, strings.TrimSpace(filter.TenantID))
	conditions := []string{"tenant_id = $1"}

	if productID := strings.TrimSpace(filter.ProductID); productID != "" {
		args = append(args, productID)
		conditions = append(conditions, fmt.Sprintf("product_id = $%d", len(args)))
	}
	if actorID := strings.TrimSpace(filter.ActorID); actorID != "" {
		args = append(args, actorID)
		conditions = append(conditions, fmt.Sprintf("actor_id = $%d", len(args)))
	}
	if actionPrefix := strings.TrimSpace(filter.ActionPrefix); actionPrefix != "" {
		args = append(args, escapeLikePrefix(actionPrefix)+"%")
		conditions = append(conditions, fmt.Sprintf("action LIKE $%d ESCAPE '\\'", len(args)))
	}
	if filter.From != nil {
		args = append(args, filter.From.UTC())
		conditions = append(conditions, fmt.Sprintf("COALESCE(occurred_at, created_at) >= $%d", len(args)))
	}
	if filter.To != nil {
		args = append(args, filter.To.UTC())
		conditions = append(conditions, fmt.Sprintf("COALESCE(occurred_at, created_at) < $%d", len(args)))
	}
	if cursorID != "" {
		args = append(args, cursorTime, cursorID)
		conditions = append(conditions, fmt.Sprintf("(COALESCE(occurred_at, created_at), uuid::text) < ($%d, $%d)", len(args)-1, len(args)))
	}

	args = append(args, limit+1)
	query := fmt.Sprintf(`
		SELECT uuid::text, action, COALESCE(actor_uuid::text, ''), details, created_at,
		       COALESCE(event_id, ''), COALESCE(tenant_id, ''), COALESCE(product_id, ''),
		       COALESCE(actor_id, ''), COALESCE(source, ''), COALESCE(request_id, ''), occurred_at
		FROM public.audit_logs
		WHERE %s
		ORDER BY COALESCE(occurred_at, created_at) DESC, uuid DESC
		LIMIT $%d`, strings.Join(conditions, " AND "), len(args))

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	type row struct {
		uuid  string
		ts    time.Time
		event CoreAuditEvent
	}
	fetched := make([]row, 0, limit+1)
	for rows.Next() {
		var (
			entry      AuditLog
			detailsRaw []byte
			occurredAt sql.NullTime
		)
		if err := rows.Scan(
			&entry.UUID, &entry.Action, &entry.ActorUUID, &detailsRaw, &entry.CreatedAt,
			&entry.EventID, &entry.TenantID, &entry.ProductID, &entry.ActorID, &entry.Source, &entry.RequestID, &occurredAt,
		); err != nil {
			return nil, err
		}
		if occurredAt.Valid {
			t := occurredAt.Time.UTC()
			entry.OccurredAt = &t
		}
		if len(detailsRaw) > 0 {
			if err := json.Unmarshal(detailsRaw, &entry.Details); err != nil {
				return nil, fmt.Errorf("decode audit details for %s: %w", entry.UUID, err)
			}
		}
		ev := auditLogToCoreEvent(&entry)
		fetched = append(fetched, row{uuid: entry.UUID, ts: ev.OccurredAt, event: ev})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	hasMore := len(fetched) > limit
	if hasMore {
		fetched = fetched[:limit]
	}
	items := make([]CoreAuditEvent, 0, len(fetched))
	for _, r := range fetched {
		items = append(items, r.event)
	}
	var nextCursor *string
	if hasMore && len(fetched) > 0 {
		last := fetched[len(fetched)-1]
		c := encodeCoreAuditCursor(last.ts, last.uuid)
		nextCursor = &c
	}
	return &CoreAuditListResult{
		Items:      items,
		NextCursor: nextCursor,
		HasMore:    hasMore,
	}, nil
}
