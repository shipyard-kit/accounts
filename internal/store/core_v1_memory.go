package store

import (
	"context"
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
)

func (s *memoryStore) GetCoreEntitlement(ctx context.Context, tenantID, productID string) (*CoreEntitlementDecision, error) {
	_ = ctx
	s.mu.RLock()
	defer s.mu.RUnlock()

	key := strings.TrimSpace(tenantID) + "|" + strings.TrimSpace(productID)
	cur, ok := s.coreEntitlements[key]
	if !ok || cur == nil {
		return nil, ErrCoreEntitlementNotFound
	}
	return cloneCoreEntitlement(cur), nil
}

func (s *memoryStore) GetCoreIdempotencyKey(ctx context.Context, tenantID, operation, key string) (*CoreIdempotencyRecord, error) {
	_ = ctx
	s.mu.RLock()
	defer s.mu.RUnlock()

	idemKey := strings.TrimSpace(tenantID) + "|" + strings.TrimSpace(operation) + "|" + strings.TrimSpace(key)
	rec, ok := s.coreIdempotency[idemKey]
	if !ok || rec == nil {
		return nil, nil
	}
	cp := *rec
	cp.ResponseBody = append(json.RawMessage(nil), rec.ResponseBody...)
	return &cp, nil
}

func (s *memoryStore) MutateCoreEntitlement(ctx context.Context, req CoreEntitlementMutationRequest) (*CoreEntitlementDecision, bool, error) {
	_ = ctx
	s.mu.Lock()
	defer s.mu.Unlock()

	tenantID := strings.TrimSpace(req.TenantID)
	productID := strings.TrimSpace(req.ProductID)
	idemKey := tenantID + "|" + strings.TrimSpace(req.Operation) + "|" + strings.TrimSpace(req.IdempotencyKey)

	if prev, ok := s.coreIdempotency[idemKey]; ok && prev != nil {
		if prev.PayloadDigest != req.PayloadDigest {
			return nil, false, ErrCoreIdempotencyConflict
		}
		var decision CoreEntitlementDecision
		if err := json.Unmarshal(prev.ResponseBody, &decision); err != nil {
			return nil, false, err
		}
		return &decision, true, nil
	}

	entKey := tenantID + "|" + productID
	cur := s.coreEntitlements[entKey]
	var curVersion int64
	var before map[string]any
	if cur != nil {
		curVersion = cur.DecisionVersion
		before = map[string]any{
			"status":           cur.Status,
			"decision_version": cur.DecisionVersion,
		}
	}

	// Reject late mutations whose precondition is older than the current
	// decision_version, INCLUDING un-preconditioned (0) late events when a
	// decision already exists.
	if curVersion > 0 && req.ExpectedMinDecisionVersion < curVersion {
		return nil, false, ErrCoreStaleDecisionVersion
	}

	now := req.EffectiveAt.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	next := &CoreEntitlementDecision{
		TenantID:        tenantID,
		ProductID:       productID,
		Status:          req.Status,
		AllowedActions:  append([]string(nil), req.AllowedActions...),
		Quotas:          req.Quotas,
		ValidUntil:      req.ValidUntil,
		Source:          req.Source,
		DecisionVersion: curVersion + 1,
		UpdatedAt:       now,
	}
	if next.AllowedActions == nil {
		next.AllowedActions = []string{}
	}
	if next.Quotas == nil {
		next.Quotas = map[string]CoreQuotaAllowance{}
	}
	next = cloneCoreEntitlement(next)
	s.coreEntitlements[entKey] = next

	auditDetails := map[string]any{
		"target_id": tenantID,
		"reason":    req.Reason,
		"before":    before,
		"after": map[string]any{
			"status":           next.Status,
			"decision_version": next.DecisionVersion,
		},
	}
	auditAction := req.AuditAction
	if auditAction == "" {
		auditAction = req.Operation
	}
	occurred := now
	s.appendAuditLogLocked(&AuditLog{
		UUID:       uuid.NewString(),
		Action:     auditAction,
		EventID:    "evt_" + uuid.NewString(),
		TenantID:   tenantID,
		ProductID:  productID,
		ActorID:    req.ActorID,
		Source:     "accounts",
		RequestID:  req.RequestID,
		OccurredAt: &occurred,
		Details:    auditDetails,
		CreatedAt:  now,
	})

	body, err := json.Marshal(next)
	if err != nil {
		return nil, false, err
	}
	s.coreIdempotency[idemKey] = &CoreIdempotencyRecord{
		TenantID:       tenantID,
		Operation:      strings.TrimSpace(req.Operation),
		IdempotencyKey: strings.TrimSpace(req.IdempotencyKey),
		PayloadDigest:  req.PayloadDigest,
		StatusCode:     http.StatusOK,
		ResponseBody:   body,
		CreatedAt:      now,
	}

	return cloneCoreEntitlement(next), false, nil
}

func (s *memoryStore) IngestCoreUsageEvents(ctx context.Context, idempotencyKey, payloadDigest, requestID string, events []CoreUsageEvent) (*CoreUsageBatchResult, bool, error) {
	_ = ctx
	s.mu.Lock()
	defer s.mu.Unlock()

	scope := coreUsageBatchTenantScope(events)
	idemKey := scope + "|usage.events|" + strings.TrimSpace(idempotencyKey)

	if prev, ok := s.coreIdempotency[idemKey]; ok && prev != nil {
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
		key := strings.TrimSpace(ev.TenantID) + "|" + strings.TrimSpace(ev.ProductID) + "|" + strings.TrimSpace(ev.EventID)
		if _, exists := s.coreUsageEvents[key]; exists {
			res.DuplicateCount++
			res.Results = append(res.Results, CoreUsageEventItemResult{
				EventID: ev.EventID,
				Status:  "duplicate",
			})
			continue
		}
		evCopy := ev
		if ev.Dimensions != nil {
			evCopy.Dimensions = make(map[string]string, len(ev.Dimensions))
			for k, v := range ev.Dimensions {
				evCopy.Dimensions[k] = v
			}
		}
		s.coreUsageEvents[key] = &evCopy
		res.AcceptedCount++
		res.Results = append(res.Results, CoreUsageEventItemResult{
			EventID: ev.EventID,
			Status:  "accepted",
		})
	}

	if res.RejectedCount > 0 {
		res.StatusCode = http.StatusMultiStatus
	} else {
		res.StatusCode = http.StatusOK
	}

	body, err := json.Marshal(res)
	if err != nil {
		return nil, false, err
	}
	s.coreIdempotency[idemKey] = &CoreIdempotencyRecord{
		TenantID:       scope,
		Operation:      "usage.events",
		IdempotencyKey: strings.TrimSpace(idempotencyKey),
		PayloadDigest:  payloadDigest,
		StatusCode:     res.StatusCode,
		ResponseBody:   body,
		CreatedAt:      time.Now().UTC(),
	}
	return res, false, nil
}

func (s *memoryStore) RecordCoreAuditEvent(ctx context.Context, idempotencyKey, payloadDigest string, event *CoreAuditEvent) (*CoreAuditWriteResult, bool, error) {
	_ = ctx
	s.mu.Lock()
	defer s.mu.Unlock()

	tenantID := strings.TrimSpace(event.TenantID)
	eventID := strings.TrimSpace(event.EventID)
	idemKey := tenantID + "|audit.events|" + strings.TrimSpace(idempotencyKey)

	if prev, ok := s.coreIdempotency[idemKey]; ok && prev != nil {
		if prev.PayloadDigest != payloadDigest {
			return nil, false, ErrCoreIdempotencyConflict
		}
		var result CoreAuditWriteResult
		if err := json.Unmarshal(prev.ResponseBody, &result); err != nil {
			return nil, false, err
		}
		return &result, true, nil
	}

	now := time.Now().UTC()
	status := "recorded"
	recordedAt := now
	for _, existing := range s.auditLogs {
		if existing != nil && existing.TenantID == tenantID && existing.EventID == eventID {
			status = "duplicate"
			recordedAt = existing.CreatedAt.UTC()
			break
		}
	}

	if status == "recorded" {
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
		occurred := event.OccurredAt.UTC()
		if occurred.IsZero() {
			occurred = now
		}
		action := strings.TrimSpace(event.Action)
		if action == "" {
			action = "audit.event"
		}
		s.appendAuditLogLocked(&AuditLog{
			UUID:       uuid.NewString(),
			Action:     action,
			EventID:    eventID,
			TenantID:   tenantID,
			ProductID:  strings.TrimSpace(event.ProductID),
			ActorID:    strings.TrimSpace(event.ActorID),
			Source:     strings.TrimSpace(event.Source),
			RequestID:  strings.TrimSpace(event.RequestID),
			OccurredAt: &occurred,
			Details:    details,
			CreatedAt:  now,
		})
	}

	res := &CoreAuditWriteResult{
		EventID:    eventID,
		TenantID:   tenantID,
		Status:     status,
		RecordedAt: recordedAt,
	}
	body, err := json.Marshal(res)
	if err != nil {
		return nil, false, err
	}
	s.coreIdempotency[idemKey] = &CoreIdempotencyRecord{
		TenantID:       tenantID,
		Operation:      "audit.events",
		IdempotencyKey: strings.TrimSpace(idempotencyKey),
		PayloadDigest:  payloadDigest,
		StatusCode:     http.StatusCreated,
		ResponseBody:   body,
		CreatedAt:      now,
	}
	return res, false, nil
}

func (s *memoryStore) ListCoreAuditEvents(ctx context.Context, filter CoreAuditListFilter) (*CoreAuditListResult, error) {
	_ = ctx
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

	s.mu.RLock()
	defer s.mu.RUnlock()

	type row struct {
		ts    time.Time
		uuid  string
		event CoreAuditEvent
	}
	tenantID := strings.TrimSpace(filter.TenantID)
	productID := strings.TrimSpace(filter.ProductID)
	actorID := strings.TrimSpace(filter.ActorID)
	actionPrefix := strings.TrimSpace(filter.ActionPrefix)

	matched := make([]row, 0)
	for _, entry := range s.auditLogs {
		if entry == nil || entry.TenantID != tenantID {
			continue
		}
		ev := auditLogToCoreEvent(entry)
		if productID != "" && ev.ProductID != productID {
			continue
		}
		if actorID != "" && ev.ActorID != actorID {
			continue
		}
		if actionPrefix != "" && !strings.HasPrefix(ev.Action, actionPrefix) {
			continue
		}
		if filter.From != nil && ev.OccurredAt.Before(filter.From.UTC()) {
			continue
		}
		if filter.To != nil && !ev.OccurredAt.Before(filter.To.UTC()) {
			continue
		}
		if cursorID != "" {
			if ev.OccurredAt.After(cursorTime) {
				continue
			}
			if ev.OccurredAt.Equal(cursorTime) && entry.UUID >= cursorID {
				continue
			}
		}
		matched = append(matched, row{ts: ev.OccurredAt, uuid: entry.UUID, event: ev})
	}

	sort.Slice(matched, func(i, j int) bool {
		if !matched[i].ts.Equal(matched[j].ts) {
			return matched[i].ts.After(matched[j].ts)
		}
		return matched[i].uuid > matched[j].uuid
	})

	hasMore := len(matched) > limit
	if hasMore {
		matched = matched[:limit]
	}

	items := make([]CoreAuditEvent, 0, len(matched))
	for _, r := range matched {
		items = append(items, r.event)
	}
	var nextCursor *string
	if hasMore && len(matched) > 0 {
		last := matched[len(matched)-1]
		c := encodeCoreAuditCursor(last.ts, last.uuid)
		nextCursor = &c
	}
	return &CoreAuditListResult{
		Items:      items,
		NextCursor: nextCursor,
		HasMore:    hasMore,
	}, nil
}
