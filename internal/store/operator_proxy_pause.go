package store

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"strconv"
	"strings"
	"time"
)

var ErrProxyQuotaExhausted = errors.New("proxy access paused by exhausted quota")

func DualBucketProGateEnabled() bool {
	enabled, _ := strconv.ParseBool(strings.TrimSpace(os.Getenv("DUAL_BUCKET_PRO_GATE_ENABLED")))
	return enabled
}

func (q *AccountQuotaState) ProxyPaused() bool {
	return q != nil && (q.OperatorPaused || q.ProxyAccessState == "paused")
}

func (q *AccountQuotaState) keepOperatorProxyPause() {
	if q.ProxyAccessState != "paused" {
		q.QuotaExhaustedPause = false
	}
	if q.OperatorPaused {
		q.ProxyAccessState = "paused"
	}
}

func (s *postgresStore) SetOperatorProxyPause(ctx context.Context, id string, paused bool, audit *AuditLog) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", id); err != nil {
		return err
	}

	var before, quotaPaused bool
	state := "active"
	err = tx.QueryRowContext(ctx, `SELECT operator_paused, quota_exhausted_pause, proxy_access_state
		FROM account_quota_states WHERE account_uuid=$1 FOR UPDATE`, id).Scan(&before, &quotaPaused, &state)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if !paused && !before && quotaPaused {
		return ErrProxyQuotaExhausted
	}
	// An explicit, audited resume can clear a legacy pause. A known quota
	// block is lifted only by quota reconciliation.
	next := state
	if paused {
		next = "paused"
	} else if !quotaPaused {
		next = "active"
	}
	if before == paused && next == state {
		return tx.Commit()
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO account_quota_states
		(account_uuid, operator_paused, proxy_access_state, remaining_included_quota, remaining_high_speed_quota)
		SELECT $1,$2,$3,COALESCE(p.included_quota_bytes,0),COALESCE(p.high_speed_quota_bytes,0)
		FROM (SELECT 1) seed LEFT JOIN account_billing_profiles p ON p.account_uuid=$1
		ON CONFLICT (account_uuid) DO UPDATE SET operator_paused=EXCLUDED.operator_paused,
			proxy_access_state=EXCLUDED.proxy_access_state,updated_at=now()`, id, paused, next); err != nil {
		return err
	}
	operatorProxyPauseAudit(audit, before, paused, state, next)
	if err := insertAuditLog(ctx, tx, audit); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *memoryStore) SetOperatorProxyPause(ctx context.Context, id string, paused bool, audit *AuditLog) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	q := s.accountQuotaStates[id]
	if q == nil {
		if !paused {
			return nil
		}
		q = &AccountQuotaState{AccountUUID: id, ProxyAccessState: "active", SuspendState: "active", ThrottleState: "normal", EffectiveAt: time.Now().UTC()}
		if profile := s.accountBillingProfiles[id]; profile != nil {
			q.RemainingIncludedQuota = profile.IncludedQuotaBytes
			q.RemainingHighSpeedQuota = profile.HighSpeedQuotaBytes
		}
		s.accountQuotaStates[id] = q
	}
	if !paused && !q.OperatorPaused && q.QuotaExhaustedPause {
		return ErrProxyQuotaExhausted
	}
	next := q.ProxyAccessState
	if paused {
		next = "paused"
	} else if !q.QuotaExhaustedPause {
		next = "active"
	}
	if q.OperatorPaused == paused && q.ProxyAccessState == next {
		return nil
	}
	operatorProxyPauseAudit(audit, q.OperatorPaused, paused, q.ProxyAccessState, next)
	q.OperatorPaused = paused
	q.ProxyAccessState = next
	q.UpdatedAt = time.Now().UTC()
	s.appendAuditLogLocked(audit)
	return nil
}

func operatorProxyPauseAudit(audit *AuditLog, before, after bool, beforeState, afterState string) {
	audit.Details["before"] = map[string]any{"operator_paused": before, "proxy_access_state": beforeState}
	audit.Details["after"] = map[string]any{"operator_paused": after, "proxy_access_state": afterState}
}
