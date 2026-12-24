package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

const (
	SandboxTrialDuration               = 7 * 24 * time.Hour
	SandboxTrialQuotaBytes       int64 = 5_000_000_000 // decimal 5GB
	SandboxTrialStatusActive           = "active"
	SandboxTrialStatusExpired          = "expired"
	SandboxTrialStatusRevoked          = "revoked"
	SandboxTrialEndReasonTime          = "time_limit"
	SandboxTrialEndReasonQuota         = "quota_exceeded"
	SandboxTrialEndReasonRevoked       = "revoked"
)

var ErrSandboxTrialNotFound = errors.New("sandbox trial not found")

// SandboxTrial represents the single, immutable account-level Apple IAP Sandbox trial.
// Entitlement ends as soon as either 7x24h OR 5,000,000,000 bytes is reached.
type SandboxTrial struct {
	UserID                string
	Status                string
	StartedAt             time.Time
	ExpiresAt             time.Time
	QuotaBytes            int64
	UsedBytes             int64
	EndedAt               *time.Time
	EndReason             string
	OriginalTransactionID string
	CreatedAt             time.Time
	UpdatedAt             time.Time
}

// CheckSandboxTrial returns true only if the trial is active and within both
// the 7-day duration window and the 5GB decimal traffic quota.
func CheckSandboxTrial(trial *SandboxTrial, now time.Time) bool {
	if trial == nil || trial.Status != SandboxTrialStatusActive {
		return false
	}
	nowUTC := now.UTC()
	limitEnd := trial.StartedAt.UTC().Add(SandboxTrialDuration)
	if !nowUTC.Before(limitEnd) {
		return false
	}
	if !trial.ExpiresAt.IsZero() && !nowUTC.Before(trial.ExpiresAt.UTC()) {
		return false
	}
	quota := trial.QuotaBytes
	if quota <= 0 {
		quota = SandboxTrialQuotaBytes
	}
	return trial.UsedBytes < quota
}

// EvaluateEndReason returns the reason the trial should end at now, or "" if still valid.
func (t *SandboxTrial) EvaluateEndReason(now time.Time) string {
	if t == nil {
		return ""
	}
	if t.Status == SandboxTrialStatusRevoked {
		return SandboxTrialEndReasonRevoked
	}
	nowUTC := now.UTC()
	if !nowUTC.Before(t.StartedAt.UTC().Add(SandboxTrialDuration)) || (!t.ExpiresAt.IsZero() && !nowUTC.Before(t.ExpiresAt.UTC())) {
		return SandboxTrialEndReasonTime
	}
	quota := t.QuotaBytes
	if quota <= 0 {
		quota = SandboxTrialQuotaBytes
	}
	if t.UsedBytes >= quota {
		return SandboxTrialEndReasonQuota
	}
	return ""
}

func cloneSandboxTrial(src *SandboxTrial) *SandboxTrial {
	if src == nil {
		return nil
	}
	cp := *src
	if src.EndedAt != nil {
		ended := src.EndedAt.UTC()
		cp.EndedAt = &ended
	}
	return &cp
}

func normalizeNewSandboxTrial(in *SandboxTrial) (*SandboxTrial, error) {
	if in == nil || strings.TrimSpace(in.UserID) == "" {
		return nil, errors.New("sandbox trial user_id is required")
	}
	cp := cloneSandboxTrial(in)
	cp.UserID = strings.TrimSpace(cp.UserID)
	if cp.StartedAt.IsZero() {
		cp.StartedAt = time.Now().UTC()
	} else {
		cp.StartedAt = cp.StartedAt.UTC()
	}
	cp.ExpiresAt = cp.StartedAt.Add(SandboxTrialDuration)
	if cp.QuotaBytes <= 0 {
		cp.QuotaBytes = SandboxTrialQuotaBytes
	}
	if cp.UsedBytes < 0 {
		cp.UsedBytes = 0
	}
	if cp.Status == "" {
		cp.Status = SandboxTrialStatusActive
	}
	now := cp.StartedAt
	if cp.CreatedAt.IsZero() {
		cp.CreatedAt = now
	}
	if cp.UpdatedAt.IsZero() {
		cp.UpdatedAt = now
	}
	if reason := cp.EvaluateEndReason(cp.UpdatedAt); reason != "" && cp.Status == SandboxTrialStatusActive {
		cp.Status = SandboxTrialStatusExpired
		cp.EndReason = reason
		ended := cp.UpdatedAt
		cp.EndedAt = &ended
	}
	return cp, nil
}

func scanSandboxTrial(row interface{ Scan(...any) error }) (*SandboxTrial, error) {
	var t SandboxTrial
	var ended sql.NullTime
	err := row.Scan(
		&t.UserID,
		&t.Status,
		&t.StartedAt,
		&t.ExpiresAt,
		&t.QuotaBytes,
		&t.UsedBytes,
		&ended,
		&t.EndReason,
		&t.OriginalTransactionID,
		&t.CreatedAt,
		&t.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrSandboxTrialNotFound
		}
		return nil, err
	}
	t.StartedAt = t.StartedAt.UTC()
	t.ExpiresAt = t.ExpiresAt.UTC()
	t.CreatedAt = t.CreatedAt.UTC()
	t.UpdatedAt = t.UpdatedAt.UTC()
	if ended.Valid {
		v := ended.Time.UTC()
		t.EndedAt = &v
	}
	return &t, nil
}

const sandboxTrialSelectCols = `user_id, status, started_at, expires_at, quota_bytes, used_bytes, ended_at, end_reason, original_transaction_id, created_at, updated_at`

func (s *postgresStore) GetSandboxTrial(ctx context.Context, userID string) (*SandboxTrial, error) {
	uid := strings.TrimSpace(userID)
	if uid == "" {
		return nil, ErrSandboxTrialNotFound
	}
	row := s.projection(ctx).QueryRowContext(ctx,
		`SELECT `+sandboxTrialSelectCols+` FROM public.sandbox_trials WHERE user_id = $1`,
		uid,
	)
	return scanSandboxTrial(row)
}

func (s *postgresStore) CreateSandboxTrialOnce(ctx context.Context, trial *SandboxTrial) (*SandboxTrial, bool, error) {
	norm, err := normalizeNewSandboxTrial(trial)
	if err != nil {
		return nil, false, err
	}
	var res *SandboxTrial
	var inserted bool
	err = s.withProjectionTx(ctx, func(tx *sql.Tx) error {
		var ended any
		if norm.EndedAt != nil {
			ended = norm.EndedAt.UTC()
		}
		execRes, err := tx.ExecContext(ctx, `
			INSERT INTO public.sandbox_trials (
				user_id, status, started_at, expires_at, quota_bytes, used_bytes, ended_at, end_reason, original_transaction_id, created_at, updated_at
			) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
			ON CONFLICT (user_id) DO NOTHING`,
			norm.UserID, norm.Status, norm.StartedAt, norm.ExpiresAt,
			norm.QuotaBytes, norm.UsedBytes, ended, norm.EndReason,
			norm.OriginalTransactionID, norm.CreatedAt, norm.UpdatedAt,
		)
		if err != nil {
			return err
		}
		if n, _ := execRes.RowsAffected(); n > 0 {
			inserted = true
		}
		row := tx.QueryRowContext(ctx,
			`SELECT `+sandboxTrialSelectCols+` FROM public.sandbox_trials WHERE user_id = $1`,
			norm.UserID,
		)
		res, err = scanSandboxTrial(row)
		return err
	})
	return res, inserted, err
}

func (s *postgresStore) ConsumeSandboxTrialQuota(ctx context.Context, userID string, deltaBytes int64, now time.Time) (*SandboxTrial, bool, error) {
	uid := strings.TrimSpace(userID)
	if uid == "" {
		return nil, false, ErrSandboxTrialNotFound
	}
	nowUTC := now.UTC()
	if deltaBytes < 0 {
		deltaBytes = 0
	}
	var res *SandboxTrial
	var allowed bool
	err := s.withProjectionTx(ctx, func(tx *sql.Tx) error {
		row := tx.QueryRowContext(ctx,
			`SELECT `+sandboxTrialSelectCols+` FROM public.sandbox_trials WHERE user_id = $1 FOR UPDATE`,
			uid,
		)
		t, err := scanSandboxTrial(row)
		if err != nil {
			return err
		}
		t, allowed, err = applySandboxTrialQuotaDelta(t, deltaBytes, nowUTC)
		if err != nil {
			return err
		}
		var ended any
		if t.EndedAt != nil {
			ended = t.EndedAt.UTC()
		}
		_, err = tx.ExecContext(ctx, `
			UPDATE public.sandbox_trials
			SET status = $2, used_bytes = $3, ended_at = $4, end_reason = $5, updated_at = $6
			WHERE user_id = $1`,
			t.UserID, t.Status, t.UsedBytes, ended, t.EndReason, nowUTC,
		)
		if err != nil {
			return err
		}
		t.UpdatedAt = nowUTC
		res = t
		return nil
	})
	return res, allowed, err
}

func (s *postgresStore) ExpireSandboxTrial(ctx context.Context, userID, reason string, now time.Time) (*SandboxTrial, error) {
	uid := strings.TrimSpace(userID)
	if uid == "" {
		return nil, ErrSandboxTrialNotFound
	}
	status, endReason := normalizeSandboxEndReason(reason)
	nowUTC := now.UTC()
	var res *SandboxTrial
	err := s.withProjectionTx(ctx, func(tx *sql.Tx) error {
		row := tx.QueryRowContext(ctx,
			`UPDATE public.sandbox_trials
			 SET status = CASE WHEN status = 'active' THEN $2 ELSE status END,
			     ended_at = CASE WHEN status = 'active' THEN COALESCE(ended_at, $4) ELSE ended_at END,
			     end_reason = CASE WHEN status = 'active' THEN $3 ELSE end_reason END,
			     updated_at = CASE WHEN status = 'active' THEN $4 ELSE updated_at END
			 WHERE user_id = $1
			 RETURNING `+sandboxTrialSelectCols,
			uid, status, endReason, nowUTC,
		)
		var err error
		res, err = scanSandboxTrial(row)
		return err
	})
	return res, err
}

func normalizeSandboxEndReason(reason string) (status, endReason string) {
	switch strings.TrimSpace(reason) {
	case SandboxTrialEndReasonRevoked:
		return SandboxTrialStatusRevoked, SandboxTrialEndReasonRevoked
	case SandboxTrialEndReasonQuota:
		return SandboxTrialStatusExpired, SandboxTrialEndReasonQuota
	default:
		return SandboxTrialStatusExpired, SandboxTrialEndReasonTime
	}
}

func applySandboxTrialQuotaDelta(t *SandboxTrial, deltaBytes int64, nowUTC time.Time) (*SandboxTrial, bool, error) {
	if t.Status != SandboxTrialStatusActive {
		return t, false, nil
	}
	if reason := t.EvaluateEndReason(nowUTC); reason != "" {
		t.Status = SandboxTrialStatusExpired
		t.EndReason = reason
		if t.EndedAt == nil {
			ended := nowUTC
			t.EndedAt = &ended
		}
		t.UpdatedAt = nowUTC
		return t, false, nil
	}
	quota := t.QuotaBytes
	if quota <= 0 {
		quota = SandboxTrialQuotaBytes
	}
	nextUsed := t.UsedBytes + deltaBytes
	if nextUsed < t.UsedBytes { // overflow guard
		nextUsed = quota
	}
	if nextUsed >= quota {
		t.UsedBytes = quota
		t.Status = SandboxTrialStatusExpired
		t.EndReason = SandboxTrialEndReasonQuota
		if t.EndedAt == nil {
			ended := nowUTC
			t.EndedAt = &ended
		}
		t.UpdatedAt = nowUTC
		return t, false, nil
	}
	t.UsedBytes = nextUsed
	t.UpdatedAt = nowUTC
	return t, true, nil
}

func (s *memoryStore) GetSandboxTrial(ctx context.Context, userID string) (*SandboxTrial, error) {
	_ = ctx
	uid := strings.TrimSpace(userID)
	s.mu.RLock()
	defer s.mu.RUnlock()
	t, ok := s.sandboxTrials[uid]
	if !ok {
		return nil, ErrSandboxTrialNotFound
	}
	return cloneSandboxTrial(t), nil
}

func (s *memoryStore) CreateSandboxTrialOnce(ctx context.Context, trial *SandboxTrial) (*SandboxTrial, bool, error) {
	_ = ctx
	norm, err := normalizeNewSandboxTrial(trial)
	if err != nil {
		return nil, false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sandboxTrials == nil {
		s.sandboxTrials = make(map[string]*SandboxTrial)
	}
	if existing, ok := s.sandboxTrials[norm.UserID]; ok {
		return cloneSandboxTrial(existing), false, nil
	}
	s.sandboxTrials[norm.UserID] = cloneSandboxTrial(norm)
	return cloneSandboxTrial(norm), true, nil
}

func (s *memoryStore) ConsumeSandboxTrialQuota(ctx context.Context, userID string, deltaBytes int64, now time.Time) (*SandboxTrial, bool, error) {
	_ = ctx
	uid := strings.TrimSpace(userID)
	if deltaBytes < 0 {
		deltaBytes = 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	existing, ok := s.sandboxTrials[uid]
	if !ok {
		return nil, false, ErrSandboxTrialNotFound
	}
	updated, allowed, err := applySandboxTrialQuotaDelta(cloneSandboxTrial(existing), deltaBytes, now.UTC())
	if err != nil {
		return nil, false, err
	}
	s.sandboxTrials[uid] = cloneSandboxTrial(updated)
	return cloneSandboxTrial(updated), allowed, nil
}

func (s *memoryStore) ExpireSandboxTrial(ctx context.Context, userID, reason string, now time.Time) (*SandboxTrial, error) {
	_ = ctx
	uid := strings.TrimSpace(userID)
	status, endReason := normalizeSandboxEndReason(reason)
	nowUTC := now.UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	existing, ok := s.sandboxTrials[uid]
	if !ok {
		return nil, ErrSandboxTrialNotFound
	}
	if existing.Status == SandboxTrialStatusActive {
		existing.Status = status
		existing.EndReason = endReason
		if existing.EndedAt == nil {
			ended := nowUTC
			existing.EndedAt = &ended
		}
		existing.UpdatedAt = nowUTC
	}
	return cloneSandboxTrial(existing), nil
}
