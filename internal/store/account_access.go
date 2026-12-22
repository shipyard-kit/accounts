package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
)

// EmailOptionalRegistrationGroup records the policy used when creating a new
// account. It grants ordinary access, without asserting email ownership.
const EmailOptionalRegistrationGroup = "account:registration:email-optional"

func AccountAccessVerified(user *User) bool {
	if user == nil {
		return false
	}
	if user.EmailVerified {
		return true
	}
	for _, group := range user.Groups {
		if group == EmailOptionalRegistrationGroup {
			return true
		}
	}
	return false
}

// Generic group edits cannot grant or remove the registration policy marker
// or temporary Free node grants.
func PreserveRegistrationGroups(existing, requested []string) []string {
	result := make([]string, 0, len(requested)+1)
	for _, group := range requested {
		if group != EmailOptionalRegistrationGroup {
			result = append(result, group)
		}
	}
	for _, group := range existing {
		if group == EmailOptionalRegistrationGroup {
			result = append(result, group)
			break
		}
	}
	return PreserveAgentFreeGrantGroups(existing, result)
}

func activeStateAudit(id, actor string, before, active bool) *AuditLog {
	action := "account.user.deactivated"
	if active {
		action = "account.user.activated"
	}
	return &AuditLog{UUID: uuid.NewString(), Action: action, ActorUUID: actor, CreatedAt: time.Now().UTC(), Details: map[string]any{"targetAccountUuid": id, "target_uuid": id, "before": map[string]any{"active": before}, "after": map[string]any{"active": active}, "method": "administrator"}}
}

func reactivatedAccountAudit(id, actor, transitionID string, beforeActive bool, fromState string, at time.Time) *AuditLog {
	details := map[string]any{
		"targetAccountUuid": id,
		"target_uuid":       id,
		"before":            map[string]any{"active": beforeActive, "archived": true, "lifecycle_state": fromState},
		"after":             map[string]any{"active": true, "archived": false, "lifecycle_state": "active"},
		"reason":            "administrator reactivation",
		"method":            "administrator",
		"occurred_at":       at,
	}
	if transitionID != "" {
		details["transition_id"] = transitionID
	}
	return &AuditLog{
		UUID:      uuid.NewString(),
		Action:    "account.user.reactivated",
		ActorUUID: actor,
		CreatedAt: at,
		Details:   details,
	}
}

func (s *memoryStore) SetUserActiveWithAudit(ctx context.Context, id string, active bool, actor string, reasons ...string) error {
	if strings.TrimSpace(actor) == "" {
		return errors.New("administrator actor required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	user, ok := s.byID[id]
	if !ok {
		return ErrUserNotFound
	}
	if _, pending := s.accountDeletionRequests[id]; active && pending {
		return ErrAccountDeletionPending
	}
	if active && user.ArchivedAt != nil {
		now := time.Now().UTC()
		transitionID := uuid.NewString()
		entry := reactivatedAccountAudit(id, actor, transitionID, user.Active, "archived", now)
		if len(reasons) > 0 {
			entry.Details["reason"] = reasons[0]
		}
		user.Active = true
		user.ArchivedAt = nil
		user.LastActiveAt = &now
		user.UpdatedAt = now
		s.auditLogs = append(s.auditLogs, entry)
		return nil
	}
	if user.Active == active {
		return nil
	}
	entry := activeStateAudit(id, actor, user.Active, active)
	if len(reasons) > 0 {
		entry.Details["reason"] = reasons[0]
	}
	user.Active = active
	user.UpdatedAt = entry.CreatedAt
	s.auditLogs = append(s.auditLogs, entry)
	return nil
}

func (s *postgresStore) SetUserActiveWithAudit(ctx context.Context, id string, active bool, actor string, reasons ...string) error {
	if strings.TrimSpace(actor) == "" {
		return errors.New("administrator actor required")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var before bool
	var archived sql.NullTime
	if err := tx.QueryRowContext(ctx, `SELECT active, archived_at FROM users WHERE uuid = $1 FOR UPDATE`, id).Scan(&before, &archived); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrUserNotFound
		}
		return err
	}
	if active && archived.Valid {
		now := time.Now().UTC()
		var hasLastActiveAt, lifecycleReady bool
		if err := tx.QueryRowContext(ctx, `
			SELECT
			  EXISTS (
			    SELECT 1 FROM information_schema.columns
			    WHERE table_schema = 'public' AND table_name = 'users' AND column_name = 'last_active_at'
			  ),
			  (SELECT COUNT(*) = 6 FROM information_schema.columns
			   WHERE table_schema = 'public' AND table_name = 'users'
			     AND column_name IN ('account_lifecycle_state', 'account_lifecycle_changed_at',
			       'account_lifecycle_actor_type', 'account_lifecycle_actor_ref',
			       'account_lifecycle_reason', 'account_lifecycle_transition_id'))
			  AND to_regclass('public.account_lifecycle_events') IS NOT NULL`).
			Scan(&hasLastActiveAt, &lifecycleReady); err != nil {
			return err
		}

		fromState := "archived"
		transitionID := ""
		if lifecycleReady {
			if err := tx.QueryRowContext(ctx, `SELECT account_lifecycle_state FROM public.users WHERE uuid = $1`, id).Scan(&fromState); err != nil {
				return err
			}
			transitionID = uuid.NewString()
		}
		entry := reactivatedAccountAudit(id, actor, transitionID, before, fromState, now)
		if len(reasons) > 0 {
			entry.Details["reason"] = reasons[0]
		}
		details, err := json.Marshal(entry.Details)
		if err != nil {
			return err
		}

		if lifecycleReady {
			updateSQL := `
				UPDATE public.users
				SET active = TRUE,
				    archived_at = NULL,
				    updated_at = $1,
				    account_lifecycle_state = 'active',
				    account_lifecycle_changed_at = $1,
				    account_lifecycle_actor_type = 'admin',
				    account_lifecycle_actor_ref = $2,
				    account_lifecycle_reason = $3,
				    account_lifecycle_transition_id = $4
				WHERE uuid = $5`
			if hasLastActiveAt {
				updateSQL = `
				UPDATE public.users
				SET active = TRUE,
				    archived_at = NULL,
				    last_active_at = $1,
				    updated_at = $1,
				    account_lifecycle_state = 'active',
				    account_lifecycle_changed_at = $1,
				    account_lifecycle_actor_type = 'admin',
				    account_lifecycle_actor_ref = $2,
				    account_lifecycle_reason = $3,
				    account_lifecycle_transition_id = $4
				WHERE uuid = $5`
			}
			if _, err := tx.ExecContext(ctx, updateSQL, now, actor, entry.Details["reason"], transitionID, id); err != nil {
				return err
			}
			if fromState != "active" {
				if _, err := tx.ExecContext(ctx, `
					INSERT INTO public.account_lifecycle_events
					  (transition_id, user_uuid, from_state, to_state, actor_type, actor_ref, reason, metadata, occurred_at)
					VALUES ($1, $2, $3, 'active', 'admin', $4, $5, $6, $7)`,
					transitionID, id, fromState, actor, entry.Details["reason"], details, now); err != nil {
					return err
				}
			}
		} else {
			updateSQL := `UPDATE users SET active = TRUE, archived_at = NULL, updated_at = $1 WHERE uuid = $2`
			if hasLastActiveAt {
				updateSQL = `UPDATE users SET active = TRUE, archived_at = NULL, last_active_at = $1, updated_at = $1 WHERE uuid = $2`
			}
			if _, err := tx.ExecContext(ctx, updateSQL, now, id); err != nil {
				return err
			}
		}

		if _, err := tx.ExecContext(ctx, `INSERT INTO audit_logs (uuid, action, actor_uuid, details) VALUES ($1,$2,$3,$4)`, entry.UUID, entry.Action, entry.ActorUUID, details); err != nil {
			return err
		}
		return tx.Commit()
	}
	if before == active {
		return tx.Commit()
	}
	if _, err := tx.ExecContext(ctx, `UPDATE users SET active = $1, updated_at = now() WHERE uuid = $2`, active, id); err != nil {
		if isAccountDeletionLock(err) {
			return ErrAccountDeletionPending
		}
		return err
	}
	entry := activeStateAudit(id, actor, before, active)
	if len(reasons) > 0 {
		entry.Details["reason"] = reasons[0]
	}
	details, err := json.Marshal(entry.Details)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit_logs (uuid, action, actor_uuid, details) VALUES ($1,$2,$3,$4)`, entry.UUID, entry.Action, entry.ActorUUID, details); err != nil {
		return err
	}
	return tx.Commit()
}
