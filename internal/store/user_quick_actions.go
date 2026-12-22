package store

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"
)

var (
	ErrUserGroupsChanged           = errors.New("account groups changed")
	ErrProxyRotationAlreadyApplied = errors.New("proxy UUID rotation already applied")
)

func (s *postgresStore) UpdateUserGroupsWithAudit(ctx context.Context, user *User, expectedGroups []string, audit *AuditLog) error {
	caps, err := s.capabilities(ctx)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	current, err := scanUser(tx.QueryRowContext(ctx, s.selectUserQuery(caps, "WHERE uuid = $1 FOR UPDATE"), user.ID))
	if err != nil {
		return err
	}
	if IsRootRole(current.Role) {
		return ErrUserProtected
	}
	if !slices.Equal(current.Groups, expectedGroups) {
		return ErrUserGroupsChanged
	}
	groups := normalizeStringSlice(PreserveRegistrationGroups(current.Groups, user.Groups))
	if slices.Equal(current.Groups, groups) {
		assignUser(user, current)
		return tx.Commit()
	}
	encoded, err := encodeStringSlice(groups)
	if err != nil {
		return err
	}
	if err := tx.QueryRowContext(ctx, "UPDATE users SET groups=$2, updated_at=now() WHERE uuid=$1 RETURNING updated_at", user.ID, encoded).Scan(&current.UpdatedAt); err != nil {
		return err
	}
	setQuickActionAudit(audit, "groups", current.Groups, groups)
	if err := insertAuditLog(ctx, tx, audit); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	current.Groups = groups
	assignUser(user, current)
	return nil
}

func (s *memoryStore) UpdateUserGroupsWithAudit(ctx context.Context, user *User, expectedGroups []string, audit *AuditLog) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	current := s.byID[user.ID]
	if current == nil {
		return ErrUserNotFound
	}
	if IsRootRole(current.Role) {
		return ErrUserProtected
	}
	if !slices.Equal(current.Groups, expectedGroups) {
		return ErrUserGroupsChanged
	}
	groups := normalizeStringSlice(PreserveRegistrationGroups(current.Groups, user.Groups))
	if !slices.Equal(current.Groups, groups) {
		setQuickActionAudit(audit, "groups", current.Groups, groups)
		current.Groups = cloneStringSlice(groups)
		current.UpdatedAt = time.Now().UTC()
		s.appendQuickActionAudit(audit)
	}
	assignUser(user, current)
	return nil
}

func (s *postgresStore) RotateProxyUUIDWithAudit(ctx context.Context, user *User, allowRoot bool, audit *AuditLog) error {
	caps, err := s.capabilities(ctx)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	current, err := scanUser(tx.QueryRowContext(ctx, s.selectUserQuery(caps, "WHERE uuid = $1 FOR UPDATE"), user.ID))
	if err != nil {
		return err
	}
	if IsRootRole(current.Role) && !allowRoot {
		return ErrUserProtected
	}
	if key, ok := audit.Details["request_id"].(string); ok {
		var applied bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM audit_logs WHERE action=$1
			AND actor_uuid=$2 AND details->>'target_uuid'=$3 AND details->>'request_id'=$4)`,
			audit.Action, audit.ActorUUID, user.ID, key).Scan(&applied); err != nil {
			return err
		}
		if applied {
			return ErrProxyRotationAlreadyApplied
		}
	}
	if _, err := tx.ExecContext(ctx, "UPDATE users SET proxy_uuid=$2, proxy_uuid_expires_at=$3, updated_at=now() WHERE uuid=$1", user.ID, user.ProxyUUID, user.ProxyUUIDExpiresAt); err != nil {
		return err
	}
	if err := rotateBridgeCredentialUUIDs(ctx, tx, user.ID, user.ProxyUUID); err != nil {
		return err
	}
	setQuickActionAudit(audit, "expires_at", current.ProxyUUIDExpiresAt, user.ProxyUUIDExpiresAt)
	if err := insertAuditLog(ctx, tx, audit); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *memoryStore) RotateProxyUUIDWithAudit(ctx context.Context, user *User, allowRoot bool, audit *AuditLog) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	current := s.byID[user.ID]
	if current == nil {
		return ErrUserNotFound
	}
	if IsRootRole(current.Role) && !allowRoot {
		return ErrUserProtected
	}
	if key, ok := audit.Details["request_id"].(string); ok {
		for _, previous := range s.auditLogs {
			if previous.Action == audit.Action && previous.ActorUUID == audit.ActorUUID &&
				previous.Details["target_uuid"] == user.ID && previous.Details["request_id"] == key {
				return ErrProxyRotationAlreadyApplied
			}
		}
	}
	setQuickActionAudit(audit, "expires_at", current.ProxyUUIDExpiresAt, user.ProxyUUIDExpiresAt)
	current.ProxyUUID = user.ProxyUUID
	current.ProxyUUIDExpiresAt = cloneTimePointer(user.ProxyUUIDExpiresAt)
	current.UpdatedAt = time.Now().UTC()
	s.appendQuickActionAudit(audit)
	return nil
}

func setQuickActionAudit(audit *AuditLog, field string, before, after any) {
	audit.Details["before"] = map[string]any{field: before}
	audit.Details["after"] = map[string]any{field: after}
}

func (s *memoryStore) appendQuickActionAudit(audit *AuditLog) {
	audit.UUID = uuid.NewString()
	audit.CreatedAt = time.Now().UTC()
	s.auditLogs = append(s.auditLogs, cloneAuditLog(audit))
}

// rotateBridgeCredentialUUIDs must run in the transaction that changes the
// account credential. Each active tenant credential remains independently unique.
func rotateBridgeCredentialUUIDs(ctx context.Context, tx *sql.Tx, userID, preferredUUID string) error {
	var exists bool
	if err := tx.QueryRowContext(ctx, "SELECT to_regclass('public.bridge_credentials') IS NOT NULL").Scan(&exists); err != nil || !exists {
		return err
	}
	rows, err := tx.QueryContext(ctx, `SELECT credential_uuid::text FROM public.bridge_credentials
		WHERE user_uuid=$1 AND status='active' ORDER BY tenant_id FOR UPDATE`, userID)
	if err != nil {
		return err
	}
	defer rows.Close()
	var credentials []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return err
		}
		credentials = append(credentials, id)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for i, previous := range credentials {
		next := preferredUUID
		if i != 0 {
			id, err := uuid.NewV7()
			if err != nil {
				return err
			}
			next = id.String()
		}
		if _, err := tx.ExecContext(ctx, `UPDATE public.bridge_credentials SET credential_uuid=$2, updated_at=now()
			WHERE credential_uuid=$1`, previous, next); err != nil {
			return err
		}
	}
	return nil
}
