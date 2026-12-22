package store

import (
	"context"
	"database/sql"
	"errors"
	"sort"
	"strings"
	"time"
)

func (s *postgresStore) CreateOAuthUser(ctx context.Context, user *User, identity *Identity, referralCode string) error {
	if _, err := s.capabilities(ctx); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := s.createUser(ctx, user, tx); err != nil {
		return err
	}
	identity.UserID = user.ID
	if err := createIdentity(ctx, tx, identity); err != nil {
		return err
	}
	if referralCode != "" {
		if err := createReferralAttribution(ctx, tx, referralCode, user.ID, user.CreatedAt); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *memoryStore) CreateOAuthUser(_ context.Context, user *User, identity *Identity, referralCode string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := identity.Provider + ":" + identity.ExternalID
	if s.identities[key] != nil {
		return errors.New("identity already exists")
	}
	if err := s.createUserLocked(user); err != nil {
		return err
	}
	if referralCode != "" {
		if err := s.createReferralAttributionLocked(referralCode, user.ID, user.CreatedAt); err != nil {
			delete(s.byID, user.ID)
			delete(s.byEmail, strings.ToLower(user.Email))
			delete(s.byName, strings.ToLower(user.Name))
			return err
		}
	}
	identity.UserID = user.ID
	return s.createIdentityLocked(identity)
}

func (s *postgresStore) GetOAuthIdentityUserID(ctx context.Context, provider, externalID string) (string, error) {
	var id string
	err := s.db.QueryRowContext(ctx, `SELECT user_uuid::text FROM identities WHERE provider=$1 AND external_id=$2`, provider, externalID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrUserNotFound
	}
	return id, err
}

func (s *memoryStore) GetOAuthIdentityUserID(_ context.Context, provider, externalID string) (string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if identity := s.identities[provider+":"+externalID]; identity != nil {
		return identity.UserID, nil
	}
	return "", ErrUserNotFound
}

// ListOAuthIdentitiesByUser returns the external identities bound to a user,
// ordered by provider then creation time.
func (s *postgresStore) ListOAuthIdentitiesByUser(ctx context.Context, userID string) ([]Identity, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT user_uuid::text, provider, external_id, created_at FROM identities WHERE user_uuid = $1::uuid ORDER BY provider, created_at`, strings.TrimSpace(userID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Identity
	for rows.Next() {
		var identity Identity
		if err := rows.Scan(&identity.UserID, &identity.Provider, &identity.ExternalID, &identity.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, identity)
	}
	return out, rows.Err()
}

func (s *memoryStore) ListOAuthIdentitiesByUser(_ context.Context, userID string) ([]Identity, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []Identity
	for _, identity := range s.identities {
		if identity != nil && identity.UserID == userID {
			out = append(out, *identity)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Provider != out[j].Provider {
			return out[i].Provider < out[j].Provider
		}
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out, nil
}

// Enrollment records are short-lived OAuth artifacts with namespaced keys.
// A conditional update serializes sends, failed attempts, and completion
// across Accounts replicas without changing the account schema.
func (s *postgresStore) ReadOAuthEnrollment(ctx context.Context, key string) (string, time.Time, bool, error) {
	var payload string
	var expires time.Time
	err := s.db.QueryRowContext(ctx, `SELECT session_token, expires_at FROM oauth_exchange_codes WHERE code=$1 AND expires_at>now()`, key).Scan(&payload, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return "", time.Time{}, false, nil
	}
	return payload, expires, err == nil, err
}

func (s *postgresStore) UpdateOAuthEnrollment(ctx context.Context, key, previous, next string) (bool, error) {
	result, err := s.db.ExecContext(ctx, `UPDATE oauth_exchange_codes SET session_token=$3 WHERE code=$1 AND session_token=$2 AND expires_at>now()`, key, previous, next)
	if err != nil {
		return false, err
	}
	count, err := result.RowsAffected()
	return count == 1, err
}

func (s *memoryStore) ReadOAuthEnrollment(_ context.Context, key string) (string, time.Time, bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	record := s.oauthExchangeCodes[key]
	if record == nil || !time.Now().Before(record.ExpiresAt) {
		return "", time.Time{}, false, nil
	}
	return record.SessionToken, record.ExpiresAt, true, nil
}

func (s *memoryStore) UpdateOAuthEnrollment(_ context.Context, key, previous, next string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	record := s.oauthExchangeCodes[key]
	if record == nil || record.SessionToken != previous || !time.Now().Before(record.ExpiresAt) {
		return false, nil
	}
	record.SessionToken = next
	return true, nil
}
