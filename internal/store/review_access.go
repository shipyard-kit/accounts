package store

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"slices"
	"strings"
	"time"
)

const ReviewEmail = "review@svc.plus"
const ReviewGroup = "Review"

// Reserve both sides of the binding. A missing pin, email change or removed
// group must never restore access via free tiers or node email allowances.
func IsReviewTarget(u *User) bool {
	return u != nil && (strings.EqualFold(strings.TrimSpace(u.Email), ReviewEmail) || (matchesReviewPin(u.ID)))
}

func ReviewAccessDisabled(u *User) bool {
	return ReviewAccessDisabledAt(u, time.Now().UTC())
}

func ReviewAccessDisabledAt(u *User, now time.Time) bool {
	return IsReviewTarget(u) && !HasReviewAccessAt(u, now)
}

// ReviewAccessWindowActive checks optional admin-configured start/end UTC dates.
// When neither bound is set, access stays active as long as the Review group
// is present; when set, access is active only within [ValidFrom, ValidUntil]
// (inclusive of the end date UTC).
func ReviewAccessWindowActive(u *User, now time.Time) bool {
	if u == nil {
		return false
	}
	now = now.UTC()
	if u.SubscriptionValidFrom != nil && now.Before(u.SubscriptionValidFrom.UTC()) {
		return false
	}
	if u.SubscriptionValidUntil != nil {
		end := u.SubscriptionValidUntil.UTC()
		expiresAt := time.Date(end.Year(), end.Month(), end.Day()+1, 0, 0, 0, 0, time.UTC)
		if !now.Before(expiresAt) {
			return false
		}
	}
	return true
}

func HasReviewAccess(u *User) bool {
	return HasReviewAccessAt(u, time.Now().UTC())
}

func HasReviewAccessAt(u *User, now time.Time) bool {
	return IsReviewIdentity(u) && slices.Contains(u.Groups, ReviewGroup) && ReviewAccessWindowActive(u, now)
}

// Password rotation remains available after the network grant is revoked.
func IsReviewIdentity(u *User) bool {
	return u != nil && u.Active && u.ArchivedAt == nil && u.EmailVerified &&
		strings.EqualFold(strings.TrimSpace(u.Email), ReviewEmail) &&
		matchesReviewPin(u.ID)
}

func matchesReviewPin(id string) bool {
	pin := os.Getenv("XCONNECT_REVIEW_ACCOUNT_UUID_SHA256")
	if id == "" || len(pin) != sha256.Size*2 {
		return false
	}
	digest := sha256.Sum256([]byte(id))
	return pin == hex.EncodeToString(digest[:])
}
