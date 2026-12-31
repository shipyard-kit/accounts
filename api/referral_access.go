package api

import (
	"os"
	"strings"
)

type referralAccess struct {
	internal bool
	emails   []string
}

func currentReferralAccess() referralAccess {
	mode := os.Getenv("XCONNECT_REFERRAL_ACCESS")
	return referralAccess{
		internal: mode != "" && mode != "public",
		emails:   strings.Split(os.Getenv("XCONNECT_REFERRAL_ALLOWED_EMAILS"), ","),
	}
}

func (a referralAccess) permits(email string) bool {
	if !a.internal {
		return true
	}
	email = strings.TrimSpace(email)
	for _, allowed := range a.emails {
		if email != "" && strings.EqualFold(email, strings.TrimSpace(allowed)) {
			return true
		}
	}
	return false
}
