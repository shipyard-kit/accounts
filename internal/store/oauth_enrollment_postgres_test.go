package store

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestOAuthEnrollmentPostgresAtomic(t *testing.T) {
	dsn := os.Getenv("ACCOUNTS_OAUTH_TEST_DSN")
	if dsn == "" {
		t.Skip("set ACCOUNTS_OAUTH_TEST_DSN for the isolated OAuth fixture")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil || cfg.Database != "oauth_enrollment_test" || cfg.User != "xc_oauth_business" ||
		!strings.HasPrefix(filepath.Base(cfg.Host), "xc-oauth-pg.") {
		t.Fatal("OAuth test requires an isolated OAuth fixture socket and role")
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	st := &postgresStore{db: db}

	inviter := &User{Name: "oauth-fixture-inviter", Email: "inviter@example.invalid", Active: true}
	if err := st.CreateUser(ctx, inviter); err != nil {
		t.Fatal(err)
	}
	if _, err := st.EnsureReferralCode(ctx, inviter.ID, "INVITE2026"); err != nil {
		t.Fatal(err)
	}
	create := func(name, externalID, code string) (*User, error) {
		user := &User{Name: name, Email: name + "@example.invalid", EmailVerified: true, Active: true}
		identity := &Identity{Provider: "github", ExternalID: externalID}
		return user, st.CreateOAuthUser(ctx, user, identity, code)
	}
	if _, err := create("failed-attribution", "retryable", "MISSING2026"); err == nil {
		t.Fatal("invalid referral must roll back the local user and identity")
	}
	if _, err := st.GetUserByEmail(ctx, "failed-attribution@example.invalid"); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("user survived failed attribution: %v", err)
	}
	if _, err := st.GetOAuthIdentityUserID(ctx, "github", "retryable"); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("identity survived failed attribution: %v", err)
	}
	user, err := create("confirmed-invitee", "retryable", "INVITE2026")
	if err != nil {
		t.Fatal(err)
	}
	if owner, err := st.GetReferralReferrer(ctx, user.ID); err != nil || owner != inviter.ID {
		t.Fatalf("referral owner=%q err=%v", owner, err)
	}
	if owner, err := st.GetOAuthIdentityUserID(ctx, "github", "retryable"); err != nil || owner != user.ID {
		t.Fatalf("identity owner=%q err=%v", owner, err)
	}
	if _, err := create("duplicate-provider", "retryable", "INVITE2026"); err == nil {
		t.Fatal("the same provider identity cannot create another local user")
	}
	if _, err := st.GetUserByEmail(ctx, "duplicate-provider@example.invalid"); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("duplicate provider attempt left a local user: %v", err)
	}

	expires := time.Now().Add(time.Minute)
	const key = "oauth:enrollment:fixture"
	if err := st.CreateOAuthExchangeCode(ctx, key, "pending", expires, expires); err != nil {
		t.Fatal(err)
	}
	if state, _, found, err := st.ReadOAuthEnrollment(ctx, key); err != nil || !found || state != "pending" {
		t.Fatalf("enrollment record=%q err=%v", state, err)
	}
	if ok, err := st.UpdateOAuthEnrollment(ctx, key, "pending", "claimed"); err != nil || !ok {
		t.Fatalf("first enrollment claim: %v %v", ok, err)
	}
	if ok, err := st.UpdateOAuthEnrollment(ctx, key, "pending", "claimed"); err != nil || ok {
		t.Fatalf("second enrollment claim: %v %v", ok, err)
	}
}
