//go:build integration

package api

import (
	"account/internal/store"
	schema "account/sql"
	"context"
	"database/sql"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
)

// Requires PostgreSQL 17 binaries on PATH. Never consume an external DSN.
func appleTestCluster(t *testing.T) (*sql.DB, string) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "iap-")
	if err != nil {
		t.Fatal(err)
	}
	data := dir + "/data"
	run := func(name string, args ...string) {
		cmd := exec.Command(name, args...)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "LC_ALL=C"}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v %s", name, err, out)
		}
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	run("initdb", "-D", data, "-U", "iap_admin", "-A", "trust", "-E", "UTF8", "--no-locale")
	run("pg_ctl", "-D", data, "-l", dir+"/log", "-o", "-h '' -k "+dir, "-w", "start")
	t.Cleanup(func() { run("pg_ctl", "-D", data, "-m", "immediate", "-w", "stop") })
	dsn := "host=" + dir + " port=5432 dbname=postgres sslmode=disable statement_timeout=8000 user="
	db, err := sql.Open("pgx", dsn+"iap_admin")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	artifact, _, err := schema.NativeArtifact()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(string(artifact)); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(`
 SET search_path TO public;
 REVOKE TEMP ON DATABASE postgres FROM PUBLIC;
 CREATE ROLE iap_writer LOGIN;
 CREATE ROLE iap_audit LOGIN;
 GRANT SELECT,INSERT,UPDATE ON users, subscriptions, subscription_records, sandbox_trials, account_billing_profiles, account_quota_states, billing_plans, referral_campaign_revisions TO iap_writer;
 GRANT USAGE ON SEQUENCE referral_campaign_revisions_revision_seq TO iap_writer;
 GRANT SELECT ON traffic_minute_buckets TO iap_writer;
 CREATE VIEW iap_counts AS SELECT count(*) AS receipts FROM subscriptions;
 GRANT SELECT ON iap_counts TO iap_audit;`); err != nil {
		t.Fatal(err)
	}
	audit, err := sql.Open("pgx", dsn+"iap_audit")
	if err != nil {
		t.Fatal(err)
	}
	defer audit.Close()
	var allowed bool
	if err = audit.QueryRow("SELECT receipts=0 AND NOT has_table_privilege('subscriptions','INSERT') FROM iap_counts").Scan(&allowed); err != nil || !allowed {
		t.Fatalf("audit access: %v %v", allowed, err)
	}
	for _, query := range []string{"UPDATE subscriptions SET status=status WHERE false", "SELECT email FROM users LIMIT 0"} {
		_, err := audit.Exec(query)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
			t.Fatalf("expected audit permission denial: %v", err)
		}
	}
	return db, dsn + "iap_writer"
}

func TestAppleIAPPostgres(t *testing.T) {
	db, dsn := appleTestCluster(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	execSQL := func(query string) { t.Helper(); _, err := db.Exec(query); must(err) }
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	connect := func() *handler {
		st, closeDB, err := store.New(ctx, store.Config{Driver: "postgres", DSN: dsn, MaxOpenConns: 1, MaxIdleConns: 1})
		must(err)
		t.Cleanup(func() { closeDB(context.Background()) })
		return &handler{store: st}
	}
	a, b := connect(), connect()
	u := seedActiveUser(t, a.store, "Apple", "iap@example.invalid", uuid.NewString())
	must(a.store.UpsertBillingPlan(ctx, &store.BillingPlan{PlanID: "PLUS", PackageName: "plus", IncludedQuotaBytes: 100, Active: true}))
	now := time.Now().UTC().Truncate(time.Millisecond)
	tx := appleTransaction{TransactionID: "1", OriginalTransactionID: "1", ProductID: appleProducts[0].ProductID, Environment: "Production", PurchaseDate: now.Add(-time.Minute).UnixMilli(), ExpiresDate: now.Add(time.Hour).UnixMilli(), SignedDate: now.UnixMilli(), AppAccountToken: u.ID}
	snapshot := func() string {
		var state string
		must(db.QueryRow(`SELECT jsonb_build_array(
 (SELECT jsonb_agg(s) FROM subscriptions s),
 (SELECT jsonb_agg(r ORDER BY to_jsonb(r)) FROM subscription_records r),
 (SELECT jsonb_agg(p) FROM account_billing_profiles p),
 (SELECT jsonb_agg(q) FROM account_quota_states q),
 (SELECT jsonb_agg(u) FROM users u))::text`).Scan(&state))
		return state
	}
	before := snapshot()
	execSQL(`CREATE FUNCTION fail_projection() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN
 IF EXISTS(SELECT FROM subscriptions WHERE provider='apple') AND
 EXISTS(SELECT FROM account_billing_profiles WHERE package_name='plus') THEN
 RAISE EXCEPTION 'iap_projection_failure';
 END IF;
 RETURN NEW;
 END $$;
 CREATE TRIGGER fail_projection AFTER INSERT OR UPDATE ON account_quota_states
 FOR EACH ROW EXECUTE FUNCTION fail_projection();`)
	err := a.syncAppleTransaction(ctx, u, tx)
	if err == nil || !strings.Contains(err.Error(), "iap_projection_failure") {
		t.Fatalf("expected injected failure, got %v", err)
	}
	if snapshot() != before {
		t.Fatal("partial entitlement persisted after rollback")
	}
	execSQL(`DROP TRIGGER fail_projection ON account_quota_states;
 CREATE FUNCTION pause_projection() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN PERFORM pg_advisory_xact_lock(78123); RETURN NEW; END $$;
 CREATE TRIGGER pause_projection AFTER INSERT OR UPDATE ON account_quota_states
 FOR EACH ROW EXECUTE FUNCTION pause_projection();
 SELECT pg_advisory_lock(78123);`)
	// Hold the first writer inside the quota trigger until the second has tried the same receipt.
	done := make(chan error, 1)
	other := *u
	go func() { done <- a.syncAppleTransaction(ctx, u, tx) }()
	for {
		var waiting bool
		must(db.QueryRowContext(ctx, "SELECT EXISTS(SELECT FROM pg_locks WHERE locktype='advisory' AND objid=78123 AND NOT granted)").Scan(&waiting))
		if waiting {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("first request exited before barrier: %v", err)
		case <-time.After(10 * time.Millisecond):
		}
	}
	if snapshot() != before {
		t.Fatal("uncommitted changes visible")
	}
	err = b.syncAppleTransaction(ctx, &other, tx)
	execSQL("SELECT pg_advisory_unlock(78123)")
	must(<-done)
	if err == nil || !strings.Contains(err.Error(), "apple sync in progress") {
		t.Fatalf("expected contention, got %v", err)
	}
	q, err := b.store.GetAccountQuotaState(ctx, u.ID)
	must(err)
	if q == nil || q.RemainingIncludedQuota != 100 {
		t.Fatal("missing committed quota")
	}
	q.RemainingIncludedQuota = 9
	must(b.store.UpsertAccountQuotaState(ctx, q))
	must(b.syncAppleTransaction(ctx, &other, tx))
	var ok bool
	must(db.QueryRow(`SELECT (SELECT count(*) FROM subscriptions)=1 AND
 (SELECT meta->>'granted'='true' FROM subscriptions) AND
 (SELECT remaining_included_quota=9 FROM account_quota_states) AND
 (SELECT package_name='plus' FROM account_billing_profiles)`).Scan(&ok))
	if !ok {
		t.Fatal("replay duplicated receipt or reset quota")
	}
}
