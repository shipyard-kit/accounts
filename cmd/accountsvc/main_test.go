package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"account/config"
	"account/internal/dbruntime"
	"account/internal/store"
)

func TestReadinessGateServesProbesBeforeRouterIsInstalled(t *testing.T) {
	gate, err := startReadinessGate("127.0.0.1:0", time.Second, time.Second, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("start readiness gate: %v", err)
	}
	defer gate.close()

	base := "http://" + gate.addr()

	// Before the router exists the process is alive but must not claim to be
	// ready, and business traffic must be refused rather than mishandled.
	for path, want := range map[string]int{
		"/healthz":        http.StatusOK,
		"/readyz":         http.StatusServiceUnavailable,
		"/api/auth/login": http.StatusServiceUnavailable,
	} {
		resp, err := http.Get(base + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("GET %s before promote = %d, want %d", path, resp.StatusCode, want)
		}
	}

	gate.promote(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusTeapot)
	}))

	resp, err := http.Get(base + "/api/auth/login")
	if err != nil {
		t.Fatalf("GET after promote: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusTeapot {
		t.Fatalf("GET after promote = %d, want %d", resp.StatusCode, http.StatusTeapot)
	}
}

func TestConfigureAdminSettingsPoolAppliesLimitsBeforeStartup(t *testing.T) {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	defer db.Close()

	configureAdminSettingsPool(db, config.Store{MaxOpenConns: 2, MaxIdleConns: 0})

	stats := db.Stats()
	if stats.MaxOpenConnections != 2 {
		t.Fatalf("max open connections = %d, want 2", stats.MaxOpenConnections)
	}
}

func TestBuildBusinessStoreConfigWiresLifecycleAndDefaults(t *testing.T) {
	t.Parallel()

	defaultCfg := buildBusinessStoreConfig(config.Store{
		Driver:       "postgres",
		DSN:          "postgres://example/account",
		MaxOpenConns: 8,
		MaxIdleConns: 2,
	})
	if defaultCfg.ConnMaxIdleTime != config.DefaultDBConnMaxIdleTime {
		t.Fatalf("default ConnMaxIdleTime = %v, want %v", defaultCfg.ConnMaxIdleTime, config.DefaultDBConnMaxIdleTime)
	}
	if defaultCfg.ConnMaxLifetime != config.DefaultDBConnMaxLifetime {
		t.Fatalf("default ConnMaxLifetime = %v, want %v", defaultCfg.ConnMaxLifetime, config.DefaultDBConnMaxLifetime)
	}

	customCfg := buildBusinessStoreConfig(config.Store{
		Driver:          "postgres",
		DSN:             "postgres://example/account",
		MaxOpenConns:    8,
		MaxIdleConns:    2,
		ConnMaxIdleTime: 3 * time.Minute,
		ConnMaxLifetime: 20 * time.Minute,
	})
	if customCfg.ConnMaxIdleTime != 3*time.Minute || customCfg.ConnMaxLifetime != 20*time.Minute {
		t.Fatalf("custom lifecycle = (%v, %v), want (3m, 20m)", customCfg.ConnMaxIdleTime, customCfg.ConnMaxLifetime)
	}
}

func TestResolveAdminSettingsPoolLimitsCapsSecondaryPool(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		in   config.Store
		want dbPoolLimits
	}{
		{
			name: "caps prod yaml 30/10 to 4/1 with default lifecycle",
			in:   config.Store{MaxOpenConns: 30, MaxIdleConns: 10},
			want: dbPoolLimits{
				maxOpen:         4,
				maxIdle:         1,
				connMaxIdleTime: config.DefaultDBConnMaxIdleTime,
				connMaxLifetime: config.DefaultDBConnMaxLifetime,
			},
		},
		{
			name: "caps k3s override 8/2 to 4/1",
			in:   config.Store{MaxOpenConns: 8, MaxIdleConns: 2, ConnMaxIdleTime: 2 * time.Minute, ConnMaxLifetime: 15 * time.Minute},
			want: dbPoolLimits{
				maxOpen:         4,
				maxIdle:         1,
				connMaxIdleTime: 2 * time.Minute,
				connMaxLifetime: 15 * time.Minute,
			},
		},
		{
			name: "preserves tighter serverless override 3/1",
			in:   config.Store{MaxOpenConns: 3, MaxIdleConns: 1},
			want: dbPoolLimits{
				maxOpen:         3,
				maxIdle:         1,
				connMaxIdleTime: config.DefaultDBConnMaxIdleTime,
				connMaxLifetime: config.DefaultDBConnMaxLifetime,
			},
		},
		{
			name: "preserves explicit zero idle",
			in:   config.Store{MaxOpenConns: 2, MaxIdleConns: 0},
			want: dbPoolLimits{
				maxOpen:         2,
				maxIdle:         0,
				connMaxIdleTime: config.DefaultDBConnMaxIdleTime,
				connMaxLifetime: config.DefaultDBConnMaxLifetime,
			},
		},
		{
			name: "bounds unset store config to 4/0",
			in:   config.Store{},
			want: dbPoolLimits{
				maxOpen:         4,
				maxIdle:         0,
				connMaxIdleTime: config.DefaultDBConnMaxIdleTime,
				connMaxLifetime: config.DefaultDBConnMaxLifetime,
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := resolveAdminSettingsPoolLimits(tc.in)
			if got != tc.want {
				t.Fatalf("resolveAdminSettingsPoolLimits(%+v) = %+v, want %+v", tc.in, got, tc.want)
			}
		})
	}
}

func TestConfigureAdminSettingsPoolCapsLargeConfigAndReapsIdle(t *testing.T) {
	t.Parallel()

	t.Run("caps open conns and reaps idle", func(t *testing.T) {
		t.Parallel()
		db, err := sql.Open("sqlite3", ":memory:")
		if err != nil {
			t.Fatalf("open test database: %v", err)
		}
		defer db.Close()

		configureAdminSettingsPool(db, config.Store{
			MaxOpenConns:    30,
			MaxIdleConns:    10,
			ConnMaxIdleTime: 25 * time.Millisecond,
			ConnMaxLifetime: time.Minute,
		})

		if got := db.Stats().MaxOpenConnections; got != 4 {
			t.Fatalf("max open connections = %d, want 4", got)
		}
		if err := db.Ping(); err != nil {
			t.Fatalf("ping: %v", err)
		}

		// database/sql's background connectionCleaner enforces a 1s minimum tick.
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if db.Stats().MaxIdleTimeClosed >= 1 {
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatalf("expected MaxIdleTimeClosed >= 1, got stats %+v", db.Stats())
	})

	t.Run("closes aged connection at max lifetime", func(t *testing.T) {
		t.Parallel()
		db, err := sql.Open("sqlite3", ":memory:")
		if err != nil {
			t.Fatalf("open test database: %v", err)
		}
		defer db.Close()

		configureAdminSettingsPool(db, config.Store{
			MaxOpenConns:    30,
			MaxIdleConns:    10,
			ConnMaxIdleTime: time.Minute,
			ConnMaxLifetime: 25 * time.Millisecond,
		})
		if err := db.Ping(); err != nil {
			t.Fatalf("ping: %v", err)
		}
		time.Sleep(40 * time.Millisecond)
		if err := db.Ping(); err != nil {
			t.Fatalf("second ping after lifetime expiry: %v", err)
		}
		if got := db.Stats().MaxLifetimeClosed; got < 1 {
			t.Fatalf("expected MaxLifetimeClosed >= 1, got stats %+v", db.Stats())
		}
	})
}

func TestBillingSchemaStatementsCoverSharedAccountingControlPlane(t *testing.T) {
	t.Parallel()

	statements := strings.ToLower(strings.Join(billingSchemaStatements(), "\n"))
	for _, table := range []string{
		"traffic_stat_checkpoints",
		"traffic_minute_buckets",
		"billing_ledger",
		"account_quota_states",
		"account_billing_profiles",
		"billing_source_sync_state",
		"account_policy_snapshots",
		"node_health_snapshots",
		"scheduler_decisions",
		"audit_logs",
	} {
		want := "create table if not exists public." + table
		if !strings.Contains(statements, want) {
			t.Errorf("bootstrap schema missing %s", want)
		}
	}

	for _, index := range []string{
		"idx_traffic_minute_buckets_account_bucket",
		"idx_billing_ledger_account_created",
		"idx_node_health_snapshots_sampled",
		"idx_scheduler_decisions_generated",
		"idx_audit_logs_created_at",
	} {
		if !strings.Contains(statements, "create index if not exists "+index) {
			t.Errorf("bootstrap schema missing idempotent index %s", index)
		}
	}

	for _, column := range []string{"arrears_since", "period_start", "period_end"} {
		want := "alter table public.account_quota_states add column if not exists " + column
		if !strings.Contains(statements, want) {
			t.Errorf("bootstrap schema missing additive quota column %s", column)
		}
	}

	if strings.Contains(statements, "drop ") || strings.Contains(statements, "truncate ") {
		t.Fatal("startup bootstrap must not include destructive DDL")
	}
}

func TestEnsureDefaultBillingPlansRetiresLegacyTrial(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	if err := st.UpsertBillingPlan(ctx, &store.BillingPlan{
		PlanID: store.BillingPlanTrial7D, DisplayName: "7-Day Trial", Kind: "trial", Active: true,
	}); err != nil {
		t.Fatalf("seed legacy trial: %v", err)
	}

	if err := ensureDefaultBillingPlans(ctx, st); err != nil {
		t.Fatalf("ensure default billing plans: %v", err)
	}
	trial, err := st.GetBillingPlan(ctx, store.BillingPlanTrial7D)
	if err != nil {
		t.Fatalf("load legacy trial: %v", err)
	}
	if trial.Active {
		t.Fatal("legacy TRIAL-7D must be inactive after startup")
	}
	if _, err := st.GetBillingPlan(ctx, store.BillingPlanFree); !errors.Is(err, store.ErrBillingPlanNotFound) {
		t.Fatalf("FREE plan must not be seeded after retirement, got err=%v", err)
	}
	for _, planID := range []string{
		store.BillingPlanWhitelistFree,
		store.BillingPlanPlus,
		store.BillingPlanPlusMonthly2026,
		store.BillingPlanProMonthlyV2,
		"CUSTOM-AI-CONSULT-2026",
	} {
		if _, err := st.GetBillingPlan(ctx, planID); err != nil {
			t.Fatalf("expected %s plan to be seeded: %v", planID, err)
		}
	}
}

func TestEnsureSharedXWorkmateProfileBootstrapsManagedBridgeContractForAllUsers(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	st := store.NewMemoryStore()
	if err := st.EnsureTenant(ctx, &store.Tenant{
		ID:      store.SharedXWorkmateTenantID,
		Name:    store.SharedXWorkmateTenantName,
		Edition: store.SharedPublicTenantEdition,
	}); err != nil {
		t.Fatalf("ensure tenant: %v", err)
	}

	err := ensureSharedXWorkmateProfile(
		ctx,
		st,
		sharedXWorkmateBootstrapConfig{
			BridgeServerURL: "https://acp-bridge.uat.example.test",
		},
		slog.Default(),
	)
	if err != nil {
		t.Fatalf("ensure shared review xworkmate profile: %v", err)
	}

	profile, err := st.GetXWorkmateProfile(
		ctx,
		store.SharedXWorkmateTenantID,
		"",
		store.XWorkmateProfileScopeTenantShared,
	)
	if err != nil {
		t.Fatalf("load shared profile: %v", err)
	}

	if got := profile.BridgeServerURL; got != "https://acp-bridge.uat.example.test" {
		t.Fatalf("expected configured bridge server url, got %q", got)
	}
	if got := profile.BridgeServerOrigin; got != "https://acp-bridge.uat.example.test" {
		t.Fatalf("expected normalized bridge server origin, got %q", got)
	}
	if len(profile.SecretLocators) != 0 {
		t.Fatalf("startup must not write a shared user credential, got %#v", profile.SecretLocators)
	}
}

func TestEnsureSharedXWorkmateProfileSkipsWhenBridgeIsNotConfigured(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	st := store.NewMemoryStore()
	if err := st.EnsureTenant(ctx, &store.Tenant{
		ID:      store.SharedXWorkmateTenantID,
		Name:    store.SharedXWorkmateTenantName,
		Edition: store.SharedPublicTenantEdition,
	}); err != nil {
		t.Fatalf("ensure tenant: %v", err)
	}

	err := ensureSharedXWorkmateProfile(
		ctx,
		st,
		sharedXWorkmateBootstrapConfig{},
		nil,
	)
	if err != nil {
		t.Fatalf("expected unconfigured bridge to be a no-op, got %v", err)
	}
	_, err = st.GetXWorkmateProfile(ctx, store.SharedXWorkmateTenantID, "", store.XWorkmateProfileScopeTenantShared)
	if err != store.ErrXWorkmateProfileNotFound {
		t.Fatalf("expected no shared profile without a bridge endpoint, got %v", err)
	}
}

func TestResolveAllowedOriginsMergesEnvironmentOrigins(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	serverCfg := config.Server{AllowedOrigins: []string{"https://console.svc.plus"}}

	t.Setenv(allowedOriginsEnv, " https://console-cloudflare-uat.onwalk.net , console-cloudflare-sit.onwalk.net ,, https://console.svc.plus ")

	origins, allowAll := resolveAllowedOrigins(logger, serverCfg)
	if allowAll {
		t.Fatal("allowAll must stay false when no entry is *")
	}

	want := []string{
		"https://console.svc.plus",
		"https://console-cloudflare-uat.onwalk.net",
		"https://console-cloudflare-sit.onwalk.net",
	}
	if len(origins) != len(want) {
		t.Fatalf("origins = %v, want %v", origins, want)
	}
	for i, origin := range want {
		if origins[i] != origin {
			t.Errorf("origins[%d] = %q, want %q", i, origins[i], origin)
		}
	}
}

func TestResolveAllowedOriginsIgnoresUnsetEnvironmentOrigins(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	serverCfg := config.Server{AllowedOrigins: []string{"https://console.svc.plus"}}

	t.Setenv(allowedOriginsEnv, "")

	origins, allowAll := resolveAllowedOrigins(logger, serverCfg)
	if allowAll {
		t.Fatal("allowAll must stay false when no entry is *")
	}
	if len(origins) != 1 || origins[0] != "https://console.svc.plus" {
		t.Fatalf("origins = %v, want [https://console.svc.plus]", origins)
	}
}

func TestResolveAllowedOriginsHonoursWildcardFromEnvironment(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	serverCfg := config.Server{AllowedOrigins: []string{"https://console.svc.plus"}}

	t.Setenv(allowedOriginsEnv, "*")

	origins, allowAll := resolveAllowedOrigins(logger, serverCfg)
	if !allowAll {
		t.Fatal("allowAll must be true when the environment supplies *")
	}
	if origins != nil {
		t.Fatalf("origins = %v, want nil when allowAll is set", origins)
	}
}

func TestMetricsCountPersistedSubscriptionImports(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	now := time.Now().UTC()
	past := now.AddDate(0, 0, -2)
	future := now.AddDate(0, 0, 2)
	for i, test := range []struct {
		status      string
		from, until *time.Time
		active      bool
	}{{"paid", &past, &future, true}, {"paid", nil, nil, true}, {"unpaid", &past, &future, false}, {"paid", &future, nil, false}, {"paid", nil, &past, false}} {
		user := &store.User{Name: fmt.Sprint("import", i), Email: fmt.Sprintf("import%d@example.invalid", i), Role: store.RoleUser}
		if err := st.CreateUser(ctx, user); err != nil {
			t.Fatal(err)
		}
		key := fmt.Sprint(i)
		record := &store.SubscriptionRecord{UserID: user.ID, PaymentStatus: test.status, ValidFrom: test.from, ValidUntil: test.until}
		change := store.AdminPlanGroupChange{UserID: user.ID, PlanID: store.BillingPlanPlus, Groups: []string{store.MonthlyPlusQuotaLimitGroup}, SubscriptionRecord: record}
		if _, err := st.CreateAdminPlanGroupPreview(ctx, store.AdminPlanGroupPreview{ActorUUID: "root", Reason: "metrics", RequestID: key, TokenHash: key, ExpiresAt: now.Add(time.Hour), Changes: []store.AdminPlanGroupChange{change}}); err != nil {
			t.Fatal(err)
		}
		if _, _, err := st.ApplyAdminPlanGroupBatch(ctx, store.AdminPlanGroupBatch{ActorUUID: "root", Reason: "metrics", RequestID: key, PreviewTokenHash: key}); err != nil {
			t.Fatal(err)
		}
		states, err := (&metricsAdapter{st: st}).FetchSubscriptionStates(ctx, []string{user.ID})
		if err != nil || states[user.ID].Active != test.active {
			t.Fatalf("import subscription not counted correctly: %+v %v", states, err)
		}
	}
}

func TestBootstrapPreservesExistingIdentitiesAcrossRepeatedStartup(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	fixtures := []store.User{
		{Name: "migrated root", Email: "root@example.invalid", Role: store.RoleRoot},
		{Name: "migrated sandbox", Email: SandboxEmail, Role: store.RoleReadOnly},
		{Name: "migrated review", Email: ReviewEmail, Role: store.RoleReadOnly},
	}
	for i := range fixtures {
		u := &fixtures[i]
		u.PasswordHash = "preserved-hash"
		u.Groups = []string{"preserved-group"}
		u.MFAEnabled = true
		u.MFATOTPSecret = "test-only-existing-secret"
		if err := st.CreateUser(ctx, u); err != nil {
			t.Fatal(err)
		}
	}
	before, err := st.ListUsers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for round := 0; round < 3; round++ {
		if err := ensureRootUser(ctx, st, nil); err != nil {
			t.Fatal(err)
		}
		for _, enabled := range []bool{false, true} {
			if err := ensureReviewUser(ctx, st, config.ReviewAccount{Enabled: enabled}, nil); err != nil {
				t.Fatal(err)
			}
		}
	}
	after, err := st.ListUsers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	sort.Slice(before, func(i, j int) bool { return before[i].ID < before[j].ID })
	sort.Slice(after, func(i, j int) bool { return after[i].ID < after[j].ID })
	if !reflect.DeepEqual(before, after) {
		t.Fatal("bootstrap changed existing identity state")
	}
}

func TestLegacyAgentServerEnvFlagCompatibility(t *testing.T) {
	const key = "ACCOUNTS_ENABLE_LEGACY_AGENT_SERVER_ROUTES"
	for _, tc := range []struct {
		name  string
		value string
		set   bool
		want  bool
	}{
		{name: "unset defaults true", set: false, want: true},
		{name: "prod false", value: "false", set: true, want: false},
		{name: "uppercase false", value: " FALSE ", set: true, want: false},
		{name: "zero false", value: "0", set: true, want: false},
		{name: "explicit true", value: "true", set: true, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.set {
				t.Setenv(key, tc.value)
			} else {
				t.Setenv(key, "")
			}
			if got := envBoolDefault(key, true); got != tc.want {
				t.Fatalf("envBoolDefault(%q, true) with value=%q = %v, want %v", key, tc.value, got, tc.want)
			}
		})
	}
}

func TestShouldRunStartupDDL(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		cfg  *config.Config
		want bool
	}{
		{
			name: "nil config skips startup ddl",
			cfg:  nil,
			want: false,
		},
		{
			name: "default unmanaged config runs startup ddl",
			cfg:  &config.Config{},
			want: true,
		},
		{
			name: "schema managed opt-in skips startup ddl without managed handover",
			cfg: &config.Config{
				Store: config.Store{SchemaManaged: true},
			},
			want: false,
		},
		{
			name: "managed database runtime skips startup ddl",
			cfg: &config.Config{
				DatabaseRuntime: dbruntime.Config{Role: dbruntime.Primary},
				Store:           config.Store{SchemaManaged: true},
			},
			want: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := shouldRunStartupDDL(tc.cfg); got != tc.want {
				t.Fatalf("shouldRunStartupDDL() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestOpenAdminSettingsDBSkipsAutoMigrateWhenSchemaManaged(t *testing.T) {
	managedDB, managedCleanup, err := openAdminSettingsDB(config.Store{
		Driver:        "memory",
		SchemaManaged: true,
		MaxOpenConns:  1,
		MaxIdleConns:  1,
	})
	if err != nil {
		t.Fatalf("openAdminSettingsDB(SchemaManaged=true): %v", err)
	}
	defer managedCleanup(context.Background())

	if managedDB.Migrator().HasTable("admin_settings") {
		t.Fatal("admin_settings table was created even though Store.SchemaManaged=true")
	}

	unmanagedDB, unmanagedCleanup, err := openAdminSettingsDB(config.Store{
		Driver:        "memory",
		SchemaManaged: false,
		MaxOpenConns:  1,
		MaxIdleConns:  1,
	})
	if err != nil {
		t.Fatalf("openAdminSettingsDB(SchemaManaged=false): %v", err)
	}
	defer unmanagedCleanup(context.Background())

	if !unmanagedDB.Migrator().HasTable("admin_settings") {
		t.Fatal("admin_settings table was not created when Store.SchemaManaged=false")
	}
}
