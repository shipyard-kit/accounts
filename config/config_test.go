package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"account/internal/dbruntime"
)

func TestLoadSupabaseConnectURIOverridesFileDSN(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "account.yaml")
	configData := []byte("store:\n  driver: postgres\n  dsn: postgres://vps.example/account\n")
	if err := os.WriteFile(configPath, configData, 0o600); err != nil {
		t.Fatalf("write test config: %v", err)
	}

	t.Setenv("SUPABASE_CONNECT_URI", "postgres://supabase.example/account")
	t.Setenv("SUPABASE_CONNECT_URL", "postgres://legacy-alias.example/account")

	cfg, err := Load(configPath)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if got, want := cfg.Store.DSN, "postgres://supabase.example/account"; got != want {
		t.Fatalf("Store.DSN = %q, want %q", got, want)
	}
}

func TestLoadSupabaseConnectURLIsTransitionAlias(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "account.yaml")
	if err := os.WriteFile(configPath, []byte("store:\n  dsn: postgres://vps.example/account\n"), 0o600); err != nil {
		t.Fatalf("write test config: %v", err)
	}

	t.Setenv("SUPABASE_CONNECT_URI", "")
	t.Setenv("SUPABASE_CONNECT_URL", "postgres://supabase-alias.example/account")

	cfg, err := Load(configPath)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if got, want := cfg.Store.DSN, "postgres://supabase-alias.example/account"; got != want {
		t.Fatalf("Store.DSN = %q, want %q", got, want)
	}
}

func TestLoadDatabaseURLOverridesFileDSN(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "account.yaml")
	if err := os.WriteFile(configPath, []byte("store:\n  dsn: postgres://vps.example/account\n"), 0o600); err != nil {
		t.Fatalf("write test config: %v", err)
	}

	t.Setenv("SUPABASE_CONNECT_URI", "")
	t.Setenv("SUPABASE_CONNECT_URL", "")
	t.Setenv("DATABASE_URL", "postgres://business.example/account")

	cfg, err := Load(configPath)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if got, want := cfg.Store.DSN, "postgres://business.example/account"; got != want {
		t.Fatalf("Store.DSN = %q, want %q", got, want)
	}
}

func TestLoadCloudRunConnectionPoolOverrides(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "account.yaml")
	configData := []byte("store:\n  maxOpenConns: 30\n  maxIdleConns: 10\n")
	if err := os.WriteFile(configPath, configData, 0o600); err != nil {
		t.Fatalf("write test config: %v", err)
	}

	t.Setenv("DB_MAX_OPEN_CONNS", "3")
	t.Setenv("DB_MAX_IDLE_CONNS", "1")
	cfg, err := Load(configPath)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if cfg.Store.MaxOpenConns != 3 || cfg.Store.MaxIdleConns != 1 {
		t.Fatalf("store pool = (%d, %d), want (3, 1)", cfg.Store.MaxOpenConns, cfg.Store.MaxIdleConns)
	}
}

func TestLoadCloudRunIdlePoolIsCappedByOpenPool(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "account.yaml")
	if err := os.WriteFile(configPath, []byte("store:\n  maxOpenConns: 30\n  maxIdleConns: 10\n"), 0o600); err != nil {
		t.Fatalf("write test config: %v", err)
	}

	t.Setenv("DB_MAX_OPEN_CONNS", "2")
	t.Setenv("DB_MAX_IDLE_CONNS", "8")
	cfg, err := Load(configPath)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if cfg.Store.MaxOpenConns != 2 || cfg.Store.MaxIdleConns != 2 {
		t.Fatalf("store pool = (%d, %d), want (2, 2)", cfg.Store.MaxOpenConns, cfg.Store.MaxIdleConns)
	}
}

func TestLoadDBPoolLifecycleDefaults(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "account.yaml")
	if err := os.WriteFile(configPath, []byte("store:\n  maxOpenConns: 30\n  maxIdleConns: 10\n"), 0o600); err != nil {
		t.Fatalf("write test config: %v", err)
	}

	t.Setenv("DB_CONN_MAX_IDLE_TIME", "")
	t.Setenv("DB_CONN_MAX_LIFETIME", "")

	cfg, err := Load(configPath)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if cfg.Store.ConnMaxIdleTime != DefaultDBConnMaxIdleTime {
		t.Fatalf("ConnMaxIdleTime = %v, want %v", cfg.Store.ConnMaxIdleTime, DefaultDBConnMaxIdleTime)
	}
	if cfg.Store.ConnMaxLifetime != DefaultDBConnMaxLifetime {
		t.Fatalf("ConnMaxLifetime = %v, want %v", cfg.Store.ConnMaxLifetime, DefaultDBConnMaxLifetime)
	}
}

func TestLoadDBPoolLifecycleFromYAMLAndEnvOverrides(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "account.yaml")
	configData := []byte("store:\n  maxOpenConns: 8\n  maxIdleConns: 2\n  connMaxIdleTime: 4m\n  connMaxLifetime: 20m\n")
	if err := os.WriteFile(configPath, configData, 0o600); err != nil {
		t.Fatalf("write test config: %v", err)
	}

	t.Setenv("DB_CONN_MAX_IDLE_TIME", "")
	t.Setenv("DB_CONN_MAX_LIFETIME", "")

	cfg, err := Load(configPath)
	if err != nil {
		t.Fatalf("load yaml config: %v", err)
	}
	if cfg.Store.ConnMaxIdleTime != 4*time.Minute || cfg.Store.ConnMaxLifetime != 20*time.Minute {
		t.Fatalf("yaml lifecycle = (%v, %v), want (4m, 20m)", cfg.Store.ConnMaxIdleTime, cfg.Store.ConnMaxLifetime)
	}

	t.Setenv("DB_CONN_MAX_IDLE_TIME", "2m")
	t.Setenv("DB_CONN_MAX_LIFETIME", "15m")

	cfg, err = Load(configPath)
	if err != nil {
		t.Fatalf("load env override config: %v", err)
	}
	if cfg.Store.ConnMaxIdleTime != 2*time.Minute || cfg.Store.ConnMaxLifetime != 15*time.Minute {
		t.Fatalf("env lifecycle = (%v, %v), want (2m, 15m)", cfg.Store.ConnMaxIdleTime, cfg.Store.ConnMaxLifetime)
	}
}

func TestLoadDBPoolLifecycleRejectsInvalidValues(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "account.yaml")
	if err := os.WriteFile(configPath, []byte("store:\n  maxOpenConns: 8\n  maxIdleConns: 2\n"), 0o600); err != nil {
		t.Fatalf("write test config: %v", err)
	}

	for _, tc := range []struct {
		name string
		key  string
		val  string
	}{
		{name: "idle invalid", key: "DB_CONN_MAX_IDLE_TIME", val: "not-a-duration"},
		{name: "idle zero", key: "DB_CONN_MAX_IDLE_TIME", val: "0s"},
		{name: "idle negative", key: "DB_CONN_MAX_IDLE_TIME", val: "-1m"},
		{name: "lifetime invalid", key: "DB_CONN_MAX_LIFETIME", val: "bogus"},
		{name: "lifetime zero", key: "DB_CONN_MAX_LIFETIME", val: "0s"},
		{name: "lifetime negative", key: "DB_CONN_MAX_LIFETIME", val: "-5m"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("DB_CONN_MAX_IDLE_TIME", "")
			t.Setenv("DB_CONN_MAX_LIFETIME", "")
			t.Setenv(tc.key, tc.val)

			if _, err := Load(configPath); err == nil {
				t.Fatalf("expected error for %s=%q", tc.key, tc.val)
			}
		})
	}
}

func TestLoadAccountProdYAMLHasLifecycleDefaults(t *testing.T) {
	t.Setenv("DB_CONN_MAX_IDLE_TIME", "")
	t.Setenv("DB_CONN_MAX_LIFETIME", "")

	cfg, err := Load("account-prod.yaml")
	if err != nil {
		t.Fatalf("load account-prod.yaml: %v", err)
	}
	if cfg.Store.ConnMaxIdleTime != 5*time.Minute {
		t.Fatalf("account-prod.yaml ConnMaxIdleTime = %v, want 5m", cfg.Store.ConnMaxIdleTime)
	}
	if cfg.Store.ConnMaxLifetime != 30*time.Minute {
		t.Fatalf("account-prod.yaml ConnMaxLifetime = %v, want 30m", cfg.Store.ConnMaxLifetime)
	}
}

func TestAccountProdYAMLDisallowsRetiredAndLoopbackOrigins(t *testing.T) {
	cfg, err := Load("account-prod.yaml")
	if err != nil {
		t.Fatalf("load account-prod.yaml: %v", err)
	}

	forbiddenSubstrings := []string{
		"127.0.0.1:18789",
		"localhost:18789",
		"openclawdbot.svc.plus",
		"localhost",
		"127.0.0.1",
	}
	for _, origin := range cfg.Server.AllowedOrigins {
		lower := strings.ToLower(strings.TrimSpace(origin))
		for _, forbidden := range forbiddenSubstrings {
			if strings.Contains(lower, forbidden) {
				t.Errorf("account-prod.yaml allowedOrigins must not contain %q (found %q)", forbidden, origin)
			}
		}
	}

	requiredOrigins := map[string]bool{
		"https://accounts.svc.plus":                false,
		"https://console.svc.plus":                 false,
		"https://console-serverless-prod.svc.plus": false,
	}
	for _, origin := range cfg.Server.AllowedOrigins {
		if _, ok := requiredOrigins[origin]; ok {
			requiredOrigins[origin] = true
		}
	}
	for origin, found := range requiredOrigins {
		if !found {
			t.Errorf("account-prod.yaml allowedOrigins missing required production origin %q", origin)
		}
	}
}

func TestLoadAccountsSchemaManagedEnvFlag(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "account.yaml")
	if err := os.WriteFile(configPath, []byte("store:\n  driver: postgres\n  dsn: postgres://runtime.example/account\n"), 0o600); err != nil {
		t.Fatalf("write test config: %v", err)
	}

	for _, tc := range []struct {
		name    string
		val     string
		want    bool
		wantErr bool
	}{
		{name: "unset defaults false", val: "", want: false},
		{name: "explicit false", val: "false", want: false},
		{name: "explicit zero", val: "0", want: false},
		{name: "explicit true", val: "true", want: true},
		{name: "uppercase true with spaces", val: " TRUE ", want: true},
		{name: "numeric one", val: "1", want: true},
		{name: "invalid value fails closed", val: "definitely", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("DATABASE_RUNTIME_ROLE", "")
			t.Setenv("DATABASE_BACKGROUND_WRITERS", "")
			t.Setenv("DATABASE_IDENTITY_SHA256", "")
			t.Setenv("ACCOUNTS_SCHEMA_MANAGED", tc.val)

			cfg, err := Load(configPath)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for ACCOUNTS_SCHEMA_MANAGED=%q", tc.val)
				}
				return
			}
			if err != nil {
				t.Fatalf("Load() unexpected error: %v", err)
			}
			if cfg.Store.SchemaManaged != tc.want {
				t.Fatalf("Store.SchemaManaged = %v, want %v", cfg.Store.SchemaManaged, tc.want)
			}
			if cfg.DatabaseRuntime.Managed() {
				t.Fatal("ACCOUNTS_SCHEMA_MANAGED must not activate managed database handover mode")
			}
			if !cfg.DatabaseRuntime.MayRunBackgroundWriters() {
				t.Fatal("ACCOUNTS_SCHEMA_MANAGED must preserve normal background writers")
			}
		})
	}
}

func TestLoadManagedRuntimeKeepsSchemaManagedTrueWhenEnvFalse(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "runtime.yaml")
	if err := os.WriteFile(configPath, []byte("store:\n  driver: postgres\n"), 0o600); err != nil {
		t.Fatalf("write test config: %v", err)
	}

	dsn := "postgres://fixture:synthetic@localhost:5432/account?sslmode=disable"
	identity, err := dbruntime.ConnectionIdentity(dsn)
	if err != nil {
		t.Fatalf("ConnectionIdentity: %v", err)
	}
	t.Setenv("DATABASE_RUNTIME_ROLE", "primary")
	t.Setenv("DATABASE_BACKGROUND_WRITERS", "false")
	t.Setenv("DATABASE_URL", dsn)
	t.Setenv("DATABASE_IDENTITY_SHA256", identity)
	t.Setenv("SUPABASE_CONNECT_URI", "")
	t.Setenv("SUPABASE_CONNECT_URL", "")
	t.Setenv("ACCOUNTS_SCHEMA_MANAGED", "false")

	cfg, err := Load(configPath)
	if err != nil {
		t.Fatalf("Load() unexpected error: %v", err)
	}
	if !cfg.Store.SchemaManaged {
		t.Fatal("managed runtime must keep Store.SchemaManaged=true even if ACCOUNTS_SCHEMA_MANAGED=false")
	}
	if !cfg.DatabaseRuntime.Managed() {
		t.Fatal("expected managed runtime to remain active")
	}
}

func TestLoadZitadelAndFlagdEnvOverrides(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "account.yaml")
	if err := os.WriteFile(configPath, []byte("store:\n  driver: memory\n"), 0o600); err != nil {
		t.Fatalf("write test config: %v", err)
	}

	t.Setenv("ZITADEL_ISSUER_URL", "https://zitadel.example.invalid")
	t.Setenv("ZITADEL_CLIENT_ID", "zid-client-1")
	t.Setenv("ZITADEL_CLIENT_SECRET", "zid-secret-1")
	t.Setenv("ZITADEL_REDIRECT_URL", "https://accounts.example.invalid/api/auth/oauth/callback/zitadel")
	t.Setenv("FLAGD_OFREP_URL", "http://flagd.flagd-sit.svc.cluster.local:8016")

	cfg, err := Load(configPath)
	if err != nil {
		t.Fatalf("Load() unexpected error: %v", err)
	}
	if cfg.Auth.OAuth.Zitadel.IssuerURL != "https://zitadel.example.invalid" ||
		cfg.Auth.OAuth.Zitadel.ClientID != "zid-client-1" ||
		cfg.Auth.OAuth.Zitadel.ClientSecret != "zid-secret-1" ||
		cfg.Auth.OAuth.Zitadel.RedirectURL != "https://accounts.example.invalid/api/auth/oauth/callback/zitadel" {
		t.Fatalf("unexpected Zitadel config: %+v", cfg.Auth.OAuth.Zitadel)
	}
	if cfg.FlagdOFREPURL != "http://flagd.flagd-sit.svc.cluster.local:8016" {
		t.Fatalf("FlagdOFREPURL = %q", cfg.FlagdOFREPURL)
	}
}
