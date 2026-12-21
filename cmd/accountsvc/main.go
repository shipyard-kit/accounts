package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
	"github.com/spf13/cobra"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/driver/postgres"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"

	"account/api"
	"account/config"
	"account/internal/agentmode"
	"account/internal/agentserver"
	"account/internal/auth"
	"account/internal/dbruntime"
	"account/internal/mailer"
	"account/internal/migrate"
	"account/internal/model"
	"account/internal/observability"
	"account/internal/overlay"
	"account/internal/service"
	"account/internal/store"
	"account/internal/tasksession"
	"account/internal/xrayconfig"
)

var (
	configPath string
	logLevel   string
)

const (
	// SandboxEmail is the canonical email for the sandbox account.
	SandboxEmail = "sandbox@svc.plus"
	// ReviewEmail is the canonical email for the App Review account.
	ReviewEmail = "review@svc.plus"
)

const (
	rootUsername             = "admin"
	rootBootstrapPasswordEnv = "ROOT_BOOTSTRAP_PASSWORD"
)

type sharedXWorkmateBootstrapConfig struct {
	BridgeServerURL string
}

func resolveSharedXWorkmateBootstrapConfig() sharedXWorkmateBootstrapConfig {
	return sharedXWorkmateBootstrapConfig{
		BridgeServerURL: strings.TrimSpace(os.Getenv("XWORKMATE_BRIDGE_SERVER_URL")),
	}
}

// resolveSharedXWorkmateDomain makes the shared tenant a deployment concern.
// An omitted variable must not recreate the legacy svc.plus tenant in a new
// environment.
func resolveSharedXWorkmateDomain() string {
	return store.SharedTenantDomain()
}

func firstNonEmptyString(values ...string) string {
	for _, value := range values {
		trimmed := strings.TrimSpace(value)
		if trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func buildAppleOAuthProvider(oauthCfg config.OAuth, logger *slog.Logger) (*auth.AppleProvider, error) {
	clientID := firstNonEmptyString(oauthCfg.Apple.ClientID, os.Getenv("APPLE_OAUTH_CLIENT_ID"))
	teamID := firstNonEmptyString(oauthCfg.Apple.TeamID, os.Getenv("APPLE_OAUTH_TEAM_ID"))
	keyID := firstNonEmptyString(oauthCfg.Apple.KeyID, os.Getenv("APPLE_OAUTH_KEY_ID"))
	privateKey := firstNonEmptyString(oauthCfg.Apple.PrivateKey, os.Getenv("APPLE_OAUTH_PRIVATE_KEY"))
	privateKeyFile := firstNonEmptyString(oauthCfg.Apple.PrivateKeyFile, os.Getenv("APPLE_OAUTH_PRIVATE_KEY_FILE"))
	redirectURL := firstNonEmptyString(oauthCfg.Apple.RedirectURL, os.Getenv("OAUTH_APPLE_REDIRECT_URL"), oauthCfg.RedirectURL)

	if privateKey == "" && privateKeyFile != "" {
		raw, err := os.ReadFile(privateKeyFile)
		if err != nil {
			return nil, fmt.Errorf("read apple private key file: %w", err)
		}
		privateKey = string(raw)
	}

	var missing []string
	if clientID == "" {
		missing = append(missing, "APPLE_OAUTH_CLIENT_ID")
	}
	if teamID == "" {
		missing = append(missing, "APPLE_OAUTH_TEAM_ID")
	}
	if keyID == "" {
		missing = append(missing, "APPLE_OAUTH_KEY_ID")
	}
	if privateKey == "" {
		missing = append(missing, "APPLE_OAUTH_PRIVATE_KEY")
	}
	if redirectURL == "" {
		missing = append(missing, "OAUTH_APPLE_REDIRECT_URL")
	}
	if len(missing) > 0 {
		if logger != nil {
			logger.Warn("apple web oauth not configured; skipping provider registration", "missing", missing)
		}
		return nil, nil
	}

	return auth.NewAppleProvider(clientID, teamID, keyID, privateKey, redirectURL)
}

func normalizeBridgeServerOrigin(raw string) string {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return ""
	}
	return (&url.URL{Scheme: parsed.Scheme, Host: parsed.Host}).String()
}

func managedSharedXWorkmateBridgeLocator() store.XWorkmateSecretLocator {
	locator := store.XWorkmateSecretLocator{
		ID:         strings.Join([]string{"managed", store.SharedXWorkmateTenantID, "", store.XWorkmateProfileScopeTenantShared, store.XWorkmateSecretLocatorTargetBridgeAuthToken}, "|"),
		Provider:   store.XWorkmateSecretLocatorProviderVault,
		SecretPath: fmt.Sprintf("xworkmate/tenants/%s/shared", store.SharedXWorkmateTenantID),
		SecretKey:  store.XWorkmateSecretLocatorTargetBridgeAuthToken,
		Target:     store.XWorkmateSecretLocatorTargetBridgeAuthToken,
		Required:   true,
	}
	store.NormalizeXWorkmateSecretLocator(&locator)
	return locator
}

func upsertXWorkmateSecretLocator(
	locators []store.XWorkmateSecretLocator,
	locator store.XWorkmateSecretLocator,
) []store.XWorkmateSecretLocator {
	next := make([]store.XWorkmateSecretLocator, 0, len(locators)+1)
	replaced := false
	for _, current := range locators {
		store.NormalizeXWorkmateSecretLocator(&current)
		if current.Target == locator.Target {
			next = append(next, locator)
			replaced = true
			continue
		}
		next = append(next, current)
	}
	if !replaced {
		next = append(next, locator)
	}
	return next
}

// ensureSharedXWorkmateProfile seeds the tenant-scoped Bridge endpoint once per
// Accounts runtime. Bridge credentials are deliberately not migrated here:
// /xworkmate/profile/sync rotates and returns an individual credential only to
// the authenticated user, so no user token is ever written to startup logs,
// deployment state, or a shared profile.
func ensureSharedXWorkmateProfile(
	ctx context.Context,
	st store.Store,
	bootstrap sharedXWorkmateBootstrapConfig,
	logger *slog.Logger,
) error {
	bridgeServerURL := strings.TrimSpace(bootstrap.BridgeServerURL)
	if bridgeServerURL == "" {
		// A deployment without a managed Bridge stays usable for other Account
		// functions. Profile sync will fail closed with the explicit
		// bridge_server_url_unavailable contract until an operator configures it.
		return nil
	}
	parsedBridgeURL, err := url.Parse(bridgeServerURL)
	if err != nil || parsedBridgeURL.Scheme == "" || parsedBridgeURL.Host == "" {
		return fmt.Errorf("shared xworkmate bridge server url is invalid: %q", bridgeServerURL)
	}
	profile, err := st.GetXWorkmateProfile(
		ctx,
		store.SharedXWorkmateTenantID,
		"",
		store.XWorkmateProfileScopeTenantShared,
	)
	if err != nil && !errors.Is(err, store.ErrXWorkmateProfileNotFound) {
		return fmt.Errorf("load shared xworkmate profile: %w", err)
	}
	if errors.Is(err, store.ErrXWorkmateProfileNotFound) || profile == nil {
		profile = &store.XWorkmateProfile{
			TenantID: store.SharedXWorkmateTenantID,
			Scope:    store.XWorkmateProfileScopeTenantShared,
		}
	}

	profile.BridgeServerURL = bridgeServerURL
	profile.BridgeServerOrigin = normalizeBridgeServerOrigin(bridgeServerURL)

	if err := st.UpsertXWorkmateProfile(ctx, profile); err != nil {
		return fmt.Errorf("upsert shared xworkmate profile: %w", err)
	}
	if logger != nil {
		logger.Info(
			"shared xworkmate bridge contract ensured",
			"bridgeServerURL",
			bridgeServerURL,
			"profileScope",
			store.XWorkmateProfileScopeTenantShared,
		)
	}
	return nil
}

func ensureReviewUser(ctx context.Context, st store.Store, cfg config.ReviewAccount, logger *slog.Logger) error {
	email := strings.ToLower(strings.TrimSpace(cfg.Email))
	if email == "" {
		email = ReviewEmail
	}
	name := strings.TrimSpace(cfg.Name)
	if name == "" {
		name = "Review"
	}
	reviewUser, err := st.GetUserByEmail(ctx, email)
	if err != nil && !errors.Is(err, store.ErrUserNotFound) {
		return fmt.Errorf("lookup review user: %w", err)
	}

	// Bootstrap creates missing identities; it never reconciles existing accounts.
	if reviewUser != nil || !cfg.Enabled {
		return nil
	}

	password := strings.TrimSpace(cfg.Password)
	if password == "" {
		return fmt.Errorf("review account %q enabled without password", email)
	}

	hashed, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return fmt.Errorf("hash review password: %w", err)
	}

	if reviewUser == nil {
		user := &store.User{
			Name:          name,
			Email:         email,
			EmailVerified: true,
			PasswordHash:  string(hashed),
			Level:         store.LevelUser,
			Role:          store.RoleUser,
			Groups:        []string{"User"},
			Active:        true,
		}
		if err := st.CreateUser(ctx, user); err != nil {
			return fmt.Errorf("create review user: %w", err)
		}
		if logger != nil {
			logger.Info("review account ensured", "email", email, "created", true)
		}
		return nil
	}

	return nil
}

type mailerAdapter struct {
	sender mailer.Sender
}

func (m mailerAdapter) Send(ctx context.Context, msg api.EmailMessage) error {
	if m.sender == nil {
		return nil
	}
	mail := mailer.Message{
		To:             append([]string(nil), msg.To...),
		Subject:        msg.Subject,
		PlainBody:      msg.PlainBody,
		UnsubscribeURL: msg.UnsubscribeURL,
		MessageID:      msg.MessageID,
		HTMLBody:       msg.HTMLBody,
	}
	return m.sender.Send(ctx, mail)
}

type metricsAdapter struct {
	st store.Store
}

func (a *metricsAdapter) ListUsers(ctx context.Context) ([]service.UserRecord, error) {
	users, err := a.st.ListUsers(ctx)
	if err != nil {
		return nil, err
	}
	records := make([]service.UserRecord, 0, len(users))
	for _, u := range users {
		records = append(records, service.UserRecord{
			ID:        u.ID,
			CreatedAt: u.CreatedAt,
			Active:    u.Active,
		})
	}
	return records, nil
}

func (a *metricsAdapter) FetchSubscriptionStates(ctx context.Context, userIDs []string) (map[string]service.SubscriptionState, error) {
	states := make(map[string]service.SubscriptionState)
	for _, userID := range userIDs {
		subs, err := a.st.ListSubscriptionsByUser(ctx, userID)
		if err != nil {
			continue
		}
		active := false
		var expiresAt *time.Time
		for _, sub := range subs {
			if strings.ToLower(sub.Status) == "active" {
				active = true
				if t, ok := sub.Meta["expiresAt"].(time.Time); ok {
					if expiresAt == nil || t.After(*expiresAt) {
						expiresAt = &t
					}
				}
			}
		}
		// Operator imports are persisted subscription facts too; they do not
		// manufacture Stripe subscriptions just to make statistics visible.
		if !active {
			record, err := a.st.GetSubscriptionRecord(ctx, userID)
			if err != nil && !errors.Is(err, store.ErrUserNotFound) {
				return nil, err
			}
			if record != nil {
				status := strings.ToLower(strings.TrimSpace(record.PaymentStatus))
				paid := status == "paid" || status == "已付费" || status == "已支付"
				now := time.Now().UTC()
				starts := record.ValidFrom == nil || !now.Before(*record.ValidFrom)
				ends := record.ValidUntil == nil || now.Before(record.ValidUntil.UTC().Truncate(24*time.Hour).AddDate(0, 0, 1))
				user, userErr := a.st.GetUserByID(ctx, userID)
				if userErr != nil {
					return nil, userErr
				}
				active = paid && starts && ends && store.MonthlyQuotaGroup(user) == store.MonthlyPlusQuotaLimitGroup
				if active {
					expiresAt = record.ValidUntil
				}
			}
		}
		states[userID] = service.SubscriptionState{
			Active:    active,
			ExpiresAt: expiresAt,
		}
	}
	return states, nil
}

func ensureRootUser(ctx context.Context, st store.Store, logger *slog.Logger) error {
	users, err := st.ListUsers(ctx)
	if err != nil {
		return fmt.Errorf("list users for root check: %w", err)
	}

	var rootUser *store.User
	for i := range users {
		user := users[i]
		if store.IsRootRole(user.Role) {
			candidate := user
			rootUser = &candidate
			break
		}
	}

	if rootUser != nil {
		return nil
	}

	bootstrapEmail := strings.ToLower(strings.TrimSpace(os.Getenv("ROOT_BOOTSTRAP_EMAIL")))
	if bootstrapEmail == "" {
		return errors.New("ROOT_BOOTSTRAP_EMAIL is required for the deployment root account")
	}

	if rootUser == nil {
		bootstrapPassword := strings.TrimSpace(os.Getenv(rootBootstrapPasswordEnv))
		if bootstrapPassword == "" {
			return fmt.Errorf("root account missing: set %s to bootstrap it", rootBootstrapPasswordEnv)
		}
		hashed, err := bcrypt.GenerateFromPassword([]byte(bootstrapPassword), bcrypt.DefaultCost)
		if err != nil {
			return fmt.Errorf("hash root bootstrap password: %w", err)
		}

		root := &store.User{
			Name:          rootUsername,
			Email:         bootstrapEmail,
			PasswordHash:  string(hashed),
			EmailVerified: true,
			Role:          store.RoleRoot,
			Level:         store.LevelAdmin,
			Groups:        []string{"Admin"},
			Permissions:   []string{"*"},
			Active:        true,
		}
		if err := st.CreateUser(ctx, root); err != nil {
			return fmt.Errorf("create root user: %w", err)
		}
		rootUser = root
		if logger != nil {
			logger.Warn("root account bootstrapped from deployment configuration", "email", bootstrapEmail)
		}
	}

	return nil
}

func enforceRootProfile(user *store.User) bool {
	if user == nil {
		return false
	}

	changed := false
	if strings.ToLower(strings.TrimSpace(user.Role)) != store.RoleRoot {
		user.Role = store.RoleRoot
		changed = true
	}
	if user.Level != store.LevelAdmin {
		user.Level = store.LevelAdmin
		changed = true
	}
	if !user.Active {
		user.Active = true
		changed = true
	}
	if !user.EmailVerified {
		user.EmailVerified = true
		changed = true
	}
	if !containsCaseInsensitive(user.Groups, "Admin") {
		user.Groups = append(user.Groups, "Admin")
		changed = true
	}
	if !containsExactValue(user.Permissions, "*") {
		user.Permissions = append(user.Permissions, "*")
		changed = true
	}
	return changed
}

func dropPermission(values []string, permission string) []string {
	result := make([]string, 0, len(values))
	for _, value := range values {
		if strings.TrimSpace(value) == permission {
			continue
		}
		result = append(result, value)
	}
	return result
}

func dropGroup(values []string, group string) []string {
	result := make([]string, 0, len(values))
	for _, value := range values {
		if strings.EqualFold(strings.TrimSpace(value), group) {
			continue
		}
		result = append(result, value)
	}
	return result
}

func containsCaseInsensitive(values []string, target string) bool {
	target = strings.TrimSpace(target)
	if target == "" {
		return false
	}
	for _, value := range values {
		if strings.EqualFold(strings.TrimSpace(value), target) {
			return true
		}
	}
	return false
}

func containsExactValue(values []string, target string) bool {
	target = strings.TrimSpace(target)
	if target == "" {
		return false
	}
	for _, value := range values {
		if strings.TrimSpace(value) == target {
			return true
		}
	}
	return false
}

// applyRBACSchema also creates the core account tables used by Store. Keep
// this bootstrap before any Store queries: a fresh Supabase database has no
// public.users table yet, so checking/creating the deployment root account
// must not happen before this step.
func applyRBACSchema(ctx context.Context, db *gorm.DB, driver string) error {
	if db == nil {
		return errors.New("database is nil")
	}

	normalized := strings.ToLower(strings.TrimSpace(driver))
	if normalized != "postgres" && normalized != "postgresql" && normalized != "pgx" {
		return nil
	}

	statements := []string{
		`CREATE TABLE IF NOT EXISTS public.users (
  uuid UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  username TEXT NOT NULL UNIQUE,
  email TEXT NOT NULL UNIQUE,
  email_verified_at TIMESTAMPTZ,
  email_verified BOOLEAN GENERATED ALWAYS AS ((email_verified_at IS NOT NULL)) STORED,
  password TEXT NOT NULL,
  mfa_totp_secret TEXT,
  mfa_enabled BOOLEAN NOT NULL DEFAULT FALSE,
  mfa_secret_issued_at TIMESTAMPTZ,
  mfa_confirmed_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  level INTEGER NOT NULL DEFAULT 20,
  role TEXT NOT NULL DEFAULT 'user',
  groups JSONB NOT NULL DEFAULT '[]'::jsonb,
  permissions JSONB NOT NULL DEFAULT '[]'::jsonb,
  active BOOLEAN NOT NULL DEFAULT TRUE,
  proxy_uuid UUID NOT NULL,
  proxy_uuid_expires_at TIMESTAMPTZ
)`,
		// Older production databases have the compatibility boolean but not
		// the timestamp that the Store write path uses. Add it before the
		// deployment root is created and preserve existing verified users.
		`ALTER TABLE public.users ADD COLUMN IF NOT EXISTS email_verified_at TIMESTAMPTZ`,
		`UPDATE public.users
SET email_verified_at = now()
WHERE email_verified IS TRUE AND email_verified_at IS NULL`,
		`ALTER TABLE public.users ADD COLUMN IF NOT EXISTS proxy_uuid UUID NOT NULL DEFAULT gen_random_uuid()`,
		`ALTER TABLE public.users ALTER COLUMN proxy_uuid DROP DEFAULT`,
		`ALTER TABLE public.users DROP CONSTRAINT IF EXISTS users_proxy_uuid_matches_uuid_ck`,
		`ALTER TABLE public.users ADD COLUMN IF NOT EXISTS proxy_uuid_expires_at TIMESTAMPTZ`,
		`ALTER TABLE public.users ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ NOT NULL DEFAULT now()`,
		`ALTER TABLE public.users ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT now()`,
		`CREATE TABLE IF NOT EXISTS public.email_blacklist (
  email TEXT PRIMARY KEY,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
)`,
		`CREATE TABLE IF NOT EXISTS public.agents (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL DEFAULT '',
  groups JSONB NOT NULL DEFAULT '[]'::jsonb,
  healthy BOOLEAN NOT NULL DEFAULT FALSE,
  last_heartbeat TIMESTAMPTZ,
  clients_count INTEGER NOT NULL DEFAULT 0,
  sync_revision TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
)`,
		`CREATE TABLE IF NOT EXISTS public.sessions (
  token TEXT PRIMARY KEY,
  user_uuid UUID NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
)`,
		// OAuth callbacks and the browser's token exchange may be handled by
		// different Cloud Run instances. Persist the short-lived exchange code
		// so it is not tied to the callback instance's process memory.
		`CREATE TABLE IF NOT EXISTS public.oauth_exchange_codes (
  code TEXT PRIMARY KEY,
  session_token TEXT NOT NULL,
  session_expires_at TIMESTAMPTZ NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
)`,
		`CREATE INDEX IF NOT EXISTS idx_oauth_exchange_codes_expires_at
  ON public.oauth_exchange_codes (expires_at)`,
		`CREATE TABLE IF NOT EXISTS public.rbac_roles (
  role_key TEXT PRIMARY KEY,
  description TEXT NOT NULL DEFAULT '',
  priority INTEGER NOT NULL DEFAULT 100,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
)`,
		`CREATE TABLE IF NOT EXISTS public.rbac_permissions (
  permission_key TEXT PRIMARY KEY,
  description TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
)`,
		`CREATE TABLE IF NOT EXISTS public.rbac_role_permissions (
  role_key TEXT NOT NULL REFERENCES public.rbac_roles(role_key) ON DELETE CASCADE,
  permission_key TEXT NOT NULL REFERENCES public.rbac_permissions(permission_key) ON DELETE CASCADE,
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (role_key, permission_key)
)`,
		`DROP INDEX IF EXISTS public.users_single_root_role_uk`,
		`DO $$
BEGIN
  IF EXISTS (
    SELECT 1
    FROM pg_constraint
    WHERE conname = 'users_root_email_ck'
  ) THEN
    ALTER TABLE public.users
      DROP CONSTRAINT users_root_email_ck;
  END IF;
END
$$`,
	}

	for _, stmt := range statements {
		if err := db.WithContext(ctx).Exec(stmt).Error; err != nil {
			return err
		}
	}

	seedStatements := []string{
		`INSERT INTO public.rbac_roles (role_key, description, priority)
VALUES
  ('root', 'single root account', 0),
  ('operator', 'operation role with configurable permissions', 10),
  ('user', 'standard subscription user', 20),
  ('readonly', 'read-only experience account', 30)
ON CONFLICT (role_key) DO NOTHING`,
		`INSERT INTO public.rbac_permissions (permission_key, description)
VALUES
  ('admin.settings.read', 'read admin matrix settings'),
  ('admin.settings.write', 'update admin matrix settings'),
  ('admin.users.metrics.read', 'read user metrics'),
  ('admin.users.list.read', 'read user list'),
  ('admin.agents.status.read', 'read agent status'),
  ('admin.users.pause.write', 'pause users'),
  ('admin.users.resume.write', 'resume users'),
  ('admin.users.delete.write', 'delete users'),
  ('admin.users.renew_uuid.write', 'renew user proxy uuid'),
  ('admin.users.role.write', 'update/reset user role'),
  ('admin.blacklist.read', 'read blacklist'),
  ('admin.blacklist.write', 'update blacklist')
ON CONFLICT (permission_key) DO NOTHING`,
		`INSERT INTO public.rbac_role_permissions (role_key, permission_key, enabled)
SELECT 'operator', permission_key, true
FROM public.rbac_permissions
ON CONFLICT (role_key, permission_key) DO NOTHING`,
	}

	for _, stmt := range seedStatements {
		if err := db.WithContext(ctx).Exec(stmt).Error; err != nil {
			return err
		}
	}

	return nil
}

// applyBillingSchema provisions the shared accounting control-plane, billing
// catalog, and Stripe webhook audit tables. Accounts and billing-service use
// the same PostgreSQL database, so startup must make the complete write/read
// path available even when an environment was only partially initialized.
// Every statement is additive and idempotent, mirroring applyRBACSchema.
func applyBillingSchema(ctx context.Context, db *gorm.DB, driver string) error {
	if db == nil {
		return errors.New("database is nil")
	}

	normalized := strings.ToLower(strings.TrimSpace(driver))
	if normalized != "postgres" && normalized != "postgresql" && normalized != "pgx" {
		return nil
	}

	for _, statement := range billingSchemaStatements() {
		if err := db.WithContext(ctx).Exec(statement).Error; err != nil {
			return err
		}
	}

	return nil
}

// billingSchemaStatements is intentionally a pure list so its contract can be
// tested without requiring a live PostgreSQL server. Keep it additive: UAT may
// already contain a subset of these tables from an earlier bootstrap.
func billingSchemaStatements() []string {
	return []string{
		// Shared accounting control-plane. Keep these definitions aligned with
		// sql/20260401_accounting_control_plane.sql: the SQL file is the
		// migration artifact, while this bootstrap covers fresh and partially
		// provisioned PostgreSQL environments at service startup.
		`CREATE TABLE IF NOT EXISTS public.traffic_stat_checkpoints (
  node_id TEXT NOT NULL,
  account_uuid UUID NOT NULL REFERENCES public.users(uuid) ON DELETE CASCADE,
  last_uplink_total BIGINT NOT NULL DEFAULT 0,
  last_downlink_total BIGINT NOT NULL DEFAULT 0,
  last_seen_at TIMESTAMPTZ NOT NULL,
  xray_revision TEXT NOT NULL DEFAULT '',
  reset_epoch BIGINT NOT NULL DEFAULT 0,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (node_id, account_uuid)
)`,
		`CREATE TABLE IF NOT EXISTS public.traffic_minute_buckets (
  bucket_start TIMESTAMPTZ NOT NULL,
  node_id TEXT NOT NULL,
  account_uuid UUID NOT NULL REFERENCES public.users(uuid) ON DELETE CASCADE,
  region TEXT NOT NULL DEFAULT '',
  line_code TEXT NOT NULL DEFAULT '',
  uplink_bytes BIGINT NOT NULL DEFAULT 0,
  downlink_bytes BIGINT NOT NULL DEFAULT 0,
  total_bytes BIGINT NOT NULL DEFAULT 0,
  multiplier DOUBLE PRECISION NOT NULL DEFAULT 1.0,
  rating_status TEXT NOT NULL DEFAULT 'pending',
  source_revision TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (bucket_start, node_id, account_uuid, region, line_code)
)`,
		`CREATE TABLE IF NOT EXISTS public.billing_ledger (
  id UUID PRIMARY KEY,
  account_uuid UUID NOT NULL REFERENCES public.users(uuid) ON DELETE CASCADE,
  bucket_start TIMESTAMPTZ NOT NULL,
  bucket_end TIMESTAMPTZ NOT NULL,
  entry_type TEXT NOT NULL,
  rated_bytes BIGINT NOT NULL DEFAULT 0,
  amount_delta DOUBLE PRECISION NOT NULL DEFAULT 0,
  balance_after DOUBLE PRECISION NOT NULL DEFAULT 0,
  pricing_rule_version TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
)`,
		`CREATE TABLE IF NOT EXISTS public.account_billing_profiles (
  account_uuid UUID PRIMARY KEY REFERENCES public.users(uuid) ON DELETE CASCADE,
  package_name TEXT NOT NULL DEFAULT 'default',
  included_quota_bytes BIGINT NOT NULL DEFAULT 0,
  base_price_per_byte DOUBLE PRECISION NOT NULL DEFAULT 0,
  region_multiplier DOUBLE PRECISION NOT NULL DEFAULT 1.0,
  line_multiplier DOUBLE PRECISION NOT NULL DEFAULT 1.0,
  peak_multiplier DOUBLE PRECISION NOT NULL DEFAULT 1.0,
  offpeak_multiplier DOUBLE PRECISION NOT NULL DEFAULT 1.0,
  pricing_rule_version TEXT NOT NULL DEFAULT 'pricing-default-v1',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
)`,
		`CREATE TABLE IF NOT EXISTS public.billing_source_sync_state (
  source_id TEXT PRIMARY KEY,
  last_completed_until TIMESTAMPTZ NULL,
  last_attempted_at TIMESTAMPTZ NULL,
  last_succeeded_at TIMESTAMPTZ NULL,
  last_error TEXT NOT NULL DEFAULT '',
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
)`,
		`CREATE TABLE IF NOT EXISTS public.account_policy_snapshots (
  account_uuid UUID PRIMARY KEY REFERENCES public.users(uuid) ON DELETE CASCADE,
  policy_version TEXT NOT NULL,
  auth_state TEXT NOT NULL DEFAULT 'active',
  rate_profile TEXT NOT NULL DEFAULT 'standard',
  conn_profile TEXT NOT NULL DEFAULT 'standard',
  eligible_node_groups JSONB NOT NULL DEFAULT '[]'::jsonb,
  preferred_strategy TEXT NOT NULL DEFAULT 'ewma',
  degrade_mode TEXT NOT NULL DEFAULT 'deny',
  expires_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
)`,
		`CREATE TABLE IF NOT EXISTS public.node_health_snapshots (
  node_id TEXT PRIMARY KEY,
  region TEXT NOT NULL DEFAULT '',
  line_code TEXT NOT NULL DEFAULT '',
  pricing_group TEXT NOT NULL DEFAULT '',
  stats_enabled BOOLEAN NOT NULL DEFAULT false,
  xray_revision TEXT NOT NULL DEFAULT '',
  healthy BOOLEAN NOT NULL DEFAULT false,
  latency_ms INTEGER NOT NULL DEFAULT 0,
  error_rate DOUBLE PRECISION NOT NULL DEFAULT 0,
  active_connections INTEGER NOT NULL DEFAULT 0,
  health_score DOUBLE PRECISION NOT NULL DEFAULT 0,
  sampled_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
)`,
		`CREATE TABLE IF NOT EXISTS public.scheduler_decisions (
  id UUID PRIMARY KEY,
  account_uuid UUID NULL REFERENCES public.users(uuid) ON DELETE CASCADE,
  node_group TEXT NOT NULL DEFAULT '',
  strategy TEXT NOT NULL DEFAULT '',
  decision TEXT NOT NULL DEFAULT '',
  generated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
)`,
		`CREATE INDEX IF NOT EXISTS idx_traffic_minute_buckets_account_bucket
  ON public.traffic_minute_buckets (account_uuid, bucket_start DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_billing_ledger_account_created
  ON public.billing_ledger (account_uuid, created_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_node_health_snapshots_sampled
  ON public.node_health_snapshots (sampled_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_scheduler_decisions_generated
  ON public.scheduler_decisions (generated_at DESC)`,
		`CREATE TABLE IF NOT EXISTS public.billing_plans (
  plan_id TEXT PRIMARY KEY,
  stripe_price_id TEXT UNIQUE,
  display_name TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL DEFAULT 'subscription',
  included_quota_bytes BIGINT NOT NULL DEFAULT 0,
  package_name TEXT NOT NULL DEFAULT 'default',
  price_amount BIGINT NOT NULL DEFAULT 0,
  price_currency TEXT NOT NULL DEFAULT '',
  price_unit TEXT NOT NULL DEFAULT '',
  price_multipliers JSONB NOT NULL DEFAULT '{}'::jsonb,
  features JSONB NOT NULL DEFAULT '{}'::jsonb,
  trial_days INTEGER NOT NULL DEFAULT 0,
  active BOOLEAN NOT NULL DEFAULT TRUE,
  sort_order INTEGER NOT NULL DEFAULT 0,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
)`,
		// Billing catalog writes are audited by the admin API. Keep the audit
		// table in the same additive startup bootstrap so partially initialized
		// production databases cannot save a plan and then fail its audit write.
		`CREATE TABLE IF NOT EXISTS public.audit_logs (
  uuid UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  action TEXT NOT NULL DEFAULT '',
  actor_uuid UUID,
  details JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
)`,
		`CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at
  ON public.audit_logs (created_at DESC)`,
		// List price for the storefront. Stripe stays the authority on what is
		// charged; these columns are what /prices and the user center display
		// and what the ops console records in audit_logs when a price changes.
		`ALTER TABLE public.billing_plans ADD COLUMN IF NOT EXISTS price_amount BIGINT NOT NULL DEFAULT 0`,
		`ALTER TABLE public.billing_plans ADD COLUMN IF NOT EXISTS price_currency TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE public.billing_plans ADD COLUMN IF NOT EXISTS price_unit TEXT NOT NULL DEFAULT ''`,
		`CREATE TABLE IF NOT EXISTS public.stripe_webhook_events (
  event_id TEXT PRIMARY KEY,
  event_type TEXT NOT NULL DEFAULT '',
  payload JSONB NOT NULL DEFAULT '{}'::jsonb,
  status TEXT NOT NULL DEFAULT 'received',
  last_error TEXT NOT NULL DEFAULT '',
  received_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  processed_at TIMESTAMPTZ
)`,
		`CREATE INDEX IF NOT EXISTS stripe_webhook_events_received_at_idx ON public.stripe_webhook_events (received_at DESC)`,
		// P1.5: arrears episode start, read by billing-service's SuspendSyncer
		// to escalate prolonged arrears to suspend_state='suspended'. The
		// CREATE mirrors sql/20260401_accounting_control_plane.sql so a fresh
		// database won't fail the ALTER before that migration has run.
		`CREATE TABLE IF NOT EXISTS public.account_quota_states (
  account_uuid UUID PRIMARY KEY REFERENCES public.users(uuid) ON DELETE CASCADE,
  remaining_included_quota BIGINT NOT NULL DEFAULT 0,
  current_balance DOUBLE PRECISION NOT NULL DEFAULT 0,
  arrears BOOLEAN NOT NULL DEFAULT false,
  throttle_state TEXT NOT NULL DEFAULT 'normal',
  suspend_state TEXT NOT NULL DEFAULT 'active',
  proxy_access_state TEXT NOT NULL DEFAULT 'active',
  last_rated_bucket_at TIMESTAMPTZ NULL,
  effective_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
)`,
		`ALTER TABLE public.account_quota_states ADD COLUMN IF NOT EXISTS arrears_since TIMESTAMPTZ NULL`,
		// Billing period bounds for the current quota grant, so usage/summary
		// can answer "how much used this period" and "when does it reset"
		// without a source of truth beyond this table. Written by entitlement
		// sync (Accounts owns quota-grant fields); Billing only consumes.
		`ALTER TABLE public.account_quota_states ADD COLUMN IF NOT EXISTS period_start TIMESTAMPTZ NULL`,
		`ALTER TABLE public.account_quota_states ADD COLUMN IF NOT EXISTS period_end TIMESTAMPTZ NULL`,
		`ALTER TABLE public.account_quota_states ADD COLUMN IF NOT EXISTS proxy_access_state TEXT NOT NULL DEFAULT 'active'`,
		`ALTER TABLE public.billing_plans ADD COLUMN IF NOT EXISTS high_speed_quota_bytes BIGINT NOT NULL DEFAULT 0`,
		`ALTER TABLE public.account_billing_profiles ADD COLUMN IF NOT EXISTS high_speed_quota_bytes BIGINT NOT NULL DEFAULT 0`,
		`ALTER TABLE public.account_quota_states ADD COLUMN IF NOT EXISTS remaining_high_speed_quota BIGINT NOT NULL DEFAULT 0`,
		`ALTER TABLE public.traffic_minute_buckets ADD COLUMN IF NOT EXISTS routing_pool TEXT NOT NULL DEFAULT ''`,
	}

}

// ensureDefaultBillingPlans seeds the well-known catalog rows once. The only
// exception is the retired TRIAL-7D row: product policy is Free -> Pro, so an
// old deployment must not continue to publish that plan after an upgrade.
//
// Because it is insert-only, changing a default here only affects databases
// that have never been seeded. An environment already carrying the old row
// keeps it, and must be corrected through the admin API so the change lands in
// audit_logs — see roadmap/feature-subscription-billing-operations/12.
func ensureDefaultBillingPlans(ctx context.Context, st store.Store) error {
	if st == nil {
		return nil
	}

	if legacyTrial, err := st.GetBillingPlan(ctx, store.BillingPlanTrial7D); err == nil {
		if legacyTrial.Active {
			legacyTrial.Active = false
			if err := st.UpsertBillingPlan(ctx, legacyTrial); err != nil {
				return err
			}
		}
	} else if !errors.Is(err, store.ErrBillingPlanNotFound) {
		return err
	}

	defaults := []store.BillingPlan{
		{
			PlanID:             store.BillingPlanWhitelistFree,
			DisplayName:        "白名单免费体验组",
			Kind:               "whitelist_group",
			IncludedQuotaBytes: 5 * 1024 * 1024 * 1024, // 5 GiB per natural month (configurable)
			PackageName:        "whitelist",
			PriceAmount:        0,
			PriceCurrency:      "CNY",
			PriceUnit:          "month",
			Features: map[string]any{
				"family":        "whitelist",
				"tier_rank":     0,
				"internal_only": true,
				"quota_cycle":   "natural_month",
				"allowed_pools": []string{"Media-Pool"},
				"fast_lane":     map[string]any{"mode": "none"},
				"dunning":       map[string]any{"policy": "none", "grace_days": 3},
				"description":   "白名单免费用户默认仅开放基础共享节点（Media-Pool），月度免费额度可在管理台调整。",
			},
			Active:    true,
			SortOrder: 5,
		},
		{
			PlanID:             store.BillingPlanPlus,
			DisplayName:        "Plus Go",
			Kind:               "subscription",
			IncludedQuotaBytes: 30 * 1024 * 1024 * 1024, // 30 GiB per month
			PackageName:        "plus",
			PriceAmount:        2000,
			PriceCurrency:      "CNY",
			PriceUnit:          "month",
			Features: map[string]any{
				"family":      "plus",
				"tier_rank":   10,
				"quota_cycle": "natural_month",
				"fast_lane":   map[string]any{"mode": "none"},
				"dunning":     map[string]any{"policy": "pause_traffic", "grace_days": 3},
				"audience":    "订阅用户",
				"comparison_matrix": map[string]any{
					"resources": "Media-Pool 共享资源池",
					"exit_ip":   "共享出口",
				},
			},
			Active:    true,
			SortOrder: 10,
		},
		{
			PlanID:             store.BillingPlanPlusMonthly2026,
			DisplayName:        "Plus",
			Kind:               "subscription",
			IncludedQuotaBytes: 60 * 1024 * 1024 * 1024, // 60 GiB per month
			PackageName:        "plus",
			PriceAmount:        3900,
			PriceCurrency:      "CNY",
			PriceUnit:          "month",
			Features: map[string]any{
				"family":      "plus",
				"tier_rank":   10,
				"quota_cycle": "natural_month",
				"fast_lane":   map[string]any{"mode": "none"},
				"dunning":     map[string]any{"policy": "pause_traffic", "grace_days": 3},
				"audience":    "订阅用户",
				"comparison_matrix": map[string]any{
					"resources": "Media-Pool 共享资源池",
					"exit_ip":   "共享出口",
				},
			},
			Active:    true,
			SortOrder: 15,
		},
		{
			PlanID:              store.BillingPlanProMonthlyV2,
			DisplayName:         "Pro 月付",
			Kind:                "subscription",
			IncludedQuotaBytes:  60 * 1024 * 1024 * 1024, // 60 GiB VPS per month
			HighSpeedQuotaBytes: 30 * 1024 * 1024 * 1024, // 30 GiB high-speed per month
			PackageName:         "pro",
			PriceAmount:         5900,
			PriceCurrency:       "CNY",
			PriceUnit:           "month",
			Features: map[string]any{
				"family":      "pro",
				"tier_rank":   20,
				"quota_cycle": "natural_month",
				"fast_lane":   map[string]any{"mode": "quota"},
				"dunning":     map[string]any{"policy": "pause_traffic", "grace_days": 3},
				"audience":    "订阅用户",
				"highlight":   true,
				"comparison_matrix": map[string]any{
					"resources": "60GB Media-Pool + 30GB Pro-EC2-Pool",
					"exit_ip":   "Pro 专属高速节点",
				},
			},
			Active:    true,
			SortOrder: 20,
		},
		{
			PlanID:             "CUSTOM-AI-CONSULT-2026",
			DisplayName:        "Custom 节点和咨询",
			Kind:               "service",
			IncludedQuotaBytes: 0,
			PackageName:        "custom",
			PriceAmount:        10000,
			PriceCurrency:      "CNY",
			PriceUnit:          "once",
			Features: map[string]any{
				"family":           "custom",
				"tier_rank":        30,
				"checkout_mode":    "payment",
				"price_unit_label": "小时/次",
				"audience":         "面向非订阅用户的付费服务",
				"description":      "定制节点与开源解决方案/AI工具咨询（100元/小时/次；支持：MacOS Windows Linux IOS Android，不支持：国产华为纯血鸿蒙系统）",
				"dunning":          map[string]any{"policy": "none", "grace_days": 3},
				"comparison_matrix": map[string]any{
					"support": "MacOS / Windows / Linux / IOS / Android（不支持国产华为纯血鸿蒙系统）",
				},
			},
			Active:    true,
			SortOrder: 50,
		},
	}

	for i := range defaults {
		if _, err := st.GetBillingPlan(ctx, defaults[i].PlanID); err == nil {
			continue
		} else if !errors.Is(err, store.ErrBillingPlanNotFound) {
			return err
		}
		if err := st.UpsertBillingPlan(ctx, &defaults[i]); err != nil {
			return err
		}
	}

	return nil
}

func runServer(ctx context.Context, cfg *config.Config, logger *slog.Logger) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if cfg == nil {
		return errors.New("config is nil")
	}
	runtimeConfig := cfg.DatabaseRuntime
	if cfg.DatabaseRuntime.Managed() {
		reviewed, dsn, err := dbruntime.FromEnvironment()
		if err != nil {
			return err
		}
		if reviewed != cfg.DatabaseRuntime || dsn != cfg.Store.DSN || !cfg.Store.SchemaManaged {
			return errors.New("managed runtime configuration differs from explicit deployment controls")
		}
		if reviewed.Role == dbruntime.Standby {
			return runDatabaseStandby(ctx, cfg)
		}
	}

	if logger == nil {
		logger = slog.Default()
	}
	logger = logger.With(observability.RuntimeLogAttrs("web-saas-accounts")...)
	shutdownTracing, tracingProvider, err := observability.ConfigureTracing(ctx, "web-saas-accounts")
	if err != nil {
		logger.Warn("tracing disabled", "err", err)
	} else {
		defer func() {
			if err := shutdownTracing(context.Background()); err != nil {
				logger.Warn("failed to flush traces", "err", err)
			}
		}()
	}

	addr := strings.TrimSpace(cfg.Server.Addr)
	if addr == "" {
		addr = ":8080"
	}

	tlsSettings := cfg.Server.TLS
	certFile := strings.TrimSpace(tlsSettings.CertFile)
	keyFile := strings.TrimSpace(tlsSettings.KeyFile)
	caFile := strings.TrimSpace(tlsSettings.CAFile)
	clientCAFile := strings.TrimSpace(tlsSettings.ClientCAFile)

	useTLS := tlsSettings.IsEnabled()

	// Cloud Run's startup probe only checks that something accepts connections
	// on $PORT. Binding after the business store is reachable makes a saturated
	// connection pool self-sustaining: the incoming revision never listens, its
	// probe fails, traffic never shifts, and the outgoing revision goes on
	// holding the very connections the newcomer is waiting for. Bind first and
	// report readiness separately, so the rollout can drain the revision that
	// owns them. TLS serving keeps its original single-phase listener.
	var gate *readinessGate
	if !useTLS {
		gate, err = startReadinessGate(addr, cfg.Server.ReadTimeout, cfg.Server.WriteTimeout, logger)
		if err != nil {
			return err
		}
		defer func() {
			if cerr := gate.close(); cerr != nil && !errors.Is(cerr, http.ErrServerClosed) {
				logger.Warn("failed to close account service listener", "err", cerr)
			}
		}()
		stopOnCancel := context.AfterFunc(ctx, func() { _ = gate.close() })
		defer stopOnCancel()
		logger.Info("listening before dependencies are ready", "addr", gate.addr())
	}

	storeCfg := store.Config{
		Driver:       cfg.Store.Driver,
		DSN:          cfg.Store.DSN,
		MaxOpenConns: cfg.Store.MaxOpenConns,
		MaxIdleConns: cfg.Store.MaxIdleConns,
	}

	// Initialize business store with retries to account for sidecar startup
	var st store.Store
	var cleanup func(context.Context) error
	for i := 0; i < 15; i++ {
		attemptCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		st, cleanup, err = store.New(attemptCtx, storeCfg)
		cancel()
		if err == nil {
			break
		}
		if storeCfg.Driver == "" || storeCfg.Driver == "memory" {
			return err
		}
		slog.Warn("retrying business store connection...", "attempt", i+1, "err", err)
		timer := time.NewTimer(2 * time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	if err != nil {
		return fmt.Errorf("business store connection failed after sidecar wait: %w", err)
	}
	defer func() {
		if cleanup == nil {
			return
		}
		if err := cleanup(context.Background()); err != nil {
			logger.Error("failed to close store", "err", err)
		}
	}()

	gormDB, gormCleanup, err := openAdminSettingsDB(cfg.Store)
	if err != nil {
		return err
	}
	defer func() {
		if gormCleanup != nil {
			if err := gormCleanup(context.Background()); err != nil {
				logger.Error("failed to close admin settings db", "err", err)
			}
		}
	}()
	if cfg.DatabaseRuntime.Managed() {
		sqlDB, err := gormDB.DB()
		if err != nil {
			return errors.New("native runtime database unavailable")
		}
		verifyCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		runtimeConfig.SchemaVersion, err = migrate.VerifiedNativeRuntimeVersion(verifyCtx, sqlDB)
		cancel()
		if err != nil {
			return err
		}
	}

	service.SetDB(gormDB)
	enableLegacyOverlay := false
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ACCOUNTS_ENABLE_LEGACY_OVERLAY_ROUTES"))) {
	case "1", "true", "yes", "on":
		enableLegacyOverlay = true
	}
	var overlayService *overlay.Service
	if enableLegacyOverlay {
		overlayConfig, cfgErr := overlay.ConfigFromEnv()
		if cfgErr != nil {
			return cfgErr
		}
		overlayConfig.SchemaManaged = cfg.DatabaseRuntime.Managed()
		overlayService, err = overlay.NewService(gormDB, overlayConfig)
		if err != nil {
			return err
		}
		overlayService.StartSessionCleanup(ctx, overlay.DefaultSessionCleanupInterval, overlay.DefaultEnrollmentRetention, func(deleted int64, cleanupErr error) {
			if cleanupErr != nil {
				logger.Warn("overlay enrollment session cleanup failed", "err", cleanupErr)
				return
			}
			if deleted > 0 {
				logger.Info("pruned expired overlay enrollment sessions", "deleted", deleted)
			}
		})
	} else {
		logger.Info("legacy overlay control-plane routes disabled; served by xconnect-controller")
	}

	if !cfg.DatabaseRuntime.Managed() {
		// The root-account check below reads public.users. Bootstrap the core
		// account/RBAC schema first so a new environment can start without a
		// separately pre-applied schema migration.
		if err := applyRBACSchema(ctx, gormDB, cfg.Store.Driver); err != nil {
			return fmt.Errorf("apply rbac schema: %w", err)
		}

		if err := ensureRootUser(ctx, st, logger); err != nil {
			return err
		}

		if err := ensureReviewUser(ctx, st, cfg.ReviewAccount, logger); err != nil {
			logger.Warn("failed to ensure review user", "err", err)
		}
		if err := st.EnsureTenant(ctx, &store.Tenant{
			ID:      store.SharedXWorkmateTenantID,
			Name:    store.SharedXWorkmateTenantName,
			Edition: store.SharedPublicTenantEdition,
		}); err != nil {
			return fmt.Errorf("ensure shared xworkmate tenant: %w", err)
		}
		sharedTenantDomain := resolveSharedXWorkmateDomain()
		if sharedTenantDomain == "" {
			return errors.New("XWORKMATE_SHARED_TENANT_DOMAIN is required for the shared XWorkmate tenant")
		}
		if err := st.EnsureTenantDomain(ctx, &store.TenantDomain{
			TenantID:  store.SharedXWorkmateTenantID,
			Domain:    sharedTenantDomain,
			Kind:      store.TenantDomainKindGenerated,
			IsPrimary: true,
			Status:    store.TenantDomainStatusVerified,
		}); err != nil {
			return fmt.Errorf("ensure shared xworkmate tenant domain: %w", err)
		}
		for _, domain := range store.ConfiguredSharedTenantDomains() {
			if domain == sharedTenantDomain {
				continue
			}
			if err := st.EnsureTenantDomain(ctx, &store.TenantDomain{
				TenantID:  store.SharedXWorkmateTenantID,
				Domain:    domain,
				Kind:      store.TenantDomainKindCustom,
				IsPrimary: false,
				Status:    store.TenantDomainStatusVerified,
			}); err != nil {
				return fmt.Errorf("ensure configured shared xworkmate tenant domain %q: %w", domain, err)
			}
		}

	}

	r := gin.New()
	r.Use(observability.GinMiddleware(tracingProvider, "web-saas-accounts"))
	corsConfig := buildCORSConfig(logger, cfg.Server, st)
	if corsConfig.AllowAllOrigins {
		logger.Info("configured cors", "allowAllOrigins", true)
	} else {
		logger.Info("configured cors", "allowedOrigins", cfg.Server.AllowedOrigins, "dynamicTenantDomains", true)
	}
	r.Use(cors.New(corsConfig))
	r.Use(gin.Recovery())
	r.Use(func(c *gin.Context) {
		start := time.Now()
		c.Next()
		attrs := []any{"method", c.Request.Method, "path", c.FullPath(), "status", c.Writer.Status(), "latency", time.Since(start)}
		attrs = append(attrs, observability.TraceLogAttrs(c.Request.Context())...)
		logger.InfoContext(c.Request.Context(), "request", attrs...)
	})

	if cfg.Auth.RegistrationMode != "" && cfg.Auth.RegistrationMode != "email" && cfg.Auth.RegistrationMode != "open" {
		return fmt.Errorf("invalid auth.registrationMode")
	}

	var emailSender api.EmailSender
	emailVerificationEnabled := cfg.Registration.EmailVerification
	smtpHost := strings.TrimSpace(cfg.SMTP.Host)
	if smtpHost == "" {
		emailVerificationEnabled = false
	}
	if smtpHost != "" && isExampleDomain(smtpHost) {
		emailVerificationEnabled = false
		logger.Warn("smtp host is a placeholder; disabling email delivery", "host", smtpHost)
		smtpHost = ""
	}
	if smtpHost != "" {
		switch {
		case strings.TrimSpace(cfg.SMTP.Username) == "":
			emailVerificationEnabled = false
			logger.Warn("smtp username is missing; disabling email verification", "host", smtpHost)
		case strings.TrimSpace(cfg.SMTP.Password) == "":
			emailVerificationEnabled = false
			logger.Warn("smtp password is missing; disabling email verification", "host", smtpHost)
		case strings.TrimSpace(cfg.SMTP.From) == "":
			emailVerificationEnabled = false
			logger.Warn("smtp from address is missing; disabling email verification", "host", smtpHost)
		}
	}
	if smtpHost != "" {
		tlsMode := mailer.ParseTLSMode(cfg.SMTP.TLS.Mode)
		sender, err := mailer.New(mailer.Config{
			Host:               smtpHost,
			Port:               cfg.SMTP.Port,
			Username:           cfg.SMTP.Username,
			Password:           cfg.SMTP.Password,
			From:               cfg.SMTP.From,
			ReplyTo:            cfg.SMTP.ReplyTo,
			Timeout:            cfg.SMTP.Timeout,
			TLSMode:            tlsMode,
			InsecureSkipVerify: cfg.SMTP.TLS.InsecureSkipVerify,
		})
		if err != nil {
			return err
		}
		emailSender = mailerAdapter{sender: sender}
	}
	if emailSender == nil {
		emailVerificationEnabled = false
	}

	// Initialize TokenService for authentication
	var tokenService *auth.TokenService
	if cfg.Auth.Enable {
		accessExpiry := cfg.Auth.Token.AccessExpiry
		if accessExpiry <= 0 {
			accessExpiry = 1 * time.Hour
		}
		refreshExpiry := cfg.Auth.Token.RefreshExpiry
		if refreshExpiry <= 0 {
			refreshExpiry = 168 * time.Hour // 7 days
		}

		jwtSigningCfg, err := auth.LoadJWTSigningConfigFromEnv()
		if err != nil {
			return err
		}

		tokenService = auth.NewTokenService(auth.TokenConfig{
			PublicToken:              cfg.Auth.Token.PublicToken,
			RefreshSecret:            cfg.Auth.Token.RefreshSecret,
			AccessSecret:             cfg.Auth.Token.AccessSecret,
			AccessExpiry:             accessExpiry,
			RefreshExpiry:            refreshExpiry,
			SigningKeyID:             jwtSigningCfg.SigningKeyID,
			SigningPrivateKey:        jwtSigningCfg.SigningPrivateKey,
			PreviousSigningKeyID:     jwtSigningCfg.PreviousSigningKeyID,
			PreviousSigningPublicKey: jwtSigningCfg.PreviousSigningPublicKey,
		})
		logger.Info("token service initialized", "auth_enabled", cfg.Auth.Enable, "eddsa_jwks_enabled", len(jwtSigningCfg.SigningPrivateKey) == ed25519.PrivateKeySize)
	}

	if !cfg.DatabaseRuntime.Managed() {
		if err := applyBillingSchema(ctx, gormDB, cfg.Store.Driver); err != nil {
			return fmt.Errorf("apply billing schema: %w", err)
		}
	}

	// Bridge is the task-session runtime owner. Accounts only provisions and
	// exposes the durable PostgreSQL control-plane contract. The existing API
	// adapter is wired to that store in PostgreSQL environments so UAT never
	// falls back to process-local session state.
	taskSessionStore := tasksession.Store(tasksession.NewMemoryStore())
	normalizedStoreDriver := strings.ToLower(strings.TrimSpace(cfg.Store.Driver))
	if normalizedStoreDriver == "postgres" || normalizedStoreDriver == "postgresql" || normalizedStoreDriver == "pgx" {
		sqlDB, err := gormDB.DB()
		if err != nil {
			return fmt.Errorf("open task session database: %w", err)
		}
		if !cfg.DatabaseRuntime.Managed() {
			if err := tasksession.ApplyPostgresSchema(ctx, sqlDB); err != nil {
				return fmt.Errorf("apply task session schema: %w", err)
			}
		}

		postgresTaskSessions, err := tasksession.NewPostgresStore(sqlDB)
		if err != nil {
			return fmt.Errorf("initialize task session store: %w", err)
		}
		taskSessionStore = postgresTaskSessions
	}

	if !cfg.DatabaseRuntime.Managed() {
		if err := ensureDefaultBillingPlans(ctx, st); err != nil {
			logger.Warn("failed to seed default billing plans", "err", err)
		}

		if enabled, err := st.EnsureBillingEventQueue(ctx); err != nil {
			logger.Warn("failed to prepare billing event queue", "err", err)
		} else if enabled {
			logger.Info("billing event queue ready", "queue", store.BillingEventQueueName)
		} else {
			logger.Warn("pgmq extension unavailable; billing event publishing disabled",
				"hint", "run CREATE EXTENSION pgmq as superuser (image ships pgmq v1.8.0)")
		}

	}

	gormSource, err := xrayconfig.NewGormClientSource(gormDB)
	if err != nil {
		return err
	}

	enableLegacyAgentServer := envBoolDefault("ACCOUNTS_ENABLE_LEGACY_AGENT_SERVER_ROUTES", true)
	enableLegacyMarketingEmail := envBoolDefault("ACCOUNTS_ENABLE_LEGACY_MARKETING_EMAIL_ROUTES", true)
	enableMarketingEmailWorker := envBoolDefault("ACCOUNTS_ENABLE_MARKETING_EMAIL_WORKER", true)
	agentUsersCacheTTL := resolveAgentUsersCacheTTL()

	if !enableLegacyAgentServer {
		logger.Info("legacy agent-server control-plane routes disabled")
	}
	if !enableLegacyMarketingEmail {
		logger.Info("legacy marketing email routes disabled")
	}

	var agentRegistry *agentserver.Registry
	if len(cfg.Agents.Credentials) > 0 {
		creds := make([]agentserver.Credential, 0, len(cfg.Agents.Credentials))
		for _, c := range cfg.Agents.Credentials {
			creds = append(creds, agentserver.Credential{
				ID:     c.ID,
				Name:   c.Name,
				Token:  c.Token,
				Groups: append([]string(nil), c.Groups...),
			})
		}
		agentRegistry, err = agentserver.NewRegistry(agentserver.Config{Credentials: creds})
		if err != nil {
			return err
		}
	} else if token := os.Getenv("INTERNAL_SERVICE_TOKEN"); token != "" {
		// Fallback: if no credentials configured but we have an internal token,
		// create a wildcard credential that accepts any agent presenting this token.
		// The actual agent ID will be extracted from the request (e.g., X-Agent-ID header).
		// This allows multiple agents to authenticate with the same shared token.
		agentRegistry, err = agentserver.NewRegistry(agentserver.Config{
			Credentials: []agentserver.Credential{{
				ID:     "*", // Wildcard: accept any agent ID
				Name:   "Internal Agents (Shared Token)",
				Token:  token,
				Groups: []string{"internal"},
			}},
		})
		if err != nil {
			return err
		}
	}

	if agentRegistry != nil {
		agentRegistry.SetStore(st)
		agentRegistry.SetLogger(logger.With("component", "agent-registry"))
		if err := agentRegistry.Load(ctx); err != nil {
			logger.Warn("failed to load agents from store", "err", err)
		} else {
			agents := agentRegistry.Agents()
			logger.Info("loaded agents from store", "count", len(agents))
		}

		// Start background sync task to keep in-memory registry updated from DB
		if cfg.DatabaseRuntime.MayRunBackgroundWriters() {
			go func() {
				ticker := time.NewTicker(1 * time.Minute)
				defer ticker.Stop()
				for {
					select {
					case <-ctx.Done():
						return
					case <-ticker.C:
						if err := agentRegistry.Load(ctx); err != nil {
							logger.Warn("failed to reload agents from store", "err", err)
						} else {
							// logger.Debug("reloaded agents from store", "count", len(agentRegistry.Agents()))
						}
					}
				}
			}()

			// Start background cleanup task for stale agents (e.g., those that haven't heartbeated for 10 minutes)
			if enableLegacyAgentServer {
				go runAgentCleanup(ctx, st, logger)
			}
		}
	}

	var stopXraySync func(context.Context) error
	if cfg.Xray.Sync.Enabled && cfg.DatabaseRuntime.MayRunBackgroundWriters() {
		syncInterval := cfg.Xray.Sync.Interval
		if syncInterval <= 0 {
			syncInterval = 5 * time.Minute
		}
		outputPath := strings.TrimSpace(cfg.Xray.Sync.OutputPath)
		if outputPath == "" {
			outputPath = "/usr/local/etc/xray/config.json"
		}
		syncer, err := xrayconfig.NewPeriodicSyncer(xrayconfig.PeriodicOptions{
			Logger:   logger.With("component", "xray-sync"),
			Interval: syncInterval,
			Source:   gormSource,
			Generators: []xrayconfig.Generator{
				{
					Definition: xrayconfig.XHTTPDefinition(),
					OutputPath: "/usr/local/etc/xray/config.json", // Match user's xhttp config path
					Domain:     cfg.Xray.Sync.Domain,
				},
				{
					Definition: xrayconfig.TCPDefinition(),
					OutputPath: "/usr/local/etc/xray/tcp-config.json", // Match user's tcp config path
					Domain:     cfg.Xray.Sync.Domain,
				},
			},
			ValidateCommand: cfg.Xray.Sync.ValidateCommand,
			RestartCommand:  cfg.Xray.Sync.RestartCommand,
		})
		if err != nil {
			return err
		}
		stop, err := syncer.Start(ctx)
		if err != nil {
			return err
		}
		logger.Info("xray periodic sync enabled", "interval", syncInterval, "output", outputPath)
		stopXraySync = stop
	}

	if stopXraySync != nil {
		defer func() {
			waitCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := stopXraySync(waitCtx); err != nil {
				logger.Warn("xray syncer shutdown", "err", err)
			}
		}()
	}

	xworkmateVaultService, err := api.NewXWorkmateVaultService(api.XWorkmateVaultConfig{
		Address:   strings.TrimSpace(os.Getenv("XWORKMATE_VAULT_ADDR")),
		Token:     strings.TrimSpace(os.Getenv("XWORKMATE_VAULT_TOKEN")),
		Namespace: strings.TrimSpace(os.Getenv("XWORKMATE_VAULT_NAMESPACE")),
		Mount:     strings.TrimSpace(os.Getenv("XWORKMATE_VAULT_MOUNT")),
	})
	if err != nil {
		return err
	}
	if !cfg.DatabaseRuntime.Managed() {
		if err := ensureSharedXWorkmateProfile(
			ctx,
			st,
			resolveSharedXWorkmateBootstrapConfig(),
			logger,
		); err != nil {
			logger.Warn("failed to ensure shared xworkmate profile", "err", err)
		}

	}

	options := []api.Option{
		api.WithStore(st),
		api.WithTaskSessionStore(taskSessionStore),
		api.WithSessionTTL(cfg.Session.TTL),
		api.WithEmailSender(emailSender),
		api.WithEmailVerification(emailVerificationEnabled),
		api.WithAccountDeletionRequests(gormDB.Dialector.Name() == "postgres" && envBoolDefault("ACCOUNT_DELETION_REQUESTS_ENABLED", false)),
		api.WithRegistrationMode(cfg.Auth.RegistrationMode),
		api.WithTokenService(tokenService),
		api.WithOAuthFrontendURL(cfg.Auth.OAuth.FrontendURL),
		api.WithServerPublicURL(cfg.Server.PublicURL),
		api.WithStripeConfig(api.StripeConfig{
			Mode:                  strings.TrimSpace(os.Getenv("STRIPE_MODE")),
			SecretKey:             strings.TrimSpace(os.Getenv("STRIPE_SECRET_KEY")),
			WebhookSecret:         strings.TrimSpace(os.Getenv("STRIPE_WEBHOOK_SECRET")),
			AllowedPriceIDs:       api.ParseStripeAllowedPriceIDs(os.Getenv("STRIPE_ALLOWED_PRICE_IDS")),
			FrontendURL:           strings.TrimSpace(cfg.Auth.OAuth.FrontendURL),
			PortalConfigurationID: strings.TrimSpace(os.Getenv("STRIPE_PORTAL_CONFIGURATION_ID")),
		}),
	}
	if xworkmateVaultService != nil {
		options = append(options, api.WithXWorkmateVaultService(xworkmateVaultService))
	}

	if agentRegistry != nil {
		options = append(options, api.WithAgentStatusReader(agentRegistry))
	}

	// Initialize User Metrics Service
	metricsSvc := &service.UserMetricsService{
		Users:         &metricsAdapter{st: st},
		Subscriptions: &metricsAdapter{st: st},
	}
	options = append(options, api.WithUserMetricsProvider(metricsSvc))

	// Initialize OAuth providers
	oauthProviders := make(map[string]auth.OAuthProvider)
	if cfg.Auth.Enable {
		if cfg.Auth.OAuth.GitHub.ClientID != "" {
			redirectURL := cfg.Auth.OAuth.GitHub.RedirectURL
			if redirectURL == "" {
				redirectURL = cfg.Auth.OAuth.RedirectURL
			}
			oauthProviders["github"] = auth.NewGitHubProvider(
				cfg.Auth.OAuth.GitHub.ClientID,
				cfg.Auth.OAuth.GitHub.ClientSecret,
				redirectURL,
			)
		}
		if cfg.Auth.OAuth.Google.ClientID != "" {
			redirectURL := cfg.Auth.OAuth.Google.RedirectURL
			if redirectURL == "" {
				redirectURL = cfg.Auth.OAuth.RedirectURL
			}
			oauthProviders["google"] = auth.NewGoogleProvider(
				cfg.Auth.OAuth.Google.ClientID,
				cfg.Auth.OAuth.Google.ClientSecret,
				redirectURL,
			)
		}
		appleIOSBundleID := firstNonEmptyString(
			cfg.Auth.OAuth.Apple.IOSBundleID,
			os.Getenv("APPLE_OAUTH_IOS_BUNDLE_ID"),
			auth.DefaultAppleIOSBundleID,
		)
		options = append(options, api.WithAppleNativeVerifier(auth.NewAppleIDTokenVerifier(appleIOSBundleID)))
		if appleProvider, err := buildAppleOAuthProvider(cfg.Auth.OAuth, logger); err != nil {
			logger.Warn("apple oauth disabled due to incomplete or invalid configuration", "err", err)
		} else if appleProvider != nil {
			oauthProviders["apple"] = appleProvider
		}
	}
	options = append(options, api.WithOAuthProviders(oauthProviders))
	options = append(options, api.WithAgentRegistry(agentRegistry), api.WithAgentManagedConfigPath(os.Getenv("AGENT_MANAGED_CONFIG_PATH")))
	options = append(options, api.WithGormDB(gormDB))
	if sqlDB, dbErr := gormDB.DB(); dbErr != nil {
		return fmt.Errorf("open admin settings sql db: %w", dbErr)
	} else {
		businessDB, _ := st.(interface{ Ping(context.Context) error })
		options = append(options, api.WithDBHealth(func(probeCtx context.Context) error {
			if businessDB != nil {
				if err := businessDB.Ping(probeCtx); err != nil {
					return err
				}
			}
			return sqlDB.PingContext(probeCtx)
		}))
	}
	if enableLegacyOverlay && overlayService != nil {
		options = append(options, api.WithOverlayService(overlayService))
	} else {
		options = append(options, api.WithDisableLegacyOverlayRoutes(true))
	}
	options = append(options,
		api.WithDisableLegacyAgentServerRoutes(!enableLegacyAgentServer),
		api.WithDisableLegacyMarketingEmailRoutes(!enableLegacyMarketingEmail),
		api.WithAgentUsersCacheTTL(agentUsersCacheTTL),
	)

	// Pre-load sandbox bindings from database into the registry
	if agentRegistry != nil {
		var sandboxBindings []model.SandboxBinding
		if err := gormDB.Find(&sandboxBindings).Error; err == nil {
			for _, b := range sandboxBindings {
				agentRegistry.SetSandboxAgent(b.AgentID, true)
			}
		}
	}

	if enableMarketingEmailWorker && cfg.DatabaseRuntime.MayRunBackgroundWriters() {
		options = append(options, api.WithEmailWorkerContext(ctx))
	}
	logger.Info("account decoupling flags",
		"legacy_overlay", enableLegacyOverlay,
		"legacy_agent_server", enableLegacyAgentServer,
		"legacy_marketing_email", enableLegacyMarketingEmail,
		"marketing_email_worker", enableMarketingEmailWorker,
		"agent_users_cache_ttl", agentUsersCacheTTL,
	)
	api.RegisterRoutes(r, options...)
	if cfg.DatabaseRuntime.MayRunBackgroundWriters() {
		api.StartAnnualQuotaReconciler(ctx, st, logger.With("component", "annual-quota"))
		api.StartSubscriptionAccessReconciler(ctx, st, logger.With("component", "subscription-access"))
	}
	runtimeHandler := runtimeConfig.Wrap(r, api.RuntimeImageMetadata)

	var tlsConfig *tls.Config
	if useTLS {
		if certFile == "" || keyFile == "" {
			return fmt.Errorf("tls is enabled but certFile (%q) or keyFile (%q) is empty", certFile, keyFile)
		}

		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return fmt.Errorf("failed to load tls certificate: %w", err)
		}

		if caFile != "" {
			caPEM, err := os.ReadFile(caFile)
			if err != nil {
				return fmt.Errorf("failed to read ca file %q: %w", caFile, err)
			}

			var block *pem.Block
			existing := make(map[string]struct{}, len(cert.Certificate))
			for _, c := range cert.Certificate {
				existing[string(c)] = struct{}{}
			}

			for len(caPEM) > 0 {
				block, caPEM = pem.Decode(caPEM)
				if block == nil {
					break
				}
				if block.Type != "CERTIFICATE" || len(block.Bytes) == 0 {
					continue
				}
				if _, ok := existing[string(block.Bytes)]; ok {
					continue
				}
				cert.Certificate = append(cert.Certificate, block.Bytes)
			}

			if len(cert.Certificate) == 0 {
				return fmt.Errorf("ca file %q did not contain any certificates", caFile)
			}
		}

		tlsConfig = &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{cert},
		}

		if clientCAFile != "" {
			caBytes, err := os.ReadFile(clientCAFile)
			if err != nil {
				return err
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(caBytes) {
				return errors.New("failed to parse client CA file")
			}
			tlsConfig.ClientCAs = pool
			tlsConfig.ClientAuth = tls.RequireAndVerifyClientCert
		}
	} else {
		if certFile != "" || keyFile != "" {
			logger.Info("TLS disabled; certificate paths will be ignored", "certFile", certFile, "keyFile", keyFile)
		}
		if clientCAFile != "" {
			logger.Warn("client CA configured but TLS is disabled; ignoring", "clientCAFile", clientCAFile)
		}
	}

	logger.Info("starting account service", "addr", addr, "tls", useTLS)

	var listenCertFile, listenKeyFile string
	if useTLS {
		// The plaintext path serves through the listener opened before the
		// store was reached; only TLS still binds its own.
		srv := &http.Server{
			Addr:         addr,
			Handler:      runtimeHandler,
			ReadTimeout:  cfg.Server.ReadTimeout,
			WriteTimeout: cfg.Server.WriteTimeout,
			TLSConfig:    tlsConfig,
		}

		if tlsSettings.RedirectHTTP {
			go func() {
				redirectAddr := deriveRedirectAddr(addr)
				redirectSrv := &http.Server{
					Addr: redirectAddr,
					Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						host := r.Host
						if host == "" {
							host = redirectAddr
						}
						target := "https://" + host + r.URL.RequestURI()
						http.Redirect(w, r, target, http.StatusPermanentRedirect)
					}),
				}
				if err := redirectSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
					logger.Error("http redirect listener exited", "err", err)
				}
			}()
		}

		if tlsConfig != nil && len(tlsConfig.Certificates) > 0 {
			listenCertFile = ""
			listenKeyFile = ""
		} else {
			listenCertFile = certFile
			listenKeyFile = keyFile
		}

		if err := srv.ListenAndServeTLS(listenCertFile, listenKeyFile); err != nil {
			if !errors.Is(err, http.ErrServerClosed) {
				logger.Error("account service shutdown", "err", err)
				return err
			}
		}
	} else {
		// The listener is already open; installing the router is what flips
		// /readyz positive and starts admitting business traffic.
		gate.promote(runtimeHandler)
		if err := gate.wait(); err != nil {
			logger.Error("account service shutdown", "err", err)
			return err
		}
	}
	return nil
}

// readinessGate owns the plaintext listener so the process can answer probes
// before its dependencies are reachable. It accepts connections immediately,
// serves liveness right away, keeps readiness negative until the real router is
// installed, and then swaps that router in without closing the listener.
type readinessGate struct {
	ln       net.Listener
	srv      *http.Server
	delegate atomic.Pointer[http.Handler]
	done     chan error
}

func startReadinessGate(addr string, readTimeout, writeTimeout time.Duration, logger *slog.Logger) (*readinessGate, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("bind account service listener on %s: %w", addr, err)
	}
	g := &readinessGate{ln: ln, done: make(chan error, 1)}
	g.srv = &http.Server{
		Handler:      g,
		ReadTimeout:  readTimeout,
		WriteTimeout: writeTimeout,
	}
	go func() {
		g.done <- g.srv.Serve(ln)
	}()
	return g, nil
}

func (g *readinessGate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h := g.delegate.Load(); h != nil {
		(*h).ServeHTTP(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	// Liveness answers as soon as the process is up; readiness stays negative
	// until the router is installed, so a probe can distinguish "still starting"
	// from "serving" instead of inferring it from a refused connection.
	if r.URL.Path == "/healthz" {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
		return
	}
	w.Header().Set("Retry-After", "5")
	w.WriteHeader(http.StatusServiceUnavailable)
	_, _ = w.Write([]byte(`{"status":"starting","reason":"business store is not ready"}`))
}

// promote installs the fully wired router. The swap is atomic and the listener
// is never closed, so requests already in flight are unaffected.
func (g *readinessGate) promote(h http.Handler) {
	g.delegate.Store(&h)
}

// wait blocks until the listener stops, mirroring ListenAndServe's contract.
func (g *readinessGate) wait() error {
	err := <-g.done
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (g *readinessGate) close() error {
	return g.srv.Close()
}

func (g *readinessGate) addr() string {
	return g.ln.Addr().String()
}

func runServerAndAgent(ctx context.Context, cfg *config.Config, logger *slog.Logger) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if cfg == nil {
		return errors.New("config is nil")
	}
	if cfg.DatabaseRuntime.Managed() {
		// Managed Accounts owns the API; the agent has a separate lifecycle.
		return runServer(ctx, cfg, logger)
	}

	agentCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	agentErrCh := make(chan error, 1)
	go func() {
		agentErrCh <- runAgent(agentCtx, cfg, logger)
	}()

	agentPending := true

	select {
	case err := <-agentErrCh:
		agentPending = false
		if err == nil {
			err = errors.New("agent exited unexpectedly")
		}
		return fmt.Errorf("agent startup failed: %w", err)
	default:
	}

	serverErr := runServer(ctx, cfg, logger)
	cancel()

	var agentErr error
	if agentPending {
		agentErr = <-agentErrCh
	}

	if serverErr != nil {
		return serverErr
	}
	if agentErr != nil {
		return agentErr
	}
	return nil
}

func runAgent(ctx context.Context, cfg *config.Config, logger *slog.Logger) error {
	if cfg == nil {
		return errors.New("config is nil")
	}
	if cfg.DatabaseRuntime.Managed() {
		return errors.New("managed database runtime is an Accounts API server role")
	}
	if logger == nil {
		logger = slog.Default()
	}
	if !cfg.Xray.Sync.Enabled {
		logger.Warn("xray sync is disabled in configuration; agent mode will still attempt to manage xray config")
	}
	options := agentmode.Options{
		Logger: logger.With("component", "agent"),
		Agent:  cfg.Agent,
		Xray:   cfg.Xray,
	}
	return agentmode.Run(ctx, options)
}

func envBoolDefault(key string, fallback bool) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(key))) {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return fallback
	}
}

func resolveAgentUsersCacheTTL() time.Duration {
	raw := strings.TrimSpace(os.Getenv("ACCOUNTS_AGENT_USERS_CACHE_TTL"))
	if raw == "" {
		return 15 * time.Second
	}
	if raw == "0" {
		return 0
	}
	if parsed, err := time.ParseDuration(raw); err == nil && parsed >= 0 {
		return parsed
	}
	return 15 * time.Second
}

func extractBearerToken(header string) string {
	header = strings.TrimSpace(header)
	if header == "" {
		return ""
	}
	header = strings.TrimPrefix(header, "Bearer ")
	return strings.TrimSpace(header)
}

func runAgentCleanup(ctx context.Context, st store.Store, logger *slog.Logger) {
	// Cleanup every 5 minutes
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()

	// Threshold for considering an agent stale: 10 minutes
	staleThreshold := 10 * time.Minute

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			cleanupCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			count, err := st.DeleteStaleAgents(cleanupCtx, staleThreshold)
			cancel()

			if err != nil {
				logger.Warn("failed to cleanup stale agents", "err", err)
			} else if count > 0 {
				logger.Info("cleaned up stale agents", "count", count)
			}
		}
	}
}

var rootCmd = &cobra.Command{
	Use:   "xcontrol-account",
	Short: "Start the xcontrol account service",
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg, err := config.Load(configPath)
		if err != nil {
			return err
		}
		if logLevel != "" {
			cfg.Log.Level = logLevel
		}

		level := slog.LevelInfo
		switch strings.ToLower(strings.TrimSpace(cfg.Log.Level)) {
		case "debug":
			level = slog.LevelDebug
		case "warn", "warning":
			level = slog.LevelWarn
		case "error":
			level = slog.LevelError
		}

		logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: level}))
		slog.SetDefault(logger)

		ctx := context.Background()
		mode := strings.ToLower(strings.TrimSpace(cfg.Mode))
		if mode == "" {
			mode = "server"
		}

		switch mode {
		case "server":
			return runServer(ctx, cfg, logger)
		case "agent":
			return runAgent(ctx, cfg, logger)
		case "server-agent", "all", "combined":
			return runServerAndAgent(ctx, cfg, logger)
		default:
			return fmt.Errorf("unsupported mode %q", cfg.Mode)
		}
	},
}

func openAdminSettingsDB(cfg config.Store) (*gorm.DB, func(context.Context) error, error) {
	driver := strings.ToLower(strings.TrimSpace(cfg.Driver))
	var (
		db    *gorm.DB
		sqlDB *sql.DB
		err   error
	)
	for i := 0; i < 15; i++ {
		db = nil
		sqlDB = nil
		switch driver {
		case "", "memory":
			db, err = gorm.Open(sqlite.Open("file::memory:?cache=shared"), &gorm.Config{})
		case "postgres", "postgresql", "pgx":
			if strings.TrimSpace(cfg.DSN) == "" {
				return nil, nil, errors.New("admin settings database requires a dsn")
			}
			var openedSQL *sql.DB
			openedSQL, err = observability.OpenPostgres(cfg.DSN)
			if err == nil {
				db, err = gorm.Open(postgres.New(postgres.Config{Conn: openedSQL}), &gorm.Config{})
				if err != nil {
					_ = openedSQL.Close()
				}
			}
		default:
			return nil, nil, fmt.Errorf("unsupported admin settings driver %q", cfg.Driver)
		}

		if err == nil {
			sqlDB, err = db.DB()
		}
		if err == nil {
			// Accounts owns a separate admin-settings pool in addition to the
			// business store pool. Apply the configured limits before the first
			// Ping and before AutoMigrate so startup cannot open a VPS-sized
			// burst of sessions against the shared Supabase session pooler.
			configureAdminSettingsPool(sqlDB, cfg)
		}
		if err == nil {
			probeCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			err = sqlDB.PingContext(probeCtx)
			cancel()
		}
		if err == nil {
			break
		}
		if sqlDB != nil {
			_ = sqlDB.Close()
		}
		if driver == "" || driver == "memory" {
			return nil, nil, err
		}
		slog.Warn("retrying admin settings db connection...", "attempt", i+1, "err", err)
		time.Sleep(2 * time.Second)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("admin settings db connection failed after sidecar wait: %w", err)
	}

	if !cfg.SchemaManaged {
		if err := db.AutoMigrate(
			&model.AdminSetting{},
			&model.HomepageVideoSetting{},
			&model.EmailManagementSetting{},
			&model.EmailPreference{},
			&model.EmailPreferenceToken{},
			&model.EmailPreferenceEvent{}, &model.EmailCampaign{}, &model.EmailOnboardingStep{}, &model.EmailDelivery{}, &model.EmailRecipientLease{}, &model.EmailSuppression{},
			&model.SandboxBinding{},
			&model.Tenant{},
			&model.TenantDomain{},
			&model.TenantMembership{},
			&model.XWorkmateProfile{},
		); err != nil {
			_ = sqlDB.Close()
			return nil, nil, err
		}
	}

	cleanup := func(context.Context) error {
		return sqlDB.Close()
	}
	return db, cleanup, nil
}

func configureAdminSettingsPool(sqlDB *sql.DB, cfg config.Store) {
	if sqlDB == nil {
		return
	}
	if cfg.MaxOpenConns > 0 {
		sqlDB.SetMaxOpenConns(cfg.MaxOpenConns)
	}
	// Zero is a valid explicit setting: it disables idle connections and is
	// useful for tightly bounded serverless instances.
	if cfg.MaxIdleConns >= 0 {
		sqlDB.SetMaxIdleConns(cfg.MaxIdleConns)
	}
}

func init() {
	rootCmd.Flags().StringVar(&configPath, "config", "", "path to xcontrol account configuration file")
	rootCmd.Flags().StringVar(&logLevel, "log-level", "", "log level (debug, info, warn, error)")
}

func main() {
	if err := rootCmd.Execute(); err != nil {
		os.Exit(1)
	}
}

func isExampleDomain(host string) bool {
	normalized := strings.ToLower(strings.TrimSpace(host))
	if normalized == "" {
		return false
	}
	if h, _, ok := strings.Cut(normalized, ":"); ok {
		normalized = h
	}
	if normalized == "example.com" {
		return true
	}
	return strings.HasSuffix(normalized, ".example.com")
}

func buildCORSConfig(logger *slog.Logger, serverCfg config.Server, st store.Store) cors.Config {
	allowOrigins, allowAll := resolveAllowedOrigins(logger, serverCfg)

	cfg := cors.Config{
		AllowMethods: []string{
			http.MethodGet,
			http.MethodHead,
			http.MethodPost,
			http.MethodPut,
			http.MethodPatch,
			http.MethodDelete,
			http.MethodOptions,
		},
		AllowHeaders: []string{
			"Authorization",
			"Content-Type",
			"Accept",
			"Origin",
			"X-Requested-With",
			"Cookie",
		},
		ExposeHeaders: []string{
			"Content-Length",
		},
		MaxAge: 12 * time.Hour,
	}

	if allowAll {
		cfg.AllowAllOrigins = true
		cfg.AllowCredentials = false
	} else {
		cfg.AllowCredentials = true
		allowedOriginSet := make(map[string]struct{}, len(allowOrigins))
		for _, origin := range allowOrigins {
			allowedOriginSet[origin] = struct{}{}
		}
		cfg.AllowOriginFunc = func(origin string) bool {
			normalized, err := parseOrigin(origin)
			if err != nil {
				return false
			}
			if _, ok := allowedOriginSet[normalized]; ok {
				return true
			}

			parsed, err := url.Parse(normalized)
			if err != nil {
				return false
			}
			host := store.NormalizeHostname(parsed.Host)
			if store.IsSharedTenantHost(host) {
				return true
			}
			if st == nil {
				return false
			}
			_, _, err = st.ResolveTenantByHost(context.Background(), host)
			return err == nil
		}
	}

	return cfg
}

// allowedOriginsEnv supplies additional browser origins at deploy time as a
// comma separated list. It is additive to server.allowedOrigins in the config
// file so a deployment can register its own console host without forking the
// config template per environment. Requests carrying an Origin that is not on
// the resulting list are rejected by the CORS middleware with an empty 403,
// which is indistinguishable from an application error on the client, so the
// deploy pipeline is the right place to keep this list in sync.
const allowedOriginsEnv = "ALLOWED_ORIGINS"

func resolveAllowedOrigins(logger *slog.Logger, serverCfg config.Server) ([]string, bool) {
	rawOrigins := serverCfg.AllowedOrigins
	seen := make(map[string]struct{}, len(rawOrigins))
	origins := make([]string, 0, len(rawOrigins))
	allowAll := false

	collect := func(candidates []string, source string) {
		for _, origin := range candidates {
			trimmed := strings.TrimSpace(origin)
			if trimmed == "" {
				continue
			}
			if trimmed == "*" {
				allowAll = true
				continue
			}

			normalized, err := parseOrigin(trimmed)
			if err != nil {
				logger.Warn("ignoring invalid cors origin", "origin", origin, "source", source, "err", err)
				continue
			}
			if _, exists := seen[normalized]; exists {
				continue
			}
			seen[normalized] = struct{}{}
			origins = append(origins, normalized)
		}
	}

	collect(rawOrigins, "config")
	collect(strings.Split(os.Getenv(allowedOriginsEnv), ","), allowedOriginsEnv)

	if allowAll {
		return nil, true
	}

	if len(origins) == 0 {
		publicURL := strings.TrimSpace(serverCfg.PublicURL)
		if publicURL != "" {
			normalized, err := parseOrigin(publicURL)
			if err != nil {
				logger.Warn("invalid server public url; falling back to defaults", "publicUrl", publicURL, "err", err)
			} else {
				origins = append(origins, normalized)
			}
		}
	}

	if len(origins) == 0 {
		origins = []string{
			"http://localhost:3001",
			"http://127.0.0.1:3001",
		}
	}

	return origins, false
}

func parseOrigin(value string) (string, error) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return "", fmt.Errorf("origin is empty")
	}

	normalized := trimmed
	if !strings.Contains(normalized, "://") {
		normalized = "https://" + normalized
	}

	parsed, err := url.Parse(normalized)
	if err != nil {
		return "", err
	}

	scheme := strings.ToLower(strings.TrimSpace(parsed.Scheme))
	if scheme == "" {
		return "", fmt.Errorf("origin must include a scheme")
	}

	hostname := strings.ToLower(strings.TrimSpace(parsed.Hostname()))
	if hostname == "" {
		return "", fmt.Errorf("origin must include a host")
	}

	host := hostname
	if port := strings.TrimSpace(parsed.Port()); port != "" {
		host = net.JoinHostPort(hostname, port)
	}

	return scheme + "://" + host, nil
}

func deriveRedirectAddr(addr string) string {
	host, port, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		trimmed := strings.TrimSpace(addr)
		if strings.HasPrefix(trimmed, ":") {
			port = strings.TrimPrefix(trimmed, ":")
			if port == "" || port == "443" {
				return ":80"
			}
			return ":" + port
		}
		return ":80"
	}
	if port == "" || port == "443" {
		port = "80"
	}
	return net.JoinHostPort(host, port)
}
