package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"account/internal/dbruntime"

	"gopkg.in/yaml.v3"
)

// Log defines logging configuration for the account service.
type Log struct {
	// Level sets the minimum log level. Valid values are "debug", "info",
	// "warn", and "error".
	Level string `yaml:"level"`
}

// Config holds configuration for the account service.
type Config struct {
	DatabaseRuntime dbruntime.Config `yaml:"-"`
	Mode            string           `yaml:"mode"`
	Log             Log              `yaml:"log"`
	Server          Server           `yaml:"server"`
	Store           Store            `yaml:"store"`
	Session         Session          `yaml:"session"`
	Auth            Auth             `yaml:"auth"`
	SMTP            SMTP             `yaml:"smtp"`
	Registration    Registration     `yaml:"registration"`
	Xray            Xray             `yaml:"xray"`
	Agent           Agent            `yaml:"agent"`
	Agents          Agents           `yaml:"agents"`
	ReviewAccount   ReviewAccount    `yaml:"reviewAccount"`
	FlagdOFREPURL   string           `yaml:"flagdOfrepUrl"`
}

// Registration controls signup verification independently of recovery email.
// The default permits signup without a code; password recovery still requires one.
type Registration struct {
	EmailVerification bool `yaml:"emailVerification"`
}

// Server defines HTTP server configuration.
type Server struct {
	Addr           string        `yaml:"addr"`
	ReadTimeout    time.Duration `yaml:"readTimeout"`
	WriteTimeout   time.Duration `yaml:"writeTimeout"`
	TLS            TLS           `yaml:"tls"`
	PublicURL      string        `yaml:"publicUrl"`
	AllowedOrigins []string      `yaml:"allowedOrigins"`
}

// TLS describes TLS configuration for the server listener.
type TLS struct {
	Enabled      *bool  `yaml:"enabled"`
	CertFile     string `yaml:"certFile"`
	KeyFile      string `yaml:"keyFile"`
	CAFile       string `yaml:"caFile"`
	ClientCAFile string `yaml:"clientCAFile"`
	RedirectHTTP bool   `yaml:"redirectHttp"`
}

// IsEnabled reports whether TLS should be enabled for the server listener. When the
// configuration explicitly sets the Enabled field it is respected. Otherwise TLS is
// considered enabled only if both the certificate and key paths are non-empty.
func (t TLS) IsEnabled() bool {
	if t.Enabled != nil {
		return *t.Enabled
	}
	return strings.TrimSpace(t.CertFile) != "" && strings.TrimSpace(t.KeyFile) != ""
}

const (
	// DefaultDBConnMaxIdleTime keeps idle Go pool connections shorter than
	// PostgreSQL's idle_session_timeout (10m) to avoid stale-conn EOF races.
	DefaultDBConnMaxIdleTime = 5 * time.Minute
	// DefaultDBConnMaxLifetime bounds connection age so long-lived backends
	// recycle periodically and release accumulated per-session memory.
	DefaultDBConnMaxLifetime = 30 * time.Minute
)

// Store defines persistence configuration for the account service.
type Store struct {
	SchemaManaged   bool          `yaml:"-"`
	Driver          string        `yaml:"driver"`
	DSN             string        `yaml:"dsn"`
	MaxOpenConns    int           `yaml:"maxOpenConns"`
	MaxIdleConns    int           `yaml:"maxIdleConns"`
	ConnMaxIdleTime time.Duration `yaml:"connMaxIdleTime"`
	ConnMaxLifetime time.Duration `yaml:"connMaxLifetime"`
}

// Session defines session management configuration.
type Session struct {
	TTL time.Duration `yaml:"ttl"`
}

// Auth defines authentication configuration.
type Auth struct {
	RegistrationMode string `yaml:"registrationMode"`
	Enable           bool   `yaml:"enable"`
	Token            Token  `yaml:"token"`
	OAuth            OAuth  `yaml:"oauth"`
}

// OAuth defines OAuth2 configuration for multiple providers.
type OAuth struct {
	RedirectURL string               `yaml:"redirectUrl"`
	FrontendURL string               `yaml:"frontendUrl"`
	GitHub      OAuthProvider        `yaml:"github"`
	Google      OAuthProvider        `yaml:"google"`
	Apple       AppleOAuthProvider   `yaml:"apple"`
	Zitadel     ZitadelOAuthProvider `yaml:"zitadel"`
}

// ZitadelOAuthProvider defines configuration for Zitadel OpenID Connect authentication.
type ZitadelOAuthProvider struct {
	IssuerURL    string `yaml:"issuerUrl"`
	ClientID     string `yaml:"clientId"`
	ClientSecret string `yaml:"clientSecret"`
	RedirectURL  string `yaml:"redirectUrl"`
}

// OAuthProvider defines configuration for a single OAuth2 provider.
type OAuthProvider struct {
	ClientID     string `yaml:"clientId"`
	ClientSecret string `yaml:"clientSecret"`
	RedirectURL  string `yaml:"redirectUrl"`
}

// AppleOAuthProvider defines configuration for Sign in with Apple (Web and Native iOS).
type AppleOAuthProvider struct {
	ClientID       string `yaml:"clientId"`
	TeamID         string `yaml:"teamId"`
	KeyID          string `yaml:"keyId"`
	PrivateKey     string `yaml:"privateKey"`
	PrivateKeyFile string `yaml:"privateKeyFile"`
	RedirectURL    string `yaml:"redirectUrl"`
	IOSBundleID    string `yaml:"iosBundleId"`
}

// Token defines token authentication configuration.
type Token struct {
	PublicToken   string        `yaml:"publicToken"`
	RefreshSecret string        `yaml:"refreshSecret"`
	AccessSecret  string        `yaml:"accessSecret"`
	AccessExpiry  time.Duration `yaml:"accessExpiry"`
	RefreshExpiry time.Duration `yaml:"refreshExpiry"`
}

// SMTP defines outbound SMTP configuration used for transactional email.
type SMTP struct {
	Host     string        `yaml:"host"`
	Port     int           `yaml:"port"`
	Username string        `yaml:"username"`
	Password string        `yaml:"password"`
	From     string        `yaml:"from"`
	ReplyTo  string        `yaml:"replyTo"`
	Timeout  time.Duration `yaml:"timeout"`
	TLS      SMTPTLS       `yaml:"tls"`
}

// SMTPTLS describes TLS settings for SMTP connections. Mode supports "auto",
// "starttls", "implicit", and "none". The "auto" mode negotiates STARTTLS
// when the server advertises support and otherwise falls back to an unencrypted
// connection which is useful for local testing.
type SMTPTLS struct {
	Mode               string `yaml:"mode"`
	InsecureSkipVerify bool   `yaml:"insecureSkipVerify"`
}

// Xray groups configuration related to synchronizing the Xray proxy.
type Xray struct {
	Sync XraySync `yaml:"sync"`
}

// XraySync defines options for periodically updating the Xray configuration.
type XraySync struct {
	Enabled         bool          `yaml:"enabled"`
	Interval        time.Duration `yaml:"interval"`
	Domain          string        `yaml:"domain"`
	OutputPath      string        `yaml:"outputPath"`
	TemplatePath    string        `yaml:"templatePath"`
	ValidateCommand []string      `yaml:"validateCommand"`
	RestartCommand  []string      `yaml:"restartCommand"`
}

// Agent defines configuration for agent mode deployments.
type Agent struct {
	ID             string        `yaml:"id"`
	ControllerURL  string        `yaml:"controllerUrl"`
	APIToken       string        `yaml:"apiToken"`
	HTTPTimeout    time.Duration `yaml:"httpTimeout"`
	StatusInterval time.Duration `yaml:"statusInterval"`
	SyncInterval   time.Duration `yaml:"syncInterval"`
	TLS            AgentTLS      `yaml:"tls"`
}

// AgentTLS configures TLS behaviour for the agent HTTP client.
type AgentTLS struct {
	InsecureSkipVerify bool `yaml:"insecureSkipVerify"`
}

// Agents describes the controller-side agent configuration.
type Agents struct {
	Credentials []AgentCredential `yaml:"credentials"`
}

// ReviewAccount controls the built-in readonly review user intended for App
// Review and feature validation.
type ReviewAccount struct {
	Enabled     bool     `yaml:"enabled"`
	Email       string   `yaml:"email"`
	Name        string   `yaml:"name"`
	Password    string   `yaml:"password"`
	Groups      []string `yaml:"groups"`
	Permissions []string `yaml:"permissions"`
}

// AgentCredential represents a single agent identity authorised to call the
// controller API.
type AgentCredential struct {
	ID     string   `yaml:"id"`
	Name   string   `yaml:"name"`
	Token  string   `yaml:"token"`
	Groups []string `yaml:"groups"`
}

// Load reads the configuration file at the provided path. When path is empty,
// it uses the APP_ENV environment variable (default: dev) to load
// config/account-{APP_ENV}.yaml.
func Load(path string) (*Config, error) {
	p := path
	if p == "" {
		appEnv := strings.TrimSpace(os.Getenv("APP_ENV"))
		if appEnv == "" {
			appEnv = "dev"
		}
		// Try to find the file in the current directory or the 'config' subdirectory
		p = filepath.Join("config", "account-"+appEnv+".yaml")
		if _, err := os.Stat(p); os.IsNotExist(err) {
			p = "account-" + appEnv + ".yaml"
		}
	}

	runtime, managedDSN, err := dbruntime.FromEnvironment()
	if err != nil {
		return nil, err
	}
	schemaManaged, err := parseOptionalBoolEnv("ACCOUNTS_SCHEMA_MANAGED")
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if !runtime.Managed() {
				cfg := &Config{}
				cfg.Store.SchemaManaged = schemaManaged
				applyZitadelAndFlagdOverrides(cfg)
				return cfg, nil
			}
			b = nil
		} else {
			return nil, err
		}
	}

	var cfg Config
	if err := yaml.Unmarshal(b, &cfg); err != nil {
		return nil, err
	}
	cfg.DatabaseRuntime = runtime
	cfg.Store.SchemaManaged = runtime.Managed() || schemaManaged

	// Supabase connection settings are injected by the deployment runtime and
	// take precedence over the file DSN. URI is the canonical Supabase name;
	// URL is accepted as a transition alias. DATABASE_URL is the generic
	// business-service fallback, so existing VPS YAML configs remain valid.
	supabaseConnectURI := strings.TrimSpace(os.Getenv("SUPABASE_CONNECT_URI"))
	if supabaseConnectURI == "" {
		supabaseConnectURI = strings.TrimSpace(os.Getenv("SUPABASE_CONNECT_URL"))
	}
	if supabaseConnectURI == "" {
		supabaseConnectURI = strings.TrimSpace(os.Getenv("DATABASE_URL"))
	}
	if runtime.Managed() {
		cfg.Store.DSN = managedDSN
		if cfg.Store.Driver == "" {
			cfg.Store.Driver = "postgres"
		}
		if cfg.Store.Driver != "postgres" && cfg.Store.Driver != "postgresql" && cfg.Store.Driver != "pgx" {
			return nil, errors.New("managed database runtime requires PostgreSQL")
		}
	} else if supabaseConnectURI != "" {
		cfg.Store.DSN = supabaseConnectURI
	}

	// Cloud Run and K3s instances share a bounded PostgreSQL connection quota.
	// Keep the checked-in defaults suitable for a VPS, while allowing runtime
	// env overrides for pool size and connection lifecycle without maintaining
	// separate YAML files.
	if err := applyStorePoolOverrides(&cfg.Store); err != nil {
		return nil, err
	}
	applyZitadelAndFlagdOverrides(&cfg)
	return &cfg, nil
}

func applyZitadelAndFlagdOverrides(cfg *Config) {
	if v := strings.TrimSpace(os.Getenv("ZITADEL_ISSUER_URL")); v != "" {
		cfg.Auth.OAuth.Zitadel.IssuerURL = v
	}
	if v := strings.TrimSpace(os.Getenv("ZITADEL_CLIENT_ID")); v != "" {
		cfg.Auth.OAuth.Zitadel.ClientID = v
	}
	if v := strings.TrimSpace(os.Getenv("ZITADEL_CLIENT_SECRET")); v != "" {
		cfg.Auth.OAuth.Zitadel.ClientSecret = v
	}
	if v := strings.TrimSpace(os.Getenv("ZITADEL_REDIRECT_URL")); v != "" {
		cfg.Auth.OAuth.Zitadel.RedirectURL = v
	}
	if v := strings.TrimSpace(os.Getenv("FLAGD_OFREP_URL")); v != "" {
		cfg.FlagdOFREPURL = v
	}
}

func applyStorePoolOverrides(st *Store) error {
	if raw := strings.TrimSpace(os.Getenv("DB_MAX_OPEN_CONNS")); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value < 1 {
			return fmt.Errorf("DB_MAX_OPEN_CONNS must be a positive integer, got %q", raw)
		}
		st.MaxOpenConns = value
	}
	if raw := strings.TrimSpace(os.Getenv("DB_MAX_IDLE_CONNS")); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value < 0 {
			return fmt.Errorf("DB_MAX_IDLE_CONNS must be a non-negative integer, got %q", raw)
		}
		st.MaxIdleConns = value
	}
	if st.MaxOpenConns > 0 && st.MaxIdleConns > st.MaxOpenConns {
		st.MaxIdleConns = st.MaxOpenConns
	}
	if raw := strings.TrimSpace(os.Getenv("DB_CONN_MAX_IDLE_TIME")); raw != "" {
		value, err := time.ParseDuration(raw)
		if err != nil || value <= 0 {
			return fmt.Errorf("DB_CONN_MAX_IDLE_TIME must be a positive duration, got %q", raw)
		}
		st.ConnMaxIdleTime = value
	}
	if raw := strings.TrimSpace(os.Getenv("DB_CONN_MAX_LIFETIME")); raw != "" {
		value, err := time.ParseDuration(raw)
		if err != nil || value <= 0 {
			return fmt.Errorf("DB_CONN_MAX_LIFETIME must be a positive duration, got %q", raw)
		}
		st.ConnMaxLifetime = value
	}
	if st.ConnMaxIdleTime < 0 {
		return fmt.Errorf("store.connMaxIdleTime must be a positive duration, got %v", st.ConnMaxIdleTime)
	}
	if st.ConnMaxLifetime < 0 {
		return fmt.Errorf("store.connMaxLifetime must be a positive duration, got %v", st.ConnMaxLifetime)
	}
	if st.ConnMaxIdleTime == 0 {
		st.ConnMaxIdleTime = DefaultDBConnMaxIdleTime
	}
	if st.ConnMaxLifetime == 0 {
		st.ConnMaxLifetime = DefaultDBConnMaxLifetime
	}
	return nil
}

func parseOptionalBoolEnv(key string) (bool, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return false, nil
	}
	switch strings.ToLower(raw) {
	case "1", "true", "yes", "on":
		return true, nil
	case "0", "false", "no", "off":
		return false, nil
	default:
		return false, fmt.Errorf("%s must be a boolean, got %q", key, raw)
	}
}
