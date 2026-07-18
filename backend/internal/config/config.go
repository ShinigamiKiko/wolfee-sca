package config

import (
	"fmt"
	"os"
	"strconv"
	"time"
)

type Config struct {
	Port   string
	APIKey string

	DatabaseURL    string
	DBMaxOpenConns int
	DBMaxIdleConns int
	DBConnMaxLife  time.Duration

	WorkerPollInterval    time.Duration
	WorkerEnabled         bool
	WorkerConcurrency     int
	WorkerStuckJobTimeout time.Duration

	BOMRetentionCount int

	WebhookURL            string
	WebhookKind           string
	WebhookOnlyActionable bool
	WebhookBaseURL        string

	NVDAPIKey          string
	GitHubToken        string
	SonatypeUser       string
	SonatypeToken      string
	VulnDBClientID     string
	VulnDBClientSecret string

	JWTSecret     string
	JWTTTL        time.Duration
	AdminPassword string

	LDAPEnabled            bool
	LDAPURL                string
	LDAPStartTLS           bool
	LDAPInsecureSkipVerify bool
	LDAPBindDN             string
	LDAPBindPassword       string
	LDAPBaseDN             string
	LDAPUserFilter         string
	LDAPAttrMail           string
	LDAPAttrFullname       string
}

func Load() (Config, error) {
	cfg := Config{
		Port:                  getEnv("PORT", "4000"),
		APIKey:                os.Getenv("API_KEY"),
		DatabaseURL:           os.Getenv("DATABASE_URL"),
		DBMaxOpenConns:        getEnvInt("DB_MAX_OPEN_CONNS", 25),
		DBMaxIdleConns:        getEnvInt("DB_MAX_IDLE_CONNS", 5),
		DBConnMaxLife:         getEnvDuration("DB_CONN_MAX_LIFE", 5*time.Minute),
		WorkerEnabled:         getEnvBool("WORKER_ENABLED", true),
		WorkerPollInterval:    getEnvDuration("WORKER_POLL_INTERVAL", 2*time.Second),
		WorkerConcurrency:     getWorkerConcurrency(),
		WorkerStuckJobTimeout: getEnvDuration("WORKER_STUCK_JOB_TIMEOUT", 30*time.Minute),
		BOMRetentionCount:     getEnvInt("WOLFEE_BOM_RETENTION_COUNT", 20),
		WebhookURL:            os.Getenv("WOLFEE_WEBHOOK_URL"),
		WebhookKind:           getEnv("WOLFEE_WEBHOOK_KIND", "mattermost"),
		WebhookOnlyActionable: getEnvBool("WOLFEE_WEBHOOK_ONLY_ACTIONABLE", false),
		WebhookBaseURL:        os.Getenv("WOLFEE_WEBHOOK_BASE_URL"),
		NVDAPIKey:             os.Getenv("NVD_API_KEY"),
		GitHubToken:           os.Getenv("GITHUB_TOKEN"),
		SonatypeUser:          os.Getenv("SONATYPE_USER"),
		SonatypeToken:         os.Getenv("SONATYPE_TOKEN"),
		VulnDBClientID:        os.Getenv("VULNDB_CLIENT_ID"),
		VulnDBClientSecret:    os.Getenv("VULNDB_CLIENT_SECRET"),
	}
	loadAuth(&cfg)

	if cfg.DatabaseURL == "" {
		return cfg, fmt.Errorf("DATABASE_URL is required")
	}

	return cfg, nil
}

func loadAuth(cfg *Config) {
	cfg.JWTSecret = os.Getenv("WOLFEE_JWT_SECRET")
	cfg.JWTTTL = getEnvDuration("WOLFEE_JWT_TTL", 8*time.Hour)
	cfg.AdminPassword = os.Getenv("WOLFEE_ADMIN_PASSWORD")

	cfg.LDAPEnabled = getEnvBool("WOLFEE_LDAP_ENABLED", false)
	cfg.LDAPURL = os.Getenv("WOLFEE_LDAP_URL")
	cfg.LDAPStartTLS = getEnvBool("WOLFEE_LDAP_STARTTLS", false)
	cfg.LDAPInsecureSkipVerify = getEnvBool("WOLFEE_LDAP_INSECURE_SKIP_VERIFY", false)
	cfg.LDAPBindDN = os.Getenv("WOLFEE_LDAP_BIND_DN")
	cfg.LDAPBindPassword = os.Getenv("WOLFEE_LDAP_BIND_PASSWORD")
	cfg.LDAPBaseDN = os.Getenv("WOLFEE_LDAP_BASE_DN")
	cfg.LDAPUserFilter = getEnv("WOLFEE_LDAP_USER_FILTER", "(sAMAccountName=%s)")
	cfg.LDAPAttrMail = getEnv("WOLFEE_LDAP_ATTR_MAIL", "mail")
	cfg.LDAPAttrFullname = getEnv("WOLFEE_LDAP_ATTR_FULLNAME", "cn")
}

func LoadWithMemoryFallback() Config {
	cfg := Config{
		Port:                  getEnv("PORT", "4000"),
		APIKey:                os.Getenv("API_KEY"),
		DatabaseURL:           os.Getenv("DATABASE_URL"),
		DBMaxOpenConns:        getEnvInt("DB_MAX_OPEN_CONNS", 25),
		DBMaxIdleConns:        getEnvInt("DB_MAX_IDLE_CONNS", 5),
		DBConnMaxLife:         getEnvDuration("DB_CONN_MAX_LIFE", 5*time.Minute),
		WorkerEnabled:         getEnvBool("WORKER_ENABLED", true),
		WorkerPollInterval:    getEnvDuration("WORKER_POLL_INTERVAL", 2*time.Second),
		WorkerConcurrency:     getWorkerConcurrency(),
		WorkerStuckJobTimeout: getEnvDuration("WORKER_STUCK_JOB_TIMEOUT", 30*time.Minute),
		BOMRetentionCount:     getEnvInt("WOLFEE_BOM_RETENTION_COUNT", 20),
		WebhookURL:            os.Getenv("WOLFEE_WEBHOOK_URL"),
		WebhookKind:           getEnv("WOLFEE_WEBHOOK_KIND", "mattermost"),
		WebhookOnlyActionable: getEnvBool("WOLFEE_WEBHOOK_ONLY_ACTIONABLE", false),
		WebhookBaseURL:        os.Getenv("WOLFEE_WEBHOOK_BASE_URL"),
		NVDAPIKey:             os.Getenv("NVD_API_KEY"),
		GitHubToken:           os.Getenv("GITHUB_TOKEN"),
		SonatypeUser:          os.Getenv("SONATYPE_USER"),
		SonatypeToken:         os.Getenv("SONATYPE_TOKEN"),
		VulnDBClientID:        os.Getenv("VULNDB_CLIENT_ID"),
		VulnDBClientSecret:    os.Getenv("VULNDB_CLIENT_SECRET"),
	}
	loadAuth(&cfg)
	return cfg
}

func (c Config) UsePostgres() bool { return c.DatabaseURL != "" }

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func getEnvInt(key string, fallback int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return fallback
}

func getWorkerConcurrency() int {
	const (
		defaultWorkers = 3
		maxWorkers     = 4
	)

	n := getEnvInt("WORKER_CONCURRENCY", defaultWorkers)
	if n < 1 {
		return 1
	}
	if n > maxWorkers {
		return maxWorkers
	}
	return n
}

func getEnvBool(key string, fallback bool) bool {
	if v := os.Getenv(key); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			return b
		}
	}
	return fallback
}

func getEnvDuration(key string, fallback time.Duration) time.Duration {
	if v := os.Getenv(key); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
	}
	return fallback
}
