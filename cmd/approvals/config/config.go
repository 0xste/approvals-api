package config

import (
	_ "embed"
	"fmt"
	"regexp"
	"time"

	validation "github.com/go-ozzo/ozzo-validation/v4"
	"github.com/joho/godotenv"
	"github.com/spf13/viper"
)

const (
	// Server
	confGRPCPort             = "GRPC_PORT"
	confHTTPPort             = "HTTP_PORT"
	confPromPort             = "PROM_PORT"
	confServerRequestTimeout = "SERVER_REQUEST_TIMEOUT"

	confEnv = "ENV"

	// Signed approvals
	confAuthIssuer  = "AUTH_ISSUER"
	confPolicyFile  = "POLICY_FILE"
	confDataDir     = "DATA_DIR"
	confMaxLifetime = "MAX_LIFETIME"
	confLogOrigin   = "LOG_ORIGIN"
)

func init() {
	viper.SetDefault(confHTTPPort, ":8080")
	viper.SetDefault(confGRPCPort, ":8081")
	viper.SetDefault(confPromPort, ":9090")
	viper.SetDefault(confServerRequestTimeout, "180s")
	viper.SetDefault(confEnv, "dev")
	viper.SetDefault(confDataDir, "data")
	viper.SetDefault(confMaxLifetime, "1h")
	viper.SetDefault(confLogOrigin, "approvals")

}

type Config struct {
	Development bool
	Server      Server
	Approvals   Approvals
}

// Approvals configures the approvals.v1 API, which is served when an issuer and a policy file are set.
type Approvals struct {
	Issuer      string
	PolicyFile  string
	DataDir     string
	LogOrigin   string
	MaxLifetime time.Duration
}

// Enabled reports whether the API is configured.
func (a Approvals) Enabled() bool { return a.Issuer != "" }

func (c Config) Validate() error {
	if (c.Approvals.Issuer == "") != (c.Approvals.PolicyFile == "") {
		return fmt.Errorf("set both APPROVALS_%s and APPROVALS_%s, or neither", confAuthIssuer, confPolicyFile)
	}
	if err := c.Server.Validate(); err != nil {
		return err
	}
	return nil
}

type Service struct {
	Endpoint string
}

type Server struct {
	GRPCPort       string
	HTTPPort       string
	PromPort       string
	RequestTimeout time.Duration
	Env            string
}

func (s Server) Validate() error {
	return validation.ValidateStruct(&s,
		validation.Field(&s.HTTPPort, validation.Match(regexp.MustCompile(":.+"))),
		validation.Field(&s.GRPCPort, validation.Match(regexp.MustCompile(":.+"))),
		validation.Field(&s.PromPort, validation.Match(regexp.MustCompile(":.+"))),
		validation.Field(&s.RequestTimeout, validation.Required),
		validation.Field(&s.Env, validation.Required),
	)
}

type StripeService struct {
	Key           string
	WebHookSecret string
}

type DB struct {
	User     string
	Password string
	Host     string
	Port     string
	DBName   string
	SSLMode  string
}

func GetConfig(devMode bool, envFile string) (*Config, error) {
	viper.SetEnvPrefix("APPROVALS")
	viper.AutomaticEnv()

	if envFile != "" {
		if err := godotenv.Load(envFile); err != nil {
			return nil, fmt.Errorf("failed to load env file: %w", err)
		}
	}

	// Parse duration configs
	var (
		requestReadTimeout time.Duration
		maxLifetime        time.Duration
	)
	var durationVariables = map[string]*time.Duration{
		confServerRequestTimeout: &requestReadTimeout,
		confMaxLifetime:          &maxLifetime,
	}

	for param, ptr := range durationVariables {
		v := viper.GetDuration(param)
		if v < time.Millisecond {
			return nil, fmt.Errorf("invalid duration for %s: %v", param, v)
		}

		*ptr = v
	}

	cfg := Config{
		Development: devMode,
		Server: Server{
			GRPCPort:       viper.GetString(confGRPCPort),
			HTTPPort:       viper.GetString(confHTTPPort),
			PromPort:       viper.GetString(confPromPort),
			RequestTimeout: requestReadTimeout,
			Env:            viper.GetString(confEnv),
		},
		Approvals: Approvals{
			Issuer:      viper.GetString(confAuthIssuer),
			PolicyFile:  viper.GetString(confPolicyFile),
			DataDir:     viper.GetString(confDataDir),
			LogOrigin:   viper.GetString(confLogOrigin),
			MaxLifetime: maxLifetime,
		},
	}

	return &cfg, cfg.Validate()
}
