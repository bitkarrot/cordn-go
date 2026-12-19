package runtime

import (
	"errors"
	"fmt"
	"math"
	"os"
	"strings"
	"time"

	cordn "github.com/Cordn-msg/cordn-go"
	cordnserver "github.com/Cordn-msg/cordn-go/server"
	"github.com/Cordn-msg/cordn-go/storage"
)

const (
	defaultCleanupInterval = 6 * time.Hour
	defaultMaxAgeMillis    = int64(30 * 24 * time.Hour / time.Millisecond)
)

type StorageBackend string

const (
	StorageSQLite StorageBackend = "sqlite"
	StorageMemory StorageBackend = "memory"
)

type StorageConfig struct {
	Backend     StorageBackend
	SQLitePath  string
	Synchronous storage.Synchronous
}

type Config struct {
	// An empty key generates a new identity. Set a persistent key for deployed
	// servers so restarts do not change the advertised coordinator identity.
	ServerPrivateKey    string
	RelayURLs           []string
	RelayAuth           bool
	RequiredReadyRelays int
	RelayQueueCapacity  int

	// Store is optional. On successful construction, Runtime takes ownership
	// and closes it. Otherwise Storage configures a built-in SQLite store.
	Store   cordn.Storage
	Storage StorageConfig

	ServerInfo        cordnserver.ServerInfo
	Announced         bool
	AllowPublicRelays bool
	// AuthorizeRequest is optional and receives only the authenticated inner
	// signer plus MCP method/tool names; organization policy stays in the host.
	AuthorizeRequest cordnserver.RequestAuthorizer

	AbuseProtection cordnserver.AbuseProtectionConfig
	MaxAgeMillis    int64
	CleanupInterval time.Duration
	ContextVM       cordnserver.ContextVMOptions
}

func DefaultConfig() Config {
	abuse := cordnserver.DefaultAbuseProtectionConfig()
	return Config{
		RelayQueueCapacity: 512,
		Storage: StorageConfig{
			Backend: StorageSQLite,
		},
		ServerInfo:      cordnserver.ServerInfo{Name: "cordn-server"},
		AbuseProtection: abuse,
		MaxAgeMillis:    defaultMaxAgeMillis,
		CleanupInterval: defaultCleanupInterval,
		ContextVM: cordnserver.ContextVMOptions{
			Capabilities: cordnserver.ContextVMCapabilities{
				OpenStream: true, OversizedTransfer: true,
			},
		},
	}
}

// ReadConfig parses environment values without reading process-global state.
// The embedded API can therefore receive explicit configuration from its host.
func ReadConfig(env map[string]string) (Config, error) {
	config := DefaultConfig()
	if env == nil {
		return config, nil
	}
	config.ServerPrivateKey = optionalString(env, "CORDN_SERVER_PRIVATE_KEY")
	var err error
	config.RelayAuth, err = optionalBoolErr(env, "CORDN_RELAY_AUTH", false)
	if err != nil {
		return Config{}, err
	}
	config.Announced, err = optionalBoolErr(env, "CORDN_ANNOUNCED", false)
	if err != nil {
		return Config{}, err
	}
	config.RelayURLs = relayURLs(optionalString(env, "CORDN_RELAY_URLS"))

	if value := optionalString(env, "CORDN_REQUIRED_READY_RELAYS"); value != "" {
		parsed, err := nonNegativeInt(value, "CORDN_REQUIRED_READY_RELAYS")
		if err != nil {
			return Config{}, err
		}
		config.RequiredReadyRelays = int(parsed)
	}
	if value := optionalString(env, "CORDN_RELAY_QUEUE_CAPACITY"); value != "" {
		parsed, err := positiveInt(value, "CORDN_RELAY_QUEUE_CAPACITY")
		if err != nil {
			return Config{}, err
		}
		config.RelayQueueCapacity = int(parsed)
	}

	if name := optionalString(env, "CORDN_SERVER_NAME"); name != "" {
		config.ServerInfo.Name = name
	}
	if title := optionalString(env, "CORDN_SERVER_TITLE"); title != "" {
		config.ServerInfo.Title = title
	}
	if version := optionalString(env, "CORDN_SERVER_VERSION"); version != "" {
		config.ServerInfo.Version = version
	}
	if instructions := optionalString(env, "CORDN_SERVER_INSTRUCTIONS"); instructions != "" {
		config.ServerInfo.Instructions = instructions
	} else if about := optionalString(env, "CORDN_SERVER_ABOUT"); about != "" {
		config.ServerInfo.Instructions = about
	}
	if website := optionalString(env, "CORDN_SERVER_WEBSITE"); website != "" {
		config.ServerInfo.Website = website
	}

	switch value := optionalString(env, "CORDN_STORAGE_BACKEND"); value {
	case "", string(StorageSQLite):
		config.Storage.Backend = StorageSQLite
	case string(StorageMemory):
		config.Storage.Backend = StorageMemory
	default:
		return Config{}, fmt.Errorf("invalid CORDN_STORAGE_BACKEND %q: expected memory or sqlite", value)
	}
	if path := optionalString(env, "CORDN_SQLITE_PATH"); path != "" {
		config.Storage.SQLitePath = path
	}
	switch strings.ToLower(optionalString(env, "CORDN_SQLITE_SYNCHRONOUS")) {
	case "":
		// Let New choose NORMAL for standalone use and NewEmbedded choose FULL.
	case "normal":
		config.Storage.Synchronous = storage.Normal
	case "full":
		config.Storage.Synchronous = storage.Full
	default:
		return Config{}, errors.New("invalid CORDN_SQLITE_SYNCHRONOUS: expected normal or full")
	}

	config.AbuseProtection.RateLimit.Enabled, err = optionalBoolErr(env, "CORDN_RATE_LIMIT_ENABLED", true)
	if err != nil {
		return Config{}, err
	}
	config.AbuseProtection.RateLimit.RefillPerMinute, err = envFloat(
		env, "CORDN_RATE_LIMIT_REFILL_PER_MINUTE", 500,
	)
	if err != nil {
		return Config{}, err
	}
	config.AbuseProtection.RateLimit.Burst, err = envFloat(env, "CORDN_RATE_LIMIT_BURST", 160)
	if err != nil {
		return Config{}, err
	}
	idleSeconds, err := envInt(env, "CORDN_RATE_LIMIT_IDLE_TTL_SECONDS", 3600)
	if err != nil || idleSeconds > math.MaxInt64/1000 {
		return Config{}, invalidInteger("CORDN_RATE_LIMIT_IDLE_TTL_SECONDS")
	}
	config.AbuseProtection.RateLimit.IdleTTLMillis = idleSeconds * 1000

	config.AbuseProtection.InboundByteRate.Enabled, err = optionalBoolErr(
		env, "CORDN_INBOUND_BYTE_LIMIT_ENABLED", true,
	)
	if err != nil {
		return Config{}, err
	}
	config.AbuseProtection.InboundByteRate.RefillPerMinute, err = envFloat(
		env, "CORDN_MAX_INBOUND_BYTES_PER_MINUTE", 32*1024*1024,
	)
	if err != nil {
		return Config{}, err
	}
	config.AbuseProtection.InboundByteRate.Burst, err = envFloat(
		env, "CORDN_MAX_INBOUND_BYTES_BURST", 8*1024*1024,
	)
	if err != nil {
		return Config{}, err
	}
	config.AbuseProtection.InboundByteRate.IdleTTLMillis = 0

	maxPackages, err := envInt(env, "CORDN_MAX_KEY_PACKAGES_PER_IDENTITY", 50)
	if err != nil {
		return Config{}, err
	}
	maxLastResort, err := envInt(env, "CORDN_MAX_LAST_RESORT_KEY_PACKAGES_PER_IDENTITY", 1)
	if err != nil {
		return Config{}, err
	}
	config.AbuseProtection.KeyPackageQuota.MaxPerIdentity = int(maxPackages)
	config.AbuseProtection.KeyPackageQuota.MaxLastResortPerIdentity = int(maxLastResort)
	config.AbuseProtection.LogRejections, err = optionalBoolErr(env, "CORDN_LOG_ABUSE_REJECTIONS", false)
	if err != nil {
		return Config{}, err
	}

	maxAgeDays, err := envInt(env, "CORDN_MAX_AGE_DAYS", 30)
	if err != nil || maxAgeDays > math.MaxInt64/int64(24*time.Hour/time.Millisecond) {
		return Config{}, invalidInteger("CORDN_MAX_AGE_DAYS")
	}
	config.MaxAgeMillis = maxAgeDays * int64(24*time.Hour/time.Millisecond)

	config.ContextVM.Capabilities.OpenStream, err = optionalBoolErr(
		env, "CORDN_OPEN_STREAM_ENABLED", true,
	)
	if err != nil {
		return Config{}, err
	}
	config.ContextVM.Capabilities.OversizedTransfer, err = optionalBoolErr(
		env, "CORDN_OVERSIZED_TRANSFER_ENABLED", true,
	)
	if err != nil {
		return Config{}, err
	}
	idleSeconds, err = envInt(env, "CORDN_OPEN_STREAM_IDLE_TIMEOUT_SECONDS", 60)
	if err != nil || idleSeconds < 1 || idleSeconds > math.MaxInt64/int64(time.Second) {
		return Config{}, invalidInteger("CORDN_OPEN_STREAM_IDLE_TIMEOUT_SECONDS")
	}
	config.ContextVM.OpenStreamIdleTimeout = time.Duration(idleSeconds) * time.Second
	probeSeconds, err := envInt(env, "CORDN_OPEN_STREAM_PROBE_TIMEOUT_SECONDS", 60)
	if err != nil || probeSeconds < 1 || probeSeconds > math.MaxInt64/int64(time.Second) {
		return Config{}, invalidInteger("CORDN_OPEN_STREAM_PROBE_TIMEOUT_SECONDS")
	}
	config.ContextVM.OpenStreamProbeTimeout = time.Duration(probeSeconds) * time.Second
	return config, nil
}

func LoadConfigFromEnv() (Config, error) {
	values := make(map[string]string)
	for _, value := range os.Environ() {
		key, content, ok := strings.Cut(value, "=")
		if ok {
			values[key] = content
		}
	}
	return ReadConfig(values)
}

// LoadDotEnvFiles applies .env and .env.local in order without overwriting
// values already set in the process environment. It is intended for binaries;
// embedded hosts should pass an explicit Config instead.
func LoadDotEnvFiles(paths ...string) error {
	for _, path := range paths {
		content, err := os.ReadFile(path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return fmt.Errorf("read environment file %q: %w", path, err)
		}
		for lineNumber, line := range strings.Split(string(content), "\n") {
			key, value, ok := parseEnvAssignment(line)
			if !ok {
				continue
			}
			if _, exists := os.LookupEnv(key); exists {
				continue
			}
			if err := os.Setenv(key, value); err != nil {
				return fmt.Errorf("set environment value from %q line %d: %w", path, lineNumber+1, err)
			}
		}
	}
	return nil
}

func parseEnvAssignment(line string) (string, string, bool) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return "", "", false
	}
	line = strings.TrimSpace(strings.TrimPrefix(line, "export "))
	key, value, ok := strings.Cut(line, "=")
	if !ok {
		return "", "", false
	}
	key = strings.TrimSpace(key)
	if key == "" || !validEnvKey(key) {
		return "", "", false
	}
	value = strings.TrimSpace(value)
	if len(value) >= 2 && ((value[0] == '"' && value[len(value)-1] == '"') ||
		(value[0] == '\'' && value[len(value)-1] == '\'')) {
		value = value[1 : len(value)-1]
	}
	return key, value, true
}

func validEnvKey(key string) bool {
	for index, char := range key {
		if index == 0 {
			if !(char == '_' || char >= 'A' && char <= 'Z' || char >= 'a' && char <= 'z') {
				return false
			}
			continue
		}
		if !(char == '_' || char >= 'A' && char <= 'Z' || char >= 'a' && char <= 'z' ||
			char >= '0' && char <= '9') {
			return false
		}
	}
	return true
}

func optionalString(env map[string]string, name string) string {
	return strings.TrimSpace(env[name])
}

func optionalBoolErr(env map[string]string, name string, defaultValue bool) (bool, error) {
	value := optionalString(env, name)
	if value == "" {
		return defaultValue, nil
	}
	return parseBool(value, name)
}

func parseBool(value, name string) (bool, error) {
	switch value {
	case "true", "1":
		return true, nil
	case "false", "0":
		return false, nil
	default:
		return false, fmt.Errorf("invalid boolean environment variable %s", name)
	}
}

func envInt(env map[string]string, name string, defaultValue int64) (int64, error) {
	value := optionalString(env, name)
	if value == "" {
		return defaultValue, nil
	}
	return nonNegativeInt(value, name)
}

func envFloat(env map[string]string, name string, defaultValue float64) (float64, error) {
	value := optionalString(env, name)
	if value == "" {
		return defaultValue, nil
	}
	parsed, err := nonNegativeInt(value, name)
	if err != nil {
		return 0, err
	}
	return float64(parsed), nil
}

func nonNegativeInt(value, name string) (int64, error) {
	var parsed int64
	if _, err := fmt.Sscan(value, &parsed); err != nil || parsed < 0 || fmt.Sprint(parsed) != value {
		return 0, invalidInteger(name)
	}
	return parsed, nil
}

func positiveInt(value, name string) (int64, error) {
	parsed, err := nonNegativeInt(value, name)
	if err != nil || parsed == 0 {
		return 0, invalidInteger(name)
	}
	return parsed, nil
}

func invalidInteger(name string) error {
	return fmt.Errorf("invalid integer environment variable %s", name)
}

func relayURLs(value string) []string {
	if value == "" {
		return nil
	}
	urls := make([]string, 0, strings.Count(value, ",")+1)
	for _, url := range strings.Split(value, ",") {
		if trimmed := strings.TrimSpace(url); trimmed != "" {
			urls = append(urls, trimmed)
		}
	}
	return urls
}
