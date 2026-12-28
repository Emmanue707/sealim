package config

import (
	"flag"
	"os"
	"strconv"
	"strings"
)

type Config struct {
	Addr               string
	DBPath             string
	TrustFile          string
	KeyFile            string
	WriteRatePerMinute int
	TrustedProxy       bool
}

func Default() Config {
	return Config{
		Addr:   "127.0.0.1:8080",
		DBPath: "sealim-registry.db",
	}
}

// Load reads environment variables, then applies non-empty CLI flag overrides.
func Load() Config {
	cfg := Default()
	if v := os.Getenv("SEALIM_REGISTRY_ADDR"); v != "" {
		cfg.Addr = v
	}
	if v := os.Getenv("SEALIM_DB"); v != "" {
		cfg.DBPath = v
	}
	if v := os.Getenv("SEALIM_TRUST_FILE"); v != "" {
		cfg.TrustFile = v
	}
	if v := os.Getenv("SEALIM_REGISTRY_KEY"); v != "" {
		cfg.KeyFile = v
	}
	cfg.TrustedProxy = parseTrustedProxy(os.Getenv("SEALIM_TRUSTED_PROXY"))
	cfg.WriteRatePerMinute = parseWriteRate(os.Getenv("SEALIM_WRITE_RATE_LIMIT"))

	addr := flag.String("addr", "", "listen address (overrides SEALIM_REGISTRY_ADDR)")
	db := flag.String("db", "", "SQLite database path (overrides SEALIM_DB)")
	trust := flag.String("trust", "", "trust file path (overrides SEALIM_TRUST_FILE)")
	key := flag.String("registry-key", "", "registry Ed25519 seed file (overrides SEALIM_REGISTRY_KEY)")
	flag.Parse()

	if *addr != "" {
		cfg.Addr = *addr
	}
	if *db != "" {
		cfg.DBPath = *db
	}
	if *trust != "" {
		cfg.TrustFile = *trust
	}
	if *key != "" {
		cfg.KeyFile = *key
	}
	return cfg
}

func parseTrustedProxy(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "true", "1", "yes":
		return true
	default:
		return false
	}
}

func parseWriteRate(raw string) int {
	if raw == "" {
		return 60
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return 60
	}
	return n
}
