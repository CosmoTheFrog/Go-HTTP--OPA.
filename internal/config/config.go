package config

import (
	"os"
	"time"
)

type Config struct {
	HTTPAddr             string
	PolicyPath           string
	JWTSecret            string
	PolicyReloadInterval time.Duration
}

func FromEnv() Config {
	return Config{
		HTTPAddr:             getEnv("HTTP_ADDR", ":8080"),
		PolicyPath:           getEnv("POLICY_PATH", "policies/authz.rego"),
		JWTSecret:            getEnv("JWT_SECRET", "dev-secret"),
		PolicyReloadInterval: getDurationEnv("POLICY_RELOAD_INTERVAL", time.Second),
	}
}

func getEnv(key, fallback string) string {
	value := os.Getenv(key)
	if value == "" {
		return fallback
	}
	return value
}

func getDurationEnv(key string, fallback time.Duration) time.Duration {
	value := os.Getenv(key)
	if value == "" {
		return fallback
	}
	duration, err := time.ParseDuration(value)
	if err != nil {
		return fallback
	}
	return duration
}
