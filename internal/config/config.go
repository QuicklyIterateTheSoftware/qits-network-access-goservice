// Package config loads qits-network-access-goservice settings from the environment.
package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config holds the runtime configuration of qits-network-access-goservice.
type Config struct {
	Environment string
	Domain      string
	Addr        string
	TLSAddr     string

	TunnelCIDR      string
	TunnelFirstHost int

	OnboardingApplication string
	SystemURL             string
	IdpURL                string

	NodeTunnelPath      string
	CompanionImage      string
	CompanionEntrypoint string
	CompanionUser       string
	Version             string

	DBRetryDeadline time.Duration
	Ingress         IngressConfig
}

// IngressConfig controls direct TLS, credential gate, and CORS.
type IngressConfig struct {
	TLS  bool
	Gate bool
	CORS bool
}

// Load reads configuration from environment variables, falling back to buildVersion
// when QITS_NETWORK_ACCESS_VERSION is unset.
func Load(buildVersion string) (Config, error) {
	domain := strings.TrimSpace(os.Getenv("QITS_DOMAIN"))
	env := envOr("QITS_ENVIRONMENT", "dev")

	firstHost := 10
	if raw := strings.TrimSpace(os.Getenv("QITS_NETWORK_ACCESS_TUNNEL_FIRST_HOST")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil {
			return Config{}, fmt.Errorf("QITS_NETWORK_ACCESS_TUNNEL_FIRST_HOST: %w", err)
		}
		firstHost = v
	}

	systemURL := strings.TrimSpace(os.Getenv("QITS_NETWORK_ACCESS_SYSTEM_URL"))
	if systemURL == "" {
		if domain == "" {
			return Config{}, fmt.Errorf("QITS_DOMAIN or QITS_NETWORK_ACCESS_SYSTEM_URL is required")
		}
		systemURL = "https://system.qits." + domain
	}

	idpURL := strings.TrimSpace(os.Getenv("QITS_NETWORK_ACCESS_IDP_URL"))
	if idpURL == "" {
		if domain == "" {
			return Config{}, fmt.Errorf("QITS_DOMAIN or QITS_NETWORK_ACCESS_IDP_URL is required")
		}
		idpURL = "https://idp.qits." + domain
	}

	companionImage := strings.TrimSpace(os.Getenv("QITS_NETWORK_ACCESS_COMPANION_IMAGE"))
	if companionImage == "" {
		if domain == "" {
			return Config{}, fmt.Errorf("QITS_DOMAIN or QITS_NETWORK_ACCESS_COMPANION_IMAGE is required")
		}
		companionImage = "registry.qits." + domain + "/qits/qits-network-access-goservice"
	}

	version := strings.TrimSpace(os.Getenv("QITS_NETWORK_ACCESS_VERSION"))
	if version == "" {
		version = strings.TrimSpace(buildVersion)
	}
	if version == "" {
		version = "0.0.0-dev"
	}

	retryDeadline := 15 * time.Second
	if raw := strings.TrimSpace(os.Getenv("QITS_DB_RETRY_DEADLINE")); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil {
			return Config{}, fmt.Errorf("QITS_DB_RETRY_DEADLINE: %w", err)
		}
		retryDeadline = d
	}

	return Config{
		Environment:           env,
		Domain:                domain,
		Addr:                  envOr("QITS_HTTP_ADDR", ":8080"),
		TLSAddr:               envOr("QITS_TLS_ADDR", ":443"),
		TunnelCIDR:            envOr("QITS_NETWORK_ACCESS_TUNNEL_CIDR", "100.96.0.0/24"),
		TunnelFirstHost:       firstHost,
		OnboardingApplication: envOr("QITS_NETWORK_ACCESS_ONBOARDING_APPLICATION", "qits-onboarding"),
		SystemURL:             strings.TrimRight(systemURL, "/"),
		IdpURL:                strings.TrimRight(idpURL, "/"),
		NodeTunnelPath:        envOr("QITS_NETWORK_ACCESS_NODE_TUNNEL_PATH", "/work/node-tunnel/qits-node-tunnel"),
		CompanionImage:        companionImage,
		CompanionEntrypoint:   envOr("QITS_NETWORK_ACCESS_COMPANION_ENTRYPOINT", "/work/companion/qits-access-companion"),
		CompanionUser:         envOr("QITS_NETWORK_ACCESS_COMPANION_USER", "65532:65532"),
		Version:               version,
		DBRetryDeadline:       retryDeadline,
		Ingress: IngressConfig{
			TLS:  envBool("QITS_INGRESS_TLS_ENABLED", true),
			Gate: envBool("QITS_INGRESS_AUTH_ENABLED", true),
			CORS: envBool("QITS_INGRESS_CORS_ENABLED", true),
		},
	}, nil
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envBool(key string, fallback bool) bool {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	b, err := strconv.ParseBool(raw)
	if err != nil {
		return fallback
	}
	return b
}
