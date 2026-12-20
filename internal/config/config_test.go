package config

import (
	"testing"
	"time"
)

func clearConfigEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{
		"QITS_DOMAIN",
		"QITS_ENVIRONMENT",
		"QITS_HTTP_ADDR",
		"QITS_TLS_ADDR",
		"QITS_NETWORK_ACCESS_TUNNEL_CIDR",
		"QITS_NETWORK_ACCESS_TUNNEL_FIRST_HOST",
		"QITS_NETWORK_ACCESS_ONBOARDING_APPLICATION",
		"QITS_NETWORK_ACCESS_SYSTEM_URL",
		"QITS_NETWORK_ACCESS_IDP_URL",
		"QITS_NETWORK_ACCESS_NODE_TUNNEL_PATH",
		"QITS_NETWORK_ACCESS_COMPANION_IMAGE",
		"QITS_NETWORK_ACCESS_COMPANION_ENTRYPOINT",
		"QITS_NETWORK_ACCESS_COMPANION_USER",
		"QITS_NETWORK_ACCESS_VERSION",
		"QITS_DB_RETRY_DEADLINE",
		"QITS_INGRESS_TLS_ENABLED",
		"QITS_INGRESS_AUTH_ENABLED",
		"QITS_INGRESS_CORS_ENABLED",
	} {
		t.Setenv(k, "")
	}
}

func TestLoadDefaultsFromDomain(t *testing.T) {
	clearConfigEnv(t)
	t.Setenv("QITS_DOMAIN", "example.test")

	cfg, err := Load("2026.1220.92706")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Environment != "dev" || cfg.Domain != "example.test" {
		t.Fatalf("unexpected env/domain: %+v", cfg)
	}
	if cfg.Addr != ":8080" || cfg.TLSAddr != ":443" {
		t.Fatalf("unexpected addrs: %+v", cfg)
	}
	if cfg.TunnelCIDR != "100.96.0.0/24" || cfg.TunnelFirstHost != 10 {
		t.Fatalf("unexpected tunnel: %+v", cfg)
	}
	if cfg.OnboardingApplication != "qits-onboarding" {
		t.Fatalf("unexpected onboarding app: %q", cfg.OnboardingApplication)
	}
	if cfg.SystemURL != "https://system.qits.example.test" || cfg.IdpURL != "https://idp.qits.example.test" {
		t.Fatalf("unexpected urls: %s / %s", cfg.SystemURL, cfg.IdpURL)
	}
	if cfg.CompanionImage != "registry.qits.example.test/qits/qits-network-access-goservice" {
		t.Fatalf("unexpected companion image: %q", cfg.CompanionImage)
	}
	if cfg.Version != "2026.1220.92706" {
		t.Fatalf("expected build version fallback, got %q", cfg.Version)
	}
	if cfg.DBRetryDeadline != 15*time.Second {
		t.Fatalf("unexpected db retry deadline: %v", cfg.DBRetryDeadline)
	}
	if !cfg.Ingress.TLS || !cfg.Ingress.Gate || !cfg.Ingress.CORS {
		t.Fatalf("expected ingress flags true by default: %+v", cfg.Ingress)
	}
}

func TestLoadExplicitOverridesAndDevFallbackVersion(t *testing.T) {
	clearConfigEnv(t)
	t.Setenv("QITS_ENVIRONMENT", "prod")
	t.Setenv("QITS_HTTP_ADDR", "127.0.0.1:9090")
	t.Setenv("QITS_TLS_ADDR", "127.0.0.1:8443")
	t.Setenv("QITS_NETWORK_ACCESS_TUNNEL_CIDR", "100.97.0.0/24")
	t.Setenv("QITS_NETWORK_ACCESS_TUNNEL_FIRST_HOST", "25")
	t.Setenv("QITS_NETWORK_ACCESS_ONBOARDING_APPLICATION", "qits-onboarding-custom")
	t.Setenv("QITS_NETWORK_ACCESS_SYSTEM_URL", "http://sys.internal:8080/")
	t.Setenv("QITS_NETWORK_ACCESS_IDP_URL", "http://idp.internal:8080///")
	t.Setenv("QITS_NETWORK_ACCESS_NODE_TUNNEL_PATH", "/tmp/node-tunnel")
	t.Setenv("QITS_NETWORK_ACCESS_COMPANION_IMAGE", "registry.local/na")
	t.Setenv("QITS_NETWORK_ACCESS_COMPANION_ENTRYPOINT", "/bin/companion")
	t.Setenv("QITS_NETWORK_ACCESS_COMPANION_USER", "1000:1000")
	t.Setenv("QITS_DB_RETRY_DEADLINE", "5s")
	t.Setenv("QITS_INGRESS_TLS_ENABLED", "false")
	t.Setenv("QITS_INGRESS_AUTH_ENABLED", "0")
	t.Setenv("QITS_INGRESS_CORS_ENABLED", "not-a-bool")

	cfg, err := Load("")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Version != "0.0.0-dev" {
		t.Fatalf("expected 0.0.0-dev fallback, got %q", cfg.Version)
	}
	if cfg.SystemURL != "http://sys.internal:8080" || cfg.IdpURL != "http://idp.internal:8080" {
		t.Fatalf("expected trailing slashes trimmed: %s / %s", cfg.SystemURL, cfg.IdpURL)
	}
	if cfg.TunnelFirstHost != 25 || cfg.DBRetryDeadline != 5*time.Second {
		t.Fatalf("unexpected parsed values: %+v", cfg)
	}
	if cfg.Ingress.TLS || cfg.Ingress.Gate || !cfg.Ingress.CORS {
		t.Fatalf("unexpected ingress flags: %+v", cfg.Ingress)
	}

	t.Setenv("QITS_NETWORK_ACCESS_VERSION", "2026.1220.1")
	cfg, err = Load("ignored")
	if err != nil {
		t.Fatalf("Load with explicit version: %v", err)
	}
	if cfg.Version != "2026.1220.1" {
		t.Fatalf("expected env version override, got %q", cfg.Version)
	}
}

func TestLoadValidationErrors(t *testing.T) {
	cases := []struct {
		name string
		env  map[string]string
	}{
		{
			name: "invalid first host",
			env:  map[string]string{"QITS_DOMAIN": "example.test", "QITS_NETWORK_ACCESS_TUNNEL_FIRST_HOST": "abc"},
		},
		{
			name: "missing system url and domain",
			env:  map[string]string{},
		},
		{
			name: "missing idp url and domain",
			env:  map[string]string{"QITS_NETWORK_ACCESS_SYSTEM_URL": "http://sys"},
		},
		{
			name: "missing companion image and domain",
			env:  map[string]string{"QITS_NETWORK_ACCESS_SYSTEM_URL": "http://sys", "QITS_NETWORK_ACCESS_IDP_URL": "http://idp"},
		},
		{
			name: "invalid db retry deadline",
			env:  map[string]string{"QITS_DOMAIN": "example.test", "QITS_DB_RETRY_DEADLINE": "soon"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clearConfigEnv(t)
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			if _, err := Load("1.0.0"); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}
