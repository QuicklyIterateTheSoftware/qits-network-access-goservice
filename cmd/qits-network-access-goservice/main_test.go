package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"qits.wohlben.eu/qits-integrations-golib/pgtest"
	"qits.wohlben.eu/qits-integrations-golib/tlscert"
)

func TestMain(m *testing.M) { os.Exit(pgtest.Run(m)) }

func writeSelfSignedCert(t *testing.T) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "*.qits.example.test"},
		DNSNames:     []string{"*.qits.example.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	dir := t.TempDir()
	certPath := filepath.Join(dir, "tls.crt")
	keyPath := filepath.Join(dir, "tls.key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	return certPath, keyPath
}

func makeDatabases(t *testing.T, dsn string) (string, string) {
	t.Helper()
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("open admin: %v", err)
	}
	suffix := time.Now().Format("150405000000")
	appDB := "main_app_" + suffix
	esDB := "main_es_" + suffix
	if _, err := admin.Exec(ctx, "create database "+appDB); err != nil {
		t.Fatalf("create app db: %v", err)
	}
	if _, err := admin.Exec(ctx, "create database "+esDB); err != nil {
		t.Fatalf("create es db: %v", err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec(context.Background(), "drop database if exists "+appDB+" with (force)")
		_, _ = admin.Exec(context.Background(), "drop database if exists "+esDB+" with (force)")
		admin.Close()
	})
	return withDatabase(t, dsn, appDB), withDatabase(t, dsn, esDB)
}

func withDatabase(t *testing.T, dsn, name string) string {
	t.Helper()
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatalf("parse dsn: %v", err)
	}
	u.Path = "/" + name
	return u.String()
}

func TestIgnoreHangups(t *testing.T) {
	stop := ignoreHangups(slog.Default())
	_ = syscall.Kill(syscall.Getpid(), syscall.SIGHUP)
	time.Sleep(20 * time.Millisecond)
	stop()
}

func TestRunStartupErrors(t *testing.T) {
	// Missing config -> error.
	t.Setenv("QITS_DOMAIN", "")
	t.Setenv("QITS_NETWORK_ACCESS_SYSTEM_URL", "")
	t.Setenv("QITS_NETWORK_ACCESS_IDP_URL", "")
	t.Setenv("QITS_NETWORK_ACCESS_COMPANION_IMAGE", "")
	if err := run(context.Background()); err == nil {
		t.Fatal("expected config error")
	}

	// Bad tunnel CIDR -> error.
	t.Setenv("QITS_DOMAIN", "example.test")
	t.Setenv("QITS_NETWORK_ACCESS_TUNNEL_CIDR", "not-a-cidr")
	if err := run(context.Background()); err == nil {
		t.Fatal("expected tunnel CIDR error")
	}

	// Bad cert file -> error.
	t.Setenv("QITS_NETWORK_ACCESS_TUNNEL_CIDR", "100.96.0.0/24")
	t.Setenv("QITS_INGRESS_TLS_ENABLED", "true")
	t.Setenv(tlscert.EnvCertFile, "/nonexistent/tls.crt")
	t.Setenv(tlscert.EnvKeyFile, "/nonexistent/tls.key")
	t.Setenv("QITS_RESOURCE_IDP_ISSUER", "http://127.0.0.1:1")
	t.Setenv("QITS_RESOURCE_IDP_CLIENT_ID", "dev-qits-network-access-goservice")
	t.Setenv("QITS_RESOURCE_IDP_CLIENT_SECRET", "secret")
	if err := run(context.Background()); err == nil {
		t.Fatal("expected bad cert error")
	}

	// Missing DB env -> error.
	t.Setenv("QITS_INGRESS_TLS_ENABLED", "false")
	t.Setenv(tlscert.EnvCertFile, "")
	t.Setenv(tlscert.EnvKeyFile, "")
	t.Setenv("QITS_RESOURCE_DB_URL", "")
	t.Setenv("QITS_OTEL_EXPORTER_OTLP_ENDPOINT", "")
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	if err := run(context.Background()); err == nil {
		t.Fatal("expected missing DB error")
	}

	// start() returns 1 on config error.
	t.Setenv("QITS_DOMAIN", "")
	if code := start(); code != 1 {
		t.Fatalf("start() = %d, want 1", code)
	}
}

func TestRunStartsAndShutsDownWithTLS(t *testing.T) {
	dsn := pgtest.DSN(t)
	appDSN, esDSN := makeDatabases(t, dsn)
	certPath, keyPath := writeSelfSignedCert(t)

	eventsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer eventsSrv.Close()

	t.Setenv("QITS_DOMAIN", "example.test")
	t.Setenv("QITS_ENVIRONMENT", "dev")
	t.Setenv("QITS_HTTP_ADDR", "127.0.0.1:0")
	t.Setenv("QITS_TLS_ADDR", "127.0.0.1:0")
	t.Setenv("QITS_NETWORK_ACCESS_TUNNEL_CIDR", "100.96.0.0/24")
	t.Setenv("QITS_NETWORK_ACCESS_TUNNEL_FIRST_HOST", "10")
	t.Setenv("QITS_INGRESS_TLS_ENABLED", "true")
	t.Setenv("QITS_INGRESS_AUTH_ENABLED", "true")
	t.Setenv("QITS_INGRESS_CORS_ENABLED", "true")
	t.Setenv("QITS_RESOURCE_DB_URL", appDSN)
	t.Setenv("QITS_RESOURCE_EVENTSTREAM_URL", esDSN)
	t.Setenv("QITS_EVENTS_URL", eventsSrv.URL)
	t.Setenv("QITS_OTEL_EXPORTER_OTLP_ENDPOINT", "")
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	t.Setenv(tlscert.EnvCertFile, certPath)
	t.Setenv(tlscert.EnvKeyFile, keyPath)
	t.Setenv("QITS_RESOURCE_IDP_ISSUER", eventsSrv.URL)
	t.Setenv("QITS_RESOURCE_IDP_CLIENT_ID", "dev-qits-network-access-goservice")
	t.Setenv("QITS_RESOURCE_IDP_CLIENT_SECRET", "test-secret")

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	if err := run(ctx); err != nil {
		t.Fatalf("run with TLS failed: %v", err)
	}

	// Bound HTTP port -> plain listen error.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	t.Setenv("QITS_HTTP_ADDR", ln.Addr().String())
	if err := run(context.Background()); err == nil {
		t.Fatal("expected plain port conflict error")
	}

	// Bound TLS port -> TLS listen error.
	t.Setenv("QITS_HTTP_ADDR", "127.0.0.1:0")
	t.Setenv("QITS_TLS_ADDR", ln.Addr().String())
	if err := run(context.Background()); err == nil {
		t.Fatal("expected TLS port conflict error")
	}

	// Bad eventstream DB URL -> eventstream config error.
	t.Setenv("QITS_TLS_ADDR", "127.0.0.1:0")
	t.Setenv("QITS_RESOURCE_EVENTSTREAM_URL", "not-a-valid-dsn")
	if err := run(context.Background()); err == nil {
		t.Fatal("expected eventstream DB error")
	}
}
