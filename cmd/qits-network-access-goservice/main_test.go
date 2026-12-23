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
	"strings"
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

// bound ends a broken run only: a start or a stop that works needs a small
// part of it, also on a busy node.
const bound = time.Minute

// startRun starts run and waits until it listens, however long the start
// takes. It answers the plain address and a stop, which cancels run and
// expects a clean end.
func startRun(t *testing.T) (net.Addr, func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	up := make(chan net.Addr, 1)
	done := make(chan error, 1)
	go func() { done <- run(ctx, func(plain, _ net.Addr) { up <- plain }) }()
	stop := func() {
		t.Helper()
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("run after cancel = %v, want nil", err)
			}
		case <-time.After(bound):
			t.Fatal("run did not stop")
		}
	}
	select {
	case plain := <-up:
		return plain, stop
	case err := <-done:
		t.Fatalf("run stopped before it listened: %v", err)
	case <-time.After(bound):
		t.Fatal("run never listened")
	}
	return nil, nil
}

// refusesToStart expects run to fail with an error that names want.
func refusesToStart(t *testing.T, want string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), bound)
	defer cancel()
	err := run(ctx, func(net.Addr, net.Addr) {
		t.Errorf("run listened, want an error naming %q", want)
		cancel()
	})
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("run = %v, want an error naming %q", err, want)
	}
}

// logged is a log output that sends each line on.
type logged chan string

func (l logged) Write(p []byte) (int, error) {
	l <- string(p)
	return len(p), nil
}

func TestIgnoreHangups(t *testing.T) {
	lines := make(logged, 1)
	stop := ignoreHangups(slog.New(slog.NewTextHandler(lines, nil)))
	if err := syscall.Kill(syscall.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	// Stopped before the signal came, it would end the test binary.
	select {
	case line := <-lines:
		if !strings.Contains(line, "ignored a SIGHUP") {
			t.Fatalf("logged %q", line)
		}
	case <-time.After(bound):
		t.Fatal("the SIGHUP was never logged")
	}
	stop()
}

func TestRunStartupErrors(t *testing.T) {
	// Missing config -> error.
	t.Setenv("QITS_DOMAIN", "")
	t.Setenv("QITS_NETWORK_ACCESS_SYSTEM_URL", "")
	t.Setenv("QITS_NETWORK_ACCESS_IDP_URL", "")
	t.Setenv("QITS_NETWORK_ACCESS_COMPANION_IMAGE", "")
	refusesToStart(t, "QITS_DOMAIN")

	// Bad tunnel CIDR -> error.
	t.Setenv("QITS_DOMAIN", "example.test")
	t.Setenv("QITS_NETWORK_ACCESS_TUNNEL_CIDR", "not-a-cidr")
	refusesToStart(t, "not-a-cidr")

	// Bad cert file -> error.
	t.Setenv("QITS_NETWORK_ACCESS_TUNNEL_CIDR", "100.96.0.0/24")
	t.Setenv("QITS_INGRESS_TLS_ENABLED", "true")
	t.Setenv(tlscert.EnvCertFile, "/nonexistent/tls.crt")
	t.Setenv(tlscert.EnvKeyFile, "/nonexistent/tls.key")
	t.Setenv("QITS_RESOURCE_IDP_ISSUER", "http://127.0.0.1:1")
	t.Setenv("QITS_RESOURCE_IDP_CLIENT_ID", "dev-qits-network-access-goservice")
	t.Setenv("QITS_RESOURCE_IDP_CLIENT_SECRET", "secret")
	refusesToStart(t, "/nonexistent/tls")

	// Missing DB env -> error.
	t.Setenv("QITS_INGRESS_TLS_ENABLED", "false")
	t.Setenv(tlscert.EnvCertFile, "")
	t.Setenv(tlscert.EnvKeyFile, "")
	t.Setenv("QITS_RESOURCE_DB_URL", "")
	t.Setenv("QITS_OTEL_EXPORTER_OTLP_ENDPOINT", "")
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	refusesToStart(t, "QITS_RESOURCE_DB_URL")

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

	plain, stop := startRun(t)
	client := &http.Client{Timeout: bound}
	res, err := client.Get("http://" + plain.String() + "/network-access/q/health/live")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("live = %d, want 200", res.StatusCode)
	}
	stop()

	// Bound HTTP port -> plain listen error.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	t.Setenv("QITS_HTTP_ADDR", ln.Addr().String())
	refusesToStart(t, "address already in use")

	// Bound TLS port -> TLS listen error.
	t.Setenv("QITS_HTTP_ADDR", "127.0.0.1:0")
	t.Setenv("QITS_TLS_ADDR", ln.Addr().String())
	refusesToStart(t, "address already in use")

	// Bad eventstream DB URL -> eventstream config error.
	t.Setenv("QITS_TLS_ADDR", "127.0.0.1:0")
	t.Setenv("QITS_RESOURCE_EVENTSTREAM_URL", "not-a-valid-dsn")
	refusesToStart(t, "the database URL does not start with")
}
