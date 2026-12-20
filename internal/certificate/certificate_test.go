package certificate

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"qits.wohlben.eu/qits-eventstream-golib"
	"qits.wohlben.eu/qits-integrations-golib/tlscert"
)

func writeSelfSigned(t *testing.T) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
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

type stubTokens struct{}

func (stubTokens) Token(context.Context) (string, error) { return "tok", nil }

func TestFromEnvAndListener(t *testing.T) {
	t.Setenv("QITS_DOMAIN", "example.test")
	t.Setenv(tlscert.EnvCertFile, "")
	t.Setenv(tlscert.EnvKeyFile, "")

	h, err := FromEnv(tlscert.Options{Tokens: stubTokens{}})
	if err != nil {
		t.Fatalf("FromEnv empty: %v", err)
	}
	if h != nil {
		t.Fatalf("expected nil holder when env vars are unset")
	}

	certPath, keyPath := writeSelfSigned(t)
	t.Setenv(tlscert.EnvCertFile, certPath)
	t.Setenv(tlscert.EnvKeyFile, keyPath)

	h, err = FromEnv(tlscert.Options{
		URL:      "https://certificates.qits.example.test",
		Tokens:   stubTokens{},
		CertFile: certPath,
		KeyFile:  keyPath,
	})
	if err != nil {
		t.Fatalf("FromEnv with files: %v", err)
	}
	if h == nil {
		t.Fatalf("expected non-nil holder")
	}

	l := Listener(h)
	if l.ConsumerID != ListenerID || len(l.Names) != 2 {
		t.Fatalf("unexpected listener metadata: %+v", l)
	}
	// Non-matching certificate name event returns nil without fetching.
	if err := l.Handle(context.Background(), nil, eventstream.Frame{
		Name:    tlscert.EventIssued,
		Payload: `{"name":"unrelated"}`,
	}); err != nil {
		t.Fatalf("Handle: %v", err)
	}
}
