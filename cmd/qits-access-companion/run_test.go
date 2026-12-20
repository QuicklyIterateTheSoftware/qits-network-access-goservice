package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"qits.wohlben.eu/qits-network-access-goservice/internal/client/keys"
	"qits.wohlben.eu/qits-network-access-goservice/internal/client/tunnel"
)

func TestRunErrorsAndGracefulSignalShutdown(t *testing.T) {
	var stderr bytes.Buffer

	// Bad advertise
	if err := run(t.TempDir(), "127.0.0.1:0", "not-host-port", 0, &stderr); err == nil {
		t.Fatal("expected advertise error")
	}

	// Missing tunnel.json
	dir := t.TempDir()
	if err := run(dir, "127.0.0.1:0", "127.0.0.1:47813", 0, &stderr); err == nil || !strings.Contains(err.Error(), "configure") {
		t.Fatalf("expected missing tunnel.json error, got %v", err)
	}

	// Write valid tunnel.json, missing private.key
	edgePriv, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	edgePub, err := edgePriv.Public()
	if err != nil {
		t.Fatal(err)
	}
	tun := tunnel.Tunnel{
		PeerID:   "peer-1",
		TunnelIP: "100.96.0.10",
		Edge: tunnel.Edge{
			PublicKey:     edgePub.Base64(),
			PublicAddress: "127.0.0.1",
			ListenPort:    47812,
			TunnelCIDR:    "100.96.0.0/24",
			DNSAddress:    "100.96.0.1",
			MTU:           1380,
			Domain:        "example.test",
		},
	}
	if err := tunnel.Save(filepath.Join(dir, "tunnel.json"), tun); err != nil {
		t.Fatal(err)
	}
	if err := run(dir, "127.0.0.1:0", "127.0.0.1:47813", 0, &stderr); err == nil || !strings.Contains(err.Error(), "keygen") {
		t.Fatalf("expected missing private.key error, got %v", err)
	}

	// Write valid private.key, bad listen addr -> error
	priv, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "private.key"), []byte(priv.Base64()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run(dir, "127.0.0.1:99999", "127.0.0.1:47813", 1420, &stderr); err == nil {
		t.Fatal("expected bad listen addr error")
	}

	// Valid run -> signal SIGTERM -> exits cleanly with nil
	done := make(chan error, 1)
	go func() {
		done <- run(dir, "127.0.0.1:0", "127.0.0.1:47813", 1420, &stderr)
	}()
	time.Sleep(100 * time.Millisecond)
	_ = syscall.Kill(syscall.Getpid(), syscall.SIGTERM)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("run returned error on SIGTERM: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("run did not exit after SIGTERM")
	}
}
