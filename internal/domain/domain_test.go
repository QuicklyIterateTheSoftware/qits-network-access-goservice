package domain_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"qits.wohlben.eu/qits-network-access-goservice/internal/domain"
	"qits.wohlben.eu/qits-network-access-goservice/internal/testkit"
)

func TestMain(m *testing.M) { testkit.Main(m) }

func TestTunnelNetworkAndValidation(t *testing.T) {
	net, err := domain.ParseTunnelNetwork("100.96.0.0/24", 10)
	if err != nil {
		t.Fatal(err)
	}
	all := net.Allocatable()
	if len(all) != 245 || all[0] != "100.96.0.10" || all[len(all)-1] != "100.96.0.254" {
		t.Fatalf("unexpected pool: len=%d first=%s last=%s", len(all), all[0], all[len(all)-1])
	}
	if !net.Contains("100.96.0.10") || net.Contains("100.96.0.1") {
		t.Fatalf("unexpected Contains results")
	}

	if _, err := domain.ValidateName("laptop-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := domain.ValidateName("Bad_Name"); err == nil {
		t.Fatal("expected invalid name error")
	}
	if _, err := domain.ValidatePublicKey(testkit.Key(1)); err != nil {
		t.Fatal(err)
	}
	if _, err := domain.ValidatePublicKey("short"); err == nil {
		t.Fatal("expected invalid public key error")
	}
	if _, err := domain.ValidateOwner("dev-qits-onboarding"); err != nil {
		t.Fatal(err)
	}
	if _, err := domain.ValidateOwner("bad owner"); err == nil {
		t.Fatal("expected invalid owner error")
	}
}

func TestRoutedCidrsAndConfigRendering(t *testing.T) {
	out, err := domain.ValidateRoutedCidrs([]string{"10.231.0.0/20"}, "100.96.0.0/24")
	if err != nil || len(out) != 1 || out[0] != "10.231.0.0/20" {
		t.Fatalf("got %v, %v", out, err)
	}
	if _, err := domain.ValidateRoutedCidrs([]string{"100.96.0.0/24"}, "100.96.0.0/24"); err == nil {
		t.Fatal("expected overlap with tunnel error")
	}
	if _, err := domain.ValidateRoutedCidrs([]string{"10.0.0.0/16", "10.0.1.0/24"}, "100.96.0.0/24"); err == nil {
		t.Fatal("expected overlap between routed CIDRs error")
	}

	routed := "10.231.0.0/20"
	edge := domain.PrivateEdge{
		Application:   "qits-gateway",
		PublicKey:     testkit.GatewayPublicKey,
		PublicAddress: "46.224.171.33",
		ListenPort:    47812,
		TunnelAddress: "100.96.0.1",
		TunnelCIDR:    "100.96.0.0/24",
		DNSAddress:    "100.96.0.1",
		MTU:           1380,
		Domain:        "wohlben.eu",
		RoutedCIDRs:   &routed,
	}
	peer := domain.Peer{
		ID:       "0e6b4f39-6f0e-4a55-9a1e-0c3a1e7c2a11",
		Kind:     domain.PeerKindDevice,
		Name:     "laptop",
		TunnelIP: "100.96.0.10",
	}
	cfg, err := domain.RenderPeerConfig(peer, edge)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cfg, "PostUp = resolvectl dns %i 100.96.0.1; resolvectl domain %i ~wohlben.eu") ||
		!strings.Contains(cfg, "AllowedIPs = 100.96.0.1/32, 10.231.0.0/20") {
		t.Fatalf("unexpected wg-quick config:\n%s", cfg)
	}
	appCfg, err := domain.RenderPeerAppConfig(peer, edge)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(appCfg, "DNS = 100.96.0.1") || strings.Contains(appCfg, "PostUp") {
		t.Fatalf("unexpected app config:\n%s", appCfg)
	}
}

func TestPeerRegistryLifecycleAndPoolExhaustion(t *testing.T) {
	// Small /29 pool (6 hosts: .1-.6; firstHost=5 gives only .5 and .6).
	env := testkit.Start(t, testkit.Options{TunnelCIDR: "100.96.0.0/29", FirstHost: 5})
	ctx := context.Background()

	p1, err := env.Registry.RegisterDevice(ctx, "laptop", testkit.Key(10), domain.ManagementManual, "alice", "alice", false)
	if err != nil || p1.TunnelIP != "100.96.0.5" {
		t.Fatalf("p1: %+v, %v", p1, err)
	}
	// Duplicate key -> 409
	if _, err := env.Registry.RegisterDevice(ctx, "other", testkit.Key(10), domain.ManagementManual, "bob", "bob", false); err == nil {
		t.Fatal("expected duplicate key conflict")
	}
	// Duplicate name for same owner -> 409
	if _, err := env.Registry.RegisterDevice(ctx, "laptop", testkit.Key(11), domain.ManagementManual, "alice", "alice", false); err == nil {
		t.Fatal("expected duplicate name conflict")
	}
	// Second peer fills the 2-slot pool
	p2, err := env.Registry.RegisterDevice(ctx, "phone", testkit.Key(11), domain.ManagementCLI, "alice", "alice", false)
	if err != nil || p2.TunnelIP != "100.96.0.6" {
		t.Fatalf("p2: %+v, %v", p2, err)
	}
	// Third peer -> pool exhausted 409
	if _, err := env.Registry.RegisterDevice(ctx, "tablet", testkit.Key(12), domain.ManagementManual, "alice", "alice", false); err == nil {
		t.Fatal("expected pool exhausted conflict")
	}
	// Revoking p1 frees .5
	rev, err := env.Registry.Revoke(ctx, p1.ID, "alice", domain.ReasonRevoked)
	if err != nil || rev.Status != domain.StatusRevoked {
		t.Fatalf("revoke: %+v, %v", rev, err)
	}
	// Idempotent second revoke publishes no extra event
	before := len(env.Bus.Events)
	if _, err := env.Registry.Revoke(ctx, p1.ID, "alice", domain.ReasonRevoked); err != nil {
		t.Fatal(err)
	}
	if len(env.Bus.Events) != before {
		t.Fatalf("idempotent revoke published unexpected event")
	}

	// Node join reuses .5, idempotent on same key, keeps .5 on key replacement
	targetID := "4f2d9c71-8a3e-4b5f-9d6c-7e8f9a0b1c2d"
	n1, err := env.Registry.JoinNode(ctx, targetID, "node-a", testkit.Key(20), "operator")
	if err != nil || n1.TunnelIP != "100.96.0.5" {
		t.Fatalf("n1: %+v, %v", n1, err)
	}
	n1Again, err := env.Registry.JoinNode(ctx, targetID, "node-a", testkit.Key(20), "operator")
	if err != nil || n1Again.ID != n1.ID {
		t.Fatalf("idempotent join failed: %+v, %v", n1Again, err)
	}
	n2, err := env.Registry.JoinNode(ctx, targetID, "node-a", testkit.Key(21), "operator")
	if err != nil || n2.ID == n1.ID || n2.TunnelIP != "100.96.0.5" {
		t.Fatalf("key replacement should keep tunnel IP: %+v, %v", n2, err)
	}

	// PeerChanges wakes waiting goroutine immediately
	seen := env.Changes.Count()
	done := make(chan time.Duration, 1)
	go func() {
		start := time.Now()
		_ = env.Changes.Await(ctx, seen, 5*time.Second)
		done <- time.Since(start)
	}()
	time.Sleep(20 * time.Millisecond)
	env.Changes.Signal()
	if d := <-done; d > time.Second {
		t.Fatalf("PeerChanges.Await took too long: %v", d)
	}
}
