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
	p2, err := env.Registry.RegisterDevice(ctx, "phone", testkit.Key(11), domain.ManagementClient, "alice", "alice", false)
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

func TestDomainErrorsAndTunnelHelpers(t *testing.T) {
	e := domain.BadRequest("bad").WithCode(domain.CodeTaken)
	if e.Error() != "bad" || e.Code != domain.CodeTaken || e.Kind != domain.KindBadRequest {
		t.Fatalf("unexpected error: %+v", e)
	}
	for _, tc := range []struct {
		err  *domain.Error
		kind domain.ErrorKind
	}{
		{domain.Forbidden("f"), domain.KindForbidden},
		{domain.NotFound("n"), domain.KindNotFound},
		{domain.Conflict("c"), domain.KindConflict},
		{domain.Unavailable("u"), domain.KindUnavailable},
	} {
		got, ok := domain.AsError(tc.err)
		if !ok || got.Kind != tc.kind {
			t.Fatalf("AsError(%v) = %v, %v", tc.err, got, ok)
		}
	}
	if _, ok := domain.AsError(nil); ok {
		t.Fatal("AsError(nil) should be false")
	}

	net, err := domain.ParseTunnelNetwork("100.96.0.0/24", 10)
	if err != nil {
		t.Fatal(err)
	}
	if net.CIDR() != "100.96.0.0/24" {
		t.Fatalf("CIDR = %q", net.CIDR())
	}
	if _, err := domain.ParseTunnelNetwork("bad", 10); err == nil {
		t.Fatal("expected bad CIDR error")
	}
	if _, err := domain.ParseTunnelNetwork("::1/128", 10); err == nil {
		t.Fatal("expected IPv6 CIDR error")
	}
	if _, err := domain.ParseTunnelNetwork("100.96.0.0/31", 10); err == nil {
		t.Fatal("expected tiny CIDR error")
	}
	if _, err := domain.ParseTunnelNetwork("100.96.0.0/29", 100); err == nil {
		t.Fatal("expected out-of-range firstHost error")
	}

	if col := domain.RoutedCidrsColumn(nil); col != nil {
		t.Fatalf("expected nil column, got %q", *col)
	}
	if col := domain.RoutedCidrsColumn([]string{"10.0.0.0/24", "10.1.0.0/24"}); col == nil || *col != "10.0.0.0/24,10.1.0.0/24" {
		t.Fatalf("unexpected column: %v", col)
	}

	// ConfigCurrent & guardConfig errors
	r1 := "10.231.0.0/20"
	r2 := "10.232.0.0/20"
	edge := domain.PrivateEdge{RoutedCIDRs: &r1}
	if !domain.ConfigCurrent(&r1, &edge) {
		t.Fatal("expected matching routed CIDRs to be current")
	}
	if domain.ConfigCurrent(&r2, &edge) {
		t.Fatal("expected different routed CIDRs not to be current")
	}
	if !domain.ConfigCurrent(nil, nil) {
		t.Fatal("expected nil/nil to be current")
	}
	if _, err := domain.RenderPeerConfig(domain.Peer{Name: "Bad_Name", TunnelIP: "not-ip"}, domain.PrivateEdge{}); err == nil {
		t.Fatal("expected guardConfig error on RenderPeerConfig")
	}
	if _, err := domain.RenderPeerAppConfig(domain.Peer{Name: "Bad_Name", TunnelIP: "not-ip"}, domain.PrivateEdge{}); err == nil {
		t.Fatal("expected guardConfig error on RenderPeerAppConfig")
	}
}

func TestPrivateEdgesReportRemoveAndFallback(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	ctx := context.Background()

	// No edge yet -> nil
	if e, err := env.Registry.PrivateEdge(ctx); err != nil || e != nil {
		t.Fatalf("expected nil edge initially, got %+v, %v", e, err)
	}

	// Invalid report rejected
	badPort := int32(0)
	badMTU := int32(100)
	if err := env.Edges.Report(ctx, domain.EdgeReport{
		Application:   "Bad_App",
		PublicKey:     "short",
		PublicAddress: "not an address with spaces",
		ListenPort:    &badPort,
		TunnelAddress: "not-ip",
		TunnelCIDR:    "not-cidr",
		DNSAddress:    "not-ip",
		MTU:           &badMTU,
		Domain:        "bad domain",
	}); err == nil {
		t.Fatal("expected bad edge report error")
	}

	// Overlapping routed CIDRs rejected
	port := int32(47812)
	mtu := int32(1380)
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	env.Edges.Now = func() time.Time { return now }
	if err := env.Edges.Report(ctx, domain.EdgeReport{
		Application:   "qits-edge-private",
		PublicKey:     testkit.EdgePublicKey,
		PublicAddress: "46.224.171.33",
		ListenPort:    &port,
		TunnelAddress: "100.96.0.1",
		TunnelCIDR:    "100.96.0.0/24",
		DNSAddress:    "100.96.0.1",
		MTU:           &mtu,
		Domain:        "wohlben.eu",
		RoutedCIDRs:   []string{"100.96.0.0/24"},
	}); err == nil {
		t.Fatal("expected overlapping routed CIDR error")
	}

	// Valid edge report -> returned by PrivateEdge
	if err := env.Edges.Report(ctx, domain.EdgeReport{
		Application:   "qits-edge-private",
		PublicKey:     testkit.EdgePublicKey,
		PublicAddress: "46.224.171.33",
		ListenPort:    &port,
		TunnelAddress: "100.96.0.1",
		TunnelCIDR:    "100.96.0.0/24",
		DNSAddress:    "100.96.0.1",
		MTU:           &mtu,
		Domain:        "wohlben.eu",
		ReportedAt:    &now,
	}); err != nil {
		t.Fatalf("Report edge: %v", err)
	}
	e, err := env.Registry.PrivateEdge(ctx)
	if err != nil || e == nil || e.Application != "qits-edge-private" {
		t.Fatalf("PrivateEdge fallback: %+v, %v", e, err)
	}

	// Reporting qits-gateway takes precedence over qits-edge-private
	if err := env.Edges.Report(ctx, domain.EdgeReport{
		Application:   "qits-gateway",
		PublicKey:     testkit.GatewayPublicKey,
		PublicAddress: "46.224.171.33",
		ListenPort:    &port,
		TunnelAddress: "100.96.0.1",
		TunnelCIDR:    "100.96.0.0/24",
		DNSAddress:    "100.96.0.1",
		MTU:           &mtu,
		Domain:        "wohlben.eu",
		RoutedCIDRs:   []string{"10.231.0.0/20"},
	}); err != nil {
		t.Fatalf("Report gateway: %v", err)
	}
	e, err = env.Registry.PrivateEdge(ctx)
	if err != nil || e == nil || e.Application != "qits-gateway" {
		t.Fatalf("PrivateEdge gateway preference: %+v, %v", e, err)
	}

	// Remove invalid name, non-existent, and existing
	if _, err := env.Edges.Remove(ctx, "Bad_Name"); err == nil {
		t.Fatal("expected invalid name error on Remove")
	}
	if deleted, err := env.Edges.Remove(ctx, "qits-missing"); err != nil || deleted {
		t.Fatalf("Remove missing: deleted=%v err=%v", deleted, err)
	}
	if deleted, err := env.Edges.Remove(ctx, "qits-gateway"); err != nil || !deleted {
		t.Fatalf("Remove gateway: deleted=%v err=%v", deleted, err)
	}
}

func TestRegistryReadsClaimHandOverAndCleanup(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	ctx := context.Background()
	env.SeedGateway(t)

	// Device registration rejects PLATFORM management
	if _, err := env.Registry.RegisterDevice(ctx, "bad", testkit.Key(30), domain.ManagementPlatform, "alice", "alice", false); err == nil {
		t.Fatal("expected error for PLATFORM device")
	}

	dev, err := env.Registry.RegisterDevice(ctx, "laptop", testkit.Key(31), domain.ManagementManual, "alice", "alice", false)
	if err != nil {
		t.Fatal(err)
	}
	enrolled, err := env.Registry.RegisterDevice(ctx, "phone", testkit.Key(32), domain.ManagementManual, "dev-qits-onboarding", "dev-qits-onboarding", true)
	if err != nil {
		t.Fatal(err)
	}
	targetID := "4f2d9c71-8a3e-4b5f-9d6c-7e8f9a0b1c2d"
	nodePeer, err := env.Registry.JoinNode(ctx, targetID, "ws-1", testkit.Key(33), "op")
	if err != nil {
		t.Fatal(err)
	}

	// List with filters
	kindDev := domain.PeerKindDevice
	mgmtManual := domain.ManagementManual
	statusActive := domain.StatusActive
	ownerAlice := "alice"
	list, err := env.Registry.List(ctx, &kindDev, &mgmtManual, &statusActive, &ownerAlice)
	if err != nil || len(list) != 1 || list[0].ID != dev.ID {
		t.Fatalf("List filtered: %+v, err=%v", list, err)
	}

	// Get valid / invalid / missing
	if got, err := env.Registry.Get(ctx, dev.ID); err != nil || got.ID != dev.ID {
		t.Fatalf("Get: %+v, err=%v", got, err)
	}
	if _, err := env.Registry.Get(ctx, "not-a-uuid"); err == nil {
		t.Fatal("expected not found for invalid uuid")
	}
	if _, err := env.Registry.Get(ctx, "00000000-0000-0000-0000-000000000000"); err == nil {
		t.Fatal("expected not found for missing uuid")
	}

	// Nodes / Node / ActivePeerOf / ActiveSet / ServedConfig
	nodes, err := env.Registry.Nodes(ctx)
	if err != nil || len(nodes) != 1 {
		t.Fatalf("Nodes: %+v, err=%v", nodes, err)
	}
	if n, err := env.Registry.Node(ctx, targetID); err != nil || n.Name != "ws-1" {
		t.Fatalf("Node: %+v, err=%v", n, err)
	}
	if _, err := env.Registry.Node(ctx, "bad-uuid"); err == nil {
		t.Fatal("expected not found for bad target uuid")
	}
	if _, err := env.Registry.Node(ctx, "00000000-0000-0000-0000-000000000000"); err == nil {
		t.Fatal("expected not found for missing target")
	}
	if ap, err := env.Registry.ActivePeerOf(ctx, targetID); err != nil || ap == nil || ap.ID != nodePeer.ID {
		t.Fatalf("ActivePeerOf: %+v, err=%v", ap, err)
	}
	if ap, err := env.Registry.ActivePeerOf(ctx, "bad"); err != nil || ap != nil {
		t.Fatalf("ActivePeerOf bad: %+v, err=%v", ap, err)
	}
	set, err := env.Registry.ActiveSet(ctx)
	if err != nil || len(set.Peers) != 3 || set.Revision == "" {
		t.Fatalf("ActiveSet: %+v, err=%v", set, err)
	}
	edge, _ := env.Registry.PrivateEdge(ctx)
	if err := env.Registry.ServedConfig(ctx, dev.ID, *edge); err != nil {
		t.Fatalf("ServedConfig: %v", err)
	}
	if err := env.Registry.ServedConfig(ctx, "not-a-uuid", *edge); err != nil {
		t.Fatalf("ServedConfig invalid uuid: %v", err)
	}

	// Claim: node refused (409), wrong owner refused (403), owner succeeds + idempotent, missing -> 404
	if _, err := env.Registry.Claim(ctx, "bad-uuid", "alice"); err == nil {
		t.Fatal("expected 404 on Claim bad uuid")
	}
	if _, err := env.Registry.Claim(ctx, "00000000-0000-0000-0000-000000000000", "alice"); err == nil {
		t.Fatal("expected 404 on Claim missing")
	}
	if _, err := env.Registry.Claim(ctx, nodePeer.ID, "alice"); err == nil {
		t.Fatal("expected 409 on Claim node")
	}
	if _, err := env.Registry.Claim(ctx, dev.ID, "bob"); err == nil {
		t.Fatal("expected 403 on Claim non-owner")
	}
	claimed, err := env.Registry.Claim(ctx, dev.ID, "alice")
	if err != nil || claimed.Management != domain.ManagementClient {
		t.Fatalf("Claim: %+v, err=%v", claimed, err)
	}
	claimedAgain, err := env.Registry.Claim(ctx, dev.ID, "alice")
	if err != nil || claimedAgain.Management != domain.ManagementClient {
		t.Fatalf("Claim idempotent: %+v, err=%v", claimedAgain, err)
	}

	// HandOver: invalid owner, bad/missing/non-enrolled peer, name conflict, happy path, idempotent
	if _, err := env.Registry.HandOver(ctx, enrolled.ID, "bad owner", "dev-qits-onboarding"); err == nil {
		t.Fatal("expected 400 on bad owner")
	}
	if _, err := env.Registry.HandOver(ctx, "bad-uuid", "bob", "dev-qits-onboarding"); err == nil {
		t.Fatal("expected conflict on bad uuid")
	}
	if _, err := env.Registry.HandOver(ctx, "00000000-0000-0000-0000-000000000000", "bob", "dev-qits-onboarding"); err == nil {
		t.Fatal("expected conflict on missing peer")
	}
	if _, err := env.Registry.HandOver(ctx, dev.ID, "bob", "dev-qits-onboarding"); err == nil {
		t.Fatal("expected conflict on non-enrolled peer")
	}
	// Give bob a conflicting device named "phone"
	if _, err := env.Registry.RegisterDevice(ctx, "phone", testkit.Key(34), domain.ManagementManual, "bob", "bob", false); err != nil {
		t.Fatal(err)
	}
	if _, err := env.Registry.HandOver(ctx, enrolled.ID, "bob", "dev-qits-onboarding"); err == nil {
		t.Fatal("expected conflict when new owner already has peer named phone")
	}
	handed, err := env.Registry.HandOver(ctx, enrolled.ID, "carol", "dev-qits-onboarding")
	if err != nil || handed.OwnerUserID == nil || *handed.OwnerUserID != "carol" {
		t.Fatalf("HandOver: %+v, err=%v", handed, err)
	}
	// Idempotent handover to same owner
	if same, err := env.Registry.HandOver(ctx, enrolled.ID, "carol", "dev-qits-onboarding"); err != nil || *same.OwnerUserID != "carol" {
		t.Fatalf("HandOver idempotent: %+v, err=%v", same, err)
	}

	// RevokeDevicesOf + Claim revoked peer (409)
	if n, err := env.Registry.RevokeDevicesOf(ctx, "alice", "qits-idp"); err != nil || n != 1 {
		t.Fatalf("RevokeDevicesOf: n=%d err=%v", n, err)
	}
	if _, err := env.Registry.Claim(ctx, dev.ID, "alice"); err == nil {
		t.Fatal("expected 409 on claiming revoked peer")
	}

	// NodeDeleted
	if _, err := env.Registry.NodeDeleted(ctx, targetID, "qits-system"); err != nil {
		t.Fatalf("NodeDeleted: %v", err)
	}
	if ap, err := env.Registry.ActivePeerOf(ctx, targetID); err != nil || ap != nil {
		t.Fatalf("expected no active peer after NodeDeleted, got %+v, err=%v", ap, err)
	}
	if _, err := env.Registry.NodeDeleted(ctx, "bad-uuid", "qits-system"); err != nil {
		t.Fatalf("NodeDeleted bad uuid should be ignored: %v", err)
	}

	// Revoke missing/bad uuid
	if _, err := env.Registry.Revoke(ctx, "bad-uuid", "alice", domain.ReasonRevoked); err == nil {
		t.Fatal("expected 404 on revoke bad uuid")
	}
	if _, err := env.Registry.Revoke(ctx, "00000000-0000-0000-0000-000000000000", "alice", domain.ReasonRevoked); err == nil {
		t.Fatal("expected 404 on revoke missing uuid")
	}

	// JoinNode validation errors
	if _, err := env.Registry.JoinNode(ctx, "bad-uuid", "node", testkit.Key(60), "op"); err == nil {
		t.Fatal("expected error on JoinNode bad uuid")
	}
	if _, err := env.Registry.JoinNode(ctx, targetID, "Bad_Name", testkit.Key(60), "op"); err == nil {
		t.Fatal("expected error on JoinNode bad name")
	}
	if _, err := env.Registry.JoinNode(ctx, targetID, "node-b", "short", "op"); err == nil {
		t.Fatal("expected error on JoinNode bad key")
	}

	// RoutedCidrs validation edge cases
	if _, err := domain.ValidateRoutedCidrs([]string{"not-a-cidr"}, "100.96.0.0/24"); err == nil {
		t.Fatal("expected bad routed cidr error")
	}
	if _, err := domain.ValidateRoutedCidrs([]string{"::1/128"}, "100.96.0.0/24"); err == nil {
		t.Fatal("expected IPv6 routed cidr error")
	}
	if _, err := domain.ValidateRoutedCidrs([]string{"10.0.0.1/24"}, "100.96.0.0/24"); err == nil {
		t.Fatal("expected non-canonical routed cidr error")
	}
	if _, err := domain.ValidateRoutedCidrs([]string{"10.0.0.0/24", "10.0.0.0/24"}, "100.96.0.0/24"); err == nil {
		t.Fatal("expected duplicate routed cidr error")
	}

	// PeerChanges.Await: zero timeout, lazy zero-value struct, already-moved counter, timeout, and cancellation
	var zeroChanges domain.PeerChanges
	if err := zeroChanges.Await(ctx, 0, 5*time.Millisecond); err != nil {
		t.Fatalf("zero-value Await: %v", err)
	}
	seen := env.Changes.Count()
	if err := env.Changes.Await(ctx, seen, 0); err != nil {
		t.Fatalf("Await zero timeout: %v", err)
	}
	env.Changes.Signal()
	if err := env.Changes.Await(ctx, seen, time.Second); err != nil {
		t.Fatalf("Await already moved: %v", err)
	}
	seen = env.Changes.Count()
	if err := env.Changes.Await(ctx, seen, 10*time.Millisecond); err != nil {
		t.Fatalf("Await timeout: %v", err)
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if err := env.Changes.Await(cctx, seen, time.Second); err == nil {
		t.Fatal("expected context canceled error")
	}

	// JoinNode duplicate key conflict with existing active device & rejoin after NodeDeleted keeps IP
	envSmall := testkit.Start(t, testkit.Options{
		TunnelCIDR: "100.96.0.0/29",
		FirstHost:  5,
		UserNames:  testkit.StaticUserNames{Map: map[string]string{"11111111-1111-1111-1111-111111111111": "alice"}},
	})
	d1, err := envSmall.Registry.RegisterDevice(ctx, "d1", testkit.Key(80), domain.ManagementManual, "11111111-1111-1111-1111-111111111111", "alice", false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := envSmall.Registry.JoinNode(ctx, targetID, "n1", testkit.Key(80), "op"); err == nil {
		t.Fatal("expected duplicate key conflict on JoinNode")
	}
	nFirst, err := envSmall.Registry.JoinNode(ctx, targetID, "n1", testkit.Key(81), "op")
	if err != nil || nFirst.TunnelIP != "100.96.0.6" {
		t.Fatalf("nFirst = %+v, %v", nFirst, err)
	}
	// Pool full -> another node gets 409
	if _, err := envSmall.Registry.JoinNode(ctx, "5f2d9c71-8a3e-4b5f-9d6c-7e8f9a0b1c2d", "n2", testkit.Key(82), "op"); err == nil {
		t.Fatal("expected pool exhausted on JoinNode")
	}
	// Delete node, then rejoin -> reuses its previous tunnel IP .6
	if _, err := envSmall.Registry.NodeDeleted(ctx, targetID, "qits-system"); err != nil {
		t.Fatal(err)
	}
	nRejoin, err := envSmall.Registry.JoinNode(ctx, targetID, "n1-renamed", testkit.Key(83), "op")
	if err != nil || nRejoin.TunnelIP != "100.96.0.6" {
		t.Fatalf("nRejoin should reuse .6: %+v, %v", nRejoin, err)
	}
	// Custom clock, Revoke on node peer, RevokeDevicesOf empty user, NodeDeleted missing node
	fixed := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	envSmall.Registry.Now = func() time.Time { return fixed }
	if revNode, err := envSmall.Registry.Revoke(ctx, nRejoin.ID, "admin", domain.ReasonRevoked); err != nil || revNode.Status != domain.StatusRevoked {
		t.Fatalf("Revoke node peer: %+v, %v", revNode, err)
	}
	if n, err := envSmall.Registry.RevokeDevicesOf(ctx, "nobody", "qits-idp"); err != nil || n != 0 {
		t.Fatalf("RevokeDevicesOf empty: n=%d err=%v", n, err)
	}
	if deleted, err := envSmall.Registry.NodeDeleted(ctx, "6f2d9c71-8a3e-4b5f-9d6c-7e8f9a0b1c2d", "qits-system"); err != nil || deleted {
		t.Fatalf("NodeDeleted missing: deleted=%v err=%v", deleted, err)
	}
	// Custom clock & PeerRegistered with resolved ownerName
	d2, err := envSmall.Registry.RegisterDevice(ctx, "d2", testkit.Key(84), domain.ManagementClient, "11111111-1111-1111-1111-111111111111", "alice", false)
	if err != nil || !d2.CreatedAt.Equal(fixed) {
		t.Fatalf("d2 with fixed clock: %+v, %v", d2, err)
	}
	_ = d1
}

func TestTunnelAndEdgeValidationDeepEdgeCases(t *testing.T) {
	// ValidatePublicKey: 44-char non-base64 & 44-char non-32-byte base64
	if _, err := domain.ValidatePublicKey("!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"); err == nil {
		t.Fatal("expected non-base64 error")
	}
	if _, err := domain.ValidatePublicKey("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="); err == nil {
		t.Fatal("expected non-32-byte error")
	}

	// ParseTunnelNetwork: non-numeric prefix, non-network address, bad IPv4 octet
	for _, cidr := range []string{"100.96.0.0/abc", "100.96.0.1/24", "999.96.0.0/24", "100.96.0/24"} {
		if _, err := domain.ParseTunnelNetwork(cidr, 1); err == nil {
			t.Fatalf("expected error for %q", cidr)
		}
	}
	if _, ok := domain.StrictIPv4("999.0.0.1"); ok {
		t.Fatal("expected StrictIPv4 false for out-of-range octet")
	}

	// EdgeFieldsProblems: IPv6 address, hostname, outside tunnelCidr, nil port/mtu
	port := int32(47812)
	mtu := int32(1380)
	if probs := domain.EdgeFieldsProblems(testkit.Key(1), "2001:db8::1", &port, "100.96.0.1", "100.96.0.0/24", "100.96.0.1", &mtu, "wohlben.eu"); len(probs) != 0 {
		t.Fatalf("IPv6 publicAddress should be valid: %v", probs)
	}
	if probs := domain.EdgeFieldsProblems(testkit.Key(1), "edge.wohlben.eu", &port, "100.96.0.1", "100.96.0.0/24", "100.96.0.1", &mtu, "wohlben.eu"); len(probs) != 0 {
		t.Fatalf("hostname publicAddress should be valid: %v", probs)
	}
	if probs := domain.EdgeFieldsProblems(testkit.Key(1), "46.224.171.33", nil, "10.0.0.1", "100.96.0.0/24", "10.0.0.2", nil, "bad..domain"); len(probs) < 4 {
		t.Fatalf("expected multiple problems, got %v", probs)
	}

	// EdgeProblems with invalid routed CIDR
	badRouted := "not-a-cidr"
	if probs := domain.EdgeProblems(domain.PrivateEdge{
		PublicKey:     testkit.Key(1),
		PublicAddress: "46.224.171.33",
		ListenPort:    47812,
		TunnelAddress: "100.96.0.1",
		TunnelCIDR:    "100.96.0.0/24",
		DNSAddress:    "100.96.0.1",
		MTU:           1380,
		Domain:        "wohlben.eu",
		RoutedCIDRs:   &badRouted,
	}); len(probs) == 0 {
		t.Fatal("expected EdgeProblems to flag bad routed CIDR")
	}

	// Registry & Edges propagate DB errors on a closed pool
	env := testkit.Start(t, testkit.Options{})
	env.Pool.Close()
	ctx := context.Background()
	id := "4f2d9c71-8a3e-4b5f-9d6c-7e8f9a0b1c2d"
	if _, err := env.Registry.List(ctx, nil, nil, nil, nil); err == nil {
		t.Fatal("expected List error on closed pool")
	}
	if _, err := env.Registry.Get(ctx, id); err == nil {
		t.Fatal("expected Get error on closed pool")
	}
	if _, err := env.Registry.Nodes(ctx); err == nil {
		t.Fatal("expected Nodes error on closed pool")
	}
	if _, err := env.Registry.Node(ctx, id); err == nil {
		t.Fatal("expected Node error on closed pool")
	}
	if _, err := env.Registry.ActivePeerOf(ctx, id); err == nil {
		t.Fatal("expected ActivePeerOf error on closed pool")
	}
	if _, err := env.Registry.PrivateEdge(ctx); err == nil {
		t.Fatal("expected PrivateEdge error on closed pool")
	}
	if _, err := env.Registry.ActiveSet(ctx); err == nil {
		t.Fatal("expected ActiveSet error on closed pool")
	}
	if err := env.Registry.ServedConfig(ctx, id, domain.PrivateEdge{}); err == nil {
		t.Fatal("expected ServedConfig error on closed pool")
	}
	if _, err := env.Registry.RegisterDevice(ctx, "a", testkit.Key(70), domain.ManagementManual, "alice", "alice", false); err == nil {
		t.Fatal("expected RegisterDevice error on closed pool")
	}
	if _, err := env.Registry.Claim(ctx, id, "alice"); err == nil {
		t.Fatal("expected Claim error on closed pool")
	}
	if _, err := env.Registry.HandOver(ctx, id, "alice", "dev-qits-onboarding"); err == nil {
		t.Fatal("expected HandOver error on closed pool")
	}
	if _, err := env.Registry.Revoke(ctx, id, "alice", domain.ReasonRevoked); err == nil {
		t.Fatal("expected Revoke error on closed pool")
	}
	if _, err := env.Registry.JoinNode(ctx, id, "node-a", testkit.Key(71), "op"); err == nil {
		t.Fatal("expected JoinNode error on closed pool")
	}
	if _, err := env.Registry.RevokeDevicesOf(ctx, "alice", "qits-idp"); err == nil {
		t.Fatal("expected RevokeDevicesOf error on closed pool")
	}
	if _, err := env.Registry.NodeDeleted(ctx, id, "qits-system"); err == nil {
		t.Fatal("expected NodeDeleted error on closed pool")
	}
	if err := env.Edges.Report(ctx, domain.EdgeReport{
		Application:   "qits-gateway",
		PublicKey:     testkit.Key(1),
		PublicAddress: "46.224.171.33",
		ListenPort:    &port,
		TunnelAddress: "100.96.0.1",
		TunnelCIDR:    "100.96.0.0/24",
		DNSAddress:    "100.96.0.1",
		MTU:           &mtu,
		Domain:        "wohlben.eu",
	}); err == nil {
		t.Fatal("expected Edges.Report error on closed pool")
	}
	if _, err := env.Edges.Remove(ctx, "qits-gateway"); err == nil {
		t.Fatal("expected Edges.Remove error on closed pool")
	}
}
