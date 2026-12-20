package store_test

import (
	"context"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"qits.wohlben.eu/qits-integrations-golib/pgtest"
	"qits.wohlben.eu/qits-network-access-goservice/internal/store"
	"qits.wohlben.eu/qits-network-access-goservice/internal/testkit"
)

func TestMain(m *testing.M) { os.Exit(pgtest.Run(m)) }

func TestQueriesFullCRUD(t *testing.T) {
	pool := testkit.Database(t)
	ctx := context.Background()
	q := store.New(pool)

	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin tx: %v", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	tq := q.WithTx(tx)

	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	ts := pgtype.Timestamptz{Time: now, Valid: true}

	// Private edges: upsert, get, get latest, update, delete.
	routed := "10.231.0.0/20"
	if err := tq.UpsertPrivateEdge(ctx, store.UpsertPrivateEdgeParams{
		Application:   "qits-gateway",
		PublicKey:     testkit.GatewayPublicKey,
		PublicAddress: "46.224.171.33",
		ListenPort:    47812,
		TunnelAddress: "100.96.0.1",
		TunnelCidr:    "100.96.0.0/24",
		DnsAddress:    "100.96.0.1",
		Mtu:           1380,
		Domain:        "wohlben.eu",
		AnnouncedAt:   ts,
		RoutedCidrs:   &routed,
	}); err != nil {
		t.Fatalf("UpsertPrivateEdge: %v", err)
	}
	edge, err := tq.GetPrivateEdge(ctx, "qits-gateway")
	if err != nil || edge.PublicKey != testkit.GatewayPublicKey {
		t.Fatalf("GetPrivateEdge: %+v, err=%v", edge, err)
	}
	latest, err := tq.GetLatestPrivateEdge(ctx)
	if err != nil || latest.Application != "qits-gateway" {
		t.Fatalf("GetLatestPrivateEdge: %+v, err=%v", latest, err)
	}

	// Nodes: upsert, get, list, mark deleted.
	targetID := uuid.New()
	targetPG := pgtype.UUID{Bytes: targetID, Valid: true}
	if err := tq.UpsertNode(ctx, store.UpsertNodeParams{
		TargetID:     targetPG,
		Name:         "workstation",
		CreatedAt:    ts,
		LastJoinedAt: ts,
	}); err != nil {
		t.Fatalf("UpsertNode: %v", err)
	}
	node, err := tq.GetNode(ctx, targetPG)
	if err != nil || node.Name != "workstation" {
		t.Fatalf("GetNode: %+v, err=%v", node, err)
	}
	nodes, err := tq.ListNodes(ctx)
	if err != nil || len(nodes) != 1 {
		t.Fatalf("ListNodes: %d, err=%v", len(nodes), err)
	}

	// Peers: insert device & node peers, counts, lists, updates, revoke.
	owner := "user-1"
	peer1 := uuid.New()
	peer1PG := pgtype.UUID{Bytes: peer1, Valid: true}
	if err := tq.InsertPeer(ctx, store.InsertPeerParams{
		ID:          peer1PG,
		Kind:        "DEVICE",
		Management:  "MANUAL",
		Name:        "laptop",
		PublicKey:   testkit.Key(10),
		Column6:     netip.MustParseAddr("100.96.0.10"),
		OwnerUserID: &owner,
		Status:      "ACTIVE",
		CreatedAt:   ts,
		CreatedBy:   owner,
		Enrolled:    false,
	}); err != nil {
		t.Fatalf("InsertPeer device: %v", err)
	}

	nodePeerID := uuid.New()
	nodePeerPG := pgtype.UUID{Bytes: nodePeerID, Valid: true}
	if err := tq.InsertPeer(ctx, store.InsertPeerParams{
		ID:         nodePeerPG,
		Kind:       "NODE",
		Management: "PLATFORM",
		Name:       "workstation",
		PublicKey:  testkit.Key(11),
		Column6:    netip.MustParseAddr("100.96.0.11"),
		TargetID:   targetPG,
		Status:     "ACTIVE",
		CreatedAt:  ts,
		CreatedBy:  "dev-qits-system",
		Enrolled:   false,
	}); err != nil {
		t.Fatalf("InsertPeer node: %v", err)
	}

	if got, err := tq.GetPeer(ctx, peer1PG); err != nil || got.Name != "laptop" {
		t.Fatalf("GetPeer: %+v, err=%v", got, err)
	}
	if list, err := tq.ListPeers(ctx, store.ListPeersParams{}); err != nil || len(list) != 2 {
		t.Fatalf("ListPeers: %d, err=%v", len(list), err)
	}
	if active, err := tq.ListActivePeersByID(ctx); err != nil || len(active) != 2 {
		t.Fatalf("ListActivePeersByID: %d, err=%v", len(active), err)
	}
	if ips, err := tq.ListActiveTunnelIPs(ctx); err != nil || len(ips) != 2 {
		t.Fatalf("ListActiveTunnelIPs: %v, err=%v", ips, err)
	}
	if n, err := tq.CountActivePeerByPublicKey(ctx, testkit.Key(10)); err != nil || n != 1 {
		t.Fatalf("CountActivePeerByPublicKey: %d, err=%v", n, err)
	}
	if n, err := tq.CountActivePeerByOwnerAndName(ctx, store.CountActivePeerByOwnerAndNameParams{OwnerUserID: &owner, Name: "laptop"}); err != nil || n != 1 {
		t.Fatalf("CountActivePeerByOwnerAndName: %d, err=%v", n, err)
	}
	if n, err := tq.CountActivePeerByOwnerAndNameExcluding(ctx, store.CountActivePeerByOwnerAndNameExcludingParams{OwnerUserID: &owner, Name: "laptop", ID: peer1PG}); err != nil || n != 0 {
		t.Fatalf("CountActivePeerByOwnerAndNameExcluding: %d, err=%v", n, err)
	}
	if n, err := tq.CountActivePeerByTunnelIP(ctx, netip.MustParseAddr("100.96.0.10")); err != nil || n != 1 {
		t.Fatalf("CountActivePeerByTunnelIP: %d, err=%v", n, err)
	}
	if np, err := tq.GetActiveNodePeer(ctx, targetPG); err != nil || np.ID != nodePeerPG {
		t.Fatalf("GetActiveNodePeer: %+v, err=%v", np, err)
	}
	if ip, err := tq.GetLatestNodePeerTunnelIP(ctx, targetPG); err != nil || ip != "100.96.0.11" {
		t.Fatalf("GetLatestNodePeerTunnelIP: %q, err=%v", ip, err)
	}
	if devs, err := tq.ListActiveDevicePeersOfOwner(ctx, &owner); err != nil || len(devs) != 1 {
		t.Fatalf("ListActiveDevicePeersOfOwner: %d, err=%v", len(devs), err)
	}

	if err := tq.UpdatePeerManagement(ctx, store.UpdatePeerManagementParams{ID: peer1PG, Management: "CLIENT"}); err != nil {
		t.Fatalf("UpdatePeerManagement: %v", err)
	}
	newOwner := "user-2"
	if err := tq.UpdatePeerOwner(ctx, store.UpdatePeerOwnerParams{ID: peer1PG, OwnerUserID: &newOwner}); err != nil {
		t.Fatalf("UpdatePeerOwner: %v", err)
	}
	if err := tq.UpdatePeerConfigRoutedCidrs(ctx, store.UpdatePeerConfigRoutedCidrsParams{ID: peer1PG, ConfigRoutedCidrs: &routed}); err != nil {
		t.Fatalf("UpdatePeerConfigRoutedCidrs: %v", err)
	}
	revBy, reason := "admin", "REVOKED"
	if err := tq.RevokePeer(ctx, store.RevokePeerParams{
		ID:           peer1PG,
		RevokedAt:    ts,
		RevokedBy:    &revBy,
		RevokeReason: &reason,
	}); err != nil {
		t.Fatalf("RevokePeer: %v", err)
	}
	if err := tq.MarkNodeDeleted(ctx, store.MarkNodeDeletedParams{TargetID: targetPG, DeletedAt: ts}); err != nil {
		t.Fatalf("MarkNodeDeleted: %v", err)
	}
	if n, err := tq.DeletePrivateEdge(ctx, "qits-gateway"); err != nil || n != 1 {
		t.Fatalf("DeletePrivateEdge: %d, err=%v", n, err)
	}

	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit: %v", err)
	}

	// Verify canceled context propagates errors on all list queries.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := q.ListPeers(cctx, store.ListPeersParams{}); err == nil {
		t.Fatal("expected ListPeers error on canceled ctx")
	}
	if _, err := q.ListActivePeersByID(cctx); err == nil {
		t.Fatal("expected ListActivePeersByID error on canceled ctx")
	}
	if _, err := q.ListActiveTunnelIPs(cctx); err == nil {
		t.Fatal("expected ListActiveTunnelIPs error on canceled ctx")
	}
	if _, err := q.ListActiveDevicePeersOfOwner(cctx, &owner); err == nil {
		t.Fatal("expected ListActiveDevicePeersOfOwner error on canceled ctx")
	}
	if _, err := q.ListNodes(cctx); err == nil {
		t.Fatal("expected ListNodes error on canceled ctx")
	}
}
