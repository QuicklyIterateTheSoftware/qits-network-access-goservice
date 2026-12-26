package domain

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"qits.wohlben.eu/qits-eventstream-golib"
	"qits.wohlben.eu/qits-integrations-golib/db"
	"qits.wohlben.eu/qits-integrations-golib/ids"
	"qits.wohlben.eu/qits-network-access-goservice/internal/store"
)

const (
	// GatewayApplication wins over every other edge report (qits-3259).
	GatewayApplication = "qits-gateway"

	allocationAttempts = 5

	errExhausted     = "the tunnel address pool is exhausted"
	errDuplicateKey  = "an active peer already holds this publicKey"
	errDuplicateName = "you already have an active peer of this name"

	idxPublicKey = "na_peer_active_public_key"
	idxOwnerName = "na_peer_active_owner_name"
	idxTunnelIP  = "na_peer_active_tunnel_ip"
	idxNode      = "na_peer_active_node"
)

// EventPublisher publishes domain events (implemented by *eventstream.Bus).
type EventPublisher interface {
	Publish(ctx context.Context, e eventstream.Event) (string, error)
}

// PeerRegistry manages peers, nodes, address allocation, and private-edge lookups.
type PeerRegistry struct {
	Pool      *db.Pool
	Network   TunnelNetwork
	Bus       EventPublisher
	UserNames UserNames
	Changes   *PeerChanges
	Log       *slog.Logger
	Now       func() time.Time
}

func (r *PeerRegistry) now() time.Time {
	if r.Now != nil {
		return r.Now().UTC().Truncate(time.Microsecond)
	}
	return time.Now().UTC().Truncate(time.Microsecond)
}

func (r *PeerRegistry) log() *slog.Logger {
	if r.Log != nil {
		return r.Log
	}
	return slog.Default()
}

func (r *PeerRegistry) publish(ctx context.Context, e eventstream.Event) {
	if r.Bus == nil {
		return
	}
	keep, ok := eventKeep[e.Name]
	if !ok {
		r.log().Error("network-access event not published: no Keep declared for it", "event", e.Name)
		return
	}
	e.Keep = keep
	if _, err := r.Bus.Publish(ctx, e); err != nil {
		r.log().Error("failed to publish network-access event", "event", e.Name, "error", err)
	}
}

func (r *PeerRegistry) signalChanges() {
	if r.Changes != nil {
		r.Changes.Signal()
	}
}

// --- reads ---

func (r *PeerRegistry) List(ctx context.Context, kind *PeerKind, management *PeerManagement, status *PeerStatus, owner *string) ([]Peer, error) {
	var pKind, pMgmt, pStatus *string
	if kind != nil {
		s := string(*kind)
		pKind = &s
	}
	if management != nil {
		s := string(*management)
		pMgmt = &s
	}
	if status != nil {
		s := string(*status)
		pStatus = &s
	}
	rows, err := store.New(r.Pool).ListPeers(ctx, store.ListPeersParams{
		Kind:        pKind,
		Management:  pMgmt,
		Status:      pStatus,
		OwnerUserID: owner,
	})
	if err != nil {
		return nil, err
	}
	out := make([]Peer, len(rows))
	for i, row := range rows {
		out[i] = peerFromListRow(row)
	}
	return out, nil
}

func (r *PeerRegistry) Get(ctx context.Context, id string) (Peer, error) {
	uid, err := pgUUID(id)
	if err != nil {
		return Peer{}, NotFound("no peer " + id)
	}
	row, err := store.New(r.Pool).GetPeer(ctx, uid)
	if errors.Is(err, pgx.ErrNoRows) {
		return Peer{}, NotFound("no peer " + id)
	}
	if err != nil {
		return Peer{}, err
	}
	return peerFromGetRow(row), nil
}

func (r *PeerRegistry) Nodes(ctx context.Context) ([]Node, error) {
	rows, err := store.New(r.Pool).ListNodes(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Node, len(rows))
	for i, row := range rows {
		out[i] = nodeFromStore(row)
	}
	return out, nil
}

func (r *PeerRegistry) Node(ctx context.Context, targetID string) (Node, error) {
	uid, err := pgUUID(targetID)
	if err != nil {
		return Node{}, NotFound("no node " + targetID)
	}
	row, err := store.New(r.Pool).GetNode(ctx, uid)
	if errors.Is(err, pgx.ErrNoRows) {
		return Node{}, NotFound("no node " + targetID)
	}
	if err != nil {
		return Node{}, err
	}
	return nodeFromStore(row), nil
}

func (r *PeerRegistry) ActivePeerOf(ctx context.Context, targetID string) (*Peer, error) {
	uid, err := pgUUID(targetID)
	if err != nil {
		return nil, nil
	}
	row, err := store.New(r.Pool).GetActiveNodePeer(ctx, uid)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	p := peerFromActiveNodeRow(row)
	return &p, nil
}

// PrivateEdge returns the qits-gateway row when present, else the most recent edge report.
func (r *PeerRegistry) PrivateEdge(ctx context.Context) (*PrivateEdge, error) {
	q := store.New(r.Pool)
	gw, err := q.GetPrivateEdge(ctx, GatewayApplication)
	if err == nil {
		e := edgeFromStore(gw)
		return &e, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	latest, err := q.GetLatestPrivateEdge(ctx)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	e := edgeFromStore(latest)
	return &e, nil
}

// ActiveSet returns all ACTIVE peers sorted by id with their SHA-256 (16-byte hex) revision.
func (r *PeerRegistry) ActiveSet(ctx context.Context) (ActiveSet, error) {
	rows, err := store.New(r.Pool).ListActivePeersByID(ctx)
	if err != nil {
		return ActiveSet{}, err
	}
	peers := make([]Peer, len(rows))
	h := sha256.New()
	for i, row := range rows {
		p := peerFromActiveIDRow(row)
		peers[i] = p
		fmt.Fprintf(h, "%s|%s|%s|%s|%s\n", p.ID, p.Kind, p.Name, p.PublicKey, p.TunnelIP)
	}
	sum := h.Sum(nil)
	return ActiveSet{
		Revision: hex.EncodeToString(sum[:16]),
		Peers:    peers,
	}, nil
}

// ServedConfig records the routed CIDRs last served to peerID.
func (r *PeerRegistry) ServedConfig(ctx context.Context, peerID string, edge PrivateEdge) error {
	uid, err := pgUUID(peerID)
	if err != nil {
		return nil
	}
	return store.New(r.Pool).UpdatePeerConfigRoutedCidrs(ctx, store.UpdatePeerConfigRoutedCidrsParams{
		ID:                uid,
		ConfigRoutedCidrs: edge.RoutedCIDRs,
	})
}

// --- writes ---

// RegisterDevice registers a DEVICE peer at the lowest free tunnel address, retrying
// address-index races up to allocationAttempts times.
func (r *PeerRegistry) RegisterDevice(ctx context.Context, name, publicKey string, management PeerManagement, owner, caller string, enrolled bool) (Peer, error) {
	validName, err := ValidateName(name)
	if err != nil {
		return Peer{}, err
	}
	validKey, err := ValidatePublicKey(publicKey)
	if err != nil {
		return Peer{}, err
	}
	if management == ManagementPlatform {
		return Peer{}, BadRequest("a device is managed by CLIENT or MANUAL, never PLATFORM")
	}
	var ownerName *string
	if r.UserNames != nil {
		ownerName = r.UserNames.Of(owner)
	}
	for attempt := 1; ; attempt++ {
		peer, err := r.insertDevice(ctx, validName, validKey, management, owner, caller, enrolled)
		if err == nil {
			r.publish(ctx, newPeerRegisteredEvent(peer, ownerName, nil))
			r.signalChanges()
			verb := "registered"
			if enrolled {
				verb = "enrolled"
			}
			r.log().Info("device peer "+verb, "caller", caller, "peerId", peer.ID, "tunnelIp", peer.TunnelIP)
			return peer, nil
		}
		constraint := violatedConstraint(err)
		if constraint == idxPublicKey {
			return Peer{}, Conflict(errDuplicateKey)
		}
		if constraint == idxOwnerName {
			return Peer{}, Conflict(errDuplicateName)
		}
		if constraint != idxTunnelIP || attempt >= allocationAttempts {
			return Peer{}, err
		}
		r.log().Debug("tunnel address race; retrying", "attempt", attempt)
	}
}

func (r *PeerRegistry) insertDevice(ctx context.Context, name, publicKey string, management PeerManagement, owner, caller string, enrolled bool) (Peer, error) {
	tx, err := r.Pool.Begin(ctx)
	if err != nil {
		return Peer{}, err
	}
	defer tx.Rollback(ctx)
	q := store.New(tx)

	if n, err := q.CountActivePeerByPublicKey(ctx, publicKey); err != nil {
		return Peer{}, err
	} else if n > 0 {
		return Peer{}, Conflict(errDuplicateKey)
	}
	if n, err := q.CountActivePeerByOwnerAndName(ctx, store.CountActivePeerByOwnerAndNameParams{
		OwnerUserID: &owner,
		Name:        name,
	}); err != nil {
		return Peer{}, err
	} else if n > 0 {
		return Peer{}, Conflict(errDuplicateName)
	}

	ip, err := r.nextAddress(ctx, q)
	if err != nil {
		return Peer{}, err
	}
	now := r.now()
	id := ids.New().String()
	uid, _ := pgUUID(id)
	ownerCopy := owner
	peer := Peer{
		ID:          id,
		Kind:        PeerKindDevice,
		Management:  management,
		Name:        name,
		PublicKey:   publicKey,
		TunnelIP:    ip,
		OwnerUserID: &ownerCopy,
		Status:      StatusActive,
		CreatedAt:   now,
		CreatedBy:   caller,
		Enrolled:    enrolled,
	}
	err = q.InsertPeer(ctx, store.InsertPeerParams{
		ID:          uid,
		Kind:        string(peer.Kind),
		Management:  string(peer.Management),
		Name:        peer.Name,
		PublicKey:   peer.PublicKey,
		Column6:     netip.MustParseAddr(peer.TunnelIP),
		OwnerUserID: peer.OwnerUserID,
		Status:      string(peer.Status),
		CreatedAt:   pgTime(peer.CreatedAt),
		CreatedBy:   peer.CreatedBy,
		Enrolled:    peer.Enrolled,
	})
	if err != nil {
		return Peer{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Peer{}, err
	}
	return peer, nil
}

// Claim marks caller's ACTIVE MANUAL device as CLIENT (idempotent on CLIENT).
func (r *PeerRegistry) Claim(ctx context.Context, id, caller string) (Peer, error) {
	tx, err := r.Pool.Begin(ctx)
	if err != nil {
		return Peer{}, err
	}
	defer tx.Rollback(ctx)
	q := store.New(tx)

	uid, err := pgUUID(id)
	if err != nil {
		return Peer{}, NotFound("no peer " + id)
	}
	row, err := q.GetPeer(ctx, uid)
	if errors.Is(err, pgx.ErrNoRows) {
		return Peer{}, NotFound("no peer " + id)
	}
	if err != nil {
		return Peer{}, err
	}
	peer := peerFromGetRow(row)
	if peer.Kind != PeerKindDevice {
		return Peer{}, Conflict("only a device can be a CLIENT (qits client) connection")
	}
	if peer.OwnerUserID == nil || *peer.OwnerUserID != caller {
		return Peer{}, Forbidden("only the device's owner may claim it")
	}
	if peer.Status != StatusActive {
		return Peer{}, Conflict("the peer is revoked")
	}
	if peer.Management != ManagementClient {
		if err := q.UpdatePeerManagement(ctx, store.UpdatePeerManagementParams{
			ID:         uid,
			Management: string(ManagementClient),
		}); err != nil {
			return Peer{}, err
		}
		peer.Management = ManagementClient
		if err := tx.Commit(ctx); err != nil {
			return Peer{}, err
		}
		r.log().Info("claimed device peer as CLIENT (qits client) connection", "caller", caller, "peerId", peer.ID)
	}
	return peer, nil
}

// HandOver hands an ACTIVE enrolled device to a new owner (qits-4229).
func (r *PeerRegistry) HandOver(ctx context.Context, id, owner, caller string) (Peer, error) {
	validOwner, err := ValidateOwner(owner)
	if err != nil {
		return Peer{}, err
	}
	tx, err := r.Pool.Begin(ctx)
	if err != nil {
		return Peer{}, err
	}
	defer tx.Rollback(ctx)
	q := store.New(tx)

	uid, err := pgUUID(id)
	if err != nil {
		return Peer{}, &Error{Kind: KindConflict, Code: CodeNotEnrolled, Message: "only an active device qits-onboarding enrolled can be handed over"}
	}
	row, err := q.GetPeer(ctx, uid)
	if errors.Is(err, pgx.ErrNoRows) {
		return Peer{}, &Error{Kind: KindConflict, Code: CodeNotEnrolled, Message: "only an active device qits-onboarding enrolled can be handed over"}
	}
	if err != nil {
		return Peer{}, err
	}
	peer := peerFromGetRow(row)
	if peer.Kind != PeerKindDevice || peer.Status != StatusActive || !peer.Enrolled {
		return Peer{}, &Error{Kind: KindConflict, Code: CodeNotEnrolled, Message: "only an active device qits-onboarding enrolled can be handed over"}
	}
	if peer.OwnerUserID != nil && *peer.OwnerUserID == validOwner {
		return peer, nil
	}
	n, err := q.CountActivePeerByOwnerAndNameExcluding(ctx, store.CountActivePeerByOwnerAndNameExcludingParams{
		OwnerUserID: &validOwner,
		Name:        peer.Name,
		ID:          uid,
	})
	if err != nil {
		return Peer{}, err
	}
	if n > 0 {
		return Peer{}, &Error{Kind: KindConflict, Code: CodeTaken, Message: "the new owner already has an active peer of this name"}
	}
	var previous string
	if peer.OwnerUserID != nil {
		previous = *peer.OwnerUserID
	}
	if err := q.UpdatePeerOwner(ctx, store.UpdatePeerOwnerParams{
		ID:          uid,
		OwnerUserID: &validOwner,
	}); err != nil {
		if violatedConstraint(err) == idxOwnerName {
			return Peer{}, &Error{Kind: KindConflict, Code: CodeTaken, Message: "the new owner already has an active peer of this name"}
		}
		return Peer{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Peer{}, err
	}
	ownerCopy := validOwner
	peer.OwnerUserID = &ownerCopy
	r.log().Info("handed over enrolled device peer", "caller", caller, "peerId", peer.ID, "from", previous, "to", validOwner)
	return peer, nil
}

// Revoke revokes a peer (idempotent on already-REVOKED peers).
func (r *PeerRegistry) Revoke(ctx context.Context, id, caller string, reason RevokeReason) (Peer, error) {
	tx, err := r.Pool.Begin(ctx)
	if err != nil {
		return Peer{}, err
	}
	defer tx.Rollback(ctx)
	q := store.New(tx)

	uid, err := pgUUID(id)
	if err != nil {
		return Peer{}, NotFound("no peer " + id)
	}
	row, err := q.GetPeer(ctx, uid)
	if errors.Is(err, pgx.ErrNoRows) {
		return Peer{}, NotFound("no peer " + id)
	}
	if err != nil {
		return Peer{}, err
	}
	peer := peerFromGetRow(row)
	if peer.Status == StatusRevoked {
		return peer, nil
	}
	now := r.now()
	reasonStr := string(reason)
	if err := q.RevokePeer(ctx, store.RevokePeerParams{
		ID:           uid,
		RevokedAt:    pgTime(now),
		RevokedBy:    &caller,
		RevokeReason: &reasonStr,
	}); err != nil {
		return Peer{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Peer{}, err
	}
	peer.Status = StatusRevoked
	peer.RevokedAt = &now
	callerCopy := caller
	peer.RevokedBy = &callerCopy
	reasonCopy := reason
	peer.RevokeReason = &reasonCopy
	r.publish(ctx, newPeerRevokedEvent(peer))
	r.signalChanges()
	r.log().Info("revoked peer", "caller", caller, "peerId", peer.ID, "reason", reason)
	return peer, nil
}

// JoinNode upserts the node and registers or reuses its ACTIVE NODE peer.
func (r *PeerRegistry) JoinNode(ctx context.Context, targetID, name, publicKey, caller string) (Peer, error) {
	validName, err := ValidateName(name)
	if err != nil {
		return Peer{}, err
	}
	validKey, err := ValidatePublicKey(publicKey)
	if err != nil {
		return Peer{}, err
	}
	for attempt := 1; ; attempt++ {
		peer, replaced, changed, err := r.insertNode(ctx, targetID, validName, validKey, caller)
		if err == nil {
			if replaced != nil {
				r.publish(ctx, newPeerRevokedEvent(*replaced))
			}
			if changed {
				targetName := validName
				r.publish(ctx, newPeerRegisteredEvent(peer, nil, &targetName))
				r.signalChanges()
			}
			r.log().Info("joined node", "caller", caller, "targetId", targetID, "peerId", peer.ID, "tunnelIp", peer.TunnelIP)
			return peer, nil
		}
		constraint := violatedConstraint(err)
		if constraint == idxPublicKey {
			return Peer{}, Conflict(errDuplicateKey)
		}
		race := constraint == idxTunnelIP || constraint == idxNode
		if !race || attempt >= allocationAttempts {
			return Peer{}, err
		}
		r.log().Debug("node join race; retrying", "constraint", constraint, "attempt", attempt)
	}
}

func (r *PeerRegistry) insertNode(ctx context.Context, targetID, name, publicKey, caller string) (Peer, *Peer, bool, error) {
	tx, err := r.Pool.Begin(ctx)
	if err != nil {
		return Peer{}, nil, false, err
	}
	defer tx.Rollback(ctx)
	q := store.New(tx)

	tuid, err := pgUUID(targetID)
	if err != nil {
		return Peer{}, nil, false, BadRequest("invalid targetId")
	}
	now := r.now()
	if err := q.UpsertNode(ctx, store.UpsertNodeParams{
		TargetID:     tuid,
		Name:         name,
		CreatedAt:    pgTime(now),
		LastJoinedAt: pgTime(now),
	}); err != nil {
		return Peer{}, nil, false, err
	}

	var active *Peer
	if activeRow, err := q.GetActiveNodePeer(ctx, tuid); err == nil {
		p := peerFromActiveNodeRow(activeRow)
		active = &p
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return Peer{}, nil, false, err
	}

	if active != nil && active.PublicKey == publicKey {
		if err := tx.Commit(ctx); err != nil {
			return Peer{}, nil, false, err
		}
		return *active, nil, false, nil
	}

	if n, err := q.CountActivePeerByPublicKey(ctx, publicKey); err != nil {
		return Peer{}, nil, false, err
	} else if n > 0 {
		return Peer{}, nil, false, Conflict(errDuplicateKey)
	}

	var kept string
	var replaced *Peer
	if active != nil {
		kept = active.TunnelIP
		old := *active
		reasonStr := string(ReasonReplaced)
		oldUID, _ := pgUUID(old.ID)
		if err := q.RevokePeer(ctx, store.RevokePeerParams{
			ID:           oldUID,
			RevokedAt:    pgTime(now),
			RevokedBy:    &caller,
			RevokeReason: &reasonStr,
		}); err != nil {
			return Peer{}, nil, false, err
		}
		old.Status = StatusRevoked
		old.RevokedAt = &now
		callerCopy := caller
		old.RevokedBy = &callerCopy
		reasonCopy := ReasonReplaced
		old.RevokeReason = &reasonCopy
		replaced = &old
		r.log().Info("replaced node peer", "caller", caller, "targetId", targetID, "oldPeerId", old.ID)
	} else {
		if prevIP, err := q.GetLatestNodePeerTunnelIP(ctx, tuid); err == nil {
			kept = prevIP
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return Peer{}, nil, false, err
		}
	}

	ip := ""
	if kept != "" && r.keepable(ctx, q, kept) {
		ip = kept
	} else {
		ip, err = r.nextAddress(ctx, q)
		if err != nil {
			return Peer{}, nil, false, err
		}
	}

	id := ids.New().String()
	uid, _ := pgUUID(id)
	targetCopy := targetID
	peer := Peer{
		ID:         id,
		Kind:       PeerKindNode,
		Management: ManagementPlatform,
		Name:       name,
		PublicKey:  publicKey,
		TunnelIP:   ip,
		TargetID:   &targetCopy,
		Status:     StatusActive,
		CreatedAt:  now,
		CreatedBy:  caller,
	}
	if err := q.InsertPeer(ctx, store.InsertPeerParams{
		ID:         uid,
		Kind:       string(peer.Kind),
		Management: string(peer.Management),
		Name:       peer.Name,
		PublicKey:  peer.PublicKey,
		Column6:    netip.MustParseAddr(peer.TunnelIP),
		TargetID:   tuid,
		Status:     string(peer.Status),
		CreatedAt:  pgTime(peer.CreatedAt),
		CreatedBy:  peer.CreatedBy,
		Enrolled:   false,
	}); err != nil {
		return Peer{}, nil, false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Peer{}, nil, false, err
	}
	return peer, replaced, true, nil
}

// RevokeDevicesOf revokes every ACTIVE DEVICE peer of owner (UserDeleted).
func (r *PeerRegistry) RevokeDevicesOf(ctx context.Context, owner, by string) (int, error) {
	rows, err := store.New(r.Pool).ListActiveDevicePeersOfOwner(ctx, &owner)
	if err != nil {
		return 0, err
	}
	revoked := 0
	for _, row := range rows {
		p := peerFromOwnerDeviceRow(row)
		if _, err := r.Revoke(ctx, p.ID, by, ReasonUserDeleted); err != nil {
			return revoked, err
		}
		revoked++
	}
	return revoked, nil
}

// NodeDeleted marks a joined node deleted and revokes its ACTIVE NODE peer (TargetDeleted).
func (r *PeerRegistry) NodeDeleted(ctx context.Context, targetID, by string) (bool, error) {
	tuid, err := pgUUID(targetID)
	if err != nil {
		return false, nil
	}
	q := store.New(r.Pool)
	if _, err := q.GetNode(ctx, tuid); errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	if err := q.MarkNodeDeleted(ctx, store.MarkNodeDeletedParams{
		TargetID:  tuid,
		DeletedAt: pgTime(r.now()),
	}); err != nil {
		return false, err
	}
	active, err := r.ActivePeerOf(ctx, targetID)
	if err != nil {
		return false, err
	}
	if active != nil {
		if _, err := r.Revoke(ctx, active.ID, by, ReasonNodeDeleted); err != nil {
			return false, err
		}
	}
	return true, nil
}

func (r *PeerRegistry) nextAddress(ctx context.Context, q *store.Queries) (string, error) {
	ips, err := q.ListActiveTunnelIPs(ctx)
	if err != nil {
		return "", err
	}
	taken := make(map[string]struct{}, len(ips))
	for _, ip := range ips {
		taken[ip] = struct{}{}
	}
	addr, ok := r.Network.LowestFree(taken)
	if !ok {
		return "", Conflict(errExhausted)
	}
	return addr, nil
}

func (r *PeerRegistry) keepable(ctx context.Context, q *store.Queries, address string) bool {
	if !r.Network.Contains(address) {
		return false
	}
	addr, err := netip.ParseAddr(address)
	if err != nil {
		return false
	}
	n, err := q.CountActivePeerByTunnelIP(ctx, addr)
	return err == nil && n == 0
}

func violatedConstraint(err error) string {
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23505" {
		return ""
	}
	if pgErr.ConstraintName != "" {
		return pgErr.ConstraintName
	}
	msg := pgErr.Message
	for _, idx := range []string{idxTunnelIP, idxPublicKey, idxOwnerName, idxNode} {
		if strings.Contains(msg, idx) {
			return idx
		}
	}
	return ""
}
