package domain

import (
	"time"

	"qits.wohlben.eu/qits-eventstream-golib"
	"qits.wohlben.eu/qits-integrations-golib/ids"
)

// Event names published by qits-network-access.
const (
	EventPeerRegistered = "PeerRegistered"
	EventPeerRevoked    = "PeerRevoked"
)

// eventKeep is how long qits-events keeps each event published here. The publisher decides: the
// events consumers rebuild their state from are for good, and every other one is kept at least
// 8 days, as waits read 7 days back (qits-5391).
var eventKeep = map[string]eventstream.Keep{
	EventPeerRegistered: eventstream.KeepDays(30),
	EventPeerRevoked:    eventstream.KeepDays(30),
}

// PeerRegisteredPayload is the wire payload of PeerRegistered.
// Note: field is peerName (never name) matching the platform contract.
type PeerRegisteredPayload struct {
	PeerID      string  `json:"peerId"`
	Kind        string  `json:"kind"`
	PeerName    string  `json:"peerName"`
	PublicKey   string  `json:"publicKey"`
	TunnelIP    string  `json:"tunnelIp"`
	OwnerUserID *string `json:"ownerUserId,omitempty"`
	TargetID    *string `json:"targetId,omitempty"`
	OwnerName   *string `json:"ownerName,omitempty"`
	TargetName  *string `json:"targetName,omitempty"`
}

// PeerRevokedPayload is the wire payload of PeerRevoked.
type PeerRevokedPayload struct {
	PeerID    string `json:"peerId"`
	Kind      string `json:"kind"`
	PeerName  string `json:"peerName"`
	PublicKey string `json:"publicKey"`
	TunnelIP  string `json:"tunnelIp"`
	Reason    string `json:"reason"`
}

func newPeerRegisteredEvent(peer Peer, ownerName, targetName *string) eventstream.Event {
	var ownerID, targetID, ownerLabel, targetLabel *string
	if peer.Kind == PeerKindDevice {
		ownerID = peer.OwnerUserID
		ownerLabel = ownerName
	} else if peer.Kind == PeerKindNode {
		targetID = peer.TargetID
		targetLabel = targetName
	}
	return eventstream.Event{
		ID:         ids.New().String(),
		Name:       EventPeerRegistered,
		OccurredAt: peer.CreatedAt.UTC().Truncate(time.Microsecond),
		Payload: PeerRegisteredPayload{
			PeerID:      peer.ID,
			Kind:        string(peer.Kind),
			PeerName:    peer.Name,
			PublicKey:   peer.PublicKey,
			TunnelIP:    peer.TunnelIP,
			OwnerUserID: ownerID,
			TargetID:    targetID,
			OwnerName:   ownerLabel,
			TargetName:  targetLabel,
		},
	}
}

func newPeerRevokedEvent(peer Peer) eventstream.Event {
	reason := ""
	if peer.RevokeReason != nil {
		reason = string(*peer.RevokeReason)
	}
	occurredAt := time.Now().UTC().Truncate(time.Microsecond)
	if peer.RevokedAt != nil {
		occurredAt = peer.RevokedAt.UTC().Truncate(time.Microsecond)
	}
	return eventstream.Event{
		ID:         ids.New().String(),
		Name:       EventPeerRevoked,
		OccurredAt: occurredAt,
		Payload: PeerRevokedPayload{
			PeerID:    peer.ID,
			Kind:      string(peer.Kind),
			PeerName:  peer.Name,
			PublicKey: peer.PublicKey,
			TunnelIP:  peer.TunnelIP,
			Reason:    reason,
		},
	}
}
