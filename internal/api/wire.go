// Package api implements qits-network-access's HTTP REST surface, wire DTOs,
// role checks, and OpenAPI/health routing.
package api

import (
	"time"

	"qits.wohlben.eu/qits-network-access-goservice/internal/domain"
)

type CreatePeerRequest struct {
	Name       string  `json:"name"`
	PublicKey  string  `json:"publicKey"`
	Management *string `json:"management,omitempty"`
}

type JoinNodeRequest struct {
	Name      string `json:"name"`
	PublicKey string `json:"publicKey"`
}

type PeerDto struct {
	ID            string  `json:"id"`
	Kind          string  `json:"kind"`
	Management    string  `json:"management"`
	Name          string  `json:"name"`
	PublicKey     string  `json:"publicKey"`
	TunnelIP      string  `json:"tunnelIp"`
	OwnerUserID   *string `json:"ownerUserId"`
	TargetID      *string `json:"targetId"`
	Status        string  `json:"status"`
	CreatedAt     string  `json:"createdAt"`
	CreatedBy     string  `json:"createdBy"`
	RevokedAt     *string `json:"revokedAt"`
	RevokedBy     *string `json:"revokedBy"`
	RevokeReason  *string `json:"revokeReason"`
	ConfigCurrent bool    `json:"configCurrent"`
}

// PeerListsDto is every peer, by who keeps its config current. Peers has the
// same ones in one list: the platform's, the clients', then the manual ones.
type PeerListsDto struct {
	Platform []PeerDto    `json:"platform"`
	CLI      []PeerDto    `json:"cli"`
	Manual   []PeerDto    `json:"manual"`
	Peers    []PeerRowDto `json:"peers"`
}

// PeerRowDto is a peer that says in words whether its config is current, and
// who acts when it is not. Config is null for a peer that is not active.
type PeerRowDto struct {
	PeerDto
	Config *string `json:"config"`
}

type NodeDto struct {
	TargetID     string   `json:"targetId"`
	Name         string   `json:"name"`
	CreatedAt    string   `json:"createdAt"`
	LastJoinedAt *string  `json:"lastJoinedAt"`
	DeletedAt    *string  `json:"deletedAt"`
	Peer         *PeerDto `json:"peer"`
}

type EdgeDto struct {
	PublicKey     string   `json:"publicKey"`
	PublicAddress string   `json:"publicAddress"`
	ListenPort    int32    `json:"listenPort"`
	DNSAddress    string   `json:"dnsAddress"`
	TunnelCIDR    string   `json:"tunnelCidr"`
	MTU           int32    `json:"mtu"`
	Domain        string   `json:"domain"`
	RoutedCIDRs   []string `json:"routedCidrs,omitempty"`
}

type TunnelDto struct {
	PeerID   string  `json:"peerId"`
	TunnelIP string  `json:"tunnelIp"`
	Edge     EdgeDto `json:"edge"`
}

type PrivateEdgeDto struct {
	Application   string   `json:"application"`
	PublicKey     string   `json:"publicKey"`
	PublicAddress string   `json:"publicAddress"`
	ListenPort    int32    `json:"listenPort"`
	TunnelAddress string   `json:"tunnelAddress"`
	TunnelCIDR    string   `json:"tunnelCidr"`
	DNSAddress    string   `json:"dnsAddress"`
	MTU           int32    `json:"mtu"`
	Domain        string   `json:"domain"`
	AnnouncedAt   string   `json:"announcedAt"`
	RoutedCIDRs   []string `json:"routedCidrs,omitempty"`
}

type PrivateEdgeReport struct {
	PublicKey     string     `json:"publicKey"`
	PublicAddress string     `json:"publicAddress"`
	ListenPort    *int32     `json:"listenPort"`
	TunnelAddress string     `json:"tunnelAddress"`
	TunnelCIDR    string     `json:"tunnelCidr"`
	DNSAddress    string     `json:"dnsAddress"`
	MTU           *int32     `json:"mtu"`
	Domain        string     `json:"domain"`
	RoutedCIDRs   []string   `json:"routedCidrs"`
	ReportedAt    *time.Time `json:"reportedAt"`
}

type CompanionDto struct {
	Image      string `json:"image"`
	Version    string `json:"version"`
	Entrypoint string `json:"entrypoint"`
	User       string `json:"user"`
}

type EdgePeerDto struct {
	PeerID    string `json:"peerId"`
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	PublicKey string `json:"publicKey"`
	TunnelIP  string `json:"tunnelIp"`
}

type EdgePeersDto struct {
	Revision string        `json:"revision"`
	Peers    []EdgePeerDto `json:"peers"`
}

type EnrollRequest struct {
	OwnerUserID string  `json:"ownerUserId"`
	Name        string  `json:"name"`
	PublicKey   string  `json:"publicKey"`
	Management  *string `json:"management,omitempty"`
}

type HandOverRequest struct {
	OwnerUserID string `json:"ownerUserId"`
}

type ErrorBody struct {
	Message string `json:"message"`
	Error   string `json:"error,omitempty"`
}

func formatInstant(t time.Time) string {
	return t.UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano)
}

func formatInstantPtr(t *time.Time) *string {
	if t == nil {
		return nil
	}
	s := formatInstant(*t)
	return &s
}

func peerDtoOf(p domain.Peer, edge *domain.PrivateEdge) PeerDto {
	var reason *string
	if p.RevokeReason != nil {
		s := string(*p.RevokeReason)
		reason = &s
	}
	return PeerDto{
		ID:            p.ID,
		Kind:          string(p.Kind),
		Management:    string(p.Management),
		Name:          p.Name,
		PublicKey:     p.PublicKey,
		TunnelIP:      p.TunnelIP,
		OwnerUserID:   p.OwnerUserID,
		TargetID:      p.TargetID,
		Status:        string(p.Status),
		CreatedAt:     formatInstant(p.CreatedAt),
		CreatedBy:     p.CreatedBy,
		RevokedAt:     formatInstantPtr(p.RevokedAt),
		RevokedBy:     p.RevokedBy,
		RevokeReason:  reason,
		ConfigCurrent: domain.ConfigCurrent(p.ConfigRoutedCIDRs, edge),
	}
}

func peerListsOf(peers []domain.Peer, edge *domain.PrivateEdge) PeerListsDto {
	lists := PeerListsDto{Platform: []PeerDto{}, CLI: []PeerDto{}, Manual: []PeerDto{}, Peers: []PeerRowDto{}}
	for _, kind := range []struct {
		management domain.PeerManagement
		list       *[]PeerDto
		stale      string
	}{
		{domain.ManagementPlatform, &lists.Platform, "not current: its runner updates it"},
		{domain.ManagementClient, &lists.CLI, "not current: the qits client on that machine updates it (the CLI at its next up or status)"},
		{domain.ManagementManual, &lists.Manual, "not current: download it again"},
	} {
		for _, p := range peers {
			if p.Management != kind.management {
				continue
			}
			dto := peerDtoOf(p, edge)
			row := PeerRowDto{PeerDto: dto}
			if p.Status == domain.StatusActive {
				config := "current"
				if !dto.ConfigCurrent {
					config = kind.stale
				}
				row.Config = &config
			}
			*kind.list = append(*kind.list, dto)
			lists.Peers = append(lists.Peers, row)
		}
	}
	return lists
}

func nodeDtoOf(n domain.Node, peer *domain.Peer, edge *domain.PrivateEdge) NodeDto {
	var peerDto *PeerDto
	if peer != nil {
		d := peerDtoOf(*peer, edge)
		peerDto = &d
	}
	return NodeDto{
		TargetID:     n.TargetID,
		Name:         n.Name,
		CreatedAt:    formatInstant(n.CreatedAt),
		LastJoinedAt: formatInstantPtr(n.LastJoinedAt),
		DeletedAt:    formatInstantPtr(n.DeletedAt),
		Peer:         peerDto,
	}
}

func edgeDtoOf(e domain.PrivateEdge) EdgeDto {
	return EdgeDto{
		PublicKey:     e.PublicKey,
		PublicAddress: e.PublicAddress,
		ListenPort:    e.ListenPort,
		DNSAddress:    e.DNSAddress,
		TunnelCIDR:    e.TunnelCIDR,
		MTU:           e.MTU,
		Domain:        e.Domain,
		RoutedCIDRs:   domain.RoutedCidrsOf(e.RoutedCIDRs),
	}
}

func privateEdgeDtoOf(e domain.PrivateEdge) PrivateEdgeDto {
	return PrivateEdgeDto{
		Application:   e.Application,
		PublicKey:     e.PublicKey,
		PublicAddress: e.PublicAddress,
		ListenPort:    e.ListenPort,
		TunnelAddress: e.TunnelAddress,
		TunnelCIDR:    e.TunnelCIDR,
		DNSAddress:    e.DNSAddress,
		MTU:           e.MTU,
		Domain:        e.Domain,
		AnnouncedAt:   formatInstant(e.AnnouncedAt),
		RoutedCIDRs:   domain.RoutedCidrsOf(e.RoutedCIDRs),
	}
}

func edgePeerDtoOf(p domain.Peer) EdgePeerDto {
	return EdgePeerDto{
		PeerID:    p.ID,
		Kind:      string(p.Kind),
		Name:      p.Name,
		PublicKey: p.PublicKey,
		TunnelIP:  p.TunnelIP,
	}
}
