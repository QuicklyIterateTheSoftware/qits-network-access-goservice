package domain

import (
	"fmt"
	"strings"
)

// PrivateKeyPlaceholder is written verbatim into rendered WireGuard configs.
const PrivateKeyPlaceholder = "<PRIVATE_KEY>"

// RenderPeerConfig renders the Linux wg-quick config (split DNS via resolvectl).
func RenderPeerConfig(peer Peer, edge PrivateEdge) (string, error) {
	if err := guardConfig(peer, edge); err != nil {
		return "", err
	}
	return fmt.Sprintf(
		"# qits network access: %s (%s), %s\n"+
			"# Linux: save as /etc/wireguard/qits.conf, then `wg-quick up qits`. Needs systemd-resolved for split DNS.\n"+
			"[Interface]\n"+
			"PrivateKey = %s\n"+
			"Address = %s/32\n"+
			"MTU = %d\n"+
			"PostUp = resolvectl dns %%i %s; resolvectl domain %%i ~%s\n"+
			"PreDown = resolvectl revert %%i\n"+
			"\n"+
			"[Peer]\n"+
			"PublicKey = %s\n"+
			"Endpoint = %s:%d\n"+
			"AllowedIPs = %s\n",
		peer.Name, peer.ID, peer.Kind,
		PrivateKeyPlaceholder,
		peer.TunnelIP,
		edge.MTU,
		edge.DNSAddress, edge.Domain,
		edge.PublicKey,
		edge.PublicAddress, edge.ListenPort,
		AllowedIPs(edge),
	), nil
}

// RenderPeerAppConfig renders the WireGuard app config (DNS line, no PostUp/PreDown).
func RenderPeerAppConfig(peer Peer, edge PrivateEdge) (string, error) {
	if err := guardConfig(peer, edge); err != nil {
		return "", err
	}
	return fmt.Sprintf(
		"# qits network access: %s (%s), %s\n"+
			"[Interface]\n"+
			"PrivateKey = %s\n"+
			"Address = %s/32\n"+
			"DNS = %s\n"+
			"MTU = %d\n"+
			"\n"+
			"[Peer]\n"+
			"PublicKey = %s\n"+
			"Endpoint = %s:%d\n"+
			"AllowedIPs = %s\n",
		peer.Name, peer.ID, peer.Kind,
		PrivateKeyPlaceholder,
		peer.TunnelIP,
		edge.DNSAddress,
		edge.MTU,
		edge.PublicKey,
		edge.PublicAddress, edge.ListenPort,
		AllowedIPs(edge),
	), nil
}

// AllowedIPs renders the edge's address as /32 followed by any routed CIDRs.
func AllowedIPs(edge PrivateEdge) string {
	var b strings.Builder
	b.WriteString(edge.DNSAddress)
	b.WriteString("/32")
	for _, cidr := range RoutedCidrsOf(edge.RoutedCIDRs) {
		b.WriteString(", ")
		b.WriteString(cidr)
	}
	return b.String()
}

// ConfigCurrent reports whether a peer's last served routed CIDRs match edge.
func ConfigCurrent(served *string, edge *PrivateEdge) bool {
	var edgeRouted []string
	if edge != nil {
		edgeRouted = RoutedCidrsOf(edge.RoutedCIDRs)
	}
	return slicesEqual(RoutedCidrsOf(served), edgeRouted)
}

func guardConfig(peer Peer, edge PrivateEdge) error {
	if _, ok := StrictIPv4(peer.TunnelIP); !ok || !IsName(peer.Name) || len(EdgeProblems(edge)) > 0 {
		return Conflict("the stored private edge or peer is unusable; no config is rendered")
	}
	return nil
}
