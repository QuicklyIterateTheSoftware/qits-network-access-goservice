// Package wgipc renders the WireGuard UAPI text (wireguard-go's Device.IpcSet) for a tunnel: this
// device's private key and the private edge as its one peer, allowed the edge's DNS address as a
// /32 and each network the edge routes (qits-3259, the gateway's 10.231.0.0/20), one allowed_ip
// each. With no routed networks, the /32 alone.
package wgipc

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"qits.wohlben.eu/qits-network-access-goservice/internal/client/keys"
	"qits.wohlben.eu/qits-network-access-goservice/internal/client/tunnel"
)

// Keepalive is the persistent keepalive interval, in seconds, the companion and the node helper
// use. The companion's /healthz (and so `qits network-access up` and `status`) needs a handshake
// within 3 minutes, which an idle tunnel only makes with a keepalive; a node is an always-on host
// with no battery. The configs the service renders for phones and laptops carry none, since the
// private edge never starts a connection to a peer (qits-2398).
const Keepalive = 25

// Resolver looks a host up; net.DefaultResolver's LookupNetIP in production, a fake in tests.
type Resolver func(host string) ([]netip.Addr, error)

// Endpoint is the edge's publicAddress and listenPort as the UAPI takes them, an IP and a port: a
// host name is resolved, and its first IPv4 address wins.
func Endpoint(edge tunnel.Edge, resolve Resolver) (string, error) {
	port := strconv.Itoa(edge.ListenPort)
	if addr, err := netip.ParseAddr(edge.PublicAddress); err == nil {
		return net.JoinHostPort(addr.String(), port), nil
	}
	addrs, err := resolve(edge.PublicAddress)
	if err != nil {
		return "", fmt.Errorf("resolve the edge %s: %w", edge.PublicAddress, err)
	}
	for _, addr := range addrs {
		if addr.Is4() || addr.Is4In6() {
			return net.JoinHostPort(addr.Unmap().String(), port), nil
		}
	}
	return "", fmt.Errorf("the edge %s has no IPv4 address", edge.PublicAddress)
}

// Config is the IpcSet text: the device key, then the edge as the only peer.
func Config(private keys.Private, t tunnel.Tunnel, endpoint string) (string, error) {
	edge, err := keys.ParsePublic(t.Edge.PublicKey)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", private.Hex())
	b.WriteString("replace_peers=true\n")
	fmt.Fprintf(&b, "public_key=%s\n", edge.Hex())
	fmt.Fprintf(&b, "endpoint=%s\n", endpoint)
	fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", Keepalive)
	b.WriteString("replace_allowed_ips=true\n")
	fmt.Fprintf(&b, "allowed_ip=%s/32\n", t.Edge.DNSAddress)
	for _, cidr := range t.Edge.RoutedCIDRs {
		fmt.Fprintf(&b, "allowed_ip=%s\n", cidr)
	}
	return b.String(), nil
}
