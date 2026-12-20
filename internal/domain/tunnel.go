package domain

import (
	"encoding/base64"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

var (
	nameRE      = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	ownerRE     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$`)
	ipv4RE      = regexp.MustCompile(`^[0-9]{1,3}(\.[0-9]{1,3}){3}$`)
	ipv4CIDRRE  = regexp.MustCompile(`^[0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,2}$`)
	ipv6HintRE  = regexp.MustCompile(`^[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*$`)
	forbiddenRE = regexp.MustCompile(`[\s\x00-\x1f\x7f;#=]`)
)

// IsName reports whether name is a valid DNS label.
func IsName(name string) bool {
	return nameRE.MatchString(name)
}

// ValidateName validates a peer or application DNS label.
func ValidateName(name string) (string, error) {
	if !nameRE.MatchString(name) {
		return "", BadRequest("name must be a DNS label: lower-case letters, digits and inner dashes, at most 63")
	}
	return name, nil
}

// ValidateOwner validates a user or client id subject (qits-4229).
func ValidateOwner(owner string) (string, error) {
	if !ownerRE.MatchString(owner) {
		return "", BadRequest("ownerUserId must be a user or client id: letters, digits and . _ : @ -, at most 128")
	}
	return owner, nil
}

// ValidatePublicKey validates a 44-character base64 32-byte WireGuard public key
// without echoing it in any error.
func ValidatePublicKey(key string) (string, error) {
	if len(key) != 44 {
		return "", BadRequest("publicKey must be 44 characters of base64 (a 32-byte WireGuard public key)")
	}
	decoded, err := base64.StdEncoding.DecodeString(key)
	if err != nil {
		return "", BadRequest("publicKey is not base64")
	}
	if len(decoded) != 32 {
		return "", BadRequest("publicKey must decode to 32 bytes")
	}
	return key, nil
}

// TunnelNetwork is the tunnel's IPv4 network and its allocatable host range.
type TunnelNetwork struct {
	Network   uint32
	Prefix    int
	FirstHost int
	pool      []string
	poolSet   map[string]struct{}
}

// ParseTunnelNetwork parses a.b.c.d/n and validates firstHost.
func ParseTunnelNetwork(cidr string, firstHost int) (TunnelNetwork, error) {
	parts := strings.SplitN(strings.TrimSpace(cidr), "/", 2)
	if len(parts) != 2 {
		return TunnelNetwork{}, fmt.Errorf("not a CIDR: %s", cidr)
	}
	netAddr, err := ParseIPv4(parts[0])
	if err != nil {
		return TunnelNetwork{}, err
	}
	prefix, err := strconv.Atoi(parts[1])
	if err != nil {
		return TunnelNetwork{}, fmt.Errorf("not a CIDR prefix: %s", cidr)
	}
	if prefix < 1 || prefix > 30 {
		return TunnelNetwork{}, fmt.Errorf("a tunnel prefix must be /1 to /30, not /%d", prefix)
	}
	hosts := (1 << (32 - prefix)) - 2
	if firstHost < 1 || firstHost > hosts {
		return TunnelNetwork{}, fmt.Errorf("first-host %d is outside the %d hosts of a /%d", firstHost, hosts, prefix)
	}
	if netAddr & ^ipv4Mask(prefix) != 0 {
		return TunnelNetwork{}, fmt.Errorf("%s/%d is not a network address", FormatIPv4(netAddr), prefix)
	}
	pool := make([]string, 0, hosts-firstHost+1)
	poolSet := make(map[string]struct{}, hosts-firstHost+1)
	for h := firstHost; h <= hosts; h++ {
		s := FormatIPv4(netAddr + uint32(h))
		pool = append(pool, s)
		poolSet[s] = struct{}{}
	}
	return TunnelNetwork{
		Network:   netAddr,
		Prefix:    prefix,
		FirstHost: firstHost,
		pool:      pool,
		poolSet:   poolSet,
	}, nil
}

// Allocatable returns every allocatable address, lowest first.
func (t TunnelNetwork) Allocatable() []string { return t.pool }

// Contains reports whether addr is in the allocatable pool.
func (t TunnelNetwork) Contains(addr string) bool {
	_, ok := t.poolSet[addr]
	return ok
}

// LowestFree returns the lowest allocatable address not present in taken.
func (t TunnelNetwork) LowestFree(taken map[string]struct{}) (string, bool) {
	for _, addr := range t.pool {
		if _, used := taken[addr]; !used {
			return addr, true
		}
	}
	return "", false
}

// CIDR returns the normalized CIDR string.
func (t TunnelNetwork) CIDR() string {
	return fmt.Sprintf("%s/%d", FormatIPv4(t.Network), t.Prefix)
}

// FormatIPv4 formats a uint32 IPv4 address as a dotted quad.
func FormatIPv4(addr uint32) string {
	return fmt.Sprintf("%d.%d.%d.%d", (addr>>24)&0xff, (addr>>16)&0xff, (addr>>8)&0xff, addr&0xff)
}

// ParseIPv4 parses a strict dotted-quad IPv4 address.
func ParseIPv4(text string) (uint32, error) {
	octets := strings.Split(strings.TrimSpace(text), ".")
	if len(octets) != 4 {
		return 0, fmt.Errorf("not an IPv4 address: %s", text)
	}
	var addr uint32
	for _, o := range octets {
		v, err := strconv.Atoi(o)
		if err != nil || v < 0 || v > 255 {
			return 0, fmt.Errorf("not an IPv4 address: %s", text)
		}
		addr = (addr << 8) | uint32(v)
	}
	return addr, nil
}

func ipv4Mask(prefix int) uint32 {
	if prefix == 0 {
		return 0
	}
	return ^uint32(0) << (32 - prefix)
}

// StrictIPv4 parses a strict dotted quad matching [0-9]{1,3}(\.[0-9]{1,3}){3}.
func StrictIPv4(value string) (uint32, bool) {
	if !ipv4RE.MatchString(value) {
		return 0, false
	}
	addr, err := ParseIPv4(value)
	if err != nil {
		return 0, false
	}
	return addr, true
}

// UnsafeConfigValue reports whether value contains whitespace, control chars, ;, # or =.
func UnsafeConfigValue(value string) bool {
	return forbiddenRE.MatchString(value)
}

func isDNSName(value string) bool {
	if value == "" || len(value) > 253 || UnsafeConfigValue(value) {
		return false
	}
	for _, label := range strings.Split(value, ".") {
		if !nameRE.MatchString(label) {
			return false
		}
	}
	return true
}

func isHost(value string) bool {
	if value == "" || UnsafeConfigValue(value) {
		return false
	}
	if ipv4RE.MatchString(value) {
		_, ok := StrictIPv4(value)
		return ok
	}
	if ipv6HintRE.MatchString(value) {
		addr, err := netip.ParseAddr(value)
		return err == nil && addr.Is6()
	}
	return isDNSName(strings.ToLower(value))
}

// RoutedCidrsOf parses the stored comma-separated column into a slice.
func RoutedCidrsOf(column *string) []string {
	if column == nil || strings.TrimSpace(*column) == "" {
		return nil
	}
	var out []string
	for _, s := range strings.Split(*column, ",") {
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

// RoutedCidrsColumn encodes a slice into the stored column (nil for empty).
func RoutedCidrsColumn(cidrs []string) *string {
	if len(cidrs) == 0 {
		return nil
	}
	s := strings.Join(cidrs, ",")
	return &s
}

type parsedCIDR struct {
	net    uint32
	prefix int
}

func parseRoutedCIDR(cidr string) (parsedCIDR, bool) {
	if !ipv4CIDRRE.MatchString(cidr) {
		return parsedCIDR{}, false
	}
	parts := strings.Split(cidr, "/")
	if len(parts) != 2 {
		return parsedCIDR{}, false
	}
	prefix, err := strconv.Atoi(parts[1])
	if err != nil || prefix < 8 || prefix > 32 {
		return parsedCIDR{}, false
	}
	addr, err := ParseIPv4(parts[0])
	if err != nil {
		return parsedCIDR{}, false
	}
	if addr & ^ipv4Mask(prefix) != 0 {
		return parsedCIDR{}, false
	}
	return parsedCIDR{net: addr, prefix: prefix}, true
}

func cidrsOverlap(a, b parsedCIDR) bool {
	p := a.prefix
	if b.prefix < p {
		p = b.prefix
	}
	m := ipv4Mask(p)
	return (a.net & m) == (b.net & m)
}

// ValidateRoutedCidrs validates and normalizes routed CIDRs against tunnelCidr.
func ValidateRoutedCidrs(cidrs []string, tunnelCidr string) ([]string, error) {
	if len(cidrs) == 0 {
		return nil, nil
	}
	tunnel, hasTunnel := parseRoutedCIDR(tunnelCidr)
	var problems []string
	var out []string
	var seen []parsedCIDR
	for _, cidr := range cidrs {
		net, ok := parseRoutedCIDR(cidr)
		if !ok {
			problems = append(problems, cidr+" is not an IPv4 network in CIDR form (/8 to /32)")
			continue
		}
		if hasTunnel && cidrsOverlap(net, tunnel) {
			problems = append(problems, cidr+" overlaps the tunnel network "+tunnelCidr)
			continue
		}
		overlap := false
		for _, other := range seen {
			if cidrsOverlap(net, other) {
				overlap = true
				break
			}
		}
		if overlap {
			problems = append(problems, cidr+" overlaps another routed network")
			continue
		}
		seen = append(seen, net)
		out = append(out, fmt.Sprintf("%s/%d", FormatIPv4(net.net), net.prefix))
	}
	if len(problems) > 0 {
		return nil, BadRequest("routedCidrs: " + strings.Join(problems, "; "))
	}
	return out, nil
}

// EdgeFieldsProblems checks every field of an edge report.
func EdgeFieldsProblems(publicKey, publicAddress string, listenPort *int32, tunnelAddress, tunnelCidr, dnsAddress string, mtu *int32, domainName string) []string {
	var problems []string
	if _, err := ValidatePublicKey(publicKey); err != nil {
		problems = append(problems, err.Error())
	}
	if !isHost(publicAddress) {
		problems = append(problems, "publicAddress is not an IP address or a host name")
	}
	if listenPort == nil || *listenPort < 1 || *listenPort > 65535 {
		problems = append(problems, "listenPort is not a port")
	}
	if mtu == nil || *mtu < 576 || *mtu > 9000 {
		problems = append(problems, "mtu is not 576 to 9000")
	}
	if !isDNSName(domainName) {
		problems = append(problems, "domain is not a DNS name")
	}
	var tunnel *TunnelNetwork
	if ipv4CIDRRE.MatchString(tunnelCidr) {
		if t, err := ParseTunnelNetwork(tunnelCidr, 1); err == nil {
			tunnel = &t
		}
	}
	if tunnel == nil {
		problems = append(problems, "tunnelCidr is not an IPv4 network in CIDR form")
	}
	for _, f := range [][2]string{{"tunnelAddress", tunnelAddress}, {"dnsAddress", dnsAddress}} {
		addr, ok := StrictIPv4(f[1])
		if !ok {
			problems = append(problems, f[0]+" is not an IPv4 address")
		} else if tunnel != nil && (addr&ipv4Mask(tunnel.Prefix)) != tunnel.Network {
			problems = append(problems, f[0]+" is outside tunnelCidr")
		}
	}
	return problems
}

// EdgeProblems checks a stored PrivateEdge, routed CIDRs included.
func EdgeProblems(edge PrivateEdge) []string {
	port := edge.ListenPort
	mtu := edge.MTU
	problems := EdgeFieldsProblems(
		edge.PublicKey,
		edge.PublicAddress,
		&port,
		edge.TunnelAddress,
		edge.TunnelCIDR,
		edge.DNSAddress,
		&mtu,
		edge.Domain,
	)
	if len(problems) == 0 {
		routed := RoutedCidrsOf(edge.RoutedCIDRs)
		validated, err := ValidateRoutedCidrs(routed, edge.TunnelCIDR)
		if err != nil {
			problems = append(problems, err.Error())
		} else if !slicesEqual(validated, routed) {
			problems = append(problems, "routedCidrs are not normalised")
		}
	}
	return problems
}

func slicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
