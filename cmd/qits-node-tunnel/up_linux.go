//go:build linux

package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"

	"qits.wohlben.eu/qits-network-access-goservice/internal/client/keys"
	"qits.wohlben.eu/qits-network-access-goservice/internal/client/tunnel"
	"qits.wohlben.eu/qits-network-access-goservice/internal/client/wgipc"
)

// ifName is the tunnel interface on every node.
const ifName = "qits0"

// Overridable OS hooks for unit tests.
var (
	createTUN   = tun.CreateTUN
	ifaceByName = net.InterfaceByName
	applyLink   = configureLink
	applyMTU    = setMTU
	resolveDir  = "/run/systemd/resolve"
	// dnsEvery is how often dnsRoute looks at the handshake.
	dnsEvery      = 2 * time.Second
	lastHandshake = func(wg *device.Device) (time.Time, error) {
		state, err := wg.IpcGet()
		if err != nil {
			return time.Time{}, err
		}
		return wgipc.LastHandshake(state)
	}
	runCommand = func(name string, args []string, out, errOut io.Writer) error {
		cmd := exec.Command(name, args...)
		cmd.Stdout, cmd.Stderr = out, errOut
		return cmd.Run()
	}
)

// up brings the node's tunnel up and holds it until SIGTERM or SIGINT: TUN qits0 at the answer's
// MTU lowered to fit the link towards the edge (tunnel.MTU, kept there by mtuWatch), wireguard-go
// in this process, the tunnel address and the routes (the edge's DNS address, then each network the
// edge routes, qits-3259) by netlink, and
// split DNS for the platform's zone while the edge answers (dnsRoute).
func up(dir string, log io.Writer) error {
	t, err := tunnel.Load(filepath.Join(dir, "tunnel.json"))
	if err != nil {
		return err
	}
	private, err := keys.Load(filepath.Join(dir, "private.key"))
	if err != nil {
		return err
	}
	endpoint, err := wgipc.Endpoint(t.Edge, func(host string) ([]netip.Addr, error) {
		return net.DefaultResolver.LookupNetIP(context.Background(), "ip", host)
	})
	if err != nil {
		return err
	}
	config, err := wgipc.Config(private, t, endpoint)
	if err != nil {
		return err
	}

	// Measured before the TUN exists, so qits0 is created at the MTU it keeps; a failure falls back
	// to the edge's MTU, as before this was measured, and the watch below may still correct it.
	measure := func() (string, int, error) {
		dst, err := netip.ParseAddrPort(endpoint)
		if err != nil {
			return "", 0, fmt.Errorf("the endpoint %q: %w", endpoint, err)
		}
		_, name, mtu, err := linkTowards(dst.Addr())
		return name, mtu, err
	}
	linkName, linkMTU, err := measure()
	if err != nil {
		fmt.Fprintf(log, "warning: %s mtu: %v; using the edge's %d\n", ifName, err, t.Edge.MTU)
		linkName, linkMTU = "the link towards "+endpoint, 0
	}
	chosen := tunnel.MTU(t.Edge.MTU, linkMTU)
	fmt.Fprintf(log, "%s mtu %d (%s)\n", ifName, chosen.MTU, chosen.Why(linkName))

	dev, err := createTUN(ifName, chosen.MTU)
	if err != nil {
		return fmt.Errorf("create TUN %s: %w", ifName, err)
	}
	logger := device.NewLogger(device.LogLevelError, "("+ifName+") ")
	wg := device.NewDevice(dev, conn.NewDefaultBind(), logger)
	defer wg.Close()
	if err := wg.IpcSet(config); err != nil {
		return fmt.Errorf("configure the WireGuard device: %w", err)
	}
	if err := wg.Up(); err != nil {
		return fmt.Errorf("bring the WireGuard device up: %w", err)
	}

	link, err := ifaceByName(ifName)
	if err != nil {
		return err
	}
	tunnelIP := netip.MustParseAddr(t.TunnelIP)
	routes := t.Edge.Routes()
	if err := applyLink(link.Index, tunnelIP, routes); err != nil {
		return err
	}
	names := make([]string, len(routes))
	for i, route := range routes {
		names[i] = route.String()
	}
	fmt.Fprintf(log, "%s up: %s/32 via %s, routes %s\n", ifName, tunnelIP, endpoint, strings.Join(names, ", "))
	watch := &mtuWatch{
		edge:    t.Edge.MTU,
		current: chosen.MTU,
		measure: measure,
		apply:   func(mtu int) error { return applyMTU(link.Index, mtu) },
		log:     log,
	}
	if stop, err := watch.watch(); err != nil {
		fmt.Fprintf(log, "warning: %s mtu: cannot watch the link, keeping %d: %v\n", ifName, chosen.MTU, err)
	} else {
		defer stop()
	}
	stopDNS := (&dnsRoute{
		handshake: func() (time.Time, error) { return lastHandshake(wg) },
		set:       func() { splitDNS(t, log) },
		clear:     func() { clearDNS(t, log) },
		now:       time.Now,
		log:       log,
	}).watch(dnsEvery)
	defer stopDNS()

	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGTERM, syscall.SIGINT)
	select {
	case s := <-signals:
		fmt.Fprintf(log, "%s: %s, closing the tunnel\n", ifName, s)
	case <-wg.Wait():
		return fmt.Errorf("the WireGuard device closed")
	}
	return nil
}

// splitDNS sends the platform's zone, and only it, to the edge's resolver: `resolvectl dns` and
// `resolvectl domain ~<zone>` on qits0. Without systemd-resolved it says so and leaves DNS alone —
// the tunnel still carries traffic to the edge's address.
func splitDNS(t tunnel.Tunnel, log io.Writer) {
	if info, err := os.Stat(resolveDir); err != nil || !info.IsDir() {
		fmt.Fprintf(log, "warning: systemd-resolved is not running, so split DNS for %s is not set\n", t.Edge.Domain)
		return
	}
	for _, args := range [][]string{
		{"dns", ifName, t.Edge.DNSAddress},
		{"domain", ifName, "~" + t.Edge.Domain},
	} {
		if err := runCommand("resolvectl", args, log, log); err != nil {
			fmt.Fprintf(log, "warning: resolvectl %v: %v; split DNS for %s is not set\n", args, err, t.Edge.Domain)
			return
		}
	}
}

// clearDNS takes splitDNS's settings off qits0 again.
func clearDNS(t tunnel.Tunnel, log io.Writer) {
	if info, err := os.Stat(resolveDir); err != nil || !info.IsDir() {
		return
	}
	if err := runCommand("resolvectl", []string{"revert", ifName}, log, log); err != nil {
		fmt.Fprintf(log, "warning: resolvectl revert %s: %v; names in %s may not resolve\n", ifName, err, t.Edge.Domain)
	}
}
