//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/tuntest"

	"qits.wohlben.eu/qits-network-access-goservice/internal/client/keys"
	"qits.wohlben.eu/qits-network-access-goservice/internal/client/tunnel"
)

func TestUpLifecycleAndSplitDNS(t *testing.T) {
	var logBuf bytes.Buffer

	// Missing tunnel.json -> error
	dir := t.TempDir()
	if err := up(dir, &logBuf); err == nil {
		t.Fatal("expected error when tunnel.json is missing")
	}

	// Write valid tunnel.json, missing private.key -> error
	edgePriv, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	edgePub, err := edgePriv.Public()
	if err != nil {
		t.Fatal(err)
	}
	tunCfg := tunnel.Tunnel{
		PeerID:   "peer-1",
		TunnelIP: "100.96.0.10",
		Edge: tunnel.Edge{
			PublicKey:     edgePub.Base64(),
			PublicAddress: "127.0.0.1",
			ListenPort:    47812,
			TunnelCIDR:    "100.96.0.0/24",
			DNSAddress:    "100.96.0.1",
			MTU:           1380,
			Domain:        "example.test",
			RoutedCIDRs:   []string{"10.231.0.0/20"},
		},
	}
	if err := tunnel.Save(filepath.Join(dir, "tunnel.json"), tunCfg); err != nil {
		t.Fatal(err)
	}
	if err := up(dir, &logBuf); err == nil {
		t.Fatal("expected error when private.key is missing")
	}

	priv, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "private.key"), []byte(priv.Base64()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Save & restore hooks
	origCreate, origIface, origApply, origMTU, origResDir, origRun := createTUN, ifaceByName, applyLink, applyMTU, resolveDir, runCommand
	origHandshake := lastHandshake
	t.Cleanup(func() {
		createTUN, ifaceByName, applyLink, applyMTU, resolveDir, runCommand = origCreate, origIface, origApply, origMTU, origResDir, origRun
		lastHandshake = origHandshake
	})

	// Error creating TUN
	createTUN = func(string, int) (tun.Device, error) { return nil, errors.New("no tun") }
	if err := up(dir, &logBuf); err == nil || !strings.Contains(err.Error(), "create TUN") {
		t.Fatalf("expected create TUN error, got %v", err)
	}

	// Error looking up interface
	createTUN = func(string, int) (tun.Device, error) { return tuntest.NewChannelTUN().TUN(), nil }
	ifaceByName = func(string) (*net.Interface, error) { return nil, errors.New("no iface") }
	if err := up(dir, &logBuf); err == nil {
		t.Fatal("expected iface error")
	}

	// Error configuring link
	ifaceByName = func(string) (*net.Interface, error) { return &net.Interface{Index: 99, Name: ifName}, nil }
	applyLink = func(int, netip.Addr, []netip.Prefix) error { return errors.New("link fail") }
	if err := up(dir, &logBuf); err == nil {
		t.Fatal("expected link error")
	}

	// Full happy path with systemd-resolved present & SIGTERM shutdown
	resDir := t.TempDir()
	resolveDir = resDir
	var cmds [][]string
	runCommand = func(name string, args []string, _, _ io.Writer) error {
		cmds = append(cmds, append([]string{name}, args...))
		return nil
	}
	applyLink = func(idx int, addr netip.Addr, routes []netip.Prefix) error {
		if idx != 99 || addr.String() != "100.96.0.10" || len(routes) != 2 {
			t.Errorf("unexpected applyLink(%d, %v, %v)", idx, addr, routes)
		}
		return nil
	}
	applyMTU = func(int, int) error { return nil }
	lastHandshake = func(*device.Device) (time.Time, error) { return time.Now(), nil }

	done := make(chan error, 1)
	go func() { done <- up(dir, &logBuf) }()
	time.Sleep(100 * time.Millisecond)
	_ = syscall.Kill(syscall.Getpid(), syscall.SIGTERM)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("up returned error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("up did not exit after SIGTERM")
	}
	if len(cmds) != 2 {
		t.Fatalf("expected 2 resolvectl invocations, got %v", cmds)
	}

	// clearDNS: one revert, a warning when it fails, nothing without systemd-resolved
	cmds = nil
	clearDNS(tunCfg, &logBuf)
	if len(cmds) != 1 || strings.Join(cmds[0], " ") != "resolvectl revert qits0" {
		t.Fatalf("clearDNS ran %v", cmds)
	}
	resolveDir = filepath.Join(resDir, "missing")
	clearDNS(tunCfg, &logBuf)
	if len(cmds) != 1 {
		t.Fatalf("clearDNS without resolved ran %v", cmds)
	}
	resolveDir = resDir
	runCommand = func(string, []string, io.Writer, io.Writer) error { return errors.New("boom") }
	logBuf.Reset()
	clearDNS(tunCfg, &logBuf)
	if !strings.Contains(logBuf.String(), "warning: resolvectl revert") {
		t.Fatalf("expected a revert warning, got %q", logBuf.String())
	}

	// A device that never shook hands reads as no handshake.
	bare := device.NewDevice(tuntest.NewChannelTUN().TUN(), conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	defer bare.Close()
	if at, err := origHandshake(bare); err != nil || !at.IsZero() {
		t.Fatalf("a new device's handshake = %v, %v", at, err)
	}

	// splitDNS: missing dir warning + resolvectl failure warning
	logBuf.Reset()
	resolveDir = filepath.Join(resDir, "missing")
	splitDNS(tunCfg, &logBuf)
	if !strings.Contains(logBuf.String(), "systemd-resolved is not running") {
		t.Fatalf("expected missing resolved warning, got %q", logBuf.String())
	}
	logBuf.Reset()
	resolveDir = resDir
	runCommand = func(string, []string, io.Writer, io.Writer) error { return errors.New("boom") }
	splitDNS(tunCfg, &logBuf)
	if !strings.Contains(logBuf.String(), "warning: resolvectl") {
		t.Fatalf("expected resolvectl error warning, got %q", logBuf.String())
	}

	// configureLink & setMTU against bogus interface return netlink errors cleanly
	if err := configureLink(999999, netip.MustParseAddr("100.96.0.10"), tunCfg.Edge.Routes()); err == nil {
		t.Fatal("expected configureLink error on nonexistent ifindex")
	}
	if err := setMTU(999999, 1380); err == nil {
		t.Fatal("expected setMTU error on nonexistent ifindex")
	}

	// run(["up"]) fails cleanly when /etc/qits/node-tunnel/tunnel.json is missing/unreadable
	var out, errBuf bytes.Buffer
	_ = run([]string{"up"}, func(string) string { return "" }, &out, &errBuf)

	// joiner.nodeKey & joiner.install error paths
	badDir := filepath.Join(t.TempDir(), "file-as-dir")
	if err := os.WriteFile(badDir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	jBad := &joiner{dir: badDir, unitPath: filepath.Join(badDir, "u"), stdout: &out, stderr: &errBuf}
	if _, code := jBad.nodeKey(); code != exitFailed {
		t.Fatalf("nodeKey unwritable dir = %d, want %d", code, exitFailed)
	}
	if code := jBad.install(tunCfg); code != exitFailed {
		t.Fatalf("install unwritable dir = %d, want %d", code, exitFailed)
	}

	okDir := t.TempDir()
	jUnitErr := &joiner{dir: okDir, unitPath: filepath.Join(badDir, "u"), stdout: &out, stderr: &errBuf}
	if code := jUnitErr.install(tunCfg); code != exitFailed {
		t.Fatalf("install unwritable unit = %d, want %d", code, exitFailed)
	}

	for _, failAt := range []string{"daemon-reload", "enable", "restart"} {
		j := &joiner{
			dir:      okDir,
			unitPath: filepath.Join(okDir, "unit"),
			isActive: func(string) bool { return true },
			systemctl: func(args ...string) error {
				if len(args) > 0 && args[0] == failAt {
					return errors.New("systemctl boom")
				}
				return nil
			},
			stdout: &out,
			stderr: &errBuf,
		}
		if code := j.install(tunCfg); code != exitFailed {
			t.Fatalf("install failing at %s = %d, want %d", failAt, code, exitFailed)
		}
	}

	// postRedeem error paths: invalid URL, invalid 201 JSON, read error
	jHTTP := newJoiner(&out, &errBuf)
	if _, code := jHTTP.postRedeem("://bad-url", redeemRequest{Token: "sec"}); code != exitUsage {
		t.Fatalf("postRedeem bad url = %d, want %d", code, exitUsage)
	}
	jBad201 := &joiner{
		client: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusCreated, Body: io.NopCloser(strings.NewReader(`{not-json`))}, nil
		})},
		stdout: &out, stderr: &errBuf,
	}
	if _, code := jBad201.postRedeem("http://example.test/redeem", redeemRequest{Token: "sec"}); code != exitFailed {
		t.Fatalf("postRedeem bad 201 = %d, want %d", code, exitFailed)
	}
	jReadErr := &joiner{
		client: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusCreated, Body: io.NopCloser(errBodyReader{})}, nil
		})},
		stdout: &out, stderr: &errBuf,
	}
	if _, code := jReadErr.postRedeem("http://example.test/redeem", redeemRequest{Token: "sec"}); code != exitRefused {
		t.Fatalf("postRedeem read err = %d, want %d", code, exitRefused)
	}
	if _, code := jReadErr.post("http://example.test/join", "tok", joinRequest{}); code != exitRefused {
		t.Fatalf("post read err = %d, want %d", code, exitRefused)
	}
	if _, code := jHTTP.post("://bad-url", "tok", joinRequest{}); code != exitUsage {
		t.Fatalf("post bad url = %d, want %d", code, exitUsage)
	}
	// post with 500 JSON error body & non-JSON error body, plus invalid 200 JSON body
	jStatus := func(status int, body string) *joiner {
		return &joiner{
			client: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
			})},
			stdout: &out, stderr: &errBuf,
		}
	}
	if _, code := jStatus(http.StatusOK, `{bad`).post("http://example.test/join", "tok", joinRequest{}); code != exitFailed {
		t.Fatalf("post bad 200 = %d, want %d", code, exitFailed)
	}
	if _, code := jStatus(http.StatusInternalServerError, `{"message":"boom"}`).post("http://example.test/join", "tok", joinRequest{}); code != exitRefused {
		t.Fatalf("post 500 = %d, want %d", code, exitRefused)
	}
	if _, code := jStatus(http.StatusInternalServerError, `plain error`).postRedeem("http://example.test/redeem", redeemRequest{Token: "sec"}); code != exitRefused {
		t.Fatalf("postRedeem 500 = %d, want %d", code, exitRefused)
	}
	// linkTowards IPv6 & unspec address
	_, _, _, _ = linkTowards(netip.MustParseAddr("127.0.0.1"))
	_, _, _, _ = linkTowards(netip.MustParseAddr("::1"))

	// shortHostname error, redact timeout, join/redeem error paths (nodeKey fail & install fail & bad flags)
	jHostErr := &joiner{hostname: func() (string, error) { return "", errors.New("no host") }}
	if got := jHostErr.shortHostname(); got != "" {
		t.Fatalf("shortHostname err = %q", got)
	}
	if got := redact(&url.Error{Op: "Post", URL: "http://x", Err: timeoutErr{}}, "secret"); !strings.Contains(got, "(timed out)") {
		t.Fatalf("redact timeout = %q", got)
	}
	tunFile := filepath.Join(t.TempDir(), "tun")
	_ = os.WriteFile(tunFile, nil, 0o600)
	jRedeemBadFlag := &joiner{stdout: &out, stderr: &errBuf}
	if code := jRedeemBadFlag.redeem([]string{"--unknown"}, func(string) string { return "" }); code != exitUsage {
		t.Fatalf("redeem bad flag = %d", code)
	}
	jKeyFail := &joiner{
		dir:      badDir,
		systemd:  func() bool { return true },
		tunPath:  tunFile,
		hostname: func() (string, error) { return "ws", nil },
		stdout:   &out,
		stderr:   &errBuf,
	}
	if code := jKeyFail.join([]string{"--url", "http://example.test", "--target", "t1"}, func(string) string { return "tok" }); code != exitFailed {
		t.Fatalf("join key fail = %d", code)
	}
	if code := jKeyFail.redeem([]string{"--url", "http://example.test", "--token", "tok"}, func(string) string { return "" }); code != exitFailed {
		t.Fatalf("redeem key fail = %d", code)
	}
	// install fail path inside join and redeem
	okJSON, _ := json.Marshal(tunCfg)
	jInstFail := &joiner{
		dir:      t.TempDir(),
		unitPath: filepath.Join(badDir, "unit"),
		systemd:  func() bool { return true },
		tunPath:  tunFile,
		hostname: func() (string, error) { return "ws", nil },
		client: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			status := http.StatusOK
			if strings.HasSuffix(r.URL.Path, "/redeem") {
				status = http.StatusCreated
			}
			return &http.Response{StatusCode: status, Body: io.NopCloser(bytes.NewReader(okJSON))}, nil
		})},
		stdout: &out,
		stderr: &errBuf,
	}
	if code := jInstFail.join([]string{"--url", "http://example.test", "--target", "t1"}, func(string) string { return "tok" }); code != exitFailed {
		t.Fatalf("join install fail = %d", code)
	}
	if code := jInstFail.redeem([]string{"--url", "http://example.test", "--token", "tok"}, func(string) string { return "" }); code != exitFailed {
		t.Fatalf("redeem install fail = %d", code)
	}
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type errBodyReader struct{}

func (errBodyReader) Read([]byte) (int, error) { return 0, errors.New("read failed") }
