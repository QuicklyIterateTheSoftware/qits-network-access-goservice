package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/device"

	"qits.wohlben.eu/qits-network-access-goservice/internal/client/keys"
	"qits.wohlben.eu/qits-network-access-goservice/internal/client/tunnel"
)

func TestRunErrorsAndGracefulSignalShutdown(t *testing.T) {
	var stderr bytes.Buffer

	// Bad advertise
	if err := run(t.TempDir(), "127.0.0.1:0", "not-host-port", 0, &stderr); err == nil {
		t.Fatal("expected advertise error")
	}

	// Missing tunnel.json
	dir := t.TempDir()
	if err := run(dir, "127.0.0.1:0", "127.0.0.1:47813", 0, &stderr); err == nil || !strings.Contains(err.Error(), "configure") {
		t.Fatalf("expected missing tunnel.json error, got %v", err)
	}

	// Write valid tunnel.json, missing private.key
	edgePriv, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	edgePub, err := edgePriv.Public()
	if err != nil {
		t.Fatal(err)
	}
	tun := tunnel.Tunnel{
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
		},
	}
	if err := tunnel.Save(filepath.Join(dir, "tunnel.json"), tun); err != nil {
		t.Fatal(err)
	}
	if err := run(dir, "127.0.0.1:0", "127.0.0.1:47813", 0, &stderr); err == nil || !strings.Contains(err.Error(), "keygen") {
		t.Fatalf("expected missing private.key error, got %v", err)
	}

	// Write valid private.key, bad listen addr -> error
	priv, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "private.key"), []byte(priv.Base64()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run(dir, "127.0.0.1:99999", "127.0.0.1:47813", 1420, &stderr); err == nil {
		t.Fatal("expected bad listen addr error")
	}

	// Valid run -> signal SIGTERM -> exits cleanly with nil
	done := make(chan error, 1)
	go func() {
		done <- run(dir, "127.0.0.1:0", "127.0.0.1:47813", 1420, &stderr)
	}()
	time.Sleep(100 * time.Millisecond)
	_ = syscall.Kill(syscall.Getpid(), syscall.SIGTERM)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("run returned error on SIGTERM: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("run did not exit after SIGTERM")
	}

	// validateAdvertise edge cases
	for _, bad := range []string{"", "no-port", ":47813", "127.0.0.1:0", "127.0.0.1:70000", "127.0.0.1:abc"} {
		if err := validateAdvertise(bad); err == nil {
			t.Fatalf("expected validateAdvertise(%q) error", bad)
		}
	}

	// Up invalid tunnel IP / invalid endpoint errors
	badTun := tun
	badTun.TunnelIP = "not-an-ip"
	if _, err := Up(priv, badTun, "127.0.0.1:47812", 1380, nil); err == nil {
		t.Fatal("expected Up error for bad tunnel IP")
	}
	badDNS := tun
	badDNS.Edge.DNSAddress = "not-an-ip"
	if _, err := Up(priv, badDNS, "127.0.0.1:47812", 1380, nil); err == nil {
		t.Fatal("expected Up error for bad dns IP")
	}
	// Up invalid wgipc config (bad edge public key)
	badKeyTun := tun
	badKeyTun.Edge.PublicKey = "bad"
	if _, err := Up(priv, badKeyTun, "127.0.0.1:47812", 1380, nil); err == nil {
		t.Fatal("expected Up error for bad edge key")
	}
	// NewProxy error paths: bad tunnel CIDR, bad routed CIDR; valid with routed CIDR
	badCidrTun := tun
	badCidrTun.Edge.TunnelCIDR = "not-a-cidr"
	if _, err := NewProxy(badCidrTun, "127.0.0.1:47812", &Tunnel{}, "127.0.0.1:47813", log.New(&stderr, "", 0)); err == nil {
		t.Fatal("expected NewProxy error for bad tunnel CIDR")
	}
	badRoutedTun := tun
	badRoutedTun.Edge.RoutedCIDRs = []string{"not-a-cidr"}
	if _, err := NewProxy(badRoutedTun, "127.0.0.1:47812", &Tunnel{}, "127.0.0.1:47813", log.New(&stderr, "", 0)); err == nil {
		t.Fatal("expected NewProxy error for bad routed CIDR")
	}
	// Proxy.fail with empty route
	recEmptyRoute := httptest.NewRecorder()
	(&Proxy{Log: log.New(&stderr, "", 0)}).fail(recEmptyRoute, "h:443", "", http.StatusBadGateway, errors.New("boom"))
	if recEmptyRoute.Code != http.StatusBadGateway {
		t.Fatalf("fail status = %d", recEmptyRoute.Code)
	}
	// Live tunnel Handshake + NewProxy with routed CIDRs (fast, no DNS timeout)
	liveTun, err := Up(priv, tun, "127.0.0.1:47812", 1380, device.NewLogger(device.LogLevelSilent, ""))
	if err != nil {
		t.Fatalf("Up liveTun: %v", err)
	}
	defer liveTun.Device.Close()
	if _, err := liveTun.Handshake(); err != nil {
		t.Fatalf("Handshake: %v", err)
	}
	routedTun := tun
	routedTun.Edge.RoutedCIDRs = []string{"10.231.0.0/20"}
	if px, err := NewProxy(routedTun, "127.0.0.1:47812", liveTun, "127.0.0.1:47813", log.New(&stderr, "", 0)); err != nil || len(px.Routed) != 1 {
		t.Fatalf("NewProxy routed: %+v, err=%v", px, err)
	}

	// dispatch error branches (unknown flag on run, bad JSON on configure, unwritable keygen dir)
	var out bytes.Buffer
	if code := dispatch([]string{"run", "--unknown-flag"}, strings.NewReader(""), &out, &stderr); code != exitUsage {
		t.Fatalf("run unknown flag = %d, want %d", code, exitUsage)
	}
	if code := dispatch([]string{"configure", "--state", dir}, strings.NewReader("{bad"), &out, &stderr); code != exitFailed {
		t.Fatalf("configure bad json = %d, want %d", code, exitFailed)
	}
	fileAsDir := filepath.Join(t.TempDir(), "f")
	_ = os.WriteFile(fileAsDir, []byte("x"), 0o600)
	if code := dispatch([]string{"keygen", "--state", fileAsDir}, strings.NewReader(""), &out, &stderr); code != exitFailed {
		t.Fatalf("keygen unwritable dir = %d, want %d", code, exitFailed)
	}

	// Proxy connect edge cases (bad host:port, non-hijacker, hijack error, client write error, buffered bytes)
	p := &Proxy{
		Zone: "example.test",
		DirectDial: func(_ context.Context, _, _ string) (net.Conn, error) {
			a, b := net.Pipe()
			go func() {
				_, _ = io.Copy(io.Discard, b)
				b.Close()
			}()
			return a, nil
		},
		Log: log.New(&stderr, "", 0),
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodConnect, "http://example.org", nil)
	req.Host = "no-port"
	p.connect(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad CONNECT host = %d, want 400", rec.Code)
	}

	// Non-hijacker ResponseRecorder -> 500
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodConnect, "http://example.org:443", nil)
	req.Host = "example.org:443"
	p.connect(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("non-hijacker = %d, want 500", rec.Code)
	}

	// Hijack error -> 500
	hjErr := &fakeHijacker{ResponseRecorder: httptest.NewRecorder(), err: errors.New("hijack boom")}
	p.connect(hjErr, req)
	if hjErr.Code != http.StatusInternalServerError {
		t.Fatalf("hijack err = %d, want 500", hjErr.Code)
	}

	// Client write error on 200 Connection established
	cClosed1, cClosed2 := net.Pipe()
	cClosed1.Close()
	cClosed2.Close()
	hjClosed := &fakeHijacker{
		ResponseRecorder: httptest.NewRecorder(),
		conn:             cClosed1,
		rw:               bufio.NewReadWriter(bufio.NewReader(cClosed1), bufio.NewWriter(cClosed1)),
	}
	p.connect(hjClosed, req)

	// Buffered trailing bytes forwarded upstream
	c1, c2 := net.Pipe()
	go func() {
		buf := make([]byte, 128)
		_, _ = c2.Read(buf)
		c2.Close()
	}()
	br := bufio.NewReader(strings.NewReader("prebuffered-hello"))
	_, _ = br.Peek(1)
	hjBuf := &fakeHijacker{
		ResponseRecorder: httptest.NewRecorder(),
		conn:             c1,
		rw:               bufio.NewReadWriter(br, bufio.NewWriter(c1)),
	}
	p.connect(hjBuf, req)
}

type fakeHijacker struct {
	*httptest.ResponseRecorder
	conn net.Conn
	rw   *bufio.ReadWriter
	err  error
}

func (f *fakeHijacker) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return f.conn, f.rw, f.err
}
