package tunnel

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// Answer is the joinNode golden master's body (golden-masters/a-target-to-join-…/joinNode.json).
const Answer = `{
  "peerId": "00000000-0000-4000-8000-000000000002",
  "tunnelIp": "100.96.0.10",
  "edge": {
    "publicKey": "AAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAc=",
    "publicAddress": "46.224.171.33",
    "listenPort": 47812,
    "dnsAddress": "100.96.0.1",
    "tunnelCidr": "100.96.0.0/24",
    "mtu": 1380,
    "domain": "wohlben.eu"
  }
}`

func TestTheServicesAnswerParses(t *testing.T) {
	tun, err := Parse([]byte(Answer))
	if err != nil {
		t.Fatal(err)
	}
	if tun.TunnelIP != "100.96.0.10" || tun.Edge.ListenPort != 47812 || tun.Edge.MTU != 1380 || tun.Edge.Domain != "wohlben.eu" {
		t.Fatalf("parsed %+v", tun)
	}
}

func TestRoutedNetworksParseAndBecomeRoutes(t *testing.T) {
	answer := strings.Replace(Answer, `"domain": "wohlben.eu"`, `"domain": "wohlben.eu", "routedCidrs": ["10.231.0.0/20"]`, 1)
	tun, err := Parse([]byte(answer))
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(tun.Edge.Routes()); got != "[100.96.0.1/32 10.231.0.0/20]" {
		t.Fatalf("routes %s", got)
	}
	plain, _ := Parse([]byte(Answer))
	if got := fmt.Sprint(plain.Edge.Routes()); got != "[100.96.0.1/32]" {
		t.Fatalf("routes without routed networks %s", got)
	}
	// Saved without routed networks, the file keeps the old shape.
	path := filepath.Join(t.TempDir(), "tunnel.json")
	if err := Save(path, plain); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	if strings.Contains(string(data), "routedCidrs") {
		t.Fatalf("saved %s", data)
	}
}

func TestABadRoutedNetworkIsRefused(t *testing.T) {
	for _, routed := range []string{
		`["10.231.0.1/20"]`, `["10.231.0.0"]`, `["fd00::/8"]`, `["10.0.0.0/7"]`,
		`["100.96.0.0/16"]`, `["10.231.0.0/20", "10.231.4.0/24"]`,
	} {
		answer := strings.Replace(Answer, `"domain": "wohlben.eu"`, `"domain": "wohlben.eu", "routedCidrs": `+routed, 1)
		if _, err := Parse([]byte(answer)); err == nil || !strings.Contains(err.Error(), "edge.routedCidrs") {
			t.Fatalf("%s: %v", routed, err)
		}
	}
}

func TestAnUnusableAnswerNamesEveryProblem(t *testing.T) {
	_, err := Parse([]byte(`{"peerId":"x","tunnelIp":"10.0.0.1","edge":{"publicKey":"nope","tunnelCidr":"100.96.0.0/24","dnsAddress":"100.96.0.1","listenPort":0,"mtu":1380,"domain":"d"}}`))
	if err == nil {
		t.Fatal("accepted")
	}
	for _, want := range []string{"tunnelIp 10.0.0.1 is outside", "edge.public key", "no edge.publicAddress", "listenPort 0"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%q does not name %q", err, want)
		}
	}
}

func TestSaveAndLoadRoundTripAt0600(t *testing.T) {
	tun, _ := Parse([]byte(Answer))
	path := filepath.Join(t.TempDir(), "tunnel.json")
	if err := Save(path, tun); err != nil {
		t.Fatal(err)
	}
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", info.Mode().Perm())
	}
	back, err := Load(path)
	if err != nil || !reflect.DeepEqual(back, tun) {
		t.Fatalf("loaded %+v, %v", back, err)
	}

	// Load missing & corrupt files + Parse non-JSON + Validate every missing field
	if _, err := Load(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Fatal("expected missing file error")
	}
	badPath := filepath.Join(t.TempDir(), "bad.json")
	_ = os.WriteFile(badPath, []byte("{not-json"), 0o600)
	if _, err := Load(badPath); err == nil {
		t.Fatal("expected bad json error on Load")
	}
	if err := (Tunnel{Edge: Edge{TunnelCIDR: "bad", MTU: 100}}).Validate(); err == nil {
		t.Fatal("expected Validate errors for empty/invalid Tunnel")
	}
}
