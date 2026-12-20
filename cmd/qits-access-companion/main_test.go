package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"qits.wohlben.eu/qits-network-access-goservice/internal/client/keys"
	"qits.wohlben.eu/qits-network-access-goservice/internal/client/tunnel"
)

// answer is the getPeerTunnel golden master's body: what GET /peers/{id}/tunnel answers.
const answer = `{
  "peerId": "00000000-0000-4000-8000-000000000001",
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

func companion(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := dispatch(args, strings.NewReader(stdin), &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestKeygenCreatesTheKeyOnceAndPrintsOnlyItsPublicHalf(t *testing.T) {
	state := t.TempDir()
	code, first, _ := companion(t, "", "keygen", "--state", state)
	if code != exitOK {
		t.Fatalf("keygen exit %d", code)
	}
	path := filepath.Join(state, "private.key")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("private.key mode %v, want 0600", info.Mode().Perm())
	}
	private, err := keys.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	public, _ := private.Public()
	if strings.TrimSpace(first) != public.Base64() {
		t.Fatalf("printed %q, want the public key %s", first, public.Base64())
	}
	if strings.Contains(first, private.Base64()) {
		t.Fatal("keygen printed the private key")
	}

	code, second, stderr := companion(t, "", "keygen", "--state", state)
	if code != exitOK || second != first {
		t.Fatalf("a second keygen: exit %d, printed %q, want the same key %q", code, second, first)
	}
	if strings.Contains(stderr, "created") {
		t.Fatalf("a second keygen created a key: %q", stderr)
	}
	again, _ := keys.Load(path)
	if again != private {
		t.Fatal("a second keygen replaced the key")
	}
}

func TestKeygenRefusesToReplaceAnUnreadableKeyFile(t *testing.T) {
	state := t.TempDir()
	path := filepath.Join(state, "private.key")
	os.WriteFile(path, []byte("not a key\n"), 0o600)
	if code, _, _ := companion(t, "", "keygen", "--state", state); code != exitFailed {
		t.Fatalf("exit %d, want %d", code, exitFailed)
	}
	if got, _ := os.ReadFile(path); string(got) != "not a key\n" {
		t.Fatalf("the file was rewritten: %q", got)
	}
}

func TestConfigureKeepsTheTunnelAnswer(t *testing.T) {
	state := t.TempDir()
	if code, _, stderr := companion(t, answer, "configure", "--state", state); code != exitOK {
		t.Fatalf("configure exit %d: %s", code, stderr)
	}
	path := filepath.Join(state, "tunnel.json")
	got, err := tunnel.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.PeerID != "00000000-0000-4000-8000-000000000001" || got.TunnelIP != "100.96.0.10" ||
		got.Edge.ListenPort != 47812 || got.Edge.Domain != "wohlben.eu" {
		t.Fatalf("kept %+v", got)
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
		t.Fatalf("tunnel.json mode %v", info.Mode().Perm())
	}
}

func TestConfigureRefusesAnUnusableAnswerAndWritesNothing(t *testing.T) {
	state := t.TempDir()
	bad := strings.Replace(answer, `"100.96.0.10"`, `"10.0.0.10"`, 1)
	code, _, stderr := companion(t, bad, "configure", "--state", state)
	if code != exitFailed || !strings.Contains(stderr, "outside 100.96.0.0/24") {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	if _, err := os.Stat(filepath.Join(state, "tunnel.json")); !os.IsNotExist(err) {
		t.Fatalf("tunnel.json written: %v", err)
	}
}

func TestRunWithoutStateSaysWhatToRunFirst(t *testing.T) {
	code, _, stderr := companion(t, "", "run", "--state", t.TempDir(), "--listen", "127.0.0.1:0")
	if code != exitFailed || !strings.Contains(stderr, "run `configure` first") {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
}

func TestRunDefaultsAdvertiseTo127001AndACompanionFlagOverridesIt(t *testing.T) {
	// The default, unreached because --state is empty, still has to get past validateAdvertise
	// before run() fails on the missing tunnel.json: a bad default would fail with a different
	// message than "run `configure` first".
	code, _, stderr := companion(t, "", "run", "--state", t.TempDir(), "--listen", "127.0.0.1:0")
	if code != exitFailed || !strings.Contains(stderr, "run `configure` first") {
		t.Fatalf("default advertise: exit %d, stderr %q", code, stderr)
	}

	code, _, stderr = companion(t, "", "run", "--state", t.TempDir(), "--listen", "127.0.0.1:0",
		"--advertise", "not-host-port")
	if code != exitFailed || !strings.Contains(stderr, `--advertise "not-host-port"`) {
		t.Fatalf("bad --advertise: exit %d, stderr %q", code, stderr)
	}

	code, _, stderr = companion(t, "", "run", "--state", t.TempDir(), "--listen", "127.0.0.1:0",
		"--advertise", "203.0.113.1:9")
	if code != exitFailed || !strings.Contains(stderr, "run `configure` first") {
		t.Fatalf("usable --advertise override: exit %d, stderr %q", code, stderr)
	}
}

func TestRunAdvertiseEnvFallbackIsOverriddenByTheFlag(t *testing.T) {
	t.Setenv("QITS_COMPANION_ADVERTISE", "not-host-port")
	code, _, stderr := companion(t, "", "run", "--state", t.TempDir(), "--listen", "127.0.0.1:0")
	if code != exitFailed || !strings.Contains(stderr, `--advertise "not-host-port"`) {
		t.Fatalf("env fallback: exit %d, stderr %q", code, stderr)
	}

	code, _, stderr = companion(t, "", "run", "--state", t.TempDir(), "--listen", "127.0.0.1:0",
		"--advertise", "203.0.113.1:9")
	if code != exitFailed || !strings.Contains(stderr, "run `configure` first") {
		t.Fatalf("flag overrides env: exit %d, stderr %q", code, stderr)
	}
}

func TestUsage(t *testing.T) {
	for _, args := range [][]string{{}, {"up"}, {"keygen", "extra"}, {"configure", "--listen", "x"}} {
		if code, _, _ := companion(t, "", args...); code != exitUsage {
			t.Errorf("%v: exit %d, want %d", args, code, exitUsage)
		}
	}
	if code, out, _ := companion(t, "", "--help"); code != exitOK || !strings.Contains(out, "keygen") {
		t.Fatalf("--help: exit %d, %q", code, out)
	}
}

func TestTheLinkMTUIsUsedWhenUsableAndOtherwiseAWarningAndTheEdgesMTU(t *testing.T) {
	answer, err := tunnel.Parse([]byte(answer))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		value, warning, line string
		mtu                  int
	}{
		{"1380", "", "mtu 1300 (edge 1380, host link 1380 - 80, as passed by the CLI)", 1300},
		{"1500", "", "mtu 1380 (edge 1380, host link 1500 - 80, as passed by the CLI)", 1380},
		{"", "", "mtu 1380 (edge 1380, host link unknown so the edge's MTU is used)", 1380},
		{"abc", `link MTU "abc" is not an integer`, "mtu 1380 (edge 1380, host link unknown so the edge's MTU is used)", 1380},
		{"100", "link MTU 100 is outside 576..9000", "mtu 1380 (edge 1380, host link unknown so the edge's MTU is used)", 1380},
		{"99999", "link MTU 99999 is outside 576..9000", "mtu 1380 (edge 1380, host link unknown so the edge's MTU is used)", 1380},
	} {
		var stderr bytes.Buffer
		mtu, line := chooseMTU(answer, parseLinkMTU(c.value, &stderr))
		if mtu != c.mtu || line != c.line {
			t.Errorf("--link-mtu %q: %d, %q; want %d, %q", c.value, mtu, line, c.mtu, c.line)
		}
		if c.warning == "" && stderr.Len() != 0 || c.warning != "" && !strings.Contains(stderr.String(), "warning: --link-mtu: "+c.warning) {
			t.Errorf("--link-mtu %q: stderr %q, want warning %q", c.value, stderr.String(), c.warning)
		}
	}
}

func TestRunTakesTheLinkMTUFromTheFlagOrTheEnvironmentAndNeverFailsOnIt(t *testing.T) {
	// An unusable value warns and run goes on, to fail on the missing tunnel.json as it would
	// without one.
	code, _, stderr := companion(t, "", "run", "--state", t.TempDir(), "--listen", "127.0.0.1:0", "--link-mtu", "abc")
	if code != exitFailed || !strings.Contains(stderr, `warning: --link-mtu: link MTU "abc"`) ||
		!strings.Contains(stderr, "run `configure` first") {
		t.Fatalf("bad --link-mtu: exit %d, stderr %q", code, stderr)
	}

	t.Setenv("QITS_COMPANION_LINK_MTU", "100")
	code, _, stderr = companion(t, "", "run", "--state", t.TempDir(), "--listen", "127.0.0.1:0")
	if code != exitFailed || !strings.Contains(stderr, "warning: --link-mtu: link MTU 100 is outside") {
		t.Fatalf("bad env: exit %d, stderr %q", code, stderr)
	}

	code, _, stderr = companion(t, "", "run", "--state", t.TempDir(), "--listen", "127.0.0.1:0", "--link-mtu", "1380")
	if code != exitFailed || strings.Contains(stderr, "warning") {
		t.Fatalf("flag overrides env: exit %d, stderr %q", code, stderr)
	}
}
