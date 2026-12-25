package main

import (
	"crypto/ed25519"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"qits.wohlben.eu/qits-integrations-golib/downloadkey"
	"qits.wohlben.eu/qits-network-access-goservice/internal/client/keys"
	"qits.wohlben.eu/qits-network-access-goservice/internal/client/tunnel"
)

const onboardingToken = "qits_onb_t_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

// createdWithExtras is the live server's 201 for a target token: the tunnel answer plus kind and next.
func createdWithExtras(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	body := strings.TrimSuffix(strings.TrimSpace(answer), "}") + `,"kind":"target","next":{"targetId":"` + target + `"}}`
	_, _ = io.WriteString(w, body)
}

func refuse(status int, body string) func(http.ResponseWriter) {
	return func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}
}

func TestRedeemBuysATunnelWithTheTokenFromTheEnvironment(t *testing.T) {
	h, base := newHarness(t, createdWithExtras)
	onb := func(name string) string {
		if name == onboardingTokenEnv {
			return onboardingToken
		}
		return ""
	}
	if code := h.j.redeem([]string{"--url", base + "/"}, onb); code != exitJoined {
		t.Fatalf("exit %d: %s", code, h.stderr.String())
	}
	if h.request.Method != http.MethodPost || h.request.URL.Path != "/network-access/redeem" {
		t.Fatalf("asked %s %s", h.request.Method, h.request.URL.Path)
	}
	if got := h.request.Header.Get("Authorization"); got != "" {
		t.Fatalf("Authorization %q, want none", got)
	}
	if h.body.Name != "node-7" {
		t.Fatalf("name %q", h.body.Name)
	}
	private, err := keys.Load(filepath.Join(h.j.dir, "private.key"))
	if err != nil {
		t.Fatal(err)
	}
	public, _ := private.Public()
	if h.body.PublicKey != public.Base64() {
		t.Fatalf("sent %q, key file has %q", h.body.PublicKey, public.Base64())
	}
	saved, err := tunnel.Load(filepath.Join(h.j.dir, "tunnel.json"))
	if err != nil || saved.TunnelIP != "100.96.0.10" {
		t.Fatalf("tunnel.json %+v, %v", saved, err)
	}
	unit, _ := os.ReadFile(h.j.unitPath)
	if string(unit) != unitFile() {
		t.Fatalf("unit %q", unit)
	}
	if want := "daemon-reload|enable --now qits-node-tunnel"; strings.Join(h.calls, "|") != want {
		t.Fatalf("systemctl %v", h.calls)
	}
	if strings.Contains(h.stdout.String()+h.stderr.String(), onboardingToken) {
		t.Fatal("the token was printed")
	}
}

func TestRedeemTakesTheTokenAndNameFromFlags(t *testing.T) {
	h, base := newHarness(t, createdWithExtras)
	if code := h.j.redeem([]string{"--url", base, "--token", onboardingToken, "--name", "lab"}, func(string) string { return "" }); code != exitJoined {
		t.Fatalf("exit %d: %s", code, h.stderr.String())
	}
	if h.body.Name != "lab" {
		t.Fatalf("name %q", h.body.Name)
	}
}

func TestRedeemWithoutATokenOrUrlIsAUsageError(t *testing.T) {
	h, base := newHarness(t, createdWithExtras)
	none := func(string) string { return "" }
	if code := h.j.redeem([]string{"--url", base}, none); code != exitUsage {
		t.Fatalf("no token: exit %d", code)
	}
	if !strings.Contains(h.stderr.String(), onboardingTokenEnv) {
		t.Fatalf("stderr %q", h.stderr.String())
	}
	if code := h.j.redeem([]string{"--token", "x"}, none); code != exitUsage {
		t.Fatalf("no url: exit %d", code)
	}
	if code := h.j.redeem([]string{"--url", "ftp://x", "--token", "x"}, none); code != exitUsage {
		t.Fatalf("bad url: exit %d", code)
	}
	if h.request != nil {
		t.Fatal("a usage error reached the server")
	}
}

func TestRedeemRefusalsAreExitThreeWithAMessageAndNoToken(t *testing.T) {
	for _, c := range []struct {
		status int
		body   string
		want   string
	}{
		{403, `{"error":"token-refused"}`, "the onboarding token was refused (used, expired or revoked); paste a fresh line"},
		{409, `{"error":"name-taken"}`, "is taken"},
		{503, `{"error":"try-again"}`, "try again later"},
		{400, `{"error":"bad-request","detail":"echo ` + onboardingToken + `"}`, "bad-request"},
	} {
		h, base := newHarness(t, refuse(c.status, c.body))
		code := h.j.redeem([]string{"--url", base, "--token", onboardingToken}, func(string) string { return "" })
		if code != exitRefused {
			t.Fatalf("%d: exit %d", c.status, code)
		}
		if !strings.Contains(h.stderr.String(), c.want) {
			t.Fatalf("%d: stderr %q, want %q", c.status, h.stderr.String(), c.want)
		}
		if strings.Contains(h.stdout.String()+h.stderr.String(), onboardingToken) {
			t.Fatalf("%d: the token was printed: %q", c.status, h.stderr.String())
		}
		if _, err := os.Stat(h.j.unitPath); !os.IsNotExist(err) || len(h.calls) != 0 {
			t.Fatalf("%d: a refused redeem installed something", c.status)
		}
	}
}

func TestRedeemUnreachableServerDoesNotQuoteTheToken(t *testing.T) {
	h, _ := newHarness(t, createdWithExtras)
	code := h.j.redeem([]string{"--url", "http://127.0.0.1:1/onboarding", "--token", onboardingToken}, func(string) string { return "" })
	if code != exitRefused || strings.Contains(h.stderr.String(), onboardingToken) {
		t.Fatalf("exit %d, stderr %q", code, h.stderr.String())
	}
}

func TestRedeemNoSystemdIsExitFourBeforeAnythingIsRedeemed(t *testing.T) {
	h, base := newHarness(t, createdWithExtras)
	h.j.systemd = func() bool { return false }
	if code := h.j.redeem([]string{"--url", base, "--token", onboardingToken}, func(string) string { return "" }); code != exitNoSystemd {
		t.Fatalf("exit %d", code)
	}
	if h.request != nil {
		t.Fatal("redeemed on a host that cannot keep the tunnel up")
	}
}

// downloadKey is a well-formed (135-character) download key from a throwaway issuer.
var downloadKey = func() string {
	_, priv, _ := ed25519.GenerateKey(nil)
	return downloadkey.Issue(priv, downloadkey.NewID(), time.Now().Add(time.Hour))
}()

func redeemWith(t *testing.T, token string, env map[string]string) *harness {
	t.Helper()
	h, base := newHarness(t, createdWithExtras)
	code := h.j.redeem([]string{"--url", base, "--token", token}, func(n string) string { return env[n] })
	if code != exitJoined {
		t.Fatalf("exit %d: %s", code, h.stderr.String())
	}
	if out := h.stdout.String() + h.stderr.String(); strings.Contains(out, downloadKey) || strings.Contains(out, token) {
		t.Fatal("the key or token was printed")
	}
	return h
}

func TestRedeemSendsTheKeyFromANewShapeToken(t *testing.T) {
	h := redeemWith(t, "qits_onb_t_"+downloadKey+"~secretsecretsecret", nil)
	if got := h.request.Header.Get("Qits-Key"); got != downloadKey {
		t.Fatalf("Qits-Key %q, want the token's key", got)
	}
}

func TestRedeemSendsNoKeyForAnOldShapeToken(t *testing.T) {
	h := redeemWith(t, onboardingToken, nil)
	if _, present := h.request.Header["Qits-Key"]; present {
		t.Fatal("Qits-Key sent for an old-shape token")
	}
}

func TestRedeemFallsBackToTheKeyEnvironment(t *testing.T) {
	h := redeemWith(t, onboardingToken, map[string]string{onboardingKeyEnv: downloadKey})
	if got := h.request.Header.Get("Qits-Key"); got != downloadKey {
		t.Fatalf("Qits-Key %q, want the environment's key", got)
	}
}

func TestRedeemRefusesAMalformedKeyEnvironment(t *testing.T) {
	h, base := newHarness(t, createdWithExtras)
	code := h.j.redeem([]string{"--url", base, "--token", onboardingToken}, func(n string) string {
		if n == onboardingKeyEnv {
			return "qk1.short"
		}
		return ""
	})
	if code != exitUsage || h.request != nil {
		t.Fatalf("exit %d, request %v", code, h.request)
	}
}
