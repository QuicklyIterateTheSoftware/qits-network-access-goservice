package testkit_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/google/uuid"

	"qits.wohlben.eu/qits-eventstream-golib"
	"qits.wohlben.eu/qits-network-access-goservice/internal/testkit"
)

func TestMain(m *testing.M) { testkit.Main(m) }

func TestKitHelpersAndFixtureLifecycle(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})

	// Discovery + JWKS + token minting.
	resp, err := http.Get(env.Idp.URL + "/.well-known/openid-configuration")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("discovery failed: resp=%v err=%v", resp, err)
	}
	resp.Body.Close()

	resp, err = http.Get(env.Idp.URL + "/jwks")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("jwks failed: resp=%v err=%v", resp, err)
	}
	resp.Body.Close()

	tok := env.Idp.ServiceClientToken(t, "qits-onboarding")
	if tok == "" {
		t.Fatal("expected service client token")
	}
	extraTok := env.Idp.Mint(t, "u-1", []string{"qits:user"}, map[string]any{"context_kind": "TARGET"})
	if extraTok == "" {
		t.Fatal("expected custom minted token")
	}

	// Bus publish, names deduplication, and reset.
	ctx := context.Background()
	_, _ = env.Bus.Publish(ctx, eventstream.Event{ID: "1", Name: "PeerRegistered"})
	_, _ = env.Bus.Publish(ctx, eventstream.Event{ID: "2", Name: "PeerRegistered"})
	_, _ = env.Bus.Publish(ctx, eventstream.Event{ID: "3", Name: "PeerRevoked"})
	if names := env.Bus.Names(); len(names) != 2 {
		t.Fatalf("expected 2 distinct names, got %v", names)
	}
	env.Bus.Reset()
	if len(env.Bus.Names()) != 0 {
		t.Fatalf("expected empty bus after reset")
	}

	// StaticUserNames.
	knownID := uuid.NewString()
	un := testkit.StaticUserNames{Map: map[string]string{knownID: "alice"}}
	if got := un.Of(""); got != nil {
		t.Fatalf("expected nil for empty subject")
	}
	if got := un.Of("not-a-uuid"); got == nil || *got != "not-a-uuid" {
		t.Fatalf("expected literal returned for non-uuid, got %v", got)
	}
	if got := un.Of(knownID); got == nil || *got != "alice" {
		t.Fatalf("expected alice, got %v", got)
	}
	if got := un.Of(uuid.NewString()); got != nil {
		t.Fatalf("expected nil for unknown uuid")
	}

	// FakeChecker default and custom behavior.
	if _, err := (testkit.FakeChecker{}).TargetName(ctx, "t-1", "sub"); err == nil {
		t.Fatal("expected forbidden from empty FakeChecker")
	}
	fc := testkit.FakeChecker{Fn: func(context.Context, string, string) (string, error) { return "ws", nil }}
	if name, err := fc.TargetName(ctx, "t-1", "sub"); err != nil || name != "ws" {
		t.Fatalf("FakeChecker custom: name=%q err=%v", name, err)
	}

	// Seed helpers + Clear.
	env.SeedEdge(t)
	env.SeedGateway(t)
	env.SeedDevice(t, uuid.NewString(), "dev1", testkit.Key(20), "100.96.0.20", "user-1")
	env.SeedEnrolledDevice(t, uuid.NewString(), "dev2", testkit.Key(21), "100.96.0.21", "user-1")
	env.SeedNode(t, uuid.NewString(), "node1", uuid.NewString(), testkit.Key(22), "100.96.0.22")
	env.Clear(t)
}
