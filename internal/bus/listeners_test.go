package bus_test

import (
	"context"
	"testing"

	"qits.wohlben.eu/qits-eventstream-golib"
	"qits.wohlben.eu/qits-network-access-goservice/internal/bus"
	"qits.wohlben.eu/qits-network-access-goservice/internal/domain"
	"qits.wohlben.eu/qits-network-access-goservice/internal/testkit"
)

func TestMain(m *testing.M) { testkit.Main(m) }

func TestDurableListeners(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	ctx := context.Background()

	userID := "7c1d2e3f-4a5b-4c6d-8e7f-9a0b1c2d3e4f"
	targetID := "4f2d9c71-8a3e-4b5f-9d6c-7e8f9a0b1c2d"
	devID := "0e6b4f39-6f0e-4a55-9a1e-0c3a1e7c2a11"
	nodePeerID := "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d"

	env.SeedDevice(t, devID, "laptop", testkit.Key(3), "100.96.0.10", userID)
	env.SeedNode(t, targetID, "node-a", nodePeerID, testkit.Key(4), "100.96.0.11")

	listeners := bus.Listeners(env.Registry, "dev", nil)
	targetL, userL := listeners[0], listeners[1]

	// Environment selection
	if !targetL.Selects(eventstream.Frame{Environment: "dev"}) || targetL.Selects(eventstream.Frame{Environment: "prod"}) {
		t.Fatal("Selects did not filter environment")
	}

	// Bad payload settles cleanly without error
	if err := targetL.Handle(ctx, nil, eventstream.Frame{ID: "e1", Name: bus.EventTargetDeleted, Payload: "{not json"}); err != nil {
		t.Fatalf("bad payload should settle: %v", err)
	}
	if err := targetL.Handle(ctx, nil, eventstream.Frame{ID: "e1b", Name: bus.EventTargetDeleted, Payload: `{"targetId":"not-a-uuid"}`}); err != nil {
		t.Fatalf("bad target uuid should settle: %v", err)
	}
	if err := userL.Handle(ctx, nil, eventstream.Frame{ID: "e2a", Name: bus.EventUserDeleted, Payload: "{not json"}); err != nil {
		t.Fatalf("bad user json should settle: %v", err)
	}
	if err := userL.Handle(ctx, nil, eventstream.Frame{ID: "e2", Name: bus.EventUserDeleted, Payload: `{"userId":"not-a-uuid"}`}); err != nil {
		t.Fatalf("bad uuid should settle: %v", err)
	}
	if !userL.Selects(eventstream.Frame{Environment: "dev"}) || userL.Selects(eventstream.Frame{Environment: "prod"}) {
		t.Fatal("user listener Selects did not filter environment")
	}

	// TargetDeleted revokes node peer & sets deleted_at
	if err := targetL.Handle(ctx, nil, eventstream.Frame{
		ID: "e3", Name: bus.EventTargetDeleted, Payload: `{"targetId":"` + targetID + `","targetName":"node-a"}`,
	}); err != nil {
		t.Fatal(err)
	}
	p, err := env.Registry.Get(ctx, nodePeerID)
	if err != nil || p.Status != domain.StatusRevoked || p.RevokeReason == nil || *p.RevokeReason != domain.ReasonNodeDeleted {
		t.Fatalf("node peer not revoked on TargetDeleted: %+v, %v", p, err)
	}
	n, err := env.Registry.Node(ctx, targetID)
	if err != nil || n.DeletedAt == nil {
		t.Fatalf("node not marked deleted: %+v, %v", n, err)
	}

	// UserDeleted revokes user's device peers
	if err := userL.Handle(ctx, nil, eventstream.Frame{
		ID: "e4", Name: bus.EventUserDeleted, Payload: `{"userId":"` + userID + `","username":"alice"}`,
	}); err != nil {
		t.Fatal(err)
	}
	dp, err := env.Registry.Get(ctx, devID)
	if err != nil || dp.Status != domain.StatusRevoked || dp.RevokeReason == nil || *dp.RevokeReason != domain.ReasonUserDeleted {
		t.Fatalf("device peer not revoked on UserDeleted: %+v, %v", dp, err)
	}
}
