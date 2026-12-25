package contracts_test

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"testing"

	"github.com/google/uuid"

	certificatesgoldenmasters "qits.wohlben.eu/qits-certificates-golden-masters"
	"qits.wohlben.eu/qits-eventstream-golib"
	idpgoldenmasters "qits.wohlben.eu/qits-idp-golden-masters"
	"qits.wohlben.eu/qits-integrations-golib/contracts"
	"qits.wohlben.eu/qits-integrations-golib/tlscert"
	"qits.wohlben.eu/qits-network-access-goservice/internal/bus"
	"qits.wohlben.eu/qits-network-access-goservice/internal/certificate"
	"qits.wohlben.eu/qits-network-access-goservice/internal/store"
	"qits.wohlben.eu/qits-network-access-goservice/internal/testkit"
	systemgoldenmasters "qits.wohlben.eu/qits-system-golden-masters"
)

// listener finds the durable listener of the bus by its consumer id.
func listener(t *testing.T, env *testkit.Env, id string) eventstream.Listener {
	for _, l := range bus.Listeners(env.Registry, "dev", slog.New(slog.DiscardHandler)) {
		if l.ConsumerID == id {
			return l
		}
	}
	t.Fatalf("no listener %s", id)
	return eventstream.Listener{}
}

// targetDeletedPact is what the network-access-target-deleted listener reads of
// qits-system's TargetDeleted (targetId, targetName), from the payload its
// deleteTarget recorded, through the production listener (bus.Listeners) over
// the booted service's registry and database: a node joined for the payload's
// target must leave the tunnel, its peer revoked. eventId and occurredAt are
// not read.
func targetDeletedPact(t *testing.T) contracts.ConsumerPact {
	gm := contracts.MustReadGoldenMasters(t, systemgoldenmasters.FS, "qits-system-goservice")
	return gm.EventPact(t, "qits-network-access-goservice", contracts.GoldenEvent{
		Event: bus.EventTargetDeleted, State: "a declared target", OperationID: "deleteTarget",
		Listener: bus.TargetDeletedConsumerID,
		Consumes: []string{"targetId", "targetName"},
		Handle: func(ctx context.Context, payload []byte) error {
			var sent struct {
				TargetID   string `json:"targetId"`
				TargetName string `json:"targetName"`
			}
			if err := decode(payload, &sent); err != nil {
				return err
			}
			env := testkit.Start(t, testkit.Options{})
			env.SeedNode(t, sent.TargetID, sent.TargetName, uuid.NewString(), testkit.Key(30), "100.96.0.30")
			if err := listener(t, env, bus.TargetDeletedConsumerID).Handle(ctx, nil, eventstream.Frame{ID: "contract-event", Name: bus.EventTargetDeleted, Payload: string(payload)}); err != nil {
				return err
			}
			active, err := env.Registry.ActivePeerOf(ctx, sent.TargetID)
			if err != nil {
				return err
			}
			if active != nil {
				return fmt.Errorf("the node of the deleted target %s still has the active peer %s", sent.TargetID, active.ID)
			}
			return nil
		},
	})
}

// userDeletedPact is what the network-access-user-deleted listener reads of
// qits-idp's UserDeleted (userId, username), from the payload its deleteUser
// recorded, through the production listener over the booted service: the
// devices the payload's user owns must be revoked.
func userDeletedPact(t *testing.T) contracts.ConsumerPact {
	gm := contracts.MustReadGoldenMasters(t, idpgoldenmasters.FS, "qits-idp-service")
	return gm.EventPact(t, "qits-network-access-goservice", contracts.GoldenEvent{
		Event: bus.EventUserDeleted, State: "an admin signed in to the CLI", OperationID: "deleteUser",
		Listener: bus.UserDeletedConsumerID,
		Consumes: []string{"userId", "username"},
		Handle: func(ctx context.Context, payload []byte) error {
			var sent struct {
				UserID   string `json:"userId"`
				Username string `json:"username"`
			}
			if err := decode(payload, &sent); err != nil {
				return err
			}
			env := testkit.Start(t, testkit.Options{})
			env.SeedDevice(t, uuid.NewString(), "laptop", testkit.Key(31), "100.96.0.31", sent.UserID)
			if err := listener(t, env, bus.UserDeletedConsumerID).Handle(ctx, nil, eventstream.Frame{ID: "contract-event", Name: bus.EventUserDeleted, Payload: string(payload)}); err != nil {
				return err
			}
			left, err := store.New(env.Pool).ListActiveDevicePeersOfOwner(ctx, &sent.UserID)
			if err != nil {
				return err
			}
			if len(left) != 0 {
				return fmt.Errorf("the deleted user %s still owns %d active device peers", sent.UserID, len(left))
			}
			return nil
		},
	})
}

// certificateEventsPact is what the certificate listener reads of the two
// qits-certificates events (kind, serial, names; kind, serial, currentSerial),
// through the production listener (certificate.Listener) and the
// tlscert.Holder behind it. kind is bound exactly: the holder ignores any
// kind but "public". It writes
// pacts/qits-network-access-goservice_qits-certificates-service.json, beside
// the tlscert kit's file, which Merge cannot join to it (another Via).
func certificateEventsPact(t *testing.T) contracts.ConsumerPact {
	gm := contracts.MustReadGoldenMasters(t, certificatesgoldenmasters.FS, "qits-certificates-service")
	return gm.EventPact(t, "qits-network-access-goservice",
		contracts.GoldenEvent{
			Event: tlscert.EventIssued, Scenario: "a-public-certificate-is-issued", Listener: certificate.ListenerID,
			Consumes: []string{"kind", "serial", "names"}, Exact: []string{"kind"},
			Handle: handleCertificateEvent(t, tlscert.EventIssued),
		},
		contracts.GoldenEvent{
			Event: tlscert.EventExpiring, Scenario: "a-holder-keeps-a-superseded-certificate", Listener: certificate.ListenerID,
			Consumes: []string{"kind", "serial", "currentSerial"}, Exact: []string{"kind"},
			Handle: handleCertificateEvent(t, tlscert.EventExpiring),
		},
	)
}

// handleCertificateEvent gives the payload to certificate.Listener over a
// holder that starts with the placeholder and never runs: HandleEvent only
// asks Run to fetch, so nothing is fetched.
func handleCertificateEvent(t *testing.T, name string) func(context.Context, []byte) error {
	return func(ctx context.Context, payload []byte) error {
		holder, err := tlscert.New(tlscert.Options{
			URL:               "https://certificates.invalid/certificates/api/public-certificate",
			Tokens:            noTokens{},
			ServedHosts:       []string{"network-access.qits.example.test"},
			StartWithoutFiles: true,
			Log:               slog.New(slog.DiscardHandler),
		})
		if err != nil {
			t.Fatal(err)
		}
		return certificate.Listener(holder).Handle(ctx, nil, eventstream.Frame{ID: "contract-event", Name: name, Payload: string(payload)})
	}
}

// noTokens is a TokenSource for a holder that never fetches.
type noTokens struct{}

func (noTokens) Token(context.Context) (string, error) { return "", nil }

func decode(payload []byte, into any) error { return json.Unmarshal(payload, into) }
