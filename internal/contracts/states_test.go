package contracts_test

import (
	"testing"

	"qits.wohlben.eu/qits-network-access-goservice/internal/api"
	"qits.wohlben.eu/qits-network-access-goservice/internal/testkit"
)

const (
	stateAnAnnouncedPrivateEdge         = "an announced private edge"
	stateADevicePeer                    = "a device peer behind an announced private edge"
	stateADeviceWithAnApp               = "a device with a WireGuard app behind an announced private edge"
	stateAJoinedNode                    = "a joined node"
	stateATargetToJoin                  = "a target to join behind an announced private edge"
	stateADevicePeerBehindGateway       = "a device peer behind a gateway that routes the overlay"
	stateAWorkstationToConnect          = "a workstation to connect behind an announced private edge"
	stateADeviceToEnroll                = "a device to enroll behind an announced private edge"
	stateAnEnrolledDevice               = "an enrolled device peer behind an announced private edge"
	stateNoEdgeYet                      = "no private edge has reported itself"
	stateAnEnrolledDeviceAnotherClient  = "an enrolled device peer asked about by a service client other than qits-onboarding"

	operatorSubject = "operator"
	enrolledOwner   = "7c1d2e3f-4a5b-4c6d-8e7f-9a0b1c2d3e4f"
	newOwner        = "8d2e3f4a-5b6c-4d7e-9f80-a1b2c3d4e5f6"

	devicePeerID    = "0e6b4f39-6f0e-4a55-9a1e-0c3a1e7c2a11"
	nodeTargetID    = "4f2d9c71-8a3e-4b5f-9d6c-7e8f9a0b1c2d"
	joiningTargetID = "6e5d4c3b-2a19-4f8e-b7d6-c5b4a3928170"
	nodePeerID      = "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d"
	enrolledPeerID  = "5b4a3c2d-1e0f-4a9b-8c7d-6e5f4a3b2c1d"
)

type stateResult struct {
	params        map[string]any
	defaultCaller string // empty = operator (qits:admin); otherwise service client application name
}

type states struct {
	t            testing.TB
	env          *testkit.Env
	operatorTok  string
	gatewayTok   string
	onboardingTk string
	otherClient  string
}

func newStates(t testing.TB, env *testkit.Env) *states {
	return &states{
		t:            t,
		env:          env,
		operatorTok:  "Bearer " + env.Idp.Mint(t, operatorSubject, []string{api.RoleAdmin}, nil),
		gatewayTok:   "Bearer " + env.Idp.ServiceClientToken(t, "qits-gateway"),
		onboardingTk: "Bearer " + env.Idp.ServiceClientToken(t, "qits-onboarding"),
		otherClient:  "Bearer " + env.Idp.ServiceClientToken(t, "qits-ci"),
	}
}

func (s *states) bearerForApp(app string) string {
	switch app {
	case "qits-gateway":
		return s.gatewayTok
	case "qits-onboarding":
		return s.onboardingTk
	case "qits-ci":
		return s.otherClient
	default:
		return s.operatorTok
	}
}

func (s *states) handlers() map[string]func() stateResult {
	return map[string]func() stateResult{
		stateAnAnnouncedPrivateEdge: func() stateResult {
			s.env.Clear(s.t)
			s.env.SeedEdge(s.t)
			return stateResult{params: map[string]any{"publicKey": testkit.Key(2)}}
		},
		stateAWorkstationToConnect: func() stateResult {
			s.env.Clear(s.t)
			s.env.SeedEdge(s.t)
			return stateResult{params: map[string]any{"publicKey": testkit.Key(2)}}
		},
		stateADevicePeer: func() stateResult {
			s.env.Clear(s.t)
			s.env.SeedEdge(s.t)
			s.env.SeedDevice(s.t, devicePeerID, "laptop", testkit.Key(3), "100.96.0.10", operatorSubject)
			return stateResult{params: map[string]any{"peerId": devicePeerID}}
		},
		stateADeviceWithAnApp: func() stateResult {
			s.env.Clear(s.t)
			s.env.SeedEdge(s.t)
			s.env.SeedDevice(s.t, devicePeerID, "phone", testkit.Key(3), "100.96.0.10", operatorSubject)
			return stateResult{params: map[string]any{"peerId": devicePeerID}}
		},
		stateAJoinedNode: func() stateResult {
			s.env.Clear(s.t)
			s.env.SeedEdge(s.t)
			s.env.SeedNode(s.t, nodeTargetID, "node-a", nodePeerID, testkit.Key(4), "100.96.0.11")
			return stateResult{params: map[string]any{"peerId": nodePeerID, "targetId": nodeTargetID}}
		},
		stateATargetToJoin: func() stateResult {
			s.env.Clear(s.t)
			s.env.SeedEdge(s.t)
			return stateResult{params: map[string]any{"targetId": joiningTargetID}}
		},
		stateADevicePeerBehindGateway: func() stateResult {
			s.env.Clear(s.t)
			s.env.SeedEdge(s.t)
			s.env.SeedGateway(s.t)
			s.env.SeedDevice(s.t, devicePeerID, "laptop", testkit.Key(3), "100.96.0.10", operatorSubject)
			return stateResult{params: map[string]any{"peerId": devicePeerID}}
		},
		stateADeviceToEnroll: func() stateResult {
			s.env.Clear(s.t)
			s.env.SeedEdge(s.t)
			return stateResult{
				params:        map[string]any{"ownerUserId": enrolledOwner, "publicKey": testkit.Key(6)},
				defaultCaller: "qits-onboarding",
			}
		},
		stateAnEnrolledDevice: func() stateResult {
			s.env.Clear(s.t)
			s.env.SeedEdge(s.t)
			s.env.SeedEnrolledDevice(s.t, enrolledPeerID, "phone", testkit.Key(6), "100.96.0.10", enrolledOwner)
			return stateResult{
				params: map[string]any{
					"ownerUserId": enrolledOwner,
					"peerId":      enrolledPeerID,
					"publicKey":   testkit.Key(6),
				},
				defaultCaller: "qits-onboarding",
			}
		},
		stateNoEdgeYet: func() stateResult {
			s.env.Clear(s.t)
			return stateResult{
				params:        map[string]any{"ownerUserId": enrolledOwner, "publicKey": testkit.Key(6)},
				defaultCaller: "qits-onboarding",
			}
		},
		stateAnEnrolledDeviceAnotherClient: func() stateResult {
			s.env.Clear(s.t)
			s.env.SeedEdge(s.t)
			s.env.SeedEnrolledDevice(s.t, enrolledPeerID, "phone", testkit.Key(6), "100.96.0.10", enrolledOwner)
			return stateResult{
				params: map[string]any{
					"ownerUserId": enrolledOwner,
					"peerId":      enrolledPeerID,
					"publicKey":   testkit.Key(6),
				},
				defaultCaller: "qits-ci",
			}
		},
	}
}
