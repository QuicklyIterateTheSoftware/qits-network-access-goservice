package contracts_test

import (
	"context"
	"slices"
	"testing"

	"qits.wohlben.eu/qits-integrations-golib/contracts"
	"qits.wohlben.eu/qits-network-access-goservice/internal/api"
	"qits.wohlben.eu/qits-network-access-goservice/internal/domain"
	"qits.wohlben.eu/qits-network-access-goservice/internal/testkit"
)

const registrationSubject = "registration-of-the-target"

// TestRoles holds the roles docs/openapi.yml names to the running service. A runner, a registration
// and a service client carry the claims they have on the platform; what the service refuses them
// beyond their role is tested in internal/api.
func TestRoles(t *testing.T) {
	env := testkit.Start(t, testkit.Options{Registrations: testkit.FakeChecker{
		Fn: func(_ context.Context, targetID, subject string) (string, error) {
			if subject != registrationSubject || (targetID != joiningTargetID && targetID != nodeTargetID) {
				return "", domain.Forbidden("this registration token is not for this target")
			}
			return "node-b", nil
		},
	}})
	s := newStates(t, env)
	h := s.handlers()
	client := "qits-gateway" // the service client the state is about

	contracts.CheckRoles(t, contracts.RolesOptions{
		Golden: contracts.GoldenOptions{
			BaseURL: env.URL,
			State: func(t *testing.T, state string) contracts.GoldenState {
				fn, ok := h[state]
				if !ok {
					t.Fatalf("no provider state %q", state)
				}
				res := fn()
				client = "qits-gateway"
				if res.defaultCaller != "" {
					client = res.defaultCaller
				}
				return contracts.GoldenState{Params: res.params, BaseURL: env.URL}
			},
		},
		Authorization: func(t *testing.T, roles ...string) string {
			subject, extra := operatorSubject, map[string]any{}
			if slices.Contains(roles, api.RoleTargetRunner) {
				extra["context_kind"], extra["context_id"] = "target-runner", nodeTargetID
			}
			if slices.Contains(roles, api.RoleTargetRunnerRegistration) {
				subject = registrationSubject
			}
			if slices.Equal(roles, []string{api.RoleSystem}) {
				return "Bearer " + env.Idp.ServiceClientToken(t, client)
			}
			return "Bearer " + env.Idp.Mint(t, subject, roles, extra)
		},
		Exceptions: map[string]string{
			"claimPeer qits:system": "a caller claims only a device it owns; the recorded one belongs to a person",
		},
	})
}
