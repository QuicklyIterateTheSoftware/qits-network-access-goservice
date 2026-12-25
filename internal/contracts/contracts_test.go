package contracts_test

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/pact-foundation/pact-go/v2/models"
	"github.com/pact-foundation/pact-go/v2/provider"

	certificatesgoldenmasters "qits.wohlben.eu/qits-certificates-golden-masters"
	eventsgoldenmasters "qits.wohlben.eu/qits-events-golden-masters"
	"qits.wohlben.eu/qits-eventstream-golib"
	idpgoldenmasters "qits.wohlben.eu/qits-idp-golden-masters"
	"qits.wohlben.eu/qits-integrations-golib/auth"
	"qits.wohlben.eu/qits-integrations-golib/contracts"
	"qits.wohlben.eu/qits-integrations-golib/tlscert"
	"qits.wohlben.eu/qits-network-access-goservice/internal/api"
	"qits.wohlben.eu/qits-network-access-goservice/internal/bus"
	"qits.wohlben.eu/qits-network-access-goservice/internal/certificate"
	"qits.wohlben.eu/qits-network-access-goservice/internal/idp"
	"qits.wohlben.eu/qits-network-access-goservice/internal/system"
	"qits.wohlben.eu/qits-network-access-goservice/internal/testkit"
	systemgoldenmasters "qits.wohlben.eu/qits-system-golden-masters"
)

func TestMain(m *testing.M) {
	contracts.RoleFindingsFail = true
	testkit.Main(m)
}

func start(t *testing.T) (*testkit.Env, *states) {
	env := testkit.Start(t, testkit.Options{})
	return env, newStates(t, env)
}

func TestOpenAPI(t *testing.T) {
	env, _ := start(t)
	contracts.CheckOpenAPI(t, contracts.OpenAPIOptions{
		Register: func(m contracts.Mux) {
			env.Handler.RegisterDocumented(api.Mux(m))
			// The routes api.New adds beside the operations.
			for _, path := range []string{"health", "health/", "openapi"} {
				m.Handle("/network-access/q/"+path, env.Handler)
			}
		},
	})
}

func TestConsumerPacts(t *testing.T) {
	env, s := start(t)
	handlers := models.StateHandlers{}
	var currentCaller string
	for name, setup := range s.handlers() {
		setup := setup
		handlers[name] = func(setUp bool, _ models.ProviderState) (models.ProviderStateResponse, error) {
			if !setUp {
				return nil, nil
			}
			res := setup()
			currentCaller = res.defaultCaller
			return models.ProviderStateResponse(res.params), nil
		}
	}
	contracts.Verify(t, contracts.Options{
		Golden: golden(t, env, s),
		Request: provider.VerifyRequest{
			ProviderBaseURL: env.URL,
			StateHandlers:   handlers,
			RequestFilter: func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					caller := currentCaller
					p := r.URL.Path
					switch {
					case strings.HasPrefix(p, "/network-access/api/private-edges/") && (r.Method == http.MethodPut || strings.HasSuffix(p, "/peers")):
						caller = "qits-gateway"
					case strings.HasPrefix(p, "/network-access/api/enrollments"):
						if caller == "" {
							caller = "qits-onboarding"
						}
					}
					r.Header.Set("Authorization", s.bearerForApp(caller))
					next.ServeHTTP(w, r)
				})
			},
		},
	})
}

type staticBearer string

func (b staticBearer) Token(context.Context) (string, error) { return string(b), nil }

func bearerFromAuthHeader(v string) staticBearer {
	return staticBearer(strings.TrimSpace(strings.TrimPrefix(v, "Bearer")))
}

func ownPacts(t *testing.T) []contracts.ConsumerPact {
	idpGM := contracts.MustReadGoldenMasters(t, idpgoldenmasters.FS, "qits-idp-service")
	sysGM := contracts.MustReadGoldenMasters(t, systemgoldenmasters.FS, "qits-system-goservice")

	idpSubjects := idpGM.Pact(t, "qits-network-access-goservice", nil,
		contracts.GoldenRow{
			Trigger:        contracts.OnOperation("createPeer"),
			State:          "a person, listed by a service client calling with its bearer",
			OperationID:    "listUserSubjects",
			Client:         "internal/idp.UserNames.refresh",
			RequestHeaders: map[string]string{"Authorization": "{authorization}"},
			Consumes:       []string{"$[*].subject", "$[*].username"},
			Call: func(_ context.Context, base string, op contracts.Operation) error {
				u := idp.NewUserNames(base, bearerFromAuthHeader(op.Params["authorization"]), nil)
				got := u.Of(op.Params["userId"])
				if got == nil || *got == "" {
					return fmt.Errorf("expected username for %s, got nil", op.Params["userId"])
				}
				return nil
			},
		},
	)

	sysReg := sysGM.Pact(t, "qits-network-access-goservice", nil,
		contracts.GoldenRow{
			Trigger:        contracts.OnOperation("joinNode"),
			State:          "target 00000000-0000-4000-8000-000000000001 has registration subject contract-registration-subject",
			OperationID:    "checkTargetRegistration",
			Client:         "internal/system.Client.TargetName",
			RequestHeaders: map[string]string{"Authorization": "{authorization}"},
			Consumes:       []string{"targetId", "targetName"},
			Call: func(ctx context.Context, base string, op contracts.Operation) error {
				c := system.New(base, bearerFromAuthHeader(op.Params["authorization"]), nil)
				name, err := c.TargetName(ctx, op.Params["targetId"], op.Params["subject"])
				if err != nil {
					return err
				}
				if name == "" {
					return fmt.Errorf("expected non-empty targetName")
				}
				return nil
			},
		},
	)

	return contracts.Merge(t,
		contracts.IdpPact(t, idpgoldenmasters.FS, contracts.IdpCalls{
			Discover:        auth.PactDiscover,
			JWKS:            auth.PactJWKS,
			Mint:            auth.PactMint,
			Grant:           auth.PactGrant,
			IntrospectToken: auth.PactIntrospectToken,
		}),
		contracts.EventsPact(t, eventsgoldenmasters.FS, contracts.EventsCalls{
			Publish:  eventstream.PactPublish,
			Body:     eventstream.PactEventBody,
			Newest:   eventstream.PactNewest,
			After:    eventstream.PactAfter,
			PageSize: eventstream.PactPageSize,
			Listeners: []contracts.CatchUpListener{
				{
					ConsumerID:      bus.TargetDeletedConsumerID,
					Names:           []string{bus.EventTargetDeleted},
					ReplayFromEpoch: true,
				},
				{
					ConsumerID:      bus.UserDeletedConsumerID,
					Names:           []string{bus.EventUserDeleted},
					ReplayFromEpoch: true,
				},
				{
					ConsumerID: certificate.ListenerID,
					Names:      certificate.Events,
				},
			},
		}),
		contracts.CertificatesPact(t, certificatesgoldenmasters.FS, contracts.CertificatesCalls{
			Fetch: tlscert.PactFetch,
		}),
		idpSubjects,
		sysReg,
		targetDeletedPact(t),
		userDeletedPact(t),
		certificateEventsPact(t),
	)
}

func TestOwnPacts(t *testing.T) {
	for _, p := range ownPacts(t) {
		p.Run(t)
	}
}

func TestEveryCallHasAPact(t *testing.T) {
	contracts.Guard(t, contracts.GuardOptions{
		Pacts: ownPacts(t),
		Excluded: map[string]string{
			"cmd/qits-node-tunnel.joiner.post":       "Remote node CLI helper calling this service's own POST /network-access/api/nodes/{targetId}/join, not a server outbound call",
			"cmd/qits-node-tunnel.joiner.postRedeem": "Remote node CLI helper redeeming a bootstrap token at qits-onboarding, not a server outbound call",
		},
	})
}
