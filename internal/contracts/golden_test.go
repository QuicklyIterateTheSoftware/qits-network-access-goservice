package contracts_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"qits.wohlben.eu/qits-integrations-golib/contracts"
	"qits.wohlben.eu/qits-network-access-goservice/internal/testkit"
)

var allOperations = []string{
	"getCompanion",
	"enrollPeer",
	"handOverPeer",
	"getNodes",
	"getNodeTunnel",
	"getNode",
	"joinNode",
	"getNodeTunnelAnswer",
	"getPeers",
	"getPeerLists",
	"createPeer",
	"getPeer",
	"getPeerAppConfig",
	"claimPeer",
	"getPeerConfig",
	"revokePeer",
	"getPeerTunnel",
	"getPrivateEdge",
	"reportPrivateEdge",
	"deletePrivateEdge",
	"getEdgePeers",
}

// goldenAdapter wraps the real server so text/plain (WireGuard configs) and
// application/octet-stream (qits-node-tunnel stand-in) responses are encoded
// as a JSON string for contracts.CheckGoldenMasters, matching Java's
// GoldenMasterRecordingTest (TextNode.valueOf(raw)).
func goldenAdapter(t *testing.T, target string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		req, err := http.NewRequestWithContext(r.Context(), r.Method, target+r.URL.RequestURI(), r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		for k, vals := range r.Header {
			for _, v := range vals {
				req.Header.Add(k, v)
			}
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		raw, err := io.ReadAll(resp.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		ct := resp.Header.Get("Content-Type")
		for k, vals := range resp.Header {
			if strings.EqualFold(k, "Content-Length") {
				continue
			}
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
		if len(raw) > 0 && (strings.HasPrefix(ct, "text/") || strings.HasPrefix(ct, "application/octet-stream")) {
			w.Header().Set("Content-Type", "application/json")
			encoded, _ := json.Marshal(string(raw))
			w.WriteHeader(resp.StatusCode)
			_, _ = w.Write(encoded)
			return
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(raw)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// golden is how the recorded states and operations are replayed, for the
// recording and for the verification of a consumer's pact of an event.
func golden(t *testing.T, env *testkit.Env, s *states) contracts.GoldenOptions {
	adapterURL := goldenAdapter(t, env.URL)
	h := s.handlers()
	var currentCaller string

	return contracts.GoldenOptions{
		Operations: allOperations,
		State: func(t *testing.T, state string) contracts.GoldenState {
			fn, ok := h[state]
			if !ok {
				t.Fatalf("no provider state %q", state)
			}
			res := fn()
			currentCaller = res.defaultCaller
			return contracts.GoldenState{
				Params:  res.params,
				BaseURL: adapterURL,
			}
		},
		Prepare: func(r *http.Request) {
			if r.Header.Get("Authorization") != "" {
				return
			}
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
		},
		PublishedEvents: func() []contracts.PublishedEvent {
			var out []contracts.PublishedEvent
			for _, e := range env.Bus.Take() {
				out = append(out, contracts.PublishedEvent{Name: e.Name, Payload: e.Payload})
			}
			return out
		},
	}
}

func TestGoldenMasters(t *testing.T) {
	env, s := start(t)
	contracts.CheckGoldenMasters(t, golden(t, env, s))
}
