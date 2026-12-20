package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"qits.wohlben.eu/qits-network-access-goservice/internal/api"
	"qits.wohlben.eu/qits-network-access-goservice/internal/domain"
	"qits.wohlben.eu/qits-network-access-goservice/internal/testkit"
)

func TestMain(m *testing.M) { testkit.Main(m) }

func TestRoleMatrixAndServiceClients(t *testing.T) {
	targetID := "4f2d9c71-8a3e-4b5f-9d6c-7e8f9a0b1c2d"
	nodePeerID := "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d"
	env := testkit.Start(t, testkit.Options{
		Registrations: testkit.FakeChecker{
			Fn: func(_ context.Context, tid, sub string) (string, error) {
				if tid == targetID && sub == "reg-ok" {
					return "node-a", nil
				}
				return "", domain.Forbidden("this registration token is not for this target")
			},
		},
	})
	env.SeedEdge(t)
	env.SeedNode(t, targetID, "node-a", nodePeerID, testkit.Key(4), "100.96.0.11")

	do := func(method, path, token, body string) *http.Response {
		t.Helper()
		var rdr *bytes.Reader
		if body != "" {
			rdr = bytes.NewReader([]byte(body))
		} else {
			rdr = bytes.NewReader(nil)
		}
		req, err := http.NewRequest(method, env.URL+path, rdr)
		if err != nil {
			t.Fatal(err)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// Health & OpenAPI work
	if resp := do("GET", "/network-access/q/health/ready", "", ""); resp.StatusCode != 200 {
		t.Fatalf("health/ready = %d", resp.StatusCode)
	}
	if resp := do("GET", "/network-access/q/openapi", "", ""); resp.StatusCode != 200 {
		t.Fatalf("openapi = %d", resp.StatusCode)
	}

	// Anonymous refused 401
	if resp := do("GET", "/network-access/api/peers", "", ""); resp.StatusCode != 401 {
		t.Fatalf("anonymous GET /peers = %d, want 401", resp.StatusCode)
	}

	// qits:agent can read but cannot write (403)
	agentTok := env.Idp.Mint(t, "agent-1", []string{api.RoleAgent}, nil)
	if resp := do("GET", "/network-access/api/peers", agentTok, ""); resp.StatusCode != 200 {
		t.Fatalf("agent GET /peers = %d, want 200", resp.StatusCode)
	}
	if resp := do("POST", "/network-access/api/peers", agentTok, `{"name":"a","publicKey":"`+testkit.Key(9)+`"}`); resp.StatusCode != 403 {
		t.Fatalf("agent POST /peers = %d, want 403", resp.StatusCode)
	}

	// qits:target-runner with matching context_kind & context_id reads own tunnel, refused for another target or with act claim
	runnerOK := env.Idp.Mint(t, "dyn-runner-1", []string{api.RoleTargetRunner}, map[string]any{
		"context_kind": "target-runner",
		"context_id":   targetID,
	})
	if resp := do("GET", "/network-access/api/nodes/"+targetID+"/tunnel", runnerOK, ""); resp.StatusCode != 200 {
		t.Fatalf("runner own tunnel = %d, want 200", resp.StatusCode)
	}
	runnerAct := env.Idp.Mint(t, "dyn-runner-1", []string{api.RoleTargetRunner}, map[string]any{
		"context_kind": "target-runner",
		"context_id":   targetID,
		"act":          map[string]any{"sub": "someone"},
	})
	if resp := do("GET", "/network-access/api/nodes/"+targetID+"/tunnel", runnerAct, ""); resp.StatusCode != 403 {
		t.Fatalf("runner with act = %d, want 403", resp.StatusCode)
	}

	// Registration token joins own target, refused on wrong subject
	regOK := env.Idp.Mint(t, "reg-ok", []string{api.RoleTargetRunnerRegistration}, nil)
	if resp := do("POST", "/network-access/api/nodes/"+targetID+"/join", regOK, `{"name":"host","publicKey":"`+testkit.Key(4)+`"}`); resp.StatusCode != 200 {
		t.Fatalf("reg join = %d, want 200", resp.StatusCode)
	}
	regBad := env.Idp.Mint(t, "reg-bad", []string{api.RoleTargetRunnerRegistration}, nil)
	if resp := do("POST", "/network-access/api/nodes/"+targetID+"/join", regBad, `{"name":"host","publicKey":"`+testkit.Key(4)+`"}`); resp.StatusCode != 403 {
		t.Fatalf("bad reg join = %d, want 403", resp.StatusCode)
	}

	// Node tunnel binary ETag + 304 + X-Qits-Version
	resp := do("GET", "/network-access/api/nodes/qits-node-tunnel", runnerOK, "")
	if resp.StatusCode != 200 || resp.Header.Get(api.VersionHeader) != testkit.SuiteVersion || resp.Header.Get("ETag") == "" {
		t.Fatalf("getNodeTunnel status=%d version=%q etag=%q", resp.StatusCode, resp.Header.Get(api.VersionHeader), resp.Header.Get("ETag"))
	}
	etag := resp.Header.Get("ETag")
	resp.Body.Close()

	req304, _ := http.NewRequest("GET", env.URL+"/network-access/api/nodes/qits-node-tunnel", nil)
	req304.Header.Set("Authorization", "Bearer "+runnerOK)
	req304.Header.Set("If-None-Match", etag)
	resp304, err := http.DefaultClient.Do(req304)
	if err != nil {
		t.Fatal(err)
	}
	resp304.Body.Close()
	if resp304.StatusCode != 304 || resp304.Header.Get(api.VersionHeader) != testkit.SuiteVersion {
		t.Fatalf("304 check status=%d version=%q", resp304.StatusCode, resp304.Header.Get(api.VersionHeader))
	}

	// Gateway long-poll wakes immediately when a peer is created
	gwTok := env.Idp.ServiceClientToken(t, "qits-gateway")
	resp0 := do("GET", "/network-access/api/private-edges/qits-gateway/peers", gwTok, "")
	var initial api.EdgePeersDto
	_ = json.NewDecoder(resp0.Body).Decode(&initial)
	resp0.Body.Close()

	woke := make(chan api.EdgePeersDto, 1)
	go func() {
		r := do("GET", "/network-access/api/private-edges/qits-gateway/peers?after="+initial.Revision+"&wait=5s", gwTok, "")
		defer r.Body.Close()
		var next api.EdgePeersDto
		_ = json.NewDecoder(r.Body).Decode(&next)
		woke <- next
	}()
	time.Sleep(40 * time.Millisecond)
	adminTok := env.Idp.Mint(t, "alice", []string{api.RoleAdmin}, nil)
	rCreate := do("POST", "/network-access/api/peers", adminTok, `{"name":"deck","publicKey":"`+testkit.Key(99)+`"}`)
	rCreate.Body.Close()
	if rCreate.StatusCode != 201 {
		t.Fatalf("createPeer = %d", rCreate.StatusCode)
	}
	select {
	case next := <-woke:
		if next.Revision == initial.Revision || len(next.Peers) != len(initial.Peers)+1 {
			t.Fatalf("unexpected long-poll answer: %+v", next)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("long-poll did not wake on peer creation")
	}
}
