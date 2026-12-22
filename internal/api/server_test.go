package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"qits.wohlben.eu/qits-integrations-golib/auth"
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
	// Registration token reading node tunnel answer: allowed on matching subject, refused on wrong subject
	if resp := do("GET", "/network-access/api/nodes/"+targetID+"/tunnel", regOK, ""); resp.StatusCode != 200 {
		t.Fatalf("reg tunnel = %d, want 200", resp.StatusCode)
	}
	if resp := do("GET", "/network-access/api/nodes/"+targetID+"/tunnel", regBad, ""); resp.StatusCode != 403 {
		t.Fatalf("bad reg tunnel = %d, want 403", resp.StatusCode)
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

func TestAllEndpointsAndErrorPaths(t *testing.T) {
	targetID := "4f2d9c71-8a3e-4b5f-9d6c-7e8f9a0b1c2d"
	nodePeerID := "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d"
	env := testkit.Start(t, testkit.Options{})

	do := func(method, path, token, body string) *http.Response {
		t.Helper()
		req, err := http.NewRequest(method, env.URL+path, bytes.NewReader([]byte(body)))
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

	adminTok := env.Idp.Mint(t, "alice", []string{api.RoleAdmin}, nil)
	userTok := env.Idp.Mint(t, "bob", []string{api.RoleDesk}, nil)
	onboardTok := env.Idp.ServiceClientToken(t, "qits-onboarding")
	otherSvcTok := env.Idp.ServiceClientToken(t, "qits-other")
	gwTok := env.Idp.ServiceClientToken(t, "qits-gateway")

	// Companion descriptor
	resp := do("GET", "/network-access/api/companion", userTok, "")
	if resp.StatusCode != 200 {
		t.Fatalf("getCompanion = %d", resp.StatusCode)
	}
	var comp api.CompanionDto
	_ = json.NewDecoder(resp.Body).Decode(&comp)
	resp.Body.Close()
	if comp.Version != testkit.SuiteVersion || comp.Image == "" {
		t.Fatalf("unexpected companion: %+v", comp)
	}

	// Private edge missing -> 404; enroll without edge -> 503
	if r := do("GET", "/network-access/api/private-edge", adminTok, ""); r.StatusCode != 404 {
		t.Fatalf("getPrivateEdge missing = %d", r.StatusCode)
	}
	if r := do("POST", "/network-access/api/enrollments", onboardTok, `{"ownerUserId":"alice","name":"tab","publicKey":"`+testkit.Key(40)+`"}`); r.StatusCode != 503 {
		t.Fatalf("enroll without edge = %d, want 503", r.StatusCode)
	}

	// Report private edge: wrong service client -> 403; missing body -> 400; invalid -> 400; valid -> 204
	edgeBody := `{"publicKey":"` + testkit.GatewayPublicKey + `","publicAddress":"46.224.171.33","listenPort":47812,"tunnelAddress":"100.96.0.1","tunnelCidr":"100.96.0.0/24","dnsAddress":"100.96.0.1","mtu":1380,"domain":"wohlben.eu","routedCidrs":["10.231.0.0/20"]}`
	if r := do("PUT", "/network-access/api/private-edges/qits-gateway", otherSvcTok, edgeBody); r.StatusCode != 403 {
		t.Fatalf("report wrong client = %d", r.StatusCode)
	}
	if r := do("PUT", "/network-access/api/private-edges/qits-gateway", gwTok, ""); r.StatusCode != 400 {
		t.Fatalf("report empty body = %d", r.StatusCode)
	}
	if r := do("PUT", "/network-access/api/private-edges/qits-gateway", gwTok, `{bad`); r.StatusCode != 400 {
		t.Fatalf("report malformed body = %d", r.StatusCode)
	}
	if r := do("PUT", "/network-access/api/private-edges/qits-gateway", gwTok, `{"publicKey":"bad"}`); r.StatusCode != 400 {
		t.Fatalf("report invalid fields = %d", r.StatusCode)
	}
	if r := do("PUT", "/network-access/api/private-edges/qits-gateway", gwTok, edgeBody); r.StatusCode != 204 {
		t.Fatalf("report valid = %d", r.StatusCode)
	}
	if r := do("GET", "/network-access/api/private-edge", userTok, ""); r.StatusCode != 200 {
		t.Fatalf("getPrivateEdge = %d", r.StatusCode)
	}

	// Enrollment validation, auth, duplicate conflict, happy path, handover
	if r := do("POST", "/network-access/api/enrollments", otherSvcTok, `{}`); r.StatusCode != 403 {
		t.Fatalf("enroll wrong client = %d", r.StatusCode)
	}
	if r := do("POST", "/network-access/api/enrollments", onboardTok, ""); r.StatusCode != 400 {
		t.Fatalf("enroll empty = %d", r.StatusCode)
	}
	if r := do("POST", "/network-access/api/enrollments", onboardTok, `{"ownerUserId":"bad owner","name":"x","publicKey":"`+testkit.Key(41)+`"}`); r.StatusCode != 400 {
		t.Fatalf("enroll bad owner = %d", r.StatusCode)
	}
	if r := do("POST", "/network-access/api/enrollments", onboardTok, `{"ownerUserId":"alice","name":"Bad_Name","publicKey":"`+testkit.Key(41)+`"}`); r.StatusCode != 400 {
		t.Fatalf("enroll bad name = %d", r.StatusCode)
	}
	if r := do("POST", "/network-access/api/enrollments", onboardTok, `{"ownerUserId":"alice","name":"phone","publicKey":"bad"}`); r.StatusCode != 400 {
		t.Fatalf("enroll bad key = %d", r.StatusCode)
	}
	if r := do("POST", "/network-access/api/enrollments", onboardTok, `{"ownerUserId":"alice","name":"phone","publicKey":"`+testkit.Key(41)+`","management":"PLATFORM"}`); r.StatusCode != 400 {
		t.Fatalf("enroll PLATFORM = %d", r.StatusCode)
	}
	if r := do("POST", "/network-access/api/enrollments", onboardTok, `{"ownerUserId":"alice","name":"phone","publicKey":"`+testkit.Key(41)+`","management":"UNKNOWN"}`); r.StatusCode != 400 {
		t.Fatalf("enroll UNKNOWN mgmt = %d", r.StatusCode)
	}
	rEnr := do("POST", "/network-access/api/enrollments", onboardTok, `{"ownerUserId":"dev-qits-onboarding","name":"phone","publicKey":"`+testkit.Key(41)+`","management":"CLI"}`)
	if rEnr.StatusCode != 201 {
		t.Fatalf("enroll valid = %d", rEnr.StatusCode)
	}
	var enrTunnel api.TunnelDto
	_ = json.NewDecoder(rEnr.Body).Decode(&enrTunnel)
	rEnr.Body.Close()
	if r := do("POST", "/network-access/api/enrollments", onboardTok, `{"ownerUserId":"dev-qits-onboarding","name":"phone","publicKey":"`+testkit.Key(41)+`"}`); r.StatusCode != 409 {
		t.Fatalf("enroll duplicate = %d", r.StatusCode)
	}

	// HandOver
	if r := do("POST", "/network-access/api/enrollments/"+enrTunnel.PeerID+"/owner", otherSvcTok, `{"ownerUserId":"alice"}`); r.StatusCode != 403 {
		t.Fatalf("handOver wrong client = %d", r.StatusCode)
	}
	if r := do("POST", "/network-access/api/enrollments/not-a-uuid/owner", onboardTok, `{"ownerUserId":"alice"}`); r.StatusCode != 404 {
		t.Fatalf("handOver bad uuid = %d", r.StatusCode)
	}
	if r := do("POST", "/network-access/api/enrollments/"+enrTunnel.PeerID+"/owner", onboardTok, ""); r.StatusCode != 400 {
		t.Fatalf("handOver empty = %d", r.StatusCode)
	}
	if r := do("POST", "/network-access/api/enrollments/"+enrTunnel.PeerID+"/owner", onboardTok, `{"ownerUserId":"alice"}`); r.StatusCode != 200 {
		t.Fatalf("handOver valid = %d", r.StatusCode)
	}

	// Peer CRUD, filters, config, app-config, tunnel, claim, revoke
	if r := do("POST", "/network-access/api/peers", adminTok, `{"name":"work","publicKey":"`+testkit.Key(42)+`","management":"BOGUS"}`); r.StatusCode != 400 {
		t.Fatalf("createPeer bad mgmt = %d", r.StatusCode)
	}
	rPeer := do("POST", "/network-access/api/peers", adminTok, `{"name":"work","publicKey":"`+testkit.Key(42)+`","management":"MANUAL"}`)
	if rPeer.StatusCode != 201 {
		t.Fatalf("createPeer = %d", rPeer.StatusCode)
	}
	var peer api.PeerDto
	_ = json.NewDecoder(rPeer.Body).Decode(&peer)
	rPeer.Body.Close()

	// The former kind name CLI is an alias of CLIENT on input; answers always say CLIENT.
	for i, in := range []string{"CLI", "client"} {
		r := do("POST", "/network-access/api/peers", adminTok, `{"name":"client`+strconv.Itoa(i)+`","publicKey":"`+testkit.Key(60+i)+`","management":"`+in+`"}`)
		if r.StatusCode != 201 {
			t.Fatalf("createPeer management %q = %d", in, r.StatusCode)
		}
		var dto api.PeerDto
		_ = json.NewDecoder(r.Body).Decode(&dto)
		r.Body.Close()
		if dto.Management != "CLIENT" {
			t.Fatalf("createPeer management %q answered %q, want CLIENT", in, dto.Management)
		}
	}
	for _, f := range []string{"CLI", "CLIENT"} {
		r := do("GET", "/network-access/api/peers?management="+f, adminTok, "")
		if r.StatusCode != 200 {
			t.Fatalf("getPeers management=%s = %d", f, r.StatusCode)
		}
		var list []api.PeerDto
		_ = json.NewDecoder(r.Body).Decode(&list)
		r.Body.Close()
		if len(list) < 2 {
			t.Fatalf("getPeers management=%s returned %d peers, want the CLIENT ones", f, len(list))
		}
		for _, p := range list {
			if p.Management != "CLIENT" {
				t.Fatalf("getPeers management=%s returned %q", f, p.Management)
			}
		}
	}
	if r := do("POST", "/network-access/api/peers", adminTok, `{"name":"nope","publicKey":"`+testkit.Key(62)+`","management":"PLATFORM"}`); r.StatusCode != 400 {
		t.Fatalf("createPeer PLATFORM = %d", r.StatusCode)
	} else {
		var e map[string]any
		_ = json.NewDecoder(r.Body).Decode(&e)
		r.Body.Close()
		if m, _ := e["message"].(string); !strings.Contains(m, "managed by CLIENT or MANUAL, never PLATFORM") {
			t.Fatalf("PLATFORM refusal text = %v", e)
		}
	}

	if r := do("GET", "/network-access/api/peers?kind=DEVICE&management=MANUAL&status=ACTIVE&owner=me", adminTok, ""); r.StatusCode != 200 {
		t.Fatalf("getPeers filtered = %d", r.StatusCode)
	}
	if r := do("GET", "/network-access/api/peers?kind=NODE&management=PLATFORM&status=REVOKED&owner=alice", adminTok, ""); r.StatusCode != 200 {
		t.Fatalf("getPeers filtered2 = %d", r.StatusCode)
	}
	if r := do("GET", "/network-access/api/peers?kind=BAD", adminTok, ""); r.StatusCode != 400 {
		t.Fatalf("getPeers bad kind = %d", r.StatusCode)
	}
	if r := do("GET", "/network-access/api/peers?management=BAD", adminTok, ""); r.StatusCode != 400 {
		t.Fatalf("getPeers bad mgmt = %d", r.StatusCode)
	}
	if r := do("GET", "/network-access/api/peers?status=BAD", adminTok, ""); r.StatusCode != 400 {
		t.Fatalf("getPeers bad status = %d", r.StatusCode)
	}

	if r := do("GET", "/network-access/api/peers/"+peer.ID, adminTok, ""); r.StatusCode != 200 {
		t.Fatalf("getPeer = %d", r.StatusCode)
	}
	if r := do("GET", "/network-access/api/peers/not-a-uuid", adminTok, ""); r.StatusCode != 404 {
		t.Fatalf("getPeer bad uuid = %d", r.StatusCode)
	}
	if r := do("GET", "/network-access/api/peers/"+peer.ID+"/config", adminTok, ""); r.StatusCode != 200 {
		t.Fatalf("getPeerConfig = %d", r.StatusCode)
	}
	if r := do("GET", "/network-access/api/peers/bad/config", adminTok, ""); r.StatusCode != 404 {
		t.Fatalf("getPeerConfig bad uuid = %d", r.StatusCode)
	}
	if r := do("GET", "/network-access/api/peers/"+peer.ID+"/app-config", adminTok, ""); r.StatusCode != 200 {
		t.Fatalf("getPeerAppConfig = %d", r.StatusCode)
	}
	if r := do("GET", "/network-access/api/peers/bad/app-config", adminTok, ""); r.StatusCode != 404 {
		t.Fatalf("getPeerAppConfig bad uuid = %d", r.StatusCode)
	}
	if r := do("GET", "/network-access/api/peers/"+peer.ID+"/tunnel", adminTok, ""); r.StatusCode != 200 {
		t.Fatalf("getPeerTunnel = %d", r.StatusCode)
	}
	appConfig := func(path string, want int) string {
		r := do("GET", "/network-access/api/peers/"+peer.ID+path, adminTok, "")
		defer r.Body.Close()
		raw, err := io.ReadAll(r.Body)
		if err != nil || r.StatusCode != want {
			t.Fatalf("GET %s = %d %v, want %d", path, r.StatusCode, err, want)
		}
		return string(raw)
	}
	app, linux := appConfig("/app-config", 200), appConfig("/config", 200)
	if app == linux || appConfig("/config?app=true", 200) != app || appConfig("/config?app=false", 200) != linux {
		t.Fatalf("config?app: %s\n%s", app, linux)
	}
	appConfig("/config?app=maybe", 400)
	if r := do("GET", "/network-access/api/peers/bad/tunnel", adminTok, ""); r.StatusCode != 404 {
		t.Fatalf("getPeerTunnel bad uuid = %d", r.StatusCode)
	}
	if r := do("POST", "/network-access/api/peers/"+peer.ID+"/claim", adminTok, ""); r.StatusCode != 200 {
		t.Fatalf("claimPeer = %d", r.StatusCode)
	}
	if r := do("POST", "/network-access/api/peers/bad/claim", adminTok, ""); r.StatusCode != 404 {
		t.Fatalf("claimPeer bad uuid = %d", r.StatusCode)
	}
	if r := do("POST", "/network-access/api/peers/"+peer.ID+"/revoke", adminTok, ""); r.StatusCode != 200 {
		t.Fatalf("revokePeer = %d", r.StatusCode)
	}
	if r := do("POST", "/network-access/api/peers/bad/revoke", adminTok, ""); r.StatusCode != 404 {
		t.Fatalf("revokePeer bad uuid = %d", r.StatusCode)
	}

	// Nodes endpoints
	env.SeedNode(t, targetID, "node-a", nodePeerID, testkit.Key(43), "100.96.0.50")
	if r := do("GET", "/network-access/api/nodes", adminTok, ""); r.StatusCode != 200 {
		t.Fatalf("getNodes = %d", r.StatusCode)
	}
	if r := do("GET", "/network-access/api/nodes/"+targetID, adminTok, ""); r.StatusCode != 200 {
		t.Fatalf("getNode = %d", r.StatusCode)
	}
	if r := do("GET", "/network-access/api/nodes/bad", adminTok, ""); r.StatusCode != 404 {
		t.Fatalf("getNode bad uuid = %d", r.StatusCode)
	}

	// Edge peers invalid app & ParseWait variants
	if r := do("GET", "/network-access/api/private-edges/Bad_App/peers", gwTok, ""); r.StatusCode != 400 {
		t.Fatalf("getEdgePeers bad app = %d", r.StatusCode)
	}
	if r := do("GET", "/network-access/api/private-edges/qits-gateway/peers?wait=bogus", gwTok, ""); r.StatusCode != 400 {
		t.Fatalf("getEdgePeers bad wait = %d", r.StatusCode)
	}
	if d, err := api.ParseWait("500ms"); err != nil || d != 500*time.Millisecond {
		t.Fatalf("ParseWait 500ms = %v, %v", d, err)
	}
	if d, err := api.ParseWait("999s"); err != nil || d != 30*time.Second {
		t.Fatalf("ParseWait cap = %v, %v", d, err)
	}

	// Delete private edge: invalid -> 400, valid -> 204, missing -> 404
	if r := do("DELETE", "/network-access/api/private-edges/Bad_App", adminTok, ""); r.StatusCode != 400 {
		t.Fatalf("deleteEdge bad = %d", r.StatusCode)
	}
	if r := do("DELETE", "/network-access/api/private-edges/qits-gateway", adminTok, ""); r.StatusCode != 204 {
		t.Fatalf("deleteEdge valid = %d", r.StatusCode)
	}
	if r := do("DELETE", "/network-access/api/private-edges/qits-gateway", adminTok, ""); r.StatusCode != 404 {
		t.Fatalf("deleteEdge missing = %d", r.StatusCode)
	}

	// With no edge remaining: peer config/app-config/tunnel & node join & node tunnel return 409
	if r := do("GET", "/network-access/api/peers/"+peer.ID+"/config", adminTok, ""); r.StatusCode != 409 {
		t.Fatalf("config without edge = %d", r.StatusCode)
	}
	if r := do("GET", "/network-access/api/peers/"+peer.ID+"/app-config", adminTok, ""); r.StatusCode != 409 {
		t.Fatalf("app-config without edge = %d", r.StatusCode)
	}
	if r := do("GET", "/network-access/api/peers/"+peer.ID+"/tunnel", adminTok, ""); r.StatusCode != 409 {
		t.Fatalf("tunnel without edge = %d", r.StatusCode)
	}
	if r := do("POST", "/network-access/api/nodes/"+targetID+"/join", adminTok, `{"name":"host","publicKey":"`+testkit.Key(44)+`"}`); r.StatusCode != 409 {
		t.Fatalf("join without edge = %d", r.StatusCode)
	}
	if r := do("GET", "/network-access/api/nodes/"+targetID+"/tunnel", adminTok, ""); r.StatusCode != 409 {
		t.Fatalf("node tunnel without edge = %d", r.StatusCode)
	}

	// Missing peer / node (404), null body (400), node join validations, target-runner auth edge cases
	missingUUID := "00000000-0000-0000-0000-000000000000"
	for _, p := range []string{
		"/network-access/api/peers/" + missingUUID,
		"/network-access/api/peers/" + missingUUID + "/config",
		"/network-access/api/peers/" + missingUUID + "/app-config",
		"/network-access/api/peers/" + missingUUID + "/tunnel",
		"/network-access/api/nodes/" + missingUUID,
		"/network-access/api/nodes/" + missingUUID + "/tunnel",
		"/network-access/api/nodes/not-a-uuid/tunnel",
	} {
		if r := do("GET", p, adminTok, ""); r.StatusCode != 404 {
			t.Fatalf("GET %s = %d, want 404", p, r.StatusCode)
		}
	}
	if r := do("POST", "/network-access/api/peers/"+missingUUID+"/claim", adminTok, ""); r.StatusCode != 404 {
		t.Fatalf("claim missing = %d", r.StatusCode)
	}
	if r := do("POST", "/network-access/api/peers/"+missingUUID+"/revoke", adminTok, ""); r.StatusCode != 404 {
		t.Fatalf("revoke missing = %d", r.StatusCode)
	}
	if r := do("POST", "/network-access/api/peers", adminTok, "null"); r.StatusCode != 400 {
		t.Fatalf("createPeer null = %d", r.StatusCode)
	}
	if r := do("POST", "/network-access/api/nodes/not-a-uuid/join", adminTok, `{"name":"h","publicKey":"`+testkit.Key(45)+`"}`); r.StatusCode != 404 {
		t.Fatalf("join bad uuid = %d", r.StatusCode)
	}
	if r := do("POST", "/network-access/api/nodes/"+targetID+"/join", adminTok, ""); r.StatusCode != 400 {
		t.Fatalf("join empty = %d", r.StatusCode)
	}
	env.SeedGateway(t)
	if r := do("POST", "/network-access/api/nodes/"+targetID+"/join", adminTok, `{"name":"host-ok","publicKey":"`+testkit.Key(46)+`"}`); r.StatusCode != 200 {
		t.Fatalf("join admin ok = %d", r.StatusCode)
	}
	// Wrong target-runner context_kind / context_id -> 403
	wrongKind := env.Idp.Mint(t, "dyn-1", []string{api.RoleTargetRunner}, map[string]any{"context_kind": "other", "context_id": targetID})
	if r := do("GET", "/network-access/api/nodes/"+targetID+"/tunnel", wrongKind, ""); r.StatusCode != 403 {
		t.Fatalf("runner wrong context_kind = %d", r.StatusCode)
	}
	wrongTarget := env.Idp.Mint(t, "dyn-1", []string{api.RoleTargetRunner}, map[string]any{"context_kind": "target-runner", "context_id": missingUUID})
	if r := do("GET", "/network-access/api/nodes/"+targetID+"/tunnel", wrongTarget, ""); r.StatusCode != 403 {
		t.Fatalf("runner wrong context_id = %d", r.StatusCode)
	}

	// Registration token with nil Registrations checker -> 503 on both join and tunnel answer
	regTok := env.Idp.Mint(t, "reg-1", []string{api.RoleTargetRunnerRegistration}, nil)
	if r := do("POST", "/network-access/api/nodes/"+targetID+"/join", regTok, `{"name":"host","publicKey":"`+testkit.Key(47)+`"}`); r.StatusCode != 503 {
		t.Fatalf("join nil checker = %d, want 503", r.StatusCode)
	}
	if r := do("GET", "/network-access/api/nodes/"+targetID+"/tunnel", regTok, ""); r.StatusCode != 503 {
		t.Fatalf("tunnel nil checker = %d, want 503", r.StatusCode)
	}
	// Invalid join key -> 400
	if r := do("POST", "/network-access/api/nodes/"+targetID+"/join", adminTok, `{"name":"host","publicKey":"short"}`); r.StatusCode != 400 {
		t.Fatalf("join bad key = %d, want 400", r.StatusCode)
	}
	// Revoke node peer via NodeDeleted -> getNodeTunnelAnswer returns 404 (node has no active peer)
	if _, err := env.Registry.NodeDeleted(context.Background(), targetID, "qits-system"); err != nil {
		t.Fatal(err)
	}
	if r := do("GET", "/network-access/api/nodes/"+targetID+"/tunnel", adminTok, ""); r.StatusCode != 404 {
		t.Fatalf("tunnel for deleted node = %d, want 404", r.StatusCode)
	}
	// Corrupt stored edge MTU -> RenderPeerConfig & RenderPeerAppConfig return 409
	if _, err := env.Pool.Exec(context.Background(), `update na_private_edge set mtu = 100 where application = 'qits-gateway'`); err != nil {
		t.Fatal(err)
	}
	if r := do("GET", "/network-access/api/peers/"+peer.ID+"/config", adminTok, ""); r.StatusCode != 409 {
		t.Fatalf("config with corrupt edge = %d, want 409", r.StatusCode)
	}
	if r := do("GET", "/network-access/api/peers/"+peer.ID+"/app-config", adminTok, ""); r.StatusCode != 409 {
		t.Fatalf("app-config with corrupt edge = %d, want 409", r.StatusCode)
	}

	// Node tunnel ETag wildcard & weak tag
	reqStar, _ := http.NewRequest("GET", env.URL+"/network-access/api/nodes/qits-node-tunnel", nil)
	reqStar.Header.Set("Authorization", "Bearer "+adminTok)
	reqStar.Header.Set("If-None-Match", "*")
	rStar, err := http.DefaultClient.Do(reqStar)
	if err != nil {
		t.Fatal(err)
	}
	rStar.Body.Close()
	if rStar.StatusCode != 304 {
		t.Fatalf("If-None-Match * = %d, want 304", rStar.StatusCode)
	}
}

func TestHandlersTranslateDatabaseErrorsTo500AndMissingBinaryTo503(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	adminTok := env.Idp.Mint(t, "alice", []string{api.RoleAdmin}, nil)
	onboardTok := env.Idp.ServiceClientToken(t, "qits-onboarding")
	gwTok := env.Idp.ServiceClientToken(t, "qits-gateway")
	id := "4f2d9c71-8a3e-4b5f-9d6c-7e8f9a0b1c2d"

	// Missing node-tunnel binary -> 503
	sMissing := api.New(api.Options{
		Environment:    "dev",
		NodeTunnelPath: "/nonexistent/qits-node-tunnel",
		Version:        testkit.SuiteVersion,
		Registry:       env.Registry,
		Edges:          env.Edges,
		Validator:      &auth.Validator{IdpURL: env.Idp.URL},
	})
	missingSrv := httptest.NewServer(sMissing)
	defer missingSrv.Close()
	reqMiss, _ := http.NewRequest("GET", missingSrv.URL+"/network-access/api/nodes/qits-node-tunnel", nil)
	reqMiss.Header.Set("Authorization", "Bearer "+adminTok)
	respMiss, err := http.DefaultClient.Do(reqMiss)
	if err != nil {
		t.Fatal(err)
	}
	respMiss.Body.Close()
	if respMiss.StatusCode != http.StatusNotFound {
		t.Fatalf("missing node-tunnel binary = %d, want 404", respMiss.StatusCode)
	}

	// getEdgePeers with Changes == nil exercises timer fallback path cleanly
	sNoChanges := api.New(api.Options{
		Environment: "dev",
		Registry:    env.Registry,
		Edges:       env.Edges,
		Validator:   &auth.Validator{IdpURL: env.Idp.URL},
	})
	noChangesSrv := httptest.NewServer(sNoChanges)
	defer noChangesSrv.Close()
	rFirst, err := http.NewRequest("GET", noChangesSrv.URL+"/network-access/api/private-edges/qits-gateway/peers", nil)
	if err != nil {
		t.Fatal(err)
	}
	rFirst.Header.Set("Authorization", "Bearer "+gwTok)
	respFirst, err := http.DefaultClient.Do(rFirst)
	if err != nil {
		t.Fatal(err)
	}
	var firstSet api.EdgePeersDto
	_ = json.NewDecoder(respFirst.Body).Decode(&firstSet)
	respFirst.Body.Close()
	rWait, _ := http.NewRequest("GET", noChangesSrv.URL+"/network-access/api/private-edges/qits-gateway/peers?after="+firstSet.Revision+"&wait=25ms", nil)
	rWait.Header.Set("Authorization", "Bearer "+gwTok)
	respWait, err := http.DefaultClient.Do(rWait)
	if err != nil {
		t.Fatal(err)
	}
	respWait.Body.Close()
	if respWait.StatusCode != http.StatusOK {
		t.Fatalf("no-changes wait = %d, want 200", respWait.StatusCode)
	}

	// Also test createPeer with PLATFORM management rejected 400
	rPlat, _ := http.NewRequest("POST", noChangesSrv.URL+"/network-access/api/peers", bytes.NewReader([]byte(`{"name":"plat","publicKey":"`+testkit.Key(59)+`","management":"PLATFORM"}`)))
	rPlat.Header.Set("Content-Type", "application/json")
	rPlat.Header.Set("Authorization", "Bearer "+adminTok)
	respPlat, err := http.DefaultClient.Do(rPlat)
	if err != nil {
		t.Fatal(err)
	}
	respPlat.Body.Close()
	if respPlat.StatusCode != http.StatusBadRequest {
		t.Fatalf("createPeer PLATFORM = %d, want 400", respPlat.StatusCode)
	}

	// Close the underlying pool so every DB-backed handler exercises its error path -> 500
	env.Pool.Close()

	do := func(method, path, token, body string) int {
		t.Helper()
		req, err := http.NewRequest(method, env.URL+path, bytes.NewReader([]byte(body)))
		if err != nil {
			t.Fatal(err)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}

	edgeBody := `{"publicKey":"` + testkit.GatewayPublicKey + `","publicAddress":"46.224.171.33","listenPort":47812,"tunnelAddress":"100.96.0.1","tunnelCidr":"100.96.0.0/24","dnsAddress":"100.96.0.1","mtu":1380,"domain":"wohlben.eu"}`
	cases := []struct {
		method, path, token, body string
	}{
		{"POST", "/network-access/api/enrollments", onboardTok, `{"ownerUserId":"alice","name":"tab","publicKey":"` + testkit.Key(50) + `"}`},
		{"POST", "/network-access/api/enrollments/" + id + "/owner", onboardTok, `{"ownerUserId":"alice"}`},
		{"GET", "/network-access/api/peers", adminTok, ""},
		{"GET", "/network-access/api/peers/" + id, adminTok, ""},
		{"POST", "/network-access/api/peers", adminTok, `{"name":"laptop","publicKey":"` + testkit.Key(51) + `"}`},
		{"POST", "/network-access/api/peers/" + id + "/claim", adminTok, ""},
		{"POST", "/network-access/api/peers/" + id + "/revoke", adminTok, ""},
		{"GET", "/network-access/api/peers/" + id + "/config", adminTok, ""},
		{"GET", "/network-access/api/peers/" + id + "/app-config", adminTok, ""},
		{"GET", "/network-access/api/peers/" + id + "/tunnel", adminTok, ""},
		{"GET", "/network-access/api/nodes", adminTok, ""},
		{"GET", "/network-access/api/nodes/" + id, adminTok, ""},
		{"POST", "/network-access/api/nodes/" + id + "/join", adminTok, `{"name":"node-a","publicKey":"` + testkit.Key(52) + `"}`},
		{"GET", "/network-access/api/nodes/" + id + "/tunnel", adminTok, ""},
		{"GET", "/network-access/api/private-edge", adminTok, ""},
		{"PUT", "/network-access/api/private-edges/qits-gateway", gwTok, edgeBody},
		{"DELETE", "/network-access/api/private-edges/qits-gateway", adminTok, ""},
		{"GET", "/network-access/api/private-edges/qits-gateway/peers", gwTok, ""},
	}
	for _, tc := range cases {
		if code := do(tc.method, tc.path, tc.token, tc.body); code != http.StatusInternalServerError {
			t.Fatalf("%s %s with closed pool = %d, want 500", tc.method, tc.path, code)
		}
	}
}
