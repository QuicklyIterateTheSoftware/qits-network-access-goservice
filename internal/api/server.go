package api

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"qits.wohlben.eu/qits-integrations-golib/apidocs"
	"qits.wohlben.eu/qits-integrations-golib/auth"
	"qits.wohlben.eu/qits-integrations-golib/health"
	"qits.wohlben.eu/qits-integrations-golib/httpx"
	"qits.wohlben.eu/qits-network-access-goservice/docs"
	"qits.wohlben.eu/qits-network-access-goservice/internal/domain"
	"qits.wohlben.eu/qits-network-access-goservice/internal/system"
)

const (
	apiPrefix = "/network-access/api"
	qPrefix   = "/network-access/q"

	VersionHeader = "X-Qits-Version"

	errNoEdge         = "no edge has reported itself"
	errOnlyOnboarding = "only qits-onboarding enrolls peers"
	errRunnerRefused  = "not this target's runner"

	maxWait = 30 * time.Second
	recheck = 1 * time.Second
)

var waitRE = regexp.MustCompile(`^([0-9]{1,6})(ms|s)?$`)

// Mux is the route registration target (satisfied by *http.ServeMux and contracts.Mux).
type Mux interface {
	Handle(pattern string, handler http.Handler)
}

// Options wires the HTTP server's dependencies.
type Options struct {
	Environment           string
	OnboardingApplication string
	NodeTunnelPath        string
	CompanionImage        string
	CompanionEntrypoint   string
	CompanionUser         string
	Version               string

	Registry      *domain.PeerRegistry
	Edges         *domain.PrivateEdges
	Changes       *domain.PeerChanges
	Registrations system.Checker
	Validator     *auth.Validator
	Health        *health.Registry
	Log           *slog.Logger
}

// Server serves /network-access/api/* and /network-access/q/*.
type Server struct {
	opts Options
	mux  *http.ServeMux

	digestMu     sync.Mutex
	digestPath   string
	digestCached string
}

// New constructs the HTTP server with all documented API, OpenAPI, and health routes.
func New(opts Options) *Server {
	if opts.Log == nil {
		opts.Log = slog.Default()
	}
	s := &Server{
		opts: opts,
		mux:  http.NewServeMux(),
	}
	s.RegisterDocumented(s.mux)
	if opts.Health != nil {
		hmux := http.NewServeMux()
		opts.Health.Register(hmux)
		stripped := http.StripPrefix("/network-access", hmux)
		s.mux.Handle(qPrefix+"/health", stripped)
		s.mux.Handle(qPrefix+"/health/", stripped)
	}
	s.mux.Handle(qPrefix+"/openapi", apidocs.Handler(docs.OpenAPI))
	return s
}

// ServeHTTP handles every inbound HTTP request through httpx middleware.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	httpx.Middleware(s.mux).ServeHTTP(w, r)
}

// RegisterDocumented registers all OpenAPI operations on m.
func (s *Server) RegisterDocumented(m Mux) {
	handle := func(pattern string, roles []string, fn http.HandlerFunc) {
		var h http.Handler = fn
		if s.opts.Validator != nil {
			h = s.opts.Validator.Middleware(roles...)(h)
		}
		m.Handle(pattern, h)
	}

	// Companion
	handle("GET "+apiPrefix+"/companion", readRoles, s.getCompanion)

	// Enrollments
	handle("POST "+apiPrefix+"/enrollments", systemOnlyRoles, s.enrollPeer)
	handle("POST "+apiPrefix+"/enrollments/{peerId}/owner", systemOnlyRoles, s.handOverPeer)

	// Nodes
	handle("GET "+apiPrefix+"/nodes", readRoles, s.getNodes)
	handle("GET "+apiPrefix+"/nodes/qits-node-tunnel", nodeReadOrRunnerRoles, s.getNodeTunnel)
	handle("GET "+apiPrefix+"/nodes/{targetId}", readRoles, s.getNode)
	handle("POST "+apiPrefix+"/nodes/{targetId}/join", nodeJoinRoles, s.joinNode)
	handle("GET "+apiPrefix+"/nodes/{targetId}/tunnel", nodeReadOrRunnerRoles, s.getNodeTunnelAnswer)

	// Peers
	handle("GET "+apiPrefix+"/peers", readRoles, s.getPeers)
	handle("GET "+apiPrefix+"/peer-lists", readRoles, s.getPeerLists)
	handle("POST "+apiPrefix+"/peers", writeRoles, s.createPeer)
	handle("GET "+apiPrefix+"/peers/{peerId}", readRoles, s.getPeer)
	handle("GET "+apiPrefix+"/peers/{peerId}/app-config", readRoles, s.getPeerAppConfig)
	handle("POST "+apiPrefix+"/peers/{peerId}/claim", writeRoles, s.claimPeer)
	handle("GET "+apiPrefix+"/peers/{peerId}/config", readRoles, s.getPeerConfig)
	handle("POST "+apiPrefix+"/peers/{peerId}/revoke", writeRoles, s.revokePeer)
	handle("GET "+apiPrefix+"/peers/{peerId}/tunnel", readRoles, s.getPeerTunnel)

	// Private edges
	handle("GET "+apiPrefix+"/private-edge", readRoles, s.getPrivateEdge)
	handle("PUT "+apiPrefix+"/private-edges/{application}", systemOnlyRoles, s.reportPrivateEdge)
	handle("DELETE "+apiPrefix+"/private-edges/{application}", deleteEdgeRoles, s.deletePrivateEdge)
	handle("GET "+apiPrefix+"/private-edges/{application}/peers", systemOnlyRoles, s.getEdgePeers)
}

// --- Companion ---

func (s *Server) getCompanion(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, CompanionDto{
		Image:      s.opts.CompanionImage,
		Version:    s.opts.Version,
		Entrypoint: s.opts.CompanionEntrypoint,
		User:       s.opts.CompanionUser,
	})
}

// --- Enrollments ---

func (s *Server) enrollPeer(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.requireOnboarding(w, r)
	if !ok {
		return
	}
	var req EnrollRequest
	if !decodeRequiredJSON(w, r, &req, "a body {ownerUserId, name, publicKey, management?} is required") {
		return
	}
	owner, err := domain.ValidateOwner(req.OwnerUserID)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	if _, err := domain.ValidateName(req.Name); err != nil {
		s.writeError(w, r, err)
		return
	}
	if _, err := domain.ValidatePublicKey(req.PublicKey); err != nil {
		s.writeError(w, r, err)
		return
	}
	mgmt, err := parseDeviceManagement(req.Management)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	edge, err := s.opts.Registry.PrivateEdge(r.Context())
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	if edge == nil {
		s.writeError(w, r, &domain.Error{Kind: domain.KindUnavailable, Code: domain.CodeNoEdge, Message: errNoEdge})
		return
	}
	peer, err := s.opts.Registry.RegisterDevice(r.Context(), req.Name, req.PublicKey, mgmt, owner, caller, true)
	if err != nil {
		if de, ok := domain.AsError(err); ok && de.Kind == domain.KindConflict {
			s.writeError(w, r, de.WithCode(domain.CodeTaken))
			return
		}
		s.writeError(w, r, err)
		return
	}
	if err := s.opts.Registry.ServedConfig(r.Context(), peer.ID, *edge); err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, TunnelDto{
		PeerID:   peer.ID,
		TunnelIP: peer.TunnelIP,
		Edge:     edgeDtoOf(*edge),
	})
}

func (s *Server) handOverPeer(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.requireOnboarding(w, r)
	if !ok {
		return
	}
	peerID, ok := parsePathUUID(w, r, "peerId")
	if !ok {
		return
	}
	var req HandOverRequest
	if !decodeRequiredJSON(w, r, &req, "a body {ownerUserId} is required") {
		return
	}
	peer, err := s.opts.Registry.HandOver(r.Context(), peerID, req.OwnerUserID, caller)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	edge, err := s.opts.Registry.PrivateEdge(r.Context())
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, peerDtoOf(peer, edge))
}

func (s *Server) requireOnboarding(w http.ResponseWriter, r *http.Request) (string, bool) {
	claims := auth.ClaimsFrom(r.Context())
	caller := subjectOf(claims)
	if !isOwnServiceClient(claims, s.opts.Environment, s.opts.OnboardingApplication) {
		s.opts.Log.Warn("caller may not enroll peers", "caller", caller)
		s.writeError(w, r, domain.Forbidden(errOnlyOnboarding))
		return "", false
	}
	return caller, true
}

// --- Peers ---

func (s *Server) getPeers(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	kind, err := parseKindFilter(q.Get("kind"))
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	mgmt, err := parseManagementFilter(q.Get("management"))
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	status, err := parseStatusFilter(q.Get("status"))
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	var owner *string
	if raw := strings.TrimSpace(q.Get("owner")); raw != "" {
		if raw == "me" {
			sub := subjectOf(auth.ClaimsFrom(r.Context()))
			owner = &sub
		} else {
			owner = &raw
		}
	}
	edge, err := s.opts.Registry.PrivateEdge(r.Context())
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	peers, err := s.opts.Registry.List(r.Context(), kind, mgmt, status, owner)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	out := make([]PeerDto, len(peers))
	for i, p := range peers {
		out[i] = peerDtoOf(p, edge)
	}
	writeJSON(w, http.StatusOK, out)
}

// getPeerLists answers every peer, by who keeps its config current.
func (s *Server) getPeerLists(w http.ResponseWriter, r *http.Request) {
	edge, err := s.opts.Registry.PrivateEdge(r.Context())
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	peers, err := s.opts.Registry.List(r.Context(), nil, nil, nil, nil)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, peerListsOf(peers, edge))
}

func (s *Server) getPeer(w http.ResponseWriter, r *http.Request) {
	peerID, ok := parsePathUUID(w, r, "peerId")
	if !ok {
		return
	}
	peer, err := s.opts.Registry.Get(r.Context(), peerID)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	edge, err := s.opts.Registry.PrivateEdge(r.Context())
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, peerDtoOf(peer, edge))
}

func (s *Server) createPeer(w http.ResponseWriter, r *http.Request) {
	var req CreatePeerRequest
	if !decodeRequiredJSON(w, r, &req, "a body {name, publicKey} is required") {
		return
	}
	mgmt := domain.ManagementManual
	if req.Management != nil && strings.TrimSpace(*req.Management) != "" {
		parsed, err := parseManagementValue(*req.Management)
		if err != nil {
			s.writeError(w, r, err)
			return
		}
		mgmt = parsed
	}
	caller := subjectOf(auth.ClaimsFrom(r.Context()))
	peer, err := s.opts.Registry.RegisterDevice(r.Context(), req.Name, req.PublicKey, mgmt, caller, caller, false)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	edge, err := s.opts.Registry.PrivateEdge(r.Context())
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, peerDtoOf(peer, edge))
}

func (s *Server) claimPeer(w http.ResponseWriter, r *http.Request) {
	peerID, ok := parsePathUUID(w, r, "peerId")
	if !ok {
		return
	}
	caller := subjectOf(auth.ClaimsFrom(r.Context()))
	peer, err := s.opts.Registry.Claim(r.Context(), peerID, caller)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	edge, err := s.opts.Registry.PrivateEdge(r.Context())
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, peerDtoOf(peer, edge))
}

func (s *Server) revokePeer(w http.ResponseWriter, r *http.Request) {
	peerID, ok := parsePathUUID(w, r, "peerId")
	if !ok {
		return
	}
	caller := subjectOf(auth.ClaimsFrom(r.Context()))
	peer, err := s.opts.Registry.Revoke(r.Context(), peerID, caller, domain.ReasonRevoked)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	edge, err := s.opts.Registry.PrivateEdge(r.Context())
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, peerDtoOf(peer, edge))
}

func (s *Server) getPeerConfig(w http.ResponseWriter, r *http.Request) {
	render := domain.RenderPeerConfig
	if raw := strings.TrimSpace(r.URL.Query().Get("app")); raw != "" {
		app, err := strconv.ParseBool(raw)
		if err != nil {
			s.writeError(w, r, domain.BadRequest("app is true or false"))
			return
		}
		if app {
			render = domain.RenderPeerAppConfig
		}
	}
	s.writePeerConfig(w, r, render)
}

// getPeerAppConfig is getPeerConfig with app=true.
func (s *Server) getPeerAppConfig(w http.ResponseWriter, r *http.Request) {
	s.writePeerConfig(w, r, domain.RenderPeerAppConfig)
}

func (s *Server) writePeerConfig(w http.ResponseWriter, r *http.Request, render func(domain.Peer, domain.PrivateEdge) (string, error)) {
	peerID, ok := parsePathUUID(w, r, "peerId")
	if !ok {
		return
	}
	peer, err := s.opts.Registry.Get(r.Context(), peerID)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	edge, err := s.requireEdge(r)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	cfg, err := render(peer, edge)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	if err := s.opts.Registry.ServedConfig(r.Context(), peer.ID, edge); err != nil {
		s.writeError(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, cfg)
}

func (s *Server) getPeerTunnel(w http.ResponseWriter, r *http.Request) {
	peerID, ok := parsePathUUID(w, r, "peerId")
	if !ok {
		return
	}
	peer, err := s.opts.Registry.Get(r.Context(), peerID)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	edge, err := s.requireEdge(r)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	if err := s.opts.Registry.ServedConfig(r.Context(), peer.ID, edge); err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, TunnelDto{
		PeerID:   peer.ID,
		TunnelIP: peer.TunnelIP,
		Edge:     edgeDtoOf(edge),
	})
}

// --- Nodes ---

func (s *Server) getNodes(w http.ResponseWriter, r *http.Request) {
	edge, err := s.opts.Registry.PrivateEdge(r.Context())
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	nodes, err := s.opts.Registry.Nodes(r.Context())
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	out := make([]NodeDto, len(nodes))
	for i, n := range nodes {
		active, err := s.opts.Registry.ActivePeerOf(r.Context(), n.TargetID)
		if err != nil {
			s.writeError(w, r, err)
			return
		}
		out[i] = nodeDtoOf(n, active, edge)
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) getNode(w http.ResponseWriter, r *http.Request) {
	targetID, ok := parsePathUUID(w, r, "targetId")
	if !ok {
		return
	}
	node, err := s.opts.Registry.Node(r.Context(), targetID)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	active, err := s.opts.Registry.ActivePeerOf(r.Context(), targetID)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	edge, err := s.opts.Registry.PrivateEdge(r.Context())
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, nodeDtoOf(node, active, edge))
}

func (s *Server) joinNode(w http.ResponseWriter, r *http.Request) {
	targetID, ok := parsePathUUID(w, r, "targetId")
	if !ok {
		return
	}
	var req JoinNodeRequest
	if !decodeRequiredJSON(w, r, &req, "a body {name, publicKey} is required") {
		return
	}
	claims := auth.ClaimsFrom(r.Context())
	caller := subjectOf(claims)
	name := req.Name
	if !hasAnyRole(claims, writeRoles) {
		if s.opts.Registrations == nil {
			s.writeError(w, r, domain.Unavailable("qits-system cannot be asked; retry the join"))
			return
		}
		targetName, err := s.opts.Registrations.TargetName(r.Context(), targetID, caller)
		if err != nil {
			s.writeError(w, r, err)
			return
		}
		if domain.IsName(targetName) {
			name = targetName
		}
	} else {
		s.opts.Log.Info("joining node without registration check (write set)", "caller", caller, "targetId", targetID)
	}
	edge, err := s.requireEdge(r)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	peer, err := s.opts.Registry.JoinNode(r.Context(), targetID, name, req.PublicKey, caller)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	if err := s.opts.Registry.ServedConfig(r.Context(), peer.ID, edge); err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, TunnelDto{
		PeerID:   peer.ID,
		TunnelIP: peer.TunnelIP,
		Edge:     edgeDtoOf(edge),
	})
}

func (s *Server) getNodeTunnelAnswer(w http.ResponseWriter, r *http.Request) {
	targetID, ok := parsePathUUID(w, r, "targetId")
	if !ok {
		return
	}
	claims := auth.ClaimsFrom(r.Context())
	if !hasAnyRole(claims, readRoles) {
		if claims != nil && claims.HasRole(RoleTargetRunnerRegistration) {
			if s.opts.Registrations == nil {
				s.writeError(w, r, domain.Unavailable("qits-system cannot be asked; retry the join"))
				return
			}
			if _, err := s.opts.Registrations.TargetName(r.Context(), targetID, subjectOf(claims)); err != nil {
				s.writeError(w, r, err)
				return
			}
		} else if !isRunnerOf(claims, targetID) {
			s.opts.Log.Warn("caller may not read node tunnel answer", "caller", subjectOf(claims), "targetId", targetID)
			s.writeError(w, r, domain.Forbidden(errRunnerRefused))
			return
		}
	}
	if _, err := s.opts.Registry.Node(r.Context(), targetID); err != nil {
		s.writeError(w, r, err)
		return
	}
	peer, err := s.opts.Registry.ActivePeerOf(r.Context(), targetID)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	if peer == nil {
		s.writeError(w, r, domain.NotFound("node "+targetID+" has no active peer"))
		return
	}
	edge, err := s.requireEdge(r)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	if err := s.opts.Registry.ServedConfig(r.Context(), peer.ID, edge); err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, TunnelDto{
		PeerID:   peer.ID,
		TunnelIP: peer.TunnelIP,
		Edge:     edgeDtoOf(edge),
	})
}

func (s *Server) getNodeTunnel(w http.ResponseWriter, r *http.Request) {
	path := s.opts.NodeTunnelPath
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		s.writeError(w, r, domain.NotFound("this image carries no qits-node-tunnel"))
		return
	}
	digest, err := s.nodeTunnelDigest(path)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	etag := `"` + digest + `"`
	w.Header().Set("ETag", etag)
	w.Header().Set(VersionHeader, s.opts.Version)
	if ifNoneMatchMatches(r.Header.Get("If-None-Match"), digest) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	f, err := os.Open(path)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="qits-node-tunnel"`)
	w.Header().Set("Content-Length", strconv.FormatInt(info.Size(), 10))
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, f)
}

func (s *Server) nodeTunnelDigest(path string) (string, error) {
	s.digestMu.Lock()
	if s.digestPath == path && s.digestCached != "" {
		d := s.digestCached
		s.digestMu.Unlock()
		return d, nil
	}
	s.digestMu.Unlock()

	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	d := hex.EncodeToString(h.Sum(nil))
	s.digestMu.Lock()
	s.digestPath = path
	s.digestCached = d
	s.digestMu.Unlock()
	return d, nil
}

func ifNoneMatchMatches(header, digest string) bool {
	if strings.TrimSpace(header) == "" {
		return false
	}
	for _, part := range strings.Split(header, ",") {
		tag := strings.TrimSpace(part)
		if tag == "*" {
			return true
		}
		tag = strings.TrimPrefix(tag, "W/")
		tag = strings.Trim(tag, `"`)
		if tag == digest {
			return true
		}
	}
	return false
}

// --- Private Edges ---

func (s *Server) getPrivateEdge(w http.ResponseWriter, r *http.Request) {
	edge, err := s.opts.Registry.PrivateEdge(r.Context())
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	if edge == nil {
		s.writeError(w, r, domain.NotFound(errNoEdge))
		return
	}
	writeJSON(w, http.StatusOK, privateEdgeDtoOf(*edge))
}

func (s *Server) reportPrivateEdge(w http.ResponseWriter, r *http.Request) {
	application := r.PathValue("application")
	claims := auth.ClaimsFrom(r.Context())
	caller := subjectOf(claims)
	if !isOwnServiceClient(claims, s.opts.Environment, application) {
		s.opts.Log.Warn("caller may not report private edge", "caller", caller, "application", application)
		s.writeError(w, r, domain.Forbidden("only the application's own service client reports it"))
		return
	}
	var report PrivateEdgeReport
	if !decodeRequiredJSON(w, r, &report, "a report body is required") {
		return
	}
	s.opts.Log.Info("reporting private edge", "caller", caller, "application", application)
	err := s.opts.Edges.Report(r.Context(), domain.EdgeReport{
		Application:   application,
		PublicKey:     report.PublicKey,
		PublicAddress: report.PublicAddress,
		ListenPort:    report.ListenPort,
		TunnelAddress: report.TunnelAddress,
		TunnelCIDR:    report.TunnelCIDR,
		DNSAddress:    report.DNSAddress,
		MTU:           report.MTU,
		Domain:        report.Domain,
		RoutedCIDRs:   report.RoutedCIDRs,
		ReportedAt:    report.ReportedAt,
	})
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) deletePrivateEdge(w http.ResponseWriter, r *http.Request) {
	application := r.PathValue("application")
	caller := subjectOf(auth.ClaimsFrom(r.Context()))
	deleted, err := s.opts.Edges.Remove(r.Context(), application)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	if !deleted {
		s.writeError(w, r, domain.NotFound("no private edge "+application))
		return
	}
	s.opts.Log.Info("deleted private edge", "caller", caller, "application", application)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) getEdgePeers(w http.ResponseWriter, r *http.Request) {
	application := r.PathValue("application")
	if !domain.IsName(application) {
		s.writeError(w, r, domain.BadRequest("the application is not a DNS label"))
		return
	}
	after := r.URL.Query().Get("after")
	waitDur, err := ParseWait(r.URL.Query().Get("wait"))
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	deadline := time.Now().Add(waitDur)
	for {
		var seen uint64
		if s.opts.Changes != nil {
			seen = s.opts.Changes.Count()
		}
		set, err := s.opts.Registry.ActiveSet(r.Context())
		if err != nil {
			s.writeError(w, r, err)
			return
		}
		left := time.Until(deadline)
		if strings.TrimSpace(after) == "" || after != set.Revision || left <= 0 {
			peers := make([]EdgePeerDto, len(set.Peers))
			for i, p := range set.Peers {
				peers[i] = edgePeerDtoOf(p)
			}
			writeJSON(w, http.StatusOK, EdgePeersDto{
				Revision: set.Revision,
				Peers:    peers,
			})
			return
		}
		step := left
		if step > recheck {
			step = recheck
		}
		if s.opts.Changes != nil {
			if err := s.opts.Changes.Await(r.Context(), seen, step); err != nil {
				return
			}
		} else {
			timer := time.NewTimer(step)
			select {
			case <-timer.C:
			case <-r.Context().Done():
				timer.Stop()
				return
			}
		}
	}
}

// ParseWait parses "25s", "500ms", or plain seconds, capped at 30s.
func ParseWait(raw string) (time.Duration, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, nil
	}
	m := waitRE.FindStringSubmatch(s)
	if m == nil {
		return 0, domain.BadRequest("wait must be like 25s or 500ms")
	}
	v, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil {
		return 0, domain.BadRequest("wait must be like 25s or 500ms")
	}
	var d time.Duration
	if m[2] == "ms" {
		d = time.Duration(v) * time.Millisecond
	} else {
		d = time.Duration(v) * time.Second
	}
	if d > maxWait {
		d = maxWait
	}
	return d, nil
}

// --- helpers ---

func (s *Server) requireEdge(r *http.Request) (domain.PrivateEdge, error) {
	edge, err := s.opts.Registry.PrivateEdge(r.Context())
	if err != nil {
		return domain.PrivateEdge{}, err
	}
	if edge == nil {
		return domain.PrivateEdge{}, domain.Conflict(errNoEdge)
	}
	return *edge, nil
}

func subjectOf(c *auth.Claims) string {
	if c == nil {
		return ""
	}
	return c.Subject
}

func parsePathUUID(w http.ResponseWriter, r *http.Request, name string) (string, bool) {
	raw := r.PathValue(name)
	u, err := uuid.Parse(raw)
	if err != nil {
		writeJSON(w, http.StatusNotFound, ErrorBody{Message: "invalid " + name + " " + raw})
		return "", false
	}
	return u.String(), true
}

func decodeRequiredJSON(w http.ResponseWriter, r *http.Request, dst any, emptyMsg string) bool {
	if r.Body == nil {
		writeJSON(w, http.StatusBadRequest, ErrorBody{Message: emptyMsg})
		return false
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, ErrorBody{Message: emptyMsg})
		return false
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		writeJSON(w, http.StatusBadRequest, ErrorBody{Message: emptyMsg})
		return false
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		writeJSON(w, http.StatusBadRequest, ErrorBody{Message: "malformed JSON body: " + err.Error()})
		return false
	}
	return true
}

func parseKindFilter(raw string) (*domain.PeerKind, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case string(domain.PeerKindDevice):
		v := domain.PeerKindDevice
		return &v, nil
	case string(domain.PeerKindNode):
		v := domain.PeerKindNode
		return &v, nil
	default:
		return nil, domain.BadRequest("unknown kind " + raw)
	}
}

func parseManagementValue(raw string) (domain.PeerManagement, error) {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case string(domain.ManagementPlatform):
		return domain.ManagementPlatform, nil
	case string(domain.ManagementClient), "CLI": // "CLI" is the former name of CLIENT
		return domain.ManagementClient, nil
	case string(domain.ManagementManual):
		return domain.ManagementManual, nil
	default:
		return "", domain.BadRequest("unknown management " + raw)
	}
}

func parseManagementFilter(raw string) (*domain.PeerManagement, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	v, err := parseManagementValue(raw)
	if err != nil {
		return nil, err
	}
	return &v, nil
}

func parseDeviceManagement(raw *string) (domain.PeerManagement, error) {
	if raw == nil || strings.TrimSpace(*raw) == "" {
		return domain.ManagementManual, nil
	}
	v, err := parseManagementValue(*raw)
	if err != nil {
		return "", err
	}
	if v == domain.ManagementPlatform {
		return "", domain.BadRequest("a device is managed by CLIENT or MANUAL, never PLATFORM")
	}
	return v, nil
}

func parseStatusFilter(raw string) (*domain.PeerStatus, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case string(domain.StatusActive):
		v := domain.StatusActive
		return &v, nil
	case string(domain.StatusRevoked):
		v := domain.StatusRevoked
		return &v, nil
	default:
		return nil, domain.BadRequest("unknown status " + raw)
	}
}

func (s *Server) writeError(w http.ResponseWriter, r *http.Request, err error) {
	if de, ok := domain.AsError(err); ok {
		status := http.StatusInternalServerError
		switch de.Kind {
		case domain.KindBadRequest:
			status = http.StatusBadRequest
		case domain.KindForbidden:
			status = http.StatusForbidden
		case domain.KindNotFound:
			status = http.StatusNotFound
		case domain.KindConflict:
			status = http.StatusConflict
		case domain.KindUnavailable:
			status = http.StatusServiceUnavailable
		}
		writeJSON(w, status, ErrorBody{Message: de.Message, Error: de.Code})
		return
	}
	if errors.Is(err, os.ErrNotExist) {
		writeJSON(w, http.StatusNotFound, ErrorBody{Message: err.Error()})
		return
	}
	level := slog.LevelError
	if httpx.CallerGone(r, err) {
		level = slog.LevelDebug // the caller left; nothing is wrong here (qits-4800)
	}
	s.opts.Log.Log(r.Context(), level, "internal error", "error", err)
	writeJSON(w, http.StatusInternalServerError, ErrorBody{Message: "internal server error"})
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
