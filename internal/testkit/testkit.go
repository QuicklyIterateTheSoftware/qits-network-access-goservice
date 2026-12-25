// Package testkit runs qits-network-access-goservice in tests with an embedded
// Postgres schema, a fake RS256 OIDC IDP, an event recorder, and fixture helpers.
package testkit

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"qits.wohlben.eu/qits-eventstream-golib"
	"qits.wohlben.eu/qits-integrations-golib/auth"
	"qits.wohlben.eu/qits-integrations-golib/db"
	"qits.wohlben.eu/qits-integrations-golib/health"
	"qits.wohlben.eu/qits-integrations-golib/pgtest"
	"qits.wohlben.eu/qits-integrations-golib/publishes"
	"qits.wohlben.eu/qits-network-access-goservice/internal/api"
	"qits.wohlben.eu/qits-network-access-goservice/internal/domain"
	"qits.wohlben.eu/qits-network-access-goservice/internal/store"
	"qits.wohlben.eu/qits-network-access-goservice/internal/system"
	"qits.wohlben.eu/qits-network-access-goservice/migrations"
)

const (
	EdgeApplication = "qits-edge-private"
	SuiteVersion    = "2026.1110.120000"
	SuiteNodeTunnel = "qits-node-tunnel stand-in for the suite\n"
)

// Key generates a deterministic 44-character base64 32-byte WireGuard public key matching Java Fixtures.key(n).
func Key(n int) string {
	var b [32]byte
	binary.BigEndian.PutUint32(b[:4], uint32(n))
	b[31] = 7
	return base64.StdEncoding.EncodeToString(b[:])
}

var (
	EdgePublicKey    = Key(1)
	GatewayPublicKey = Key(70)
)

// Main runs the test package with pgtest's embedded Postgres.
func Main(m *testing.M) {
	os.Exit(pgtest.Run(m))
}

// Idp is a fake qits-idp serving discovery + JWKS and minting RS256 bearers.
type Idp struct {
	URL string
	key *rsa.PrivateKey
}

func NewIdp(t testing.TB) *Idp {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	idp := &Idp{key: key}
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	idp.URL = srv.URL + "/idp"
	mux.HandleFunc("GET /idp/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": idp.URL, "jwks_uri": idp.URL + "/jwks"})
	})
	mux.HandleFunc("GET /idp/jwks", func(w http.ResponseWriter, _ *http.Request) {
		e := big.NewInt(int64(key.E)).Bytes()
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "kid": "k1", "use": "sig",
			"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(e),
		}}})
	})
	return idp
}

// Mint signs an RS256 bearer with subject, roles, and optional claim overrides.
func (i *Idp) Mint(t testing.TB, subject string, roles []string, extra map[string]any) string {
	t.Helper()
	c := jwt.MapClaims{
		"iss":    i.URL,
		"aud":    auth.Audience,
		"sub":    subject,
		"exp":    time.Now().Add(time.Hour).Unix(),
		"iat":    time.Now().Unix(),
		"groups": roles,
	}
	for k, v := range extra {
		c[k] = v
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, c)
	tok.Header["kid"] = "k1"
	s, err := tok.SignedString(i.key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// ServiceClientToken mints a service client token for dev-<application>.
func (i *Idp) ServiceClientToken(t testing.TB, application string) string {
	sub := "dev-" + application
	return i.Mint(t, sub, []string{api.RoleSystem, "clients/" + sub}, nil)
}

// Bus records published events for assertions and golden-master publishes tracking.
type Bus struct {
	mu       sync.Mutex
	Events   []eventstream.Event
	Recorder *publishes.Recorder
}

func (b *Bus) Publish(ctx context.Context, e eventstream.Event) (string, error) {
	b.mu.Lock()
	b.Events = append(b.Events, e)
	rec := b.Recorder
	b.mu.Unlock()
	if rec != nil {
		rec.Observe(ctx, e.Name)
	}
	return e.ID, nil
}

func (b *Bus) Reset() {
	b.mu.Lock()
	b.Events = nil
	b.mu.Unlock()
}

// Take returns the events recorded and forgets them, in one step.
func (b *Bus) Take() []eventstream.Event {
	b.mu.Lock()
	defer b.mu.Unlock()
	events := b.Events
	b.Events = nil
	return events
}

func (b *Bus) Names() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	seen := map[string]bool{}
	var out []string
	for _, e := range b.Events {
		if !seen[e.Name] {
			seen[e.Name] = true
			out = append(out, e.Name)
		}
	}
	return out
}

// StaticUserNames resolves subjects from an in-memory map (non-UUIDs returned as-is).
type StaticUserNames struct {
	Map map[string]string
}

func (s StaticUserNames) Of(subject string) *string {
	if subject == "" {
		return nil
	}
	if _, err := uuid.Parse(subject); err != nil || len(subject) != 36 {
		c := subject
		return &c
	}
	if v, ok := s.Map[subject]; ok {
		return &v
	}
	return nil
}

// FakeChecker stubs qits-system's registration-check door in tests.
type FakeChecker struct {
	Fn func(ctx context.Context, targetID, subject string) (string, error)
}

func (f FakeChecker) TargetName(ctx context.Context, targetID, subject string) (string, error) {
	if f.Fn == nil {
		return "", domain.Forbidden("this registration token is not for this target")
	}
	return f.Fn(ctx, targetID, subject)
}

// Options customize testkit.Start.
type Options struct {
	CompanionImage string
	Registrations  system.Checker
	UserNames      domain.UserNames
	TunnelCIDR     string
	FirstHost      int
}

// Env holds a running test server, isolated DB schema, fake IDP, and event recorder.
type Env struct {
	Pool     *db.Pool
	Idp      *Idp
	Bus      *Bus
	Registry *domain.PeerRegistry
	Edges    *domain.PrivateEdges
	Changes  *domain.PeerChanges
	Handler  *api.Server
	URL      string
	Recorder *publishes.Recorder
}

// Database creates an isolated schema in pgtest's embedded Postgres and runs migrations.Apply.
func Database(t testing.TB) *db.Pool {
	t.Helper()
	dsn := pgtest.DSN(t)
	ctx := context.Background()
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	schema := "t_" + hex.EncodeToString(b)

	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, "create schema "+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec(context.Background(), "drop schema "+schema+" cascade")
		admin.Close()
	})

	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := db.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if _, err := migrations.Apply(ctx, pool, nil); err != nil {
		t.Fatal(err)
	}
	return pool
}

// Start creates a full test environment backed by an isolated Postgres schema.
func Start(t testing.TB, opts Options) *Env {
	t.Helper()
	pool := Database(t)
	idp := NewIdp(t)

	cidr := opts.TunnelCIDR
	if cidr == "" {
		cidr = "100.96.0.0/24"
	}
	firstHost := opts.FirstHost
	if firstHost == 0 {
		firstHost = 10
	}
	net, err := domain.ParseTunnelNetwork(cidr, firstHost)
	if err != nil {
		t.Fatal(err)
	}

	tmpDir := t.TempDir()
	nodeTunnelFile := filepath.Join(tmpDir, "qits-node-tunnel")
	if err := os.WriteFile(nodeTunnelFile, []byte(SuiteNodeTunnel), 0o755); err != nil {
		t.Fatal(err)
	}

	companionImage := opts.CompanionImage
	if companionImage == "" {
		companionImage = "registry.qits.wohlben.eu/qits/qits-network-access-goservice"
	}

	rec := &publishes.Recorder{}
	bus := &Bus{Recorder: rec}
	changes := domain.NewPeerChanges()
	userNames := opts.UserNames
	if userNames == nil {
		userNames = StaticUserNames{}
	}

	registry := &domain.PeerRegistry{
		Pool:      pool,
		Network:   net,
		Bus:       bus,
		UserNames: userNames,
		Changes:   changes,
	}
	edges := &domain.PrivateEdges{Pool: pool}

	var probes health.Registry
	probes.AddReadiness("database", pool.Ping)

	validator := &auth.Validator{IdpURL: idp.URL}
	handler := api.New(api.Options{
		Environment:           "dev",
		OnboardingApplication: "qits-onboarding",
		NodeTunnelPath:        nodeTunnelFile,
		CompanionImage:        companionImage,
		CompanionEntrypoint:   "/work/companion/qits-access-companion",
		CompanionUser:         "65532:65532",
		Version:               SuiteVersion,
		Registry:              registry,
		Edges:                 edges,
		Changes:               changes,
		Registrations:         opts.Registrations,
		Validator:             validator,
		Health:                &probes,
	})
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	return &Env{
		Pool:     pool,
		Idp:      idp,
		Bus:      bus,
		Registry: registry,
		Edges:    edges,
		Changes:  changes,
		Handler:  handler,
		URL:      srv.URL,
		Recorder: rec,
	}
}

// --- DB fixture helpers (matching Java Fixtures.java) ---

func (e *Env) Clear(t testing.TB) {
	t.Helper()
	ctx := context.Background()
	for _, q := range []string{"delete from na_peer", "delete from na_node", "delete from na_private_edge"} {
		if _, err := e.Pool.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	e.Bus.Reset()
}

func (e *Env) SeedEdge(t testing.TB) {
	t.Helper()
	ts := time.Date(2026, 11, 10, 8, 0, 0, 0, time.UTC)
	err := store.New(e.Pool).UpsertPrivateEdge(context.Background(), store.UpsertPrivateEdgeParams{
		Application:   EdgeApplication,
		PublicKey:     EdgePublicKey,
		PublicAddress: "46.224.171.33",
		ListenPort:    47812,
		TunnelAddress: "100.96.0.1",
		TunnelCidr:    "100.96.0.0/24",
		DnsAddress:    "100.96.0.1",
		Mtu:           1380,
		Domain:        "wohlben.eu",
		AnnouncedAt:   pgtype.Timestamptz{Time: ts, Valid: true},
	})
	if err != nil {
		t.Fatal(err)
	}
}

func (e *Env) SeedGateway(t testing.TB) {
	t.Helper()
	ts := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	routed := "10.231.0.0/20"
	err := store.New(e.Pool).UpsertPrivateEdge(context.Background(), store.UpsertPrivateEdgeParams{
		Application:   "qits-gateway",
		PublicKey:     GatewayPublicKey,
		PublicAddress: "46.224.171.33",
		ListenPort:    47812,
		TunnelAddress: "100.96.0.1",
		TunnelCidr:    "100.96.0.0/24",
		DnsAddress:    "100.96.0.1",
		Mtu:           1380,
		Domain:        "wohlben.eu",
		AnnouncedAt:   pgtype.Timestamptz{Time: ts, Valid: true},
		RoutedCidrs:   &routed,
	})
	if err != nil {
		t.Fatal(err)
	}
}

func (e *Env) SeedDevice(t testing.TB, id, name, key, tunnelIP, owner string) {
	t.Helper()
	e.seedDevice(t, id, name, key, tunnelIP, owner, owner, false)
}

func (e *Env) SeedEnrolledDevice(t testing.TB, id, name, key, tunnelIP, owner string) {
	t.Helper()
	e.seedDevice(t, id, name, key, tunnelIP, owner, "dev-qits-onboarding", true)
}

func (e *Env) seedDevice(t testing.TB, id, name, key, tunnelIP, owner, createdBy string, enrolled bool) {
	t.Helper()
	u := uuid.MustParse(id)
	ts := time.Date(2026, 11, 10, 9, 0, 0, 0, time.UTC)
	ownerCopy := owner
	err := store.New(e.Pool).InsertPeer(context.Background(), store.InsertPeerParams{
		ID:          pgtype.UUID{Bytes: u, Valid: true},
		Kind:        string(domain.PeerKindDevice),
		Management:  string(domain.ManagementManual),
		Name:        name,
		PublicKey:   key,
		Column6:     netip.MustParseAddr(tunnelIP),
		OwnerUserID: &ownerCopy,
		Status:      string(domain.StatusActive),
		CreatedAt:   pgtype.Timestamptz{Time: ts, Valid: true},
		CreatedBy:   createdBy,
		Enrolled:    enrolled,
	})
	if err != nil {
		t.Fatal(err)
	}
}

func (e *Env) SeedNode(t testing.TB, targetID, name, peerID, key, tunnelIP string) {
	t.Helper()
	tu := uuid.MustParse(targetID)
	pu := uuid.MustParse(peerID)
	ts := time.Date(2026, 11, 10, 7, 0, 0, 0, time.UTC)
	q := store.New(e.Pool)
	if err := q.UpsertNode(context.Background(), store.UpsertNodeParams{
		TargetID:     pgtype.UUID{Bytes: tu, Valid: true},
		Name:         name,
		CreatedAt:    pgtype.Timestamptz{Time: ts, Valid: true},
		LastJoinedAt: pgtype.Timestamptz{Time: ts, Valid: true},
	}); err != nil {
		t.Fatal(err)
	}
	if err := q.InsertPeer(context.Background(), store.InsertPeerParams{
		ID:         pgtype.UUID{Bytes: pu, Valid: true},
		Kind:       string(domain.PeerKindNode),
		Management: string(domain.ManagementPlatform),
		Name:       name,
		PublicKey:  key,
		Column6:    netip.MustParseAddr(tunnelIP),
		TargetID:   pgtype.UUID{Bytes: tu, Valid: true},
		Status:     string(domain.StatusActive),
		CreatedAt:  pgtype.Timestamptz{Time: ts, Valid: true},
		CreatedBy:  "dev-qits-system",
		Enrolled:   false,
	}); err != nil {
		t.Fatal(err)
	}
}
