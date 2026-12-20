package migrations_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"qits.wohlben.eu/qits-integrations-golib/db"
	"qits.wohlben.eu/qits-integrations-golib/pgtest"
	"qits.wohlben.eu/qits-network-access-goservice/migrations"
)

func TestMain(m *testing.M) { os.Exit(pgtest.Run(m)) }

func openSchema(t *testing.T) *db.Pool {
	t.Helper()
	dsn := pgtest.DSN(t)
	ctx := context.Background()
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	schema := "mig_" + hex.EncodeToString(b)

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
	return pool
}

func TestFlywayCutoverPreservesDataAndOutbox(t *testing.T) {
	ctx := context.Background()

	// 1. Network-access DB cutover: existing Java tables + flyway_schema_history
	pool := openSchema(t)
	if _, err := pool.Exec(ctx, `
		create table flyway_schema_history (installed_rank int primary key);
		insert into flyway_schema_history values (1);
	`); err != nil {
		t.Fatal(err)
	}
	// Seed tables using V0001 SQL, then insert a peer row before running Apply
	v1, err := migrations.FS.ReadFile("V0001__network_access.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, string(v1)); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `
		insert into na_private_edge (application, public_key, public_address, listen_port,
			tunnel_address, tunnel_cidr, dns_address, mtu, domain, announced_at)
		values ('qits-gateway', 'k', '1.2.3.4', 47812, '100.96.0.1', '100.96.0.0/24', '100.96.0.1', 1380, 'wohlben.eu', now())
	`); err != nil {
		t.Fatal(err)
	}

	if _, err := migrations.Apply(ctx, pool, nil); err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	var edgeCount int
	if err := pool.QueryRow(ctx, `select count(*) from na_private_edge where application = 'qits-gateway'`).Scan(&edgeCount); err != nil || edgeCount != 1 {
		t.Fatalf("expected preserved edge row, got %d, %v", edgeCount, err)
	}
	var hasFlyway bool
	if err := pool.QueryRow(ctx, `select exists(select 1 from information_schema.tables where table_schema = current_schema() and table_name = 'flyway_schema_history')`).Scan(&hasFlyway); err != nil || hasFlyway {
		t.Fatalf("expected flyway_schema_history dropped, got %v, %v", hasFlyway, err)
	}

	// 2. Eventstream DB cutover: matches real Java qits-eventstream-javalib V1..V6 schema
	// and preserves pending outbox_event rows across schema recreation.
	esPool := openSchema(t)
	if _, err := esPool.Exec(ctx, `
		create table flyway_schema_history (installed_rank int primary key);
		create table outbox_event (
			id varchar(36) not null primary key,
			name varchar(255) not null,
			occurred_at timestamptz not null,
			payload text,
			description text,
			parent_id varchar(36),
			environment varchar(64),
			publisher varchar(255),
			origin_trace_id varchar(32),
			on_behalf_of varchar(255),
			status varchar(16) not null,
			attempts int not null,
			refusals int not null default 0,
			next_attempt_at timestamptz,
			last_error varchar(1024),
			created_at timestamptz not null,
			updated_at timestamptz not null
		);
	`); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if _, err := esPool.Exec(ctx, `
		insert into outbox_event (id, name, occurred_at, payload, environment, publisher, status, attempts, refusals, next_attempt_at, created_at, updated_at)
		values ('01940000-0000-7000-8000-000000000001', 'PeerRegistered', $1, '{"peerName":"laptop"}', 'dev', 'qits-network-access', 'PENDING', 1, 0, $1, $1, $1);
	`, now); err != nil {
		t.Fatal(err)
	}
	if _, err := migrations.ApplyEventstream(ctx, esPool, nil); err != nil {
		t.Fatalf("ApplyEventstream failed: %v", err)
	}
	var outboxCount int
	if err := esPool.QueryRow(ctx, `select count(*) from outbox_event where id = '01940000-0000-7000-8000-000000000001'`).Scan(&outboxCount); err != nil || outboxCount != 1 {
		t.Fatalf("expected preserved pending outbox row, got %d, %v", outboxCount, err)
	}

	// 3. Re-running Apply and ApplyEventstream on already-migrated DBs is a clean no-op.
	if _, err := migrations.Apply(ctx, pool, nil); err != nil {
		t.Fatalf("second Apply failed: %v", err)
	}
	if _, err := migrations.ApplyEventstream(ctx, esPool, nil); err != nil {
		t.Fatalf("second ApplyEventstream failed: %v", err)
	}

	// 4. Fresh eventstream DB with no Flyway history migrates cleanly too.
	freshES := openSchema(t)
	if _, err := migrations.ApplyEventstream(ctx, freshES, nil); err != nil {
		t.Fatalf("fresh ApplyEventstream failed: %v", err)
	}

	// 5. Eventstream Flyway cutover with no outbox_event table still migrates cleanly.
	emptyFlywayES := openSchema(t)
	if _, err := emptyFlywayES.Exec(ctx, `create table flyway_schema_history (installed_rank int primary key);`); err != nil {
		t.Fatal(err)
	}
	if _, err := migrations.ApplyEventstream(ctx, emptyFlywayES, nil); err != nil {
		t.Fatalf("empty Flyway ApplyEventstream failed: %v", err)
	}

	// 6. Closed pool propagates errors cleanly.
	closedPool := openSchema(t)
	closedPool.Close()
	if _, err := migrations.Apply(ctx, closedPool, nil); err == nil {
		t.Fatal("expected Apply error on closed pool")
	}
	if _, err := migrations.ApplyEventstream(ctx, closedPool, nil); err == nil {
		t.Fatal("expected ApplyEventstream error on closed pool")
	}
}

func TestPeerManagementCLIBecomesClient(t *testing.T) {
	ctx := context.Background()
	pool := openSchema(t)
	v1, err := migrations.FS.ReadFile("V0001__network_access.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, string(v1)); err != nil {
		t.Fatal(err)
	}
	const cols = `(id, kind, management, name, public_key, tunnel_ip, owner_user_id, status, created_at, created_by)`
	if _, err := pool.Exec(ctx, `insert into na_peer `+cols+` values
		('00000000-0000-0000-0000-0000000000a1', 'DEVICE', 'CLI', 'phone', 'k1', '100.96.0.10', 'alice', 'ACTIVE', now(), 'alice'),
		('00000000-0000-0000-0000-0000000000a2', 'DEVICE', 'MANUAL', 'laptop', 'k2', '100.96.0.11', 'alice', 'ACTIVE', now(), 'alice')`); err != nil {
		t.Fatal(err)
	}
	if _, err := migrations.Apply(ctx, pool, nil); err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	var got string
	if err := pool.QueryRow(ctx, `select management from na_peer where name = 'phone'`).Scan(&got); err != nil || got != "CLIENT" {
		t.Fatalf("CLI row should be CLIENT, got %q, %v", got, err)
	}
	if err := pool.QueryRow(ctx, `select management from na_peer where name = 'laptop'`).Scan(&got); err != nil || got != "MANUAL" {
		t.Fatalf("MANUAL row should stay, got %q, %v", got, err)
	}
	if _, err := pool.Exec(ctx, `update na_peer set management = 'CLI' where name = 'laptop'`); err == nil {
		t.Fatal("the check must reject 'CLI' after V0002")
	}
	if _, err := pool.Exec(ctx, `update na_peer set management = 'CLIENT' where name = 'laptop'`); err != nil {
		t.Fatalf("the check must accept CLIENT: %v", err)
	}
}
