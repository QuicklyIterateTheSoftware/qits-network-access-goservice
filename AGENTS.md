# qits-network-access-goservice — working notes

Unified Go implementation of `qits-network-access` (qits-4248), carrying the HTTP/TLS service,
`qits-node-tunnel`, and `qits-access-companion` in one Go module and one container image.

## Layout

- `cmd/qits-network-access-goservice/` — HTTP/TLS service entrypoint (`-ldflags "-X main.version=..."`).
- `cmd/qits-node-tunnel/` — static Linux node helper served by `GET /network-access/api/nodes/qits-node-tunnel`.
- `cmd/qits-access-companion/` — workstation companion container binary carried at `/work/companion/qits-access-companion`.
- `internal/client/{keys,tunnel,wgipc}` — WireGuard key, tunnel config, and userspace UAPI packages shared by the client binaries.
- `migrations/` — `V0001__network_access.sql` and Flyway/eventstream cutover handoff (`migrations.go`).
- `internal/store/` — `sqlc` generated `pgx/v5` queries (`sqlc generate && sqlc vet`).
- `internal/domain/` — tunnel allocation, validation, WireGuard config rendering, long-poll hub, peer registry, private edges, events.
- `internal/api/` — HTTP handlers for all 20 OpenAPI operations, wire DTOs, role/service-client checks.
- `internal/bus/` — durable `TargetDeleted` and `UserDeleted` eventstream listeners.
- `internal/system/`, `internal/idp/`, `internal/certificate/`, `internal/ingress/` — platform integrations.
- `internal/contracts/` — `TestOpenAPI` (also the CLI commands: `x-qits-action`, `docs/actions.lock.json`), `TestRoles`, `TestGoldenMasters`, `TestConsumerPacts`, `TestOwnPacts`, `TestEveryCallHasAPact`, `TestEntityDiagram`, `TestEntityExposure`.

## Conventions

- **Never log WireGuard keys.** Log peer writes with caller subject, peer id, and tunnel IP.
- **Database**: `sqlc` on `pgx/v5`, 4-digit migrations (`migrations/V0001__network_access.sql`). Run `sqlc generate && sqlc vet` after any SQL change.
- **Contracts**: run `QITS_GOLDEN_UPDATE=true go test ./internal/contracts/...` to regenerate `golden-masters/`, `pacts/`, `docs/entities.json`, or `docs/database/`.
