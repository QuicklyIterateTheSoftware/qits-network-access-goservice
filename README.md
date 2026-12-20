# qits-network-access-goservice

Unified Go implementation of **qits-network-access** (`qits-4248`): the WireGuard peer and node registry, private-edge gateway API, enrollment doors, and direct HTTPS ingress, shipped in a single container image alongside the static `qits-node-tunnel` node helper and `qits-access-companion` workstation companion.

## Binaries in one image

- `/work/qits-network-access-goservice` — HTTP (`:8080`) and direct TLS (`:443`) service (`cmd/qits-network-access-goservice`).
- `/work/node-tunnel/qits-node-tunnel` — static Linux node helper served by `GET /network-access/api/nodes/qits-node-tunnel` with SHA-256 `ETag` and `X-Qits-Version` (`cmd/qits-node-tunnel`).
- `/work/companion/qits-access-companion` — workstation userspace WireGuard + HTTP CONNECT proxy run by `qits network-access up` as uid `65532:65532` with `/state` (`cmd/qits-access-companion`).

## Building and testing

```bash
sqlc generate && sqlc vet
go vet ./...
go test -race -count=1 ./...
```

Contracts (`internal/contracts/`) verify:
- `docs/openapi.yml` against all 20 registered operations (`TestOpenAPI`),
- all 30 golden-master interactions (`TestGoldenMasters`),
- all deployed consumer pacts for `qits-network-access-service` (`TestConsumerPacts`),
- own consumer pacts for `qits-certificates-service`, `qits-events-service`, `qits-idp-service`, and `qits-system-goservice` (`TestOwnPacts`),
- outbound call coverage (`TestEveryCallHasAPact`), and
- `docs/database/networkaccess.md` + `docs/entities.json` (`TestEntityDiagram`, `TestEntityExposure`).
