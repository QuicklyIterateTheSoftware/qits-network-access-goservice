-- name: ListPeers :many
select
    id,
    kind,
    management,
    name,
    public_key,
    host(tunnel_ip)::text as tunnel_ip,
    owner_user_id,
    target_id,
    status,
    created_at,
    created_by,
    revoked_at,
    revoked_by,
    revoke_reason,
    config_routed_cidrs,
    enrolled
from na_peer
where (sqlc.narg('kind')::text is null or kind = sqlc.narg('kind')::text)
  and (sqlc.narg('management')::text is null or management = sqlc.narg('management')::text)
  and (sqlc.narg('status')::text is null or status = sqlc.narg('status')::text)
  and (sqlc.narg('owner_user_id')::text is null or owner_user_id = sqlc.narg('owner_user_id')::text)
order by created_at desc, id asc;

-- name: GetPeer :one
select
    id,
    kind,
    management,
    name,
    public_key,
    host(tunnel_ip)::text as tunnel_ip,
    owner_user_id,
    target_id,
    status,
    created_at,
    created_by,
    revoked_at,
    revoked_by,
    revoke_reason,
    config_routed_cidrs,
    enrolled
from na_peer
where id = $1;

-- name: ListActivePeersByID :many
select
    id,
    kind,
    management,
    name,
    public_key,
    host(tunnel_ip)::text as tunnel_ip,
    owner_user_id,
    target_id,
    status,
    created_at,
    created_by,
    revoked_at,
    revoked_by,
    revoke_reason,
    config_routed_cidrs,
    enrolled
from na_peer
where status = 'ACTIVE'
order by id asc;

-- name: ListActiveTunnelIPs :many
select host(tunnel_ip)::text as tunnel_ip
from na_peer
where status = 'ACTIVE';

-- name: CountActivePeerByPublicKey :one
select count(*)
from na_peer
where public_key = $1 and status = 'ACTIVE';

-- name: CountActivePeerByOwnerAndName :one
select count(*)
from na_peer
where owner_user_id = $1 and name = $2 and status = 'ACTIVE';

-- name: CountActivePeerByOwnerAndNameExcluding :one
select count(*)
from na_peer
where owner_user_id = $1 and name = $2 and status = 'ACTIVE' and id <> $3;

-- name: CountActivePeerByTunnelIP :one
select count(*)
from na_peer
where tunnel_ip = $1::inet and status = 'ACTIVE';

-- name: GetActiveNodePeer :one
select
    id,
    kind,
    management,
    name,
    public_key,
    host(tunnel_ip)::text as tunnel_ip,
    owner_user_id,
    target_id,
    status,
    created_at,
    created_by,
    revoked_at,
    revoked_by,
    revoke_reason,
    config_routed_cidrs,
    enrolled
from na_peer
where target_id = $1 and kind = 'NODE' and status = 'ACTIVE'
limit 1;

-- name: GetLatestNodePeerTunnelIP :one
select host(tunnel_ip)::text as tunnel_ip
from na_peer
where target_id = $1 and kind = 'NODE'
order by created_at desc, id asc
limit 1;

-- name: ListActiveDevicePeersOfOwner :many
select
    id,
    kind,
    management,
    name,
    public_key,
    host(tunnel_ip)::text as tunnel_ip,
    owner_user_id,
    target_id,
    status,
    created_at,
    created_by,
    revoked_at,
    revoked_by,
    revoke_reason,
    config_routed_cidrs,
    enrolled
from na_peer
where owner_user_id = $1 and kind = 'DEVICE' and status = 'ACTIVE'
order by created_at asc, id asc;

-- name: InsertPeer :exec
insert into na_peer (
    id,
    kind,
    management,
    name,
    public_key,
    tunnel_ip,
    owner_user_id,
    target_id,
    status,
    created_at,
    created_by,
    revoked_at,
    revoked_by,
    revoke_reason,
    config_routed_cidrs,
    enrolled
) values (
    $1, $2, $3, $4, $5, $6::inet, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16
);

-- name: UpdatePeerManagement :exec
update na_peer
set management = $2
where id = $1;

-- name: UpdatePeerOwner :exec
update na_peer
set owner_user_id = $2
where id = $1;

-- name: RevokePeer :exec
update na_peer
set status = 'REVOKED',
    revoked_at = $2,
    revoked_by = $3,
    revoke_reason = $4
where id = $1;

-- name: UpdatePeerConfigRoutedCidrs :exec
update na_peer
set config_routed_cidrs = $2
where id = $1 and config_routed_cidrs is distinct from $2;

-- name: ListNodes :many
select target_id, name, created_at, last_joined_at, deleted_at
from na_node
order by name asc, target_id asc;

-- name: GetNode :one
select target_id, name, created_at, last_joined_at, deleted_at
from na_node
where target_id = $1;

-- name: UpsertNode :exec
insert into na_node (target_id, name, created_at, last_joined_at, deleted_at)
values ($1, $2, $3, $4, null)
on conflict (target_id) do update
set name = excluded.name,
    last_joined_at = excluded.last_joined_at,
    deleted_at = null;

-- name: MarkNodeDeleted :exec
update na_node
set deleted_at = $2
where target_id = $1 and deleted_at is null;

-- name: GetPrivateEdge :one
select
    application,
    public_key,
    public_address,
    listen_port,
    tunnel_address,
    tunnel_cidr,
    dns_address,
    mtu,
    domain,
    announced_at,
    event_id,
    routed_cidrs
from na_private_edge
where application = $1;

-- name: GetLatestPrivateEdge :one
select
    application,
    public_key,
    public_address,
    listen_port,
    tunnel_address,
    tunnel_cidr,
    dns_address,
    mtu,
    domain,
    announced_at,
    event_id,
    routed_cidrs
from na_private_edge
order by announced_at desc, application asc
limit 1;

-- name: UpsertPrivateEdge :exec
insert into na_private_edge (
    application,
    public_key,
    public_address,
    listen_port,
    tunnel_address,
    tunnel_cidr,
    dns_address,
    mtu,
    domain,
    announced_at,
    event_id,
    routed_cidrs
) values (
    $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, null, $11
)
on conflict (application) do update
set public_key = excluded.public_key,
    public_address = excluded.public_address,
    listen_port = excluded.listen_port,
    tunnel_address = excluded.tunnel_address,
    tunnel_cidr = excluded.tunnel_cidr,
    dns_address = excluded.dns_address,
    mtu = excluded.mtu,
    domain = excluded.domain,
    announced_at = excluded.announced_at,
    event_id = null,
    routed_cidrs = excluded.routed_cidrs;

-- name: DeletePrivateEdge :execrows
delete from na_private_edge
where application = $1;
