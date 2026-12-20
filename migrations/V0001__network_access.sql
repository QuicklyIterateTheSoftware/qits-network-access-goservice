-- qits-network-access-goservice schema: joined nodes, WireGuard peers (devices and nodes),
-- and reported private edges. Matches the Java V1..V6 schema so an in-place renamed_from
-- cutover transitions existing rows cleanly without losing data.

create table if not exists na_node (
    target_id      uuid primary key,
    name           text not null,
    created_at     timestamptz not null,
    last_joined_at timestamptz,
    deleted_at     timestamptz
);

create table if not exists na_peer (
    id                  uuid primary key,
    kind                text not null check (kind in ('DEVICE', 'NODE')),
    management          text not null check (management in ('PLATFORM', 'CLI', 'MANUAL')),
    name                text not null,
    public_key          text not null,
    tunnel_ip           inet not null,
    owner_user_id       text,
    target_id           uuid references na_node (target_id),
    status              text not null check (status in ('ACTIVE', 'REVOKED')),
    created_at          timestamptz not null,
    created_by          text not null,
    revoked_at          timestamptz,
    revoked_by          text,
    revoke_reason       text check (revoke_reason in ('REVOKED', 'USER_DELETED', 'NODE_DELETED', 'REPLACED')),
    config_routed_cidrs text,
    enrolled            boolean not null default false,
    constraint na_peer_management_kind_check check ((kind = 'NODE') = (management = 'PLATFORM'))
);

create unique index if not exists na_peer_active_public_key on na_peer (public_key) where status = 'ACTIVE';
create unique index if not exists na_peer_active_tunnel_ip on na_peer (tunnel_ip) where status = 'ACTIVE';
create unique index if not exists na_peer_active_node on na_peer (target_id) where status = 'ACTIVE' and kind = 'NODE';
create unique index if not exists na_peer_active_owner_name on na_peer (owner_user_id, name)
    where status = 'ACTIVE' and owner_user_id is not null;
create index if not exists na_peer_created_at on na_peer (created_at desc);

create table if not exists na_private_edge (
    application    text primary key,
    public_key     text not null,
    public_address text not null,
    listen_port    integer not null,
    tunnel_address text not null,
    tunnel_cidr    text not null,
    dns_address    text not null,
    mtu            integer not null,
    domain         text not null,
    announced_at   timestamptz not null,
    event_id       uuid,
    routed_cidrs   text
);
