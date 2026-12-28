create table if not exists traffic_buckets (
    bucket_ts integer not null,
    src_ip text not null,
    host_name text not null default '',
    mac text not null default '',
    dst_ip text not null,
    dst_dns text not null default '',
    root_domain text not null default '',
    route_type text not null default 'direct',
    routing_mark text not null default '',
    protocol text not null default '',
    dst_port integer not null default 0,
    orig_bytes integer not null default 0,
    repl_bytes integer not null default 0,
    orig_rate integer not null default 0,
    repl_rate integer not null default 0,
    conn_count integer not null default 0,
    primary key (bucket_ts, src_ip, dst_ip, dst_dns, route_type, dst_port)
);

create index if not exists idx_traffic_buckets_ts
    on traffic_buckets (bucket_ts);

create index if not exists idx_traffic_buckets_src
    on traffic_buckets (src_ip, bucket_ts);

create table if not exists device_meta (
    id text primary key,
    custom_name text not null default '',
    icon text not null default '',
    zone text not null default '',
    pos_x real,
    pos_y real,
    pinned integer not null default 0,
    updated_at text not null
);

create table if not exists known_devices (
    ip text primary key,
    mac text not null default '',
    host_name text not null default '',
    vendor text not null default '',
    link_type text not null default 'unknown',
    iface text not null default '',
    signal_dbm integer,
    last_seen integer not null
);
