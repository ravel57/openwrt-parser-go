create table if not exists singbox_blocked_destinations (
    id integer primary key autoincrement,
    destination text not null unique,
    kind text not null, -- 'domain' | 'ip' | 'cidr'
    enabled integer not null default 1,
    comment text not null default '',
    created_at text not null,
    updated_at text not null
);

create index if not exists idx_singbox_blocked_enabled
    on singbox_blocked_destinations (enabled);
