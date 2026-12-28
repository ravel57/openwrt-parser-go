create table if not exists device_controls (
    ip text primary key,
    paused integer not null default 0,
    speed_limit_mbps integer not null default 0,
    updated_at text not null
);
