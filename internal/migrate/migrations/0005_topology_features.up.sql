create table if not exists ip_geo_cache (
    ip text primary key,
    asn text not null default '',
    org_name text not null default '',
    country_code text not null default '',
    service_name text not null default '',
    updated_at integer not null
);

create index if not exists idx_ip_geo_cache_updated
    on ip_geo_cache (updated_at);

create table if not exists device_presence (
    ip text not null,
    bucket_ts integer not null, -- unix timestamp truncated to 5-minute buckets (300s)
    online integer not null default 1,
    active integer not null default 0,
    primary key (ip, bucket_ts)
);

create index if not exists idx_device_presence_ts
    on device_presence (bucket_ts);
