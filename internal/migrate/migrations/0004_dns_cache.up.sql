create table if not exists dns_ip_cache (
    ip text primary key,
    dns text not null,
    source text not null default 'openwrt_dns', -- 'openwrt_dns' | 'address_list' | 'ptr' | 'none'
    updated_at integer not null
);

create index if not exists idx_dns_ip_cache_updated
    on dns_ip_cache (updated_at);
