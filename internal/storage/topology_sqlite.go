package storage

import (
	"context"
	"database/sql"

	"openwrt-parser-go/internal/domain"
)

func (p *Sqlite) UpsertTrafficBuckets(ctx context.Context, items []domain.TrafficBucket) error {
	if len(items) == 0 {
		return nil
	}

	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	stmt, err := tx.PrepareContext(ctx, `
		insert into traffic_buckets (
			bucket_ts, src_ip, host_name, mac, dst_ip, dst_dns, root_domain,
			route_type, routing_mark, protocol, dst_port,
			orig_bytes, repl_bytes, orig_rate, repl_rate, conn_count
		) values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		on conflict(bucket_ts, src_ip, dst_ip, dst_dns, route_type, dst_port) do update set
			host_name    = case when excluded.host_name != '' then excluded.host_name else traffic_buckets.host_name end,
			mac          = case when excluded.mac != '' then excluded.mac else traffic_buckets.mac end,
			root_domain  = case when excluded.root_domain != '' then excluded.root_domain else traffic_buckets.root_domain end,
			routing_mark = case when excluded.routing_mark != '' then excluded.routing_mark else traffic_buckets.routing_mark end,
			protocol     = case when excluded.protocol != '' then excluded.protocol else traffic_buckets.protocol end,
			orig_bytes   = max(traffic_buckets.orig_bytes, excluded.orig_bytes),
			repl_bytes   = max(traffic_buckets.repl_bytes, excluded.repl_bytes),
			orig_rate    = max(traffic_buckets.orig_rate, excluded.orig_rate),
			repl_rate    = max(traffic_buckets.repl_rate, excluded.repl_rate),
			conn_count   = max(traffic_buckets.conn_count, excluded.conn_count)
	`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for _, it := range items {
		if _, err := stmt.ExecContext(
			ctx,
			it.BucketTS, it.SrcIP, it.HostName, it.MAC, it.DstIP, it.DstDNS, it.RootDomain,
			it.RouteType, it.RoutingMark, it.Protocol, it.DstPort,
			it.OrigBytes, it.ReplBytes, it.OrigRate, it.ReplRate, it.ConnCount,
		); err != nil {
			return err
		}
	}

	return tx.Commit()
}

func (p *Sqlite) PruneTrafficBuckets(ctx context.Context, olderThanTS int64) error {
	_, err := p.db.ExecContext(ctx, `delete from traffic_buckets where bucket_ts < ?`, olderThanTS)
	return err
}

func (p *Sqlite) GetTrafficBuckets(ctx context.Context, sinceTS, untilTS int64) ([]domain.TrafficBucket, error) {
	var rows *sql.Rows
	var err error
	if untilTS > 0 {
		rows, err = p.db.QueryContext(ctx, `
			select bucket_ts, src_ip, host_name, mac, dst_ip, dst_dns, root_domain,
			       route_type, routing_mark, protocol, dst_port,
			       orig_bytes, repl_bytes, orig_rate, repl_rate, conn_count
			  from traffic_buckets
			 where bucket_ts >= ? and bucket_ts <= ?
			 order by bucket_ts asc
		`, sinceTS, untilTS)
	} else {
		rows, err = p.db.QueryContext(ctx, `
			select bucket_ts, src_ip, host_name, mac, dst_ip, dst_dns, root_domain,
			       route_type, routing_mark, protocol, dst_port,
			       orig_bytes, repl_bytes, orig_rate, repl_rate, conn_count
			  from traffic_buckets
			 where bucket_ts >= ?
			 order by bucket_ts asc
		`, sinceTS)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []domain.TrafficBucket
	for rows.Next() {
		var b domain.TrafficBucket
		if err := rows.Scan(
			&b.BucketTS, &b.SrcIP, &b.HostName, &b.MAC, &b.DstIP, &b.DstDNS, &b.RootDomain,
			&b.RouteType, &b.RoutingMark, &b.Protocol, &b.DstPort,
			&b.OrigBytes, &b.ReplBytes, &b.OrigRate, &b.ReplRate, &b.ConnCount,
		); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

func (p *Sqlite) GetTimeline(ctx context.Context, sinceTS int64) ([]domain.TimelinePoint, error) {
	rows, err := p.db.QueryContext(ctx, `
		select
			bucket_ts,
			coalesce(sum(case when route_type = 'direct' then orig_bytes + repl_bytes else 0 end), 0) as direct_bytes,
			coalesce(sum(case when route_type != 'direct' then orig_bytes + repl_bytes else 0 end), 0) as vpn_bytes,
			coalesce(sum(case when route_type = 'direct' then orig_rate + repl_rate else 0 end), 0) as direct_rate,
			coalesce(sum(case when route_type != 'direct' then orig_rate + repl_rate else 0 end), 0) as vpn_rate,
			coalesce(sum(conn_count), 0) as conn_count
		from traffic_buckets
		where bucket_ts >= ?
		group by bucket_ts
		order by bucket_ts asc
	`, sinceTS)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []domain.TimelinePoint
	for rows.Next() {
		var pt domain.TimelinePoint
		if err := rows.Scan(
			&pt.BucketTS, &pt.DirectBytes, &pt.VpnBytes, &pt.DirectRate, &pt.VpnRate, &pt.ConnCount,
		); err != nil {
			return nil, err
		}
		out = append(out, pt)
	}
	return out, rows.Err()
}

func (p *Sqlite) UpsertKnownDevices(ctx context.Context, devices []domain.KnownDevice) error {
	if len(devices) == 0 {
		return nil
	}

	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	stmt, err := tx.PrepareContext(ctx, `
		insert into known_devices (ip, mac, host_name, vendor, link_type, iface, signal_dbm, last_seen)
		values (?, ?, ?, ?, ?, ?, ?, ?)
		on conflict(ip) do update set
			mac        = case when excluded.mac != '' then excluded.mac else known_devices.mac end,
			host_name  = case when excluded.host_name != '' then excluded.host_name else known_devices.host_name end,
			vendor     = case when excluded.vendor != '' then excluded.vendor else known_devices.vendor end,
			link_type  = case when excluded.link_type != 'unknown' then excluded.link_type else known_devices.link_type end,
			iface      = case when excluded.iface != '' then excluded.iface else known_devices.iface end,
			signal_dbm = case when excluded.signal_dbm is not null then excluded.signal_dbm else known_devices.signal_dbm end,
			last_seen  = max(known_devices.last_seen, excluded.last_seen)
	`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for _, d := range devices {
		var sig any
		if d.SignalDBm != nil {
			sig = *d.SignalDBm
		}
		if _, err := stmt.ExecContext(ctx, d.IP, d.MAC, d.HostName, d.Vendor, d.LinkType, d.Iface, sig, d.LastSeen); err != nil {
			return err
		}
	}

	return tx.Commit()
}

func (p *Sqlite) ListKnownDevices(ctx context.Context) ([]domain.KnownDevice, error) {
	rows, err := p.db.QueryContext(ctx, `
		select ip, mac, host_name, vendor, link_type, iface, signal_dbm, last_seen
		  from known_devices
		 order by last_seen desc
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []domain.KnownDevice
	for rows.Next() {
		var d domain.KnownDevice
		var sig sql.NullInt64
		if err := rows.Scan(&d.IP, &d.MAC, &d.HostName, &d.Vendor, &d.LinkType, &d.Iface, &sig, &d.LastSeen); err != nil {
			return nil, err
		}
		if sig.Valid {
			v := int(sig.Int64)
			d.SignalDBm = &v
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (p *Sqlite) ListNodeMeta(ctx context.Context) (map[string]domain.NodeMeta, error) {
	rows, err := p.db.QueryContext(ctx, `
		select id, custom_name, icon, zone, pos_x, pos_y, pinned, updated_at
		  from device_meta
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make(map[string]domain.NodeMeta)
	for rows.Next() {
		var m domain.NodeMeta
		var posX, posY sql.NullFloat64
		var pinned int
		if err := rows.Scan(&m.ID, &m.CustomName, &m.Icon, &m.Zone, &posX, &posY, &pinned, &m.UpdatedAt); err != nil {
			return nil, err
		}
		if posX.Valid {
			v := posX.Float64
			m.PosX = &v
		}
		if posY.Valid {
			v := posY.Float64
			m.PosY = &v
		}
		m.Pinned = pinned != 0
		out[m.ID] = m
	}
	return out, rows.Err()
}

func (p *Sqlite) UpsertNodeMeta(ctx context.Context, m domain.NodeMeta) error {
	var posX, posY any
	if m.PosX != nil {
		posX = *m.PosX
	}
	if m.PosY != nil {
		posY = *m.PosY
	}
	pinned := 0
	if m.Pinned {
		pinned = 1
	}

	_, err := p.db.ExecContext(ctx, `
		insert into device_meta (id, custom_name, icon, zone, pos_x, pos_y, pinned, updated_at)
		values (?, ?, ?, ?, ?, ?, ?, strftime('%Y-%m-%dT%H:%M:%fZ','now'))
		on conflict(id) do update set
			custom_name = excluded.custom_name,
			icon        = excluded.icon,
			zone        = excluded.zone,
			pos_x       = excluded.pos_x,
			pos_y       = excluded.pos_y,
			pinned      = excluded.pinned,
			updated_at  = excluded.updated_at
	`, m.ID, m.CustomName, m.Icon, m.Zone, posX, posY, pinned)
	return err
}

func (p *Sqlite) ResetLayoutPositions(ctx context.Context) error {
	_, err := p.db.ExecContext(ctx, `
		update device_meta
		   set pos_x = null, pos_y = null, pinned = 0, updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
	`)
	return err
}

// UpsertDNSIPCache stores IP -> DNS resolutions. Router DNS entries always take
// precedence over PTR or negative entries and are never overwritten by weaker sources.
func (p *Sqlite) UpsertDNSIPCache(ctx context.Context, entries []domain.DNSCacheEntry) error {
	if len(entries) == 0 {
		return nil
	}

	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	stmt, err := tx.PrepareContext(ctx, `
		insert into dns_ip_cache (ip, dns, source, updated_at)
		values (?, ?, ?, ?)
		on conflict(ip) do update set
			dns = case
				when excluded.source = 'openwrt_dns' then excluded.dns
				when excluded.source = 'address_list' and dns_ip_cache.source != 'openwrt_dns' then excluded.dns
				when excluded.source = 'ptr' and dns_ip_cache.source not in ('openwrt_dns', 'address_list') then excluded.dns
				when excluded.source = 'none' and dns_ip_cache.dns = '' then ''
				else dns_ip_cache.dns
			end,
			source = case
				when excluded.source = 'openwrt_dns' then excluded.source
				when excluded.source = 'address_list' and dns_ip_cache.source != 'openwrt_dns' then excluded.source
				when excluded.source = 'ptr' and dns_ip_cache.source not in ('openwrt_dns', 'address_list') then excluded.source
				when excluded.source = 'none' and dns_ip_cache.dns = '' then excluded.source
				else dns_ip_cache.source
			end,
			updated_at = case
				when excluded.source = 'openwrt_dns'
				  or (excluded.source = 'address_list' and dns_ip_cache.source != 'openwrt_dns')
				  or (excluded.source = 'ptr' and dns_ip_cache.source not in ('openwrt_dns', 'address_list'))
				  or (excluded.source = 'none' and dns_ip_cache.dns = '')
				then excluded.updated_at
				else dns_ip_cache.updated_at
			end
	`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for _, e := range entries {
		if _, err := stmt.ExecContext(ctx, e.IP, e.DNS, e.Source, e.UpdatedAt); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (p *Sqlite) LoadDNSIPCache(ctx context.Context) (map[string]domain.DNSCacheEntry, error) {
	out := make(map[string]domain.DNSCacheEntry)

	// 1) Seed from historical dst_conn_counts first (lowest priority)
	if rows, err := p.db.QueryContext(ctx, `
		select dst_ip, dst_dns
		  from dst_conn_counts
		 where dst_ip != '' and dst_dns != ''
		 order by updated_at asc
	`); err == nil {
		for rows.Next() {
			var ip, dns string
			if err := rows.Scan(&ip, &dns); err == nil && ip != "" && dns != "" {
				out[ip] = domain.DNSCacheEntry{IP: ip, DNS: dns, Source: "openwrt_dns"}
			}
		}
		_ = rows.Close()
	}

	// 2) Overlay dedicated dns_ip_cache
	rows, err := p.db.QueryContext(ctx, `
		select ip, dns, source, updated_at
		  from dns_ip_cache
	`)
	if err != nil {
		return out, nil
	}
	defer rows.Close()

	for rows.Next() {
		var e domain.DNSCacheEntry
		if err := rows.Scan(&e.IP, &e.DNS, &e.Source, &e.UpdatedAt); err != nil {
			return out, err
		}
		out[e.IP] = e
	}
	return out, rows.Err()
}

func (p *Sqlite) PruneDNSIPCache(ctx context.Context, olderThanTS int64) error {
	_, err := p.db.ExecContext(ctx, `delete from dns_ip_cache where updated_at < ?`, olderThanTS)
	return err
}

func (p *Sqlite) UpsertIPGeoCache(ctx context.Context, entries []domain.IPGeoInfo) error {
	if len(entries) == 0 {
		return nil
	}
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	stmt, err := tx.PrepareContext(ctx, `
		insert into ip_geo_cache (ip, asn, org_name, country_code, service_name, updated_at)
		values (?, ?, ?, ?, ?, ?)
		on conflict(ip) do update set
			asn          = excluded.asn,
			org_name     = excluded.org_name,
			country_code = excluded.country_code,
			service_name = excluded.service_name,
			updated_at   = excluded.updated_at
	`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for _, e := range entries {
		if _, err := stmt.ExecContext(ctx, e.IP, e.ASN, e.OrgName, e.CountryCode, e.ServiceName, e.UpdatedAt); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (p *Sqlite) LoadIPGeoCache(ctx context.Context) (map[string]domain.IPGeoInfo, error) {
	rows, err := p.db.QueryContext(ctx, `
		select ip, asn, org_name, country_code, service_name, updated_at
		  from ip_geo_cache
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make(map[string]domain.IPGeoInfo)
	for rows.Next() {
		var e domain.IPGeoInfo
		if err := rows.Scan(&e.IP, &e.ASN, &e.OrgName, &e.CountryCode, &e.ServiceName, &e.UpdatedAt); err != nil {
			return out, err
		}
		out[e.IP] = e
	}
	return out, rows.Err()
}

func (p *Sqlite) UpsertDevicePresence(ctx context.Context, ipList []struct {
	IP       string
	BucketTS int64
	Online   bool
	Active   bool
}) error {
	if len(ipList) == 0 {
		return nil
	}
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	stmt, err := tx.PrepareContext(ctx, `
		insert into device_presence (ip, bucket_ts, online, active)
		values (?, ?, ?, ?)
		on conflict(ip, bucket_ts) do update set
			online = max(device_presence.online, excluded.online),
			active = max(device_presence.active, excluded.active)
	`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for _, it := range ipList {
		on, act := 0, 0
		if it.Online {
			on = 1
		}
		if it.Active {
			act = 1
		}
		if _, err := stmt.ExecContext(ctx, it.IP, it.BucketTS, on, act); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (p *Sqlite) GetDevicePresence(ctx context.Context, ip string, sinceTS int64) ([]domain.DevicePresenceBucket, error) {
	rows, err := p.db.QueryContext(ctx, `
		select bucket_ts, online, active
		  from device_presence
		 where ip = ? and bucket_ts >= ?
		 order by bucket_ts asc
	`, ip, sinceTS)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []domain.DevicePresenceBucket
	for rows.Next() {
		var b domain.DevicePresenceBucket
		var on, act int
		if err := rows.Scan(&b.BucketTS, &on, &act); err != nil {
			return nil, err
		}
		b.Online = on != 0
		b.Active = act != 0
		out = append(out, b)
	}
	return out, rows.Err()
}

func (p *Sqlite) PruneDevicePresence(ctx context.Context, olderThanTS int64) error {
	_, err := p.db.ExecContext(ctx, `delete from device_presence where bucket_ts < ?`, olderThanTS)
	return err
}

func (p *Sqlite) GetDeviceRateHistory(ctx context.Context, ip string, sinceTS int64) ([]domain.DeviceRatePoint, error) {
	rows, err := p.db.QueryContext(ctx, `
		select bucket_ts,
		       coalesce(sum(orig_rate), 0) as tx_rate,
		       coalesce(sum(repl_rate), 0) as rx_rate,
		       coalesce(sum(orig_bytes + repl_bytes), 0) as total_bytes
		  from traffic_buckets
		 where src_ip = ? and bucket_ts >= ?
		 group by bucket_ts
		 order by bucket_ts asc
	`, ip, sinceTS)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []domain.DeviceRatePoint
	for rows.Next() {
		var pt domain.DeviceRatePoint
		if err := rows.Scan(&pt.TS, &pt.TxRate, &pt.RxRate, &pt.TotalBytes); err != nil {
			return nil, err
		}
		out = append(out, pt)
	}
	return out, rows.Err()
}

type DeviceDeleteCounts struct {
	Connections    int64 `json:"connections"`
	TrafficBuckets int64 `json:"trafficBuckets"`
	DevicePresence int64 `json:"devicePresence"`
	KnownDevices   int64 `json:"knownDevices"`
	DeviceMeta     int64 `json:"deviceMeta"`
}

// DeleteDeviceData removes all persisted rows associated with a source device IP
// across connections, traffic_buckets, device_presence, known_devices, and device_meta.
func (p *Sqlite) DeleteDeviceData(ctx context.Context, ip string) (DeviceDeleteCounts, error) {
	var counts DeviceDeleteCounts

	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return counts, err
	}
	defer func() { _ = tx.Rollback() }()

	execCount := func(query string, arg any) (int64, error) {
		res, err := tx.ExecContext(ctx, query, arg)
		if err != nil {
			return 0, err
		}
		n, _ := res.RowsAffected()
		return n, nil
	}

	if counts.Connections, err = execCount(`delete from connections where src_ip = ?`, ip); err != nil {
		return counts, err
	}
	if counts.TrafficBuckets, err = execCount(`delete from traffic_buckets where src_ip = ?`, ip); err != nil {
		return counts, err
	}
	if counts.DevicePresence, err = execCount(`delete from device_presence where ip = ?`, ip); err != nil {
		return counts, err
	}
	if counts.KnownDevices, err = execCount(`delete from known_devices where ip = ?`, ip); err != nil {
		return counts, err
	}
	if counts.DeviceMeta, err = execCount(`delete from device_meta where id = ?`, "dev:"+ip); err != nil {
		return counts, err
	}
	if _, err = execCount(`delete from device_controls where ip = ?`, ip); err != nil {
		return counts, err
	}

	if err := tx.Commit(); err != nil {
		return counts, err
	}
	return counts, nil
}

func (p *Sqlite) UpsertDeviceControl(ctx context.Context, ip string, paused bool, speedLimitMbps int) error {
	if !paused && speedLimitMbps <= 0 {
		_, err := p.db.ExecContext(ctx, `delete from device_controls where ip = ?`, ip)
		return err
	}
	pVal := 0
	if paused {
		pVal = 1
	}
	if speedLimitMbps < 0 {
		speedLimitMbps = 0
	}
	_, err := p.db.ExecContext(ctx, `
		insert into device_controls (ip, paused, speed_limit_mbps, updated_at)
		values (?, ?, ?, strftime('%Y-%m-%dT%H:%M:%fZ','now'))
		on conflict(ip) do update set
			paused           = excluded.paused,
			speed_limit_mbps = excluded.speed_limit_mbps,
			updated_at       = excluded.updated_at
	`, ip, pVal, speedLimitMbps)
	return err
}

func (p *Sqlite) ListDeviceControls(ctx context.Context) (paused map[string]bool, speedLimits map[string]int, err error) {
	paused = map[string]bool{}
	speedLimits = map[string]int{}

	rows, err := p.db.QueryContext(ctx, `select ip, paused, speed_limit_mbps from device_controls`)
	if err != nil {
		return paused, speedLimits, err
	}
	defer rows.Close()

	for rows.Next() {
		var ip string
		var pVal, limit int
		if err := rows.Scan(&ip, &pVal, &limit); err != nil {
			return paused, speedLimits, err
		}
		if pVal != 0 {
			paused[ip] = true
		}
		if limit > 0 {
			speedLimits[ip] = limit
		}
	}
	return paused, speedLimits, rows.Err()
}
