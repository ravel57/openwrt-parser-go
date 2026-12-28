package service

import (
	"context"
	"fmt"
	"math"
	"net"
	"strings"
	"time"

	"openwrt-parser-go/internal/domain"
	"openwrt-parser-go/internal/openwrt"
	"openwrt-parser-go/internal/storage"
)

type gatewayHealth struct {
	status     string // "up" | "degraded" | "down" | "unknown"
	latencyMs  *float64
	packetLoss int
	checkedAt  int64
}

// PingTarget pings an IP or domain via OpenWrt ping (optionally bound to a specific interface).
func (s *TopologyService) PingTarget(ctx context.Context, target, routingTable string, mock bool) (domain.PingResult, error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return domain.PingResult{}, fmt.Errorf("target is empty")
	}
	if mock || s.ow == nil {
		base := 11.4
		if strings.HasPrefix(target, "192.168.") || strings.HasPrefix(target, "172.22.") || strings.HasPrefix(target, "10.") {
			base = 2.1
		} else if routingTable != "" {
			base = 41.6
		}
		jitter := math.Sin(float64(time.Now().Unix()%30)) * 2.4
		avg := math.Round((base+math.Abs(jitter))*10) / 10
		minV := math.Round(math.Max(0.3, avg-1.4)*10) / 10
		maxV := math.Round((avg+2.2)*10) / 10
		return domain.PingResult{
			Target:       target,
			RoutingTable: routingTable,
			Status:       "up",
			AvgMs:        &avg,
			MinMs:        &minV,
			MaxMs:        &maxV,
			Sent:         3,
			Received:     3,
			LossPct:      0,
		}, nil
	}

	pctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()

	iface := strings.TrimSpace(routingTable)
	// Strip pbr_ prefix if the UI passed a PBR table name as routingTable
	if strings.HasPrefix(strings.ToLower(iface), "pbr_") {
		iface = iface[4:]
	}
	out, err := s.ow.Ping(pctx, target, iface, 3)
	if err != nil {
		return domain.PingResult{
			Target:       target,
			RoutingTable: routingTable,
			Status:       "down",
			Sent:         3,
			Received:     0,
			LossPct:      100,
		}, nil
	}
	sum := openwrt.ParsePingOutput(out, 3)
	return domain.PingResult{
		Target:       target,
		RoutingTable: routingTable,
		Status:       sum.Status,
		AvgMs:        sum.AvgMs,
		MinMs:        sum.MinMs,
		MaxMs:        sum.MaxMs,
		Sent:         sum.Sent,
		Received:     sum.Received,
		LossPct:      sum.LossPct,
	}, nil
}

// StartHealthMonitor periodically probes Direct WAN and VPN Gateway health in the background.
func (s *TopologyService) StartHealthMonitor(ctx context.Context, mockMode bool) {
	runProbe := func() {
		if mockMode || s.ow == nil {
			now := time.Now().Unix()
			dLat := math.Round((11.2+math.Abs(math.Sin(float64(now)*0.1))*3.1)*10) / 10
			vLat := math.Round((39.5+math.Abs(math.Cos(float64(now)*0.08))*7.4)*10) / 10
			s.healthMu.Lock()
			s.gwHealth["gw:direct"] = gatewayHealth{status: "up", latencyMs: &dLat, packetLoss: 0, checkedAt: now}
			s.gwHealth["gw:vpn"] = gatewayHealth{status: "up", latencyMs: &vLat, packetLoss: 0, checkedAt: now}
			s.healthMu.Unlock()
			return
		}

		pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()

		directIface := s.cfg.DirectInterface
		if directIface == "" {
			directIface = "wan"
		}
		directRes, _ := s.PingTarget(pctx, "1.1.1.1", directIface, false)
		if directRes.Status == "down" {
			// Fallback without -I if the WAN interface name doesn't match directly
			directRes, _ = s.PingTarget(pctx, "1.1.1.1", "", false)
		}

		s.healthMu.RLock()
		pol := s.lastPolicy
		s.healthMu.RUnlock()

		var vpnRes domain.PingResult
		if pol.vpnInterface != "" {
			vpnRes, _ = s.PingTarget(pctx, "1.1.1.1", pol.vpnInterface, false)
			if vpnRes.Status == "down" && pol.gatewayIP != "" {
				vpnRes, _ = s.PingTarget(pctx, pol.gatewayIP, "", false)
			}
		} else if pol.gatewayIP != "" {
			vpnRes, _ = s.PingTarget(pctx, pol.gatewayIP, "", false)
		} else {
			vpnRes = domain.PingResult{Status: "unknown"}
		}

		now := time.Now().Unix()
		s.healthMu.Lock()
		s.gwHealth["gw:direct"] = gatewayHealth{
			status:     directRes.Status,
			latencyMs:  directRes.AvgMs,
			packetLoss: directRes.LossPct,
			checkedAt:  now,
		}
		if vpnRes.Status != "" {
			s.gwHealth["gw:vpn"] = gatewayHealth{
				status:     vpnRes.Status,
				latencyMs:  vpnRes.AvgMs,
				packetLoss: vpnRes.LossPct,
				checkedAt:  now,
			}
		}
		s.healthMu.Unlock()
	}

	go func() {
		select {
		case <-ctx.Done():
			return
		case <-time.After(1500 * time.Millisecond):
		}
		runProbe()
		t := time.NewTicker(15 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				runProbe()
			}
		}
	}()
}

// ReconcileDeviceControls reapplies persisted SQLite pauses and speed limits
// into kernel nftables (e.g. after a router reboot or firewall restart).
func (s *TopologyService) ReconcileDeviceControls(ctx context.Context) {
	if s.repo == nil || s.ow == nil {
		return
	}
	paused, limits, err := s.repo.ListDeviceControls(ctx)
	if err != nil || (len(paused) == 0 && len(limits) == 0) {
		return
	}
	rctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	_ = s.ow.SyncDeviceControlsNFT(rctx, paused, limits)
}

// SetDeviceControl sets internet pause (UCI firewall + nftables) and/or speed
// limit (nftables) for a LAN IP and persists the state in SQLite.
func (s *TopologyService) SetDeviceControl(ctx context.Context, ip string, paused *bool, speedLimitMbps *int, mock bool) error {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return fmt.Errorf("ip is required")
	}
	parsed := net.ParseIP(ip)
	if parsed == nil || parsed.To4() == nil {
		return fmt.Errorf("invalid IPv4 address: %q", ip)
	}
	ip = parsed.String()

	if mock || s.ow == nil {
		s.mockMu.Lock()
		if paused != nil {
			if *paused {
				s.mockPaused[ip] = true
			} else {
				delete(s.mockPaused, ip)
			}
		}
		if speedLimitMbps != nil {
			if *speedLimitMbps > 0 {
				s.mockLimits[ip] = *speedLimitMbps
			} else {
				delete(s.mockLimits, ip)
			}
		}
		s.mockMu.Unlock()
		return nil
	}

	cctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	// Load existing persisted controls so updating one setting preserves the other.
	nextPaused := map[string]bool{}
	nextLimits := map[string]int{}
	if s.repo != nil {
		if p, l, err := s.repo.ListDeviceControls(cctx); err == nil {
			nextPaused = p
			nextLimits = l
		}
	}

	curPaused := nextPaused[ip]
	curLimit := nextLimits[ip]
	if paused != nil {
		curPaused = *paused
		if curPaused {
			nextPaused[ip] = true
		} else {
			delete(nextPaused, ip)
		}
	}
	if speedLimitMbps != nil {
		curLimit = *speedLimitMbps
		if curLimit > 0 {
			nextLimits[ip] = curLimit
		} else {
			delete(nextLimits, ip)
		}
	}

	if paused != nil {
		if err := s.ow.SetDevicePaused(cctx, ip, curPaused); err != nil {
			return err
		}
	}
	if err := s.ow.SyncDeviceControlsNFT(cctx, nextPaused, nextLimits, ip); err != nil {
		return err
	}
	if s.repo != nil {
		if err := s.repo.UpsertDeviceControl(cctx, ip, curPaused, curLimit); err != nil {
			return err
		}
	}
	return nil
}

// ResetDevice reverts all router-side rules applied to a source device IP
// (ignoreLanToVpn PBR policy, internet pause firewall rule, nftables speed limit)
// and permanently erases all data about the device from SQLite and in-memory caches.
func (s *TopologyService) ResetDevice(ctx context.Context, ip string, mock bool) (storage.DeviceDeleteCounts, error) {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return storage.DeviceDeleteCounts{}, fmt.Errorf("ip is required")
	}
	parsed := net.ParseIP(ip)
	if parsed == nil || parsed.To4() == nil {
		return storage.DeviceDeleteCounts{}, fmt.Errorf("invalid IPv4 address: %q", ip)
	}
	ip = parsed.String()

	// 1) Roll back router-side changes for this source device
	if !mock && s.ow != nil {
		rctx, cancel := context.WithTimeout(ctx, 90*time.Second)
		defer cancel()

		if s.cfg.IgnoreLanToVpnListName != "" {
			if rows, err := s.ow.AddressListIgnoreVPN(rctx, s.cfg.IgnoreLanToVpnListName); err == nil {
				deleted := false
				for _, r := range rows {
					if strings.EqualFold(strings.TrimSpace(r["address"]), ip) {
						if err := s.ow.AddressListDelete(rctx, r[".id"]); err != nil {
							return storage.DeviceDeleteCounts{}, err
						}
						deleted = true
					}
				}
				if deleted {
					if err := s.ow.CommitAddressLists(rctx, s.cfg.IgnoreLanToVpnListName, ip); err != nil {
						return storage.DeviceDeleteCounts{}, err
					}
				}
			}
		}

		if err := s.ow.SetDevicePaused(rctx, ip, false); err != nil {
			return storage.DeviceDeleteCounts{}, err
		}

		remPaused := map[string]bool{}
		remLimits := map[string]int{}
		if s.repo != nil {
			if p, l, err := s.repo.ListDeviceControls(rctx); err == nil {
				remPaused = p
				remLimits = l
			}
		}
		delete(remPaused, ip)
		delete(remLimits, ip)
		if err := s.ow.SyncDeviceControlsNFT(rctx, remPaused, remLimits, ip); err != nil {
			return storage.DeviceDeleteCounts{}, err
		}
	}

	// 2) Clear mock & in-memory caches for this IP
	s.mockMu.Lock()
	delete(s.mockIgnoreLan, ip)
	delete(s.mockPaused, ip)
	delete(s.mockLimits, ip)
	s.mockMu.Unlock()

	s.rateMu.Lock()
	delete(s.rateRing, ip)
	s.rateMu.Unlock()

	s.connRateMu.Lock()
	for k := range s.prevConnBytes {
		if k.srcIP == ip {
			delete(s.prevConnBytes, k)
		}
	}
	s.connRateMu.Unlock()

	// 3) Wipe all persisted DB rows for this device
	if s.repo == nil {
		return storage.DeviceDeleteCounts{}, nil
	}
	return s.repo.DeleteDeviceData(ctx, ip)
}

// recordLiveRates appends live per-device rates into the in-memory ring buffer (last 60 samples).
func (s *TopologyService) recordLiveRates(ts int64, devices []domain.TopologyDevice) {
	s.rateMu.Lock()
	defer s.rateMu.Unlock()
	for _, d := range devices {
		pts := s.rateRing[d.IP]
		if len(pts) > 0 && pts[len(pts)-1].TS == ts {
			continue
		}
		pts = append(pts, domain.DeviceRatePoint{
			TS:         ts,
			TxRate:     d.TxRate,
			RxRate:     d.RxRate,
			TotalBytes: d.TotalBytes,
		})
		if len(pts) > 60 {
			pts = pts[len(pts)-60:]
		}
		s.rateRing[d.IP] = pts
	}
}

// GetDeviceHistory returns sparkline rate points and 24-hour presence buckets for a device IP.
func (s *TopologyService) GetDeviceHistory(ctx context.Context, ip string, mock bool) (*domain.DeviceHistoryResponse, error) {
	ip = strings.TrimSpace(ip)
	now := time.Now().Unix()

	if mock {
		return buildMockDeviceHistory(ip, now), nil
	}

	var ratePoints []domain.DeviceRatePoint
	if s.repo != nil {
		if dbPts, err := s.repo.GetDeviceRateHistory(ctx, ip, now-3600); err == nil {
			ratePoints = append(ratePoints, dbPts...)
		}
	}
	s.rateMu.RLock()
	ringPts := append([]domain.DeviceRatePoint(nil), s.rateRing[ip]...)
	s.rateMu.RUnlock()

	if len(ringPts) >= 4 {
		ratePoints = ringPts
	} else if len(ringPts) > 0 {
		lastDB := int64(0)
		if len(ratePoints) > 0 {
			lastDB = ratePoints[len(ratePoints)-1].TS
		}
		for _, p := range ringPts {
			if p.TS > lastDB {
				ratePoints = append(ratePoints, p)
			}
		}
	}
	if ratePoints == nil {
		ratePoints = []domain.DeviceRatePoint{}
	}

	since24 := ((now - 24*3600) / 300) * 300
	var presence []domain.DevicePresenceBucket
	if s.repo != nil {
		if dbPres, err := s.repo.GetDevicePresence(ctx, ip, since24); err == nil {
			presence = dbPres
		}
	}
	if presence == nil {
		presence = []domain.DevicePresenceBucket{}
	}

	var onlineSecs, activeSecs, firstSeen, lastSeen int64
	for _, b := range presence {
		if b.Online {
			onlineSecs += 300
			if firstSeen == 0 {
				firstSeen = b.BucketTS
			}
			lastSeen = b.BucketTS
		}
		if b.Active {
			activeSecs += 300
		}
	}

	return &domain.DeviceHistoryResponse{
		IP:           ip,
		RatePoints:   ratePoints,
		Presence:     presence,
		OnlineSecs24: onlineSecs,
		ActiveSecs24: activeSecs,
		FirstSeen24:  firstSeen,
		LastSeen:     lastSeen,
	}, nil
}

func buildMockDeviceHistory(ip string, now int64) *domain.DeviceHistoryResponse {
	seed := 0.0
	for i := 0; i < len(ip); i++ {
		seed += float64(ip[i]) * 0.13
	}

	ratePts := make([]domain.DeviceRatePoint, 0, 30)
	baseRx := 6_000_000.0
	baseTx := 800_000.0
	if strings.HasSuffix(ip, ".30") {
		baseRx = 32_000_000
	} else if strings.HasSuffix(ip, ".15") {
		baseRx = 22_000_000
		baseTx = 2_400_000
	} else if strings.HasSuffix(ip, ".52") {
		baseRx = 12_000
		baseTx = 8_000
	} else if strings.HasSuffix(ip, ".78") {
		baseRx = 0
		baseTx = 0
	}
	for i := 29; i >= 0; i-- {
		ts := now - int64(i*5)
		w := 0.45 + 0.55*math.Abs(math.Sin(float64(i)*0.27+seed))
		w2 := 0.4 + 0.6*math.Abs(math.Cos(float64(i)*0.31+seed))
		rx := int64(baseRx * w)
		tx := int64(baseTx * w2)
		ratePts = append(ratePts, domain.DeviceRatePoint{
			TS:         ts,
			RxRate:     rx,
			TxRate:     tx,
			TotalBytes: (rx + tx) * 5 / 8,
		})
	}

	baseBucket := (now / 300) * 300
	presence := make([]domain.DevicePresenceBucket, 0, 180)
	isAlwaysOn := strings.HasSuffix(ip, ".40") || strings.HasSuffix(ip, ".52")
	isOfflineNow := strings.HasSuffix(ip, ".78")

	var onlineSecs, activeSecs, firstSeen, lastSeen int64
	for i := 287; i >= 0; i-- {
		ts := baseBucket - int64(i*300)
		h := time.Unix(ts, 0).Hour()
		online := isAlwaysOn || (h >= 8 && h <= 23 && (!isOfflineNow || i > 6))
		if !isAlwaysOn && !online {
			continue
		}
		active := online && (isAlwaysOn || math.Sin(float64(i)*0.19+seed) > -0.15)
		presence = append(presence, domain.DevicePresenceBucket{
			BucketTS: ts,
			Online:   online,
			Active:   active,
		})
		onlineSecs += 300
		if active {
			activeSecs += 300
		}
		if firstSeen == 0 {
			firstSeen = ts
		}
		lastSeen = ts
	}

	return &domain.DeviceHistoryResponse{
		IP:           ip,
		RatePoints:   ratePts,
		Presence:     presence,
		OnlineSecs24: onlineSecs,
		ActiveSecs24: activeSecs,
		FirstSeen24:  firstSeen,
		LastSeen:     lastSeen,
	}
}
