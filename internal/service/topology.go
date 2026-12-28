package service

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"openwrt-parser-go/internal/domain"
	"openwrt-parser-go/internal/openwrt"
	"openwrt-parser-go/internal/storage"
)

type TopologyConfig struct {
	IgnoreVPNListName       string
	IgnoreLanToVpnListName  string
	IgnoreVPNInterface      string
	IgnoreLanToVpnInterface string
	DirectInterface         string
	VPNInterface            string
	VPNGatewayIP            string
	VPNRoutingMark          string
	VPNSrcCIDR              string
}

type connTupleKey struct {
	proto   string
	srcIP   string
	srcPort int
	dstIP   string
	dstPort int
}

type connByteSample struct {
	origBytes int64
	replBytes int64
	ts        time.Time
}

type TopologyService struct {
	ow   *openwrt.Client
	repo *storage.Sqlite
	cfg  TopologyConfig

	ptr *AsyncPTRResolver
	geo *AsyncGeoResolver

	dnsSeedOnce sync.Once
	geoSeedOnce sync.Once

	healthMu   sync.RWMutex
	gwHealth   map[string]gatewayHealth
	lastPolicy vpnPolicy

	connRateMu    sync.Mutex
	prevConnBytes map[connTupleKey]connByteSample

	rateMu   sync.RWMutex
	rateRing map[string][]domain.DeviceRatePoint

	mockMu        sync.RWMutex
	mockIgnoreVpn map[string]bool
	mockIgnoreLan map[string]bool
	mockPaused    map[string]bool
	mockLimits    map[string]int
}

func NewTopologyService(
	ow *openwrt.Client,
	repo *storage.Sqlite,
	cfg TopologyConfig,
) *TopologyService {
	if cfg.DirectInterface == "" {
		cfg.DirectInterface = "wan"
	}
	if cfg.IgnoreVPNInterface == "" {
		cfg.IgnoreVPNInterface = cfg.DirectInterface
	}
	if cfg.IgnoreLanToVpnInterface == "" {
		cfg.IgnoreLanToVpnInterface = cfg.DirectInterface
	}
	return &TopologyService{
		ow:            ow,
		repo:          repo,
		cfg:           cfg,
		ptr:           NewAsyncPTRResolver(repo),
		geo:           NewAsyncGeoResolver(repo),
		gwHealth:      map[string]gatewayHealth{},
		prevConnBytes: map[connTupleKey]connByteSample{},
		rateRing:      map[string][]domain.DeviceRatePoint{},
		mockIgnoreVpn: map[string]bool{
			"ya.ru":            true,
			"yandex.ru":        true,
			"sberbank.ru":      true,
			"gosuslugi.ru":     true,
			"steampowered.com": true,
		},
		mockIgnoreLan: map[string]bool{
			"192.168.1.40": true,
			"192.168.1.52": true,
		},
		mockPaused: map[string]bool{},
		mockLimits: map[string]int{},
	}
}

func (s *TopologyService) ensureGeoSeeded(ctx context.Context) {
	s.geoSeedOnce.Do(func() {
		if s.repo == nil {
			return
		}
		if entries, err := s.repo.LoadIPGeoCache(ctx); err == nil && len(entries) > 0 {
			s.geo.Seed(entries)
		}
	})
}

func (s *TopologyService) ensureDNSSeeded(ctx context.Context) {
	s.dnsSeedOnce.Do(func() {
		if s.repo == nil {
			return
		}
		if entries, err := s.repo.LoadDNSIPCache(ctx); err == nil && len(entries) > 0 {
			s.ptr.Seed(entries)
		}
	})
}

func (s *TopologyService) SetMockIgnoreDNS(domains string, enabled bool) {
	s.mockMu.Lock()
	defer s.mockMu.Unlock()
	for _, d := range openwrt.SplitDomainsCSV(domains) {
		dl := strings.ToLower(strings.TrimSpace(d))
		if dl == "" {
			continue
		}
		rd := ExtractRootDomain(dl)
		if enabled {
			s.mockIgnoreVpn[dl] = true
			if rd != "" {
				s.mockIgnoreVpn[rd] = true
			}
		} else {
			delete(s.mockIgnoreVpn, dl)
			if rd != "" {
				delete(s.mockIgnoreVpn, rd)
			}
		}
	}
}

func (s *TopologyService) SetMockIgnoreLan(ip string, enabled bool) {
	s.mockMu.Lock()
	defer s.mockMu.Unlock()
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return
	}
	if enabled {
		s.mockIgnoreLan[ip] = true
	} else {
		delete(s.mockIgnoreLan, ip)
	}
}

type TopologyQuery struct {
	Window   string // "live" | "15m" | "1h" | "24h"
	BucketTS int64  // optional specific minute bucket when scrubbing timeline
	Mock     bool
}

type vpnPolicy struct {
	detected      bool
	defaultViaVPN bool // true: LAN -> VPN unless in ignore lists; false: inverted (only listed go to VPN)
	vpnInterface  string
	directIface   string
	routingMark   string
	gatewayIP     string
	ruleComment   string
	srcNet        *net.IPNet
	srcNegated    bool
	ipRuleMarks   []openwrt.IPRuleMark
	tableDevices  map[string]string
	vpnDstMatcher *AddressMatcher // populated in inverted mode or from pbr_<vpn> nftsets
}

func isDirectIfaceName(name, configuredDirect string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" {
		return false
	}
	if configuredDirect != "" && strings.EqualFold(n, strings.TrimSpace(configuredDirect)) {
		return true
	}
	for _, kw := range []string{"wan", "main", "direct", "isp", "pppoe"} {
		if n == kw || strings.HasPrefix(n, kw) || strings.HasSuffix(n, "_"+kw) || strings.Contains(n, "pbr_"+kw) {
			return true
		}
	}
	return false
}

func isVPNIfaceName(name, ifaceType string) bool {
	t := strings.ToLower(strings.TrimSpace(ifaceType))
	if t == "tun" || t == "wg" {
		return true
	}
	n := strings.ToLower(strings.TrimSpace(name))
	for _, kw := range []string{"singbox", "sing-box", "tun", "wg", "vpn", "ovpn", "utun", "tailscale", "xray", "v2ray"} {
		if strings.HasPrefix(n, kw) || strings.Contains(n, kw) {
			return true
		}
	}
	return false
}

func detectOpenWrtVPNPolicy(snap *openwrt.TopologyRawSnapshot, cfg TopologyConfig) vpnPolicy {
	directIface := strings.TrimSpace(cfg.DirectInterface)
	if directIface == "" {
		directIface = "wan"
	}

	pol := vpnPolicy{
		directIface:   directIface,
		vpnInterface:  strings.TrimSpace(cfg.VPNInterface),
		gatewayIP:     strings.TrimSpace(cfg.VPNGatewayIP),
		routingMark:   strings.TrimSpace(cfg.VPNRoutingMark),
		defaultViaVPN: isDirectIfaceName(cfg.IgnoreVPNInterface, directIface),
	}
	if cfg.VPNSrcCIDR != "" {
		if n, neg := ParseCIDROrIP(cfg.VPNSrcCIDR); n != nil {
			pol.srcNet = n
			pol.srcNegated = neg
		}
	}

	if snap == nil {
		if pol.vpnInterface != "" || pol.gatewayIP != "" || pol.routingMark != "" {
			pol.detected = true
		}
		return pol
	}

	pol.ipRuleMarks = snap.IPRuleMarks
	pol.tableDevices = snap.TableDevices

	// 1) Detect active VPN interface from live network interfaces
	if pol.vpnInterface == "" {
		for _, ifc := range snap.Interfaces {
			if isVPNIfaceName(ifc.Name, ifc.Type) && ifc.Running {
				pol.vpnInterface = ifc.Name
				break
			}
		}
	}
	// Fallback: any VPN interface even if operstate is "unknown" (typical for TUN)
	if pol.vpnInterface == "" {
		for _, ifc := range snap.Interfaces {
			if isVPNIfaceName(ifc.Name, ifc.Type) {
				pol.vpnInterface = ifc.Name
				break
			}
		}
	}
	// Fallback: non-direct interface in PBR policies
	if pol.vpnInterface == "" {
		for _, p := range snap.PBRPolicies {
			if p.Enabled && p.Interface != "" && !isDirectIfaceName(p.Interface, directIface) {
				pol.vpnInterface = p.Interface
				break
			}
		}
	}
	// Fallback: non-direct table device in ip rules/routes
	if pol.vpnInterface == "" {
		for _, r := range snap.IPRuleMarks {
			if !isDirectIfaceName(r.Table, directIface) && isVPNIfaceName(r.Table, "") {
				if dev := snap.TableDevices[r.Table]; dev != "" {
					pol.vpnInterface = dev
				} else {
					pol.vpnInterface = r.Table
				}
				break
			}
		}
	}

	if snap.SingBoxRunning || pol.vpnInterface != "" || pol.gatewayIP != "" || pol.routingMark != "" {
		pol.detected = true
	}

	if pol.routingMark == "" {
		if pol.vpnInterface != "" {
			pol.routingMark = pol.vpnInterface
		} else if snap.SingBoxRunning {
			pol.routingMark = "sing-box"
		}
	}

	if pol.detected {
		modeDesc := fmt.Sprintf("PBR (bypass via %s)", cfg.IgnoreVPNInterface)
		if !pol.defaultViaVPN {
			modeDesc = fmt.Sprintf("PBR (selective via %s)", cfg.IgnoreVPNInterface)
		}
		if snap.SingBoxRunning && pol.vpnInterface != "" {
			pol.ruleComment = fmt.Sprintf("sing-box (%s) · %s", pol.vpnInterface, modeDesc)
		} else if snap.SingBoxRunning {
			pol.ruleComment = fmt.Sprintf("sing-box · %s", modeDesc)
		} else if pol.vpnInterface != "" {
			pol.ruleComment = fmt.Sprintf("VPN %s · %s", pol.vpnInterface, modeDesc)
		} else {
			pol.ruleComment = modeDesc
		}
	}

	return pol
}

func (p vpnPolicy) classifyFwmark(mark uint64, markRaw string) (routeType string, label string, matched bool) {
	if mark == 0 {
		return "", "", false
	}
	if p.routingMark != "" && strings.EqualFold(markRaw, p.routingMark) {
		return "vpn", p.routingMark, true
	}
	for _, r := range p.ipRuleMarks {
		if (mark & r.Mask) == (r.Mark & r.Mask) {
			table := r.Table
			if isDirectIfaceName(table, p.directIface) {
				return "direct", table, true
			}
			if isVPNIfaceName(table, "") || (p.vpnInterface != "" && strings.Contains(strings.ToLower(table), strings.ToLower(p.vpnInterface))) {
				return "vpn", table, true
			}
			if dev := p.tableDevices[table]; dev != "" {
				if isVPNIfaceName(dev, "") {
					return "vpn", table, true
				}
				if isDirectIfaceName(dev, p.directIface) {
					return "direct", table, true
				}
			}
		}
	}
	return "", "", false
}

func (p vpnPolicy) evaluate(
	srcIP, dstIP, dstDNS, rootDomain string,
	mark uint64, markRaw string,
	ignoreLanMatcher, ignoreVpnMatcher *AddressMatcher,
	isContainer bool,
) (routeType string, effectiveMark string) {
	// 1) Explicit fwmark mapped via `ip rule` / PBR
	if rt, lbl, ok := p.classifyFwmark(mark, markRaw); ok {
		return rt, lbl
	}

	if !p.detected {
		return "direct", ""
	}

	if p.gatewayIP != "" && srcIP == p.gatewayIP {
		return "direct", ""
	}

	if p.srcNet != nil {
		ip := net.ParseIP(srcIP)
		if ip == nil {
			return "direct", ""
		}
		inNet := p.srcNet.Contains(ip)
		if (!p.srcNegated && !inNet) || (p.srcNegated && inNet) {
			return "direct", ""
		}
	} else if isContainer {
		return "direct", ""
	}

	if p.defaultViaVPN {
		// Standard mode: LAN goes through VPN unless bypassed by ignoreLanToVpn or ignoreVpn
		if ignoreLanMatcher.MatchesIP(srcIP) {
			return "direct", ""
		}
		if ignoreVpnMatcher.Matches(dstIP, dstDNS, rootDomain) {
			return "direct", ""
		}
		return "vpn", p.routingMark
	}

	// Inverted mode: traffic goes Direct WAN unless listed in VPN policy / nftset
	if p.vpnDstMatcher != nil && p.vpnDstMatcher.Matches(dstIP, dstDNS, rootDomain) {
		return "vpn", p.routingMark
	}
	if ignoreVpnMatcher.Matches(dstIP, dstDNS, rootDomain) {
		return "vpn", p.routingMark
	}
	return "direct", ""
}

type liveSnapshot struct {
	timestamp        int64
	routerName       string
	routerAddr       string
	interfaces       []domain.RouterInterface
	devices          map[string]*domain.KnownDevice
	connections      []domain.Connection
	ignoreVpnMatcher *AddressMatcher
	ignoreLanMatcher *AddressMatcher
	pausedIPs        map[string]bool
	speedLimits      map[string]int
	onlineDeviceIPs  map[string]bool
	policy           vpnPolicy
}

func isWifiIfaceName(iface, ifaceType string) bool {
	t := strings.ToLower(ifaceType)
	if t == "wifi" || strings.Contains(t, "wlan") || strings.Contains(t, "wireless") {
		return true
	}
	n := strings.ToLower(iface)
	return strings.HasPrefix(n, "wlan") || strings.HasPrefix(n, "wifi") ||
		strings.Contains(n, "-ap") || strings.HasPrefix(n, "phy") ||
		strings.HasPrefix(n, "ra") || strings.HasPrefix(n, "ath") ||
		strings.Contains(n, "wireless")
}

func isContainerIfaceName(iface, ifaceType string) bool {
	t := strings.ToLower(ifaceType)
	if t == "veth" || strings.Contains(t, "container") || strings.Contains(t, "docker") {
		return true
	}
	n := strings.ToLower(iface)
	return strings.HasPrefix(n, "veth") || strings.Contains(n, "docker") ||
		strings.Contains(n, "container") || strings.HasPrefix(n, "lxc") || strings.HasPrefix(n, "podman")
}

func isEthernetIfaceName(iface, ifaceType string) bool {
	t := strings.ToLower(ifaceType)
	if t == "ether" || t == "bridge" || strings.Contains(t, "sfp") || strings.Contains(t, "bond") {
		return true
	}
	n := strings.ToLower(iface)
	return strings.HasPrefix(n, "eth") || strings.HasPrefix(n, "lan") ||
		strings.HasPrefix(n, "sfp") || strings.HasPrefix(n, "br-lan")
}

func classifyIngressID(linkType, iface, ifaceType string) string {
	if linkType == "container" || isContainerIfaceName(iface, ifaceType) {
		return "in:containers"
	}
	if linkType == "wifi" || isWifiIfaceName(iface, ifaceType) {
		return "in:wifi"
	}
	if linkType == "ethernet" || isEthernetIfaceName(iface, ifaceType) {
		return "in:lan"
	}
	return "in:other"
}

func (s *TopologyService) computeConnRates(nowTime time.Time, entries []openwrt.ConntrackEntry) (origRates, replRates []int64) {
	origRates = make([]int64, len(entries))
	replRates = make([]int64, len(entries))

	s.connRateMu.Lock()
	defer s.connRateMu.Unlock()

	next := make(map[connTupleKey]connByteSample, len(entries))
	for i, e := range entries {
		k := connTupleKey{
			proto:   e.Protocol,
			srcIP:   e.SrcIP,
			srcPort: e.SrcPort,
			dstIP:   e.DstIP,
			dstPort: e.DstPort,
		}
		if prev, ok := s.prevConnBytes[k]; ok {
			elapsed := nowTime.Sub(prev.ts).Seconds()
			if elapsed >= 0.2 && elapsed <= 60 {
				if e.OrigBytes >= prev.origBytes {
					origRates[i] = int64(float64(e.OrigBytes-prev.origBytes) * 8.0 / elapsed)
				}
				if e.ReplBytes >= prev.replBytes {
					replRates[i] = int64(float64(e.ReplBytes-prev.replBytes) * 8.0 / elapsed)
				}
			}
		}
		next[k] = connByteSample{
			origBytes: e.OrigBytes,
			replBytes: e.ReplBytes,
			ts:        nowTime,
		}
	}
	s.prevConnBytes = next
	return origRates, replRates
}

func (s *TopologyService) collectLiveSnapshot(ctx context.Context) (*liveSnapshot, error) {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()

	s.ensureDNSSeeded(ctx)
	s.ensureGeoSeeded(ctx)

	raw, err := s.ow.CollectTopologySnapshot(ctx)
	if err != nil {
		return nil, err
	}

	policy := detectOpenWrtVPNPolicy(raw, s.cfg)

	ignoreVpnMatcher := NewAddressMatcher()
	ignoreLanMatcher := NewAddressMatcher()
	vpnDstMatcher := NewAddressMatcher()

	for _, p := range raw.PBRPolicies {
		if !p.Enabled {
			continue
		}
		addr := strings.TrimSpace(p.AppAddr)
		switch {
		case p.AppList == s.cfg.IgnoreVPNListName:
			if addr == "" {
				addr = strings.TrimSpace(p.DestAddr)
			}
			for _, item := range strings.Fields(addr) {
				ignoreVpnMatcher.Add(item)
			}
		case p.AppList == s.cfg.IgnoreLanToVpnListName:
			if addr == "" {
				addr = strings.TrimSpace(p.SrcAddr)
			}
			for _, item := range strings.Fields(addr) {
				ignoreLanMatcher.Add(item)
			}
		default:
			// Also respect manual PBR policies created outside this app
			if p.DestAddr != "" {
				if isDirectIfaceName(p.Interface, policy.directIface) {
					for _, item := range strings.Fields(p.DestAddr) {
						ignoreVpnMatcher.Add(item)
					}
				} else if isVPNIfaceName(p.Interface, "") {
					for _, item := range strings.Fields(p.DestAddr) {
						vpnDstMatcher.Add(item)
					}
				}
			}
			if p.SrcAddr != "" && isDirectIfaceName(p.Interface, policy.directIface) && policy.defaultViaVPN {
				for _, item := range strings.Fields(p.SrcAddr) {
					ignoreLanMatcher.Add(item)
				}
			}
		}
	}

	// Merge resolved dynamic IPs from fw4 nftables PBR sets (populated by dnsmasq.nftset)
	for setName, ips := range raw.NFTPBRSetIPs {
		lowerSet := strings.ToLower(setName)
		isDst := strings.Contains(lowerSet, "_dst_")
		isSrc := strings.Contains(lowerSet, "_src_")
		isDirectSet := isDirectIfaceName(lowerSet, policy.directIface)
		isVPNSet := isVPNIfaceName(lowerSet, "") || (policy.vpnInterface != "" && strings.Contains(lowerSet, strings.ToLower(policy.vpnInterface)))

		for _, ip := range ips {
			if isDst {
				if isDirectSet && policy.defaultViaVPN {
					ignoreVpnMatcher.Add(ip)
				} else if isVPNSet && !policy.defaultViaVPN {
					vpnDstMatcher.Add(ip)
				}
			} else if isSrc && isDirectSet && policy.defaultViaVPN {
				ignoreLanMatcher.Add(ip)
			}
		}
	}
	policy.vpnDstMatcher = vpnDstMatcher

	s.healthMu.Lock()
	s.lastPolicy = policy
	s.healthMu.Unlock()

	ifaceTypeByName := map[string]string{}
	interfaces := make([]domain.RouterInterface, 0, len(raw.Interfaces))
	for _, ifc := range raw.Interfaces {
		ifaceTypeByName[ifc.Name] = ifc.Type
		interfaces = append(interfaces, domain.RouterInterface{
			Name:    ifc.Name,
			Type:    ifc.Type,
			Running: ifc.Running,
			RxBytes: ifc.RxBytes,
			TxBytes: ifc.TxBytes,
			Comment: ifc.Comment,
		})
	}

	type wifiInfo struct {
		iface  string
		signal *int
	}
	wifiByMAC := map[string]wifiInfo{}
	for _, st := range raw.WiFiStations {
		mac := NormalizeMAC(st.MAC)
		if mac == "" {
			continue
		}
		wifiByMAC[mac] = wifiInfo{iface: st.Iface, signal: st.SignalDBm}
	}

	nowTime := time.Now()
	now := nowTime.Unix()

	// Persist DNS cache entries from dnsmasq log
	cacheToPersist := make([]domain.DNSCacheEntry, 0, len(raw.DNSByIP))
	seedBatch := make(map[string]domain.DNSCacheEntry, len(raw.DNSByIP))
	for ip, name := range raw.DNSByIP {
		e := domain.DNSCacheEntry{IP: ip, DNS: name, Source: "openwrt_dns", UpdatedAt: now}
		cacheToPersist = append(cacheToPersist, e)
		seedBatch[ip] = e
	}
	if len(seedBatch) > 0 {
		s.ptr.Seed(seedBatch)
		if s.repo != nil {
			_ = s.repo.UpsertDNSIPCache(ctx, cacheToPersist)
		}
	}

	devices := map[string]*domain.KnownDevice{}
	onlineIPs := map[string]bool{}

	ensureDev := func(ip string) *domain.KnownDevice {
		d, ok := devices[ip]
		if !ok {
			d = &domain.KnownDevice{
				IP:       ip,
				LinkType: "unknown",
				LastSeen: now,
			}
			devices[ip] = d
		}
		return d
	}

	// 1) DHCP leases
	for _, r := range raw.DHCPLeases {
		ip := strings.TrimSpace(r["active-address"])
		if ip == "" {
			ip = strings.TrimSpace(r["address"])
		}
		if !IsLANDeviceIP(ip) {
			continue
		}
		d := ensureDev(ip)
		host := strings.TrimSpace(r["active-host-name"])
		if host == "" {
			host = strings.TrimSpace(r["host-name"])
		}
		if host != "" {
			d.HostName = host
		}
		if mac := NormalizeMAC(r["mac-address"]); mac != "" {
			d.MAC = mac
		}
		onlineIPs[ip] = true
		d.LastSeen = now
	}

	// 2) ARP neighbors (catches static IPs and confirms reachability)
	for _, arp := range raw.ARPNeighbors {
		if !IsLANDeviceIP(arp.IP) {
			continue
		}
		d := ensureDev(arp.IP)
		if mac := NormalizeMAC(arp.MAC); mac != "" && d.MAC == "" {
			d.MAC = mac
		}
		if arp.Iface != "" && d.Iface == "" {
			d.Iface = arp.Iface
		}
		if arp.Reachable {
			onlineIPs[arp.IP] = true
			d.LastSeen = now
		}
	}

	// Enrich L2 info (Wi-Fi stations, Bridge FDB switch ports, Vendor)
	for _, d := range devices {
		if d.MAC != "" {
			d.Vendor = LookupVendor(d.MAC)
		}
		if isContainerIfaceName(d.Iface, ifaceTypeByName[d.Iface]) {
			d.LinkType = "container"
			continue
		}
		if d.MAC != "" {
			if wi, ok := wifiByMAC[d.MAC]; ok {
				d.LinkType = "wifi"
				if wi.iface != "" {
					d.Iface = wi.iface
				}
				d.SignalDBm = wi.signal
				onlineIPs[d.IP] = true
				continue
			}
			if port, ok := raw.BridgeFDB[d.MAC]; ok {
				d.Iface = port
				if isContainerIfaceName(port, ifaceTypeByName[port]) {
					d.LinkType = "container"
				} else if isWifiIfaceName(port, ifaceTypeByName[port]) {
					d.LinkType = "wifi"
				} else if isEthernetIfaceName(port, ifaceTypeByName[port]) {
					d.LinkType = "ethernet"
				}
				onlineIPs[d.IP] = true
			}
		}
		if d.LinkType == "unknown" && d.Iface != "" {
			if isContainerIfaceName(d.Iface, ifaceTypeByName[d.Iface]) {
				d.LinkType = "container"
			} else if isWifiIfaceName(d.Iface, ifaceTypeByName[d.Iface]) {
				d.LinkType = "wifi"
			} else if isEthernetIfaceName(d.Iface, ifaceTypeByName[d.Iface]) {
				d.LinkType = "ethernet"
			}
		}
	}

	// 3) Firewall conntrack entries + delta rate estimation
	origRates, replRates := s.computeConnRates(nowTime, raw.Conntrack)
	conns := make([]domain.Connection, 0, len(raw.Conntrack))
	unknownPublicIPs := make([]string, 0, 32)
	unknownSeen := map[string]bool{}

	for i, e := range raw.Conntrack {
		if !IsLANDeviceIP(e.SrcIP) || IsPrivateIP(e.DstIP) {
			continue
		}
		// Skip router's own LAN IP if it appears as source
		if raw.RouterLANIP != "" && e.SrcIP == raw.RouterLANIP {
			continue
		}

		d := ensureDev(e.SrcIP)
		onlineIPs[e.SrcIP] = true
		d.LastSeen = now

		dstDNS := raw.DNSByIP[e.DstIP]
		if dstDNS == "" {
			if cached, ok := s.ptr.LookupCached(e.DstIP); ok {
				dstDNS = cached
			} else if !unknownSeen[e.DstIP] {
				unknownSeen[e.DstIP] = true
				unknownPublicIPs = append(unknownPublicIPs, e.DstIP)
			}
		}
		rootDomain := ""
		if dstDNS != "" {
			rootDomain = ExtractRootDomain(dstDNS)
		}

		isCont := d.LinkType == "container" || isContainerIfaceName(d.Iface, ifaceTypeByName[d.Iface])
		routeType, effMark := policy.evaluate(
			e.SrcIP, e.DstIP, dstDNS, rootDomain,
			e.Mark, e.MarkRaw,
			ignoreLanMatcher, ignoreVpnMatcher,
			isCont,
		)

		conns = append(conns, domain.Connection{
			SrcIP:          e.SrcIP,
			SrcPort:        e.SrcPort,
			DstIP:          e.DstIP,
			DstPort:        e.DstPort,
			DstDNS:         dstDNS,
			RootDomain:     rootDomain,
			HostName:       d.HostName,
			Protocol:       e.Protocol,
			TCPState:       e.TCPState,
			OrigBytes:      e.OrigBytes,
			ReplBytes:      e.ReplBytes,
			OrigRate:       origRates[i],
			ReplRate:       replRates[i],
			OrigPackets:    e.OrigPackets,
			ReplPackets:    e.ReplPackets,
			ConnectionMark: e.MarkRaw,
			RoutingMark:    effMark,
			RouteType:      routeType,
			Timeout:        e.Timeout,
		})
	}

	if len(unknownPublicIPs) > 0 {
		s.ptr.Enqueue(unknownPublicIPs)
	}
	geoIPs := make([]string, 0, len(conns))
	geoSeen := map[string]bool{}
	for _, c := range conns {
		if !geoSeen[c.DstIP] {
			geoSeen[c.DstIP] = true
			geoIPs = append(geoIPs, c.DstIP)
		}
	}
	if len(geoIPs) > 0 {
		s.geo.Enqueue(geoIPs)
	}

	routerName := raw.RouterName
	if routerName == "" {
		routerName = "OpenWrt"
	}
	routerAddr := s.ow.Addr()
	if routerAddr == "" {
		routerAddr = raw.RouterLANIP
	}
	if routerAddr == "" {
		routerAddr = "local"
	}

	// Merge persisted device_controls from SQLite and reconcile if kernel nft
	// rules were lost (e.g. after router reboot).
	pausedIPs := raw.PausedIPs
	speedLimits := raw.SpeedLimits
	if s.repo != nil {
		if dbPaused, dbLimits, err := s.repo.ListDeviceControls(ctx); err == nil {
			needsSync := false
			for ip, on := range dbPaused {
				if on {
					if !pausedIPs[ip] {
						needsSync = true
					}
					pausedIPs[ip] = true
				}
			}
			for ip, lim := range dbLimits {
				if lim > 0 {
					if speedLimits[ip] != lim {
						needsSync = true
					}
					speedLimits[ip] = lim
				}
			}
			if needsSync && s.ow != nil {
				go func(p map[string]bool, l map[string]int) {
					sctx, scancel := context.WithTimeout(context.Background(), 20*time.Second)
					defer scancel()
					_ = s.ow.SyncDeviceControlsNFT(sctx, p, l)
				}(dbPaused, dbLimits)
			}
		}
	}

	return &liveSnapshot{
		timestamp:        now,
		routerName:       routerName,
		routerAddr:       routerAddr,
		interfaces:       interfaces,
		devices:          devices,
		connections:      conns,
		ignoreVpnMatcher: ignoreVpnMatcher,
		ignoreLanMatcher: ignoreLanMatcher,
		pausedIPs:        pausedIPs,
		speedLimits:      speedLimits,
		onlineDeviceIPs:  onlineIPs,
		policy:           policy,
	}, nil
}

// RecordSnapshot persists current minute bucket, DNS cache, and known devices to SQLite.
func (s *TopologyService) RecordSnapshot(ctx context.Context) error {
	if s.repo == nil || s.ow == nil {
		return nil
	}
	snap, err := s.collectLiveSnapshot(ctx)
	if err != nil {
		return err
	}

	knownList := make([]domain.KnownDevice, 0, len(snap.devices))
	for _, d := range snap.devices {
		knownList = append(knownList, *d)
	}
	_ = s.repo.UpsertKnownDevices(ctx, knownList)

	bucketTS := (snap.timestamp / 60) * 60
	type bKey struct {
		srcIP     string
		dstIP     string
		dstDNS    string
		routeType string
		dstPort   int
	}
	agg := map[bKey]*domain.TrafficBucket{}
	for _, c := range snap.connections {
		k := bKey{
			srcIP:     c.SrcIP,
			dstIP:     c.DstIP,
			dstDNS:    c.DstDNS,
			routeType: c.RouteType,
			dstPort:   c.DstPort,
		}
		b := agg[k]
		if b == nil {
			mac := ""
			if dev := snap.devices[c.SrcIP]; dev != nil {
				mac = dev.MAC
			}
			mark := c.RoutingMark
			if mark == "" {
				mark = c.ConnectionMark
			}
			b = &domain.TrafficBucket{
				BucketTS:    bucketTS,
				SrcIP:       c.SrcIP,
				HostName:    c.HostName,
				MAC:         mac,
				DstIP:       c.DstIP,
				DstDNS:      c.DstDNS,
				RootDomain:  c.RootDomain,
				RouteType:   c.RouteType,
				RoutingMark: mark,
				Protocol:    c.Protocol,
				DstPort:     c.DstPort,
			}
			agg[k] = b
		}
		b.OrigBytes += c.OrigBytes
		b.ReplBytes += c.ReplBytes
		b.OrigRate += c.OrigRate
		b.ReplRate += c.ReplRate
		b.ConnCount++
	}

	buckets := make([]domain.TrafficBucket, 0, len(agg))
	for _, b := range agg {
		buckets = append(buckets, *b)
	}
	if err := s.repo.UpsertTrafficBuckets(ctx, buckets); err != nil {
		return err
	}

	presBucketTS := (snap.timestamp / 300) * 300
	activeIPs := map[string]bool{}
	for _, c := range snap.connections {
		activeIPs[c.SrcIP] = true
	}
	presRows := make([]struct {
		IP       string
		BucketTS int64
		Online   bool
		Active   bool
	}, 0, len(snap.onlineDeviceIPs))
	for ip, on := range snap.onlineDeviceIPs {
		if !on {
			continue
		}
		presRows = append(presRows, struct {
			IP       string
			BucketTS int64
			Online   bool
			Active   bool
		}{IP: ip, BucketTS: presBucketTS, Online: true, Active: activeIPs[ip]})
	}
	_ = s.repo.UpsertDevicePresence(ctx, presRows)

	_ = s.repo.PruneTrafficBuckets(ctx, snap.timestamp-25*3600)
	_ = s.repo.PruneDNSIPCache(ctx, snap.timestamp-7*24*3600)
	_ = s.repo.PruneDevicePresence(ctx, snap.timestamp-48*3600)
	return nil
}

func (s *TopologyService) GetTopology(ctx context.Context, q TopologyQuery) (*domain.TopologyResponse, error) {
	if q.Window == "" {
		q.Window = "live"
	}

	var nodeMeta map[string]domain.NodeMeta
	if s.repo != nil {
		nodeMeta, _ = s.repo.ListNodeMeta(ctx)
	}
	if nodeMeta == nil {
		nodeMeta = map[string]domain.NodeMeta{}
	}

	if q.Mock {
		s.mockMu.RLock()
		iv := make(map[string]bool, len(s.mockIgnoreVpn))
		for k, v := range s.mockIgnoreVpn {
			iv[k] = v
		}
		il := make(map[string]bool, len(s.mockIgnoreLan))
		for k, v := range s.mockIgnoreLan {
			il[k] = v
		}
		mp := make(map[string]bool, len(s.mockPaused))
		for k, v := range s.mockPaused {
			mp[k] = v
		}
		ml := make(map[string]int, len(s.mockLimits))
		for k, v := range s.mockLimits {
			ml[k] = v
		}
		s.mockMu.RUnlock()

		resp := buildMockTopology(q, nodeMeta, iv, il, mp, ml)
		s.enrichResponse(ctx, resp)
		return resp, nil
	}

	if q.Window == "live" {
		resp, err := s.getLiveTopology(ctx, nodeMeta)
		if err == nil {
			s.enrichResponse(ctx, resp)
			s.recordLiveRates(resp.Timestamp, resp.Devices)
		}
		return resp, err
	}
	resp, err := s.getHistoricalTopology(ctx, q, nodeMeta)
	if err == nil {
		s.enrichResponse(ctx, resp)
	}
	return resp, err
}

func (s *TopologyService) enrichResponse(ctx context.Context, resp *domain.TopologyResponse) {
	if resp == nil {
		return
	}
	s.healthMu.RLock()
	for i := range resp.Gateways {
		if h, ok := s.gwHealth[resp.Gateways[i].ID]; ok {
			resp.Gateways[i].HealthStatus = h.status
			resp.Gateways[i].LatencyMs = h.latencyMs
			resp.Gateways[i].PacketLoss = h.packetLoss
		} else if resp.IsMock {
			dLat := 11.4
			vLat := 41.2
			if resp.Gateways[i].Type == "vpn" {
				resp.Gateways[i].HealthStatus = "up"
				resp.Gateways[i].LatencyMs = &vLat
			} else {
				resp.Gateways[i].HealthStatus = "up"
				resp.Gateways[i].LatencyMs = &dLat
			}
		}
	}
	s.healthMu.RUnlock()

	var blockedMatcher *AddressMatcher
	if s.repo != nil {
		if blockedItems, err := s.repo.ListSingBoxBlocked(ctx, ""); err == nil && len(blockedItems) > 0 {
			m := NewAddressMatcher()
			hasEnabled := false
			for _, b := range blockedItems {
				if b.Enabled {
					m.Add(b.Destination)
					hasEnabled = true
				}
			}
			if hasEnabled {
				blockedMatcher = m
			}
		}
	}

	for i := range resp.Targets {
		t := &resp.Targets[i]
		for _, ip := range t.IPs {
			if info, ok := s.geo.Lookup(ip); ok {
				t.ASN = info.ASN
				t.OrgName = info.OrgName
				t.CountryCode = info.CountryCode
				t.ServiceName = info.ServiceName
				break
			}
		}
		if blockedMatcher != nil {
			if t.IsRawIP {
				t.IsBlocked = blockedMatcher.MatchesIP(t.DisplayName)
			} else {
				t.IsBlocked = blockedMatcher.MatchesDomain(t.DisplayName, t.RootDomain)
				if !t.IsBlocked && len(t.IPs) > 0 {
					allIPsBlocked := true
					for _, ip := range t.IPs {
						if !blockedMatcher.MatchesIP(ip) {
							allIPsBlocked = false
							break
						}
					}
					t.IsBlocked = allIPsBlocked
				}
			}
			for j := range t.SubdomainItems {
				sub := &t.SubdomainItems[j]
				sub.IsBlocked = blockedMatcher.MatchesDomain(sub.DNS, t.RootDomain)
				if !sub.IsBlocked && len(sub.IPs) > 0 {
					allIPsBlocked := true
					for _, ip := range sub.IPs {
						if !blockedMatcher.MatchesIP(ip) {
							allIPsBlocked = false
							break
						}
					}
					sub.IsBlocked = allIPsBlocked
				}
			}
		}
	}
}

func (s *TopologyService) getLiveTopology(ctx context.Context, nodeMeta map[string]domain.NodeMeta) (*domain.TopologyResponse, error) {
	snap, err := s.collectLiveSnapshot(ctx)
	if err != nil {
		return nil, err
	}

	if s.repo != nil {
		if known, err := s.repo.ListKnownDevices(ctx); err == nil {
			for _, kd := range known {
				if !IsLANDeviceIP(kd.IP) {
					continue
				}
				if _, exists := snap.devices[kd.IP]; !exists {
					cp := kd
					snap.devices[kd.IP] = &cp
				}
			}
		}
	}

	var timeline []domain.TimelinePoint
	if s.repo != nil {
		timeline, _ = s.repo.GetTimeline(ctx, snap.timestamp-3600)
	}

	return assembleTopology(
		snap.timestamp,
		"live",
		nil,
		false,
		snap.routerName,
		snap.routerAddr,
		snap.interfaces,
		snap.devices,
		snap.onlineDeviceIPs,
		snap.connections,
		snap.ignoreVpnMatcher,
		snap.ignoreLanMatcher,
		snap.pausedIPs,
		snap.speedLimits,
		snap.policy,
		nodeMeta,
		timeline,
	), nil
}

func (s *TopologyService) getHistoricalTopology(ctx context.Context, q TopologyQuery, nodeMeta map[string]domain.NodeMeta) (*domain.TopologyResponse, error) {
	now := time.Now().Unix()
	var dur int64 = 3600
	switch q.Window {
	case "15m":
		dur = 15 * 60
	case "1h":
		dur = 3600
	case "24h":
		dur = 24 * 3600
	}
	sinceTS := now - dur
	untilTS := int64(0)
	var selectedBucket *int64
	if q.BucketTS > 0 {
		sinceTS = q.BucketTS
		untilTS = q.BucketTS
		b := q.BucketTS
		selectedBucket = &b
	}

	buckets, err := s.repo.GetTrafficBuckets(ctx, sinceTS, untilTS)
	if err != nil {
		return nil, err
	}
	timeline, _ := s.repo.GetTimeline(ctx, now-dur)

	devices := map[string]*domain.KnownDevice{}
	if known, err := s.repo.ListKnownDevices(ctx); err == nil {
		for _, kd := range known {
			if !IsLANDeviceIP(kd.IP) {
				continue
			}
			cp := kd
			devices[kd.IP] = &cp
		}
	}

	ignoreVpnMatcher := NewAddressMatcher()
	ignoreLanMatcher := NewAddressMatcher()
	routerName := "OpenWrt"
	routerAddr := ""
	var interfaces []domain.RouterInterface
	var pausedIPs map[string]bool
	var speedLimits map[string]int

	s.healthMu.RLock()
	pol := s.lastPolicy
	s.healthMu.RUnlock()

	if s.ow != nil {
		routerAddr = s.ow.Addr()
		if raw, err := s.ow.CollectTopologySnapshot(ctx); err == nil {
			if raw.RouterName != "" {
				routerName = raw.RouterName
			}
			if routerAddr == "" {
				routerAddr = raw.RouterLANIP
			}
			pol = detectOpenWrtVPNPolicy(raw, s.cfg)
			pausedIPs = raw.PausedIPs
			speedLimits = raw.SpeedLimits
			for _, ifc := range raw.Interfaces {
				interfaces = append(interfaces, domain.RouterInterface{
					Name:    ifc.Name,
					Type:    ifc.Type,
					Running: ifc.Running,
					RxBytes: ifc.RxBytes,
					TxBytes: ifc.TxBytes,
					Comment: ifc.Comment,
				})
			}
			for _, p := range raw.PBRPolicies {
				if !p.Enabled {
					continue
				}
				addr := strings.TrimSpace(p.AppAddr)
				if p.AppList == s.cfg.IgnoreVPNListName {
					if addr == "" {
						addr = strings.TrimSpace(p.DestAddr)
					}
					for _, item := range strings.Fields(addr) {
						ignoreVpnMatcher.Add(item)
					}
				} else if p.AppList == s.cfg.IgnoreLanToVpnListName {
					if addr == "" {
						addr = strings.TrimSpace(p.SrcAddr)
					}
					for _, item := range strings.Fields(addr) {
						ignoreLanMatcher.Add(item)
					}
				}
			}
		}
	}

	s.ensureDNSSeeded(ctx)
	s.ensureGeoSeeded(ctx)
	onlineIPs := map[string]bool{}
	conns := make([]domain.Connection, 0, len(buckets))
	for _, b := range buckets {
		if !IsLANDeviceIP(b.SrcIP) || IsPrivateIP(b.DstIP) {
			continue
		}
		onlineIPs[b.SrcIP] = true
		if _, ok := devices[b.SrcIP]; !ok {
			devices[b.SrcIP] = &domain.KnownDevice{
				IP:       b.SrcIP,
				MAC:      b.MAC,
				HostName: b.HostName,
				Vendor:   LookupVendor(b.MAC),
				LinkType: "unknown",
				LastSeen: b.BucketTS,
			}
		}
		dstDNS := b.DstDNS
		rootDom := b.RootDomain
		if dstDNS == "" {
			if cached, ok := s.ptr.LookupCached(b.DstIP); ok {
				dstDNS = cached
				rootDom = ExtractRootDomain(cached)
			}
		}
		conns = append(conns, domain.Connection{
			SrcIP:       b.SrcIP,
			DstIP:       b.DstIP,
			DstPort:     b.DstPort,
			DstDNS:      dstDNS,
			RootDomain:  rootDom,
			HostName:    b.HostName,
			Protocol:    b.Protocol,
			OrigBytes:   b.OrigBytes,
			ReplBytes:   b.ReplBytes,
			OrigRate:    b.OrigRate,
			ReplRate:    b.ReplRate,
			RoutingMark: b.RoutingMark,
			RouteType:   b.RouteType,
		})
	}

	return assembleTopology(
		now,
		q.Window,
		selectedBucket,
		false,
		routerName,
		routerAddr,
		interfaces,
		devices,
		onlineIPs,
		conns,
		ignoreVpnMatcher,
		ignoreLanMatcher,
		pausedIPs,
		speedLimits,
		pol,
		nodeMeta,
		timeline,
	), nil
}

func (s *TopologyService) SaveNodeMeta(ctx context.Context, meta domain.NodeMeta) error {
	if s.repo == nil {
		return nil
	}
	return s.repo.UpsertNodeMeta(ctx, meta)
}

func (s *TopologyService) ResetLayout(ctx context.Context) error {
	if s.repo == nil {
		return nil
	}
	return s.repo.ResetLayoutPositions(ctx)
}

func assembleTopology(
	timestamp int64,
	window string,
	bucketTS *int64,
	isMock bool,
	routerName, routerAddr string,
	interfaces []domain.RouterInterface,
	knownDevices map[string]*domain.KnownDevice,
	onlineIPs map[string]bool,
	conns []domain.Connection,
	ignoreVpnMatcher *AddressMatcher,
	ignoreLanMatcher *AddressMatcher,
	pausedIPs map[string]bool,
	speedLimits map[string]int,
	policy vpnPolicy,
	nodeMeta map[string]domain.NodeMeta,
	timeline []domain.TimelinePoint,
) *domain.TopologyResponse {
	ifaceTypeByName := map[string]string{}
	for _, ifc := range interfaces {
		ifaceTypeByName[ifc.Name] = ifc.Type
	}

	routerNode := domain.RouterNode{
		ID:         "router",
		Name:       routerName,
		Addr:       routerAddr,
		Interfaces: interfaces,
	}
	if routerNode.Interfaces == nil {
		routerNode.Interfaces = []domain.RouterInterface{}
	}
	if m, ok := nodeMeta["router"]; ok {
		routerNode.PosX = m.PosX
		routerNode.PosY = m.PosY
		routerNode.Pinned = m.Pinned
		if m.CustomName != "" {
			routerNode.Name = m.CustomName
		}
	}

	type ingressAcc struct {
		node   domain.IngressNode
		ifaces map[string]bool
	}
	ingressOrder := []struct {
		id, label, kind string
	}{
		{"in:lan", "LAN", "lan"},
		{"in:wifi", "Wi-Fi", "wifi"},
		{"in:containers", "Контейнеры", "containers"},
		{"in:other", "Прочее", "other"},
	}
	ingressMap := map[string]*ingressAcc{}
	for _, def := range ingressOrder {
		acc := &ingressAcc{
			node: domain.IngressNode{
				ID:    def.id,
				Label: def.label,
				Type:  def.kind,
			},
			ifaces: map[string]bool{},
		}
		if m, ok := nodeMeta[def.id]; ok {
			acc.node.PosX, acc.node.PosY, acc.node.Pinned = m.PosX, m.PosY, m.Pinned
		}
		ingressMap[def.id] = acc
	}

	gwDirect := domain.GatewayNode{
		ID:    "gw:direct",
		Label: "Direct WAN",
		Type:  "direct",
	}
	gwVPN := domain.GatewayNode{
		ID:          "gw:vpn",
		Label:       "VPN Gateway",
		Type:        "vpn",
		GatewayIP:   policy.gatewayIP,
		RuleComment: policy.ruleComment,
	}
	if m, ok := nodeMeta[gwDirect.ID]; ok {
		gwDirect.PosX, gwDirect.PosY, gwDirect.Pinned = m.PosX, m.PosY, m.Pinned
	}
	if m, ok := nodeMeta[gwVPN.ID]; ok {
		gwVPN.PosX, gwVPN.PosY, gwVPN.Pinned = m.PosX, m.PosY, m.Pinned
	}
	vpnMarksSet := map[string]bool{}
	if policy.routingMark != "" {
		vpnMarksSet[policy.routingMark] = true
	}

	type portKey struct {
		proto string
		port  int
	}
	type devAcc struct {
		dev       domain.TopologyDevice
		portMap   map[portKey]*domain.PortStat
		hasVPN    bool
		hasDirect bool
	}
	devMap := map[string]*devAcc{}

	for ip, kd := range knownDevices {
		id := "dev:" + ip
		ingressID := classifyIngressID(kd.LinkType, kd.Iface, ifaceTypeByName[kd.Iface])
		icon := InferDeviceIcon(kd.HostName, kd.Vendor, kd.LinkType)
		acc := &devAcc{
			dev: domain.TopologyDevice{
				ID:               id,
				IP:               ip,
				MAC:              kd.MAC,
				HostName:         kd.HostName,
				Vendor:           kd.Vendor,
				Icon:             icon,
				IngressID:        ingressID,
				Online:           onlineIPs[ip],
				LastSeen:         kd.LastSeen,
				LinkType:         kd.LinkType,
				Iface:            kd.Iface,
				SignalDBm:        kd.SignalDBm,
				IsIgnoreLanToVpn: ignoreLanMatcher.MatchesIP(ip),
				IsPaused:         pausedIPs[ip],
				SpeedLimitMbps:   speedLimits[ip],
				RouteType:        "idle",
				TopPorts:         []domain.PortStat{},
				Connections:      []domain.Connection{},
			},
			portMap: map[portKey]*domain.PortStat{},
		}
		if m, ok := nodeMeta[id]; ok {
			acc.dev.CustomName = m.CustomName
			acc.dev.CustomIcon = m.Icon
			if m.Icon != "" {
				acc.dev.Icon = m.Icon
			}
			acc.dev.Zone = m.Zone
			acc.dev.PosX = m.PosX
			acc.dev.PosY = m.PosY
			acc.dev.Pinned = m.Pinned
		}
		devMap[ip] = acc

		if ia := ingressMap[ingressID]; ia != nil {
			ia.node.DeviceCount++
			if kd.Iface != "" {
				ia.ifaces[kd.Iface] = true
			}
		}
	}

	type subAcc struct {
		dns       string
		ips       map[string]bool
		bytes     int64
		rate      int64
		conns     int64
		hasVPN    bool
		hasDirect bool
	}
	type tgtAcc struct {
		tgt       domain.TopologyTarget
		ips       map[string]bool
		subs      map[string]*subAcc
		marks     map[string]bool
		portMap   map[portKey]*domain.PortStat
		hasVPN    bool
		hasDirect bool
	}
	tgtMap := map[string]*tgtAcc{}

	type linkAcc struct {
		link      domain.TopologyLink
		marks     map[string]bool
		protos    map[string]bool
		ports     map[int]bool
		hasVPN    bool
		hasDirect bool
	}
	linkMap := map[string]*linkAcc{}

	for _, c := range conns {
		da := devMap[c.SrcIP]
		if da == nil {
			continue
		}
		totalBytes := c.OrigBytes + c.ReplBytes
		totalRate := c.OrigRate + c.ReplRate

		wasActive := da.dev.Active
		da.dev.Active = true
		da.dev.Online = true
		da.dev.TxBytes += c.OrigBytes
		da.dev.RxBytes += c.ReplBytes
		da.dev.TotalBytes += totalBytes
		da.dev.TxRate += c.OrigRate
		da.dev.RxRate += c.ReplRate
		da.dev.TotalRate += totalRate
		da.dev.ConnCount++
		if c.RouteType == "vpn" {
			da.hasVPN = true
		} else {
			da.hasDirect = true
		}
		if len(da.dev.Connections) < 120 {
			da.dev.Connections = append(da.dev.Connections, c)
		}

		if ia := ingressMap[da.dev.IngressID]; ia != nil {
			if !wasActive {
				ia.node.ActiveCount++
			}
			ia.node.TxBytes += c.OrigBytes
			ia.node.RxBytes += c.ReplBytes
			ia.node.TotalBytes += totalBytes
			ia.node.TxRate += c.OrigRate
			ia.node.RxRate += c.ReplRate
			ia.node.TotalRate += totalRate
			ia.node.ConnCount++
		}

		pk := portKey{proto: c.Protocol, port: c.DstPort}
		if ps := da.portMap[pk]; ps != nil {
			ps.Bytes += totalBytes
			ps.ConnCount++
		} else {
			da.portMap[pk] = &domain.PortStat{
				Protocol:  c.Protocol,
				Port:      c.DstPort,
				Service:   PortServiceName(c.Protocol, c.DstPort),
				Bytes:     totalBytes,
				ConnCount: 1,
			}
		}

		mark := c.RoutingMark
		if mark == "" {
			mark = c.ConnectionMark
		}
		if c.RouteType == "vpn" {
			gwVPN.TxBytes += c.OrigBytes
			gwVPN.RxBytes += c.ReplBytes
			gwVPN.TotalBytes += totalBytes
			gwVPN.TxRate += c.OrigRate
			gwVPN.RxRate += c.ReplRate
			gwVPN.TotalRate += totalRate
			gwVPN.ConnCount++
			if mark != "" {
				vpnMarksSet[mark] = true
			}
		} else {
			gwDirect.TxBytes += c.OrigBytes
			gwDirect.RxBytes += c.ReplBytes
			gwDirect.TotalBytes += totalBytes
			gwDirect.TxRate += c.OrigRate
			gwDirect.RxRate += c.ReplRate
			gwDirect.TotalRate += totalRate
			gwDirect.ConnCount++
		}

		isRawIP := c.DstDNS == ""
		rootDom := c.RootDomain
		if rootDom == "" && c.DstDNS != "" {
			rootDom = ExtractRootDomain(c.DstDNS)
		}
		tgtID := ""
		displayName := ""
		if isRawIP {
			tgtID = "ip:" + c.DstIP
			displayName = c.DstIP
		} else {
			tgtID = "dom:" + rootDom
			displayName = rootDom
		}

		ta := tgtMap[tgtID]
		if ta == nil {
			ta = &tgtAcc{
				tgt: domain.TopologyTarget{
					ID:          tgtID,
					RootDomain:  rootDom,
					DisplayName: displayName,
					IsRawIP:     isRawIP,
					IsIgnoreVpn: !isRawIP && ignoreVpnMatcher.MatchesDomain(c.DstDNS, rootDom),
				},
				ips:     map[string]bool{},
				subs:    map[string]*subAcc{},
				marks:   map[string]bool{},
				portMap: map[portKey]*domain.PortStat{},
			}
			if m, ok := nodeMeta[tgtID]; ok {
				ta.tgt.PosX, ta.tgt.PosY, ta.tgt.Pinned = m.PosX, m.PosY, m.Pinned
			}
			tgtMap[tgtID] = ta
		}
		ta.ips[c.DstIP] = true
		ta.tgt.TxBytes += c.OrigBytes
		ta.tgt.RxBytes += c.ReplBytes
		ta.tgt.TotalBytes += totalBytes
		ta.tgt.TxRate += c.OrigRate
		ta.tgt.RxRate += c.ReplRate
		ta.tgt.TotalRate += totalRate
		ta.tgt.ConnCount++
		if mark != "" {
			ta.marks[mark] = true
		}
		if c.RouteType == "vpn" {
			ta.hasVPN = true
		} else {
			ta.hasDirect = true
		}
		if !isRawIP && ignoreVpnMatcher.MatchesDomain(c.DstDNS, rootDom) {
			ta.tgt.IsIgnoreVpn = true
		}

		if c.DstDNS != "" {
			sa := ta.subs[c.DstDNS]
			if sa == nil {
				sa = &subAcc{dns: c.DstDNS, ips: map[string]bool{}}
				ta.subs[c.DstDNS] = sa
			}
			sa.ips[c.DstIP] = true
			sa.bytes += totalBytes
			sa.rate += totalRate
			sa.conns++
			if c.RouteType == "vpn" {
				sa.hasVPN = true
			} else {
				sa.hasDirect = true
			}
		}

		if ps := ta.portMap[pk]; ps != nil {
			ps.Bytes += totalBytes
			ps.ConnCount++
		} else {
			ta.portMap[pk] = &domain.PortStat{
				Protocol:  c.Protocol,
				Port:      c.DstPort,
				Service:   PortServiceName(c.Protocol, c.DstPort),
				Bytes:     totalBytes,
				ConnCount: 1,
			}
		}

		linkID := da.dev.ID + "->" + tgtID
		la := linkMap[linkID]
		if la == nil {
			la = &linkAcc{
				link: domain.TopologyLink{
					ID:       linkID,
					SourceID: da.dev.ID,
					TargetID: tgtID,
				},
				marks:  map[string]bool{},
				protos: map[string]bool{},
				ports:  map[int]bool{},
			}
			linkMap[linkID] = la
		}
		la.link.TxBytes += c.OrigBytes
		la.link.RxBytes += c.ReplBytes
		la.link.TotalBytes += totalBytes
		la.link.TxRate += c.OrigRate
		la.link.RxRate += c.ReplRate
		la.link.TotalRate += totalRate
		la.link.ConnCount++
		if mark != "" {
			la.marks[mark] = true
		}
		if c.Protocol != "" {
			la.protos[c.Protocol] = true
		}
		if c.DstPort > 0 {
			la.ports[c.DstPort] = true
		}
		if c.RouteType == "vpn" {
			la.hasVPN = true
		} else {
			la.hasDirect = true
		}
	}

	ingresses := make([]domain.IngressNode, 0, len(ingressOrder))
	for _, def := range ingressOrder {
		ia := ingressMap[def.id]
		if ia.node.DeviceCount == 0 {
			continue
		}
		ia.node.Interfaces = sortedKeys(ia.ifaces)
		ingresses = append(ingresses, ia.node)
	}

	gwVPN.Marks = sortedKeys(vpnMarksSet)
	gateways := []domain.GatewayNode{gwDirect, gwVPN}

	devices := make([]domain.TopologyDevice, 0, len(devMap))
	for _, da := range devMap {
		switch {
		case da.hasVPN && da.hasDirect:
			da.dev.RouteType = "mixed"
		case da.hasVPN:
			da.dev.RouteType = "vpn"
		case da.hasDirect:
			da.dev.RouteType = "direct"
		default:
			da.dev.RouteType = "idle"
		}
		da.dev.TopPorts = finalizePorts(da.portMap, 8)
		sort.Slice(da.dev.Connections, func(i, j int) bool {
			bi := da.dev.Connections[i].OrigBytes + da.dev.Connections[i].ReplBytes
			bj := da.dev.Connections[j].OrigBytes + da.dev.Connections[j].ReplBytes
			return bi > bj
		})
		devices = append(devices, da.dev)
	}
	sort.Slice(devices, func(i, j int) bool {
		if devices[i].IngressID != devices[j].IngressID {
			return devices[i].IngressID < devices[j].IngressID
		}
		return devices[i].IP < devices[j].IP
	})

	targets := make([]domain.TopologyTarget, 0, len(tgtMap))
	for _, ta := range tgtMap {
		ta.tgt.IPs = sortedKeys(ta.ips)
		ta.tgt.Marks = sortedKeys(ta.marks)
		ta.tgt.TopPorts = finalizePorts(ta.portMap, 6)
		switch {
		case ta.hasVPN && ta.hasDirect:
			ta.tgt.RouteType = "mixed"
		case ta.hasVPN:
			ta.tgt.RouteType = "vpn"
		default:
			ta.tgt.RouteType = "direct"
		}

		subItems := make([]domain.SubdomainStat, 0, len(ta.subs))
		subNames := make([]string, 0, len(ta.subs))
		for _, sa := range ta.subs {
			rt := "direct"
			if sa.hasVPN && sa.hasDirect {
				rt = "mixed"
			} else if sa.hasVPN {
				rt = "vpn"
			}
			subNames = append(subNames, sa.dns)
			subItems = append(subItems, domain.SubdomainStat{
				DNS:         sa.dns,
				IPs:         sortedKeys(sa.ips),
				TotalBytes:  sa.bytes,
				TotalRate:   sa.rate,
				ConnCount:   sa.conns,
				IsIgnoreVpn: ignoreVpnMatcher.MatchesDomain(sa.dns, ta.tgt.RootDomain),
				RouteType:   rt,
			})
		}
		sort.Strings(subNames)
		sort.Slice(subItems, func(i, j int) bool {
			return subItems[i].TotalBytes > subItems[j].TotalBytes
		})
		ta.tgt.Subdomains = subNames
		ta.tgt.SubdomainItems = subItems
		targets = append(targets, ta.tgt)
	}
	sort.Slice(targets, func(i, j int) bool {
		if targets[i].TotalBytes != targets[j].TotalBytes {
			return targets[i].TotalBytes > targets[j].TotalBytes
		}
		return targets[i].DisplayName < targets[j].DisplayName
	})

	links := make([]domain.TopologyLink, 0, len(linkMap))
	for _, la := range linkMap {
		la.link.Marks = sortedKeys(la.marks)
		la.link.Protocols = sortedKeys(la.protos)
		ports := make([]int, 0, len(la.ports))
		for p := range la.ports {
			ports = append(ports, p)
		}
		sort.Ints(ports)
		la.link.Ports = ports

		switch {
		case la.hasVPN && la.hasDirect:
			la.link.RouteType = "mixed"
			la.link.GatewayID = "gw:vpn"
		case la.hasVPN:
			la.link.RouteType = "vpn"
			la.link.GatewayID = "gw:vpn"
		default:
			la.link.RouteType = "direct"
			la.link.GatewayID = "gw:direct"
		}
		links = append(links, la.link)
	}
	sort.Slice(links, func(i, j int) bool {
		return links[i].TotalBytes > links[j].TotalBytes
	})

	if timeline == nil {
		timeline = []domain.TimelinePoint{}
	}

	return &domain.TopologyResponse{
		Timestamp: timestamp,
		Window:    window,
		BucketTS:  bucketTS,
		IsMock:    isMock,
		Router:    routerNode,
		Ingresses: ingresses,
		Gateways:  gateways,
		Devices:   devices,
		Targets:   targets,
		Links:     links,
		Timeline:  timeline,
	}
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		if k != "" {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func finalizePorts[K comparable](m map[K]*domain.PortStat, limit int) []domain.PortStat {
	out := make([]domain.PortStat, 0, len(m))
	for _, v := range m {
		out = append(out, *v)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Bytes != out[j].Bytes {
			return out[i].Bytes > out[j].Bytes
		}
		return out[i].ConnCount > out[j].ConnCount
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}
