package openwrt

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

type ConntrackEntry struct {
	Protocol    string
	Timeout     string
	TCPState    string
	SrcIP       string
	SrcPort     int
	DstIP       string
	DstPort     int
	OrigPackets int64
	OrigBytes   int64
	ReplPackets int64
	ReplBytes   int64
	Mark        uint64
	MarkRaw     string
}

type InterfaceInfo struct {
	Name    string
	Type    string // "wifi" | "bridge" | "tun" | "veth" | "ether" | "wg" | "loopback"
	Running bool
	RxBytes int64
	TxBytes int64
	Comment string
}

type ARPNeighbor struct {
	IP        string
	MAC       string
	Iface     string
	Reachable bool
}

type WiFiStation struct {
	MAC       string
	Iface     string
	SignalDBm *int
}

type PBRPolicy struct {
	ID        string
	Name      string
	Enabled   bool
	Interface string
	SrcAddr   string
	DestAddr  string
	AppList   string
	AppKind   string
	AppAddr   string
}

type IPRuleMark struct {
	Mark  uint64
	Mask  uint64
	Table string
}

type TopologyRawSnapshot struct {
	RouterName     string
	RouterLANIP    string
	Interfaces     []InterfaceInfo
	DHCPLeases     []map[string]string
	ARPNeighbors   []ARPNeighbor
	WiFiStations   []WiFiStation
	BridgeFDB      map[string]string // normalized MAC -> bridge port iface
	Conntrack      []ConntrackEntry
	DNSByIP        map[string]string
	PBRPolicies    []PBRPolicy
	IPRuleMarks    []IPRuleMark
	TableDevices   map[string]string // routing table -> egress dev/gw
	NFTPBRSetIPs   map[string][]string
	PausedIPs      map[string]bool
	SpeedLimits    map[string]int
	SingBoxRunning bool
}

const (
	sectionHostname  = "===HOSTNAME==="
	sectionIfaces    = "===INTERFACES==="
	sectionDHCP      = "===DHCP==="
	sectionARP       = "===ARP==="
	sectionWiFi      = "===WIFI==="
	sectionFDB       = "===FDB==="
	sectionConntrack = "===CONNTRACK==="
	sectionDNS       = "===DNS==="
	sectionPBR       = "===PBR==="
	sectionIPRule    = "===IPRULE==="
	sectionIPRoute   = "===IPROUTE==="
	sectionNFTPBR    = "===NFT_PBR==="
	sectionPaused    = "===PAUSED==="
	sectionLimits    = "===LIMITS==="
	sectionSingBox   = "===SINGBOX==="
)

// CollectTopologySnapshot gathers all OpenWrt L2/L3/conntrack/DNS/PBR/control
// tables in a single shell invocation so both local and SSH modes stay fast.
func (c *Client) CollectTopologySnapshot(ctx context.Context) (*TopologyRawSnapshot, error) {
	script := strings.Join([]string{
		"printf '" + sectionHostname + "\\n'",
		"uci -q get system.@system[0].hostname 2>/dev/null || cat /proc/sys/kernel/hostname 2>/dev/null || echo OpenWrt",
		"printf 'LAN_IP=%s\\n' \"$(uci -q get network.lan.ipaddr 2>/dev/null || true)\"",

		"printf '" + sectionIfaces + "\\n'",
		"for d in /sys/class/net/*; do",
		"  [ -e \"$d\" ] || continue",
		"  n=$(basename \"$d\")",
		"  [ \"$n\" = 'lo' ] && continue",
		"  t='ether'",
		"  if [ -d \"$d/wireless\" ] || [ -d \"$d/phy80211\" ]; then t='wifi'",
		"  elif [ -d \"$d/bridge\" ]; then t='bridge'",
		"  elif [ -f \"$d/tun_flags\" ]; then t='tun'",
		"  else",
		"    case \"$n\" in",
		"      veth*|docker*|lxc*|podman*) t='veth' ;;",
		"      wg*|wireguard*) t='wg' ;;",
		"      tun*|tap*|singbox*|utun*|ovpn*) t='tun' ;;",
		"      wlan*|phy*-ap*|ra[0-9]*|ath[0-9]*|wifi*) t='wifi' ;;",
		"    esac",
		"  fi",
		"  st=$(cat \"$d/operstate\" 2>/dev/null || echo unknown)",
		"  car=$(cat \"$d/carrier\" 2>/dev/null || echo 0)",
		"  rx=$(cat \"$d/statistics/rx_bytes\" 2>/dev/null || echo 0)",
		"  tx=$(cat \"$d/statistics/tx_bytes\" 2>/dev/null || echo 0)",
		"  printf '%s\\t%s\\t%s\\t%s\\t%s\\t%s\\n' \"$n\" \"$t\" \"$st\" \"$car\" \"$rx\" \"$tx\"",
		"done",

		"printf '" + sectionDHCP + "\\n'",
		"cat " + shellQuote(c.dhcpLeasesPath) + " 2>/dev/null || true",

		"printf '" + sectionARP + "\\n'",
		"ip -4 neigh show 2>/dev/null || cat /proc/net/arp 2>/dev/null || true",

		"printf '" + sectionWiFi + "\\n'",
		"if command -v iw >/dev/null 2>&1; then",
		"  for d in /sys/class/net/*; do",
		"    [ -d \"$d/wireless\" ] || [ -d \"$d/phy80211\" ] || continue",
		"    n=$(basename \"$d\")",
		"    printf 'IFACE %s\\n' \"$n\"",
		"    iw dev \"$n\" station dump 2>/dev/null || true",
		"  done",
		"fi",

		"printf '" + sectionFDB + "\\n'",
		"if command -v bridge >/dev/null 2>&1; then bridge fdb show 2>/dev/null || true; fi",

		"printf '" + sectionConntrack + "\\n'",
		"cat " + shellQuote(c.conntrackPath) + " 2>/dev/null || conntrack -L -o extended 2>/dev/null || true",

		"printf '" + sectionDNS + "\\n'",
		fmt.Sprintf("logread -e dnsmasq 2>/dev/null | tail -n %d || true", c.dnsLogLines),

		"printf '" + sectionPBR + "\\n'",
		"uci -q show pbr 2>/dev/null || true",

		"printf '" + sectionIPRule + "\\n'",
		"ip -4 rule show 2>/dev/null || true",

		"printf '" + sectionIPRoute + "\\n'",
		"ip -4 route show table all 2>/dev/null || true",

		"printf '" + sectionNFTPBR + "\\n'",
		"if command -v nft >/dev/null 2>&1; then",
		"  for s in $(nft list sets inet fw4 2>/dev/null | awk '/set pbr_/ {print $2}'); do",
		"    printf 'SET %s\\n' \"$s\"",
		"    nft list set inet fw4 \"$s\" 2>/dev/null || true",
		"  done",
		"fi",

		"printf '" + sectionPaused + "\\n'",
		"uci -q show firewall 2>/dev/null | grep '^firewall\\.mp_pause_' || true",

		"printf '" + sectionLimits + "\\n'",
		"if command -v nft >/dev/null 2>&1; then nft list chain inet openwrt_parser_limits limits 2>/dev/null || true; fi",

		"printf '" + sectionSingBox + "\\n'",
		"if pidof sing-box >/dev/null 2>&1; then echo running; else echo stopped; fi",
	}, "\n")

	out, err := c.run(ctx, script)
	if err != nil {
		return nil, err
	}

	sections := splitSections(out)
	snap := &TopologyRawSnapshot{
		BridgeFDB:    map[string]string{},
		DNSByIP:      map[string]string{},
		TableDevices: map[string]string{},
		NFTPBRSetIPs: map[string][]string{},
		PausedIPs:    map[string]bool{},
		SpeedLimits:  map[string]int{},
	}

	snap.RouterName, snap.RouterLANIP = ParseHostnameSection(sections[sectionHostname])
	snap.Interfaces = ParseInterfacesRaw(sections[sectionIfaces])
	snap.DHCPLeases = parseDHCPLeases(sections[sectionDHCP])
	snap.ARPNeighbors = ParseARPNeighbors(sections[sectionARP])
	snap.WiFiStations = ParseWiFiStations(sections[sectionWiFi])
	snap.BridgeFDB = ParseBridgeFDB(sections[sectionFDB])
	snap.Conntrack = ParseConntrackDetailed(sections[sectionConntrack])

	freshByIP, freshNames := parseDNSLog(sections[sectionDNS])
	c.dnsMu.Lock()
	for ip, name := range freshByIP {
		c.dnsByIP[ip] = name
	}
	for name := range freshNames {
		c.dnsNames[name] = struct{}{}
	}
	for ip, name := range c.dnsByIP {
		snap.DNSByIP[ip] = name
	}
	c.dnsMu.Unlock()

	snap.PBRPolicies = ParsePBRPolicies(sections[sectionPBR])
	snap.IPRuleMarks = ParseIPRules(sections[sectionIPRule])
	snap.TableDevices = ParseIPRoutesByTable(sections[sectionIPRoute])
	snap.NFTPBRSetIPs = ParseNFTPBRSets(sections[sectionNFTPBR])
	snap.PausedIPs = ParsePausedFirewallRules(sections[sectionPaused])
	for ip := range ParseNFTPaused(sections[sectionLimits]) {
		snap.PausedIPs[ip] = true
	}
	snap.SpeedLimits = ParseNFTLimits(sections[sectionLimits])
	snap.SingBoxRunning = strings.TrimSpace(sections[sectionSingBox]) == "running"

	return snap, nil
}

func splitSections(raw string) map[string]string {
	out := map[string]string{}
	var curKey string
	var curLines []string

	flush := func() {
		if curKey != "" {
			out[curKey] = strings.Join(curLines, "\n")
		}
	}

	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "===") && strings.HasSuffix(trimmed, "===") && len(trimmed) > 6 {
			flush()
			curKey = trimmed
			curLines = nil
			continue
		}
		if curKey != "" {
			curLines = append(curLines, line)
		}
	}
	flush()
	return out
}

func ParseHostnameSection(text string) (hostname, lanIP string) {
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "LAN_IP=") {
			lanIP = strings.TrimSpace(strings.TrimPrefix(line, "LAN_IP="))
			continue
		}
		if hostname == "" {
			hostname = line
		}
	}
	if hostname == "" {
		hostname = "OpenWrt"
	}
	return hostname, lanIP
}

func ParseInterfacesRaw(text string) []InterfaceInfo {
	var out []InterfaceInfo
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.Split(line, "\t")
		if len(parts) < 6 {
			continue
		}
		name := strings.TrimSpace(parts[0])
		if name == "" {
			continue
		}
		itype := strings.TrimSpace(parts[1])
		oper := strings.ToLower(strings.TrimSpace(parts[2]))
		carrier := strings.TrimSpace(parts[3])
		rx, _ := strconv.ParseInt(strings.TrimSpace(parts[4]), 10, 64)
		tx, _ := strconv.ParseInt(strings.TrimSpace(parts[5]), 10, 64)
		running := oper == "up" || (oper == "unknown" && carrier == "1")
		out = append(out, InterfaceInfo{
			Name:    name,
			Type:    itype,
			Running: running,
			RxBytes: rx,
			TxBytes: tx,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func normalizeMAC(mac string) string {
	mac = strings.ToUpper(strings.TrimSpace(mac))
	mac = strings.ReplaceAll(mac, "-", ":")
	if len(mac) != 17 || strings.Count(mac, ":") != 5 {
		return ""
	}
	if mac == "00:00:00:00:00:00" {
		return ""
	}
	return mac
}

// ParseARPNeighbors parses output of `ip -4 neigh show` or `/proc/net/arp`.
func ParseARPNeighbors(text string) []ARPNeighbor {
	var out []ARPNeighbor
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		if strings.EqualFold(fields[0], "IP") {
			continue
		}
		ip := fields[0]
		if parsed := net.ParseIP(ip); parsed == nil || parsed.To4() == nil {
			continue
		}

		// `ip -4 neigh show` format:
		// 192.168.1.10 dev br-lan lladdr a4:83:e7:11:22:33 REACHABLE
		if fields[1] == "dev" {
			var iface, mac, state string
			for i := 1; i < len(fields); i++ {
				switch fields[i] {
				case "dev":
					if i+1 < len(fields) {
						iface = fields[i+1]
						i++
					}
				case "lladdr":
					if i+1 < len(fields) {
						mac = normalizeMAC(fields[i+1])
						i++
					}
				}
			}
			state = strings.ToUpper(fields[len(fields)-1])
			if state == "FAILED" || state == "INCOMPLETE" {
				continue
			}
			reachable := state == "REACHABLE" || state == "DELAY" || state == "PROBE" || state == "PERMANENT" || state == "STALE"
			out = append(out, ARPNeighbor{
				IP:        ip,
				MAC:       mac,
				Iface:     iface,
				Reachable: reachable,
			})
			continue
		}

		// `/proc/net/arp` format:
		// 192.168.1.10  0x1  0x2  a4:83:e7:11:22:33  *  br-lan
		if len(fields) >= 6 {
			flags := fields[2]
			mac := normalizeMAC(fields[3])
			iface := fields[5]
			if mac == "" {
				continue
			}
			out = append(out, ARPNeighbor{
				IP:        ip,
				MAC:       mac,
				Iface:     iface,
				Reachable: flags != "0x0",
			})
		}
	}
	return out
}

// ParseWiFiStations parses batched `IFACE <name>` + `iw dev <name> station dump` output.
func ParseWiFiStations(text string) []WiFiStation {
	var out []WiFiStation
	var curIface string
	var cur *WiFiStation

	flush := func() {
		if cur != nil && cur.MAC != "" {
			out = append(out, *cur)
		}
		cur = nil
	}

	for _, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "IFACE ") {
			flush()
			curIface = strings.TrimSpace(strings.TrimPrefix(trimmed, "IFACE "))
			continue
		}
		if strings.HasPrefix(trimmed, "Station ") {
			flush()
			fields := strings.Fields(trimmed)
			if len(fields) >= 2 {
				if mac := normalizeMAC(fields[1]); mac != "" {
					cur = &WiFiStation{MAC: mac, Iface: curIface}
				}
			}
			continue
		}
		if cur != nil && strings.HasPrefix(trimmed, "signal:") && cur.SignalDBm == nil {
			rest := strings.TrimSpace(strings.TrimPrefix(trimmed, "signal:"))
			fields := strings.Fields(rest)
			if len(fields) >= 1 {
				if v, err := strconv.Atoi(fields[0]); err == nil {
					cur.SignalDBm = &v
				}
			}
		}
	}
	flush()
	return out
}

// ParseBridgeFDB parses `bridge fdb show` into MAC -> physical bridge port (excluding local/permanent self entries).
func ParseBridgeFDB(text string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		mac := normalizeMAC(fields[0])
		if mac == "" {
			continue
		}
		var dev, master string
		isLocal := false
		for i := 1; i < len(fields); i++ {
			switch fields[i] {
			case "dev":
				if i+1 < len(fields) {
					dev = fields[i+1]
					i++
				}
			case "master":
				if i+1 < len(fields) {
					master = fields[i+1]
					i++
				}
			case "permanent", "self":
				isLocal = true
			}
		}
		if isLocal || dev == "" || master == "" {
			continue
		}
		out[mac] = dev
	}
	return out
}

var knownTCPStates = map[string]bool{
	"ESTABLISHED": true,
	"SYN_SENT":    true,
	"SYN_RECV":    true,
	"FIN_WAIT":    true,
	"TIME_WAIT":   true,
	"CLOSE":       true,
	"CLOSE_WAIT":  true,
	"LAST_ACK":    true,
	"LISTEN":      true,
	"NONE":        true,
}

var knownProtos = map[string]bool{
	"tcp":     true,
	"udp":     true,
	"icmp":    true,
	"icmpv6":  true,
	"gre":     true,
	"esp":     true,
	"sctp":    true,
	"udplite": true,
}

// ParseConntrackDetailed parses `/proc/net/nf_conntrack` or `conntrack -L -o extended`
// retaining ports, protocol, TCP state, orig/reply byte & packet counters, and fwmark.
func ParseConntrackDetailed(text string) []ConntrackEntry {
	out := make([]ConntrackEntry, 0)
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}

		var entry ConntrackEntry
		tupleIdx := -1
		sawProto := false

		for i, f := range fields {
			if tupleIdx < 0 && !strings.Contains(f, "=") {
				lower := strings.ToLower(f)
				if !sawProto && knownProtos[lower] {
					entry.Protocol = lower
					sawProto = true
					// Next token is numeric proto id, token after that is timeout seconds
					if i+2 < len(fields) {
						if _, err := strconv.Atoi(fields[i+2]); err == nil {
							entry.Timeout = fields[i+2] + "s"
						}
					}
					continue
				}
				if knownTCPStates[f] {
					entry.TCPState = strings.ToLower(f)
				}
				continue
			}

			k, v, ok := strings.Cut(f, "=")
			if !ok {
				continue
			}
			switch k {
			case "src":
				if tupleIdx < 0 {
					tupleIdx = 0
					entry.SrcIP = v
				} else {
					tupleIdx = 1
				}
			case "dst":
				if tupleIdx == 0 && entry.DstIP == "" {
					entry.DstIP = v
				}
			case "sport":
				if tupleIdx == 0 && entry.SrcPort == 0 {
					entry.SrcPort, _ = strconv.Atoi(v)
				}
			case "dport":
				if tupleIdx == 0 && entry.DstPort == 0 {
					entry.DstPort, _ = strconv.Atoi(v)
				}
			case "packets":
				n, _ := strconv.ParseInt(v, 10, 64)
				if tupleIdx == 0 {
					entry.OrigPackets = n
				} else if tupleIdx == 1 {
					entry.ReplPackets = n
				}
			case "bytes":
				n, _ := strconv.ParseInt(v, 10, 64)
				if tupleIdx == 0 {
					entry.OrigBytes = n
				} else if tupleIdx == 1 {
					entry.ReplBytes = n
				}
			case "mark":
				if n, err := strconv.ParseUint(v, 0, 64); err == nil && n > 0 {
					entry.Mark = n
					entry.MarkRaw = fmt.Sprintf("0x%x", n)
				}
			}
		}

		srcParsed := net.ParseIP(entry.SrcIP)
		dstParsed := net.ParseIP(entry.DstIP)
		if srcParsed == nil || dstParsed == nil || srcParsed.To4() == nil || dstParsed.To4() == nil {
			continue
		}
		out = append(out, entry)
	}
	return out
}

func ParsePBRPolicies(text string) []PBRPolicy {
	sections := parseUCIShow(text)
	out := make([]PBRPolicy, 0, len(sections))
	for _, sec := range sections {
		if sec.Type != "policy" {
			continue
		}
		enabled := sec.Opt["enabled"] != "0" && !strings.EqualFold(sec.Opt["enabled"], "false")
		out = append(out, PBRPolicy{
			ID:        sec.ID,
			Name:      sec.Opt["name"],
			Enabled:   enabled,
			Interface: sec.Opt["interface"],
			SrcAddr:   sec.Opt["src_addr"],
			DestAddr:  sec.Opt["dest_addr"],
			AppList:   sec.Opt["app_list"],
			AppKind:   sec.Opt["app_kind"],
			AppAddr:   sec.Opt["app_address"],
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// ParseIPRules parses `ip -4 rule show` for fwmark -> routing table mappings.
func ParseIPRules(text string) []IPRuleMark {
	var out []IPRuleMark
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		var markStr, table string
		for i := 0; i < len(fields); i++ {
			switch fields[i] {
			case "fwmark":
				if i+1 < len(fields) {
					markStr = fields[i+1]
					i++
				}
			case "lookup", "table":
				if i+1 < len(fields) {
					table = fields[i+1]
					i++
				}
			}
		}
		if markStr == "" || table == "" {
			continue
		}
		mPart, maskPart, hasMask := strings.Cut(markStr, "/")
		markVal, err := strconv.ParseUint(mPart, 0, 64)
		if err != nil || markVal == 0 {
			continue
		}
		maskVal := uint64(0xffffffff)
		if hasMask {
			if mv, err := strconv.ParseUint(maskPart, 0, 64); err == nil && mv > 0 {
				maskVal = mv
			}
		}
		out = append(out, IPRuleMark{Mark: markVal, Mask: maskVal, Table: table})
	}
	return out
}

// ParseIPRoutesByTable extracts the default route device (or gateway) for each routing table.
func ParseIPRoutesByTable(text string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[0] != "default" {
			continue
		}
		table := "main"
		var dev, via string
		for i := 1; i < len(fields); i++ {
			switch fields[i] {
			case "table":
				if i+1 < len(fields) {
					table = fields[i+1]
					i++
				}
			case "dev":
				if i+1 < len(fields) {
					dev = fields[i+1]
					i++
				}
			case "via":
				if i+1 < len(fields) {
					via = fields[i+1]
					i++
				}
			}
		}
		if dev != "" {
			if _, exists := out[table]; !exists {
				out[table] = dev
			}
		} else if via != "" {
			if _, exists := out[table]; !exists {
				out[table] = via
			}
		}
	}
	return out
}

var ipv4InSetRe = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?\b`)

// ParseNFTPBRSets parses `SET <name>` + `nft list set inet fw4 <name>` output
// into setName -> list of IPv4/CIDR elements.
func ParseNFTPBRSets(text string) map[string][]string {
	out := map[string][]string{}
	var curSet string
	inElements := false
	seen := map[string]bool{}

	for _, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "SET ") {
			curSet = strings.TrimSpace(strings.TrimPrefix(trimmed, "SET "))
			inElements = false
			seen = map[string]bool{}
			continue
		}
		if curSet == "" {
			continue
		}
		if strings.Contains(trimmed, "elements = {") {
			inElements = true
		}
		if inElements {
			for _, match := range ipv4InSetRe.FindAllString(trimmed, -1) {
				if !seen[match] {
					seen[match] = true
					out[curSet] = append(out[curSet], match)
				}
			}
			if strings.Contains(trimmed, "}") {
				inElements = false
			}
		}
	}
	return out
}

// ParsePausedFirewallRules parses `uci -q show firewall | grep '^firewall.mp_pause_'`.
func ParsePausedFirewallRules(text string) map[string]bool {
	type rule struct {
		srcIP   string
		enabled bool
	}
	rules := map[string]*rule{}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "firewall.mp_pause_") {
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq < 0 {
			continue
		}
		left, val := line[:eq], unquoteUCI(line[eq+1:])
		rest := strings.TrimPrefix(left, "firewall.")
		id, opt, hasOpt := strings.Cut(rest, ".")
		r := rules[id]
		if r == nil {
			r = &rule{enabled: true}
			rules[id] = r
		}
		if !hasOpt {
			continue
		}
		switch opt {
		case "src_ip":
			r.srcIP = strings.TrimSpace(val)
		case "enabled":
			r.enabled = val != "0" && !strings.EqualFold(val, "false")
		}
	}

	paused := map[string]bool{}
	for _, r := range rules {
		if r.enabled && r.srcIP != "" {
			paused[r.srcIP] = true
		}
	}
	return paused
}

var (
	nftLimitCommentRe = regexp.MustCompile(`comment "mp-limit:([0-9.]+):([0-9]+)"`)
	nftPauseCommentRe = regexp.MustCompile(`comment "mp-pause:([0-9.]+)"`)
)

// ParseNFTLimits parses `nft list chain inet openwrt_parser_limits limits`.
func ParseNFTLimits(text string) map[string]int {
	out := map[string]int{}
	for _, m := range nftLimitCommentRe.FindAllStringSubmatch(text, -1) {
		if len(m) != 3 {
			continue
		}
		ip := m[1]
		mbps, err := strconv.Atoi(m[2])
		if err == nil && mbps > 0 && net.ParseIP(ip) != nil {
			out[ip] = mbps
		}
	}
	return out
}

// ParseNFTPaused parses `mp-pause:<ip>` drop rules from `nft list chain inet openwrt_parser_limits limits`.
func ParseNFTPaused(text string) map[string]bool {
	out := map[string]bool{}
	for _, m := range nftPauseCommentRe.FindAllStringSubmatch(text, -1) {
		if len(m) != 2 {
			continue
		}
		ip := m[1]
		if net.ParseIP(ip) != nil {
			out[ip] = true
		}
	}
	return out
}

func pauseSectionID(ip string) string {
	sum := sha256.Sum256([]byte("mp_pause\x00" + strings.TrimSpace(ip)))
	return "mp_pause_" + hex.EncodeToString(sum[:6])
}

// SetDevicePaused creates or removes a persistent OpenWrt UCI firewall DROP rule for a LAN IP.
func (c *Client) SetDevicePaused(ctx context.Context, ip string, paused bool) error {
	ip = strings.TrimSpace(ip)
	parsed := net.ParseIP(ip)
	if parsed == nil || parsed.To4() == nil {
		return fmt.Errorf("invalid IPv4 address: %q", ip)
	}

	c.controlMu.Lock()
	defer c.controlMu.Unlock()

	id := pauseSectionID(ip)
	var cmds []string
	cmds = append(cmds, "set -eu")
	if paused {
		cmds = append(cmds,
			"uci set firewall."+id+"='rule'",
			"uci set firewall."+id+".name="+shellQuote("openwrt-parser: pause "+ip),
			"uci set firewall."+id+".src='lan'",
			"uci set firewall."+id+".dest='*'",
			"uci set firewall."+id+".src_ip="+shellQuote(ip),
			"uci set firewall."+id+".proto='all'",
			"uci set firewall."+id+".target='DROP'",
			"uci set firewall."+id+".enabled='1'",
			"uci commit firewall",
			"if /etc/init.d/firewall reload; then :; else /etc/init.d/firewall restart; fi",
			"if command -v conntrack >/dev/null 2>&1; then conntrack -D -s "+shellQuote(ip)+" >/dev/null 2>&1 || true; conntrack -D -d "+shellQuote(ip)+" >/dev/null 2>&1 || true; fi",
		)
	} else {
		cmds = append(cmds,
			"if uci -q get firewall."+id+" >/dev/null 2>&1; then",
			"  uci -q delete firewall."+id+" || true",
			"  uci commit firewall",
			"  if /etc/init.d/firewall reload; then :; else /etc/init.d/firewall restart; fi",
			"fi",
		)
	}

	_, err := c.run(ctx, strings.Join(cmds, "\n"))
	return err
}

// BuildDeviceControlsNFTScript generates an atomic `nft -f -` script for all
// active per-IP internet pauses and bidirectional speed limits.
func BuildDeviceControlsNFTScript(pausedIPs map[string]bool, speedLimits map[string]int) (string, bool) {
	pList := make([]string, 0, len(pausedIPs))
	for ip, on := range pausedIPs {
		if !on {
			continue
		}
		if parsed := net.ParseIP(strings.TrimSpace(ip)); parsed != nil && parsed.To4() != nil {
			pList = append(pList, parsed.String())
		}
	}
	sort.Strings(pList)

	lList := make([]string, 0, len(speedLimits))
	for ip, mbps := range speedLimits {
		if mbps <= 0 {
			continue
		}
		if parsed := net.ParseIP(strings.TrimSpace(ip)); parsed != nil && parsed.To4() != nil {
			lList = append(lList, parsed.String())
		}
	}
	sort.Strings(lList)

	if len(pList) == 0 && len(lList) == 0 {
		return strings.Join([]string{
			"add table inet openwrt_parser_limits",
			"delete table inet openwrt_parser_limits",
			"",
		}, "\n"), false
	}

	var b strings.Builder
	b.WriteString("add table inet openwrt_parser_limits\n")
	b.WriteString("flush table inet openwrt_parser_limits\n")
	b.WriteString("table inet openwrt_parser_limits {\n")
	b.WriteString("  chain limits {\n")
	b.WriteString("    type filter hook forward priority -5; policy accept;\n")
	for _, ip := range pList {
		fmt.Fprintf(&b, "    ip saddr %s drop comment \"mp-pause:%s\"\n", ip, ip)
		fmt.Fprintf(&b, "    ip daddr %s drop comment \"mp-pause:%s\"\n", ip, ip)
	}
	for _, ip := range lList {
		mbps := speedLimits[ip]
		kbytesPerSec := int64(mbps) * 125
		burstKBytes := kbytesPerSec / 5
		if burstKBytes < 64 {
			burstKBytes = 64
		}
		fmt.Fprintf(&b, "    ip daddr %s limit rate over %d kbytes/second burst %d kbytes drop comment \"mp-limit:%s:%d\"\n", ip, kbytesPerSec, burstKBytes, ip, mbps)
		fmt.Fprintf(&b, "    ip saddr %s limit rate over %d kbytes/second burst %d kbytes drop comment \"mp-limit:%s:%d\"\n", ip, kbytesPerSec, burstKBytes, ip, mbps)
	}
	b.WriteString("  }\n")
	b.WriteString("}\n")
	return b.String(), true
}

// SyncDeviceControlsNFT atomically applies all active per-IP pauses and speed
// limits via `nft -f -` and flushes conntrack for affected IPs so rules take
// effect immediately on already-established connections too.
func (c *Client) SyncDeviceControlsNFT(ctx context.Context, pausedIPs map[string]bool, speedLimits map[string]int, flushIPs ...string) error {
	nftScript, hasRules := BuildDeviceControlsNFTScript(pausedIPs, speedLimits)

	c.controlMu.Lock()
	defer c.controlMu.Unlock()

	cmds := []string{"set -eu"}
	if hasRules {
		cmds = append(cmds,
			"command -v nft >/dev/null 2>&1 || { echo 'nft is not installed on this OpenWrt router' >&2; exit 1; }",
			"nft -f -",
		)
	} else {
		cmds = append(cmds,
			"if command -v nft >/dev/null 2>&1; then nft -f -; else cat >/dev/null; fi",
		)
	}

	if len(flushIPs) > 0 {
		cmds = append(cmds, "if command -v conntrack >/dev/null 2>&1; then")
		for _, ip := range flushIPs {
			if parsed := net.ParseIP(strings.TrimSpace(ip)); parsed != nil && parsed.To4() != nil {
				q := shellQuote(parsed.String())
				cmds = append(cmds,
					"  conntrack -D -s "+q+" >/dev/null 2>&1 || true",
					"  conntrack -D -d "+q+" >/dev/null 2>&1 || true",
				)
			}
		}
		cmds = append(cmds, "fi")
	}

	_, err := c.runInput(ctx, strings.Join(cmds, "\n"), []byte(nftScript))
	return err
}

// SetDeviceSpeedLimit enforces or removes a per-IP bidirectional rate limit using nftables.
func (c *Client) SetDeviceSpeedLimit(ctx context.Context, ip string, mbps int) error {
	ip = strings.TrimSpace(ip)
	parsed := net.ParseIP(ip)
	if parsed == nil || parsed.To4() == nil {
		return fmt.Errorf("invalid IPv4 address: %q", ip)
	}
	if mbps < 0 {
		mbps = 0
	}
	// Preserve existing rules in the chain if called standalone.
	out, _ := c.run(ctx, "if command -v nft >/dev/null 2>&1; then nft list chain inet openwrt_parser_limits limits 2>/dev/null || true; fi")
	paused := ParseNFTPaused(out)
	limits := ParseNFTLimits(out)
	if mbps > 0 {
		limits[parsed.String()] = mbps
	} else {
		delete(limits, parsed.String())
	}
	return c.SyncDeviceControlsNFT(ctx, paused, limits, parsed.String())
}

var validPingTargetRe = regexp.MustCompile(`^[a-zA-Z0-9._:-]+$`)

// Ping executes BusyBox/iputils ping on OpenWrt, optionally bound to an interface.
func (c *Client) Ping(ctx context.Context, target, iface string, count int) (string, error) {
	target = strings.TrimSpace(target)
	if target == "" || !validPingTargetRe.MatchString(target) || strings.HasPrefix(target, "-") {
		return "", errors.New("invalid ping target")
	}
	if count <= 0 || count > 10 {
		count = 3
	}

	var args []string
	args = append(args, "ping", "-c", strconv.Itoa(count), "-W", "2")
	iface = strings.TrimSpace(iface)
	if iface != "" {
		dev := c.ResolveInterfaceDevice(ctx, iface)
		if validPingTargetRe.MatchString(dev) && !strings.HasPrefix(dev, "-") {
			args = append(args, "-I", shellQuote(dev))
		}
	}
	args = append(args, shellQuote(target), "2>&1 || true")
	return c.run(ctx, strings.Join(args, " "))
}

type PingSummary struct {
	Sent     int
	Received int
	LossPct  int
	MinMs    *float64
	AvgMs    *float64
	MaxMs    *float64
	Status   string
}

var (
	pingStatsRe = regexp.MustCompile(`(\d+)\s+packets transmitted,\s+(\d+)\s+(?:packets\s+)?received`)
	pingRTTRe   = regexp.MustCompile(`=\s*([0-9.]+)/([0-9.]+)/([0-9.]+)(?:/[0-9.]+)?\s*ms`)
	pingTimeRe  = regexp.MustCompile(`time=([0-9.]+)\s*ms`)
)

// ParsePingOutput parses BusyBox or iputils `ping` stdout into a structured PingSummary.
func ParsePingOutput(out string, defaultCount int) PingSummary {
	if defaultCount <= 0 {
		defaultCount = 3
	}
	res := PingSummary{
		Sent:    defaultCount,
		LossPct: 100,
		Status:  "down",
	}

	if m := pingStatsRe.FindStringSubmatch(out); len(m) == 3 {
		if s, err := strconv.Atoi(m[1]); err == nil && s > 0 {
			res.Sent = s
		}
		if r, err := strconv.Atoi(m[2]); err == nil && r >= 0 {
			res.Received = r
		}
	}

	if m := pingRTTRe.FindStringSubmatch(out); len(m) == 4 {
		minV, err1 := strconv.ParseFloat(m[1], 64)
		avgV, err2 := strconv.ParseFloat(m[2], 64)
		maxV, err3 := strconv.ParseFloat(m[3], 64)
		if err1 == nil && err2 == nil && err3 == nil {
			minR := math.Round(minV*10) / 10
			avgR := math.Round(avgV*10) / 10
			maxR := math.Round(maxV*10) / 10
			res.MinMs = &minR
			res.AvgMs = &avgR
			res.MaxMs = &maxR
		}
	} else {
		// Fallback to individual reply lines
		matches := pingTimeRe.FindAllStringSubmatch(out, -1)
		if len(matches) > 0 {
			var rtts []float64
			for _, m := range matches {
				if v, err := strconv.ParseFloat(m[1], 64); err == nil {
					rtts = append(rtts, v)
				}
			}
			if len(rtts) > 0 {
				if res.Received == 0 {
					res.Received = len(rtts)
				}
				minV, maxV, sum := rtts[0], rtts[0], 0.0
				for _, v := range rtts {
					if v < minV {
						minV = v
					}
					if v > maxV {
						maxV = v
					}
					sum += v
				}
				minR := math.Round(minV*10) / 10
				avgR := math.Round((sum/float64(len(rtts)))*10) / 10
				maxR := math.Round(maxV*10) / 10
				res.MinMs = &minR
				res.AvgMs = &avgR
				res.MaxMs = &maxR
			}
		}
	}

	if res.Received > res.Sent {
		res.Sent = res.Received
	}
	if res.Sent > 0 {
		res.LossPct = int(math.Round(float64(res.Sent-res.Received) / float64(res.Sent) * 100))
	}

	switch {
	case res.Received == 0:
		res.Status = "down"
	case res.LossPct > 0 || (res.AvgMs != nil && *res.AvgMs > 250):
		res.Status = "degraded"
	default:
		res.Status = "up"
	}
	return res
}
