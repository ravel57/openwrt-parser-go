package service

import (
	"math"
	"time"

	"openwrt-parser-go/internal/domain"
)

func intPtr(v int) *int { return &v }

func buildMockTopology(
	q TopologyQuery,
	nodeMeta map[string]domain.NodeMeta,
	ignoreVpn, ignoreLan, pausedIPs map[string]bool,
	speedLimits map[string]int,
) *domain.TopologyResponse {
	now := time.Now().Unix()
	phase := float64(now%60) / 60.0 * 2 * math.Pi
	wave := func(offset float64) float64 {
		return 0.65 + 0.35*math.Sin(phase+offset)
	}

	windowScale := int64(1)
	timelinePoints := 24
	stepSec := int64(60)
	switch q.Window {
	case "15m":
		windowScale = 3
		timelinePoints = 15
		stepSec = 60
	case "1h":
		windowScale = 8
		timelinePoints = 30
		stepSec = 120
	case "24h":
		windowScale = 36
		timelinePoints = 48
		stepSec = 1800
	}

	if q.BucketTS > 0 {
		phase = float64(q.BucketTS%3600) / 3600.0 * 2 * math.Pi
		windowScale = 1
	}

	known := map[string]*domain.KnownDevice{
		// Wi-Fi
		"192.168.1.10": {
			IP: "192.168.1.10", MAC: "A4:83:E7:11:22:33", HostName: "MacBook-Pro",
			Vendor: "Apple", LinkType: "wifi", Iface: "phy1-ap0", SignalDBm: intPtr(-51), LastSeen: now,
		},
		"192.168.1.21": {
			IP: "192.168.1.21", MAC: "F0:18:98:77:88:99", HostName: "iPhone-Petr",
			Vendor: "Apple", LinkType: "wifi", Iface: "phy1-ap0", SignalDBm: intPtr(-62), LastSeen: now,
		},
		"192.168.1.52": {
			IP: "192.168.1.52", MAC: "24:0A:C4:12:34:56", HostName: "esp32-living-sensor",
			Vendor: "Espressif", LinkType: "wifi", Iface: "phy0-ap0", SignalDBm: intPtr(-71), LastSeen: now,
		},
		"192.168.1.78": {
			IP: "192.168.1.78", MAC: "DC:A9:04:55:44:33", HostName: "iPad-Air",
			Vendor: "Apple", LinkType: "wifi", Iface: "phy1-ap0", SignalDBm: intPtr(-68), LastSeen: now - 1420,
		},
		// LAN (Ethernet)
		"192.168.1.15": {
			IP: "192.168.1.15", MAC: "04:D4:C4:44:55:66", HostName: "Workstation-PC",
			Vendor: "ASUS", LinkType: "ethernet", Iface: "lan1", LastSeen: now,
		},
		"192.168.1.30": {
			IP: "192.168.1.30", MAC: "58:A2:B5:AA:BB:CC", HostName: "LG-OLED-TV",
			Vendor: "LG", LinkType: "ethernet", Iface: "lan2", LastSeen: now,
		},
		"192.168.1.40": {
			IP: "192.168.1.40", MAC: "00:11:32:DD:EE:FF", HostName: "Synology-NAS",
			Vendor: "Synology", LinkType: "ethernet", Iface: "lan3", LastSeen: now,
		},
		// Other (WireGuard roadwarrior)
		"192.168.10.5": {
			IP: "192.168.10.5", MAC: "", HostName: "wg-remote-laptop",
			Vendor: "", LinkType: "unknown", Iface: "wg0", LastSeen: now,
		},
	}

	online := map[string]bool{
		"192.168.1.10": true,
		"192.168.1.15": true,
		"192.168.1.21": true,
		"192.168.1.30": true,
		"192.168.1.40": true,
		"192.168.1.52": true,
		"192.168.10.5": true,
	}

	ignoreVpnMatcher := NewAddressMatcher()
	for k, v := range ignoreVpn {
		if v {
			ignoreVpnMatcher.Add(k)
		}
	}
	ignoreLanMatcher := NewAddressMatcher()
	for k, v := range ignoreLan {
		if v {
			ignoreLanMatcher.Add(k)
		}
	}

	pol := vpnPolicy{
		detected:      true,
		defaultViaVPN: true,
		vpnInterface:  "tun0",
		directIface:   "wan",
		routingMark:   "singbox",
		ruleComment:   "sing-box (tun0) · PBR (bypass via wan)",
	}

	mkConn := func(srcIP, dstIP, dns, proto string, port int, origB, replB, origR, replR int64, w float64) domain.Connection {
		ob := int64(float64(origB*windowScale) * w)
		rb := int64(float64(replB*windowScale) * w)
		or := int64(float64(origR) * w)
		rr := int64(float64(replR) * w)
		rd := ""
		if dns != "" {
			rd = ExtractRootDomain(dns)
		}
		isCont := known[srcIP].LinkType == "container"
		route, mark := pol.evaluate(srcIP, dstIP, dns, rd, 0, "", ignoreLanMatcher, ignoreVpnMatcher, isCont)
		return domain.Connection{
			SrcIP:       srcIP,
			DstIP:       dstIP,
			DstPort:     port,
			DstDNS:      dns,
			RootDomain:  rd,
			HostName:    known[srcIP].HostName,
			Protocol:    proto,
			TCPState:    "established",
			OrigBytes:   ob,
			ReplBytes:   rb,
			OrigRate:    or,
			ReplRate:    rr,
			RoutingMark: mark,
			RouteType:   route,
		}
	}

	conns := []domain.Connection{
		mkConn("192.168.1.10", "140.82.121.4", "api.github.com", "tcp", 443, 2_400_000, 18_500_000, 180_000, 1_450_000, wave(0.2)),
		mkConn("192.168.1.10", "172.64.155.209", "api.openai.com", "tcp", 443, 1_900_000, 9_400_000, 120_000, 960_000, wave(1.0)),
		mkConn("192.168.1.10", "142.250.74.78", "rr3---sn-gvnuxaxjvh.googlevideo.com", "udp", 443, 1_100_000, 84_000_000, 95_000, 8_200_000, wave(1.4)),
		mkConn("192.168.1.10", "77.88.55.242", "ya.ru", "tcp", 443, 450_000, 3_800_000, 32_000, 290_000, wave(1.9)),

		mkConn("192.168.1.15", "142.250.185.110", "rr1---sn-4g5e6nzz.googlevideo.com", "udp", 443, 2_200_000, 145_000_000, 210_000, 14_500_000, wave(0.7)),
		mkConn("192.168.1.15", "162.159.135.232", "gateway.discord.gg", "udp", 443, 4_800_000, 12_600_000, 340_000, 890_000, wave(2.1)),
		mkConn("192.168.1.15", "155.133.248.34", "cdn.cloudflare.steampowered.com", "tcp", 443, 3_100_000, 220_000_000, 410_000, 28_000_000, wave(2.6)),
		mkConn("192.168.1.15", "149.154.167.91", "web.telegram.org", "tcp", 443, 980_000, 7_400_000, 68_000, 520_000, wave(3.0)),
		mkConn("192.168.1.15", "91.108.56.142", "", "udp", 443, 620_000, 4_100_000, 48_000, 310_000, wave(3.4)),

		mkConn("192.168.1.21", "149.154.167.50", "api.telegram.org", "tcp", 443, 1_400_000, 11_200_000, 110_000, 860_000, wave(0.9)),
		mkConn("192.168.1.21", "157.240.20.174", "edge-chat.instagram.com", "tcp", 443, 2_100_000, 29_500_000, 150_000, 2_400_000, wave(1.6)),
		mkConn("192.168.1.21", "194.54.14.131", "online.sberbank.ru", "tcp", 443, 310_000, 2_400_000, 22_000, 180_000, wave(2.4)),

		mkConn("192.168.1.30", "142.250.74.110", "rr5---sn-4g5ednsd.googlevideo.com", "udp", 443, 3_600_000, 340_000_000, 310_000, 34_000_000, wave(0.4)),
		mkConn("192.168.1.30", "87.250.250.242", "strm.yandex.ru", "tcp", 443, 1_200_000, 62_000_000, 95_000, 6_400_000, wave(1.8)),

		mkConn("192.168.1.40", "185.199.108.133", "ghcr.io", "tcp", 443, 1_500_000, 92_000_000, 140_000, 9_800_000, wave(2.5)),
		mkConn("192.168.1.40", "45.84.221.18", "", "tcp", 6881, 48_000_000, 19_000_000, 4_200_000, 1_650_000, wave(3.2)),

		mkConn("192.168.1.52", "162.159.200.1", "time.cloudflare.com", "udp", 123, 18_000, 24_000, 1_200, 1_600, wave(0.8)),

		mkConn("192.168.10.5", "140.82.121.3", "github.com", "tcp", 443, 410_000, 3_200_000, 38_000, 290_000, wave(2.7)),
	}

	interfaces := []domain.RouterInterface{
		{Name: "wan", Type: "ether", Running: true, RxBytes: 98_420_000_000, TxBytes: 14_210_000_000, Comment: "ISP Fiber 500M"},
		{Name: "tun0", Type: "tun", Running: true, RxBytes: 42_150_000_000, TxBytes: 5_830_000_000, Comment: "sing-box TUN"},
		{Name: "br-lan", Type: "bridge", Running: true, RxBytes: 18_400_000_000, TxBytes: 85_700_000_000},
		{Name: "lan1", Type: "ether", Running: true, RxBytes: 11_400_000_000, TxBytes: 44_200_000_000},
		{Name: "lan2", Type: "ether", Running: true, RxBytes: 810_000_000, TxBytes: 28_600_000_000},
		{Name: "lan3", Type: "ether", Running: true, RxBytes: 6_200_000_000, TxBytes: 12_900_000_000},
		{Name: "phy1-ap0", Type: "wifi", Running: true, RxBytes: 4_800_000_000, TxBytes: 22_400_000_000},
		{Name: "phy0-ap0", Type: "wifi", Running: true, RxBytes: 320_000_000, TxBytes: 540_000_000},
		{Name: "wg0", Type: "wg", Running: true, RxBytes: 1_200_000_000, TxBytes: 980_000_000},
	}

	timeline := make([]domain.TimelinePoint, 0, timelinePoints)
	baseTS := (now / stepSec) * stepSec
	for i := timelinePoints - 1; i >= 0; i-- {
		ts := baseTS - int64(i)*stepSec
		w1 := 0.55 + 0.45*math.Sin(float64(i)*0.45)
		w2 := 0.60 + 0.40*math.Cos(float64(i)*0.33+1.1)
		timeline = append(timeline, domain.TimelinePoint{
			BucketTS:    ts,
			DirectBytes: int64(340_000_000 * w1),
			VpnBytes:    int64(610_000_000 * w2),
			DirectRate:  int64(38_000_000 * w1),
			VpnRate:     int64(64_000_000 * w2),
			ConnCount:   int64(22 + int(18*w2)),
		})
	}

	var selBucket *int64
	if q.BucketTS > 0 {
		b := q.BucketTS
		selBucket = &b
	}

	if len(pausedIPs) > 0 {
		filtered := conns[:0]
		for _, c := range conns {
			if !pausedIPs[c.SrcIP] {
				filtered = append(filtered, c)
			}
		}
		conns = filtered
	}

	return assembleTopology(
		now,
		q.Window,
		selBucket,
		true,
		"OpenWrt-Router",
		"192.168.1.1",
		interfaces,
		known,
		online,
		conns,
		ignoreVpnMatcher,
		ignoreLanMatcher,
		pausedIPs,
		speedLimits,
		pol,
		nodeMeta,
		timeline,
	)
}
