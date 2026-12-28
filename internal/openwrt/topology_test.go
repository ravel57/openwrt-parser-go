package openwrt

import (
	"context"
	"strings"
	"testing"
)

func TestParseDNSLogTracksCNAMEChains(t *testing.T) {
	logText := strings.Join([]string{
		"Tue Dec 27 17:00:01 2026 daemon.info dnsmasq[1234]: query[A] www.youtube.com from 192.168.1.10",
		"Tue Dec 27 17:00:01 2026 daemon.info dnsmasq[1234]: reply www.youtube.com is <CNAME>",
		"Tue Dec 27 17:00:01 2026 daemon.info dnsmasq[1234]: reply youtube-ui.l.google.com is 142.250.74.78",
		"Tue Dec 27 17:00:01 2026 daemon.info dnsmasq[1234]: reply youtube-ui.l.google.com is 142.250.74.110",
		"Tue Dec 27 17:00:02 2026 daemon.info dnsmasq[1234]: reply ya.ru is 77.88.55.242",
	}, "\n")

	byIP, names := parseDNSLog(logText)
	if byIP["142.250.74.78"] != "www.youtube.com" {
		t.Fatalf("expected CNAME alias www.youtube.com, got %q", byIP["142.250.74.78"])
	}
	if byIP["142.250.74.110"] != "www.youtube.com" {
		t.Fatalf("expected second IP to keep CNAME alias www.youtube.com, got %q", byIP["142.250.74.110"])
	}
	if byIP["77.88.55.242"] != "ya.ru" {
		t.Fatalf("expected ya.ru, got %q", byIP["77.88.55.242"])
	}
	if _, ok := names["www.youtube.com"]; !ok {
		t.Fatalf("expected www.youtube.com in names")
	}
}

func TestParseConntrackDetailed(t *testing.T) {
	raw := strings.Join([]string{
		"ipv4     2 tcp      6 431999 ESTABLISHED src=192.168.1.10 dst=142.250.74.78 sport=54321 dport=443 packets=120 bytes=14500 src=142.250.74.78 dst=1.2.3.4 sport=443 dport=54321 packets=210 bytes=245000 [ASSURED] mark=0x10000 zone=0 use=2",
		"ipv4     2 udp      17 179 src=192.168.1.15 dst=1.1.1.1 sport=51234 dport=53 src=1.1.1.1 dst=1.2.3.4 sport=53 dport=51234 [UNREPLIED] mark=0 use=2",
		"ipv6     10 tcp     6 100 ESTABLISHED src=fe80::1 dst=fe80::2 sport=100 dport=443 src=fe80::2 dst=fe80::1 sport=443 dport=100 mark=0 use=2",
	}, "\n")

	entries := ParseConntrackDetailed(raw)
	if len(entries) != 2 {
		t.Fatalf("expected 2 IPv4 entries, got %d", len(entries))
	}
	e0 := entries[0]
	if e0.Protocol != "tcp" || e0.TCPState != "established" || e0.Timeout != "431999s" {
		t.Fatalf("unexpected metadata: %+v", e0)
	}
	if e0.SrcIP != "192.168.1.10" || e0.SrcPort != 54321 || e0.DstIP != "142.250.74.78" || e0.DstPort != 443 {
		t.Fatalf("unexpected tuple: %+v", e0)
	}
	if e0.OrigBytes != 14500 || e0.ReplBytes != 245000 || e0.OrigPackets != 120 || e0.ReplPackets != 210 {
		t.Fatalf("unexpected counters: %+v", e0)
	}
	if e0.Mark != 0x10000 || e0.MarkRaw != "0x10000" {
		t.Fatalf("unexpected mark: %+v", e0)
	}

	e1 := entries[1]
	if e1.Protocol != "udp" || e1.DstPort != 53 || e1.OrigBytes != 0 || e1.Mark != 0 {
		t.Fatalf("unexpected udp entry: %+v", e1)
	}
}

func TestParseL2TablesAndRules(t *testing.T) {
	ifaces := ParseInterfacesRaw("wan\tether\tup\t1\t1000\t2000\ntun0\ttun\tunknown\t1\t500\t600\nphy1-ap0\twifi\tup\t1\t300\t400\n")
	if len(ifaces) != 3 {
		t.Fatalf("expected 3 interfaces, got %d", len(ifaces))
	}
	if !ifaces[1].Running || ifaces[1].Name != "tun0" {
		t.Fatalf("expected tun0 running via carrier=1: %+v", ifaces[1])
	}

	arps := ParseARPNeighbors(strings.Join([]string{
		"192.168.1.10 dev br-lan lladdr a4:83:e7:11:22:33 REACHABLE",
		"192.168.1.99 dev br-lan FAILED",
	}, "\n"))
	if len(arps) != 1 || arps[0].MAC != "A4:83:E7:11:22:33" || !arps[0].Reachable {
		t.Fatalf("unexpected arp entries: %+v", arps)
	}

	procArp := ParseARPNeighbors("IP address HW type Flags HW address Mask Device\n192.168.1.15 0x1 0x2 04:d4:c4:44:55:66 * br-lan\n")
	if len(procArp) != 1 || procArp[0].IP != "192.168.1.15" || procArp[0].MAC != "04:D4:C4:44:55:66" {
		t.Fatalf("unexpected /proc/net/arp entries: %+v", procArp)
	}

	stations := ParseWiFiStations(strings.Join([]string{
		"IFACE phy1-ap0",
		"Station a4:83:e7:11:22:33 (on phy1-ap0)",
		"\tsignal:  \t-54 [-58, -56] dBm",
		"\tsignal avg:\t-55 dBm",
	}, "\n"))
	if len(stations) != 1 || stations[0].Iface != "phy1-ap0" || stations[0].SignalDBm == nil || *stations[0].SignalDBm != -54 {
		t.Fatalf("unexpected wifi stations: %+v", stations)
	}

	fdb := ParseBridgeFDB(strings.Join([]string{
		"04:d4:c4:44:55:66 dev lan1 master br-lan",
		"00:11:22:33:44:55 dev br-lan master br-lan permanent",
	}, "\n"))
	if fdb["04:D4:C4:44:55:66"] != "lan1" || len(fdb) != 1 {
		t.Fatalf("unexpected fdb: %+v", fdb)
	}

	rules := ParseIPRules("30000:\tfrom all fwmark 0x10000/0xff0000 lookup pbr_wan\n30001:\tfrom all fwmark 0x20000/0xff0000 lookup pbr_singbox\n")
	if len(rules) != 2 || rules[0].Table != "pbr_wan" || rules[1].Mark != 0x20000 || rules[1].Mask != 0xff0000 {
		t.Fatalf("unexpected ip rules: %+v", rules)
	}

	routes := ParseIPRoutesByTable("default via 10.0.0.1 dev eth1 table pbr_wan\ndefault dev tun0 table pbr_singbox\n")
	if routes["pbr_wan"] != "eth1" || routes["pbr_singbox"] != "tun0" {
		t.Fatalf("unexpected routes: %+v", routes)
	}

	nftSets := ParseNFTPBRSets(strings.Join([]string{
		"SET pbr_wan_4_dst_ip_user",
		"table inet fw4 {",
		"\tset pbr_wan_4_dst_ip_user {",
		"\t\ttype ipv4_addr",
		"\t\telements = { 77.88.55.242, 87.250.250.242 }",
		"\t}",
		"}",
	}, "\n"))
	if len(nftSets["pbr_wan_4_dst_ip_user"]) != 2 {
		t.Fatalf("unexpected nft sets: %+v", nftSets)
	}

	paused := ParsePausedFirewallRules(strings.Join([]string{
		"firewall.mp_pause_abc123=rule",
		"firewall.mp_pause_abc123.src_ip='192.168.1.30'",
		"firewall.mp_pause_abc123.enabled='1'",
		"firewall.mp_pause_def456=rule",
		"firewall.mp_pause_def456.src_ip='192.168.1.40'",
		"firewall.mp_pause_def456.enabled='0'",
	}, "\n"))
	if !paused["192.168.1.30"] || paused["192.168.1.40"] {
		t.Fatalf("unexpected paused IPs: %+v", paused)
	}

	limits := ParseNFTLimits(`ip daddr 192.168.1.15 limit rate over 2500 kbytes/second burst 500 kbytes drop comment "mp-limit:192.168.1.15:20"`)
	if limits["192.168.1.15"] != 20 {
		t.Fatalf("unexpected nft limits: %+v", limits)
	}

	nftScript, hasRules := BuildDeviceControlsNFTScript(map[string]bool{"192.168.1.30": true}, map[string]int{"192.168.1.15": 20})
	if !hasRules || !strings.Contains(nftScript, `comment "mp-pause:192.168.1.30"`) || !strings.Contains(nftScript, `limit rate over 2500 kbytes/second burst 500 kbytes drop comment "mp-limit:192.168.1.15:20"`) {
		t.Fatalf("unexpected nft script:\n%s", nftScript)
	}
	if p := ParseNFTPaused(nftScript); !p["192.168.1.30"] {
		t.Fatalf("ParseNFTPaused failed: %+v", p)
	}
	if l := ParseNFTLimits(nftScript); l["192.168.1.15"] != 20 {
		t.Fatalf("ParseNFTLimits on generated script failed: %+v", l)
	}
	emptyScript, hasEmpty := BuildDeviceControlsNFTScript(nil, nil)
	if hasEmpty || !strings.Contains(emptyScript, "delete table inet openwrt_parser_limits") {
		t.Fatalf("unexpected empty nft script: %q", emptyScript)
	}
}

func TestParsePingOutput(t *testing.T) {
	busyboxOut := strings.Join([]string{
		"PING 1.1.1.1 (1.1.1.1): 56 data bytes",
		"64 bytes from 1.1.1.1: seq=0 ttl=57 time=11.420 ms",
		"64 bytes from 1.1.1.1: seq=1 ttl=57 time=12.100 ms",
		"64 bytes from 1.1.1.1: seq=2 ttl=57 time=11.800 ms",
		"--- 1.1.1.1 ping statistics ---",
		"3 packets transmitted, 3 packets received, 0% packet loss",
		"round-trip min/avg/max = 11.420/11.773/12.100 ms",
	}, "\n")
	res := ParsePingOutput(busyboxOut, 3)
	if res.Status != "up" || res.LossPct != 0 || res.AvgMs == nil || *res.AvgMs != 11.8 {
		t.Fatalf("unexpected busybox ping result: %+v", res)
	}

	degradedOut := "3 packets transmitted, 2 received, 33% packet loss\nrtt min/avg/max/mdev = 39.1/40.5/41.9/1.0 ms\n"
	res2 := ParsePingOutput(degradedOut, 3)
	if res2.Status != "degraded" || res2.LossPct != 33 || res2.AvgMs == nil || *res2.AvgMs != 40.5 {
		t.Fatalf("unexpected degraded ping result: %+v", res2)
	}

	downOut := "3 packets transmitted, 0 packets received, 100% packet loss\n"
	res3 := ParsePingOutput(downOut, 3)
	if res3.Status != "down" || res3.LossPct != 100 {
		t.Fatalf("unexpected down ping result: %+v", res3)
	}
}

func TestCollectTopologySnapshotEndToEnd(t *testing.T) {
	batched := strings.Join([]string{
		sectionHostname,
		"OpenWrt-Home",
		"LAN_IP=192.168.1.1",
		sectionIfaces,
		"wan\tether\tup\t1\t5000\t1000",
		"tun0\ttun\tunknown\t1\t2000\t500",
		"phy1-ap0\twifi\tup\t1\t1000\t4000",
		sectionDHCP,
		"1700000000 a4:83:e7:11:22:33 192.168.1.10 MacBook-Pro *",
		sectionARP,
		"192.168.1.10 dev br-lan lladdr a4:83:e7:11:22:33 REACHABLE",
		sectionWiFi,
		"IFACE phy1-ap0",
		"Station a4:83:e7:11:22:33 (on phy1-ap0)",
		"\tsignal: -52 dBm",
		sectionFDB,
		sectionConntrack,
		"ipv4 2 tcp 6 300 ESTABLISHED src=192.168.1.10 dst=140.82.121.4 sport=50000 dport=443 packets=10 bytes=1200 src=140.82.121.4 dst=1.2.3.4 sport=443 dport=50000 packets=20 bytes=9800 [ASSURED] mark=0x20000 use=2",
		sectionDNS,
		"daemon.info dnsmasq[1]: reply api.github.com is 140.82.121.4",
		sectionPBR,
		"pbr.app_1=policy",
		"pbr.app_1.enabled='1'",
		"pbr.app_1.interface='wan'",
		"pbr.app_1.dest_addr='ya.ru'",
		"pbr.app_1.app_list='ignoreVpn'",
		"pbr.app_1.app_address='ya.ru'",
		sectionIPRule,
		"30001: from all fwmark 0x20000/0xff0000 lookup pbr_singbox",
		sectionIPRoute,
		"default dev tun0 table pbr_singbox",
		sectionNFTPBR,
		sectionPaused,
		sectionLimits,
		sectionSingBox,
		"running",
	}, "\n")

	client := newTestClient(scriptedRunner{output: batched})
	snap, err := client.CollectTopologySnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if snap.RouterName != "OpenWrt-Home" || snap.RouterLANIP != "192.168.1.1" || !snap.SingBoxRunning {
		t.Fatalf("unexpected header fields: %+v", snap)
	}
	if len(snap.Conntrack) != 1 || snap.DNSByIP["140.82.121.4"] != "api.github.com" {
		t.Fatalf("unexpected conntrack/dns: %+v %+v", snap.Conntrack, snap.DNSByIP)
	}
	if len(snap.WiFiStations) != 1 || len(snap.PBRPolicies) != 1 {
		t.Fatalf("unexpected wifi/pbr: %+v %+v", snap.WiFiStations, snap.PBRPolicies)
	}
}
