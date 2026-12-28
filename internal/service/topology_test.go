package service

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"openwrt-parser-go/internal/domain"
	imigrate "openwrt-parser-go/internal/migrate"
	"openwrt-parser-go/internal/openwrt"
	"openwrt-parser-go/internal/storage"
)

func TestExtractRootDomain(t *testing.T) {
	cases := map[string]string{
		"rr3---sn-4g5e6nzz.googlevideo.com": "googlevideo.com",
		"api.github.com":                    "github.com",
		"ya.ru":                             "ya.ru",
		"sub.domain.co.uk":                  "domain.co.uk",
		"a.b.spb.ru":                        "b.spb.ru",
		"142.250.74.78":                     "142.250.74.78",
	}
	for in, want := range cases {
		if got := ExtractRootDomain(in); got != want {
			t.Errorf("ExtractRootDomain(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestOpenWrtVPNPolicyDetectionAndEvaluation(t *testing.T) {
	raw := &openwrt.TopologyRawSnapshot{
		SingBoxRunning: true,
		Interfaces: []openwrt.InterfaceInfo{
			{Name: "wan", Type: "ether", Running: true},
			{Name: "tun0", Type: "tun", Running: true},
		},
		IPRuleMarks: []openwrt.IPRuleMark{
			{Mark: 0x10000, Mask: 0xff0000, Table: "pbr_wan"},
			{Mark: 0x20000, Mask: 0xff0000, Table: "pbr_singbox"},
		},
		TableDevices: map[string]string{
			"pbr_wan":     "eth1",
			"pbr_singbox": "tun0",
		},
	}

	pol := detectOpenWrtVPNPolicy(raw, TopologyConfig{
		IgnoreVPNListName:       "ignoreVpn",
		IgnoreLanToVpnListName:  "ignoreLanToVpn",
		IgnoreVPNInterface:      "wan",
		IgnoreLanToVpnInterface: "wan",
		DirectInterface:         "wan",
	})
	if !pol.detected || !pol.defaultViaVPN || pol.vpnInterface != "tun0" {
		t.Fatalf("unexpected policy: %+v", pol)
	}

	ignoreLan := NewAddressMatcher()
	ignoreLan.Add("192.168.1.40")
	ignoreVpn := NewAddressMatcher()
	ignoreVpn.Add("ya.ru")
	ignoreVpn.Add("77.88.55.242")

	// Normal LAN client -> public IP => VPN
	rt, mk := pol.evaluate("192.168.1.10", "142.250.74.78", "youtube.com", "youtube.com", 0, "", ignoreLan, ignoreVpn, false)
	if rt != "vpn" || mk != "tun0" {
		t.Fatalf("expected vpn/tun0, got %s/%s", rt, mk)
	}
	// Explicit fwmark for pbr_wan => direct
	rt, mk = pol.evaluate("192.168.1.10", "142.250.74.78", "youtube.com", "youtube.com", 0x10000, "0x10000", ignoreLan, ignoreVpn, false)
	if rt != "direct" || mk != "pbr_wan" {
		t.Fatalf("expected direct/pbr_wan for fwmark 0x10000, got %s/%s", rt, mk)
	}
	// Explicit fwmark for pbr_singbox => vpn
	rt, mk = pol.evaluate("192.168.1.40", "142.250.74.78", "youtube.com", "youtube.com", 0x20000, "0x20000", ignoreLan, ignoreVpn, false)
	if rt != "vpn" || mk != "pbr_singbox" {
		t.Fatalf("expected vpn/pbr_singbox for fwmark 0x20000, got %s/%s", rt, mk)
	}
	// Subdomain of ignoreVpn domain => direct
	rt, _ = pol.evaluate("192.168.1.10", "1.2.3.4", "music.ya.ru", "ya.ru", 0, "", ignoreLan, ignoreVpn, false)
	if rt != "direct" {
		t.Fatalf("expected direct for subdomain of ignoreVpn, got %s", rt)
	}
	// Device in ignoreLanToVpn => direct
	rt, _ = pol.evaluate("192.168.1.40", "142.250.74.78", "youtube.com", "youtube.com", 0, "", ignoreLan, ignoreVpn, false)
	if rt != "direct" {
		t.Fatalf("expected direct for ignoreLanToVpn device, got %s", rt)
	}

	// Inverted mode (APP_IGNORE_VPN_INTERFACE=singbox)
	invPol := detectOpenWrtVPNPolicy(raw, TopologyConfig{
		IgnoreVPNInterface: "singbox",
		DirectInterface:    "wan",
	})
	if invPol.defaultViaVPN {
		t.Fatalf("expected inverted policy (defaultViaVPN=false)")
	}
	rt, _ = invPol.evaluate("192.168.1.10", "142.250.74.78", "youtube.com", "youtube.com", 0, "", ignoreLan, ignoreVpn, false)
	if rt != "direct" {
		t.Fatalf("expected direct by default in inverted mode, got %s", rt)
	}
	rt, _ = invPol.evaluate("192.168.1.10", "77.88.55.242", "ya.ru", "ya.ru", 0, "", ignoreLan, ignoreVpn, false)
	if rt != "vpn" {
		t.Fatalf("expected vpn for listed domain in inverted mode, got %s", rt)
	}
}

func TestComputeConnRatesDelta(t *testing.T) {
	svc := NewTopologyService(nil, nil, TopologyConfig{})
	entries1 := []openwrt.ConntrackEntry{
		{Protocol: "tcp", SrcIP: "192.168.1.10", SrcPort: 50000, DstIP: "140.82.121.4", DstPort: 443, OrigBytes: 1000, ReplBytes: 5000},
	}
	entries2 := []openwrt.ConntrackEntry{
		{Protocol: "tcp", SrcIP: "192.168.1.10", SrcPort: 50000, DstIP: "140.82.121.4", DstPort: 443, OrigBytes: 2000, ReplBytes: 15000},
	}

	t0 := time.Now()
	or1, rr1 := svc.computeConnRates(t0, entries1)
	if or1[0] != 0 || rr1[0] != 0 {
		t.Fatalf("expected 0 rate on first sample, got %d/%d", or1[0], rr1[0])
	}
	or2, rr2 := svc.computeConnRates(t0.Add(2*time.Second), entries2)
	// orig: +1000 bytes / 2s * 8 = 4000 bps; repl: +10000 bytes / 2s * 8 = 40000 bps
	if or2[0] != 4000 || rr2[0] != 40000 {
		t.Fatalf("expected 4000/40000 bps, got %d/%d", or2[0], rr2[0])
	}
}

type staticScriptRunner struct{ out string }

func (r staticScriptRunner) Run(context.Context, string) (string, error) { return r.out, nil }
func (r staticScriptRunner) RunInput(context.Context, string, []byte) (string, error) {
	return r.out, nil
}
func (r staticScriptRunner) Close() error { return nil }

func TestLiveAndHistoricalTopologyWithSqlite(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.sqlite")
	if err := imigrate.Up(dbPath); err != nil {
		t.Fatalf("migrate.Up failed: %v", err)
	}

	repo, err := storage.New(context.Background(), dbPath)
	if err != nil {
		t.Fatalf("storage.New failed: %v", err)
	}
	defer repo.Close()

	// Verify DNS IP cache precedence
	if err := repo.UpsertDNSIPCache(context.Background(), []domain.DNSCacheEntry{
		{IP: "1.2.3.4", DNS: "openwrt.example.com", Source: "openwrt_dns", UpdatedAt: 100},
		{IP: "5.6.7.8", DNS: "ptr.example.net", Source: "ptr", UpdatedAt: 100},
	}); err != nil {
		t.Fatalf("UpsertDNSIPCache: %v", err)
	}
	if err := repo.UpsertDNSIPCache(context.Background(), []domain.DNSCacheEntry{
		{IP: "1.2.3.4", DNS: "noisy.ptr.net", Source: "ptr", UpdatedAt: 200},
	}); err != nil {
		t.Fatalf("UpsertDNSIPCache overwrite check: %v", err)
	}
	loaded, err := repo.LoadDNSIPCache(context.Background())
	if err != nil {
		t.Fatalf("LoadDNSIPCache: %v", err)
	}
	if loaded["1.2.3.4"].DNS != "openwrt.example.com" {
		t.Fatalf("openwrt_dns was overwritten by ptr: %+v", loaded["1.2.3.4"])
	}

	batched := strings.Join([]string{
		"===HOSTNAME===",
		"OpenWrt-Lab",
		"LAN_IP=192.168.1.1",
		"===INTERFACES===",
		"wan\tether\tup\t1\t5000\t1000",
		"tun0\ttun\tunknown\t1\t2000\t500",
		"phy1-ap0\twifi\tup\t1\t1000\t4000",
		"lan1\tether\tup\t1\t3000\t3000",
		"===DHCP===",
		"1700000000 a4:83:e7:11:22:33 192.168.1.10 MacBook-Pro *",
		"1700000000 04:d4:c4:44:55:66 192.168.1.15 Workstation-PC *",
		"===ARP===",
		"192.168.1.10 dev br-lan lladdr a4:83:e7:11:22:33 REACHABLE",
		"192.168.1.15 dev br-lan lladdr 04:d4:c4:44:55:66 REACHABLE",
		"===WIFI===",
		"IFACE phy1-ap0",
		"Station a4:83:e7:11:22:33 (on phy1-ap0)",
		"\tsignal: -50 dBm",
		"===FDB===",
		"04:d4:c4:44:55:66 dev lan1 master br-lan",
		"===CONNTRACK===",
		"ipv4 2 tcp 6 300 ESTABLISHED src=192.168.1.10 dst=140.82.121.4 sport=50000 dport=443 packets=10 bytes=1200 src=140.82.121.4 dst=1.2.3.4 sport=443 dport=50000 packets=20 bytes=9800 [ASSURED] mark=0 use=2",
		"ipv4 2 tcp 6 300 ESTABLISHED src=192.168.1.15 dst=77.88.55.242 sport=50001 dport=443 packets=5 bytes=600 src=77.88.55.242 dst=1.2.3.4 sport=443 dport=50001 packets=10 bytes=4000 [ASSURED] mark=0 use=2",
		"===DNS===",
		"daemon.info dnsmasq[1]: reply api.github.com is 140.82.121.4",
		"daemon.info dnsmasq[1]: reply ya.ru is 77.88.55.242",
		"===PBR===",
		"pbr.app_1=policy",
		"pbr.app_1.enabled='1'",
		"pbr.app_1.interface='wan'",
		"pbr.app_1.dest_addr='ya.ru'",
		"pbr.app_1.app_list='ignoreVpn'",
		"pbr.app_1.app_address='ya.ru'",
		"===IPRULE===",
		"===IPROUTE===",
		"===NFT_PBR===",
		"===PAUSED===",
		"===LIMITS===",
		`ip daddr 192.168.1.15 limit rate over 2500000 bytes/second drop comment "mp-limit:192.168.1.15:20"`,
		"===SINGBOX===",
		"running",
	}, "\n")

	ow := openwrt.New(staticScriptRunner{out: batched}, time.Second, "/tmp/dhcp.leases", "/proc/net/nf_conntrack", 100, "/etc/sing-box/config.json", "", time.Minute)
	svc := NewTopologyService(ow, repo, TopologyConfig{
		IgnoreVPNListName:       "ignoreVpn",
		IgnoreLanToVpnListName:  "ignoreLanToVpn",
		IgnoreVPNInterface:      "wan",
		IgnoreLanToVpnInterface: "wan",
		DirectInterface:         "wan",
	})

	px, py := 120.5, 240.0
	if err := svc.SaveNodeMeta(context.Background(), domain.NodeMeta{
		ID:         "dev:192.168.1.10",
		CustomName: "Мой MacBook",
		Icon:       "laptop",
		Zone:       "Кабинет",
		PosX:       &px,
		PosY:       &py,
		Pinned:     true,
	}); err != nil {
		t.Fatalf("SaveNodeMeta failed: %v", err)
	}

	if err := svc.RecordSnapshot(context.Background()); err != nil {
		t.Fatalf("RecordSnapshot failed: %v", err)
	}

	if _, err := repo.UpsertSingBoxBlocked(context.Background(), "github.com", "domain", true, ""); err != nil {
		t.Fatalf("UpsertSingBoxBlocked failed: %v", err)
	}

	live, err := svc.GetTopology(context.Background(), TopologyQuery{Window: "live"})
	if err != nil {
		t.Fatalf("GetTopology(live) failed: %v", err)
	}
	if live.Router.Name != "OpenWrt-Lab" || live.Router.Addr != "192.168.1.1" {
		t.Fatalf("unexpected router node: %+v", live.Router)
	}
	if len(live.Devices) != 2 || len(live.Targets) != 2 {
		t.Fatalf("expected 2 devices and 2 targets, got %d / %d", len(live.Devices), len(live.Targets))
	}
	for _, tgt := range live.Targets {
		if tgt.RootDomain == "github.com" {
			if !tgt.IsBlocked || len(tgt.SubdomainItems) == 0 || !tgt.SubdomainItems[0].IsBlocked {
				t.Fatalf("expected github.com target and subdomain to be marked isBlocked: %+v", tgt)
			}
		} else if tgt.IsBlocked {
			t.Fatalf("unexpected isBlocked on non-blocked target: %+v", tgt)
		}
	}

	for _, d := range live.Devices {
		switch d.IP {
		case "192.168.1.10":
			if d.IngressID != "in:wifi" || d.RouteType != "vpn" || d.CustomName != "Мой MacBook" || !d.Pinned {
				t.Fatalf("unexpected wifi device: %+v", d)
			}
		case "192.168.1.15":
			if d.IngressID != "in:lan" || d.Iface != "lan1" || d.RouteType != "direct" || d.SpeedLimitMbps != 20 {
				t.Fatalf("unexpected lan device: %+v", d)
			}
		}
	}

	hist, err := svc.GetTopology(context.Background(), TopologyQuery{Window: "1h"})
	if err != nil {
		t.Fatalf("GetTopology(1h) failed: %v", err)
	}
	if len(hist.Timeline) == 0 || len(hist.Targets) != 2 {
		t.Fatalf("expected recorded historical timeline and targets, got %d / %d", len(hist.Timeline), len(hist.Targets))
	}

	devHist, err := svc.GetDeviceHistory(context.Background(), "192.168.1.10", false)
	if err != nil || len(devHist.Presence) == 0 {
		t.Fatalf("expected presence history for 192.168.1.10: err=%v hist=%+v", err, devHist)
	}

	mockResp, err := svc.GetTopology(context.Background(), TopologyQuery{Window: "live", Mock: true})
	if err != nil || !mockResp.IsMock || len(mockResp.Devices) == 0 {
		t.Fatalf("expected valid mock topology: err=%v resp=%+v", err, mockResp)
	}
	if geo, ok := LookupBuiltInGeo("91.108.56.142"); !ok || geo.ServiceName != "Telegram" {
		t.Fatalf("LookupBuiltInGeo failed: %+v %v", geo, ok)
	}

	// Verify ResetDevice wipes all DB data for 192.168.1.10 while leaving 192.168.1.15 intact
	if err := repo.SaveAll(context.Background(), []domain.Connection{
		{SrcIP: "192.168.1.10", DstIP: "140.82.121.4", DstDNS: "api.github.com", HostName: "MacBook-Pro"},
		{SrcIP: "192.168.1.15", DstIP: "77.88.55.242", DstDNS: "ya.ru", HostName: "Workstation-PC"},
	}); err != nil {
		t.Fatalf("SaveAll failed: %v", err)
	}

	counts, err := svc.ResetDevice(context.Background(), "192.168.1.10", true)
	if err != nil {
		t.Fatalf("ResetDevice failed: %v", err)
	}
	if counts.Connections != 1 || counts.TrafficBuckets == 0 || counts.DevicePresence == 0 || counts.KnownDevices != 1 || counts.DeviceMeta != 1 {
		t.Fatalf("unexpected delete counts: %+v", counts)
	}
	metaAfter, _ := repo.ListNodeMeta(context.Background())
	if _, exists := metaAfter["dev:192.168.1.10"]; exists {
		t.Fatalf("expected device_meta for 192.168.1.10 to be deleted")
	}
	knownAfter, _ := repo.ListKnownDevices(context.Background())
	for _, kd := range knownAfter {
		if kd.IP == "192.168.1.10" {
			t.Fatalf("expected known_devices entry for 192.168.1.10 to be deleted")
		}
	}
	if len(knownAfter) != 1 || knownAfter[0].IP != "192.168.1.15" {
		t.Fatalf("expected 192.168.1.15 to remain intact, got %+v", knownAfter)
	}
}
