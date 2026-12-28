package service

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"openwrt-parser-go/internal/domain"
	imigrate "openwrt-parser-go/internal/migrate"
	"openwrt-parser-go/internal/openwrt"
	"openwrt-parser-go/internal/storage"
)

func TestParseBlockedDestinations(t *testing.T) {
	items, err := ParseBlockedDestinations("https://Ads.Example.com/path?x=1, *.tracker.net; 1.2.3.4\n185.60.216.5/22, [2001:db8::1]:443")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(items) != 5 {
		t.Fatalf("expected 5 items, got %d: %+v", len(items), items)
	}
	want := []ParsedDestination{
		{Destination: "ads.example.com", Kind: "domain"},
		{Destination: "tracker.net", Kind: "domain"},
		{Destination: "1.2.3.4", Kind: "ip"},
		{Destination: "185.60.216.0/22", Kind: "cidr"},
		{Destination: "2001:db8::1", Kind: "ip"},
	}
	for i := range want {
		if items[i] != want[i] {
			t.Fatalf("item[%d] = %+v, want %+v", i, items[i], want[i])
		}
	}

	if _, err := ParseBlockedDestinations("not a valid domain"); err == nil {
		t.Fatal("expected error for invalid destination")
	}
	if _, err := ParseBlockedDestinations("10.0.0.0/99"); err == nil {
		t.Fatal("expected error for invalid CIDR")
	}
}

func TestPatchSingBoxConfigModernAndLegacy(t *testing.T) {
	modernBase := []byte(`{
		"outbounds": [{"tag": "proxy", "type": "hysteria2"}, {"tag": "direct", "type": "direct"}],
		"route": {
			"rules": [
				{"action": "sniff"},
				{"protocol": "dns", "action": "hijack-dns"},
				{"ip_is_private": true, "outbound": "direct"}
			]
		}
	}`)
	blocked := []domain.SingBoxBlockedDestination{
		{Destination: "ads.example.com", Kind: "domain", Enabled: true},
		{Destination: "disabled.example.com", Kind: "domain", Enabled: false},
		{Destination: "1.2.3.4", Kind: "ip", Enabled: true},
		{Destination: "185.60.216.0/22", Kind: "cidr", Enabled: true},
	}

	patched, err := PatchSingBoxConfigWithBlocks(modernBase, blocked, false)
	if err != nil {
		t.Fatal(err)
	}
	var root map[string]any
	if err := json.Unmarshal(patched, &root); err != nil {
		t.Fatal(err)
	}
	rules := root["route"].(map[string]any)["rules"].([]any)
	// Order: sniff, hijack-dns, domain reject, ip_cidr reject, ip_is_private
	if len(rules) != 5 {
		t.Fatalf("expected 5 rules, got %d: %s", len(rules), patched)
	}
	r2 := rules[2].(map[string]any)
	if r2["action"] != "reject" {
		t.Fatalf("expected action=reject on domain rule: %+v", r2)
	}
	doms := r2["domain_suffix"].([]any)
	if len(doms) != 1 || doms[0] != "ads.example.com" {
		t.Fatalf("unexpected domain_suffix: %+v", doms)
	}
	r3 := rules[3].(map[string]any)
	if r3["action"] != "reject" {
		t.Fatalf("expected action=reject on ip rule: %+v", r3)
	}
	cidrs := r3["ip_cidr"].([]any)
	if len(cidrs) != 2 || cidrs[0] != "1.2.3.4/32" || cidrs[1] != "185.60.216.0/22" {
		t.Fatalf("unexpected ip_cidr: %+v", cidrs)
	}

	// Legacy config with existing block outbound
	legacyBase := []byte(`{
		"outbounds": [{"tag": "proxy", "type": "naive"}, {"tag": "blk", "type": "block"}],
		"route": {"rules": [{"protocol": "dns", "outbound": "dns-out"}, {"outbound": "proxy"}]}
	}`)
	patchedLegacy, err := PatchSingBoxConfigWithBlocks(legacyBase, blocked, false)
	if err != nil {
		t.Fatal(err)
	}
	var legRoot map[string]any
	if err := json.Unmarshal(patchedLegacy, &legRoot); err != nil {
		t.Fatal(err)
	}
	legRules := legRoot["route"].(map[string]any)["rules"].([]any)
	if legRules[1].(map[string]any)["outbound"] != "blk" {
		t.Fatalf("expected legacy rule to reuse block tag 'blk': %s", patchedLegacy)
	}

	// Forced legacy outbound fallback when no block outbound existed
	forcedLegacy, err := PatchSingBoxConfigWithBlocks(modernBase, blocked, true)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(forcedLegacy), `"mp-block"`) {
		t.Fatalf("expected mp-block outbound in forced legacy fallback: %s", forcedLegacy)
	}
}

type mockRouterConfigRunner struct {
	configOnDisk []byte
	rejectAction bool
	failReload   bool
	reloadCalls  int
	installCalls int
}

func (r *mockRouterConfigRunner) Run(_ context.Context, script string) (string, error) {
	if strings.Contains(script, "__OPENWRT_PARSER_MISSING__") {
		if len(r.configOnDisk) == 0 {
			return "__OPENWRT_PARSER_MISSING__\n", nil
		}
		return string(r.configOnDisk), nil
	}
	if strings.Contains(script, "pidof sing-box") {
		if len(r.configOnDisk) == 0 {
			return "configured=false\nsize=0\nrunning=false\n", nil
		}
		return "configured=true\nsize=128\nrunning=true\n", nil
	}
	return "", nil
}

func (r *mockRouterConfigRunner) RunInput(_ context.Context, script string, input []byte) (string, error) {
	if r.rejectAction && strings.Contains(string(input), `"action": "reject"`) {
		return "", errors.New(`decode config: unknown field "action"`)
	}
	if r.failReload {
		return "", errors.New("sing-box check failed")
	}
	if strings.Contains(script, "rule-rollback") {
		r.reloadCalls++
	} else {
		r.installCalls++
	}
	r.configOnDisk = append([]byte(nil), input...)
	return "", nil
}

func (r *mockRouterConfigRunner) Close() error { return nil }

func TestSingBoxBlockedLifecycleAndPersistenceAcrossInstall(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "sb.sqlite")
	if err := imigrate.Up(dbPath); err != nil {
		t.Fatal(err)
	}
	repo, err := storage.New(context.Background(), dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer repo.Close()

	runner := &mockRouterConfigRunner{}
	ow := openwrt.New(runner, time.Second, "/tmp/dhcp.leases", "/proc/net/nf_conntrack", 100, "/etc/sing-box/config.json", "", time.Minute)
	svc := NewSingBoxService(ow, repo)

	// 1. Add destination before any config exists -> saved in DB, applied=false
	added, res, err := svc.AddBlocked(context.Background(), "ads.example.com", true, "Ads")
	if err != nil {
		t.Fatal(err)
	}
	if len(added) != 1 || res.Applied {
		t.Fatalf("expected 1 saved item with applied=false: items=%+v res=%+v", added, res)
	}

	// 2. Install a new server config -> blocked destination is automatically injected!
	baseCfg := []byte(`{"outbounds":[{"tag":"proxy","type":"hysteria2"}],"route":{"rules":[{"action":"sniff"}]}}`)
	status, err := svc.Install(context.Background(), baseCfg)
	if err != nil || !status.Running {
		t.Fatalf("Install failed: err=%v status=%+v", err, status)
	}
	if !strings.Contains(string(runner.configOnDisk), `"ads.example.com"`) {
		t.Fatalf("expected ads.example.com to be injected on Install: %s", runner.configOnDisk)
	}

	// 3. Add an IP while config is installed -> reloaded immediately
	_, res, err = svc.AddBlocked(context.Background(), "1.2.3.4", true, "")
	if err != nil || !res.Applied || !res.Running {
		t.Fatalf("AddBlocked(IP) failed: err=%v res=%+v", err, res)
	}
	if !strings.Contains(string(runner.configOnDisk), `"1.2.3.4/32"`) || !strings.Contains(string(runner.configOnDisk), `"ads.example.com"`) {
		t.Fatalf("expected both blocked destinations in config: %s", runner.configOnDisk)
	}

	// 4. Disable ads.example.com -> removed from config.json, 1.2.3.4 stays
	_, res, err = svc.UpdateBlocked(context.Background(), added[0].ID, false, nil)
	if err != nil || !res.Applied {
		t.Fatalf("UpdateBlocked failed: err=%v res=%+v", err, res)
	}
	if strings.Contains(string(runner.configOnDisk), `"ads.example.com"`) || !strings.Contains(string(runner.configOnDisk), `"1.2.3.4/32"`) {
		t.Fatalf("unexpected config after disable: %s", runner.configOnDisk)
	}

	// 5. Failure during reload rolls back DB mutation
	runner.failReload = true
	if _, _, err := svc.AddBlocked(context.Background(), "bad.example.com", true, ""); err == nil {
		t.Fatal("expected error when router reload fails")
	}
	items, _ := svc.ListBlocked(context.Background(), "bad.example.com")
	if len(items) != 0 {
		t.Fatalf("expected failed rule to be rolled back from SQLite, got %+v", items)
	}
	runner.failReload = false

	// 6. Legacy fallback when sing-box rejects unknown field "action"
	runner.rejectAction = true
	_, res, err = svc.UpdateBlocked(context.Background(), added[0].ID, true, nil)
	if err != nil || !res.Applied {
		t.Fatalf("expected automatic legacy block outbound fallback, got err=%v", err)
	}
	if !strings.Contains(string(runner.configOnDisk), `"mp-block"`) {
		t.Fatalf("expected mp-block in fallback config: %s", runner.configOnDisk)
	}
}
