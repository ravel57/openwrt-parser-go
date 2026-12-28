package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strings"

	"openwrt-parser-go/internal/domain"
	"openwrt-parser-go/internal/openwrt"
)

const (
	settingKeySingBoxBaseConfig        = "singbox_base_config"
	settingKeySingBoxLastWrittenSHA256 = "singbox_last_written_sha256"
	singBoxLegacyBlockTag              = "mp-block"
)

type ParsedDestination struct {
	Destination string
	Kind        string // "domain" | "ip" | "cidr"
}

type SingBoxApplyResult struct {
	Applied    bool `json:"applied"`
	Configured bool `json:"configured"`
	Running    bool `json:"running"`
}

var domainLabelRe = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

// ParseBlockedDestinations splits comma/semicolon/newline-separated input and
// validates each destination as a domain, IP address, or CIDR subnet.
func ParseBlockedDestinations(raw string) ([]ParsedDestination, error) {
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == '\n' || r == '\r'
	})
	if len(fields) == 0 {
		return nil, errors.New("destination must not be empty")
	}

	seen := map[string]struct{}{}
	out := make([]ParsedDestination, 0, len(fields))
	for _, f := range fields {
		parsed, err := normalizeBlockedDestination(f)
		if err != nil {
			return nil, err
		}
		if _, exists := seen[parsed.Destination]; exists {
			continue
		}
		seen[parsed.Destination] = struct{}{}
		out = append(out, parsed)
	}
	if len(out) == 0 {
		return nil, errors.New("destination must not be empty")
	}
	return out, nil
}

func normalizeBlockedDestination(raw string) (ParsedDestination, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ParsedDestination{}, errors.New("destination must not be empty")
	}

	// Strip optional URL scheme and path if a user pastes a full URL.
	hasScheme := false
	lower := strings.ToLower(s)
	if idx := strings.Index(lower, "://"); idx > 0 {
		s = s[idx+3:]
		hasScheme = true
	}
	// Only strip /path for URLs (or non-IP host/path), never silently turn an
	// invalid IP/prefix like 10.0.0.0/99 into a bare IP.
	if slash := strings.IndexByte(s, '/'); slash > 0 {
		hostPart := s[:slash]
		if _, _, err := net.ParseCIDR(s); err != nil {
			if hasScheme || net.ParseIP(strings.Trim(hostPart, "[]")) == nil {
				s = hostPart
			}
		}
	}
	if idx := strings.IndexAny(s, "?#"); idx >= 0 {
		s = s[:idx]
	}

	// Strip bracketed IPv6 with port (e.g. [2001:db8::1]:443) or host:port.
	if strings.HasPrefix(s, "[") {
		if h, _, err := net.SplitHostPort(s); err == nil {
			s = h
		} else {
			s = strings.Trim(s, "[]")
		}
	} else if strings.Count(s, ":") == 1 && !strings.Contains(s, "/") {
		if h, _, err := net.SplitHostPort(s); err == nil {
			s = h
		}
	}

	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimPrefix(s, "*.")
	s = strings.TrimPrefix(s, ".")
	s = strings.TrimSuffix(s, ".")
	if s == "" {
		return ParsedDestination{}, fmt.Errorf("invalid destination %q", raw)
	}

	if strings.Contains(s, "/") {
		_, ipNet, err := net.ParseCIDR(s)
		if err != nil {
			return ParsedDestination{}, fmt.Errorf("invalid CIDR %q", raw)
		}
		return ParsedDestination{Destination: ipNet.String(), Kind: "cidr"}, nil
	}

	if ip := net.ParseIP(s); ip != nil {
		return ParsedDestination{Destination: ip.String(), Kind: "ip"}, nil
	}

	if len(s) > 253 || !strings.Contains(s, ".") {
		return ParsedDestination{}, fmt.Errorf("invalid domain or IP %q", raw)
	}
	for _, label := range strings.Split(s, ".") {
		if !domainLabelRe.MatchString(label) {
			return ParsedDestination{}, fmt.Errorf("invalid domain %q", raw)
		}
	}
	return ParsedDestination{Destination: s, Kind: "domain"}, nil
}

// PatchSingBoxConfigWithBlocks injects reject/block routing rules for all enabled
// blocked destinations into a sing-box JSON config.
//
// Rules are inserted right after leading sniff/resolve/DNS rules so that TUN
// SNI sniffing runs before domain_suffix matching while block rules take
// precedence over proxy/direct routing rules.
func PatchSingBoxConfigWithBlocks(baseJSON []byte, blocked []domain.SingBoxBlockedDestination, forceLegacyOutbound bool) ([]byte, error) {
	domainsSet := map[string]struct{}{}
	cidrsSet := map[string]struct{}{}

	for _, b := range blocked {
		if !b.Enabled {
			continue
		}
		switch b.Kind {
		case "domain":
			if d := strings.ToLower(strings.TrimSpace(b.Destination)); d != "" {
				domainsSet[d] = struct{}{}
			}
		case "ip":
			if ip := net.ParseIP(strings.TrimSpace(b.Destination)); ip != nil {
				if ip.To4() != nil {
					cidrsSet[ip.String()+"/32"] = struct{}{}
				} else {
					cidrsSet[ip.String()+"/128"] = struct{}{}
				}
			}
		case "cidr":
			if _, ipNet, err := net.ParseCIDR(strings.TrimSpace(b.Destination)); err == nil {
				cidrsSet[ipNet.String()] = struct{}{}
			}
		}
	}

	if len(domainsSet) == 0 && len(cidrsSet) == 0 {
		return baseJSON, nil
	}

	var root map[string]any
	if err := json.Unmarshal(baseJSON, &root); err != nil {
		return nil, fmt.Errorf("parse sing-box config: %w", err)
	}
	if root == nil {
		return nil, errors.New("sing-box config must be a JSON object")
	}

	domains := make([]string, 0, len(domainsSet))
	for d := range domainsSet {
		domains = append(domains, d)
	}
	sort.Strings(domains)

	cidrs := make([]string, 0, len(cidrsSet))
	for c := range cidrsSet {
		cidrs = append(cidrs, c)
	}
	sort.Strings(cidrs)

	route, _ := root["route"].(map[string]any)
	if route == nil {
		route = map[string]any{}
		root["route"] = route
	}
	existingRules, _ := route["rules"].([]any)

	// Decide between sing-box 1.11+ rule action ("action": "reject") and legacy
	// pre-1.11 block outbound ("outbound": "<block-tag>").
	hasActionRules := false
	for _, item := range existingRules {
		if rm, ok := item.(map[string]any); ok {
			if _, hasAct := rm["action"]; hasAct {
				hasActionRules = true
				break
			}
		}
	}

	outbounds, _ := root["outbounds"].([]any)
	existingBlockTag := ""
	for _, item := range outbounds {
		if om, ok := item.(map[string]any); ok {
			if t, _ := om["type"].(string); strings.EqualFold(t, "block") {
				if tag, _ := om["tag"].(string); tag != "" {
					existingBlockTag = tag
					break
				}
			}
		}
	}

	useLegacy := forceLegacyOutbound || (!hasActionRules && existingBlockTag != "")
	blockTag := existingBlockTag
	if useLegacy && blockTag == "" {
		blockTag = singBoxLegacyBlockTag
		outbounds = append(outbounds, map[string]any{
			"type": "block",
			"tag":  blockTag,
		})
		root["outbounds"] = outbounds
	}

	newRules := make([]any, 0, 2)
	if len(domains) > 0 {
		rule := map[string]any{"domain_suffix": domains}
		if useLegacy {
			rule["outbound"] = blockTag
		} else {
			rule["action"] = "reject"
		}
		newRules = append(newRules, rule)
	}
	if len(cidrs) > 0 {
		rule := map[string]any{"ip_cidr": cidrs}
		if useLegacy {
			rule["outbound"] = blockTag
		} else {
			rule["action"] = "reject"
		}
		newRules = append(newRules, rule)
	}

	insertIdx := 0
	for insertIdx < len(existingRules) {
		rm, ok := existingRules[insertIdx].(map[string]any)
		if !ok || !isLeadingUtilityRule(rm) {
			break
		}
		insertIdx++
	}

	merged := make([]any, 0, len(existingRules)+len(newRules))
	merged = append(merged, existingRules[:insertIdx]...)
	merged = append(merged, newRules...)
	merged = append(merged, existingRules[insertIdx:]...)
	route["rules"] = merged

	out, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode sing-box config: %w", err)
	}
	return append(out, '\n'), nil
}

func isLeadingUtilityRule(rule map[string]any) bool {
	if act, _ := rule["action"].(string); act != "" {
		switch strings.ToLower(act) {
		case "sniff", "resolve", "hijack-dns":
			return true
		}
	}
	if ob, _ := rule["outbound"].(string); strings.EqualFold(ob, "dns-out") {
		return true
	}
	if proto, ok := rule["protocol"]; ok {
		if s, ok := proto.(string); ok && strings.EqualFold(s, "dns") {
			return true
		}
		if arr, ok := proto.([]any); ok {
			for _, v := range arr {
				if s, ok := v.(string); ok && strings.EqualFold(s, "dns") {
					return true
				}
			}
		}
	}
	return false
}

func isUnknownActionFieldErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unknown field") && strings.Contains(msg, "action")
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func (s *SingBoxService) enabledBlocked(ctx context.Context) []domain.SingBoxBlockedDestination {
	if s.store == nil {
		return nil
	}
	items, err := s.store.ListSingBoxBlocked(ctx, "")
	if err != nil {
		return nil
	}
	out := make([]domain.SingBoxBlockedDestination, 0, len(items))
	for _, it := range items {
		if it.Enabled {
			out = append(out, it)
		}
	}
	return out
}

func (s *SingBoxService) saveBaseConfigCache(ctx context.Context, base, written []byte) {
	if s.store == nil {
		return
	}
	_ = s.store.SetSetting(ctx, settingKeySingBoxBaseConfig, string(base))
	_ = s.store.SetSetting(ctx, settingKeySingBoxLastWrittenSHA256, sha256Hex(written))
}

func (s *SingBoxService) clearBaseConfigCache(ctx context.Context) {
	if s.store == nil {
		return
	}
	_ = s.store.SetSetting(ctx, settingKeySingBoxBaseConfig, "")
	_ = s.store.SetSetting(ctx, settingKeySingBoxLastWrittenSHA256, "")
}

func (s *SingBoxService) ListBlocked(ctx context.Context, find string) ([]domain.SingBoxBlockedDestination, error) {
	if s.store == nil {
		return []domain.SingBoxBlockedDestination{}, nil
	}
	return s.store.ListSingBoxBlocked(ctx, strings.TrimSpace(find))
}

func (s *SingBoxService) AddBlocked(ctx context.Context, rawDestination string, enabled bool, comment string) ([]domain.SingBoxBlockedDestination, SingBoxApplyResult, error) {
	if s.store == nil {
		return nil, SingBoxApplyResult{}, errors.New("storage is not configured")
	}
	parsed, err := ParseBlockedDestinations(rawDestination)
	if err != nil {
		return nil, SingBoxApplyResult{}, err
	}
	comment = strings.TrimSpace(comment)

	s.blockMu.Lock()
	defer s.blockMu.Unlock()

	existing, err := s.store.ListSingBoxBlocked(ctx, "")
	if err != nil {
		return nil, SingBoxApplyResult{}, err
	}
	prevByDest := make(map[string]domain.SingBoxBlockedDestination, len(existing))
	for _, it := range existing {
		prevByDest[it.Destination] = it
	}

	added := make([]domain.SingBoxBlockedDestination, 0, len(parsed))
	touchedExisting := make(map[string]domain.SingBoxBlockedDestination)

	for _, p := range parsed {
		if !enabled {
			// When unblocking from the Network Map, disable exact match and any
			// broader domain suffix rule covering this destination instead of
			// inserting a new disabled orphan row.
			if prev, existed := prevByDest[p.Destination]; existed {
				it, err := s.store.UpsertSingBoxBlocked(ctx, p.Destination, p.Kind, false, comment)
				if err != nil {
					return nil, SingBoxApplyResult{}, err
				}
				touchedExisting[prev.Destination] = prev
				added = append(added, it)
			}
			if p.Kind == "domain" {
				for _, prev := range existing {
					if !prev.Enabled || prev.Kind != "domain" || prev.Destination == p.Destination {
						continue
					}
					if strings.HasSuffix(p.Destination, "."+prev.Destination) {
						it, err := s.store.UpsertSingBoxBlocked(ctx, prev.Destination, prev.Kind, false, prev.Comment)
						if err != nil {
							return nil, SingBoxApplyResult{}, err
						}
						touchedExisting[prev.Destination] = prev
						added = append(added, it)
					}
				}
			}
			continue
		}

		it, err := s.store.UpsertSingBoxBlocked(ctx, p.Destination, p.Kind, enabled, comment)
		if err != nil {
			return nil, SingBoxApplyResult{}, err
		}
		added = append(added, it)
	}

	applyRes, err := s.syncBlockedToRouterLocked(ctx)
	if err != nil {
		// Rollback DB state so router config and UI stay in sync.
		for _, prev := range touchedExisting {
			_, _ = s.store.UpsertSingBoxBlocked(ctx, prev.Destination, prev.Kind, prev.Enabled, prev.Comment)
		}
		if enabled {
			for _, p := range parsed {
				if prev, existed := prevByDest[p.Destination]; existed {
					_, _ = s.store.UpsertSingBoxBlocked(ctx, prev.Destination, prev.Kind, prev.Enabled, prev.Comment)
				} else {
					_ = s.store.DeleteSingBoxBlockedByDestination(ctx, p.Destination)
				}
			}
		}
		return nil, SingBoxApplyResult{}, err
	}

	if applyRes.Applied && enabled && s.openwrt != nil {
		dests := make([]string, 0, len(parsed))
		for _, p := range parsed {
			dests = append(dests, p.Destination)
		}
		s.openwrt.FlushConntrackDestinations(ctx, dests)
	}

	return added, applyRes, nil
}

func (s *SingBoxService) UpdateBlocked(ctx context.Context, id int64, enabled bool, comment *string) (domain.SingBoxBlockedDestination, SingBoxApplyResult, error) {
	if s.store == nil {
		return domain.SingBoxBlockedDestination{}, SingBoxApplyResult{}, errors.New("storage is not configured")
	}

	s.blockMu.Lock()
	defer s.blockMu.Unlock()

	prev, exists, err := s.store.GetSingBoxBlockedByID(ctx, id)
	if err != nil {
		return domain.SingBoxBlockedDestination{}, SingBoxApplyResult{}, err
	}
	if !exists {
		return domain.SingBoxBlockedDestination{}, SingBoxApplyResult{}, errors.New("blocked destination not found")
	}

	var trimmedComment *string
	if comment != nil {
		c := strings.TrimSpace(*comment)
		trimmedComment = &c
	}

	updated, err := s.store.UpdateSingBoxBlocked(ctx, id, enabled, trimmedComment)
	if err != nil {
		return domain.SingBoxBlockedDestination{}, SingBoxApplyResult{}, err
	}

	applyRes, err := s.syncBlockedToRouterLocked(ctx)
	if err != nil {
		prevComment := prev.Comment
		_, _ = s.store.UpdateSingBoxBlocked(ctx, id, prev.Enabled, &prevComment)
		return domain.SingBoxBlockedDestination{}, SingBoxApplyResult{}, err
	}

	if applyRes.Applied && enabled && s.openwrt != nil {
		s.openwrt.FlushConntrackDestinations(ctx, []string{updated.Destination})
	}

	return updated, applyRes, nil
}

func (s *SingBoxService) DeleteBlocked(ctx context.Context, id int64) (SingBoxApplyResult, error) {
	if s.store == nil {
		return SingBoxApplyResult{}, errors.New("storage is not configured")
	}

	s.blockMu.Lock()
	defer s.blockMu.Unlock()

	prev, exists, err := s.store.GetSingBoxBlockedByID(ctx, id)
	if err != nil {
		return SingBoxApplyResult{}, err
	}
	if !exists {
		return SingBoxApplyResult{}, nil
	}

	if err := s.store.DeleteSingBoxBlocked(ctx, id); err != nil {
		return SingBoxApplyResult{}, err
	}

	applyRes, err := s.syncBlockedToRouterLocked(ctx)
	if err != nil {
		_, _ = s.store.UpsertSingBoxBlocked(ctx, prev.Destination, prev.Kind, prev.Enabled, prev.Comment)
		return SingBoxApplyResult{}, err
	}

	return applyRes, nil
}

func (s *SingBoxService) syncBlockedToRouterLocked(ctx context.Context) (SingBoxApplyResult, error) {
	if s.openwrt == nil {
		return SingBoxApplyResult{}, nil
	}

	live, exists, err := s.openwrt.ReadSingBoxConfig(ctx)
	if err != nil {
		return SingBoxApplyResult{}, err
	}
	if !exists {
		return SingBoxApplyResult{Applied: false, Configured: false, Running: false}, nil
	}

	base := live
	if s.store != nil {
		savedBase, hasBase, _ := s.store.GetSetting(ctx, settingKeySingBoxBaseConfig)
		lastSHA, hasSHA, _ := s.store.GetSetting(ctx, settingKeySingBoxLastWrittenSHA256)
		if hasBase && savedBase != "" && hasSHA && lastSHA != "" && sha256Hex(live) == lastSHA {
			base = []byte(savedBase)
		}
	}

	enabled := s.enabledBlocked(ctx)
	status, err := s.applyBlocksToBaseLocked(ctx, base, enabled)
	if err != nil {
		return SingBoxApplyResult{}, err
	}
	return SingBoxApplyResult{
		Applied:    true,
		Configured: status.Configured,
		Running:    status.Running,
	}, nil
}

func (s *SingBoxService) applyBlocksToBaseLocked(ctx context.Context, base []byte, enabled []domain.SingBoxBlockedDestination) (openwrt.SingBoxStatus, error) {
	patched, err := PatchSingBoxConfigWithBlocks(base, enabled, false)
	if err != nil {
		return openwrt.SingBoxStatus{}, err
	}

	status, err := s.openwrt.ReloadSingBoxConfig(ctx, patched)
	if err != nil && isUnknownActionFieldErr(err) {
		patched, err = PatchSingBoxConfigWithBlocks(base, enabled, true)
		if err != nil {
			return openwrt.SingBoxStatus{}, err
		}
		status, err = s.openwrt.ReloadSingBoxConfig(ctx, patched)
	}
	if err != nil {
		return openwrt.SingBoxStatus{}, err
	}

	s.saveBaseConfigCache(ctx, base, patched)
	return status, nil
}
