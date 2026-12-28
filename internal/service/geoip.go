package service

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"openwrt-parser-go/internal/domain"
	"openwrt-parser-go/internal/storage"
)

type knownPrefix struct {
	net     *net.IPNet
	asn     string
	service string
	org     string
	country string
}

var builtInPrefixes []knownPrefix

func init() {
	raw := []struct {
		cidr, asn, service, org, cc string
	}{
		// Telegram
		{"91.108.4.0/22", "AS62041", "Telegram", "Telegram Messenger", "NL"},
		{"91.108.8.0/22", "AS62041", "Telegram", "Telegram Messenger", "NL"},
		{"91.108.12.0/22", "AS62041", "Telegram", "Telegram Messenger", "NL"},
		{"91.108.16.0/22", "AS62041", "Telegram", "Telegram Messenger", "NL"},
		{"91.108.56.0/22", "AS62041", "Telegram", "Telegram Messenger", "NL"},
		{"149.154.160.0/20", "AS62041", "Telegram", "Telegram Messenger", "NL"},
		{"149.154.164.0/22", "AS62041", "Telegram", "Telegram Messenger", "NL"},
		{"149.154.168.0/22", "AS62041", "Telegram", "Telegram Messenger", "NL"},
		{"149.154.172.0/22", "AS62041", "Telegram", "Telegram Messenger", "US"},
		// Cloudflare / Discord
		{"1.1.1.0/24", "AS13335", "Cloudflare DNS", "Cloudflare", "US"},
		{"1.0.0.0/24", "AS13335", "Cloudflare DNS", "Cloudflare", "US"},
		{"104.16.0.0/12", "AS13335", "Cloudflare", "Cloudflare", "US"},
		{"162.158.0.0/15", "AS13335", "Cloudflare / Discord", "Cloudflare", "US"},
		{"172.64.0.0/13", "AS13335", "Cloudflare", "Cloudflare", "US"},
		// Google / YouTube
		{"8.8.8.0/24", "AS15169", "Google DNS", "Google", "US"},
		{"8.8.4.0/24", "AS15169", "Google DNS", "Google", "US"},
		{"142.250.0.0/15", "AS15169", "Google / YouTube", "Google", "US"},
		{"172.217.0.0/16", "AS15169", "Google / YouTube", "Google", "US"},
		{"216.58.192.0/19", "AS15169", "Google / YouTube", "Google", "US"},
		{"74.125.0.0/16", "AS15169", "Google", "Google", "US"},
		// Meta / Instagram / WhatsApp / Facebook
		{"157.240.0.0/16", "AS32934", "Meta / Instagram", "Meta Platforms", "IE"},
		{"31.13.24.0/21", "AS32934", "Meta / WhatsApp", "Meta Platforms", "IE"},
		{"31.13.64.0/18", "AS32934", "Meta", "Meta Platforms", "US"},
		{"185.60.216.0/22", "AS32934", "Meta / WhatsApp", "Meta Platforms", "IE"},
		// GitHub
		{"140.82.112.0/20", "AS36459", "GitHub", "GitHub Inc.", "US"},
		{"185.199.108.0/22", "AS54113", "GitHub / Fastly", "Fastly CDN", "US"},
		// Valve / Steam
		{"155.133.224.0/19", "AS32590", "Steam / Valve", "Valve Corp", "DE"},
		{"162.254.192.0/21", "AS32590", "Steam / Valve", "Valve Corp", "US"},
		// Yandex
		{"77.88.0.0/18", "AS13238", "Yandex", "Yandex LLC", "RU"},
		{"87.250.224.0/19", "AS13238", "Yandex", "Yandex LLC", "RU"},
		{"5.255.192.0/18", "AS13238", "Yandex", "Yandex LLC", "RU"},
		{"213.180.192.0/19", "AS13238", "Yandex", "Yandex LLC", "RU"},
		// VK
		{"87.240.128.0/18", "AS47541", "VK", "VK Company", "RU"},
		{"95.213.0.0/18", "AS47541", "VK", "VK Company", "RU"},
		// Sberbank
		{"194.54.14.0/23", "AS35297", "Sberbank", "Sberbank", "RU"},
		{"194.186.207.0/24", "AS35297", "Sberbank", "Sberbank", "RU"},
		// Apple
		{"17.0.0.0/8", "AS714", "Apple / iCloud", "Apple Inc.", "US"},
		// Blizzard / Akamai
		{"185.60.112.0/22", "AS57976", "Blizzard / Battle.net", "Blizzard", "NL"},
		{"23.192.0.0/11", "AS20940", "Akamai CDN", "Akamai", "DE"},
		// Hetzner / Hosting
		{"94.130.0.0/16", "AS24940", "Hetzner", "Hetzner Online", "DE"},
		{"45.84.220.0/22", "AS20473", "Hosting / Peer", "EU Hosting", "NL"},
	}

	builtInPrefixes = make([]knownPrefix, 0, len(raw))
	for _, r := range raw {
		if _, ipNet, err := net.ParseCIDR(r.cidr); err == nil {
			builtInPrefixes = append(builtInPrefixes, knownPrefix{
				net:     ipNet,
				asn:     r.asn,
				service: r.service,
				org:     r.org,
				country: r.cc,
			})
		}
	}
}

func LookupBuiltInGeo(ipStr string) (domain.IPGeoInfo, bool) {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return domain.IPGeoInfo{}, false
	}
	for _, p := range builtInPrefixes {
		if p.net.Contains(ip) {
			return domain.IPGeoInfo{
				IP:          ip.String(),
				ASN:         p.asn,
				OrgName:     p.org,
				CountryCode: p.country,
				ServiceName: p.service,
			}, true
		}
	}
	return domain.IPGeoInfo{}, false
}

func inferServiceFromOrg(asn, org string) string {
	o := strings.ToLower(org)
	switch {
	case asn == "AS62041" || asn == "AS62014" || strings.Contains(o, "telegram"):
		return "Telegram"
	case asn == "AS13335" || strings.Contains(o, "cloudflare"):
		return "Cloudflare"
	case asn == "AS15169" || strings.Contains(o, "google"):
		return "Google"
	case asn == "AS32934" || strings.Contains(o, "facebook") || strings.Contains(o, "meta"):
		return "Meta"
	case asn == "AS13238" || strings.Contains(o, "yandex"):
		return "Yandex"
	case asn == "AS47541" || strings.Contains(o, "vkontakte") || strings.Contains(o, "vk "):
		return "VK"
	case asn == "AS32590" || strings.Contains(o, "valve"):
		return "Steam / Valve"
	case asn == "AS714" || strings.Contains(o, "apple"):
		return "Apple"
	case asn == "AS16509" || asn == "AS14618" || strings.Contains(o, "amazon"):
		return "AWS"
	case asn == "AS8075" || strings.Contains(o, "microsoft"):
		return "Microsoft"
	case strings.Contains(o, "hetzner"):
		return "Hetzner"
	case strings.Contains(o, "ovh"):
		return "OVH"
	case strings.Contains(o, "digitalocean"):
		return "DigitalOcean"
	case strings.Contains(o, "akamai"):
		return "Akamai"
	case strings.Contains(o, "fastly"):
		return "Fastly"
	case strings.Contains(o, "sber"):
		return "Sberbank"
	case strings.Contains(o, "selectel"):
		return "Selectel"
	case strings.Contains(o, "oracle"):
		return "Oracle Cloud"
	case strings.Contains(o, "github"):
		return "GitHub"
	default:
		clean := strings.TrimSpace(org)
		if idx := strings.Index(clean, ","); idx > 0 {
			clean = strings.TrimSpace(clean[:idx])
		}
		if len(clean) > 22 {
			clean = clean[:22]
		}
		return clean
	}
}

// AsyncGeoResolver enriches public IPs with ASN, country code, and service/organization name
// using built-in fast prefix matching + non-blocking Team Cymru DNS TXT lookups cached in SQLite.
type AsyncGeoResolver struct {
	repo *storage.Sqlite

	mu       sync.RWMutex
	memCache map[string]domain.IPGeoInfo
	inFlight map[string]bool
	sem      chan struct{}
}

func NewAsyncGeoResolver(repo *storage.Sqlite) *AsyncGeoResolver {
	return &AsyncGeoResolver{
		repo:     repo,
		memCache: make(map[string]domain.IPGeoInfo),
		inFlight: make(map[string]bool),
		sem:      make(chan struct{}, 4),
	}
}

func (g *AsyncGeoResolver) Seed(entries map[string]domain.IPGeoInfo) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for ip, info := range entries {
		g.memCache[ip] = info
	}
}

func (g *AsyncGeoResolver) Lookup(ip string) (domain.IPGeoInfo, bool) {
	if bi, ok := LookupBuiltInGeo(ip); ok {
		return bi, true
	}
	g.mu.RLock()
	info, ok := g.memCache[ip]
	g.mu.RUnlock()
	if !ok || (info.ASN == "" && info.CountryCode == "" && info.ServiceName == "") {
		return domain.IPGeoInfo{}, false
	}
	return info, true
}

func (g *AsyncGeoResolver) Enqueue(ips []string) {
	now := time.Now().Unix()
	toLookup := make([]string, 0, len(ips))

	g.mu.Lock()
	for _, ip := range ips {
		if ip == "" || IsPrivateIP(ip) {
			continue
		}
		if _, ok := LookupBuiltInGeo(ip); ok {
			continue
		}
		if g.inFlight[ip] {
			continue
		}
		if e, ok := g.memCache[ip]; ok {
			ttl := int64(30 * 24 * 3600)
			if e.ASN == "" {
				ttl = 3600
			}
			if now-e.UpdatedAt < ttl {
				continue
			}
		}
		g.inFlight[ip] = true
		toLookup = append(toLookup, ip)
		if len(toLookup) >= 16 {
			break
		}
	}
	g.mu.Unlock()

	for _, ip := range toLookup {
		ip := ip
		go func() {
			g.sem <- struct{}{}
			defer func() {
				<-g.sem
				g.mu.Lock()
				delete(g.inFlight, ip)
				g.mu.Unlock()
			}()

			info := lookupTeamCymruDNS(ip)
			info.IP = ip
			info.UpdatedAt = time.Now().Unix()

			g.mu.Lock()
			g.memCache[ip] = info
			g.mu.Unlock()

			if g.repo != nil {
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				_ = g.repo.UpsertIPGeoCache(ctx, []domain.IPGeoInfo{info})
				cancel()
			}
		}()
	}
}

func lookupTeamCymruDNS(ipStr string) domain.IPGeoInfo {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return domain.IPGeoInfo{}
	}
	v4 := ip.To4()
	if v4 == nil {
		return domain.IPGeoInfo{}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 1800*time.Millisecond)
	defer cancel()

	rev := fmt.Sprintf("%d.%d.%d.%d.origin.asn.cymru.com", v4[3], v4[2], v4[1], v4[0])
	txts, err := net.DefaultResolver.LookupTXT(ctx, rev)
	if err != nil || len(txts) == 0 {
		return domain.IPGeoInfo{}
	}

	parts := strings.Split(txts[0], "|")
	if len(parts) < 3 {
		return domain.IPGeoInfo{}
	}
	asnNum := strings.Fields(strings.TrimSpace(parts[0]))
	if len(asnNum) == 0 {
		return domain.IPGeoInfo{}
	}
	asn := "AS" + asnNum[0]
	cc := strings.ToUpper(strings.TrimSpace(parts[2]))

	org := ""
	ctx2, cancel2 := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel2()
	if asnTxts, err2 := net.DefaultResolver.LookupTXT(ctx2, fmt.Sprintf("AS%s.asn.cymru.com", asnNum[0])); err2 == nil && len(asnTxts) > 0 {
		ap := strings.Split(asnTxts[0], "|")
		if len(ap) >= 5 {
			org = strings.TrimSpace(ap[4])
		}
	}

	return domain.IPGeoInfo{
		ASN:         asn,
		OrgName:     org,
		CountryCode: cc,
		ServiceName: inferServiceFromOrg(asn, org),
	}
}
