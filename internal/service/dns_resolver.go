package service

import (
	"context"
	"net"
	"strings"
	"sync"
	"time"

	"openwrt-parser-go/internal/domain"
	"openwrt-parser-go/internal/storage"
)

// cleanPTRHostname normalizes a PTR record into a clean readable hostname (or "" if unusable).
func cleanPTRHostname(ptr string) string {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(ptr), "."))
	if h == "" || !strings.Contains(h, ".") || net.ParseIP(h) != nil {
		return ""
	}
	return h
}

// AsyncPTRResolver performs bounded non-blocking reverse-DNS lookups for unknown public IPs
// (for example, when devices use DoH/8.8.8.8 and bypass OpenWrt's dnsmasq) and persists
// the results in SQLite so subsequent topology snapshots display readable hostnames.
type AsyncPTRResolver struct {
	repo *storage.Sqlite

	mu       sync.RWMutex
	memCache map[string]domain.DNSCacheEntry
	inFlight map[string]bool
	sem      chan struct{}
}

func NewAsyncPTRResolver(repo *storage.Sqlite) *AsyncPTRResolver {
	return &AsyncPTRResolver{
		repo:     repo,
		memCache: make(map[string]domain.DNSCacheEntry),
		inFlight: make(map[string]bool),
		sem:      make(chan struct{}, 6),
	}
}

func (r *AsyncPTRResolver) Seed(entries map[string]domain.DNSCacheEntry) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for ip, e := range entries {
		if existing, ok := r.memCache[ip]; ok {
			if existing.Source == "openwrt_dns" && e.Source != "openwrt_dns" {
				continue
			}
		}
		r.memCache[ip] = e
	}
}

func (r *AsyncPTRResolver) LookupCached(ip string) (string, bool) {
	r.mu.RLock()
	e, ok := r.memCache[ip]
	r.mu.RUnlock()
	if !ok {
		return "", false
	}
	return e.DNS, e.DNS != ""
}

// Enqueue schedules background PTR lookups for public IPs not yet resolved.
func (r *AsyncPTRResolver) Enqueue(ips []string) {
	now := time.Now().Unix()
	toLookup := make([]string, 0, len(ips))

	r.mu.Lock()
	for _, ip := range ips {
		if ip == "" || IsPrivateIP(ip) {
			continue
		}
		if r.inFlight[ip] {
			continue
		}
		if e, ok := r.memCache[ip]; ok {
			if e.Source == "openwrt_dns" || e.Source == "address_list" {
				continue
			}
			ttl := int64(24 * 3600)
			if e.Source == "none" {
				ttl = 1800
			}
			if now-e.UpdatedAt < ttl {
				continue
			}
		}
		r.inFlight[ip] = true
		toLookup = append(toLookup, ip)
		if len(toLookup) >= 24 {
			break
		}
	}
	r.mu.Unlock()

	for _, ip := range toLookup {
		ip := ip
		go func() {
			r.sem <- struct{}{}
			defer func() {
				<-r.sem
				r.mu.Lock()
				delete(r.inFlight, ip)
				r.mu.Unlock()
			}()

			ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
			names, err := net.DefaultResolver.LookupAddr(ctx, ip)
			cancel()

			entry := domain.DNSCacheEntry{
				IP:        ip,
				DNS:       "",
				Source:    "none",
				UpdatedAt: time.Now().Unix(),
			}
			if err == nil && len(names) > 0 {
				if clean := cleanPTRHostname(names[0]); clean != "" {
					entry.DNS = clean
					entry.Source = "ptr"
				}
			}

			r.mu.Lock()
			if cur, ok := r.memCache[ip]; !ok || (cur.Source != "openwrt_dns" && cur.Source != "address_list") {
				r.memCache[ip] = entry
			}
			r.mu.Unlock()

			if r.repo != nil {
				wctx, wcancel := context.WithTimeout(context.Background(), 3*time.Second)
				_ = r.repo.UpsertDNSIPCache(wctx, []domain.DNSCacheEntry{entry})
				wcancel()
			}
		}()
	}
}
