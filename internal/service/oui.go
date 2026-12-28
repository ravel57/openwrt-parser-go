package service

import (
	"net"
	"strconv"
	"strings"
)

var multiPartTLDs = map[string]bool{
	"co.uk": true, "org.uk": true, "ac.uk": true, "gov.uk": true,
	"com.au": true, "net.au": true, "org.au": true,
	"com.br": true, "net.br": true, "org.br": true,
	"co.jp": true, "ne.jp": true, "or.jp": true,
	"com.cn": true, "net.cn": true, "org.cn": true,
	"com.ua": true, "net.ua": true, "org.ua": true,
	"com.tr": true, "net.tr": true, "org.tr": true,
	"com.sg": true, "com.hk": true, "com.tw": true,
	"spb.ru": true, "msk.ru": true, "org.ru": true, "net.ru": true, "com.ru": true,
	"co.il": true, "co.in": true, "co.kr": true, "co.nz": true, "co.za": true,
	"com.mx": true, "com.ar": true, "com.pl": true, "com.es": true,
}

// ExtractRootDomain returns eTLD+1 for grouping subdomains (e.g. rr1.googlevideo.com -> googlevideo.com).
func ExtractRootDomain(host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	h = strings.TrimSuffix(h, ".")
	if h == "" {
		return ""
	}
	if net.ParseIP(h) != nil {
		return h
	}
	parts := strings.Split(h, ".")
	if len(parts) <= 2 {
		return h
	}
	lastTwo := parts[len(parts)-2] + "." + parts[len(parts)-1]
	if multiPartTLDs[lastTwo] && len(parts) >= 3 {
		return parts[len(parts)-3] + "." + lastTwo
	}
	return lastTwo
}

// IsPrivateIP returns true for RFC1918, CGNAT, loopback, link-local, or ULA addresses.
func IsPrivateIP(ipStr string) bool {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return false
	}
	if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		if v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127 {
			return true
		}
		if v4[0] == 255 && v4[1] == 255 && v4[2] == 255 && v4[3] == 255 {
			return true
		}
	}
	return false
}

// IsLANDeviceIP returns true for unicast private LAN addresses (RFC1918 / ULA), excluding multicast/broadcast/loopback.
func IsLANDeviceIP(ipStr string) bool {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return false
	}
	if ip.IsMulticast() || ip.IsLoopback() || ip.IsUnspecified() {
		return false
	}
	if v4 := ip.To4(); v4 != nil && v4[3] == 255 {
		return false
	}
	return ip.IsPrivate()
}

func SplitHostPort(s string) (string, int) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", 0
	}
	if strings.HasPrefix(s, "[") {
		if h, p, err := net.SplitHostPort(s); err == nil {
			pn, _ := strconv.Atoi(p)
			return h, pn
		}
		return strings.Trim(s, "[]"), 0
	}
	if strings.Count(s, ":") == 1 {
		i := strings.LastIndex(s, ":")
		if i > 0 {
			if pn, err := strconv.Atoi(s[i+1:]); err == nil {
				return s[:i], pn
			}
		}
	}
	return s, 0
}

func ParseSignalDBm(s string) *int {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	if idx := strings.IndexAny(s, "dD@ "); idx > 0 {
		s = s[:idx]
	}
	if v, err := strconv.Atoi(strings.TrimSpace(s)); err == nil {
		return &v
	}
	return nil
}

var portServices = map[int]string{
	20: "FTP-DATA", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
	53: "DNS", 67: "DHCP", 68: "DHCP", 80: "HTTP", 110: "POP3",
	123: "NTP", 143: "IMAP", 161: "SNMP", 443: "HTTPS", 445: "SMB",
	465: "SMTPS", 500: "IKE/IPsec", 587: "SMTP", 853: "DoT", 993: "IMAPS",
	995: "POP3S", 1194: "OpenVPN", 1701: "L2TP", 1883: "MQTT", 3306: "MySQL",
	3389: "RDP", 3478: "STUN", 4500: "IPsec-NAT", 5060: "SIP", 5222: "XMPP",
	5228: "Google Push", 5353: "mDNS", 5432: "PostgreSQL", 5900: "VNC",
	6379: "Redis", 6881: "BitTorrent", 8080: "HTTP-Alt", 8443: "HTTPS-Alt",
	8883: "MQTTS", 9000: "App", 27015: "Steam", 51820: "WireGuard",
}

func PortServiceName(proto string, port int) string {
	if port == 443 && strings.EqualFold(proto, "udp") {
		return "QUIC / HTTP3"
	}
	if name, ok := portServices[port]; ok {
		return name
	}
	if port > 0 {
		return strconv.Itoa(port)
	}
	return strings.ToUpper(proto)
}

var ouiVendors = map[string]string{
	// Apple
	"00:03:93": "Apple", "00:1C:B3": "Apple", "04:0C:CE": "Apple", "14:10:9F": "Apple",
	"28:CF:E9": "Apple", "3C:07:54": "Apple", "40:B3:95": "Apple", "60:F8:1D": "Apple",
	"70:56:81": "Apple", "7C:D1:C3": "Apple", "88:66:A5": "Apple", "90:8D:6C": "Apple",
	"A4:83:E7": "Apple", "AC:BC:32": "Apple", "BC:52:B7": "Apple", "C8:69:CD": "Apple",
	"D0:25:98": "Apple", "DC:A9:04": "Apple", "F0:18:98": "Apple", "F4:5C:89": "Apple",
	// Samsung
	"00:12:47": "Samsung", "00:1D:25": "Samsung", "14:49:E0": "Samsung", "24:4B:81": "Samsung",
	"38:AA:3C": "Samsung", "50:01:BB": "Samsung", "60:6B:BD": "Samsung", "78:47:1D": "Samsung",
	"8C:77:12": "Samsung", "A0:82:1F": "Samsung", "BC:14:85": "Samsung", "CC:07:AB": "Samsung",
	"D0:22:BE": "Samsung", "E4:7C:F9": "Samsung", "F4:42:8F": "Samsung",
	// Xiaomi
	"0C:1D:AF": "Xiaomi", "28:6C:07": "Xiaomi", "34:CE:00": "Xiaomi", "50:64:2B": "Xiaomi",
	"64:B4:73": "Xiaomi", "78:11:DC": "Xiaomi", "8C:BE:BE": "Xiaomi", "9C:99:A0": "Xiaomi",
	"AC:C1:EE": "Xiaomi", "C4:0B:CB": "Xiaomi", "D4:97:0B": "Xiaomi", "F8:A4:5F": "Xiaomi",
	// MikroTik / OpenWrt routers / GL.iNet
	"00:0C:42": "MikroTik", "08:55:31": "MikroTik", "18:FD:74": "MikroTik", "2C:C8:1B": "MikroTik",
	"48:8F:5A": "MikroTik", "4C:5E:0C": "MikroTik", "64:D1:54": "MikroTik", "6C:3B:6B": "MikroTik",
	"74:4D:28": "MikroTik", "B8:69:F4": "MikroTik", "C4:AD:34": "MikroTik", "CC:2D:E0": "MikroTik",
	"D4:01:C3": "MikroTik", "DC:2C:6E": "MikroTik", "E4:8D:8C": "MikroTik",
	"94:83:C4": "GL.iNet",
	// Intel / Realtek / Asus / Dell / HP / Lenovo
	"00:1B:21": "Intel", "3C:A9:F4": "Intel", "48:51:B7": "Intel", "68:05:CA": "Intel",
	"80:86:F2": "Intel", "A4:34:D9": "Intel", "B4:B6:86": "Intel", "D8:F2:CA": "Intel",
	"00:E0:4C": "Realtek", "52:54:00": "QEMU/KVM", "00:0C:29": "VMware", "00:50:56": "VMware",
	"08:00:27": "VirtualBox", "00:15:5D": "Hyper-V",
	"04:D4:C4": "ASUS", "10:BF:48": "ASUS", "2C:FD:A1": "ASUS", "AC:9E:17": "ASUS",
	"00:14:22": "Dell", "18:03:73": "Dell", "F8:B1:56": "Dell",
	"00:1A:4B": "HP", "3C:D9:2B": "HP", "94:57:A5": "HP",
	"28:D2:44": "Lenovo", "54:EE:75": "Lenovo", "98:FA:9B": "Lenovo",
	// Raspberry Pi / Synology / Espressif / IoT
	"B8:27:EB": "Raspberry Pi", "DC:A6:32": "Raspberry Pi", "E4:5F:01": "Raspberry Pi", "28:CD:C1": "Raspberry Pi",
	"00:11:32": "Synology", "90:09:D0": "Synology",
	"24:0A:C4": "Espressif", "30:AE:A4": "Espressif", "A4:CF:12": "Espressif", "CC:50:E3": "Espressif",
	"7C:9E:BD": "Espressif", "EC:FA:BC": "Espressif",
	// TV / Consoles / Google / Sony / LG
	"00:1E:75": "LG", "34:4D:F7": "LG", "58:A2:B5": "LG", "A8:23:FE": "LG",
	"00:1D:BA": "Sony", "28:0D:FC": "Sony", "70:9E:29": "Sony", "FC:0F:E6": "Sony",
	"00:17:AB": "Nintendo", "7C:BB:8A": "Nintendo", "98:B6:E9": "Nintendo",
	"3C:5A:B4": "Google", "54:60:09": "Google", "F4:F5:D8": "Google",
	"30:FD:38": "Google", "44:07:0B": "Google",
	// TP-Link / Ubiquiti / Keenetic / Huawei
	"14:CC:20": "TP-Link", "50:C7:BF": "TP-Link", "60:32:B1": "TP-Link", "B0:BE:76": "TP-Link",
	"04:18:D6": "Ubiquiti", "18:E8:29": "Ubiquiti", "74:83:C2": "Ubiquiti", "FC:EC:DA": "Ubiquiti",
	"00:E0:FC": "Huawei", "28:31:52": "Huawei", "48:46:FB": "Huawei", "70:8C:B6": "Huawei",
}

func NormalizeMAC(mac string) string {
	mac = strings.ToUpper(strings.TrimSpace(mac))
	mac = strings.ReplaceAll(mac, "-", ":")
	return mac
}

func LookupVendor(mac string) string {
	m := NormalizeMAC(mac)
	if len(m) < 8 {
		return ""
	}
	prefix := m[:8]
	if v, ok := ouiVendors[prefix]; ok {
		return v
	}
	if b, err := strconv.ParseUint(m[:2], 16, 8); err == nil {
		if (b & 0x02) != 0 {
			return "Private MAC"
		}
	}
	return ""
}

func InferDeviceIcon(hostName, vendor, linkType string) string {
	h := strings.ToLower(hostName)
	v := strings.ToLower(vendor)

	switch {
	case strings.Contains(h, "iphone") || strings.Contains(h, "android") ||
		strings.Contains(h, "galaxy") || strings.Contains(h, "pixel") ||
		strings.Contains(h, "redmi") || strings.Contains(h, "poco") ||
		strings.Contains(h, "phone") || strings.Contains(h, "mi-") ||
		strings.Contains(h, "oneplus") || strings.Contains(h, "ipad"):
		return "phone"
	case strings.Contains(h, "macbook") || strings.Contains(h, "laptop") ||
		strings.Contains(h, "notebook") || strings.Contains(h, "thinkpad") ||
		strings.Contains(h, "zenbook"):
		return "laptop"
	case strings.Contains(h, "tv") || strings.Contains(h, "appletv") ||
		strings.Contains(h, "chromecast") || strings.Contains(h, "webos") ||
		strings.Contains(h, "bravia") || strings.Contains(h, "shield") ||
		strings.Contains(h, "mibox") || v == "lg":
		return "tv"
	case strings.Contains(h, "ps5") || strings.Contains(h, "ps4") ||
		strings.Contains(h, "playstation") || strings.Contains(h, "xbox") ||
		strings.Contains(h, "switch") || strings.Contains(h, "steamdeck") ||
		v == "nintendo":
		return "console"
	case strings.Contains(h, "nas") || strings.Contains(h, "server") ||
		strings.Contains(h, "proxmox") || strings.Contains(h, "ubuntu") ||
		strings.Contains(h, "debian") || strings.Contains(h, "docker") ||
		strings.Contains(h, "raspberry") || strings.Contains(h, "pihole") ||
		strings.Contains(h, "homeassistant") || strings.Contains(h, "synology") ||
		v == "synology" || v == "raspberry pi" || v == "vmware" || v == "qemu/kvm":
		return "server"
	case strings.Contains(h, "esp") || strings.Contains(h, "tasmota") ||
		strings.Contains(h, "shelly") || strings.Contains(h, "zigbee") ||
		strings.Contains(h, "cam") || strings.Contains(h, "vacuum") ||
		strings.Contains(h, "roborock") || strings.Contains(h, "aqara") ||
		strings.Contains(h, "yeelight") || strings.Contains(h, "bulb") ||
		strings.Contains(h, "sensor") || strings.Contains(h, "yandex-station") ||
		strings.Contains(h, "homepod") || v == "espressif":
		return "iot"
	case strings.Contains(h, "ap") || strings.Contains(h, "router") ||
		strings.Contains(h, "openwrt") || strings.Contains(h, "mikrotik") ||
		strings.Contains(h, "cap") || strings.Contains(h, "mesh") ||
		v == "mikrotik" || v == "ubiquiti" || v == "gl.inet":
		return "wifi-ap"
	case strings.Contains(h, "pc") || strings.Contains(h, "desktop") ||
		strings.Contains(h, "workstation") || strings.Contains(h, "imac") ||
		strings.Contains(h, "win"):
		return "desktop"
	case linkType == "container":
		return "container"
	case v == "apple" || v == "samsung" || v == "xiaomi" || v == "huawei" || v == "private mac":
		if linkType == "wifi" {
			return "phone"
		}
		return "laptop"
	case linkType == "wifi":
		return "laptop"
	default:
		return "desktop"
	}
}

type AddressMatcher struct {
	ips     map[string]bool
	domains map[string]bool
	nets    []*net.IPNet
}

func NewAddressMatcher() *AddressMatcher {
	return &AddressMatcher{
		ips:     map[string]bool{},
		domains: map[string]bool{},
	}
}

func (m *AddressMatcher) Add(raw string) {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimPrefix(s, "*.")
	if s == "" {
		return
	}
	if strings.Contains(s, "/") {
		if _, ipNet, err := net.ParseCIDR(s); err == nil && ipNet != nil {
			m.nets = append(m.nets, ipNet)
			return
		}
	}
	if ip := net.ParseIP(s); ip != nil {
		m.ips[ip.String()] = true
		return
	}
	m.domains[s] = true
}

func (m *AddressMatcher) MatchesIP(ipStr string) bool {
	if m == nil {
		return false
	}
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return false
	}
	if m.ips[ip.String()] {
		return true
	}
	for _, n := range m.nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func (m *AddressMatcher) MatchesDomain(dns, rootDomain string) bool {
	if m == nil {
		return false
	}
	d := strings.ToLower(strings.TrimSpace(dns))
	if d != "" {
		if m.domains[d] {
			return true
		}
		// PBR policies on OpenWrt also match subdomains of a listed domain
		for dom := range m.domains {
			if strings.HasSuffix(d, "."+dom) {
				return true
			}
		}
	}
	rd := strings.ToLower(strings.TrimSpace(rootDomain))
	if rd != "" && m.domains[rd] {
		return true
	}
	return false
}

func (m *AddressMatcher) Matches(ipStr, dns, rootDomain string) bool {
	return m.MatchesIP(ipStr) || m.MatchesDomain(dns, rootDomain)
}

func ParseCIDROrIP(raw string) (*net.IPNet, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, false
	}
	neg := false
	if strings.HasPrefix(s, "!") {
		neg = true
		s = strings.TrimSpace(strings.TrimPrefix(s, "!"))
	}
	if !strings.Contains(s, "/") {
		if ip := net.ParseIP(s); ip != nil {
			if ip.To4() != nil {
				s += "/32"
			} else {
				s += "/128"
			}
		}
	}
	_, ipNet, err := net.ParseCIDR(s)
	if err != nil {
		return nil, false
	}
	return ipNet, neg
}
