package domain

type Connection struct {
	SrcIP          string `json:"srcIP"`
	SrcPort        int    `json:"srcPort,omitempty"`
	DstIP          string `json:"dstIP"`
	DstPort        int    `json:"dstPort,omitempty"`
	DstDNS         string `json:"dstDNS"`
	RootDomain     string `json:"rootDomain,omitempty"`
	HostName       string `json:"hostName"`
	Protocol       string `json:"protocol,omitempty"`
	TCPState       string `json:"tcpState,omitempty"`
	OrigBytes      int64  `json:"origBytes,omitempty"`
	ReplBytes      int64  `json:"replBytes,omitempty"`
	OrigRate       int64  `json:"origRate,omitempty"`
	ReplRate       int64  `json:"replRate,omitempty"`
	OrigPackets    int64  `json:"origPackets,omitempty"`
	ReplPackets    int64  `json:"replPackets,omitempty"`
	ConnectionMark string `json:"connectionMark,omitempty"`
	RoutingMark    string `json:"routingMark,omitempty"`
	RouteType      string `json:"routeType,omitempty"`
	Timeout        string `json:"timeout,omitempty"`
	CreatedAt      string `json:"createdAt,omitempty"`
}

type NodeMeta struct {
	ID         string   `json:"id"`
	CustomName string   `json:"customName"`
	Icon       string   `json:"icon"`
	Zone       string   `json:"zone"`
	PosX       *float64 `json:"posX,omitempty"`
	PosY       *float64 `json:"posY,omitempty"`
	Pinned     bool     `json:"pinned"`
	UpdatedAt  string   `json:"updatedAt,omitempty"`
}

type KnownDevice struct {
	IP        string `json:"ip"`
	MAC       string `json:"mac"`
	HostName  string `json:"hostName"`
	Vendor    string `json:"vendor"`
	LinkType  string `json:"linkType"`
	Iface     string `json:"iface"`
	SignalDBm *int   `json:"signalDbm,omitempty"`
	LastSeen  int64  `json:"lastSeen"`
}

type TrafficBucket struct {
	BucketTS    int64  `json:"bucketTs"`
	SrcIP       string `json:"srcIP"`
	HostName    string `json:"hostName"`
	MAC         string `json:"mac"`
	DstIP       string `json:"dstIP"`
	DstDNS      string `json:"dstDNS"`
	RootDomain  string `json:"rootDomain"`
	RouteType   string `json:"routeType"`
	RoutingMark string `json:"routingMark"`
	Protocol    string `json:"protocol"`
	DstPort     int    `json:"dstPort"`
	OrigBytes   int64  `json:"origBytes"`
	ReplBytes   int64  `json:"replBytes"`
	OrigRate    int64  `json:"origRate"`
	ReplRate    int64  `json:"replRate"`
	ConnCount   int64  `json:"connCount"`
}

type PortStat struct {
	Protocol  string `json:"protocol"`
	Port      int    `json:"port"`
	Service   string `json:"service"`
	Bytes     int64  `json:"bytes"`
	ConnCount int64  `json:"connCount"`
}

type RouterInterface struct {
	Name    string `json:"name"`
	Type    string `json:"type"`
	Running bool   `json:"running"`
	RxBytes int64  `json:"rxBytes"`
	TxBytes int64  `json:"txBytes"`
	Comment string `json:"comment,omitempty"`
}

type RouterNode struct {
	ID         string            `json:"id"`
	Name       string            `json:"name"`
	Addr       string            `json:"addr"`
	PosX       *float64          `json:"posX,omitempty"`
	PosY       *float64          `json:"posY,omitempty"`
	Pinned     bool              `json:"pinned"`
	Interfaces []RouterInterface `json:"interfaces"`
}

type GatewayNode struct {
	ID           string   `json:"id"`
	Label        string   `json:"label"`
	Type         string   `json:"type"` // "direct" | "vpn"
	GatewayIP    string   `json:"gatewayIp,omitempty"`
	RuleComment  string   `json:"ruleComment,omitempty"`
	Marks        []string `json:"marks,omitempty"`
	HealthStatus string   `json:"healthStatus,omitempty"` // "up" | "degraded" | "down" | "unknown"
	LatencyMs    *float64 `json:"latencyMs,omitempty"`
	PacketLoss   int      `json:"packetLoss,omitempty"`
	TxBytes      int64    `json:"txBytes"`
	RxBytes      int64    `json:"rxBytes"`
	TotalBytes   int64    `json:"totalBytes"`
	TxRate       int64    `json:"txRate"`
	RxRate       int64    `json:"rxRate"`
	TotalRate    int64    `json:"totalRate"`
	ConnCount    int64    `json:"connCount"`
	PosX         *float64 `json:"posX,omitempty"`
	PosY         *float64 `json:"posY,omitempty"`
	Pinned       bool     `json:"pinned"`
}

type IngressNode struct {
	ID          string   `json:"id"`    // "in:lan" | "in:wifi" | "in:containers" | "in:other"
	Label       string   `json:"label"` // "LAN" | "Wi-Fi" | "Контейнеры" | "Прочее"
	Type        string   `json:"type"`  // "lan" | "wifi" | "containers" | "other"
	Interfaces  []string `json:"interfaces,omitempty"`
	DeviceCount int      `json:"deviceCount"`
	ActiveCount int      `json:"activeCount"`
	TxBytes     int64    `json:"txBytes"`
	RxBytes     int64    `json:"rxBytes"`
	TotalBytes  int64    `json:"totalBytes"`
	TxRate      int64    `json:"txRate"`
	RxRate      int64    `json:"rxRate"`
	TotalRate   int64    `json:"totalRate"`
	ConnCount   int64    `json:"connCount"`
	PosX        *float64 `json:"posX,omitempty"`
	PosY        *float64 `json:"posY,omitempty"`
	Pinned      bool     `json:"pinned"`
}

type DNSCacheEntry struct {
	IP        string
	DNS       string
	Source    string // "openwrt_dns" | "address_list" | "ptr" | "none"
	UpdatedAt int64
}

type TopologyDevice struct {
	ID               string       `json:"id"`
	IP               string       `json:"ip"`
	MAC              string       `json:"mac"`
	HostName         string       `json:"hostName"`
	CustomName       string       `json:"customName,omitempty"`
	Vendor           string       `json:"vendor,omitempty"`
	Icon             string       `json:"icon"`
	CustomIcon       string       `json:"customIcon,omitempty"`
	Zone             string       `json:"zone,omitempty"`
	IngressID        string       `json:"ingressId"` // "in:lan" | "in:wifi" | "in:containers" | "in:other"
	Online           bool         `json:"online"`
	Active           bool         `json:"active"`
	LastSeen         int64        `json:"lastSeen"`
	LinkType         string       `json:"linkType"` // "ethernet" | "wifi" | "container" | "unknown"
	Iface            string       `json:"iface,omitempty"`
	SignalDBm        *int         `json:"signalDbm,omitempty"`
	IsIgnoreLanToVpn bool         `json:"isIgnoreLanToVpn"`
	IsPaused         bool         `json:"isPaused"`
	SpeedLimitMbps   int          `json:"speedLimitMbps,omitempty"`
	TxBytes          int64        `json:"txBytes"`
	RxBytes          int64        `json:"rxBytes"`
	TotalBytes       int64        `json:"totalBytes"`
	TxRate           int64        `json:"txRate"`
	RxRate           int64        `json:"rxRate"`
	TotalRate        int64        `json:"totalRate"`
	ConnCount        int64        `json:"connCount"`
	RouteType        string       `json:"routeType"` // "vpn" | "direct" | "mixed" | "idle"
	PosX             *float64     `json:"posX,omitempty"`
	PosY             *float64     `json:"posY,omitempty"`
	Pinned           bool         `json:"pinned"`
	TopPorts         []PortStat   `json:"topPorts"`
	Connections      []Connection `json:"connections"`
}

type SubdomainStat struct {
	DNS         string   `json:"dns"`
	IPs         []string `json:"ips"`
	TotalBytes  int64    `json:"totalBytes"`
	TotalRate   int64    `json:"totalRate"`
	ConnCount   int64    `json:"connCount"`
	IsIgnoreVpn bool     `json:"isIgnoreVpn"`
	IsBlocked   bool     `json:"isBlocked,omitempty"`
	RouteType   string   `json:"routeType"`
}

type TopologyTarget struct {
	ID             string          `json:"id"`
	RootDomain     string          `json:"rootDomain"`
	DisplayName    string          `json:"displayName"`
	IsRawIP        bool            `json:"isRawIP"`
	ASN            string          `json:"asn,omitempty"`
	OrgName        string          `json:"orgName,omitempty"`
	CountryCode    string          `json:"countryCode,omitempty"`
	ServiceName    string          `json:"serviceName,omitempty"`
	IPs            []string        `json:"ips"`
	Subdomains     []string        `json:"subdomains"`
	SubdomainItems []SubdomainStat `json:"subdomainItems"`
	IsIgnoreVpn    bool            `json:"isIgnoreVpn"`
	IsBlocked      bool            `json:"isBlocked,omitempty"`
	RouteType      string          `json:"routeType"` // "vpn" | "direct" | "mixed"
	Marks          []string        `json:"marks,omitempty"`
	TxBytes        int64           `json:"txBytes"`
	RxBytes        int64           `json:"rxBytes"`
	TotalBytes     int64           `json:"totalBytes"`
	TxRate         int64           `json:"txRate"`
	RxRate         int64           `json:"rxRate"`
	TotalRate      int64           `json:"totalRate"`
	ConnCount      int64           `json:"connCount"`
	PosX           *float64        `json:"posX,omitempty"`
	PosY           *float64        `json:"posY,omitempty"`
	Pinned         bool            `json:"pinned"`
	TopPorts       []PortStat      `json:"topPorts"`
}

type TopologyLink struct {
	ID         string   `json:"id"`
	SourceID   string   `json:"sourceId"`  // dev:<ip>
	TargetID   string   `json:"targetId"`  // dom:<domain> or ip:<ip>
	GatewayID  string   `json:"gatewayId"` // gw:vpn | gw:direct
	RouteType  string   `json:"routeType"` // vpn | direct | mixed
	Marks      []string `json:"marks,omitempty"`
	TxBytes    int64    `json:"txBytes"`
	RxBytes    int64    `json:"rxBytes"`
	TotalBytes int64    `json:"totalBytes"`
	TxRate     int64    `json:"txRate"`
	RxRate     int64    `json:"rxRate"`
	TotalRate  int64    `json:"totalRate"`
	ConnCount  int64    `json:"connCount"`
	Protocols  []string `json:"protocols,omitempty"`
	Ports      []int    `json:"ports,omitempty"`
}

type TimelinePoint struct {
	BucketTS    int64 `json:"bucketTs"`
	DirectBytes int64 `json:"directBytes"`
	VpnBytes    int64 `json:"vpnBytes"`
	DirectRate  int64 `json:"directRate"`
	VpnRate     int64 `json:"vpnRate"`
	ConnCount   int64 `json:"connCount"`
}

type IPGeoInfo struct {
	IP          string `json:"ip"`
	ASN         string `json:"asn,omitempty"`
	OrgName     string `json:"orgName,omitempty"`
	CountryCode string `json:"countryCode,omitempty"`
	ServiceName string `json:"serviceName,omitempty"`
	UpdatedAt   int64  `json:"updatedAt,omitempty"`
}

type DeviceRatePoint struct {
	TS         int64 `json:"ts"`
	TxRate     int64 `json:"txRate"`
	RxRate     int64 `json:"rxRate"`
	TotalBytes int64 `json:"totalBytes"`
}

type DevicePresenceBucket struct {
	BucketTS int64 `json:"bucketTs"`
	Online   bool  `json:"online"`
	Active   bool  `json:"active"`
}

type DeviceHistoryResponse struct {
	IP           string                 `json:"ip"`
	RatePoints   []DeviceRatePoint      `json:"ratePoints"`
	Presence     []DevicePresenceBucket `json:"presence"`
	OnlineSecs24 int64                  `json:"onlineSecs24h"`
	ActiveSecs24 int64                  `json:"activeSecs24h"`
	FirstSeen24  int64                  `json:"firstSeen24h,omitempty"`
	LastSeen     int64                  `json:"lastSeen,omitempty"`
}

type PingResult struct {
	Target       string   `json:"target"`
	RoutingTable string   `json:"routingTable,omitempty"`
	Status       string   `json:"status"` // "up" | "degraded" | "down"
	AvgMs        *float64 `json:"avgMs,omitempty"`
	MinMs        *float64 `json:"minMs,omitempty"`
	MaxMs        *float64 `json:"maxMs,omitempty"`
	Sent         int      `json:"sent"`
	Received     int      `json:"received"`
	LossPct      int      `json:"lossPct"`
}

type TopologyResponse struct {
	Timestamp int64            `json:"timestamp"`
	Window    string           `json:"window"`
	BucketTS  *int64           `json:"bucketTs,omitempty"`
	IsMock    bool             `json:"isMock"`
	Router    RouterNode       `json:"router"`
	Ingresses []IngressNode    `json:"ingresses"`
	Gateways  []GatewayNode    `json:"gateways"`
	Devices   []TopologyDevice `json:"devices"`
	Targets   []TopologyTarget `json:"targets"`
	Links     []TopologyLink   `json:"links"`
	Timeline  []TimelinePoint  `json:"timeline"`
}

type DnsConnection struct {
	DstIP       string `json:"dstIP"`
	DstDNS      string `json:"dstDNS"`
	IsIgnoreVPN bool   `json:"isIgnoreVpn"`
}

type GroupedDnsConnection struct {
	DstDNS      string          `json:"dstDns"`
	Items       []DnsConnection `json:"items"`
	IsIgnoreVPN bool            `json:"isIgnoreVpn"`
}

type HostConnection struct {
	SrcIP       string       `json:"srcIP"`
	HostName    string       `json:"hostName"`
	Connections []Connection `json:"connections"`
}

type SingBoxBlockedDestination struct {
	ID          int64  `json:"id"`
	Destination string `json:"destination"`
	Kind        string `json:"kind"` // "domain" | "ip" | "cidr"
	Enabled     bool   `json:"enabled"`
	Comment     string `json:"comment,omitempty"`
	CreatedAt   string `json:"createdAt,omitempty"`
	UpdatedAt   string `json:"updatedAt,omitempty"`
}
