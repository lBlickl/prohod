package dataplane

import "net/netip"

// Intent is what the router needs around a configuration, made of the settings (plan.Build, its
// Result.Dataplane): the rules of the firewall, whether the resolver of the LAN asks the DNS
// inbound, where the Clash API is reached. The firewall's table is an intent with what its sets
// hold, from the rule sets (firewall.Plan); the values that do not depend on the settings are the
// constants of this package.
type Intent struct {
	// Interfaces are the interfaces the firewall takes traffic from: those the settings name,
	// br-lan when they name none.
	Interfaces []string
	// Others are the devices of the networks whose zone of fw4 forwards to the zone of an
	// uplink (plan.Facts.Forwarding): what one of them that is not in Interfaces sends to a
	// FakeIP address goes out directly through sing-box (OthersMark, F26). The traffic of the
	// other networks is left to fw4: an isolated network, one whose zone forwards only to a
	// VPN zone, the segment of an uplink.
	Others []string
	// ExcludeNTP leaves UDP port 123 alone.
	ExcludeNTP bool
	// Sources are the devices of the LAN routed whole (fully_routed_ips), IPv4: their traffic
	// goes to the proxy whatever its destination is, the local networks excepted. What the router
	// itself sends from one of their addresses goes too, unless the address is one of the
	// interface it goes out of (the router's ordinary traffic; firewall: mangle_output). In block (not
	// the whole LAN), a new connection from outside to a client's socket on one of them is
	// dropped.
	Sources []netip.Prefix
	// TakeDNS tells that the resolver of the LAN is pointed at the DNS inbound; off with
	// dont_touch_dhcp, and then a resolver the backend took is given back.
	TakeDNS bool
	// ClashAPI is where the Clash API of the configuration is reached from the router
	// (host:port: an API open on every address is asked on this host), and ClashSecret its key;
	// the commands of the user interface ask it.
	ClashAPI    string
	ClashSecret string
	// ClashAPIInterfaces are the devices that reach the Clash API, which listens on every
	// address while YACD is on: a chain of the input lets their connections to its port in, and
	// those of the router itself (lo), and drops the others. Those of yacd_interfaces, or
	// Interfaces; none with YACD off: no such chain, the API listens on this host only.
	ClashAPIInterfaces []string
	// BitTorrent is what becomes of the traffic of BitTorrent clients: the detector of the
	// firewall (firewall/bittorrent_linux.go).
	BitTorrent BitTorrent
	// OwnMarks are the routing marks of the interface sources (routing_mark): sing-box gives an
	// outbound with one that mark in place of OutboundMark (route.default_mark), so what the
	// router sends with one of them goes by, as what has OutboundMark does (a mark under its own
	// mask: pbr and mwan3 add their bits).
	OwnMarks []uint32
	// IPv6 tells that the IPv6 traffic to the subnets of the lists goes to their rules: the
	// settings ask for it (model.IPv6Podkop) and the router has IPv6 (plan.Facts.IPv6). The
	// firewall and the routing then have their IPv6 rules, and sing-box the inbound of IPv6;
	// without it the table has nothing of IPv6, and IPv6 goes past the proxy.
	IPv6 bool
	// PortCaptures are destination port sets of sections that have ports and no domain or
	// subnet lists: the firewall marks their TCP and UDP packets to those ports so they reach
	// sing-box (FakeIP and listed subnets already bring domain rules there). Local and
	// reserved destinations and ExcludeSources are never marked by them.
	PortCaptures []PortCapture
	// ServerPorts are the TCP and UDP destination ports of enabled VPN servers whose
	// open_firewall option is on. They are accepted by an include file of fw4's input
	// chain, never by editing /etc/config/firewall.
	ServerPorts []ServerPortGroup
}

// PortCapture is one ports-only section's firewall capture: its merged destination port
// ranges, the source devices of only_devices (nil: every device), and the source prefixes of
// routing_excluded_ips to leave out. IPv4 rules are always made; IPv6 rules while IPv6 is on.
type PortCapture struct {
	Ports          []PortRange
	Sources        []netip.Prefix
	ExcludeSources []netip.Prefix
}

// PortRange is an inclusive range of destination ports, both ends included.
type PortRange struct {
	From uint16
	To   uint16
}

// ServerPortGroup is one group's ports and the incoming interfaces to allow them on
// (none in Interfaces: every interface).
type ServerPortGroup struct {
	TCPPorts   []uint16
	UDPPorts   []uint16
	Interfaces []string
}

// BitTorrent is the mode of the BitTorrent detector of the firewall.
type BitTorrent struct {
	// Mode is "" (off), bypass, block or section (model.BitTorrent*, firewall.BitTorrent*).
	Mode string
	// LAN is the scope of the whole LAN, for block and section: every device of the interfaces,
	// not only what the backend takes.
	LAN bool
	// Fan is the allowance of the suspicion by the fan-out of a device's connection openings,
	// for the block and the section of the whole LAN; off when it is nothing.
	Fan Fan
	// RouterUsers are the users (their numbers) of the programs of the router itself whose
	// traffic the mode takes as BitTorrent's ("bittorrent_router_users"): a client on the router
	// sends from the output hook, which the detector does not look at (bt_router).
	RouterUsers []uint32
}
