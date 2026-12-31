package firewall

import (
	"sort"

	"github.com/prohod/prohod/src/backend/dataplane"
	"github.com/sagernet/nftables/binaryutil"
	"github.com/sagernet/nftables/expr"
	"golang.org/x/sys/unix"
)

const inputServersChain = "input_servers"

type serverInputMatch struct {
	Protocol  byte
	Port      uint16
	Interface string
}

// serverInputMatches flattens ServerPortGroups into unique, deterministically ordered
// (protocol, port, interface) matches. Interface "" matches packets from any interface.
func serverInputMatches(groups []dataplane.ServerPortGroup) []serverInputMatch {
	var result []serverInputMatch
	seen := make(map[serverInputMatch]bool)
	add := func(proto byte, port uint16, iface string) {
		if port == 0 || iface != "" && !validServerInterface(iface) {
			return
		}
		m := serverInputMatch{Protocol: proto, Port: port, Interface: iface}
		if !seen[m] {
			seen[m] = true
			result = append(result, m)
		}
	}
	for _, group := range groups {
		interfaces := group.Interfaces
		if len(interfaces) == 0 {
			interfaces = []string{""}
		}
		ports := append([]uint16(nil), group.TCPPorts...)
		sort.Slice(ports, func(i, j int) bool { return ports[i] < ports[j] })
		for _, port := range ports {
			for _, iface := range interfaces {
				add(unix.IPPROTO_TCP, port, iface)
			}
		}
		ports = append([]uint16(nil), group.UDPPorts...)
		sort.Slice(ports, func(i, j int) bool { return ports[i] < ports[j] })
		for _, port := range ports {
			for _, iface := range interfaces {
				add(unix.IPPROTO_UDP, port, iface)
			}
		}
	}
	sort.SliceStable(result, func(i, j int) bool {
		if result[i].Protocol != result[j].Protocol {
			return result[i].Protocol < result[j].Protocol
		}
		if result[i].Port != result[j].Port {
			return result[i].Port < result[j].Port
		}
		return result[i].Interface < result[j].Interface
	})
	return result
}

func validServerInterface(name string) bool {
	if len(name) < 1 || len(name) > 15 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '.' || c == ':' || c == '@' || c == '-') {
			return false
		}
	}
	return true
}

func serverInputRuleExprs(m serverInputMatch) []expr.Any {
	out := append(protocol(m.Protocol), destinationPort(m.Port)...)
	// Only packets addressed to an address of the router itself, not TPROXY'd transit traffic.
	out = append(out,
		&expr.Fib{Register: 1, FlagDADDR: true, ResultADDRTYPE: true},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(uint32(unix.RTN_LOCAL))},
	)
	if m.Interface != "" {
		out = append(out,
			&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: interfaceName(m.Interface, 0)},
		)
	}
	out = append(out, &expr.Counter{}, &expr.Verdict{Kind: expr.VerdictAccept})
	return out
}
