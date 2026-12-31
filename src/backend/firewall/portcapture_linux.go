package firewall

import (
	"net/netip"
	"sort"

	"github.com/prohod/prohod/src/backend/dataplane"
	"github.com/sagernet/nftables"
	"github.com/sagernet/nftables/binaryutil"
	"github.com/sagernet/nftables/expr"
	E "github.com/sagernet/sing/common/exceptions"
	"go4.org/netipx"
	"golang.org/x/sys/unix"
)

// portCaptureSpec is one nft rule of ports-only capture: one transport, one address family,
// the merged destination ports, optional source narrowing and the sources never marked.
type portCaptureSpec struct {
	Protocol       byte
	IPv6           bool
	Ports          []PortRange
	Sources        []netip.Prefix
	ExcludeSources []netip.Prefix
}

// portCaptureSpecs makes the rules of Intent.PortCaptures in a fixed order: captures in
// their order, IPv4 before IPv6, TCP before UDP. An empty capture or one with no ports for
// the family gives no rule.
func portCaptureSpecs(plan *Plan) []portCaptureSpec {
	var specs []portCaptureSpec
	for _, capture := range plan.PortCaptures {
		ports := mergeCapturePorts(capture.Ports)
		if len(ports) == 0 {
			continue
		}
		for _, v6 := range []bool{false, true} {
			if v6 && !plan.IPv6 {
				continue
			}
			sources := prefixesOfFamily(capture.Sources, v6)
			// a rule narrowed to only IPv6 devices marks no IPv4 packet (and the other way)
			if len(capture.Sources) > 0 && len(sources) == 0 {
				continue
			}
			for _, proto := range []byte{unix.IPPROTO_TCP, unix.IPPROTO_UDP} {
				specs = append(specs, portCaptureSpec{
					Protocol: proto, IPv6: v6, Ports: ports,
					Sources: sources, ExcludeSources: prefixesOfFamily(capture.ExcludeSources, v6),
				})
			}
		}
	}
	return specs
}

func mergeCapturePorts(in []dataplane.PortRange) []PortRange {
	ports := make([]PortRange, 0, len(in))
	for _, p := range in {
		if p.From >= 1 && p.From <= p.To {
			ports = append(ports, PortRange{From: p.From, To: p.To})
		}
	}
	if len(ports) == 0 {
		return nil
	}
	sort.Slice(ports, func(i, j int) bool {
		if ports[i].From != ports[j].From {
			return ports[i].From < ports[j].From
		}
		return ports[i].To < ports[j].To
	})
	merged := ports[:1]
	for _, next := range ports[1:] {
		last := &merged[len(merged)-1]
		if uint32(next.From) <= uint32(last.To)+1 {
			if next.To > last.To {
				last.To = next.To
			}
			continue
		}
		merged = append(merged, next)
	}
	return merged
}

func prefixesOfFamily(in []netip.Prefix, v6 bool) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range in {
		if p.IsValid() && p.Addr().Is6() == v6 {
			out = append(out, p.Masked())
		}
	}
	return out
}

// addPortCaptures adds the rules of ports-only sections to the mangle chain. Every rule is
// part of the one transaction of Apply: repeated updates never append a second copy.
func addPortCaptures(plan *Plan, conn *nftables.Conn, table *nftables.Table, mangle *nftables.Chain, nextID *uint32, add func(*nftables.Chain, ...[]expr.Any), idLocal, idLocal6 uint32, fromInterfaces, mark []expr.Any) error {
	for _, spec := range portCaptureSpecs(plan) {
		ports := make([]nftables.SetElement, 0, 2*len(spec.Ports))
		for _, item := range spec.Ports {
			ports = append(ports, nftables.SetElement{Key: binaryutil.BigEndian.PutUint16(item.From)})
			if item.To < 65535 {
				ports = append(ports, nftables.SetElement{Key: binaryutil.BigEndian.PutUint16(item.To + 1), IntervalEnd: true})
			}
		}
		*nextID = *nextID + 1
		portSet := &nftables.Set{Table: table, ID: *nextID, Name: "__set%d", Anonymous: true, Constant: true, Interval: true, KeyType: nftables.TypeInetService}
		if err := conn.AddSet(portSet, ports); err != nil {
			return E.Cause(err, "add the ports of a ports-only rule")
		}
		portMatch := []expr.Any{
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
			&expr.Lookup{SourceRegister: 1, SetName: portSet.Name, SetID: portSet.ID},
		}

		var parts [][]expr.Any
		if spec.IPv6 {
			parts = [][]expr.Any{fromInterfaces, ipv6()}
			if len(spec.Sources) > 0 {
				ranges6 := make([]netipx.IPRange, 0, len(spec.Sources))
				for _, prefix := range spec.Sources {
					ranges6 = append(ranges6, netipx.RangeOfPrefix(prefix))
				}
				_, match, err := addAnonymousAddrSet6(conn, table, nextID, Merge6(ranges6))
				if err != nil {
					return err
				}
				parts = append(parts, match)
			}
			parts = append(parts, protocol(spec.Protocol), portMatch,
				[]expr.Any{
					&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: offset6Destination, Len: 16},
					&expr.Lookup{SourceRegister: 1, SetName: SetLocal6, SetID: idLocal6, Invert: true},
				},
				notLocalDestination())
			for _, exclude := range spec.ExcludeSources {
				parts = append(parts, address6NotWithin(offset6Source, exclude))
			}
		} else {
			parts = [][]expr.Any{fromInterfaces, ipv4()}
			if len(spec.Sources) > 0 {
				_, match, err := addAnonymousAddrSet4(conn, table, nextID, Merge(RangesOf(spec.Sources)))
				if err != nil {
					return err
				}
				parts = append(parts, match)
			}
			parts = append(parts, protocol(spec.Protocol), portMatch,
				[]expr.Any{
					&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: offsetDestination, Len: 4},
					&expr.Lookup{SourceRegister: 1, SetName: SetLocal, SetID: idLocal, Invert: true},
				},
				notLocalDestination())
			for _, exclude := range spec.ExcludeSources {
				parts = append(parts, addressNotWithin(offsetSource, exclude))
			}
		}
		parts = append(parts, mark)
		add(mangle, parts...)
	}
	return nil
}

func addAnonymousAddrSet4(conn *nftables.Conn, table *nftables.Table, nextID *uint32, ranges []Range) (*nftables.Set, []expr.Any, error) {
	*nextID = *nextID + 1
	set := &nftables.Set{Table: table, ID: *nextID, Name: "__set%d", Anonymous: true, Constant: true, Interval: true, KeyType: nftables.TypeIPAddr}
	if err := conn.AddSet(set, intervals(ranges)); err != nil {
		return nil, nil, E.Cause(err, "add the source addresses of a ports-only rule")
	}
	return set, addressIn(offsetSource, set.Name, set.ID), nil
}

func addAnonymousAddrSet6(conn *nftables.Conn, table *nftables.Table, nextID *uint32, ranges []netipx.IPRange) (*nftables.Set, []expr.Any, error) {
	*nextID = *nextID + 1
	set := &nftables.Set{Table: table, ID: *nextID, Name: "__set%d", Anonymous: true, Constant: true, Interval: true, KeyType: nftables.TypeIP6Addr}
	if err := conn.AddSet(set, intervals6(ranges)); err != nil {
		return nil, nil, E.Cause(err, "add the IPv6 source addresses of a ports-only rule")
	}
	return set, address6In(offset6Source, set.Name, set.ID), nil
}

func address6NotWithin(offset uint32, prefix netip.Prefix) []expr.Any {
	prefix = prefix.Masked()
	if prefix.Bits() == 128 {
		return []expr.Any{
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: offset, Len: 16},
			&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: prefix.Addr().AsSlice()},
		}
	}
	mask := make([]byte, 16)
	for bit := 0; bit < prefix.Bits(); bit++ {
		mask[bit/8] |= 1 << (7 - uint(bit%8))
	}
	return []expr.Any{
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: offset, Len: 16},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 16, Mask: mask, Xor: make([]byte, 16)},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: prefix.Addr().AsSlice()},
	}
}
