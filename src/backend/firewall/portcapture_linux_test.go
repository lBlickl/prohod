package firewall

import (
	"net/netip"
	"testing"

	"github.com/prohod/prohod/src/backend/dataplane"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestPortCaptureSpecs(t *testing.T) {
	t.Parallel()
	v4dev := netip.MustParsePrefix("192.168.1.10/32")
	v6dev := netip.MustParsePrefix("2001:db8::1/128")
	v4ex := netip.MustParsePrefix("192.168.1.99/32")
	v6ex := netip.MustParsePrefix("2001:db8::99/128")

	plan := &Plan{
		Intent: dataplane.Intent{
			IPv6: true,
			PortCaptures: []dataplane.PortCapture{
				{
					Ports:          []dataplane.PortRange{{From: 443, To: 443}, {From: 444, To: 445}, {From: 8000, To: 9000}, {From: 8500, To: 8600}, {From: 65535, To: 65535}, {From: 65535, To: 65535}},
					Sources:        []netip.Prefix{v4dev, v6dev},
					ExcludeSources: []netip.Prefix{v4ex, v6ex},
				},
				{
					// narrowed to an IPv6 device only: no IPv4 capture rules for it
					Ports:   []dataplane.PortRange{{From: 853, To: 853}},
					Sources: []netip.Prefix{v6dev},
				},
				{Ports: nil},
			},
		},
	}
	specs := portCaptureSpecs(plan)
	require.Len(t, specs, 6)

	require.Equal(t, byte(unix.IPPROTO_TCP), specs[0].Protocol)
	require.Equal(t, byte(unix.IPPROTO_UDP), specs[1].Protocol)
	require.False(t, specs[0].IPv6)
	require.Equal(t, []PortRange{{From: 443, To: 445}, {From: 8000, To: 9000}, {From: 65535, To: 65535}}, specs[0].Ports)
	require.Equal(t, []netip.Prefix{v4dev}, specs[0].Sources)
	require.Equal(t, []netip.Prefix{v4ex}, specs[0].ExcludeSources)

	require.True(t, specs[2].IPv6)
	require.Equal(t, []netip.Prefix{v6dev}, specs[2].Sources)
	require.Equal(t, []netip.Prefix{v6ex}, specs[2].ExcludeSources)

	// the IPv6-only narrowed capture gives specs 4 and 5 (both IPv6)
	require.True(t, specs[4].IPv6)
	require.True(t, specs[5].IPv6)
	require.Equal(t, []PortRange{{From: 853, To: 853}}, specs[4].Ports)

	// IPv6 off: no IPv6 specs at all
	plan.IPv6 = false
	for _, spec := range portCaptureSpecs(plan) {
		require.False(t, spec.IPv6)
	}
	require.Empty(t, portCaptureSpecs(&Plan{}))
}

func TestPortCaptureStructureChangesRebuildAtomically(t *testing.T) {
	t.Parallel()
	base := &Plan{Intent: dataplane.Intent{PortCaptures: []dataplane.PortCapture{{Ports: []dataplane.PortRange{{From: 443, To: 443}}}}}}
	same := &Plan{Intent: dataplane.Intent{PortCaptures: []dataplane.PortCapture{{Ports: []dataplane.PortRange{{From: 443, To: 443}}}}}}
	require.Equal(t, base.structure(), same.structure(), "equal captures take the set-only Update path")

	changedPorts := &Plan{Intent: dataplane.Intent{PortCaptures: []dataplane.PortCapture{{Ports: []dataplane.PortRange{{From: 444, To: 444}}}}}}
	require.NotEqual(t, base.structure(), changedPorts.structure(), "changed ports force a whole-table Apply, never appended rules")

	changedSources := &Plan{Intent: dataplane.Intent{PortCaptures: []dataplane.PortCapture{{
		Ports:   []dataplane.PortRange{{From: 443, To: 443}},
		Sources: []netip.Prefix{netip.MustParsePrefix("192.168.1.5/32")},
	}}}}
	require.NotEqual(t, base.structure(), changedSources.structure())

	changedExclude := &Plan{Intent: dataplane.Intent{PortCaptures: []dataplane.PortCapture{{
		Ports:          []dataplane.PortRange{{From: 443, To: 443}},
		ExcludeSources: []netip.Prefix{netip.MustParsePrefix("192.168.1.99/32")},
	}}}}
	require.NotEqual(t, base.structure(), changedExclude.structure())
}
