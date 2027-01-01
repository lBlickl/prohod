package ctl

import (
	"context"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/prohod/prohod/src/backend/dataplane"
	"github.com/prohod/prohod/src/backend/probe"
	"github.com/prohod/prohod/src/backend/sockets"
)

type portConflict struct {
	Protocol string `json:"protocol"`
	Endpoint string `json:"endpoint"`
	Socket   string `json:"socket"`
	Program  string `json:"program"`
	PID      int    `json:"pid"`
	Holder   string `json:"holder"`
}

type portConflictsReport struct {
	Clear            bool           `json:"clear"`
	TachyonPresent   bool           `json:"tachyon_present"`
	TachyonAutostart bool           `json:"tachyon_autostart"`
	Ports            []portConflict `json:"ports"`
	Tables           []string       `json:"tables"`
}

type conflictEndpoint struct {
	protocol string
	ip       netip.Addr
	port     uint16
}

func prohodConflictEndpoints() []conflictEndpoint {
	dnsIP := netip.MustParseAddr(dataplane.DNSAddress)
	return []conflictEndpoint{
		{"udp", dnsIP, dataplane.DNSPort},
		{"tcp", dnsIP, dataplane.DNSPort},
		{"udp", netip.IPv4Unspecified(), dataplane.TProxyPort},
		{"tcp", netip.IPv4Unspecified(), dataplane.TProxyPort},
		{"tcp", netip.MustParseAddr(probe.DeadEndAddress), probe.DeadEndPort},
	}
}

func listenerBlocksEndpoint(l sockets.Listener, ep conflictEndpoint) bool {
	return l.Protocol == ep.protocol && l.Address.Port() == ep.port &&
		(l.Address.Addr().IsUnspecified() || l.Address.Addr() == ep.ip)
}

func conflictTableName(name string) bool {
	lower := strings.ToLower(name)
	return strings.Contains(lower, "tachyon") || strings.Contains(lower, "podkop") || strings.Contains(lower, "forkop")
}

func evaluatePortConflicts(listeners []sockets.Listener, nftLines []string, tachyonInit bool, tachyonAutostart bool, selfPID int) portConflictsReport {
	report := portConflictsReport{Ports: []portConflict{}, Tables: []string{}, TachyonPresent: tachyonInit || tachyonAutostart, TachyonAutostart: tachyonAutostart}
	seen := make(map[string]bool)
	for _, ep := range prohodConflictEndpoints() {
		target := netip.AddrPortFrom(ep.ip, ep.port)
		for _, l := range listeners {
			if l.PID == selfPID || l.Program == "svoboda" {
				continue
			}
			if !listenerBlocksEndpoint(l, ep) {
				continue
			}
			key := ep.protocol + "|" + target.String() + "|" + strconv.Itoa(l.PID) + "|" + l.Program + "|" + l.Address.String()
			if seen[key] {
				continue
			}
			seen[key] = true
			report.Ports = append(report.Ports, portConflict{
				Protocol: ep.protocol,
				Endpoint: target.String(),
				Socket:   l.Address.String(),
				Program:  l.Program,
				PID:      l.PID,
				Holder:   l.String(),
			})
			if strings.Contains(strings.ToLower(l.Program), "tachyon") {
				report.TachyonPresent = true
			}
		}
	}
	for _, line := range nftLines {
		fields := strings.Fields(line)
		// nft prints "table inet TachyonTable"
		if len(fields) != 3 || fields[0] != "table" || fields[1] != "inet" {
			continue
		}
		name := fields[2]
		if name == dataplane.FirewallTable || name == "fw4" || !conflictTableName(name) {
			continue
		}
		duplicate := false
		for _, have := range report.Tables {
			if have == name {
				duplicate = true
				break
			}
		}
		if !duplicate {
			report.Tables = append(report.Tables, name)
			if strings.Contains(strings.ToLower(name), "tachyon") {
				report.TachyonPresent = true
			}
		}
	}
	report.Clear = len(report.Ports) == 0 && len(report.Tables) == 0
	return report
}

var conflictsListeners = func() ([]sockets.Listener, error) { return sockets.List("/") }

func (c *Call) portConflicts() (any, error) {
	listeners, err := conflictsListeners()
	if err != nil {
		listeners = nil
	}
	ctx := c.Context
	if ctx == nil {
		ctx = context.Background()
	}
	nftCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	out, nftErr := exec.CommandContext(nftCtx, "nft", "list", "tables").CombinedOutput()
	cancel()
	var lines []string
	if nftErr == nil {
		lines = strings.Split(string(out), "\n")
	}
	_, tachyonErr := os.Stat("/etc/init.d/tachyon")
	_, tachyonCoreErr := os.Stat("/etc/init.d/tachyon-core")
	autostart := false
	if matches, globErr := filepath.Glob("/etc/rc.d/S*tachyon*"); globErr == nil && len(matches) > 0 {
		autostart = true
	}
	return evaluatePortConflicts(listeners, lines, tachyonErr == nil || tachyonCoreErr == nil, autostart, os.Getpid()), nil
}
