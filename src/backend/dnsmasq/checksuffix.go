package dnsmasq

import "path"

// checkSuffix is the domain suffix of the FakeIP/browser check names (probe.Suffix; a test
// keeps it equal to probe.Suffix without importing probe from production code). OpenWrt
// ships /usr/share/dnsmasq/rfc6761.conf with server=/invalid/, which makes dnsmasq answer
// NXDOMAIN for .invalid itself instead of passing it to the backend at address. A more
// specific server= for the suffix alone wins over server=/invalid/ in dnsmasq.
const checkSuffix = "fakeipchecker.prohod.invalid"

// checkSuffixFile is named prohod-*.conf so ownLines/removeLines take it out with the other
// files of the backend whenever the take-over ends.
const checkSuffixFile = "prohod-checkdns.conf"

// askCheckSuffix puts server=/fakeipchecker.prohod.invalid/<address> into the RAM folder of
// further configuration dnsmasq reads. It reports whether it wrote a new or changed file:
// the caller has dnsmasq apply when nothing of the UCI settings changed either. It never
// writes into a folder on flash and never fails the take-over when dnsmasq refuses the line.
func askCheckSuffix(system System) (written bool) {
	current, err := read(system)
	if err != nil {
		return false
	}
	name, err := system.Section()
	if err != nil {
		return false
	}
	folder, err := folderOf(system, current.section, name)
	if err != nil {
		return false
	}
	if inRAM, _ := path.Match("/tmp/"+linesFolders, folder); !inRAM {
		return false
	}
	content := "server=/" + checkSuffix + "/" + address + "\n"
	own := path.Join(folder, checkSuffixFile)
	if there, err := readAll(system, own); err == nil && there == content {
		return false
	}
	if err := system.Test(content); err != nil {
		system.Tell("warn", "dnsmasq does not take the check suffix server line: "+err.Error())
		return false
	}
	if err := system.WriteFile(own, content); err != nil {
		system.Tell("warn", "put the check suffix server line of dnsmasq in place: "+err.Error())
		return false
	}
	return true
}
