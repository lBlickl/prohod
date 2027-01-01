package prohod

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// readWriteMethodsFromTable parses ctl/methods.go (without compiling package ctl, which
// imports Linux-only packages) and returns the names (and Also aliases) of command methods
// of Class Write. The TS helper's WRITE_COMMANDS must name exactly these commands.
func readWriteMethodsFromTable(t *testing.T) []string {
	file, err := parser.ParseFile(token.NewFileSet(), "ctl/methods.go", nil, 0)
	require.NoError(t, err)
	var names []string
	ast.Inspect(file, func(n ast.Node) bool {
		vs, ok := n.(*ast.ValueSpec)
		if !ok {
			return true
		}
		for i, id := range vs.Names {
			if id.Name != "Methods" || i >= len(vs.Values) {
				continue
			}
			cl, ok := vs.Values[i].(*ast.CompositeLit)
			if !ok {
				continue
			}
			for _, elt := range cl.Elts {
				el, ok := elt.(*ast.CompositeLit)
				if !ok {
					continue
				}
				fields := map[string]ast.Expr{}
				for _, kv := range el.Elts {
					kvExpr, ok := kv.(*ast.KeyValueExpr)
					if !ok {
						continue
					}
					key, ok := kvExpr.Key.(*ast.Ident)
					if ok {
						fields[key.Name] = kvExpr.Value
					}
				}
				classId, _ := fields["Class"].(*ast.Ident)
				if classId == nil || classId.Name != "Write" {
					continue
				}
				if fields["Answer"] == nil && fields["Print"] == nil {
					continue // a bus-only method such as run_write is not a command
				}
				if lit, ok := fields["Name"].(*ast.BasicLit); ok {
					v, _ := strconv.Unquote(lit.Value)
					names = append(names, v)
				}
				if also, ok := fields["Also"].(*ast.CompositeLit); ok {
					for _, item := range also.Elts {
						if lit, ok := item.(*ast.BasicLit); ok {
							v, _ := strconv.Unquote(lit.Value)
							names = append(names, v)
						}
					}
				}
			}
		}
		return true
	})
	slices.Sort(names)
	return names
}

func TestFrontendWriteCommandsAndACLContract(t *testing.T) {
	aclRaw, err := os.ReadFile("../../luci-app-svoboda/root/usr/share/rpcd/acl.d/luci-app-svoboda.json")
	require.NoError(t, err, "package ACL must exist at luci-app-svoboda/root/usr/share/rpcd/acl.d/luci-app-svoboda.json relative to the repository root")
	var acl map[string]struct {
		Read struct {
			File map[string][]string `json:"file"`
			Ubus map[string][]string `json:"ubus"`
			Exec []string            `json:"exec"`
		} `json:"read"`
		Write struct {
			File map[string][]string `json:"file"`
			Ubus map[string][]string `json:"ubus"`
		} `json:"write"`
	}
	require.NoError(t, json.Unmarshal(aclRaw, &acl))
	group, ok := acl["luci-app-svoboda"]
	require.True(t, ok, "ACL group luci-app-svoboda missing")

	require.Empty(t, group.Read.File, "read ACL must not grant file.exec")
	require.Empty(t, group.Read.Exec, "read ACL must not grant exec")
	require.Contains(t, group.Read.Ubus["prohod"], "run")
	require.NotContains(t, group.Read.Ubus["prohod"], "run_write")
	require.Contains(t, group.Write.Ubus["prohod"], "run_write")
	require.NotContains(t, group.Read.Ubus["prohod"], "start")
	require.NotContains(t, group.Read.Ubus["prohod"], "reload")

	require.Equal(t, []string{"exec"}, group.Write.File["/usr/bin/svoboda"])
	require.Equal(t, []string{"exec"}, group.Write.File["/etc/init.d/svoboda"])
	require.Equal(t, []string{"write", "remove"}, group.Write.File["/tmp/svoboda-import.uci"])
	require.Len(t, group.Write.File, 3, "file ACL writes are limited to the svoboda exec paths and the one import temp file")

	// Menu entry and UCI config package name
	menuRaw, err := os.ReadFile("../../luci-app-svoboda/root/usr/share/luci/menu.d/luci-app-svoboda.json")
	require.NoError(t, err)
	require.Contains(t, string(menuRaw), `"admin/services/svoboda"`)
	require.Contains(t, string(menuRaw), `"title": "Svoboda"`)
	require.Contains(t, string(menuRaw), `"path": "svoboda/svoboda"`)
	require.Contains(t, string(menuRaw), `"luci-app-svoboda"`)

	// Frontend WRITE_COMMANDS matches the backend Write-class commands exactly.
	ts, err := os.ReadFile("../../fe-app-prohod/src/helpers/executeShellCommand.ts")
	require.NoError(t, err)
	m := regexp.MustCompile(`WRITE_COMMANDS[^=]*=\s*\[([\s\S]*?)\]`).FindSubmatch(ts)
	require.NotNil(t, m, "WRITE_COMMANDS array not found in executeShellCommand.ts")
	var feWrites []string
	for _, item := range regexp.MustCompile(`['"]([^'"]+)['"]`).FindAllStringSubmatch(string(m[1]), -1) {
		feWrites = append(feWrites, item[1])
	}
	slices.Sort(feWrites)
	feWrites = slices.Compact(feWrites)
	require.Equal(t, readWriteMethodsFromTable(t), feWrites, "frontend WRITE_COMMANDS differs from Write-class commands of ctl.Methods")

	require.Contains(t, string(ts), `object: 'prohod'`)
	require.Contains(t, string(ts), `method: 'run'`)
	require.Contains(t, string(ts), `method: 'run_write'`)
	require.Contains(t, string(ts), `'/usr/bin/svoboda'`)
	require.False(t, strings.Contains(string(ts), `object: 'podkop'`))
}
