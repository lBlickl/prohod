package ctl

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/prohod/prohod/src/backend/api"
	"github.com/prohod/prohod/src/backend/diag"
	"github.com/prohod/prohod/src/backend/model"
	"github.com/prohod/prohod/src/backend/ubus"
	"github.com/stretchr/testify/require"
)

func TestServerLinksBusCommand(t *testing.T) {
	dir := t.TempDir()
	settingsFile := filepath.Join(dir, "prohod")
	require.NoError(t, os.WriteFile(settingsFile, []byte(`config settings 'settings'
	option config_version '2'

config server 'srv1'
	option enabled '1'
	option protocol 'trojan'
	option security 'none'
	option listen_port '8443'
	option public_address 'vpn.example.org'

config server_client 'cl1'
	option server 'srv1'
	option name 'alice'
	option password 'p%:@ss'
`), 0o600))

	env := Environment{Paths: diag.Paths{Settings: settingsFile}}
	object := BusObject(env, api.Direct{}, Methods)
	ctx := context.Background()

	answer, status := object.Methods["run"].Call(ctx, map[string]any{"command": "server_links"})
	require.Equal(t, ubus.StatusOK, status)
	execResult := answer.(ExecResult)
	require.Zero(t, execResult.Code, execResult.Stderr)

	var links []model.ServerLink
	require.NoError(t, json.Unmarshal([]byte(execResult.Stdout), &links))
	require.Len(t, links, 1)
	require.Equal(t, "srv1", links[0].ServerName)
	require.NotEmpty(t, links[0].URL)
	require.NotEmpty(t, links[0].OutboundJSON)

	// Address override argument works without saving settings.
	answer, status = object.Methods["run"].Call(ctx, map[string]any{"command": "server_links", "params": []any{"srv1", "2001:db8::9"}})
	require.Equal(t, ubus.StatusOK, status)
	execResult = answer.(ExecResult)
	require.Zero(t, execResult.Code)
	require.Contains(t, execResult.Stdout, "2001:db8::9")

	// A read-class method is not accepted by run_write, and has no standalone bus method needed.
	_, status = object.Methods["run_write"].Call(ctx, map[string]any{"command": "server_links"})
	require.Equal(t, ubus.StatusNotSupported, status)
}
