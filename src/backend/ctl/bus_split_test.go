package ctl

import (
	"context"
	"testing"

	"github.com/prohod/prohod/src/backend/api"
	"github.com/prohod/prohod/src/backend/ubus"
	"github.com/stretchr/testify/require"
)

// A command of Class Write is refused by ubus run even when InProcess is true, and its
// Answer is never executed. run_write answers it in process. Read-class InProcess commands
// belong on run, not run_write.
func TestBusRunRunWriteClassSplit(t *testing.T) {
	readRan, writeRan := false, false
	table := []Method{
		{Name: "fake_read", Class: Read, InProcess: true, Form: Compact,
			Answer: func(c *Call) (any, error) { readRan = true; return map[string]any{"ok": true}, nil }},
		{Name: "fake_write", Class: Write, InProcess: true, Form: Compact,
			Answer: func(c *Call) (any, error) { writeRan = true; return map[string]any{"ok": true}, nil }},
	}
	c := &Call{methods: table, env: Environment{}, Context: context.Background()}

	_, status := runCommand.Call(c, map[string]any{"command": "fake_write"})
	require.Equal(t, ubus.StatusNotSupported, status)
	require.False(t, writeRan, "run executed a write method")

	answer, status := runWriteCommand.Call(c, map[string]any{"command": "fake_write"})
	require.Equal(t, ubus.StatusOK, status)
	require.True(t, writeRan, "run_write did not run a write method")
	require.Equal(t, ExecResult{Code: 0, Stdout: "{\"ok\":true}\n"}, answer)

	_, status = runWriteCommand.Call(c, map[string]any{"command": "fake_read"})
	require.Equal(t, ubus.StatusNotSupported, status)
	require.False(t, readRan, "run_write ran a read method (reads belong on run)")

	answer, status = runCommand.Call(c, map[string]any{"command": "fake_read"})
	require.Equal(t, ubus.StatusOK, status)
	require.True(t, readRan)

	// Non-InProcess commands (service actions, settings) are NotSupported on both methods.
	table = append(table,
		Method{Name: "fake_program_write", Class: Write, InProcess: false, Form: Compact,
			Answer: func(c *Call) (any, error) { return map[string]any{}, nil }},
	)
	c.methods = table
	_, status = runCommand.Call(c, map[string]any{"command": "fake_program_write"})
	require.Equal(t, ubus.StatusNotSupported, status)
	_, status = runWriteCommand.Call(c, map[string]any{"command": "fake_program_write"})
	require.Equal(t, ubus.StatusNotSupported, status)

	// Every real command of Class Write in Methods is refused by run before anything runs.
	realCall := &Call{methods: Methods, env: Environment{}, Context: context.Background()}
	for _, method := range Methods {
		if method.Class == Write && method.command() {
			for _, name := range method.Names() {
				_, status := runCommand.Call(realCall, map[string]any{"command": name})
				require.Equal(t, ubus.StatusNotSupported, status, "run accepted write command %s", name)
			}
		}
	}
	// And run_write refuses read commands of the real table (rejected before running them).
	for _, name := range []string{"get_status", "rules", "show_config", "check_links", "subscription_status"} {
		_, status := runWriteCommand.Call(realCall, map[string]any{"command": name})
		require.Equal(t, ubus.StatusNotSupported, status, "run_write accepted read command %s", name)
	}
}

// run_write is a bus method of class Write, not a CLI command: it appears in BusObject on the
// prohod object and never in the CLI help commands.
func TestRunWriteMethodTableEntry(t *testing.T) {
	method := find(Methods, "run_write")
	// find only searches command methods; look up the table entry directly.
	require.Nil(t, method)
	found := false
	for _, m := range Methods {
		if m.Name == "run_write" {
			found = true
			require.Equal(t, Write, m.Class)
			require.False(t, m.InProcess)
			require.False(t, m.command())
			require.NotNil(t, m.Bus)
		}
	}
	require.True(t, found, "run_write is not in Methods")

	obj := BusObject(Environment{}, api.Direct{}, Methods)
	require.Equal(t, "prohod", obj.Name)
	require.Contains(t, obj.Methods, "run")
	require.Contains(t, obj.Methods, "run_write")
}
