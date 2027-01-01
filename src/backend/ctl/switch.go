package ctl

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"strconv"
	"time"
)

var (
	serviceSwitchScriptPath = "/usr/share/prohod/safe-switch.sh"
	serviceSwitchStatePath  = "/var/run/prohod/service-switch.json"
	serviceSwitchRun        = defaultServiceSwitchRun
)

type switchStatus struct {
	Active    bool   `json:"active"`
	Confirmed bool   `json:"confirmed"`
	LeftS     int64  `json:"left_s"`
	StartedAt int64  `json:"started_at"`
	ExpiresAt int64  `json:"expires_at"`
	Result    string `json:"result"`
	Message   string `json:"message,omitempty"`
}

func readSwitchStatus(path string, now int64) (switchStatus, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return switchStatus{Result: "idle"}, nil
		}
		return switchStatus{}, err
	}
	var state switchStatus
	if err := json.Unmarshal(raw, &state); err != nil {
		return switchStatus{}, err
	}
	if state.Active && state.ExpiresAt > now {
		state.LeftS = state.ExpiresAt - now
	} else {
		state.LeftS = 0
	}
	if state.Result == "" {
		state.Result = "idle"
	}
	return state, nil
}

func (c *Call) serviceSwitchStatus() (any, error) {
	return readSwitchStatus(serviceSwitchStatePath, time.Now().Unix())
}

func defaultServiceSwitchRun(ctx context.Context, args []string) ([]byte, []byte, int) {
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return stdout.Bytes(), stderr.Bytes(), exitErr.ExitCode()
		}
		return stdout.Bytes(), stderr.Bytes(), 1
	}
	return stdout.Bytes(), stderr.Bytes(), 0
}

// serviceSwitch runs the safe-switch script in its own process so the countdown timer
// survives both this program's exit and a restart of the backend itself.
func (c *Call) serviceSwitch() int {
	action := c.argument(0)
	switch action {
	case "start", "confirm", "cancel":
	default:
		return c.fail("usage: service_switch start [seconds] | service_switch confirm | service_switch cancel")
	}
	args := []string{serviceSwitchScriptPath, action}
	if action == "start" {
		seconds := c.argument(1)
		if seconds == "" {
			seconds = "60"
		}
		if n, err := strconv.Atoi(seconds); err != nil || n < 2 || n > 300 {
			return c.fail("seconds of the auto-return timer must be a number from 2 to 300")
		}
		args = append(args, seconds)
	}
	ctx := c.Context
	if ctx == nil {
		ctx = context.Background()
	}
	runCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	stdout, stderr, code := serviceSwitchRun(runCtx, args)
	cancel()
	if len(stdout) > 0 {
		_, _ = c.Output.Write(stdout)
	}
	if len(stderr) > 0 {
		_, _ = c.Errors.Write(stderr)
	}
	return code
}
