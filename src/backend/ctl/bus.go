package ctl

import (
	"bytes"
	"context"
	"fmt"

	"github.com/prohod/prohod/src/backend/api"
	"github.com/prohod/prohod/src/backend/ubus"
)

// ExecResult is the answer of "run", in the form of the answer of rpcd's file.exec, so that
// the page reads both alike.
type ExecResult struct {
	Code   int    `json:"code"`
	Stdout string `json:"stdout"`
	Stderr string `json:"stderr"`
}

// BusObject is the object "prohod" the running backend publishes on ubus: the methods of the table
// that are on the bus. What they ask of the backend they ask it itself (direct).
func BusObject(env Environment, direct api.Direct, methods []Method) ubus.Object {
	object := ubus.Object{Name: "prohod", Methods: make(map[string]ubus.Method)}
	for _, method := range methods {
		if method.Bus == nil {
			continue
		}
		object.Methods[method.Name] = ubus.Method{
			Arguments: method.Bus.Arguments,
			Call: func(ctx context.Context, arguments map[string]any) (any, int) {
				client := direct
				client.Context = ctx
				return method.Bus.Call(&Call{Name: method.Name, Context: ctx, methods: methods, env: env, client: client}, arguments)
			},
		}
	}
	return object
}

// runCommand is the method "run" of the bus: it answers only commands of Class Read that
// the running backend answers itself (Method.InProcess), in the form of file.exec. A write
// command is refused here even when InProcess is true: it belongs on run_write.
var runCommand = &BusMethod{
	Arguments: map[string]int{"command": ubus.TypeString, "params": ubus.TypeArray},
	Call: func(c *Call, arguments map[string]any) (any, int) {
		return callBusCommand(c, arguments, Read)
	},
}

// runWriteCommand is the method "run_write" of the bus: it answers commands of Class Write
// that the backend answers in process. Commands it does not answer itself (service actions,
// long checks) get StatusNotSupported so the page runs the program under write.file ACL.
var runWriteCommand = &BusMethod{
	Arguments: map[string]int{"command": ubus.TypeString, "params": ubus.TypeArray},
	Call: func(c *Call, arguments map[string]any) (any, int) {
		return callBusCommand(c, arguments, Write)
	},
}

func callBusCommand(c *Call, arguments map[string]any, class Class) (any, int) {
	command, _ := arguments["command"].(string)
	method := find(c.methods, command)
	if method == nil || !method.InProcess || method.Class != class {
		return nil, ubus.StatusNotSupported
	}
	var line []string
	if params, found := arguments["params"]; found {
		list, isList := params.([]any)
		if !isList {
			return nil, ubus.StatusInvalidArgument
		}
		for _, param := range list {
			text, isText := param.(string)
			if !isText {
				return nil, ubus.StatusInvalidArgument
			}
			line = append(line, text)
		}
	}
	return runSafely(&Call{Name: command, Arguments: line, Context: context.Background(), methods: c.methods, env: c.env, client: c.client}), ubus.StatusOK
}

// InProcess answers, inside the backend, a command it answers itself (Method.InProcess), as the
// method run of the bus does: for a program that asks it through the socket (api.Runner). What
// it asks of the backend it asks by direct, with no context of a call: work it starts may go on.
func InProcess(env Environment, direct api.Direct, methods []Method) func(command string, params []string) (api.RunResult, bool) {
	direct.Context = nil
	return func(command string, params []string) (api.RunResult, bool) {
		if method := find(methods, command); method == nil || !method.InProcess {
			return api.RunResult{}, false
		}
		result := runSafely(&Call{Name: command, Arguments: params, Context: context.Background(), methods: methods, env: env, client: direct})
		return api.RunResult{Code: result.Code, Stdout: result.Stdout, Stderr: result.Stderr}, true
	}
}

// runSafely runs a command inside the backend: a panic of the command ends the command, not
// the backend.
func runSafely(c *Call) (result ExecResult) {
	var output, errorOutput bytes.Buffer
	c.Output, c.Errors = &output, &errorOutput
	defer func() {
		if recovered := recover(); recovered != nil {
			result = ExecResult{Code: 1, Stderr: fmt.Sprint("the command failed: ", recovered)}
		}
	}()
	code := execute(c)
	return ExecResult{Code: code, Stdout: output.String(), Stderr: errorOutput.String()}
}
