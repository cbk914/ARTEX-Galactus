package agent

import (
	"fmt"
	"reflect"
	"strings"

	"github.com/Autumn-27/norma/agentcore"
	actool "github.com/Autumn-27/norma/tool"
)

// newSession builds every Norma session ARTEX runs. Norma's background-task
// tools (Monitor, TaskOutput, TaskStop, TaskList) start commands in the panel
// process, outside the sandbox that Bash goes through, so no session gets them
// while the sandbox is required. With the sandbox off, a session that has no
// shell tool still must not gain one through Monitor: orchestration agents get
// no background tools at all. A session that does have Bash or the interactive
// shell keeps the task manager when the sandbox is off: Bash backgrounds long
// commands, the pause kill switch ends a command's whole process group, and the
// interactive shell keeps its PTY sessions on the same manager.
// The campaign task broker is the Galactus fork's isolation, and it cannot run
// together with ARTEX_SANDBOX=required, so SandboxRequired is false under it. A
// session whose Bash goes through the broker gets no background tools either:
// Monitor would start a command in the panel, outside the broker and the
// privilege drop. The broker Bash refuses background runs and isolation drops
// the host interactive shell, so such a session has no use for the manager.
// A nil tool list makes Norma install its own unconfined file and shell tools,
// so nil becomes an empty list.
func newSession(opts agentcore.Options) *agentcore.Session {
	if opts.Tools == nil {
		opts.Tools = []actool.CoreTool{}
	}
	if SandboxRequired() || !hasShellTool(opts.Tools) || hasTaskBrokerBash(opts.Tools) {
		opts.DisableBackgroundTasks = true
	}
	return agentcore.NewSession(opts)
}

// hasShellTool reports whether the session offers Bash or the interactive shell
// (shell_open and its companions), the session tools that need the task manager.
func hasShellTool(tools []actool.CoreTool) bool {
	for _, tool := range tools {
		if name := tool.Name(); name == "Bash" || strings.HasPrefix(name, "shell_") {
			return true
		}
	}
	return false
}

// hasTaskBrokerBash reports whether the session's Bash runs through the campaign
// task broker. Decorators such as the catalog override embed the tool they wrap
// as an actool.CoreTool field, so each tool is unwrapped through that embedded
// field until the broker Bash or an unwrapped tool is reached.
func hasTaskBrokerBash(tools []actool.CoreTool) bool {
	for _, tool := range tools {
		if tool != nil && tool.Name() == "Bash" && wrapsTaskBrokerBash(tool) {
			return true
		}
	}
	return false
}

var coreToolType = reflect.TypeFor[actool.CoreTool]()

func wrapsTaskBrokerBash(tool actool.CoreTool) bool {
	for depth := 0; tool != nil && depth < 16; depth++ {
		if _, ok := tool.(*brokerBashTool); ok {
			return true
		}
		v := reflect.ValueOf(tool)
		for v.Kind() == reflect.Pointer || v.Kind() == reflect.Interface {
			if v.IsNil() {
				return false
			}
			v = v.Elem()
		}
		if v.Kind() != reflect.Struct {
			return false
		}
		field, ok := v.Type().FieldByName("CoreTool")
		if !ok || !field.Anonymous || field.Type != coreToolType {
			return false
		}
		inner := v.FieldByIndex(field.Index)
		if inner.IsNil() {
			return false
		}
		tool = inner.Interface().(actool.CoreTool)
	}
	return false
}

// resumeSession reloads the persisted conversation of session id into s. Norma's
// transcript.Store.Load treats a missing file as a fresh session (no records, no
// error); any other failure, such as a corrupt line or an unreadable path, is
// returned so the caller stops before the first model or tool call instead of
// appending a new conversation to the damaged file.
func resumeSession(s *agentcore.Session, id string) error {
	if err := s.Resume(id); err != nil {
		return fmt.Errorf("restore Norma session %q: %w", id, err)
	}
	return nil
}
