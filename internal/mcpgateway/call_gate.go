package mcpgateway

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	coreusage "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
	log "github.com/sirupsen/logrus"
)

// gateTimeout bounds one run of the call gate. A gate that has not answered by then refuses the call.
const gateTimeout = 2 * time.Minute

// IsReadOnly reports whether the tool explicitly declares itself read-only.
func IsReadOnly(tool Tool) bool {
	return ojson.GetBytes(tool.Annotations, "readOnlyHint").Type == ojson.True
}

// CheckDirectToolCall checks a direct MCP write using the authenticated native key that selected the grants.
func CheckDirectToolCall(ctx context.Context, command []string, principal string, tool Tool, args map[string]json.RawMessage) error {
	if len(command) == 0 || IsReadOnly(tool) {
		return nil
	}
	key := coreusage.APIKeyFromContext(ctx)
	if key == "" || !coreusage.IsNativeAccessProvider(coreusage.AccessProviderFromContext(ctx)) ||
		subtle.ConstantTimeCompare([]byte(key), []byte(principal)) != 1 {
		return errors.New("Call refused: no trusted caller for the connector call gate")
	}
	var input json.RawMessage
	if args != nil {
		raw, err := json.Marshal(args)
		if err != nil {
			return uncheckedCall(tool.Name, err)
		}
		input = raw
	}
	session := fmt.Sprintf("mcp-key-sha256:%x", sha256.Sum256([]byte(key)))
	return CheckToolCall(ctx, command, tool, session, "mcp", input)
}

// CheckToolCall asks the configured command about a potentially mutating tool call using the PreToolUse hook protocol.
func CheckToolCall(ctx context.Context, command []string, tool Tool, session, agent string, input json.RawMessage) error {
	if len(command) == 0 || IsReadOnly(tool) {
		return nil
	}
	if len(input) == 0 {
		input = json.RawMessage(`{}`)
	}
	payload, err := json.Marshal(map[string]any{"hook_event_name": "PreToolUse", "session_id": session, "agent_id": agent, "tool_name": tool.Name, "tool_input": input})
	if err != nil {
		return uncheckedCall(tool.Name, err)
	}
	ctx, cancel := context.WithTimeout(ctx, gateTimeout)
	defer cancel()
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, command[0], command[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = bytes.NewReader(payload), &stdout, &stderr
	// A child the gate leaves behind must not hold the call open through the output pipes.
	cmd.WaitDelay = time.Second
	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() == 2 {
			return fmt.Errorf("Call refused: %s", strings.TrimSpace(stderr.String()))
		}
		return uncheckedCall(tool.Name, err)
	}
	answer := bytes.TrimSpace(stdout.Bytes())
	if len(answer) == 0 {
		return nil
	}
	if !json.Valid(answer) {
		return uncheckedCall(tool.Name, errors.New("the gate printed something other than JSON"))
	}
	reply := ojson.ParseBytes(answer)
	switch decision := reply.Get("hookSpecificOutput.permissionDecision").String(); {
	case decision == "deny" || decision == "ask":
		return fmt.Errorf("Call refused: %s", reply.Get("hookSpecificOutput.permissionDecisionReason").String())
	case reply.Get("decision").String() == "block":
		return fmt.Errorf("Call refused: %s", reply.Get("reason").String())
	}
	return nil
}

// uncheckedCall logs why the gate gave no answer, without the call's arguments, and returns the refusal for the model.
func uncheckedCall(tool string, cause error) error {
	log.Warnf("connector call gate failed for %s: %v", tool, cause)
	return errors.New("Call refused: it could not be checked because the proxy's connector call gate failed")
}
