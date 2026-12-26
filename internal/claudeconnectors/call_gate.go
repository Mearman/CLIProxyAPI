package claudeconnectors

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	log "github.com/sirupsen/logrus"
)

// gateTimeout bounds one run of the call gate. A gate that has not answered by then refuses the call.
const gateTimeout = 2 * time.Minute

// checkCall asks the configured gate command whether the proxy may run a call, using the client's PreToolUse hook protocol:
// the payload on stdin; exit status 2 with the reason on stderr, or a JSON answer on stdout that denies, asks or blocks,
// refuses the call. The proxy runs these calls itself, so no hook in the client ever sees them. An empty command allows
// every call. A gate that cannot be run, times out, exits with another failure or prints something else refuses the call.
func checkCall(ctx context.Context, command []string, caller Caller, tool string, input ojson.Result) error {
	if len(command) == 0 {
		return nil
	}
	arguments := json.RawMessage(input.Raw)
	if len(arguments) == 0 {
		arguments = json.RawMessage(`{}`)
	}
	payload := marshal(map[string]any{"hook_event_name": "PreToolUse", "session_id": caller.Session, "agent_id": caller.Agent, "tool_name": tool, "tool_input": arguments})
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
		return uncheckedCall(tool, err)
	}
	answer := bytes.TrimSpace(stdout.Bytes())
	if len(answer) == 0 {
		return nil
	}
	if !json.Valid(answer) {
		return uncheckedCall(tool, errors.New("the gate printed something other than JSON"))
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
