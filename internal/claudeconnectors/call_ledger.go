package claudeconnectors

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	log "github.com/sirupsen/logrus"
)

// CallLedger is a local append-only record of the connector tool calls the proxy runs itself. The proxy removes those calls
// from the response, so the client's transcript never shows them and this file is the only evidence a client-side check has
// that a call happened. A record holds no arguments, results or credentials.
type CallLedger struct {
	path string
}

type callRecord struct {
	Time    string `json:"time"`
	Session string `json:"session_id"`
	Agent   string `json:"agent_id"`
	Tool    string `json:"tool"`
	OK      bool   `json:"ok"`
}

// Caller identifies the client session a connector call is run for.
type Caller struct {
	Session string
	Agent   string
}

// OpenCallLedger creates the ledger file (mode 0600, in a 0700 directory) if it is missing, so that its presence shows that
// this proxy records calls. It returns an error when the file cannot be created or opened for appending.
func OpenCallLedger(path string) (*CallLedger, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create connector call ledger directory: %w", err)
	}
	ledger := &CallLedger{path: path}
	if err := ledger.append(nil); err != nil {
		return nil, err
	}
	return ledger, nil
}

// append writes line in one O_APPEND write, so that concurrent records never interleave.
func (l *CallLedger) append(line []byte) (err error) {
	file, err := os.OpenFile(l.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("open connector call ledger: %w", err)
	}
	defer func() {
		if errClose := file.Close(); errClose != nil && err == nil {
			err = fmt.Errorf("close connector call ledger: %w", errClose)
		}
	}()
	if _, err = file.Write(line); err != nil {
		return fmt.Errorf("write connector call ledger: %w", err)
	}
	return nil
}

// record notes one finished call. A call with no session ID cannot be matched to a session and is not recorded. A failed
// write is logged and never fails the tool call.
func (l *CallLedger) record(caller Caller, tool string, ok bool) {
	if l == nil || caller.Session == "" {
		return
	}
	line := marshal(callRecord{Time: time.Now().UTC().Format(time.RFC3339Nano), Session: caller.Session, Agent: caller.Agent, Tool: tool, OK: ok})
	if err := l.append(append(line, '\n')); err != nil {
		log.Warnf("failed to record connector call: %v", err)
	}
}

// SetCaller names the client session that the calls of this turn are run for.
func (l *LocalTools) SetCaller(caller Caller) { l.caller = caller }
