package claudeconnectors

import (
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/mcpgateway"
	log "github.com/sirupsen/logrus"
)

// The kept turns are part of their conversations' cached prefixes, so they are written to disk as well as held in memory:
// a restarted proxy that forgot them would send a different history. A file holds conversation content, is readable by
// its owner only, and goes when its turn does. Its modification time is when the turn was last used.

// storedTurn is a kept turn on disk. The blocks are strings so that they come back byte for byte.
type storedTurn struct {
	Tools     []string `json:"tools"`
	Prior     []string `json:"prior"`
	Assistant []string `json:"assistant"`
	Results   []string `json:"results"`
}

func toolsByName(tools []mcpgateway.BoundTool) map[string]mcpgateway.BoundTool {
	named := make(map[string]mcpgateway.BoundTool, len(tools))
	for _, tool := range tools {
		named[tool.Name] = tool
	}
	return named
}

// KeepTurnsIn stores the kept turns in dir and loads those an earlier process left there. It is called before the
// gateway serves requests.
func (g *Gateway) KeepTurnsIn(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create the kept turn directory: %w", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("read the kept turn directory: %w", err)
	}
	g.keptDir = dir
	now := time.Now()
	for _, entry := range entries {
		path := filepath.Join(dir, entry.Name())
		info, err := entry.Info()
		if err != nil {
			return fmt.Errorf("read the kept turn %s: %w", entry.Name(), err)
		}
		var key [32]byte
		n, errName := hex.Decode(key[:], []byte(entry.Name()))
		expires := info.ModTime().Add(mixedTurnTTL)
		// Anything else is a write that did not finish.
		if len(entry.Name()) != hex.EncodedLen(len(key)) || errName != nil || n != len(key) || now.After(expires) {
			if err := os.Remove(path); err != nil {
				return fmt.Errorf("remove the kept turn %s: %w", entry.Name(), err)
			}
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read the kept turn %s: %w", entry.Name(), err)
		}
		var stored storedTurn
		if err := json.Unmarshal(data, &stored); err != nil {
			return fmt.Errorf("parse the kept turn %s: %w", entry.Name(), err)
		}
		turn := mixedTurn{names: stored.Tools, prior: rawStrings(stored.Prior), assistant: rawStrings(stored.Assistant), results: rawStrings(stored.Results), expires: expires}
		for _, blocks := range [][]json.RawMessage{turn.prior, turn.assistant, turn.results} {
			for _, block := range blocks {
				turn.size += len(block)
			}
		}
		g.mixed[key] = turn
	}
	return nil
}

func rawStrings(values []string) []json.RawMessage {
	var raw []json.RawMessage
	for _, value := range values {
		raw = append(raw, json.RawMessage(value))
	}
	return raw
}

func asStrings(values []json.RawMessage) []string {
	var out []string
	for _, value := range values {
		out = append(out, string(value))
	}
	return out
}

func (g *Gateway) keptPath(key [32]byte) string {
	return filepath.Join(g.keptDir, hex.EncodeToString(key[:]))
}

// storeTurn writes the turn whole or not at all. A failure is logged: the turn is still held in memory.
func (g *Gateway) storeTurn(key [32]byte, turn mixedTurn) {
	if g.keptDir == "" {
		return
	}
	names := turn.names
	for _, tool := range turn.targets {
		names = append(names, tool.Name)
	}
	data := marshal(storedTurn{Tools: names, Prior: asStrings(turn.prior), Assistant: asStrings(turn.assistant), Results: asStrings(turn.results)})
	partial := g.keptPath(key) + ".partial"
	err := os.WriteFile(partial, data, 0o600)
	if err == nil {
		err = os.Rename(partial, g.keptPath(key))
	}
	if err != nil {
		log.Warnf("claude connectors: a kept turn will not survive a restart: %v", err)
	}
}

// dropTurn forgets a turn.
func (g *Gateway) dropTurn(key [32]byte) {
	delete(g.mixed, key)
	if g.keptDir == "" {
		return
	}
	if err := os.Remove(g.keptPath(key)); err != nil && !os.IsNotExist(err) {
		log.Warnf("claude connectors: failed to remove a kept turn: %v", err)
	}
}

// touchTurn records that a turn was used, so that a restart keeps it as long as this process would.
func (g *Gateway) touchTurn(key [32]byte, at time.Time) {
	if g.keptDir == "" {
		return
	}
	if err := os.Chtimes(g.keptPath(key), at, at); err != nil {
		log.Warnf("claude connectors: failed to renew a kept turn: %v", err)
	}
}
