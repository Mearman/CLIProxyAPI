package account

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

type appRPC struct {
	input   *json.Encoder
	output  *bufio.Scanner
	counter int
}

var errAppServer = errors.New("Codex account service unavailable")

func (r *appRPC) request(method string, params any) (json.RawMessage, error) {
	r.counter++
	request := map[string]any{"id": r.counter, "method": method}
	if params != nil {
		request["params"] = params
	}
	if err := r.input.Encode(request); err != nil {
		return nil, errAppServer
	}
	for r.output.Scan() {
		message := ojson.ParseBytes(r.output.Bytes())
		id := message.Get("id")
		if !id.Exists() {
			continue
		}
		if message.Get("method").Exists() {
			// The app server can request token refresh. Account reads do not
			// refresh credentials or switch accounts.
			if err := r.input.Encode(map[string]any{"id": json.RawMessage(id.Raw), "error": map[string]any{
				"code": -32000, "message": "Account tool cannot refresh authorization or approve an input request",
			}}); err != nil {
				return nil, errAppServer
			}
			continue
		}
		if id.Int() != int64(r.counter) {
			continue
		}
		if result := message.Get("result"); result.Exists() && result.IsObject() && !message.Get("error").Exists() {
			return json.RawMessage(result.Raw), nil
		}
		return nil, errAppServer
	}
	return nil, errAppServer
}

func queryAppServer(ctx context.Context, executable string, credential *coreauth.Auth, method string, params any) (json.RawMessage, error) {
	if !filepath.IsAbs(executable) {
		return nil, errAppServer
	}
	dir, err := os.MkdirTemp("", "cliproxy-codex-account-")
	if err != nil {
		return nil, errAppServer
	}
	defer func() { _ = os.RemoveAll(dir) }()
	cmd := exec.CommandContext(ctx, executable, "app-server", "--listen", "stdio://", "--log-dir", dir,
		"-c", `cli_auth_credentials_store="ephemeral"`,
		"-c", `chatgpt_base_url="https://chatgpt.com/backend-api/"`,
		"-c", `model_provider="openai"`)
	cmd.Dir = dir
	cmd.Stderr = io.Discard
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, errAppServer
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		_ = in.Close()
		return nil, errAppServer
	}
	if err := cmd.Start(); err != nil {
		_ = in.Close()
		_ = out.Close()
		return nil, errAppServer
	}
	defer func() {
		_ = in.Close()
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()

	lines := bufio.NewScanner(out)
	lines.Buffer(make([]byte, 4096), 8<<20)
	rpc := appRPC{input: json.NewEncoder(in), output: lines}
	if _, err := rpc.request("initialize", map[string]any{
		"clientInfo":   map[string]string{"name": "cliproxy-account-gateway", "version": "1"},
		"capabilities": map[string]bool{"experimentalApi": true},
	}); err != nil {
		return nil, err
	}
	if err := rpc.input.Encode(map[string]string{"method": "initialized"}); err != nil {
		return nil, errAppServer
	}
	result, err := rpc.request("account/login/start", map[string]any{
		"type": "chatgptAuthTokens", "accessToken": credential.Metadata["access_token"],
		"chatgptAccountId": credential.Metadata["account_id"], "chatgptPlanType": credential.Metadata["plan_type"],
	})
	if err != nil || ojson.GetBytes(result, "type").String() != "chatgptAuthTokens" {
		return nil, errAppServer
	}
	profile, err := rpc.request("account/read", map[string]bool{"refreshToken": false})
	if err != nil {
		return nil, err
	}
	identity := ojson.GetBytes(profile, "account")
	expected, _ := credential.Metadata["email"].(string)
	if identity.Get("type").String() != "chatgpt" || expected == "" ||
		!strings.EqualFold(identity.Get("email").String(), expected) {
		return nil, errAppServer
	}
	switch method {
	case "account/read":
		return profile, nil
	case listHostedReads, callHostedRead:
		request, ok := params.(hostedReadRequest)
		if !ok {
			return nil, errAppServer
		}
		return rpc.hostedRead(method, request)
	default:
		return rpc.request(method, params)
	}
}
