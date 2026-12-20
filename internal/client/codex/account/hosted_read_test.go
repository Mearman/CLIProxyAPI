package account

import (
	"bufio"
	"bytes"
	"strings"
	"testing"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
)

func TestHostedReadRechecksAppServerToolAnnotations(t *testing.T) {
	const status = `{"id":2,"result":{"data":[{"name":"codex_apps","tools":{
		"gmail_list_labels":{"name":"gmail_list_labels","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":true}},
		"gmail_send":{"name":"gmail_send","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":false}},
		"conflicting":{"name":"conflicting","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":true,"destructiveHint":true}},
		"unknown":{"name":"unknown","inputSchema":{"type":"object"}}
	}},{"name":"other","tools":{"unrelated":{"inputSchema":{"type":"object"},"annotations":{"readOnlyHint":true}}}}]}}`
	newRPC := func() (*appRPC, *bytes.Buffer) {
		var written bytes.Buffer
		stream := strings.NewReader(`{"id":1,"result":{"thread":{"id":"owned-thread"}}}` + "\n" + strings.ReplaceAll(status, "\n", "") + "\n" +
			`{"id":3,"result":{"content":[{"type":"text","text":"labels"}],"_meta":{"internal":"discard"}}}` + "\n")
		return &appRPC{input: json.NewEncoder(&written), output: bufio.NewScanner(stream)}, &written
	}

	rpc, _ := newRPC()
	result, err := rpc.hostedRead(listHostedReads, hostedReadRequest{query: "gmail"})
	items := ojson.GetBytes(result, "tools").Array()
	if err != nil || len(items) != 1 || items[0].Get("name").String() != "gmail_list_labels" {
		t.Fatalf("unexpected exposed tools: %s, %v", result, err)
	}
	for _, name := range []string{"gmail_send", "conflicting", "unknown", "unrelated"} {
		rpc, written := newRPC()
		_, err := rpc.hostedRead(callHostedRead, hostedReadRequest{name: name, arguments: json.RawMessage(`{}`)})
		if err == nil || strings.Contains(written.String(), "mcpServer/tool/call") {
			t.Fatalf("unapproved app tool %q reached the app server", name)
		}
	}
	rpc, written := newRPC()
	result, err = rpc.hostedRead(callHostedRead, hostedReadRequest{name: "gmail_list_labels", arguments: json.RawMessage(`{}`)})
	if err != nil || ojson.GetBytes(result, "content.0.text").String() != "labels" || ojson.GetBytes(result, "_meta").Exists() ||
		!strings.Contains(written.String(), `"threadId":"owned-thread"`) || !strings.Contains(written.String(), `"server":"codex_apps"`) {
		t.Fatalf("read did not use its own app server thread or strip transport metadata: %s, %v", result, err)
	}
}

func TestHostedReadParamsDoNotAcceptRoutingOverrides(t *testing.T) {
	if _, err := hostedReadParams(callHostedRead, map[string]json.RawMessage{
		"tool": json.RawMessage(`"gmail_list_labels"`), "arguments": json.RawMessage(`{}`),
		"threadId": json.RawMessage(`"foreign-thread"`),
	}); err == nil {
		t.Fatal("accepted a caller-chosen thread")
	}
}
