package util

import (
	"strings"
	"testing"
)

func TestRedactLogTextRemovesEveryCredentialShape(t *testing.T) {
	const secret = "Zm9vYmFyc2VjcmV0"
	for _, line := range []string{
		`{"refresh_token":"` + secret + `"}`,
		`{\"access_token\":\"` + secret + `\"}`,
		"Authorization: Basic " + secret,
		"authorization=Bearer " + secret,
		"x-goog-api-key: " + secret,
		"proxy http://user:" + secret + "@host:8080 failed",
		"token gho_" + secret,
		"key xai-" + secret,
		"sk-" + secret + secret,
		"GET /v1?key=" + secret,
		"auth_id=\"claude-" + secret + "@example.com.json\"",
	} {
		if got := RedactLogText(line); strings.Contains(got, secret) {
			t.Errorf("RedactLogText(%q) = %q", line, got)
		}
	}
	const plain = "input_tokens=12 output_tokens=3 for model gpt"
	if got := RedactLogText(plain); got != plain {
		t.Errorf("RedactLogText(%q) = %q", plain, got)
	}
}
