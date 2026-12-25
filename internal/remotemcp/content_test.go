package remotemcp

import (
	"strings"
	"testing"
)

func TestAttachmentContentTrustsBytesOverTheDeclaredType(t *testing.T) {
	for _, c := range []struct {
		declared, data string
		want, reject   []string
	}{
		{"application/vnd.openxmlformats-officedocument.wordprocessingml.document", "PK\x03\x04\x00\xff", []string{AttachmentPath, "resource"}, []string{"application/pdf"}},
		{"application/octet-stream", "%PDF-1.7\x00", []string{`"mimeType":"application/pdf"`}, []string{AttachmentPath}},
		{"application/pdf", "PK\x03\x04\x00\xff", []string{AttachmentPath, "application/octet-stream"}, []string{`"mimeType":"application/pdf"`}},
		{"image/png", "\x00\x01\x02\xff", []string{AttachmentPath}, []string{`"type":"image"`}},
		{"application/octet-stream", "plain words", []string{`"text":"plain words"`}, []string{"resource"}},
	} {
		out, err := attachmentContent("work", "m", part{PartID: "1", Filename: "f", MimeType: c.declared}, []byte(c.data), 0)
		if err != nil {
			t.Fatal(err)
		}
		text := strings.ReplaceAll(string(out), `\/`, "/")
		for _, want := range c.want {
			if !strings.Contains(text, want) {
				t.Errorf("%s: missing %s in %s", c.declared, want, text)
			}
		}
		for _, reject := range c.reject {
			if strings.Contains(text, reject) {
				t.Errorf("%s: unexpected %s in %s", c.declared, reject, text)
			}
		}
	}
}
