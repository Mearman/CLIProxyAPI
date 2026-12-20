package claudeconnectors

import (
	"archive/zip"
	"bytes"
	"io"
	"io/fs"
	"testing"

	"github.com/MoeForge/moego/json"
)

func TestSkillFileReadRanges(t *testing.T) {
	raw := makeSkillArchive(t, map[string]string{
		"skill/SKILL.md": "fixture", "skill/docs/text.md": "a㑑字z",
		"skill/data.bin":    "\x00\x01\x02\xff",
		"sibling/hidden.md": "out of scope",
	})
	for _, test := range []struct {
		name, path    string
		offset, limit int64
		key, value    string
		next          int64
	}{
		{name: "text", path: "docs/text.md", offset: 1, limit: 3, key: "text", value: "㑑", next: 4},
		{name: "split UTF-8 preserves bytes", path: "docs/text.md", offset: 1, limit: 2, key: "blob", value: "45E=", next: 3},
		{name: "binary", path: "data.bin", offset: 1, limit: 3, key: "blob", value: "AQL/"},
		{name: "end of file", path: "data.bin", offset: 4, limit: 1, key: "text"},
		{name: "beyond end", path: "data.bin", offset: 5, limit: 1},
		{name: "wrong root", path: "sibling/hidden.md", limit: 4},
		{name: "root manifest", path: "SKILL.md", limit: 4},
	} {
		t.Run(test.name, func(t *testing.T) {
			result, err := skillSupportingFiles(raw, skillFileRequest{Path: test.path, Offset: test.offset, Limit: test.limit})
			if test.key == "" {
				if err == nil {
					t.Fatal("unavailable file read succeeded")
				}
				return
			}
			if err != nil || result[test.key] != test.value || result["offset"] != test.offset {
				t.Fatalf("unexpected %s result: %v", test.key, err)
			}
			if next, hasNext := result["next_offset"]; hasNext != (test.next != 0) || (hasNext && next != test.next) {
				t.Fatal("incorrect next byte offset")
			}
		})
	}
}

func TestSkillSupportingFileValidation(t *testing.T) {
	for _, name := range []string{"../file", "docs/../file", "/tmp/file", "C:/file", "docs\\file", "docs//file", "SKILL.md", "."} {
		raw, _ := json.Marshal(name)
		if _, err := parseSkillFileRequest(map[string]json.RawMessage{"path": raw}); err == nil {
			t.Fatalf("accepted invalid supporting path %q", name)
		}
	}

	var buffer bytes.Buffer
	writer := zip.NewWriter(&buffer)
	payload := "original document contents"
	for _, header := range []zip.FileHeader{
		{Name: "skill/SKILL.md", Method: zip.Store},
		{Name: "skill/doc.txt", Method: zip.Store},
		{Name: "skill/link", Method: zip.Store},
	} {
		if header.Name == "skill/link" {
			header.SetMode(fs.ModeSymlink | 0777)
		}
		part, err := writer.CreateHeader(&header)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(part, payload); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	raw := buffer.Bytes()
	if _, err := skillSupportingFiles(raw, skillFileRequest{Path: "link", Limit: 2}); err == nil {
		t.Fatal("returned a symbolic link as a supporting file")
	}
	index := bytes.Index(raw, []byte(payload))
	index = bytes.Index(raw[index+len(payload):], []byte(payload)) + index + len(payload)
	if index < 0 || !bytes.HasPrefix(raw[index:], []byte(payload)) {
		t.Fatal("could not locate the stored file bytes")
	}
	raw[index+len(payload)-1] ^= 1
	if _, err := skillSupportingFiles(raw, skillFileRequest{Path: "doc.txt", Limit: 2}); err == nil {
		t.Fatal("returned a prefix from a file with a bad archive checksum")
	}
}
