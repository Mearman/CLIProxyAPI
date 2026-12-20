package claudeconnectors

import (
	"archive/zip"
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/MoeForge/moego/base64"
	"github.com/MoeForge/moego/json"
)

const (
	claudeSkillFilesGrant = "claude.account.skills.files.read"
	maxSkillFileBytes     = 32 << 20
	maxSkillRangeBytes    = 128 << 10
	maxSkillArchiveFiles  = 512
)

var skillFilesSchema = json.RawMessage(`{"type":"object","additionalProperties":false,"required":["skill_id"],"properties":{"skill_id":{"type":"string","minLength":1,"maxLength":160},"path":{"type":"string","minLength":1,"maxLength":256,"description":"Exact path relative to the skill root. Omit to list supporting files."},"offset":{"type":"integer","minimum":0,"description":"Byte offset within the selected file"},"limit":{"type":"integer","minimum":1,"maximum":131072,"description":"Maximum bytes to return, default 32768"}}}`)

type skillFileRequest struct {
	Path   string
	Offset int64
	Limit  int64
}

func parseSkillFileRequest(args map[string]json.RawMessage) (skillFileRequest, error) {
	request := skillFileRequest{Limit: 32 << 10}
	for name, raw := range args {
		switch name {
		case "skill_id":
		case "path":
			if json.Unmarshal(raw, &request.Path) != nil || !validSkillFilePath(request.Path) || request.Path == "SKILL.md" {
				return request, fmt.Errorf("a valid supporting file path is required")
			}
		case "offset":
			var offset *int64
			if json.Unmarshal(raw, &offset) != nil || offset == nil || *offset < 0 || *offset > maxSkillFileBytes {
				return request, fmt.Errorf("invalid Claude skill file offset")
			}
			request.Offset = *offset
		case "limit":
			var limit *int64
			if json.Unmarshal(raw, &limit) != nil || limit == nil || *limit < 1 || *limit > maxSkillRangeBytes {
				return request, fmt.Errorf("invalid Claude skill file read limit")
			}
			request.Limit = *limit
		default:
			return request, fmt.Errorf("unknown Claude skill file parameter")
		}
	}
	if request.Path == "" && (args["offset"] != nil || args["limit"] != nil) {
		return request, fmt.Errorf("a supporting file path is required for a byte range")
	}
	return request, nil
}

func validSkillFilePath(name string) bool {
	return len(name) <= 256 && name != "." && fs.ValidPath(name) && !strings.ContainsAny(name, "\\:") &&
		strings.IndexFunc(name, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }) == -1
}

func skillSupportingFiles(raw []byte, request skillFileRequest) (map[string]any, error) {
	archive, manifest, err := openAccountSkillArchive(raw)
	if err != nil {
		return nil, err
	}
	if len(archive.File) > maxSkillArchiveFiles {
		return nil, fmt.Errorf("Claude skill archive has too many entries")
	}
	root := strings.TrimSuffix(manifest.Name, "SKILL.md")
	files := make(map[string]*zip.File)
	for _, file := range archive.File {
		name, inside := strings.CutPrefix(file.Name, root)
		if !inside || !file.Mode().IsRegular() || name == "SKILL.md" || !validSkillFilePath(name) ||
			strings.HasPrefix(name, "__MACOSX/") {
			continue
		}
		if _, duplicate := files[name]; duplicate {
			return nil, fmt.Errorf("Claude skill archive contains duplicate file paths")
		}
		files[name] = file
	}
	if request.Path == "" {
		type entry struct {
			Path      string `json:"path"`
			SizeBytes uint64 `json:"size_bytes"`
			Readable  bool   `json:"readable"`
		}
		entries := make([]entry, 0, len(files))
		for name, file := range files {
			entries = append(entries, entry{name, file.UncompressedSize64, file.UncompressedSize64 <= maxSkillFileBytes})
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })
		return map[string]any{"files": entries}, nil
	}
	file, found := files[request.Path]
	if !found || file.UncompressedSize64 > maxSkillFileBytes || request.Offset > int64(file.UncompressedSize64) {
		return nil, fmt.Errorf("requested Claude skill file or byte range is unavailable")
	}
	data, err := readSkillFileRange(file, request)
	if err != nil {
		return nil, err
	}
	result := map[string]any{"path": request.Path, "size_bytes": file.UncompressedSize64, "offset": request.Offset}
	next := request.Offset + int64(len(data))
	if next < int64(file.UncompressedSize64) {
		result["next_offset"] = next
	}
	if utf8.Valid(data) && bytes.IndexFunc(data, func(r rune) bool {
		return unicode.IsControl(r) && r != '\t' && r != '\r' && r != '\n'
	}) == -1 {
		result["text"] = string(data)
	} else {
		result["blob"] = base64.StdEncoding.EncodeToString(data)
	}
	return result, nil
}

func readSkillFileRange(file *zip.File, request skillFileRequest) ([]byte, error) {
	reader, err := file.Open()
	if err != nil {
		return nil, fmt.Errorf("could not open Claude skill file")
	}
	defer func() { _ = reader.Close() }()
	remaining := int64(file.UncompressedSize64) - request.Offset
	if _, err := io.CopyN(io.Discard, reader, request.Offset); err != nil {
		return nil, fmt.Errorf("invalid Claude skill file")
	}
	data := make([]byte, min(remaining, request.Limit))
	if _, err := io.ReadFull(reader, data); err != nil {
		return nil, fmt.Errorf("invalid Claude skill file")
	}
	// Read through EOF to validate the archive checksum before returning any range.
	tail := remaining - int64(len(data))
	if copied, err := io.Copy(io.Discard, io.LimitReader(reader, tail+1)); err != nil || copied != tail {
		return nil, fmt.Errorf("invalid Claude skill file")
	}
	return data, nil
}
