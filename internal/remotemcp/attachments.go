package remotemcp

// Gmail's hosted MCP server returns attachment metadata only, so the proxy provides the contents itself over the Gmail
// REST API. No tool or route takes or writes a path on the proxy host: bytes travel in the request and the response.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/mail"
	"net/textproto"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/MoeForge/moego/base64"
	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/mcpgateway"
)

const (
	// AttachmentPath streams one attachment, for content too large to pass through a tool result.
	AttachmentPath = ClientPath + "/attachments"
	// DraftPath creates a draft from uploaded files.
	DraftPath = ClientPath + "/drafts"

	// maxMessageBytes is Gmail's largest message, raw.
	maxMessageBytes = 36 << 20
	// maxAPIBytes holds the largest message as base64 in JSON.
	maxAPIBytes = 64 << 20
	// maxImageBytes is the largest image the Messages API accepts.
	maxImageBytes = 3_750_000
	// maxInlineBytes is the largest binary returned inside a tool result.
	maxInlineBytes = 8 << 20
	// textPageBytes is how much of a text attachment one call returns.
	textPageBytes = 60_000
)

type part struct {
	PartID   string `json:"partId"`
	MimeType string `json:"mimeType"`
	Filename string `json:"filename"`
	Body     struct {
		AttachmentID string `json:"attachmentId"`
		Data         string `json:"data"`
		Size         int    `json:"size"`
	} `json:"body"`
	Parts []part `json:"parts"`
}

func (p part) files() []part {
	var out []part
	if p.Filename != "" {
		out = append(out, p)
	}
	for _, child := range p.Parts {
		out = append(out, child.files()...)
	}
	return out
}

func (g *Gateway) gmail(ctx context.Context, a account, method, path, contentType string, body []byte, out any) error {
	for attempt := range 2 {
		token, fromCache, err := g.tokenWithSource(ctx, a.auth)
		if err != nil {
			return err
		}
		req, err := http.NewRequestWithContext(ctx, method, g.gmailAPI+path, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		resp, err := g.clientFor(ctx, a.auth).Do(req)
		if err != nil {
			return fmt.Errorf("Gmail request: %w", err)
		}
		if resp.StatusCode == http.StatusUnauthorized && fromCache && attempt == 0 {
			_ = resp.Body.Close()
			g.invalidateToken(a.auth.ID, token)
			continue
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			detail, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBytes))
			return fmt.Errorf("Gmail request: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(detail)))
		}
		return json.NewDecoder(io.LimitReader(resp.Body, maxAPIBytes)).Decode(out)
	}
	return errors.New("Gmail request: unauthorized after refreshing token")
}

func messagePath(messageID string) string {
	return "/gmail/v1/users/me/messages/" + url.PathEscape(messageID)
}

func (g *Gateway) attachmentParts(ctx context.Context, a account, messageID string) ([]part, error) {
	if messageID == "" || strings.Trim(messageID, ".") == "" {
		return nil, errors.New("message_id is required")
	}
	var message struct {
		Payload part `json:"payload"`
	}
	if err := g.gmail(ctx, a, http.MethodGet, messagePath(messageID)+"?format=full", "", nil, &message); err != nil {
		return nil, err
	}
	return message.Payload.files(), nil
}

// attachment reads one file part. The part ID is used because Gmail's attachment IDs change between reads.
func (g *Gateway) attachment(ctx context.Context, a account, messageID, partID string) (part, []byte, error) {
	parts, err := g.attachmentParts(ctx, a, messageID)
	if err != nil {
		return part{}, nil, err
	}
	for _, p := range parts {
		if p.PartID != partID {
			continue
		}
		data := p.Body.Data
		if p.Body.AttachmentID != "" {
			var body struct {
				Data string `json:"data"`
			}
			if err = g.gmail(ctx, a, http.MethodGet, messagePath(messageID)+"/attachments/"+url.PathEscape(p.Body.AttachmentID), "", nil, &body); err != nil {
				return part{}, nil, err
			}
			data = body.Data
		}
		content, errDecode := base64.RawURLEncoding.DecodeString(strings.TrimRight(data, "="))
		if errDecode != nil || (len(content) == 0 && p.Body.Size != 0) {
			return part{}, nil, errors.New("Gmail returned unreadable attachment content")
		}
		return p, content, nil
	}
	return part{}, nil, errors.New("the message has no attachment with that part_id")
}

type draftFile struct {
	Filename string `json:"filename"`
	MimeType string `json:"mime_type"`
	// Content is base64. MessageID and PartID instead copy an attachment already in the mailbox.
	Content   string `json:"content_base64"`
	MessageID string `json:"message_id"`
	PartID    string `json:"part_id"`
	data      []byte
}

type draft struct {
	To          []string    `json:"to"`
	Cc          []string    `json:"cc"`
	Bcc         []string    `json:"bcc"`
	Subject     string      `json:"subject"`
	Body        string      `json:"body"`
	Attachments []draftFile `json:"attachments"`
}

func singleLine(values ...string) error {
	for _, value := range values {
		if strings.ContainsAny(value, "\r\n\x00") {
			return errors.New("headers and filenames must be a single line")
		}
	}
	return nil
}

func wrapBase64(w io.Writer, data []byte) error {
	encoded := base64.StdEncoding.EncodeToString(data)
	for len(encoded) > 76 {
		if _, err := io.WriteString(w, encoded[:76]+"\r\n"); err != nil {
			return err
		}
		encoded = encoded[76:]
	}
	_, err := io.WriteString(w, encoded)
	return err
}

func (d draft) message() ([]byte, error) {
	if err := singleLine(d.Subject); err != nil {
		return nil, err
	}
	var out bytes.Buffer
	for _, header := range []struct {
		name   string
		values []string
	}{{"To", d.To}, {"Cc", d.Cc}, {"Bcc", d.Bcc}} {
		var list []string
		for _, value := range header.values {
			if err := singleLine(value); err != nil {
				return nil, err
			}
			address, err := mail.ParseAddress(value)
			if err != nil {
				return nil, fmt.Errorf("invalid %s address", header.name)
			}
			list = append(list, address.String())
		}
		if len(list) > 0 {
			fmt.Fprintf(&out, "%s: %s\r\n", header.name, strings.Join(list, ",\r\n "))
		}
	}
	parts := multipart.NewWriter(&out)
	fmt.Fprintf(&out, "Subject: %s\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=%q\r\n\r\n",
		mime.QEncoding.Encode("utf-8", d.Subject), parts.Boundary())
	add := func(header textproto.MIMEHeader, data []byte) error {
		header.Set("Content-Transfer-Encoding", "base64")
		w, err := parts.CreatePart(header)
		if err != nil {
			return err
		}
		return wrapBase64(w, data)
	}
	if err := add(textproto.MIMEHeader{"Content-Type": {"text/plain; charset=utf-8"}}, []byte(d.Body)); err != nil {
		return nil, err
	}
	for _, file := range d.Attachments {
		if err := singleLine(file.Filename, file.MimeType); err != nil {
			return nil, err
		}
		if file.Filename == "" {
			return nil, errors.New("each attachment needs a filename")
		}
		contentType := mime.FormatMediaType(file.MimeType, nil)
		if contentType == "" {
			contentType = "application/octet-stream"
		}
		if err := add(textproto.MIMEHeader{
			"Content-Type":        {contentType},
			"Content-Disposition": {mime.FormatMediaType("attachment", map[string]string{"filename": file.Filename})},
		}, file.data); err != nil {
			return nil, err
		}
	}
	if err := parts.Close(); err != nil {
		return nil, err
	}
	if out.Len() > maxMessageBytes {
		return nil, errors.New("the draft is larger than Gmail accepts")
	}
	return out.Bytes(), nil
}

// createDraft resolves the attachments and saves a draft. The drafts upload is the only write made: nothing sends.
func (g *Gateway) createDraft(ctx context.Context, a account, d draft) (string, error) {
	// Attachments are held in memory, so the total is checked as each one arrives.
	total := 0
	for i := range d.Attachments {
		file := &d.Attachments[i]
		switch {
		case file.data != nil:
		case file.MessageID != "":
			if !a.allows(attachmentReadCapability) {
				return "", errors.New("copying a mailbox attachment needs " + attachmentReadCapability)
			}
			source, data, err := g.attachment(ctx, a, file.MessageID, file.PartID)
			if err != nil {
				return "", err
			}
			file.data = data
			if file.Filename == "" {
				file.Filename = source.Filename
			}
			if file.MimeType == "" {
				file.MimeType = source.MimeType
			}
		default:
			data, err := base64.StdEncoding.DecodeString(file.Content)
			if err != nil {
				return "", errors.New("content_base64 is not base64")
			}
			file.data = data
		}
		if total += len(file.data); total > maxMessageBytes {
			return "", errors.New("the draft is larger than Gmail accepts")
		}
	}
	message, err := d.message()
	if err != nil {
		return "", err
	}
	var created struct {
		ID string `json:"id"`
	}
	err = g.gmail(ctx, a, http.MethodPost, "/upload/gmail/v1/users/me/drafts?uploadType=media", "message/rfc822", message, &created)
	return created.ID, err
}

func textResult(text string) (json.RawMessage, error) {
	return json.Marshal(map[string]any{"content": []any{map[string]string{"type": "text", "text": text}}})
}

func stringArg(args map[string]json.RawMessage, name string) string {
	var value string
	_ = json.Unmarshal(args[name], &value)
	return value
}

func listAttachments(ctx context.Context, g *Gateway, a account, args map[string]json.RawMessage) (json.RawMessage, error) {
	parts, err := g.attachmentParts(ctx, a, stringArg(args, "message_id"))
	if err != nil {
		return nil, err
	}
	list := make([]map[string]any, 0, len(parts))
	for _, p := range parts {
		list = append(list, map[string]any{"part_id": p.PartID, "filename": p.Filename, "mime_type": p.MimeType, "size": p.Body.Size})
	}
	out, err := json.Marshal(list)
	if err != nil {
		return nil, err
	}
	return textResult(string(out))
}

func getAttachment(ctx context.Context, g *Gateway, a account, args map[string]json.RawMessage) (json.RawMessage, error) {
	messageID, partID := stringArg(args, "message_id"), stringArg(args, "part_id")
	offset := 0
	if raw, ok := args["offset"]; ok {
		if err := json.Unmarshal(raw, &offset); err != nil || offset < 0 {
			return nil, errors.New("offset must be a non-negative integer")
		}
	}
	p, data, err := g.attachment(ctx, a, messageID, partID)
	if err != nil {
		return nil, err
	}
	return attachmentContent(a.alias, messageID, p, data, offset)
}

// attachmentContent shapes one attachment for a tool result. The sender chose the declared type, so images and PDFs are
// recognised from their bytes: a mislabelled one sent upstream as an image or document would fail the whole turn.
func attachmentContent(alias, messageID string, p part, data []byte, offset int) (json.RawMessage, error) {
	declared := strings.ToLower(p.MimeType)
	detected, _, _ := mime.ParseMediaType(http.DetectContentType(data))
	download := fmt.Sprintf("GET /v1%s?account=%s&message_id=%s&part_id=%s on this proxy, with the client key",
		AttachmentPath, url.QueryEscape(alias), url.QueryEscape(messageID), url.QueryEscape(p.PartID))
	isImage := detected == "image/png" || detected == "image/jpeg" || detected == "image/gif" || detected == "image/webp"
	isText := detected != "application/pdf" && !isImage && utf8.Valid(data) &&
		(strings.HasPrefix(declared, "text/") || declared == "application/json" || declared == "application/xml" || strings.HasPrefix(detected, "text/"))
	switch {
	case isText:
		offset = min(offset, len(data))
		end := min(offset+textPageBytes, len(data))
		for offset < len(data) && !utf8.RuneStart(data[offset]) {
			offset++
		}
		for end < len(data) && !utf8.RuneStart(data[end]) {
			end--
		}
		text := string(data[offset:end])
		if end < len(data) {
			text += fmt.Sprintf("\n\n[%d of %d bytes; call again with offset %d]", end, len(data), end)
		}
		return textResult(text)
	case isImage && len(data) <= maxImageBytes:
		return json.Marshal(map[string]any{"content": []any{map[string]string{"type": "image", "mimeType": detected, "data": base64.StdEncoding.EncodeToString(data)}}})
	case len(data) > maxInlineBytes:
		return textResult(fmt.Sprintf("%s is %d bytes, too large for a tool result. Download it with %s.", p.Filename, len(data), download))
	}
	mimeType := declared
	var content []any
	if detected == "application/pdf" {
		mimeType = detected
	} else {
		if mimeType == "application/pdf" || mimeType == "" {
			mimeType = "application/octet-stream"
		}
		content = append(content, map[string]string{"type": "text", "text": fmt.Sprintf("%s (%d bytes) is a binary file. To open it, download it with %s.", p.Filename, len(data), download)})
	}
	content = append(content, map[string]any{"type": "resource", "resource": map[string]string{
		"uri": "gmail:///" + url.PathEscape(messageID) + "/" + url.PathEscape(p.PartID), "name": p.Filename,
		"mimeType": mimeType, "blob": base64.StdEncoding.EncodeToString(data),
	}})
	return json.Marshal(map[string]any{"content": content})
}

func createDraftTool(ctx context.Context, g *Gateway, a account, args map[string]json.RawMessage) (json.RawMessage, error) {
	raw, err := json.Marshal(args)
	if err != nil {
		return nil, err
	}
	var d draft
	if err = json.Unmarshal(raw, &d); err != nil {
		return nil, errors.New("invalid draft arguments")
	}
	id, err := g.createDraft(ctx, a, d)
	if err != nil {
		return nil, err
	}
	return textResult("Draft created, not sent. Draft ID " + id)
}

const readOnly = `{"readOnlyHint":true,"destructiveHint":false}`

// attachmentScopes is the Gmail scope each attachment grant cannot work without.
var attachmentScopes = map[string]string{attachmentReadCapability: "gmail.readonly", attachmentDraftCapability: "gmail.compose"}

func attachmentTargets(a account, s server) []target {
	var out []target
	add := func(capability, scope, name, description, schema, annotations string, local func(context.Context, *Gateway, account, map[string]json.RawMessage) (json.RawMessage, error)) {
		needs := []string{scopePrefix + scope}
		if !a.allows(capability) || !holds(a.auth, s.oauth, needs) {
			return
		}
		out = append(out, target{
			tool:   mcpgateway.Tool{Name: name, Description: description, InputSchema: json.RawMessage(schema), Annotations: json.RawMessage(annotations)},
			server: s, capability: capability, needs: needs, local: local, accounts: []account{a},
		})
	}
	add(attachmentReadCapability, attachmentScopes[attachmentReadCapability], "list_attachments", "List the attachments of a Gmail message.",
		`{"type":"object","properties":{"message_id":{"type":"string"}},"required":["message_id"]}`, readOnly, listAttachments)
	add(attachmentReadCapability, attachmentScopes[attachmentReadCapability], "get_attachment", "Read the content of one Gmail attachment. Text is paged with offset.",
		`{"type":"object","properties":{"message_id":{"type":"string"},"part_id":{"type":"string"},"offset":{"type":"integer","minimum":0}},"required":["message_id","part_id"]}`, readOnly, getAttachment)
	add(attachmentDraftCapability, attachmentScopes[attachmentDraftCapability], "create_draft_with_attachments",
		"Save a Gmail draft with attachments; it is never sent. Each attachment is either filename, mime_type and content_base64, or message_id and part_id of an attachment already in the mailbox. For large local files, POST multipart to /v1"+DraftPath+" instead.",
		`{"type":"object","properties":{"to":{"type":"array","items":{"type":"string"}},"cc":{"type":"array","items":{"type":"string"}},"bcc":{"type":"array","items":{"type":"string"}},"subject":{"type":"string"},"body":{"type":"string"},"attachments":{"type":"array","items":{"type":"object","properties":{"filename":{"type":"string"},"mime_type":{"type":"string"},"content_base64":{"type":"string"},"message_id":{"type":"string"},"part_id":{"type":"string"}}}}},"required":["subject","body"]}`,
		`{"readOnlyHint":false,"destructiveHint":false}`, createDraftTool)
	return out
}

// httpAccount picks the named granted account, or the only one holding the capability.
func (g *Gateway) httpAccount(principal, alias, capability string) (account, bool) {
	cfg := g.config()
	var chosen []account
	for _, a := range g.accounts(cfg, principal) {
		if (alias == "" || a.alias == alias) && a.allows(capability) {
			for _, s := range servers(cfg.RemoteMCP) {
				if s.name == gmailServer && holds(a.auth, s.oauth, []string{scopePrefix + attachmentScopes[capability]}) {
					chosen = append(chosen, a)
				}
			}
		}
	}
	if len(chosen) != 1 {
		return account{}, false
	}
	return chosen[0], true
}

// ServeAttachment handles GET AttachmentPath.
func (g *Gateway) ServeAttachment(w http.ResponseWriter, r *http.Request, principal string) {
	query := r.URL.Query()
	a, ok := g.httpAccount(principal, query.Get("account"), attachmentReadCapability)
	if !ok {
		http.Error(w, "no single granted account; name one with ?account=", http.StatusForbidden)
		return
	}
	p, data, err := g.attachment(r.Context(), a, query.Get("message_id"), query.Get("part_id"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	// The sender chose the name and type, so the content is always delivered as an opaque download.
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": p.Filename}))
	_, _ = w.Write(data)
}

// ServeDraft handles POST DraftPath: a "draft" JSON field and any number of file parts.
func (g *Gateway) ServeDraft(w http.ResponseWriter, r *http.Request, principal string) {
	a, ok := g.httpAccount(principal, r.URL.Query().Get("account"), attachmentDraftCapability)
	if !ok {
		http.Error(w, "no single granted account; name one with ?account=", http.StatusForbidden)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxMessageBytes)
	reader, err := r.MultipartReader()
	if err != nil {
		http.Error(w, "expected a multipart form", http.StatusBadRequest)
		return
	}
	var d draft
	var files []draftFile
	for {
		p, errPart := reader.NextPart()
		if errPart == io.EOF {
			break
		}
		if errPart != nil {
			http.Error(w, "unreadable or oversized upload", http.StatusBadRequest)
			return
		}
		data, errRead := io.ReadAll(p)
		if errRead != nil {
			http.Error(w, "unreadable or oversized upload", http.StatusBadRequest)
			return
		}
		switch {
		case p.FileName() != "":
			files = append(files, draftFile{Filename: p.FileName(), MimeType: p.Header.Get("Content-Type"), data: data})
		case p.FormName() == "draft":
			if errDecode := json.Unmarshal(data, &d); errDecode != nil {
				http.Error(w, "invalid draft JSON", http.StatusBadRequest)
				return
			}
		}
	}
	d.Attachments = append(d.Attachments, files...)
	id, err := g.createDraft(r.Context(), a, d)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"draft_id": id})
}
