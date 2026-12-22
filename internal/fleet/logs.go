package fleet

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/MoeForge/moego/base64"
	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/regexp"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/logsync"
)

const (
	logTimeLayout = "2006-01-02 15:04:05"
	// sinceSlack widens the batch listing so that a line written in the same second as the window start is not lost to the second precision of log timestamps.
	sinceSlack = time.Minute
)

// ErrCursor reports a cursor this package did not issue.
var ErrCursor = errors.New("fleet: invalid cursor")

var (
	logHeader = regexp.MustCompile(`^\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\] \[[^\]]*\] \[([a-z]+) *\]`)
	// secretPatterns match credentials that could reach a log line through an error message.
	secretPatterns = regexp.MustCompile(`(?i)(bearer\s+|authorization:\s*|x-api-key:\s*|[?&](?:key|api_key|access_token|refresh_token)=)[A-Za-z0-9._~+/=-]{12,}|\b(sk-[A-Za-z0-9_-]{16,}|AIza[A-Za-z0-9_-]{30,}|ya29\.[A-Za-z0-9_-]{20,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})`)
)

// LogEntry is one log record: a timestamped line with the lines that continue it.
type LogEntry struct {
	Host      string    `json:"host"`
	Timestamp time.Time `json:"timestamp"`
	Level     string    `json:"level"`
	Line      string    `json:"line"`
	Source    string    `json:"source"`
}

// LogInstance names an instance a logs query covered. Source is SourceLive when it includes lines read from the instance itself.
type LogInstance struct {
	Host   string `json:"host"`
	Source string `json:"source"`
}

// Logs is the answer to a logs query, oldest entry first. NextCursor is set even when HasMore is false, so a caller can poll with it.
type Logs struct {
	Configured bool          `json:"configured"`
	Instances  []LogInstance `json:"instances"`
	Entries    []LogEntry    `json:"entries"`
	HasMore    bool          `json:"has_more"`
	NextCursor string        `json:"next_cursor"`
	Errors     []string      `json:"errors"`
}

// LogQuery selects log entries.
type LogQuery struct {
	// Host limits the query to one instance; empty means all.
	Host string
	// Window is how far back to start. A cursor takes its place.
	Window time.Duration
	Limit  int
	// Filter keeps the entries containing it, ignoring case.
	Filter string
	After  string
}

// redact removes credential-shaped strings from log text.
func redact(text string) string {
	return secretPatterns.ReplaceAllString(text, "${1}[redacted]")
}

// logPosition is how far one host has been read: Count entries of the second At, and everything before it. Counting within the second survives a line moving from the instance to the store.
type logPosition struct {
	At    int64 `json:"t"`
	Count int   `json:"n"`
}

type logCursor struct {
	Since int64                  `json:"s"`
	Hosts map[string]logPosition `json:"h"`
}

func decodeCursor(text string) (logCursor, error) {
	var cursor logCursor
	data, err := base64.RawURLEncoding.DecodeString(text)
	if err != nil {
		return cursor, ErrCursor
	}
	if err = json.Unmarshal(data, &cursor); err != nil {
		return cursor, ErrCursor
	}
	return cursor, nil
}

func encodeCursor(cursor logCursor) (string, error) {
	data, err := json.Marshal(cursor)
	if err != nil {
		return "", fmt.Errorf("fleet: encode cursor: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(data), nil
}

type rawEntry struct {
	at    time.Time
	level string
	lines []string
	live  bool
}

// logParser joins the lines of a host's stream into entries, including across batch boundaries. Lines before the first timestamp belong to an entry older than what was read and are dropped.
type logParser struct {
	zone    *time.Location
	entries []rawEntry
}

func (p *logParser) add(text string, live bool) {
	for _, line := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
		line = strings.TrimSuffix(line, "\r")
		if match := logHeader.FindStringSubmatch(line); match != nil {
			if at, err := time.ParseInLocation(logTimeLayout, match[1], p.zone); err == nil {
				p.entries = append(p.entries, rawEntry{at: at.UTC(), level: match[2], lines: []string{line}, live: live})
				continue
			}
		}
		if len(p.entries) > 0 && line != "" {
			last := &p.entries[len(p.entries)-1]
			last.lines = append(last.lines, line)
		}
	}
}

type hostEntry struct {
	LogEntry
	ordinal int
}

// selectEntries returns the entries of one host's stream that lie past position, match filter and were written at or after since. The ordinal counts every entry of a second, matching or not.
func selectEntries(host string, raw []rawEntry, since time.Time, position logPosition, filter string) []hostEntry {
	// Concurrent writers can put a line of an earlier second after a later one.
	sort.SliceStable(raw, func(i, j int) bool { return raw[i].at.Before(raw[j].at) })
	var out []hostEntry
	ordinal := 0
	for i, entry := range raw {
		if i > 0 && entry.at.Equal(raw[i-1].at) {
			ordinal++
		} else {
			ordinal = 0
		}
		second := entry.at.Unix()
		if entry.at.Before(since) || second < position.At || (second == position.At && ordinal < position.Count) {
			continue
		}
		line := redact(strings.Join(entry.lines, "\n"))
		if filter != "" && !strings.Contains(strings.ToLower(line), filter) {
			continue
		}
		source := SourceStore
		if entry.live {
			source = SourceLive
		}
		out = append(out, hostEntry{LogEntry: LogEntry{Host: host, Timestamp: entry.at, Level: entry.level, Line: line, Source: source}, ordinal: ordinal})
	}
	return out
}

// lastPosition is the position just past the last of the entries, which must be in time order.
func lastPosition(entries []rawEntry) logPosition {
	last := entries[len(entries)-1].at
	count := 0
	for i := len(entries) - 1; i >= 0 && entries[i].at.Equal(last); i-- {
		count++
	}
	return logPosition{At: last.Unix(), Count: count}
}

// zones gives the zone each instance writes its log timestamps in. An instance whose health record carries none is taken to share this one's.
func (s *Service) zones(ctx context.Context) (map[string]*time.Location, error) {
	records, _, err := s.healthRecords(ctx)
	if err != nil {
		return nil, err
	}
	out := map[string]*time.Location{}
	for host, record := range records {
		if record.UTCOffsetSeconds != nil {
			out[host] = time.FixedZone(host, *record.UTCOffsetSeconds)
		}
	}
	return out, nil
}

// Logs returns the application log entries of the selected instances in time order.
func (s *Service) Logs(ctx context.Context, query LogQuery) (Logs, error) {
	now := s.cfg.Now().UTC()
	cursor := logCursor{Since: now.Add(-query.Window).Truncate(time.Second).Unix()}
	if query.After != "" {
		var err error
		if cursor, err = decodeCursor(query.After); err != nil {
			return Logs{}, err
		}
	}
	if cursor.Hosts == nil {
		cursor.Hosts = map[string]logPosition{}
	}
	since := time.Unix(cursor.Since, 0).UTC()
	if oldest := now.Add(-MaxWindow); since.Before(oldest) {
		since = oldest
	}
	filter := strings.ToLower(query.Filter)

	out := Logs{Configured: true, Instances: []LogInstance{}, Entries: []LogEntry{}, Errors: []string{}}
	hosts, err := s.hosts(ctx, logsync.KeyPrefix, query.Host)
	if err != nil {
		return Logs{}, err
	}
	zones, err := s.zones(ctx)
	if err != nil {
		return Logs{}, err
	}
	_, _, unsynced := s.cfg.Local.sources()
	var merged []hostEntry
	// ends holds how far each fully read host got, matching entries or not.
	ends := map[string]logPosition{}
	for _, host := range hosts {
		position := cursor.Hosts[host]
		zone := zones[host]
		if zone == nil || host == s.cfg.Host {
			zone = time.Local
		}
		source := SourceStore
		var local logsync.Unsynced
		if host == s.cfg.Host && unsynced != nil {
			if local, err = unsynced(since); err != nil {
				out.Errors = append(out.Errors, host+": "+err.Error())
				local = logsync.Unsynced{}
			} else {
				source = SourceLive
			}
		}
		from := since
		if position.At > from.Unix() {
			from = time.Unix(position.At, 0).UTC()
		}
		// The listing starts at the window start, not the cursor, so that the ordinals within a second are counted over every batch holding it.
		objects, errList := s.batches(ctx, logsync.KeyPrefix, host, from.Add(-sinceSlack))
		// A read that failed may succeed later, so nothing past it is returned: the cursor must not move beyond unread lines.
		broken := errList != nil
		healthy := errList == nil
		if errList != nil {
			out.Errors = append(out.Errors, host+": "+errList.Error())
		}
		if source == SourceLive {
			kept := objects[:0:0]
			for _, object := range objects {
				if inStoreOnly(object.Key, ".log.gz", local.Batches, local.At) {
					kept = append(kept, object)
				}
			}
			objects = kept
		}
		parser := &logParser{zone: zone}
		// Batches are in the order their lines were written, so reading stops once the page is full, after one more round for lines written slightly out of order.
		full := false
		for start := 0; !broken && start < len(objects); start += fetchParallel {
			chunk := objects[start:min(start+fetchParallel, len(objects))]
			for i, result := range s.fetch(ctx, chunk) {
				if result.err != nil {
					out.Errors = append(out.Errors, host+": "+chunk[i].Key+": "+result.err.Error())
					broken, healthy = true, false
					break
				}
				// A batch that cannot be decoded never will be, so it is reported and passed over.
				text, errDecode := logsync.Decode(result.data)
				if errDecode != nil {
					out.Errors = append(out.Errors, host+": "+chunk[i].Key+": "+errDecode.Error())
					healthy = false
					continue
				}
				parser.add(text, false)
			}
			if full {
				break
			}
			full = len(selectEntries(host, append([]rawEntry(nil), parser.entries...), since, position, filter)) > query.Limit
		}
		if local.Text != "" && !broken {
			parser.add(local.Text, true)
		}
		merged = append(merged, selectEntries(host, parser.entries, since, position, filter)...)
		if healthy && !full && len(parser.entries) > 0 {
			ends[host] = lastPosition(parser.entries)
		}
		out.Instances = append(out.Instances, LogInstance{Host: host, Source: source})
	}

	sort.SliceStable(merged, func(i, j int) bool {
		a, b := merged[i], merged[j]
		if !a.Timestamp.Equal(b.Timestamp) {
			return a.Timestamp.Before(b.Timestamp)
		}
		return a.Host < b.Host
	})
	if len(merged) > query.Limit {
		out.HasMore = true
		merged = merged[:query.Limit]
	}
	for _, entry := range merged {
		out.Entries = append(out.Entries, entry.LogEntry)
		cursor.Hosts[entry.Host] = logPosition{At: entry.Timestamp.Unix(), Count: entry.ordinal + 1}
	}
	// With nothing held back for the next page, a poll need not rescan what did not match.
	if !out.HasMore {
		for host, end := range ends {
			if position := cursor.Hosts[host]; end.At > position.At || (end.At == position.At && end.Count > position.Count) {
				cursor.Hosts[host] = end
			}
		}
	}
	if out.NextCursor, err = encodeCursor(cursor); err != nil {
		return Logs{}, err
	}
	return out, nil
}
