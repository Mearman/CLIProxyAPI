package fleet

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/MoeForge/moego/base64"
	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/regexp"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/logsync"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/sharedstate"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/util"
)

const (
	logTimeLayout = "2006-01-02 15:04:05"
	// sinceSlack widens the batch listing so that a line written in the same second as the window start is not lost to the second precision of log timestamps.
	sinceSlack = time.Minute

	// maxScanBatches and maxScanBytes bound the stored log one request reads, shared between the hosts it covers. minScanBatches keeps each host moving.
	maxScanBatches = 512
	maxScanBytes   = 32 << 20
	minScanBatches = 8

	// clockSkew is how far past a batch's sealing, or past now, a line's timestamp may lie.
	clockSkew = time.Minute
	// maxZoneOffset is the largest offset from UTC a zone has.
	maxZoneOffset = 14 * time.Hour
)

// ErrCursor reports a cursor this package did not issue.
var ErrCursor = errors.New("fleet: invalid cursor")

var (
	logHeader = regexp.MustCompile(`^\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\] \[[^\]]*\] \[([a-z]+) *\]`)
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

// logPosition is how far one host has been read: Count entries of the second At, and everything before it. Counting within the second survives a line moving from the instance to the store.
type logPosition struct {
	At    int64 `json:"t"`
	Count int   `json:"n"`
	// Batch names a stored batch at or before the first one holding the second At, where reading can resume.
	Batch string `json:"b,omitempty"`
}

type logCursor struct {
	Since int64                  `json:"s"`
	Hosts map[string]logPosition `json:"h"`
}

// decodeCursor reads a cursor, refusing times no cursor issued by now can hold.
func decodeCursor(text string, now time.Time) (logCursor, error) {
	var cursor logCursor
	data, err := base64.RawURLEncoding.DecodeString(text)
	if err != nil {
		return cursor, ErrCursor
	}
	if err = json.Unmarshal(data, &cursor); err != nil {
		return cursor, ErrCursor
	}
	if cursor.Since < 0 || cursor.Since > now.Add(clockSkew).Unix() {
		return cursor, ErrCursor
	}
	for _, position := range cursor.Hosts {
		// A host of unknown zone can be read as far ahead as the largest offset.
		if position.At < 0 || position.At > now.Add(maxZoneOffset+clockSkew).Unix() || position.Count < 0 {
			return cursor, ErrCursor
		}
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
	// after names the stored batch preceding the one the entry starts in, empty when there is none.
	after    string
	redacted string
}

// text is the entry as served, redacted once.
func (e *rawEntry) text() string {
	if e.redacted == "" {
		e.redacted = util.RedactLogText(strings.Join(e.lines, "\n"))
	}
	return e.redacted
}

// logParser joins the lines of a host's stream into entries, including across batch boundaries. Lines before the first timestamp belong to an entry older than what was read and are dropped.
type logParser struct {
	zone    *time.Location
	entries []rawEntry
}

// add parses text. No line can have been written after latest. With clamp, a later header is moved back to latest: it comes from another instance, whose zone or clock may be read wrongly, for one across a change of summer time. Without clamp the header is text quoted in a message, which continues the entry before it.
func (p *logParser) add(text string, live bool, after string, latest time.Time, clamp bool) {
	for _, line := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
		line = strings.TrimSuffix(line, "\r")
		if match := logHeader.FindStringSubmatch(line); match != nil {
			at, err := time.ParseInLocation(logTimeLayout, match[1], p.zone)
			if err == nil && clamp && at.After(latest) {
				// Positions count in whole seconds.
				at = latest.Truncate(time.Second)
			}
			if err == nil && !at.After(latest) {
				p.entries = append(p.entries, rawEntry{at: at.UTC(), level: match[2], lines: []string{line}, live: live, after: after})
				continue
			}
		}
		if len(p.entries) > 0 && line != "" {
			last := &p.entries[len(p.entries)-1]
			last.lines = append(last.lines, line)
			last.redacted = ""
		}
	}
}

type hostEntry struct {
	LogEntry
	ordinal int
	after   string
}

// hostRead is one host's part of a page.
type hostRead struct {
	entries []hostEntry
	// end is the position past everything read, valid when ok.
	end logPosition
	ok  bool
	// truncated reports that the read stopped at its budget with more to read.
	truncated bool
}

// selectEntries returns up to limit entries of one host's stream that lie past position, match filter and were written at or after since. The ordinal counts every entry of a second, matching or not. The stream must be in time order.
func selectEntries(host string, raw []rawEntry, since time.Time, position logPosition, filter string, limit int) []hostEntry {
	var out []hostEntry
	ordinal := 0
	// after is that of the first entry of the current second, where a position within it must resume.
	after := ""
	for i := range raw {
		entry := &raw[i]
		if i > 0 && entry.at.Equal(raw[i-1].at) {
			ordinal++
		} else {
			ordinal, after = 0, entry.after
		}
		second := entry.at.Unix()
		if entry.at.Before(since) || second < position.At || (second == position.At && ordinal < position.Count) {
			continue
		}
		line := entry.text()
		if filter != "" && !strings.Contains(strings.ToLower(line), filter) {
			continue
		}
		source := SourceStore
		if entry.live {
			source = SourceLive
		}
		out = append(out, hostEntry{LogEntry: LogEntry{Host: host, Timestamp: entry.at, Level: entry.level, Line: line, Source: source}, ordinal: ordinal, after: after})
		if len(out) == limit {
			break
		}
	}
	return out
}

// finish orders what was parsed and turns it into the host's part of the page.
func finish(host string, raw []rawEntry, since time.Time, position logPosition, filter string, limit int, truncated bool) hostRead {
	// Concurrent writers can put a line of an earlier second after a later one.
	sort.SliceStable(raw, func(i, j int) bool { return raw[i].at.Before(raw[j].at) })
	out := hostRead{truncated: truncated}
	if len(raw) > 0 {
		last := len(raw) - 1
		first := last
		for first > 0 && raw[first-1].at.Equal(raw[last].at) {
			first--
		}
		out.ok = true
		out.end = logPosition{At: raw[last].at.Unix(), Count: last - first + 1, Batch: raw[first].after}
		// The rest of the last second may be unread, so it is left for the next page, unless that would leave the cursor where it is.
		if truncated && out.end.At > max(position.At, since.Unix()) {
			out.end.Count = 0
			raw = raw[:first]
		}
	}
	out.entries = selectEntries(host, raw, since, position, filter, limit)
	return out
}

type logRead struct {
	host     string
	zone     *time.Location
	latest   time.Time
	since    time.Time
	position logPosition
	filter   string
	limit    int
	batches  int
	bytes    int
}

// readHost reads one host's batches and then its unsynced local text, stopping once the page is full or the budget is spent. A batch that could not be fetched may be later, so nothing past it is read and the returned end is not valid.
func (s *Service) readHost(ctx context.Context, read logRead, objects []sharedstate.Object, local logsync.Unsynced, problems *[]string) hostRead {
	parser := &logParser{zone: read.zone}
	floor := max(read.position.At, read.since.Unix())
	previous := read.position.Batch
	count, size, counted, matches, undecodable := 0, 0, 0, 0, 0
	full, truncated, broken := false, false, false
	var errDecoded error
scan:
	for start := 0; start < len(objects); start += fetchParallel {
		chunk := objects[start:min(start+fetchParallel, len(objects))]
		for i, result := range s.fetch(ctx, chunk) {
			if result.err != nil {
				*problems = append(*problems, problem(read.host, "a log batch could not be fetched", result.err))
				broken = true
				break scan
			}
			name := strings.TrimSuffix(chunk[i].Key[strings.LastIndexByte(chunk[i].Key, '/')+1:], ".log.gz")
			// A batch that cannot be decoded never will be, so it is reported and passed over.
			text, errDecode := logsync.Decode(result.data)
			if errDecode != nil {
				undecodable, errDecoded = undecodable+1, errDecode
				continue
			}
			latest, own := read.latest, read.host == s.cfg.Host
			if nanos, errParse := strconv.ParseInt(strings.Split(name, "-")[0], 10, 64); errParse == nil {
				sealed := time.Unix(0, nanos)
				if own {
					sealed = sealed.Add(clockSkew)
				}
				if sealed.Before(latest) {
					latest = sealed
				}
			}
			parser.add(text, false, previous, latest, !own)
			previous = name
			count, size = count+1, size+len(text)
			more := start+i+1 < len(objects)
			if more && (count >= read.batches || size >= read.bytes) && len(parser.entries) > 0 && parser.entries[len(parser.entries)-1].at.Unix() > floor {
				truncated = true
				break scan
			}
		}
		if full {
			break
		}
		// The last entry may still be continued, so it is not counted yet. Batches are in the order their lines were written, so one more round is read for lines written slightly out of order.
		for ; counted < len(parser.entries)-1; counted++ {
			entry := &parser.entries[counted]
			if !entry.at.Before(read.since) && entry.at.Unix() > read.position.At && (read.filter == "" || strings.Contains(strings.ToLower(entry.text()), read.filter)) {
				matches++
			}
		}
		full = matches > read.limit
	}
	if undecodable > 0 {
		*problems = append(*problems, problem(read.host, strconv.Itoa(undecodable)+" log batches could not be decoded", errDecoded))
	}
	// The local text follows the stored batches, so it is only read once they all have been.
	if local.Text != "" && !broken && !truncated {
		parser.add(local.Text, true, "", read.latest, false)
		truncated = local.Truncated
	}
	out := finish(read.host, parser.entries, read.since, read.position, read.filter, read.limit+1, truncated)
	out.ok = out.ok && !broken
	return out
}

// zones gives the zone each instance writes its log timestamps in. An instance whose health record carries none is taken to share this one's.
func (s *Service) zones(ctx context.Context) (map[string]*time.Location, error) {
	records, _, err := s.healthRecords(ctx)
	if err != nil {
		return nil, err
	}
	out := map[string]*time.Location{}
	for host, record := range records {
		if offset := record.UTCOffsetSeconds; offset != nil && time.Duration(*offset)*time.Second <= maxZoneOffset && time.Duration(*offset)*time.Second >= -maxZoneOffset {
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
		if cursor, err = decodeCursor(query.After, now); err != nil {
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
	reads := map[string]hostRead{}
	batches := max(s.maxBatches/len(hosts), minScanBatches)
	for _, host := range hosts {
		if err = ctx.Err(); err != nil {
			return Logs{}, err
		}
		position := cursor.Hosts[host]
		zone := zones[host]
		// Without a known zone a line may be stamped as far ahead as the largest offset.
		latest := now.Add(clockSkew)
		if host == s.cfg.Host {
			zone = time.Local
		} else if zone == nil {
			zone, latest = time.Local, now.Add(maxZoneOffset)
		}
		from := since
		if position.At > from.Unix() {
			from = time.Unix(position.At, 0).UTC()
		}
		source := SourceStore
		var local logsync.Unsynced
		if host == s.cfg.Host && unsynced != nil {
			if local, err = unsynced(from.Add(-sinceSlack)); err != nil {
				out.Errors = append(out.Errors, problem(host, "the local log could not be read", err))
				local = logsync.Unsynced{}
			} else {
				source = SourceLive
			}
		}
		// The listing starts before the cursor, so that the ordinals within a second are counted over every batch holding it.
		objects, errList := s.batches(ctx, logsync.KeyPrefix, host, from.Add(-sinceSlack))
		if errList != nil {
			out.Errors = append(out.Errors, problem(host, "the log could not be listed", errList))
		}
		kept := objects[:0:0]
		for _, object := range objects {
			name := strings.TrimSuffix(object.Key[strings.LastIndexByte(object.Key, '/')+1:], ".log.gz")
			if name >= position.Batch && (source != SourceLive || inStoreOnly(object.Key, ".log.gz", local.Batches, local.At)) {
				kept = append(kept, object)
			}
		}
		out.Instances = append(out.Instances, LogInstance{Host: host, Source: source})
		if errList != nil {
			// The local lines follow what could not be listed, so returning them would move the cursor past it.
			continue
		}
		read := s.readHost(ctx, logRead{host: host, zone: zone, latest: latest, since: since, position: position, filter: filter, limit: query.Limit, batches: batches, bytes: maxScanBytes / len(hosts)}, kept, local, &out.Errors)
		reads[host] = read
		merged = append(merged, read.entries...)
		out.HasMore = out.HasMore || (read.truncated && read.ok)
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
	emitted := map[string]int{}
	for _, entry := range merged {
		out.Entries = append(out.Entries, entry.LogEntry)
		emitted[entry.Host]++
		cursor.Hosts[entry.Host] = logPosition{At: entry.Timestamp.Unix(), Count: entry.ordinal + 1, Batch: entry.after}
	}
	// A host with nothing held back moves past everything read, matching or not, so that the next page does not read it again.
	for host, read := range reads {
		if !read.ok || emitted[host] < len(read.entries) {
			continue
		}
		if position := cursor.Hosts[host]; read.end.At > position.At || (read.end.At == position.At && read.end.Count >= position.Count) {
			cursor.Hosts[host] = read.end
		}
	}
	if out.NextCursor, err = encodeCursor(cursor); err != nil {
		return Logs{}, err
	}
	return out, nil
}
