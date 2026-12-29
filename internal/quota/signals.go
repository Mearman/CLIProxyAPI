package quota

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/MoeForge/moego/ojson"
)

// Passive converts unified fractions and Codex percentages to the same units.
func Passive(base Sample, headers map[string]string) []Sample {
	var out []Sample
	for k, v := range headers {
		key := strings.ToLower(k)
		var reset string
		scale := 1.
		switch {
		case strings.HasPrefix(key, "anthropic-ratelimit-unified-") && strings.HasSuffix(key, "-utilization"):
			prefix := strings.TrimSuffix(key, "-utilization")
			switch strings.TrimPrefix(prefix, "anthropic-ratelimit-unified-") {
			case "5h":
				base.Kind = "session"
			case "7d":
				base.Kind = "weekly"
			default:
				continue
			}
			scale = 100
			reset = headers[http.CanonicalHeaderKey(prefix+"-reset")]
		case strings.HasPrefix(key, "x-codex-") && strings.HasSuffix(key, "-used-percent"):
			prefix := strings.TrimSuffix(key, "-used-percent")
			name := strings.TrimPrefix(prefix, "x-codex-")
			switch {
			case strings.HasSuffix(name, "primary"):
				base.Kind = "session"
				name = strings.TrimSuffix(name, "primary")
			case strings.HasSuffix(name, "secondary"):
				base.Kind = "weekly"
				name = strings.TrimSuffix(name, "secondary")
			default:
				continue
			}
			base.Scope = strings.TrimSuffix(strings.TrimPrefix(name, "additional-"), "-")
			reset = headers[http.CanonicalHeaderKey(prefix+"-reset-at")]
			if plan := headers["X-Codex-Plan-Type"]; plan != "" {
				base.Plan = plan
			}
		default:
			continue
		}
		used, err := strconv.ParseFloat(v, 64)
		if err != nil {
			continue
		}
		unix, err := strconv.ParseInt(reset, 10, 64)
		if err != nil {
			continue
		}
		base.Used = used * scale
		base.Reset = time.Unix(unix, 0).UTC()
		out = append(out, base)
	}
	return out
}

// Active decodes only quota fields from a successful OAuth usage response.
func Active(base Sample, body []byte) []Sample {
	var out []Sample
	add := func(kind, scope string, used, reset ojson.Result) {
		if !used.Exists() || used.Type == ojson.Null || !reset.Exists() {
			return
		}
		s := base
		s.Kind, s.Scope = kind, scope
		var err error
		s.Used, err = strconv.ParseFloat(used.String(), 64)
		if err != nil {
			return
		}
		if base.Provider == "claude" {
			s.Reset, err = time.Parse(time.RFC3339, reset.String())
			if err != nil {
				return
			}
		} else {
			s.Reset = time.Unix(reset.Int(), 0).UTC()
		}
		out = append(out, s)
	}
	get := func(key string) ojson.Result { return ojson.GetBytesNoCopy(body, key) }
	if base.Provider == "claude" {
		add("session", "", get("five_hour.utilization"), get("five_hour.resets_at"))
		add("weekly", "", get("seven_day.utilization"), get("seven_day.resets_at"))
		get("limits").ForEach(func(_, v ojson.Result) bool {
			scope := v.Get("scope.model.display_name").String()
			if v.Get("kind").String() == "weekly_scoped" && scope != "" {
				add("weekly", scope, v.Get("percent"), v.Get("resets_at"))
			}
			return true
		})
	} else if base.Provider == "codex" {
		if plan := get("plan_type").String(); plan != "" {
			base.Plan = plan
		}
		read := func(root ojson.Result, scope string) {
			for key, kind := range map[string]string{"primary_window": "session", "secondary_window": "weekly"} {
				window := root.Get(key)
				add(kind, scope, window.Get("used_percent"), window.Get("reset_at"))
			}
		}
		read(get("rate_limit"), "")
		get("additional_rate_limits").ForEach(func(_, v ojson.Result) bool {
			if scope := v.Get("limit_name").String(); scope != "" {
				read(v.Get("rate_limit"), scope)
			}
			return true
		})
	}
	return out
}
