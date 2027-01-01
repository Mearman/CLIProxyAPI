package quota

import "github.com/MoeForge/moego/json"

// HasHeadroom reports whether the provider confirmed headroom for the whole account.
func HasHeadroom(provider string, body []byte) bool {
	switch provider {
	case "claude":
		return ClaudeHasHeadroom(body)
	case "codex":
		return codexHasHeadroom(body)
	default:
		return false
	}
}

func codexHasHeadroom(body []byte) bool {
	type window struct {
		Used *float64 `json:"used_percent"`
	}
	var usage struct {
		RateLimit struct {
			Allowed      bool   `json:"allowed"`
			LimitReached *bool  `json:"limit_reached"`
			Primary      window `json:"primary_window"`
			Secondary    window `json:"secondary_window"`
		} `json:"rate_limit"`
	}
	if err := json.Unmarshal(body, &usage); err != nil {
		return false
	}
	limit := usage.RateLimit
	return limit.Allowed && limit.LimitReached != nil && !*limit.LimitReached &&
		limit.Primary.Used != nil && *limit.Primary.Used >= 0 && *limit.Primary.Used < 100 &&
		limit.Secondary.Used != nil && *limit.Secondary.Used >= 0 && *limit.Secondary.Used < 100
}

// ClaudeHasHeadroom reports whether a usage response shows both account-wide windows below their limit. A missing or unreadable window counts as no headroom. Per-model windows are ignored: they do not limit the account.
func ClaudeHasHeadroom(body []byte) bool {
	type window struct {
		Utilization *float64 `json:"utilization"`
	}
	var usage struct {
		FiveHour *window `json:"five_hour"`
		SevenDay *window `json:"seven_day"`
	}
	if err := json.Unmarshal(body, &usage); err != nil {
		return false
	}
	for _, w := range []*window{usage.FiveHour, usage.SevenDay} {
		if w == nil || w.Utilization == nil || *w.Utilization >= 100 {
			return false
		}
	}
	return true
}
