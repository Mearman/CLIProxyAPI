package helps

import "github.com/MoeForge/moego/json"

// ClaudeUsageURL is the subscription usage endpoint of Claude OAuth logins.
const ClaudeUsageURL = "https://api.anthropic.com/api/oauth/usage"

// ClaudeUsageHasHeadroom reports whether a usage response shows both account-wide windows below their limit. A missing or unreadable window counts as no headroom. Per-model windows are ignored: they do not limit the account.
func ClaudeUsageHasHeadroom(body []byte) bool {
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
