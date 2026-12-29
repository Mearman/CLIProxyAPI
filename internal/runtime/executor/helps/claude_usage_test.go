package helps

import "testing"

func TestClaudeUsageHasHeadroomNeedsEveryAccountWindow(t *testing.T) {
	for body, want := range map[string]bool{
		`{"five_hour":{"utilization":0},"seven_day":{"utilization":20.1}}`:                                    true,
		`{"five_hour":{"utilization":0},"seven_day":{"utilization":20},"seven_day_opus":{"utilization":100}}`: true,
		`{"five_hour":{"utilization":100},"seven_day":{"utilization":20}}`:                                    false,
		`{"five_hour":{"utilization":0},"seven_day":{"utilization":100}}`:                                     false,
		`{"five_hour":{"utilization":0}}`:                                                                     false,
		`{"five_hour":{},"seven_day":{}}`:                                                                     false,
		`not json`:                                                                                            false,
	} {
		if got := ClaudeUsageHasHeadroom([]byte(body)); got != want {
			t.Errorf("ClaudeUsageHasHeadroom(%s) = %v, want %v", body, got, want)
		}
	}
}
