// Package quota estimates demand from independent, reset-bounded observations.
package quota

import (
	"math"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	// FreshFor bounds the age of evidence used for selection and lending.
	FreshFor = 15 * time.Minute
	week     = 7 * 24 * time.Hour
)

// Sample holds one measured percentage. Scope is empty for an account-wide window.
type Sample struct {
	Account  string    `json:"account"`
	Provider string    `json:"provider"`
	Plan     string    `json:"plan,omitempty"`
	Scope    string    `json:"scope,omitempty"`
	Kind     string    `json:"kind"`
	Observed time.Time `json:"observed_at"`
	Reset    time.Time `json:"resets_at"`
	Used     float64   `json:"used_percent"`
	Repo     string    `json:"repo,omitempty"`
	Project  string    `json:"project,omitempty"`
}

type series struct{ account, kind, scope string }

// History keeps a week of ordered observations per account and scope. Its zero value is usable.
type History struct {
	mu    sync.RWMutex
	data  map[series][]Sample
	local []Sample
}

// Add deduplicates concurrent reports and ignores invalid windows.
func (h *History) Add(now time.Time, local bool, samples ...Sample) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.data == nil {
		h.data = make(map[series][]Sample)
	}
	for _, s := range samples {
		if s.Account == "" || s.Kind != "session" && s.Kind != "weekly" || s.Used < 0 || s.Used > 100 || math.IsNaN(s.Used) || !s.Reset.After(s.Observed) || s.Observed.After(now) || now.Sub(s.Observed) > week {
			continue
		}
		k := series{s.Account, s.Kind, s.Scope}
		a := h.data[k]
		i, found := slices.BinarySearchFunc(a, s, func(a, b Sample) int { return a.Observed.Compare(b.Observed) })
		if found {
			continue
		}
		a = slices.Insert(a, i, s)
		h.data[k] = a[sort.Search(len(a), func(i int) bool { return now.Sub(a[i].Observed) <= week }):]
		if local {
			h.local = append(h.local, s)
		}
	}
}

// Local returns the observations made here since the start of the retention period.
func (h *History) Local(now time.Time) []Sample {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.local = slices.DeleteFunc(h.local, func(s Sample) bool { return now.Sub(s.Observed) > week })
	return slices.Clone(h.local)
}

// Window is a v1 HTTP quota window with additional forecast evidence in percentage points.
type Window struct {
	ID        string    `json:"id"`
	Kind      string    `json:"kind"`
	Label     string    `json:"label"`
	Used      float64   `json:"usedPercent"`
	Reset     time.Time `json:"resetsAt"`
	Observed  time.Time `json:"observedAt"`
	Scope     string    `json:"scope,omitempty"`
	Burn      float64   `json:"burnPerHour"`
	Day       float64   `json:"burn24h"`
	Week      float64   `json:"burn7d"`
	Seasonal  float64   `json:"weekdayHourBurn"`
	Horizon   float64   `json:"hoursToReset"`
	Remaining float64   `json:"remainingPercent"`
	Forecast  float64   `json:"forecastDemand"`
	Evidence  bool      `json:"hasTrend"`
}

type rate struct{ used, hours float64 }

func (r rate) value() float64 {
	if r.hours == 0 {
		return 0
	}
	return r.used / r.hours
}

func forecast(a []Sample, now time.Time) Window {
	s := a[len(a)-1]
	id := s.Kind
	if s.Scope != "" {
		id += "/" + s.Scope
	}
	w := Window{ID: id, Kind: s.Kind, Label: id, Used: s.Used, Reset: s.Reset, Observed: s.Observed, Scope: s.Scope, Horizon: s.Reset.Sub(now).Hours(), Remaining: 100 - s.Used}
	var day, weekly, season, current rate
	for i := len(a) - 1; i > 0; i-- {
		x, y := a[i-1], a[i]
		if now.Sub(x.Observed) > week {
			break
		}
		if !x.Reset.Equal(y.Reset) || y.Used < x.Used {
			continue
		}
		dt := y.Observed.Sub(x.Observed).Hours()
		delta := y.Used - x.Used
		add := func(r *rate) { r.used += delta; r.hours += dt }
		add(&weekly)
		if now.Sub(y.Observed) <= 24*time.Hour {
			add(&day)
		}
		if y.Observed.UTC().Hour() == now.UTC().Hour() && (y.Observed.UTC().Weekday()%6 == 0) == (now.UTC().Weekday()%6 == 0) {
			add(&season)
		}
		if y.Reset.Equal(s.Reset) && now.Sub(y.Observed) <= time.Hour {
			add(&current)
		}
	}
	w.Burn, w.Day, w.Week, w.Seasonal = current.value(), day.value(), weekly.value(), season.value()
	w.Evidence = weekly.hours > 0
	w.Forecast = max(w.Day, w.Week, w.Seasonal, w.Burn) * w.Horizon
	return w
}

// Windows reports fresh windows in stable order, filtering model-specific limits when a model is supplied.
func (h *History) Windows(account, model string, now time.Time) []Window {
	h.mu.RLock()
	defer h.mu.RUnlock()
	windows := []Window{}
	for k, a := range h.data {
		if k.account != account || len(a) == 0 || model != "" && k.scope != "" && !strings.Contains(strings.ToLower(model), strings.ToLower(k.scope)) {
			continue
		}
		last := a[len(a)-1]
		if last.Observed.After(now) || now.Sub(last.Observed) > FreshFor || !last.Reset.After(now) {
			continue
		}
		windows = append(windows, forecast(a, now))
	}
	slices.SortFunc(windows, func(a, b Window) int { return strings.Compare(a.ID, b.ID) })
	return windows
}

// Score uses the tightest applicable budget per hour through reset.
func Score(windows []Window) float64 {
	score := math.Inf(1)
	for _, w := range windows {
		score = min(score, (w.Remaining-w.Forecast)/w.Horizon)
	}
	return score
}
