package sharedstate

import (
	"context"
	"errors"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/google/uuid"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/quota"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	log "github.com/sirupsen/logrus"
)

const watermarkPrefix = "shared/quota/v1/"

// Auth stores recurse into subdirectories and treat every .json file as a credential.
const watermarkFile = "quota-v1.snapshot"

type watermarkBatch struct {
	Version int            `json:"version"`
	Samples []quota.Sample `json:"samples"`
}

type watermarks struct {
	remote   Remote
	dir, run string
	seen     map[string]string
	sent     map[string]int
	saved    int
	newest   time.Time
}

func (w *watermarks) sync(ctx context.Context, h *quota.History, now time.Time) error {
	var problems []error
	if w.remote != nil {
		objects, err := w.remote.ListShared(ctx, watermarkPrefix)
		if err != nil {
			problems = append(problems, err)
		}
		cutoff := now.Add(-7 * 24 * time.Hour).UTC().Format("2006010215")
		for key := range w.seen {
			if strings.TrimPrefix(key, watermarkPrefix) < cutoff {
				delete(w.seen, key)
			}
		}
		for hour := range w.sent {
			if hour < cutoff {
				delete(w.sent, hour)
			}
		}
		for _, o := range objects {
			if strings.TrimPrefix(o.Key, watermarkPrefix) < cutoff {
				continue
			}
			if tag, ok := w.seen[o.Key]; ok && tag == o.ETag {
				continue
			}
			data, err := w.remote.GetShared(ctx, o.Key)
			if err != nil {
				problems = append(problems, err)
				continue
			}
			var b watermarkBatch
			if err := json.Unmarshal(data, &b); err != nil || b.Version != 1 {
				problems = append(problems, errors.New("invalid quota batch"))
				continue
			}
			h.Add(now, false, b.Samples...)
			w.seen[o.Key] = o.ETag
		}
	}
	local := h.Local(now)
	if len(local) == 0 {
		return errors.Join(problems...)
	}
	if w.dir != "" && (len(local) != w.saved || !local[len(local)-1].Observed.Equal(w.newest)) {
		data, err := json.Marshal(watermarkBatch{1, local})
		if err != nil {
			return err
		}
		file := filepath.Join(w.dir, watermarkFile)
		if err := os.WriteFile(file+".new", data, 0600); err != nil {
			return err
		}
		if err := os.Rename(file+".new", file); err != nil {
			return err
		}
		w.saved = len(local)
		w.newest = local[len(local)-1].Observed
	}
	if w.remote != nil {
		if w.sent == nil {
			w.sent = make(map[string]int)
		}
		hours := map[string][]quota.Sample{}
		for _, s := range local {
			key := s.Observed.UTC().Format("2006010215")
			hours[key] = append(hours[key], s)
		}
		for hour, batch := range hours {
			if w.sent[hour] == len(batch) {
				continue
			}
			data, err := json.Marshal(watermarkBatch{1, batch})
			if err != nil {
				return err
			}
			if err := w.remote.PutShared(ctx, watermarkPrefix+hour+"/"+w.run+".json", data); err != nil {
				return err
			}
			w.sent[hour] = len(batch)
		}
	}
	return errors.Join(problems...)
}

// RunWatermarks shares observations outside request handling. Each process owns its hourly objects.
func RunWatermarks(ctx context.Context, m *auth.Manager, remote Remote, dir string, poll bool) {
	w := watermarks{remote: remote, run: uuid.NewString(), seen: map[string]string{}}
	if dir != "" {
		w.dir = filepath.Join(dir, ".quota")
		if err := os.MkdirAll(w.dir, 0700); err != nil {
			log.Warnf("quota history directory: %v", err)
			return
		}
		data, err := os.ReadFile(filepath.Join(w.dir, watermarkFile))
		if err == nil {
			var b watermarkBatch
			if err := json.Unmarshal(data, &b); err != nil || b.Version != 1 {
				log.Warn("invalid local quota history")
				return
			}
			m.History.Add(time.Now(), true, b.Samples...)
		} else if !os.IsNotExist(err) {
			log.Warnf("quota history: %v", err)
			return
		}
	}
	sync := func() {
		if err := w.sync(ctx, &m.History, time.Now()); err != nil {
			log.Warnf("quota history sync: %v", err)
		}
	}
	sync()
	for {
		select {
		case <-ctx.Done():
			final, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			if err := w.sync(final, &m.History, time.Now()); err != nil {
				log.Warnf("final quota sync: %v", err)
			}
			return
		case <-time.After(time.Minute + rand.N(30*time.Second)):
			sync()
			if poll {
				if err := m.PollQuota(ctx, time.Now()); err != nil && ctx.Err() == nil {
					log.Warnf("quota refresh: %v", err)
				}
			}
		}
	}
}
