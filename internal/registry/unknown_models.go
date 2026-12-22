package registry

import (
	"sync"
	"time"
)

// UnknownModelWindow is how far back refusals of unroutable models are counted, at a resolution of one minute.
const UnknownModelWindow = time.Hour

const unknownModelBuckets = int64(UnknownModelWindow / time.Minute)

// UnknownModels summarises the requests refused within UnknownModelWindow because no provider serves their model. Model and At describe the latest one and are zero when Count is.
type UnknownModels struct {
	Count int
	Model string
	At    time.Time
}

// UnknownModelLog counts refusals in one bucket per minute, so its size does not grow with traffic.
type UnknownModelLog struct {
	mu      sync.Mutex
	buckets [unknownModelBuckets]struct {
		minute int64
		count  int
	}
	model string
	at    time.Time
}

// Note records one refusal of model at the given time.
func (l *UnknownModelLog) Note(model string, at time.Time) {
	minute := at.Unix() / 60
	l.mu.Lock()
	defer l.mu.Unlock()
	bucket := &l.buckets[minute%unknownModelBuckets]
	if bucket.minute != minute {
		bucket.minute, bucket.count = minute, 0
	}
	bucket.count++
	l.model, l.at = model, at.UTC()
}

// Recent reports the refusals within the window ending at now.
func (l *UnknownModelLog) Recent(now time.Time) UnknownModels {
	oldest := now.Unix()/60 - unknownModelBuckets
	l.mu.Lock()
	defer l.mu.Unlock()
	var out UnknownModels
	for _, bucket := range l.buckets {
		if bucket.minute > oldest {
			out.Count += bucket.count
		}
	}
	if out.Count > 0 {
		out.Model, out.At = l.model, l.at
	}
	return out
}

// UnknownModelRefusals is the log of this process's refusals.
var UnknownModelRefusals UnknownModelLog
