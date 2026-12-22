package policy

import (
	"errors"
	"math"
	"sync"
	"time"
)

// Limit is a token bucket: Burst tokens of capacity, refilled at Rate tokens
// every Per.
type Limit struct {
	Rate  float64
	Per   time.Duration
	Burst int
}

// Limiter keeps one token bucket per key.
type Limiter struct {
	perSecond float64
	burst     float64
	now       func() time.Time

	mu        sync.Mutex
	buckets   map[string]*bucket
	lastSweep time.Time
}

type bucket struct {
	tokens float64
	seen   time.Time
}

// sweepThreshold is the number of buckets above which idle ones are dropped.
const sweepThreshold = 4096

// NewLimiter returns a Limiter for l.
func NewLimiter(l Limit, now func() time.Time) (*Limiter, error) {
	if l.Rate <= 0 {
		return nil, errors.New("rate must be positive")
	}
	if l.Per <= 0 {
		l.Per = time.Second
	}
	perSecond := l.Rate / l.Per.Seconds()
	burst := float64(l.Burst)
	if l.Burst <= 0 {
		burst = math.Max(1, math.Ceil(l.Rate))
	}
	if now == nil {
		now = time.Now
	}
	return &Limiter{perSecond: perSecond, burst: burst, now: now, buckets: map[string]*bucket{}}, nil
}

// Allow takes one token from the bucket for key. When the bucket is empty it
// reports how long until a token is available.
func (l *Limiter) Allow(key string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	b, ok := l.buckets[key]
	if !ok {
		l.sweepLocked(now)
		b = &bucket{tokens: l.burst, seen: now}
		l.buckets[key] = b
	} else {
		l.refill(b, now)
	}
	if b.tokens >= 1 {
		b.tokens--
		return true, 0
	}
	wait := time.Duration((1 - b.tokens) / l.perSecond * float64(time.Second))
	return false, wait
}

func (l *Limiter) refill(b *bucket, now time.Time) {
	if elapsed := now.Sub(b.seen).Seconds(); elapsed > 0 {
		b.tokens = math.Min(l.burst, b.tokens+elapsed*l.perSecond)
		b.seen = now
	}
}

// sweepLocked drops buckets that have refilled completely. A full bucket
// behaves exactly like a missing one, so this loses no state; it only bounds
// memory when keys (tool names, for instance) are chosen by callers.
func (l *Limiter) sweepLocked(now time.Time) {
	if len(l.buckets) < sweepThreshold {
		return
	}
	fillTime := time.Duration(l.burst / l.perSecond * float64(time.Second))
	if now.Sub(l.lastSweep) < fillTime/4 {
		return
	}
	l.lastSweep = now
	for key, b := range l.buckets {
		l.refill(b, now)
		if b.tokens >= l.burst {
			delete(l.buckets, key)
		}
	}
}

// Len returns the number of live buckets.
func (l *Limiter) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.buckets)
}
