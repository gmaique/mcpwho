package proxy

import (
	"net/http"
	"strconv"
	"sync"
	"time"
)

// Credential is one of the proxy's own credentials for an upstream: the
// headers that authenticate one account there.
type Credential struct {
	// Name identifies the credential in the audit log and in metrics. It is
	// empty for an upstream configured with a single unnamed credential.
	Name    string
	Headers http.Header
}

// Results of sending a call with a credential, used as a metric label.
const (
	CredentialOK          = "ok"
	CredentialRateLimited = "rate_limited"
	CredentialRejected    = "rejected"
)

// DefaultCredentialCooldown is how long a credential is set aside after the
// upstream refused it without saying for how long.
const DefaultCredentialCooldown = time.Minute

// maxCredentialCooldown bounds what an upstream's Retry-After can ask for, so
// a mistaken or hostile value cannot take a credential out for days.
const maxCredentialCooldown = time.Hour

// credentialPool spreads calls over the credentials of one upstream. Calls
// take the credentials in turn; one the upstream answered 429, 401 or 403 to
// is set aside for a while and the others carry the load meanwhile.
type credentialPool struct {
	creds    []Credential
	cooldown time.Duration
	now      func() time.Time

	mu    sync.Mutex
	next  int
	until []time.Time
}

func newCredentialPool(creds []Credential, cooldown time.Duration, now func() time.Time) *credentialPool {
	if len(creds) == 0 {
		creds = []Credential{{}}
	}
	if cooldown <= 0 {
		cooldown = DefaultCredentialCooldown
	}
	if now == nil {
		now = time.Now
	}
	return &credentialPool{creds: creds, cooldown: cooldown, now: now, until: make([]time.Time, len(creds))}
}

// pick returns the next credential in turn that is not set aside and was not
// tried yet for this call. When every remaining one is set aside it returns
// the one that comes back soonest, but only for a call's first attempt: a
// call that has already been refused once does not go on to hammer accounts
// known to be limited.
func (p *credentialPool) pick(tried map[int]bool) (int, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()

	now := p.now()
	n := len(p.creds)
	soonest := -1
	for offset := 0; offset < n; offset++ {
		i := (p.next + offset) % n
		if tried[i] {
			continue
		}
		if !now.Before(p.until[i]) {
			p.next = (i + 1) % n
			return i, true
		}
		if soonest < 0 || p.until[i].Before(p.until[soonest]) {
			soonest = i
		}
	}
	if soonest >= 0 && len(tried) == 0 {
		return soonest, true
	}
	return 0, false
}

// hasUntried reports whether a call that was just refused has another
// credential to go to: one it has not tried and that is not set aside. It
// does not take a turn in the rotation.
func (p *credentialPool) hasUntried(tried map[int]bool) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	for i := range p.creds {
		if !tried[i] && !now.Before(p.until[i]) {
			return true
		}
	}
	return false
}

// index finds a credential by name, for calls pinned to the one their
// session was opened with.
func (p *credentialPool) index(name string) (int, bool) {
	for i, c := range p.creds {
		if c.Name == name {
			return i, true
		}
	}
	return 0, false
}

// setAside keeps a credential out of rotation for d, or for the pool's
// default when the upstream gave no usable duration.
func (p *credentialPool) setAside(i int, d time.Duration) {
	if d <= 0 {
		d = p.cooldown
	}
	if d > maxCredentialCooldown {
		d = maxCredentialCooldown
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if until := p.now().Add(d); until.After(p.until[i]) {
		p.until[i] = until
	}
}

// retryAfter reads a Retry-After header in either of its two forms. Zero
// means the header was absent or unusable.
func retryAfter(h http.Header, now time.Time) time.Duration {
	value := h.Get("Retry-After")
	if value == "" {
		return 0
	}
	if seconds, err := strconv.Atoi(value); err == nil {
		if seconds <= 0 {
			return 0
		}
		return time.Duration(seconds) * time.Second
	}
	if at, err := http.ParseTime(value); err == nil && at.After(now) {
		return at.Sub(now)
	}
	return 0
}
