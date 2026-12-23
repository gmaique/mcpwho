// Package session binds the Mcp-Session-Id of pre-2026-07-28 revisions to
// the identity that created the session.
//
// In those revisions a session id is the only thing tying later requests to
// an initialize. Without a binding, a second caller holding a valid token of
// its own could present the first caller's session id and act inside that
// session. The store remembers who opened each session so the proxy can
// refuse that.
package session

import (
	"container/list"
	"sync"
	"time"

	"github.com/gmaique/mcpwho/internal/mcp"
)

// Binding is what is remembered about a session.
type Binding struct {
	// Principal is identity.Identity.Key() of the caller that initialized
	// the session.
	Principal string
	// Client is the clientInfo declared at initialize, if any.
	Client *mcp.ClientInfo
	// Credential names the upstream credential the session was opened with.
	// An upstream session belongs to the account that initialized it, so
	// every later request of the session has to use the same one.
	Credential string
	// State is whatever else the proxy keeps for the session. It is shared by
	// every copy of the binding.
	State any
}

type entry struct {
	key     string
	binding Binding
	expires time.Time
}

// Store is a bounded, expiring map from session to Binding. When full, the
// least recently used session is forgotten; its client then gets "session
// not found" and has to initialize again.
type Store struct {
	ttl time.Duration
	max int
	now func() time.Time

	mu      sync.Mutex
	entries map[string]*list.Element
	order   *list.List
}

// NewStore returns a Store. Sessions expire ttl after their last use.
func NewStore(ttl time.Duration, max int, now func() time.Time) *Store {
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	if max <= 0 {
		max = 100_000
	}
	if now == nil {
		now = time.Now
	}
	return &Store{ttl: ttl, max: max, now: now, entries: map[string]*list.Element{}, order: list.New()}
}

func storeKey(upstream, sessionID string) string { return upstream + "\x00" + sessionID }

// Bind records that principal owns the session. An existing binding is left
// untouched and returned with false: the first owner keeps the session.
func (s *Store) Bind(upstream, sessionID string, b Binding) (Binding, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	key := storeKey(upstream, sessionID)
	now := s.now()
	if el, ok := s.entries[key]; ok {
		e := el.Value.(*entry)
		if now.Before(e.expires) {
			return e.binding, false
		}
		s.removeLocked(el)
	}
	for len(s.entries) >= s.max {
		s.removeLocked(s.order.Back())
	}
	s.entries[key] = s.order.PushFront(&entry{key: key, binding: b, expires: now.Add(s.ttl)})
	return b, true
}

// Lookup returns the binding of a live session and extends its lifetime.
func (s *Store) Lookup(upstream, sessionID string) (Binding, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	el, ok := s.entries[storeKey(upstream, sessionID)]
	if !ok {
		return Binding{}, false
	}
	e := el.Value.(*entry)
	now := s.now()
	if !now.Before(e.expires) {
		s.removeLocked(el)
		return Binding{}, false
	}
	e.expires = now.Add(s.ttl)
	s.order.MoveToFront(el)
	return e.binding, true
}

func (s *Store) removeLocked(el *list.Element) {
	delete(s.entries, el.Value.(*entry).key)
	s.order.Remove(el)
}

// Len returns the number of stored sessions, expired ones included until
// they are next touched.
func (s *Store) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.entries)
}
