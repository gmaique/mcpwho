package session

import (
	"fmt"
	"testing"
	"time"

	"github.com/gmaique/mcpwho/internal/mcp"
)

func TestStore(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	clock := func() time.Time { return now }
	s := NewStore(time.Hour, 3, clock)

	alice := Binding{Principal: "alice", Client: &mcp.ClientInfo{Name: "ide"}}
	if _, created := s.Bind("up", "s1", alice); !created {
		t.Fatal("first bind must create")
	}
	got, ok := s.Lookup("up", "s1")
	if !ok || got.Principal != "alice" || got.Client.Name != "ide" {
		t.Fatalf("lookup = %+v, %v", got, ok)
	}

	// The first owner keeps the session.
	existing, created := s.Bind("up", "s1", Binding{Principal: "mallory"})
	if created || existing.Principal != "alice" {
		t.Fatalf("rebind = %+v, created = %v", existing, created)
	}

	// The same id on another upstream is another session.
	if _, ok := s.Lookup("other", "s1"); ok {
		t.Fatal("session ids must be scoped to their upstream")
	}

	// Use extends the lifetime; idleness ends it.
	now = now.Add(50 * time.Minute)
	if _, ok := s.Lookup("up", "s1"); !ok {
		t.Fatal("session expired early")
	}
	now = now.Add(50 * time.Minute)
	if _, ok := s.Lookup("up", "s1"); !ok {
		t.Fatal("lookup did not extend the lifetime")
	}
	now = now.Add(61 * time.Minute)
	if _, ok := s.Lookup("up", "s1"); ok {
		t.Fatal("idle session did not expire")
	}
	if _, created := s.Bind("up", "s1", Binding{Principal: "bob"}); !created {
		t.Fatal("an expired session id can be bound again")
	}
}

func TestStoreEvictsLeastRecentlyUsed(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	s := NewStore(time.Hour, 3, func() time.Time { return now })
	for i := range 3 {
		s.Bind("up", fmt.Sprintf("s%d", i), Binding{Principal: "p"})
	}
	s.Lookup("up", "s0")
	s.Bind("up", "s3", Binding{Principal: "p"})

	if s.Len() != 3 {
		t.Fatalf("len = %d, want the cap of 3", s.Len())
	}
	if _, ok := s.Lookup("up", "s1"); ok {
		t.Error("s1 was the least recently used and should be gone")
	}
	for _, id := range []string{"s0", "s2", "s3"} {
		if _, ok := s.Lookup("up", id); !ok {
			t.Errorf("%s should have survived", id)
		}
	}
}
