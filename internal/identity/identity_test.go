package identity

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/gmaique/mcpwho/internal/jwks"
)

func TestFromClaims(t *testing.T) {
	tests := []struct {
		name    string
		claims  map[string]any
		mapping ClaimMapping
		want    Identity
		wantErr string
	}{
		{
			name:   "client_id and sub",
			claims: map[string]any{"iss": "https://idp.example.com", "client_id": "support-bot", "sub": "alice", "scope": "mcp:read mcp:call", "jti": "t1"},
			want:   Identity{Agent: "support-bot", User: "alice", Issuer: "https://idp.example.com", Scopes: []string{"mcp:read", "mcp:call"}, TokenID: "t1"},
		},
		{
			name:   "azp when client_id is absent",
			claims: map[string]any{"azp": "ide-agent", "sub": "bob"},
			want:   Identity{Agent: "ide-agent", User: "bob"},
		},
		{
			name:   "client_id wins over azp",
			claims: map[string]any{"client_id": "a", "azp": "b", "sub": "bob"},
			want:   Identity{Agent: "a", User: "bob"},
		},
		{
			name: "nested act chain, current actor first",
			claims: map[string]any{
				"client_id": "orchestrator", "sub": "alice",
				"act": map[string]any{"sub": "orchestrator", "act": map[string]any{"sub": "planner", "act": map[string]any{"client_id": "frontend"}}},
			},
			want: Identity{Agent: "orchestrator", User: "alice", Actors: []string{"orchestrator", "planner", "frontend"}},
		},
		{
			name:    "dotted path into act",
			claims:  map[string]any{"sub": "alice", "act": map[string]any{"sub": "worker"}},
			mapping: ClaimMapping{Agent: []string{"client_id", "act.sub"}, User: "sub", Scope: "scp"},
			want:    Identity{Agent: "worker", User: "alice", Actors: []string{"worker"}},
		},
		{
			name:    "scope as array",
			claims:  map[string]any{"client_id": "a", "sub": "u", "scp": []any{"x", "y"}},
			mapping: ClaimMapping{Agent: []string{"client_id"}, User: "sub", Scope: "scp"},
			want:    Identity{Agent: "a", User: "u", Scopes: []string{"x", "y"}},
		},
		{
			name:    "no agent claim",
			claims:  map[string]any{"sub": "alice"},
			wantErr: "agent claims",
		},
		{
			name:    "no user claim",
			claims:  map[string]any{"client_id": "a"},
			wantErr: `"sub"`,
		},
		{
			name:    "agent claim of the wrong type",
			claims:  map[string]any{"client_id": 42, "sub": "alice"},
			wantErr: "agent claims",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mapping := tt.mapping
			if len(mapping.Agent) == 0 {
				mapping = DefaultClaimMapping()
			}
			got, err := FromClaims(tt.claims, mapping)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want one mentioning %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got  %+v\nwant %+v", got, tt.want)
			}
		})
	}
}

func TestActorChainDepthIsBounded(t *testing.T) {
	var act any
	for range 100 {
		act = map[string]any{"sub": "x", "act": act}
	}
	id, err := FromClaims(map[string]any{"client_id": "a", "sub": "u", "act": act}, DefaultClaimMapping())
	if err != nil {
		t.Fatal(err)
	}
	if len(id.Actors) != maxActorDepth {
		t.Fatalf("actors = %d, want the cap of %d", len(id.Actors), maxActorDepth)
	}
}

func TestHasScopes(t *testing.T) {
	id := Identity{Scopes: []string{"a", "b"}}
	if missing := id.HasScopes([]string{"a"}); missing != nil {
		t.Errorf("missing = %v, want none", missing)
	}
	if missing := id.HasScopes([]string{"a", "c"}); !reflect.DeepEqual(missing, []string{"c"}) {
		t.Errorf("missing = %v, want [c]", missing)
	}
}

func TestKeySeparatesPrincipals(t *testing.T) {
	a := Identity{Issuer: "i", Agent: "ab", User: "c"}
	b := Identity{Issuer: "i", Agent: "a", User: "bc"}
	if a.Key() == b.Key() {
		t.Fatal("distinct principals must not share a key")
	}
}

func TestAssertionSignAndVerify(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	clock := func() time.Time { return now }
	signer, err := NewSigner(nil, "https://mcp.example.com", time.Minute, clock)
	if err != nil {
		t.Fatal(err)
	}
	set, err := signer.JWKS()
	if err != nil {
		t.Fatal(err)
	}
	lookup := func(_ context.Context, kid string) (jwks.Key, error) {
		if kid != set.Keys[0].Kid {
			return jwks.Key{}, jwks.ErrKeyNotFound
		}
		return jwks.Key{ID: kid, Algorithm: "ES256", Public: &signer.key.PublicKey}, nil
	}

	in := Assertion{
		Identity:   Identity{Agent: "support-bot", User: "alice", Issuer: "https://idp.example.com", Actors: []string{"planner"}},
		Audience:   "github",
		RequestID:  "req-1",
		Method:     "tools/call",
		Name:       "search",
		ArgsSHA256: "abc",
	}
	token, err := signer.Sign(in)
	if err != nil {
		t.Fatal(err)
	}

	verifier := Verifier{Lookup: lookup, Issuer: "https://mcp.example.com", Audience: "github", Now: clock}
	got, err := verifier.Verify(context.Background(), token)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, in) {
		t.Errorf("got  %+v\nwant %+v", got, in)
	}

	t.Run("wrong audience", func(t *testing.T) {
		v := verifier
		v.Audience = "jira"
		if _, err := v.Verify(context.Background(), token); err == nil {
			t.Fatal("an assertion for one upstream must not verify at another")
		}
	})
	t.Run("wrong issuer", func(t *testing.T) {
		v := verifier
		v.Issuer = "https://other.example.com"
		if _, err := v.Verify(context.Background(), token); err == nil {
			t.Fatal("expected an issuer error")
		}
	})
	t.Run("expired", func(t *testing.T) {
		v := verifier
		v.Now = func() time.Time { return now.Add(2 * time.Minute) }
		if _, err := v.Verify(context.Background(), token); err == nil {
			t.Fatal("expected an expiry error")
		}
	})
	t.Run("signed by another key", func(t *testing.T) {
		other, _ := NewSigner(nil, "https://mcp.example.com", time.Minute, clock)
		forged, _ := other.Sign(in)
		v := verifier
		v.Lookup = func(context.Context, string) (jwks.Key, error) {
			return jwks.Key{Algorithm: "ES256", Public: &signer.key.PublicKey}, nil
		}
		if _, err := v.Verify(context.Background(), forged); err == nil {
			t.Fatal("expected a signature error")
		}
	})
}

func TestLoadSigningKey(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sec1, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	for name, block := range map[string]*pem.Block{
		"SEC 1":   {Type: "EC PRIVATE KEY", Bytes: sec1},
		"PKCS #8": {Type: "PRIVATE KEY", Bytes: pkcs8},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "key.pem")
			if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
				t.Fatal(err)
			}
			loaded, err := LoadSigningKey(path)
			if err != nil {
				t.Fatal(err)
			}
			if !loaded.Equal(key) {
				t.Fatal("loaded key differs from the one written")
			}
		})
	}
	t.Run("not a key", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "key.pem")
		if err := os.WriteFile(path, []byte("hello"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadSigningKey(path); err == nil {
			t.Fatal("expected an error")
		}
	})
}

// A restart with the same key file must keep the same key id, or upstreams
// that cached the JWKS would reject assertions until they refresh.
func TestSignerKeyIDIsStable(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	a, _ := NewSigner(key, "x", time.Minute, nil)
	b, _ := NewSigner(key, "x", time.Minute, nil)
	setA, _ := a.JWKS()
	setB, _ := b.JWKS()
	if setA.Keys[0].Kid == "" || setA.Keys[0].Kid != setB.Keys[0].Kid {
		t.Fatalf("key ids differ: %q vs %q", setA.Keys[0].Kid, setB.Keys[0].Kid)
	}
}

func TestNewSignerRejectsOtherCurves(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if _, err := NewSigner(key, "x", time.Minute, nil); err == nil {
		t.Fatal("expected an error for a P-384 key")
	}
}
