// Command fakemcp runs the fake MCP server used by the demo. It stands in
// for a real upstream so that mcpwho can be tried without one.
package main

import (
	"errors"
	"flag"
	"log"
	"net/http"
	"time"

	"github.com/gmaique/mcpwho/internal/identity"
	"github.com/gmaique/mcpwho/internal/jwks"
	"github.com/gmaique/mcpwho/internal/testserver"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:9101", "address to listen on")
	bearer := flag.String("bearer", "", "credential the proxy must present")
	identityJWKS := flag.String("identity-jwks", "", "URL of the proxy's JWKS; enables verification of identity assertions")
	identityIssuer := flag.String("identity-issuer", "", "expected issuer of identity assertions (the proxy's public_url)")
	identityAudience := flag.String("identity-audience", "demo", "expected audience of identity assertions (the upstream name)")
	stepDelay := flag.Duration("step-delay", 300*time.Millisecond, "pause between SSE events")
	flag.Parse()

	opts := testserver.Options{RequireBearer: *bearer, StepDelay: *stepDelay}
	if *identityJWKS != "" {
		keys := jwks.NewRemote(*identityJWKS, jwks.RemoteOptions{MinRefreshInterval: time.Second})
		opts.Verifier = &identity.Verifier{Lookup: keys.Lookup, Issuer: *identityIssuer, Audience: *identityAudience}
	}

	mux := http.NewServeMux()
	mux.Handle("/mcp", testserver.New(opts))
	srv := &http.Server{Addr: *listen, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	log.Printf("fake MCP server listening on http://%s/mcp", *listen)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}
