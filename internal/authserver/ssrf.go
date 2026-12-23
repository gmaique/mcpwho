package authserver

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"syscall"
	"time"
)

// errBlockedAddress is returned by the guarded dialer.
var errBlockedAddress = errors.New("authserver: destination address is not publicly routable")

// blockedPrefixes are the ranges a client-id metadata fetch must never
// reach beyond what netip classifies by itself (loopback, private,
// link-local, multicast, unspecified).
var blockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),      // "this network"
	netip.MustParsePrefix("100.64.0.0/10"),  // carrier-grade NAT
	netip.MustParsePrefix("192.0.0.0/24"),   // IETF protocol assignments
	netip.MustParsePrefix("198.18.0.0/15"),  // benchmarking
	netip.MustParsePrefix("240.0.0.0/4"),    // reserved and broadcast
	netip.MustParsePrefix("::/96"),          // IPv4-compatible, deprecated
	netip.MustParsePrefix("64:ff9b::/96"),   // NAT64: embeds an IPv4 address
	netip.MustParsePrefix("64:ff9b:1::/48"), // local-use NAT64
	netip.MustParsePrefix("2001::/32"),      // Teredo: embeds an IPv4 address
	netip.MustParsePrefix("2002::/16"),      // 6to4: embeds an IPv4 address
	netip.MustParsePrefix("fec0::/10"),      // site-local, deprecated
	netip.MustParsePrefix("169.254.0.0/16"), // link-local, listed for clarity
	netip.MustParsePrefix("fe80::/10"),      // link-local, listed for clarity
	netip.MustParsePrefix("fc00::/7"),       // unique local, listed for clarity
	netip.MustParsePrefix("255.255.255.255/32"),
}

// blockedAddr reports whether addr is a destination that only makes sense
// from inside the proxy's own network.
func blockedAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	// ::ffff:127.0.0.1 is loopback as far as the kernel is concerned.
	addr = addr.Unmap().WithZone("")
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsUnspecified() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
		addr.IsInterfaceLocalMulticast() || addr.IsMulticast() {
		return true
	}
	for _, p := range blockedPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// guardControl runs after name resolution, on the address the socket is
// about to connect to. Checking the hostname instead would be defeated by a
// DNS name that resolves to an internal address, or that changes its answer
// between the check and the connection.
func guardControl(network, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("%w: %q", errBlockedAddress, address)
	}
	if blockedAddr(ap.Addr()) {
		return fmt.Errorf("%w: %s", errBlockedAddress, ap.Addr())
	}
	return nil
}

func refuseRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// newGuardedClient returns the client used to fetch client-id metadata
// documents, whose URLs are supplied by unauthenticated callers.
func newGuardedClient() *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second, Control: guardControl}
	return &http.Client{
		Timeout:       metadataFetchTimeout,
		CheckRedirect: refuseRedirect,
		Transport: &http.Transport{
			// No proxy: behind one the dialer would only ever see the
			// proxy's address and the guard would check nothing.
			Proxy:                  nil,
			DialContext:            dialer.DialContext,
			ForceAttemptHTTP2:      true,
			TLSHandshakeTimeout:    5 * time.Second,
			ResponseHeaderTimeout:  5 * time.Second,
			MaxResponseHeaderBytes: 16 << 10,
			MaxIdleConns:           16,
			IdleConnTimeout:        30 * time.Second,
		},
	}
}
