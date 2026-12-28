// Package app assembles the proxy from a configuration and runs it.
package app

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/gmaique/mcpwho/internal/audit"
	"github.com/gmaique/mcpwho/internal/auth"
	"github.com/gmaique/mcpwho/internal/authserver"
	"github.com/gmaique/mcpwho/internal/config"
	"github.com/gmaique/mcpwho/internal/identity"
	"github.com/gmaique/mcpwho/internal/jwks"
	"github.com/gmaique/mcpwho/internal/metrics"
	"github.com/gmaique/mcpwho/internal/policy"
	"github.com/gmaique/mcpwho/internal/proxy"
	"github.com/gmaique/mcpwho/internal/session"
)

// App is a configured proxy ready to serve.
type App struct {
	cfg   *config.Config
	log   *slog.Logger
	proxy *proxy.Proxy
	// login is the built-in authorization server, nil unless configured.
	login   *authserver.Server
	audit   *audit.Writer
	metrics *metrics.Metrics
}

// NewLogger builds the logger described by the configuration.
func NewLogger(cfg config.Log) *slog.Logger {
	var level slog.Level
	_ = level.UnmarshalText([]byte(cfg.Level))
	opts := &slog.HandlerOptions{Level: level}
	if cfg.Format == "text" {
		return slog.New(slog.NewTextHandler(os.Stderr, opts))
	}
	return slog.New(slog.NewJSONHandler(os.Stderr, opts))
}

// Version is what the proxy reports about itself where it answers as an MCP
// server. The command sets it to the build's version.
var Version = "dev"

func aggregateTimeout(cfg *config.Config) time.Duration {
	if cfg.Aggregate == nil {
		return 0
	}
	return cfg.Aggregate.Timeout
}

// New builds an App. It opens the audit log, so the caller must Close it.
func New(cfg *config.Config, log *slog.Logger) (*App, error) {
	routes := make([]*proxy.Route, 0, len(cfg.Upstreams))
	for _, u := range cfg.Upstreams {
		route, err := newRoute(cfg, u)
		if err != nil {
			return nil, fmt.Errorf("app: upstream %q: %w", u.Name, err)
		}
		routes = append(routes, route)
	}
	if a := cfg.Aggregate; a != nil {
		var members []*proxy.Route
		for _, name := range a.Upstreams {
			for _, route := range routes {
				if route.Name == name {
					members = append(members, route)
				}
			}
		}
		aggregate, err := proxy.NewAggregate(a.Name, a.Prefix, cfg.PublicURL, members, a.Separator, cfg.Auth.ExtraAudiences)
		if err != nil {
			return nil, fmt.Errorf("app: aggregate: %w", err)
		}
		routes = append(routes, aggregate)
	}

	var login *authserver.Server
	var validator *auth.Validator
	var err error
	if cfg.Login != nil {
		if login, err = newLogin(cfg, routes, log); err != nil {
			return nil, err
		}
		validator, err = loginValidator(cfg.Auth, login)
	} else {
		validator, err = newValidator(cfg.Auth)
	}
	if err != nil {
		return nil, err
	}

	var signer *identity.Signer
	if !cfg.IdentityHeader.Disabled {
		signer, err = newSigner(cfg, log)
		if err != nil {
			return nil, err
		}
	}

	engine, err := policy.New(policyConfig(cfg.Policy), time.Now)
	if err != nil {
		return nil, err
	}

	writer, err := audit.Open(cfg.Audit.Path, cfg.Audit.Sync)
	if err != nil {
		return nil, err
	}
	seq, head := writer.Head()
	log.Info("audit log opened", "path", cfg.Audit.Path, "records", seq, "head", head)

	m := metrics.New(cfg.Metrics.MaxAgentLabels, cfg.Metrics.MaxToolLabels)
	p, err := proxy.New(proxy.Options{
		Routes:               routes,
		Validator:            validator,
		Signer:               signer,
		IdentityHeader:       cfg.IdentityHeader.Name,
		Policy:               engine,
		Audit:                writer,
		RefuseOnAuditFailure: true,
		Metrics:              m,
		Sessions:             session.NewStore(cfg.Sessions.TTL, cfg.Sessions.Max, time.Now),
		BindUnknownSessions:  cfg.Sessions.Unknown == "bind",
		AllowedOrigins:       cfg.AllowedOrigins,
		RequiredScopes:       cfg.Auth.RequiredScopes,
		AuthorizationServers: cfg.Auth.AuthorizationServers,
		ScopesSupported:      cfg.Auth.ScopesSupported,
		MaxRequestBytes:      cfg.Limits.MaxRequestBytes,
		MaxInspectBytes:      cfg.Limits.MaxInspectBytes,
		BodyReadTimeout:      cfg.Server.ReadTimeout,
		AggregateTimeout:     aggregateTimeout(cfg),
		ServerVersion:        Version,
		LogArgumentValues:    cfg.Audit.LogArgumentValues,
		Logger:               log,
	})
	if err != nil {
		writer.Close()
		return nil, err
	}
	return &App{cfg: cfg, log: log, proxy: p, login: login, audit: writer, metrics: m}, nil
}

// newLogin builds the authorization server that signs people in with Google
// and issues the proxy's own access tokens, one resource per upstream.
func newLogin(cfg *config.Config, routes []*proxy.Route, log *slog.Logger) (*authserver.Server, error) {
	l := cfg.Login
	opts := authserver.Options{
		PublicURL:       cfg.PublicURL,
		Resources:       map[string]string{},
		ScopesSupported: cfg.Auth.ScopesSupported,
		Provider: authserver.Provider{
			ClientID:         l.ClientID,
			ClientSecret:     l.ClientSecret,
			AuthorizationURL: l.Endpoints.AuthorizationURL,
			TokenURL:         l.Endpoints.TokenURL,
			JWKSURL:          l.Endpoints.JWKSURL,
			Issuers:          l.Endpoints.Issuers,
		},
		AllowedDomains:  l.AllowedDomains,
		AllowedEmails:   l.AllowedEmails,
		StatePath:       l.StateFile,
		AccessTokenTTL:  l.AccessTokenTTL,
		RefreshTokenTTL: l.RefreshTokenTTL,
		Logger:          log,
	}
	for _, route := range routes {
		// The consent page shows this name. For an aggregate it lists what
		// the person is granting access to.
		name := route.Name
		if members := route.MemberNames(); members != nil {
			name += ": " + strings.Join(members, ", ")
		}
		opts.Resources[route.Resource] = name
	}
	if l.SigningKeyFile == "" {
		log.Warn("login.signing_key_file is not set; access tokens stop being accepted when this process exits")
	} else {
		key, err := identity.LoadSigningKey(l.SigningKeyFile)
		if err != nil {
			return nil, fmt.Errorf("app: login signing key: %w", err)
		}
		opts.SigningKey = key
	}
	if l.StateFile == "" {
		log.Warn("login.state_file is not set; registered clients and refresh tokens are lost when this process exits")
	}
	return authserver.New(opts)
}

// loginValidator accepts only the access tokens the built-in authorization
// server issues: its key, its issuer name, and the access-token type, so
// that nothing else signed here (an identity assertion, for one) passes for
// one.
func loginValidator(cfg config.Auth, login *authserver.Server) (*auth.Validator, error) {
	return auth.NewValidator(auth.Options{
		Issuer: login.Issuer(),
		Leeway: cfg.Leeway,
		Mapping: identity.ClaimMapping{
			Agent: cfg.Claims.Agent,
			User:  cfg.Claims.User,
			Scope: cfg.Claims.Scope,
		},
		StaticKeys:   []auth.StaticKey{{ID: login.KeyID(), Algorithm: "ES256", Public: login.PublicKey()}},
		RequiredType: authserver.AccessTokenType,
	})
}

func newValidator(cfg config.Auth) (*auth.Validator, error) {
	opts := auth.Options{
		Issuer: cfg.Issuer,
		Leeway: cfg.Leeway,
		Mapping: identity.ClaimMapping{
			Agent: cfg.Claims.Agent,
			User:  cfg.Claims.User,
			Scope: cfg.Claims.Scope,
		},
	}
	for _, k := range cfg.StaticKeys {
		key := auth.StaticKey{ID: k.KID, Algorithm: k.Algorithm}
		if k.Algorithm == "HS256" {
			key.Secret = []byte(k.Secret)
		} else {
			public, err := loadPublicKey(k.PublicKeyFile)
			if err != nil {
				return nil, fmt.Errorf("app: static key %q: %w", k.KID, err)
			}
			key.Public = public
		}
		opts.StaticKeys = append(opts.StaticKeys, key)
	}
	if cfg.JWKSURL != "" {
		opts.Remote = jwks.NewRemote(cfg.JWKSURL, jwks.RemoteOptions{
			CacheTTL:           cfg.JWKSCacheTTL,
			MinRefreshInterval: cfg.JWKSMinRefreshInterval,
		})
	}
	return auth.NewValidator(opts)
}

func loadPublicKey(path string) (any, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read public key: %w", err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("%s holds no PEM block", path)
	}
	public, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse public key %s: %w", path, err)
	}
	return public, nil
}

func newSigner(cfg *config.Config, log *slog.Logger) (*identity.Signer, error) {
	if cfg.IdentityHeader.SigningKeyFile == "" {
		log.Warn("identity_header.signing_key_file is not set; using a key that lasts until this process exits")
		return identity.NewSigner(nil, cfg.PublicURL, cfg.IdentityHeader.TTL, nil)
	}
	key, err := identity.LoadSigningKey(cfg.IdentityHeader.SigningKeyFile)
	if err != nil {
		return nil, err
	}
	return identity.NewSigner(key, cfg.PublicURL, cfg.IdentityHeader.TTL, nil)
}

func newRoute(cfg *config.Config, u config.Upstream) (*proxy.Route, error) {
	target, err := url.Parse(u.URL)
	if err != nil {
		return nil, fmt.Errorf("parse url: %w", err)
	}
	headers := http.Header{}
	for name, value := range u.Headers {
		headers.Set(name, value)
	}
	var credentials []proxy.Credential
	if u.BearerToken != "" {
		credentials = append(credentials, proxy.Credential{Headers: http.Header{"Authorization": {"Bearer " + u.BearerToken}}})
	}
	for _, c := range u.Credentials {
		cred := proxy.Credential{Name: c.Name, Headers: http.Header{}}
		for name, value := range c.Headers {
			cred.Headers.Set(name, value)
		}
		if c.BearerToken != "" {
			cred.Headers.Set("Authorization", "Bearer "+c.BearerToken)
		}
		credentials = append(credentials, cred)
	}
	client := &http.Client{
		// No overall timeout: it would cut long-lived SSE streams. The
		// request context and ResponseHeaderTimeout bound a call instead.
		Transport: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: u.ResponseHeaderTimeout,
			// Enough to keep the connections of a burst instead of closing
			// and reopening them: with a small pool, a thousand calls in
			// flight churn through local ports until none is left.
			MaxIdleConnsPerHost: 1024,
			IdleConnTimeout:     90 * time.Second,
			// The proxy reads response bodies, so it must receive them
			// uncompressed.
			DisableCompression: true,
			ForceAttemptHTTP2:  true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return proxy.NewRoute(u.Name, u.Prefix, cfg.PublicURL, target, headers, credentials, u.CredentialCooldown, cfg.Auth.ExtraAudiences, client)
}

func policyConfig(cfg config.Policy) policy.Config {
	out := policy.Config{DefaultAllow: cfg.Default == "allow", Groups: cfg.Groups}
	for _, r := range cfg.Rules {
		out.Rules = append(out.Rules, policy.Rule{
			Agents: r.Agents, Users: r.Users, Groups: r.Groups, Upstreams: r.Upstreams, Allow: r.Allow, Deny: r.Deny,
		})
	}
	limit := func(l *config.RateLimit) *policy.Limit {
		if l == nil {
			return nil
		}
		return &policy.Limit{Rate: l.Rate, Per: l.Per, Burst: l.Burst}
	}
	out.PerAgent = limit(cfg.RateLimits.PerAgent)
	out.PerUser = limit(cfg.RateLimits.PerUser)
	out.PerAgentTool = limit(cfg.RateLimits.PerAgentTool)
	return out
}

// Close releases the audit log.
func (a *App) Close() error { return a.audit.Close() }

// Run serves until ctx is cancelled, then shuts down: it stops accepting
// connections, gives requests in flight the configured grace period, cuts
// whatever streams remain, and closes the audit log only after every request
// has written its record.
func (a *App) Run(ctx context.Context) error {
	admin := http.NewServeMux()
	admin.Handle("GET /metrics", a.metrics.Handler())
	admin.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok\n"))
	})

	public := a.publicHandler(admin)

	requestCtx, cutStreams := context.WithCancel(context.Background())
	defer cutStreams()
	baseContext := func(net.Listener) context.Context { return requestCtx }

	servers := []*http.Server{a.server(a.cfg.Listen, public, baseContext)}
	if a.cfg.AdminListen != "" {
		servers = append(servers, a.server(a.cfg.AdminListen, admin, nil))
	}

	failed := make(chan error, len(servers))
	for _, srv := range servers {
		listener, err := net.Listen("tcp", srv.Addr)
		if err != nil {
			return fmt.Errorf("app: listen on %s: %w", srv.Addr, err)
		}
		a.log.Info("listening", "addr", listener.Addr().String())
		go func() {
			if err := srv.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
				failed <- err
			}
		}()
	}

	var runErr error
	select {
	case <-ctx.Done():
		a.log.Info("shutting down")
	case runErr = <-failed:
		a.log.Error("server failed", "error", runErr.Error())
	}

	grace, cancel := context.WithTimeout(context.Background(), a.cfg.Server.ShutdownTimeout)
	defer cancel()
	for _, srv := range servers {
		if err := srv.Shutdown(grace); err != nil {
			a.log.Warn("grace period ended with requests in flight; closing them", "addr", srv.Addr)
		}
	}
	cutStreams()
	for _, srv := range servers {
		_ = srv.Close()
	}
	a.proxy.Wait()

	seq, head := a.audit.Head()
	a.log.Info("audit log closed", "records", seq, "head", head)
	return runErr
}

// publicHandler is what MCP clients reach: the proxy, the authorization
// server when login is configured, and the admin endpoints when they have no
// listener of their own.
func (a *App) publicHandler(admin http.Handler) http.Handler {
	if a.cfg.AdminListen != "" && a.login == nil {
		return a.proxy
	}
	mux := http.NewServeMux()
	if a.cfg.AdminListen == "" {
		mux.Handle("GET /metrics", admin)
		mux.Handle("GET /healthz", admin)
	}
	if a.login != nil {
		handler := a.login.Handler()
		for _, path := range a.login.Paths() {
			mux.Handle(path, handler)
		}
	}
	mux.Handle("/", a.proxy)
	return mux
}

func (a *App) server(addr string, handler http.Handler, baseContext func(net.Listener) context.Context) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		BaseContext:       baseContext,
		ReadHeaderTimeout: a.cfg.Server.ReadHeaderTimeout,
		IdleTimeout:       a.cfg.Server.IdleTimeout,
		// No ReadTimeout or WriteTimeout: both are connection deadlines that
		// would end SSE streams of legitimate length. The proxy bounds the
		// reading of each request body itself.
		ErrorLog: slog.NewLogLogger(a.log.Handler(), slog.LevelWarn),
	}
}
