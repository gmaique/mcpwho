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
	"time"

	"github.com/gmaique/mcpwho/internal/audit"
	"github.com/gmaique/mcpwho/internal/auth"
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
	cfg     *config.Config
	log     *slog.Logger
	proxy   *proxy.Proxy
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

// New builds an App. It opens the audit log, so the caller must Close it.
func New(cfg *config.Config, log *slog.Logger) (*App, error) {
	validator, err := newValidator(cfg.Auth)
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

	routes := make([]*proxy.Route, 0, len(cfg.Upstreams))
	for _, u := range cfg.Upstreams {
		route, err := newRoute(cfg, u)
		if err != nil {
			return nil, fmt.Errorf("app: upstream %q: %w", u.Name, err)
		}
		routes = append(routes, route)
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
		LogArgumentValues:    cfg.Audit.LogArgumentValues,
		Logger:               log,
	})
	if err != nil {
		writer.Close()
		return nil, err
	}
	return &App{cfg: cfg, log: log, proxy: p, audit: writer, metrics: m}, nil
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
	if u.BearerToken != "" {
		headers.Set("Authorization", "Bearer "+u.BearerToken)
	}
	client := &http.Client{
		// No overall timeout: it would cut long-lived SSE streams. The
		// request context and ResponseHeaderTimeout bound a call instead.
		Transport: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: u.ResponseHeaderTimeout,
			MaxIdleConnsPerHost:   32,
			IdleConnTimeout:       90 * time.Second,
			// The proxy reads response bodies, so it must receive them
			// uncompressed.
			DisableCompression: true,
			ForceAttemptHTTP2:  true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return proxy.NewRoute(u.Name, u.Prefix, cfg.PublicURL, target, headers, cfg.Auth.ExtraAudiences, client)
}

func policyConfig(cfg config.Policy) policy.Config {
	out := policy.Config{DefaultAllow: cfg.Default == "allow"}
	for _, r := range cfg.Rules {
		out.Rules = append(out.Rules, policy.Rule{
			Agents: r.Agents, Users: r.Users, Upstreams: r.Upstreams, Allow: r.Allow, Deny: r.Deny,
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

	public := http.Handler(a.proxy)
	if a.cfg.AdminListen == "" {
		mux := http.NewServeMux()
		mux.Handle("GET /metrics", admin)
		mux.Handle("GET /healthz", admin)
		mux.Handle("/", a.proxy)
		public = mux
	}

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
