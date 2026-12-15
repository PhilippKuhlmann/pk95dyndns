// PK95 DynDNS keeps dynamic DNS records up to date (docs/design.md, docs/api.md).
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"pk95dyndns/internal/api"
	"pk95dyndns/internal/config"
	"pk95dyndns/internal/demo"
	"pk95dyndns/internal/engine"
	"pk95dyndns/internal/events"
	"pk95dyndns/internal/ipdetect"
	"pk95dyndns/internal/netx"
	"pk95dyndns/internal/provider"
	"pk95dyndns/internal/secrets"
	"pk95dyndns/internal/store"
	"pk95dyndns/internal/ui"
)

// version is set at build time (-ldflags "-X main.version=1.2.3").
var version = "1.0.0"

// app is everything run serves: built by setup, in demo mode against fakes.
type app struct {
	env     config.Env
	handler http.Handler
	routes  []string // the patterns of all routes (API and interface)
	eng     *engine.Engine
	sender  *events.Sender // Core events; nil standalone
	st      *store.Store
	guard   *demo.Guard // demo mode: refuses every outgoing connection; nil otherwise
	tmp     string      // demo mode: the temporary data directory, removed by close
}

func (a *app) close() {
	_ = a.st.Close()
	if a.tmp != "" {
		_ = os.RemoveAll(a.tmp)
	}
}

// setup opens the store and builds engine, API and interface. In demo mode (PK95_DEMO, not under
// Core) the data are created anew in a temporary directory, never in the data volume, and every
// backend is a fake (internal/demo): nothing leaves the app.
func setup(env config.Env) (*app, error) {
	on := env.Demo && !env.CoreMode
	if env.Demo && env.CoreMode {
		slog.Warn("PK95_DEMO is ignored under Core")
	}
	a := &app{env: env}
	dataDir := env.DataDir
	if on {
		a.guard = &demo.Guard{}
		a.guard.Install()
		netx.AllowDocumentation = true // the demo's addresses come from the documentation ranges
		dir, err := os.MkdirTemp("", "pk95dyndns-demo-")
		if err != nil {
			return nil, err
		}
		a.tmp, dataDir, env.SecretKey = dir, dir, ""
	} else if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	fail := func(err error) (*app, error) {
		if a.st != nil {
			_ = a.st.Close()
		}
		if a.tmp != "" {
			_ = os.RemoveAll(a.tmp)
		}
		return nil, err
	}
	key, err := secrets.LoadKey(dataDir, env.SecretKey)
	if err != nil {
		return fail(err)
	}
	box, err := secrets.NewBox(key)
	if err != nil {
		return fail(err)
	}
	if a.st, err = store.Open(filepath.Join(dataDir, "pk95dyndns.db"), box); err != nil {
		return fail(err)
	}

	token := env.Token
	if env.CoreMode {
		token = env.CoreToken
	}
	uiCfg := ui.Config{User: env.UIUser, Password: env.UIPassword, PasswordHash: env.UIPasswordHash,
		URL: env.UIURL, Store: a.st, SessionFile: filepath.Join(dataDir, "ui-sessions.json"), Version: version}
	if !env.CoreMode {
		uiCfg.TrustedProxies = env.TrustedProxies
	}

	ua := "PK95-DynDNS/" + version + " (+https://github.com/philippkuhlmann/pk95dyndns)"
	det := ipdetect.New(ua)
	providers, client := provider.Registry(nil), provider.NewClient(ua)
	opts := engine.Options{Store: a.st, Client: client, Detector: det, Redactor: secrets.NewRedactor()}
	if on {
		if err := demo.Seed(a.st, time.Now()); err != nil {
			return fail(err)
		}
		det.HTTP4.Transport, det.HTTP6.Transport = demo.Internet{Family: "ipv4"}, demo.Internet{Family: "ipv6"}
		if det.IfInet6Path, det.RoutePath, err = demo.WriteProc(dataDir); err != nil {
			return fail(err)
		}
		providers = demo.Providers(providers)
		client.HTTP.Transport = a.guard.Transport()
		opts.Resolver = demo.Resolver(a.st)
		opts.FritzHTTP = &http.Client{Timeout: 5 * time.Second, Transport: demo.Internet{Family: "fritzbox"}}
		uiCfg.User, uiCfg.Password, uiCfg.PasswordHash, uiCfg.URL, uiCfg.Demo = demo.User, demo.Password, "", "", true
		slog.Info("demo mode: sample data in a temporary directory, no outgoing connections", "dir", dataDir)
	}
	opts.Providers = providers
	if len(token) < 32 {
		msg := "no API token of at least 32 characters: only /core/health answers"
		if uiCfg.Enabled() {
			msg = "no API token of at least 32 characters: /api/ is closed, the web interface works"
		}
		slog.Warn(msg, "core_mode", env.CoreMode)
	}

	var emitter events.Emitter = events.Log{}
	if env.CoreMode && env.CoreURL != "" {
		a.sender = events.NewSender(env.CoreURL, env.CoreToken)
		emitter = a.sender
	}
	opts.Events = emitter
	if a.eng, err = engine.New(opts); err != nil {
		return fail(err)
	}
	core := api.New(api.Deps{Version: version, CoreMode: env.CoreMode, Token: token, Store: a.st, Engine: a.eng, Detector: det})
	a.handler, a.routes = core, core.Routes()
	// the standalone web interface: only with a password (PK95_UI_PASSWORD or PK95_UI_PASSWORD_HASH)
	if uiCfg.Enabled() {
		web, err := ui.New(uiCfg, a.handler)
		if err != nil {
			return fail(err)
		}
		a.handler, a.routes = web, append(a.routes, web.Routes()...)
		slog.Info("web interface on", "user", uiCfg.User)
	}
	if on {
		a.handler = demo.ReadOnly(a.handler) // in front of everything: visitors change nothing
	}
	return a, nil
}

func main() {
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo})))
	if err := run(); err != nil {
		slog.Error("stopped", "error", err)
		os.Exit(1)
	}
}

func run() error {
	a, err := setup(config.FromEnv())
	if err != nil {
		return err
	}
	defer a.close()
	env, handler, eng, sender, st := a.env, a.handler, a.eng, a.sender, a.st
	srv := &http.Server{
		Addr: env.Listen, Handler: handler,
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: 90 * time.Second, IdleTimeout: 120 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	done := make(chan struct{})
	go func() { eng.Run(ctx); close(done) }()
	if sender != nil {
		go sender.Run(ctx)
	}
	errc := make(chan error, 1)
	go func() {
		slog.Info("listening", "addr", env.Listen, "version", version, "core_mode", env.CoreMode)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errc <- err
		}
	}()
	select {
	case <-ctx.Done():
	case err := <-errc:
		stop()
		return err
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdownCtx)
	select {
	case <-done:
	case <-shutdownCtx.Done():
	}
	_ = st.Checkpoint()
	return nil
}
