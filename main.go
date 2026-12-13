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
	"pk95dyndns/internal/engine"
	"pk95dyndns/internal/events"
	"pk95dyndns/internal/ipdetect"
	"pk95dyndns/internal/provider"
	"pk95dyndns/internal/secrets"
	"pk95dyndns/internal/store"
	"pk95dyndns/internal/ui"
)

// version is set at build time (-ldflags "-X main.version=1.2.3").
var version = "1.0.0"

func main() {
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo})))
	if err := run(); err != nil {
		slog.Error("stopped", "error", err)
		os.Exit(1)
	}
}

func run() error {
	env := config.FromEnv()
	if err := os.MkdirAll(env.DataDir, 0o700); err != nil {
		return err
	}
	key, err := secrets.LoadKey(env.DataDir, env.SecretKey)
	if err != nil {
		return err
	}
	box, err := secrets.NewBox(key)
	if err != nil {
		return err
	}
	st, err := store.Open(filepath.Join(env.DataDir, "pk95dyndns.db"), box)
	if err != nil {
		return err
	}
	defer st.Close()

	token := env.Token
	if env.CoreMode {
		token = env.CoreToken
	}
	uiCfg := ui.Config{User: env.UIUser, Password: env.UIPassword, PasswordHash: env.UIPasswordHash,
		URL: env.UIURL, Store: st, SessionFile: filepath.Join(env.DataDir, "ui-sessions.json"), Version: version}
	if len(token) < 32 {
		msg := "no API token of at least 32 characters: only /core/health answers"
		if uiCfg.Enabled() {
			msg = "no API token of at least 32 characters: /api/ is closed, the web interface works"
		}
		slog.Warn(msg, "core_mode", env.CoreMode)
	}

	ua := "PK95-DynDNS/" + version + " (+https://github.com/philippkuhlmann/pk95dyndns)"
	det := ipdetect.New(ua)
	var emitter events.Emitter = events.Log{}
	var sender *events.Sender
	if env.CoreMode && env.CoreURL != "" {
		sender = events.NewSender(env.CoreURL, env.CoreToken)
		emitter = sender
	}
	eng, err := engine.New(engine.Options{
		Store: st, Providers: provider.Registry(nil), Client: provider.NewClient(ua), Detector: det,
		Events: emitter, Redactor: secrets.NewRedactor(),
	})
	if err != nil {
		return err
	}
	var handler http.Handler = api.New(api.Deps{Version: version, CoreMode: env.CoreMode, Token: token, Store: st, Engine: eng, Detector: det})
	// the standalone web interface: only with a password (PK95_UI_PASSWORD or PK95_UI_PASSWORD_HASH)
	if uiCfg.Enabled() {
		web, err := ui.New(uiCfg, handler)
		if err != nil {
			return err
		}
		handler = web
		slog.Info("web interface on", "user", uiCfg.User)
	}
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
