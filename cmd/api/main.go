package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/mfcbentes/authsys/internal/adapter/hasher"
	"github.com/mfcbentes/authsys/internal/adapter/httpapi"
	"github.com/mfcbentes/authsys/internal/adapter/sqlite"
	"github.com/mfcbentes/authsys/internal/adapter/token"
	"github.com/mfcbentes/authsys/internal/application/auth"
)

func main() {
	if err := run(); err != nil {
		slog.Error("falha fatal", slog.Any("error", err))
		os.Exit(1)
	}
}

func run() error {
	log := slog.New(slog.NewTextHandler(os.Stdout, nil))
	slog.SetDefault(log)

	// ctx é cancelado quando o processo recebe Ctrl+C ou SIGTERM.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Adaptadores secundários
	db, err := sqlite.Open(ctx, env("DB_PATH", "authsys.db"))
	if err != nil {
		return err
	}
	defer db.Close()

	userRepo := sqlite.NewUserRepository(db)
	pwHasher := hasher.NewBcrypt(bcrypt.DefaultCost)

	ttl, err := time.ParseDuration(env("JWT_TTL", "15m"))
	if err != nil {
		return fmt.Errorf("JWT_TTL inválido (ex.: 15m, 30s): %w", err)
	}

	jwtSvc, err := token.NewJWT([]byte(os.Getenv("JWT_SECRET")), "authsys", ttl)
	if err != nil {
		return fmt.Errorf("configurando JWT (defina JWT_SECRET com 32+ bytes): %w", err)
	}

	refreshTTL, err := time.ParseDuration(env("REFRESH_TTL", "168h")) // 7 dias
	if err != nil {
		return fmt.Errorf("REFRESH_TTL inválido (use horas, ex.: 168h): %w", err)
	}

	sessionRepo := sqlite.NewSessionRepository(db)
	sessionSvc, err := auth.NewSessionService(jwtSvc, sessionRepo, refreshTTL, time.Now, log)
	if err != nil {
		return err
	}

	registerSvc := auth.NewRegisterService(userRepo, pwHasher, log)
	loginSvc, err := auth.NewLoginService(userRepo, pwHasher, sessionSvc, log)
	if err != nil {
		return err
	}
	profileSvc := auth.NewProfileService(userRepo)

	router := httpapi.NewRouter(log, httpapi.Services{
		Register: registerSvc,
		Login:    loginSvc,
		Profile:  profileSvc,
		Verifier: jwtSvc,
		Refresh:  sessionSvc,
		Logout:   sessionSvc,
	})

	srv := &http.Server{
		Addr:              env("ADDR", ":8080"),
		Handler:           router,
		ReadHeaderTimeout: 5 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		log.Info("servidor iniciado", slog.String("addr", srv.Addr))
		errCh <- srv.ListenAndServe()
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		log.Info("sinal recebido, encerrando")
	}

	// Graceful shutdown: termina as requisições em andamento (até 10 s).
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
