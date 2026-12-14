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

	"github.com/gin-gonic/gin"
	"golang.org/x/crypto/bcrypt"

	"github.com/mfcbentes/authsys/internal/adapter/hasher"
	"github.com/mfcbentes/authsys/internal/adapter/httpapi"
	"github.com/mfcbentes/authsys/internal/adapter/ratelimit"
	"github.com/mfcbentes/authsys/internal/adapter/sqlite"
	"github.com/mfcbentes/authsys/internal/adapter/token"
	"github.com/mfcbentes/authsys/internal/application/auth"
	"github.com/mfcbentes/authsys/internal/config"
	"github.com/mfcbentes/authsys/internal/logging"
)

func main() {
	if err := run(); err != nil {
		slog.Error("falha fatal", slog.Any("error", err))
		os.Exit(1)
	}
}

func newLogger(cfg config.Config) *slog.Logger {
	var h slog.Handler = slog.NewTextHandler(os.Stdout, nil)
	if cfg.IsProduction() {
		h = slog.NewJSONHandler(os.Stdout, nil) // máquinas (agregadores de log) preferem JSON
	}
	return slog.New(logging.NewHandler(h)) // anexa request_id a tudo que usar *Context
}

func run() error {
	cfg, err := config.LoadFromEnv()
	if err != nil {
		return fmt.Errorf("configuração inválida:\n%w", err)
	}

	log := newLogger(cfg)
	slog.SetDefault(log)
	if cfg.IsProduction() {
		gin.SetMode(gin.ReleaseMode)
	}
	log.Info("configuração carregada", slog.Any("config", cfg)) // o segredo sai como [REDACTED]

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Adaptadores secundários
	db, err := sqlite.Open(ctx, cfg.DBPath)
	if err != nil {
		return err
	}
	defer db.Close()

	userRepo := sqlite.NewUserRepository(db)
	sessionRepo := sqlite.NewSessionRepository(db)
	pwHasher := hasher.NewBcrypt(bcrypt.DefaultCost)

	jwtSvc, err := token.NewJWT([]byte(cfg.JWTSecret), "authsys", cfg.JWTTTL)
	if err != nil {
		return fmt.Errorf("configurando JWT: %w", err)
	}

	// Casos de uso
	sessionSvc, err := auth.NewSessionService(jwtSvc, userRepo, sessionRepo, cfg.RefreshTTL, time.Now, log)
	if err != nil {
		return err
	}
	registerSvc := auth.NewRegisterService(userRepo, pwHasher, log)
	loginSvc, err := auth.NewLoginService(userRepo, pwHasher, sessionSvc, log)
	if err != nil {
		return err
	}
	profileSvc := auth.NewProfileService(userRepo)
	passwordSvc := auth.NewChangePasswordService(userRepo, sessionRepo, pwHasher, log)

	// Faxina em segundo plano (termina antes de o banco fechar: defer em ordem inversa).
	janitorCtx, stopJanitor := context.WithCancel(ctx)
	janitorDone := make(chan struct{})
	go func() {
		defer close(janitorDone)
		runSessionJanitor(janitorCtx, log, sessionSvc, time.Hour)
	}()
	defer func() {
		stopJanitor()
		<-janitorDone
	}()

	// Limites de tentativas (política em um lugar só).
	newLimiter := func(burst int, refillEvery time.Duration) *ratelimit.Memory {
		l := ratelimit.NewMemory(burst, refillEvery)
		go l.Run(ctx)
		return l
	}
	limits := httpapi.Limits{
		LoginByIP:       newLimiter(10, 6*time.Second), // rajada de 10, depois 10 por minuto
		LoginByUsername: newLimiter(5, 30*time.Second), // rajada de 5, depois 2 por minuto por conta
		RegisterByIP:    newLimiter(5, 12*time.Second), // rajada de 5, depois 5 por minuto
		SessionByIP:     newLimiter(30, 2*time.Second), // refresh/logout: folgado
		PasswordByUser:  newLimiter(5, time.Minute),    // rajada de 5, depois 1 por minuto
	}

	// Adaptador primário
	router := httpapi.NewRouter(log, httpapi.Services{
		Register:        registerSvc,
		Login:           loginSvc,
		Profile:         profileSvc,
		Verifier:        jwtSvc,
		Refresh:         sessionSvc,
		Logout:          sessionSvc,
		PasswordChanger: passwordSvc,
	}, httpapi.WithCORS(cfg.CORSOrigins), httpapi.WithLimits(limits))

	if len(cfg.TrustedProxies) > 0 {
		if err := router.SetTrustedProxies(cfg.TrustedProxies); err != nil {
			return fmt.Errorf("TRUSTED_PROXIES: %w", err)
		}
	}

	srv := &http.Server{
		Addr:              cfg.Addr,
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

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
