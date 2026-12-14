package httpapi

import (
	"log/slog"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/mfcbentes/authsys/internal/application/auth"
)

// Services reúne os casos de uso expostos via HTTP.
type Services struct {
	Register        Registerer
	Login           Authenticator
	Profile         ProfileReader
	Verifier        auth.TokenVerifier
	Refresh         Refresher
	Logout          SessionCloser
	PasswordChanger PasswordChanger
}

type routerConfig struct {
	corsOrigins []string
	limits      Limits
}

// Option personaliza o roteador. O padrão "opções funcionais" mantém NewRouter(log, svc)
// compatível com tudo que já escrevemos (inclusive os testes).
type Option func(*routerConfig)

func WithCORS(origins []string) Option { return func(rc *routerConfig) { rc.corsOrigins = origins } }
func WithLimits(l Limits) Option       { return func(rc *routerConfig) { rc.limits = l } }

func NewRouter(log *slog.Logger, svc Services, opts ...Option) *gin.Engine {
	var rc routerConfig
	for _, opt := range opts {
		opt(&rc)
	}

	r := gin.New()
	// Padrão seguro: ninguém é proxy confiável, então ClientIP() é o IP da conexão.
	// O main amplia essa lista se houver proxy reverso na frente.
	_ = r.SetTrustedProxies(nil)

	// Ordem: requestID → logger (por fora) → recovery (por dentro) → cabeçalhos → CORS.
	r.Use(requestID(), requestLogger(log), gin.Recovery(), securityHeaders())
	if len(rc.corsOrigins) > 0 {
		r.Use(corsMiddleware(rc.corsOrigins))
	}

	lim := rc.limits

	r.GET("/healthz", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"status": "ok"})
	})

	v1 := r.Group("/api/v1")
	{
		v1.POST("/auth/register", rateLimit(lim.RegisterByIP, byIP), NewRegisterHandler(svc.Register).Handle)
		v1.POST("/auth/login", rateLimit(lim.LoginByIP, byIP), NewLoginHandler(svc.Login, lim.LoginByUsername).Handle)
		v1.POST("/auth/refresh", rateLimit(lim.SessionByIP, byIP), NewRefreshHandler(svc.Refresh).Handle)
		v1.POST("/auth/logout", rateLimit(lim.SessionByIP, byIP), NewLogoutHandler(svc.Logout).Handle)

		protected := v1.Group("", requireAuth(svc.Verifier))
		protected.GET("/me", NewMeHandler(svc.Profile).Handle)
		protected.PUT("/me/password", rateLimit(lim.PasswordByUser, byUser), NewChangePasswordHandler(svc.PasswordChanger).Handle)
	}

	return r
}
