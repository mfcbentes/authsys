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

func NewRouter(log *slog.Logger, svc Services) *gin.Engine {
	r := gin.New()
	r.Use(gin.Recovery(), requestLogger(log))

	r.GET("/healthz", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"status": "ok"})
	})

	v1 := r.Group("/api/v1")
	{
		v1.POST("/auth/register", NewRegisterHandler(svc.Register).Handle)
		v1.POST("/auth/login", NewLoginHandler(svc.Login).Handle)
		v1.POST("/auth/refresh", NewRefreshHandler(svc.Refresh).Handle)
		v1.POST("/auth/logout", NewLogoutHandler(svc.Logout).Handle)
		// Tudo registrado neste grupo exige token válido.
		protected := v1.Group("", requireAuth(svc.Verifier))
		protected.GET("/me", NewMeHandler(svc.Profile).Handle)
		protected.PUT("/me/password", NewChangePasswordHandler(svc.PasswordChanger).Handle)
	}

	return r
}
