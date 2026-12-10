package httpapi

import (
	"log/slog"
	"net/http"

	"github.com/gin-gonic/gin"
)

// Services reúne os casos de uso expostos via HTTP.
type Services struct {
	Register Registerer
	Login    Authenticator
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
	}

	return r
}
