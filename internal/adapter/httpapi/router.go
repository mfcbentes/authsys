package httpapi

import (
	"log/slog"
	"net/http"

	"github.com/gin-gonic/gin"
)

func NewRouter(log *slog.Logger, register Registerer) *gin.Engine {
	r := gin.New() // sem middlewares embutidos: escolhemos os nossos
	r.Use(gin.Recovery(), requestLogger(log))

	// Útil para Docker/Kubernetes verificarem se o serviço está vivo.
	r.GET("/healthz", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"status": "ok"})
	})

	v1 := r.Group("/api/v1")
	{
		v1.POST("/auth/register", NewRegisterHandler(register).Handle)
	}

	return r
}
