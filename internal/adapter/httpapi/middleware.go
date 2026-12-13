package httpapi

import (
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
)

// requestLogger registra cada requisição com slog (em vez do logger do Gin).
func requestLogger(log *slog.Logger) gin.HandlerFunc {
	return func(c *gin.Context) {
		start := time.Now()

		c.Next() // executa o restante da cadeia (próximos middlewares + handler)

		status := c.Writer.Status()
		level := slog.LevelInfo
		if status >= http.StatusInternalServerError {
			level = slog.LevelError
		}

		attrs := []slog.Attr{
			slog.String("method", c.Request.Method),
			slog.String("route", c.FullPath()),
			slog.Int("status", status),
			slog.Duration("duration", time.Since(start)),
		}
		if len(c.Errors) > 0 {
			attrs = append(attrs, slog.String("errors", c.Errors.String()))
		}

		log.LogAttrs(c.Request.Context(), level, "requisição http", attrs...)
	}
}

// requireUserID devolve o ID autenticado. Se faltar, o erro é NOSSO (rota protegida
// registrada sem requireAuth), então responde 500.
func requireUserID(c *gin.Context) (uint64, bool) {
	id, ok := currentUserID(c)
	if !ok {
		_ = c.Error(errors.New("handler protegido executado sem requireAuth"))
		writeError(c, http.StatusInternalServerError, "internal_error", "erro interno do servidor")
	}
	return id, ok
}
