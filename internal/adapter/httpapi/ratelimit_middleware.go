package httpapi

import (
	"math"
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
)

// RateLimiter é a porta de limitação de tentativas.
type RateLimiter interface {
	Allow(key string) (allowed bool, retryAfter time.Duration)
}

// Limits reúne os limitadores por rota. Campo nil = sem limite (útil em testes;
// o main sempre preenche todos).
type Limits struct {
	LoginByIP       RateLimiter
	LoginByUsername RateLimiter
	RegisterByIP    RateLimiter
	SessionByIP     RateLimiter // refresh e logout
	PasswordByUser  RateLimiter
}

func rateLimit(l RateLimiter, key func(*gin.Context) string) gin.HandlerFunc {
	if l == nil {
		return func(c *gin.Context) { c.Next() }
	}
	return func(c *gin.Context) {
		if ok, wait := l.Allow(key(c)); !ok {
			tooManyRequests(c, wait)
			return
		}
		c.Next()
	}
}

func byIP(c *gin.Context) string { return c.ClientIP() }

func byUser(c *gin.Context) string {
	if id, ok := currentUserID(c); ok {
		return "user:" + strconv.FormatUint(id, 10)
	}
	return "ip:" + c.ClientIP() // não deveria ocorrer após requireAuth; o fallback é seguro
}

func tooManyRequests(c *gin.Context, wait time.Duration) {
	secs := int(math.Ceil(wait.Seconds()))
	if secs < 1 {
		secs = 1
	}
	c.Header("Retry-After", strconv.Itoa(secs))
	writeError(c, http.StatusTooManyRequests, "rate_limited", "muitas tentativas; tente novamente em instantes")
	c.Abort()
}
