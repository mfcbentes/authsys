package httpapi

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/mfcbentes/authsys/internal/application/auth"
)

const maxUsernameKeyLen = 64

type Authenticator interface {
	Execute(ctx context.Context, in auth.LoginInput) (*auth.LoginResult, error)
}

type LoginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// TokenResponse é o contrato de saída de login e refresh.
type TokenResponse struct {
	AccessToken      string    `json:"access_token"`
	TokenType        string    `json:"token_type"`
	ExpiresAt        time.Time `json:"expires_at"`
	RefreshToken     string    `json:"refresh_token"`
	RefreshExpiresAt time.Time `json:"refresh_expires_at"`
}

func newTokenResponse(p *auth.TokenPair) TokenResponse {
	return TokenResponse{
		AccessToken:      p.Access.Value,
		TokenType:        "Bearer",
		ExpiresAt:        p.Access.ExpiresAt,
		RefreshToken:     p.Refresh.Value,
		RefreshExpiresAt: p.Refresh.ExpiresAt,
	}
}

type LoginHandler struct {
	login      Authenticator
	byUsername RateLimiter
}

func NewLoginHandler(a Authenticator, byUsername RateLimiter) *LoginHandler {
	return &LoginHandler{login: a, byUsername: byUsername}
}

// usernameKey normaliza como o cadastro (senão "ANA" e "ana" teriam baldes diferentes).
func usernameKey(raw string) (string, bool) {
	k := strings.ToLower(strings.TrimSpace(raw))
	if k == "" || len(k) > maxUsernameKeyLen {
		return "", false
	}
	return k, true
}

func (h *LoginHandler) Handle(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxBodyBytes)

	var req LoginRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		writeError(c, http.StatusBadRequest, "invalid_json", "corpo da requisição inválido")
		return
	}

	if key, ok := usernameKey(req.Username); ok && h.byUsername != nil {
		if allowed, wait := h.byUsername.Allow(key); !allowed {
			tooManyRequests(c, wait)
			return
		}
	}

	res, err := h.login.Execute(c.Request.Context(), auth.LoginInput{
		Username: req.Username,
		Password: req.Password,
	})
	if err != nil {
		writeUseCaseError(c, err)
		return
	}

	// Respostas com credenciais nunca devem ser guardadas em cache.
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, newTokenResponse(&res.Tokens))
}
