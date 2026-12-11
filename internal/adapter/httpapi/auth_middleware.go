package httpapi

import (
	"errors"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/mfcbentes/authsys/internal/application/auth"
)

const userIDKey = "auth.user_id"

// requireAuth exige um Bearer token válido; senão responde 401 e INTERROMPE a cadeia.
func requireAuth(verifier auth.TokenVerifier) gin.HandlerFunc {
	return func(c *gin.Context) {
		raw, ok := bearerToken(c.GetHeader("Authorization"))
		if !ok {
			unauthorized(c, "missing_token", "token de acesso ausente")
			return
		}

		claims, err := verifier.VerifyAccessToken(raw)
		switch {
		case err == nil:
			// segue
		case errors.Is(err, auth.ErrTokenExpired):
			unauthorized(c, "token_expired", "token expirado")
			return
		default:
			unauthorized(c, "invalid_token", "token inválido")
			return
		}

		c.Set(userIDKey, claims.UserID) // disponibiliza para os próximos handlers
		c.Next()
	}
}

// currentUserID lê o ID colocado pelo middleware.
func currentUserID(c *gin.Context) (uint64, bool) {
	v, ok := c.Get(userIDKey)
	if !ok {
		return 0, false
	}
	id, ok := v.(uint64)
	return id, ok
}

// bearerToken extrai o token de "Authorization: Bearer <token>".
// O esquema é case-insensitive (RFC 7235).
func bearerToken(header string) (string, bool) {
	scheme, token, ok := strings.Cut(header, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	token = strings.TrimSpace(token)
	return token, token != ""
}

func unauthorized(c *gin.Context, code, message string) {
	c.Header("WWW-Authenticate", "Bearer") // exigido pela spec para respostas 401
	writeError(c, http.StatusUnauthorized, code, message)
	c.Abort() // sem isso, o handler protegido ainda executaria
}
