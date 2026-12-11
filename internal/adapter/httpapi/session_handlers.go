package httpapi

import (
	"context"
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/mfcbentes/authsys/internal/application/auth"
)

type Refresher interface {
	Refresh(ctx context.Context, raw string) (*auth.TokenPair, error)
}

type SessionCloser interface {
	Logout(ctx context.Context, raw string) error
}

type RefreshTokenRequest struct {
	RefreshToken string `json:"refresh_token"`
}

func bindRefreshRequest(c *gin.Context) (RefreshTokenRequest, bool) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxBodyBytes)

	var req RefreshTokenRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		writeError(c, http.StatusBadRequest, "invalid_json", "corpo da requisição inválido")
		return req, false
	}
	return req, true
}

type RefreshHandler struct{ refresh Refresher }

func NewRefreshHandler(r Refresher) *RefreshHandler { return &RefreshHandler{refresh: r} }

func (h *RefreshHandler) Handle(c *gin.Context) {
	req, ok := bindRefreshRequest(c)
	if !ok {
		return
	}

	pair, err := h.refresh.Refresh(c.Request.Context(), req.RefreshToken)
	if err != nil {
		writeUseCaseError(c, err)
		return
	}

	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, newTokenResponse(pair))
}

type LogoutHandler struct{ sessions SessionCloser }

func NewLogoutHandler(s SessionCloser) *LogoutHandler { return &LogoutHandler{sessions: s} }

func (h *LogoutHandler) Handle(c *gin.Context) {
	req, ok := bindRefreshRequest(c)
	if !ok {
		return
	}

	if err := h.sessions.Logout(c.Request.Context(), req.RefreshToken); err != nil {
		writeUseCaseError(c, err)
		return
	}
	c.Status(http.StatusNoContent) // 204: deu certo e não há corpo
}
