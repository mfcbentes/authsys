package httpapi

import (
	"context"
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/mfcbentes/authsys/internal/domain/user"
)

type ProfileReader interface {
	Execute(ctx context.Context, userID uint64) (*user.User, error)
}

type MeHandler struct {
	profile ProfileReader
}

func NewMeHandler(p ProfileReader) *MeHandler {
	return &MeHandler{profile: p}
}

func (h *MeHandler) Handle(c *gin.Context) {
	id, ok := currentUserID(c)
	if !ok {
		// Rota registrada SEM o middleware: erro de programação, não do cliente.
		_ = c.Error(errors.New("rota /me sem requireAuth"))
		writeError(c, http.StatusInternalServerError, "internal_error", "erro interno do servidor")
		return
	}

	u, err := h.profile.Execute(c.Request.Context(), id)
	if err != nil {
		writeUseCaseError(c, err)
		return
	}
	c.JSON(http.StatusOK, newUserResponse(u))
}
