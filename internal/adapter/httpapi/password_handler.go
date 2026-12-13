package httpapi

import (
	"context"
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/mfcbentes/authsys/internal/application/auth"
)

type PasswordChanger interface {
	Execute(ctx context.Context, in auth.ChangePasswordInput) error
}

type ChangePasswordRequest struct {
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
}

type ChangePasswordHandler struct{ changer PasswordChanger }

func NewChangePasswordHandler(p PasswordChanger) *ChangePasswordHandler {
	return &ChangePasswordHandler{changer: p}
}

func (h *ChangePasswordHandler) Handle(c *gin.Context) {
	userID, ok := requireUserID(c)
	if !ok {
		return
	}

	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxBodyBytes)

	var req ChangePasswordRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		writeError(c, http.StatusBadRequest, "invalid_json", "corpo da requisição inválido")
		return
	}

	err := h.changer.Execute(c.Request.Context(), auth.ChangePasswordInput{
		UserID:          userID,
		CurrentPassword: req.CurrentPassword,
		NewPassword:     req.NewPassword,
	})
	if err != nil {
		writeUseCaseError(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}
