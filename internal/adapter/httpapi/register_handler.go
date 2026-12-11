package httpapi

import (
	"context"
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/mfcbentes/authsys/internal/application/auth"
	"github.com/mfcbentes/authsys/internal/domain/user"
)

const maxBodyBytes = 1 << 20 // 1 MiB

// Registerer é a interface que o handler precisa. Definida aqui, do lado de
// quem CONSOME (idiomático em Go), o que permite testar com um fake.
// *auth.RegisterService a satisfaz automaticamente.
type Registerer interface {
	Execute(ctx context.Context, in auth.RegisterInput) (*user.User, error)
}

// RegisterRequest é o contrato JSON de entrada (DTO).
type RegisterRequest struct {
	FullName   string `json:"full_name"`
	PersonCode uint64 `json:"person_code"`
	Username   string `json:"username"`
	Email      string `json:"email"`
	Password   string `json:"password"`
}

func newUserResponse(u *user.User) UserResponse {
	return UserResponse{
		ID:         u.ID,
		FullName:   u.FullName,
		PersonCode: u.PersonCode,
		Username:   u.Username,
		Email:      u.Email,
	}
}

// UserResponse é o contrato JSON de saída. Note: sem senha, sem hash.
type UserResponse struct {
	ID         uint64 `json:"id"`
	FullName   string `json:"full_name"`
	PersonCode uint64 `json:"person_code"`
	Username   string `json:"username"`
	Email      string `json:"email"`
}

type RegisterHandler struct {
	register Registerer
}

func NewRegisterHandler(r Registerer) *RegisterHandler {
	return &RegisterHandler{register: r}
}

func (h *RegisterHandler) Handle(c *gin.Context) {
	// Limita o corpo: sem isso, alguém pode enviar gigabytes e esgotar a memória.
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxBodyBytes)

	var req RegisterRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		writeError(c, http.StatusBadRequest, "invalid_json", "corpo da requisição inválido")
		return
	}

	u, err := h.register.Execute(c.Request.Context(), auth.RegisterInput{
		FullName:   req.FullName,
		PersonCode: req.PersonCode,
		Username:   req.Username,
		Email:      req.Email,
		Password:   req.Password,
	})
	if err != nil {
		writeUseCaseError(c, err)
		return
	}

	c.JSON(http.StatusCreated, newUserResponse(u))
}
