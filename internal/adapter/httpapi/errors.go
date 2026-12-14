package httpapi

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/mfcbentes/authsys/internal/application/auth"
	"github.com/mfcbentes/authsys/internal/domain/user"
)

type errorBody struct {
	Error errorDetail `json:"error"`
}

type errorDetail struct {
	Code      string `json:"code"`    // estável, para máquinas (o front usa isto)
	Message   string `json:"message"` // legível, para humanos
	RequestID string `json:"request_id,omitempty"`
}

func writeError(c *gin.Context, status int, code, message string) {
	c.JSON(status, errorBody{Error: errorDetail{
		Code:      code,
		Message:   message,
		RequestID: c.Writer.Header().Get(requestIDHeader),
	}})
}

// Tabela: qual erro conhecido vira qual status e qual código.
var knownErrors = []struct {
	target error
	status int
	code   string
}{
	{user.ErrFullNameRequired, http.StatusUnprocessableEntity, "full_name_required"},
	{user.ErrPersonCodeRequired, http.StatusUnprocessableEntity, "person_code_required"},
	{user.ErrUsernameInvalid, http.StatusUnprocessableEntity, "username_invalid"},
	{user.ErrEmailInvalid, http.StatusUnprocessableEntity, "email_invalid"},
	{auth.ErrPasswordTooShort, http.StatusUnprocessableEntity, "password_too_short"},
	{auth.ErrPasswordTooLong, http.StatusUnprocessableEntity, "password_too_long"},
	{auth.ErrPasswordNeedsLetterAndNumber, http.StatusUnprocessableEntity, "password_weak"},
	{auth.ErrPasswordEqualsUsername, http.StatusUnprocessableEntity, "password_equals_username"},
	{user.ErrUsernameTaken, http.StatusConflict, "username_taken"},
	{user.ErrEmailTaken, http.StatusConflict, "email_taken"},
	{auth.ErrInvalidCredentials, http.StatusUnauthorized, "invalid_credentials"},
	{auth.ErrInvalidToken, http.StatusUnauthorized, "invalid_token"},
	{auth.ErrInvalidRefreshToken, http.StatusUnauthorized, "invalid_refresh_token"},
	{auth.ErrAccountInactive, http.StatusForbidden, "account_inactive"},
	{auth.ErrCurrentPasswordInvalid, http.StatusUnprocessableEntity, "current_password_invalid"},
	{auth.ErrPasswordUnchanged, http.StatusUnprocessableEntity, "password_unchanged"},
}

func writeUseCaseError(c *gin.Context, err error) {
	for _, k := range knownErrors {
		if errors.Is(err, k.target) {
			// Usamos a mensagem do erro CONHECIDO, nunca a do erro embrulhado,
			// para não vazar detalhes internos por acidente.
			writeError(c, k.status, k.code, k.target.Error())
			return
		}
	}

	// Erro inesperado: anexa ao contexto (o middleware loga) e responde genérico.
	_ = c.Error(err)
	writeError(c, http.StatusInternalServerError, "internal_error", "erro interno do servidor")
}
