package httpapi_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/mfcbentes/authsys/internal/adapter/httpapi"
	"github.com/mfcbentes/authsys/internal/application/auth"
)

type fakePasswordChanger struct {
	err   error
	got   auth.ChangePasswordInput
	calls int
}

func (f *fakePasswordChanger) Execute(_ context.Context, in auth.ChangePasswordInput) error {
	f.calls++
	f.got = in
	return f.err
}

const passwordBody = `{"current_password":"senha-atual-123","new_password":"nova-senha-456"}`

func putPassword(t *testing.T, v *fakeVerifier, p *fakePasswordChanger, authHeader, body string) *httptest.ResponseRecorder {
	t.Helper()

	req := jsonReq(http.MethodPut, "/api/v1/me/password", body)
	if authHeader != "" {
		req.Header.Set("Authorization", authHeader)
	}
	return serve(t, httpapi.Services{Verifier: v, PasswordChanger: p}, req)
}

func TestChangePassword_Sucesso(t *testing.T) {
	v := &fakeVerifier{claims: auth.AccessClaims{UserID: 7}}
	p := &fakePasswordChanger{}

	rec := putPassword(t, v, p, "Bearer tok", passwordBody)

	if rec.Code != http.StatusNoContent || rec.Body.Len() != 0 {
		t.Fatalf("esperava 204 sem corpo, obtive %d (%q)", rec.Code, rec.Body.String())
	}
	// O ID vem do TOKEN validado, jamais do corpo da requisição.
	if p.got.UserID != 7 || p.got.CurrentPassword != "senha-atual-123" || p.got.NewPassword != "nova-senha-456" {
		t.Fatalf("dados repassados incorretamente: %+v", p.got)
	}
}

func TestChangePassword_ExigeAutenticacao(t *testing.T) {
	p := &fakePasswordChanger{}

	rec := putPassword(t, &fakeVerifier{}, p, "", passwordBody)

	if rec.Code != http.StatusUnauthorized || p.calls != 0 {
		t.Fatalf("esperava 401 sem chamar o serviço; obtive %d, chamadas=%d", rec.Code, p.calls)
	}
}

func TestChangePassword_Erros(t *testing.T) {
	tests := []struct {
		name       string
		err        error
		wantStatus int
		wantCode   string
	}{
		{"senha atual incorreta", auth.ErrCurrentPasswordInvalid, http.StatusUnprocessableEntity, "current_password_invalid"},
		{"senha igual à atual", auth.ErrPasswordUnchanged, http.StatusUnprocessableEntity, "password_unchanged"},
		{"senha nova fraca", auth.ErrPasswordNeedsLetterAndNumber, http.StatusUnprocessableEntity, "password_weak"},
		{"sessão inválida", auth.ErrInvalidToken, http.StatusUnauthorized, "invalid_token"},
		{"erro inesperado", errors.New("disk I/O error"), http.StatusInternalServerError, "internal_error"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := &fakeVerifier{claims: auth.AccessClaims{UserID: 7}}

			rec := putPassword(t, v, &fakePasswordChanger{err: tt.err}, "Bearer tok", passwordBody)

			if rec.Code != tt.wantStatus || errorCode(t, rec) != tt.wantCode {
				t.Fatalf("esperava %d/%s, obtive %d (%s)", tt.wantStatus, tt.wantCode, rec.Code, rec.Body.String())
			}
		})
	}
}

func TestChangePassword_JSONInvalido(t *testing.T) {
	v := &fakeVerifier{claims: auth.AccessClaims{UserID: 7}}

	rec := putPassword(t, v, &fakePasswordChanger{}, "Bearer tok", `{quebrado`)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("esperava 400, obtive %d", rec.Code)
	}
}
