package httpapi_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/mfcbentes/authsys/internal/adapter/httpapi"
	"github.com/mfcbentes/authsys/internal/application/auth"
	"github.com/mfcbentes/authsys/internal/domain/user"
)

func TestMain(m *testing.M) {
	gin.SetMode(gin.TestMode) // silencia o ruído de debug do Gin
	os.Exit(m.Run())
}

// ---- Fake do caso de uso ----

type fakeRegisterer struct {
	user *user.User
	err  error
	got  auth.RegisterInput // guarda o que o handler enviou
}

func (f *fakeRegisterer) Execute(_ context.Context, in auth.RegisterInput) (*user.User, error) {
	f.got = in
	return f.user, f.err
}

// ---- Helpers ----

const validBody = `{"full_name":"Manoel Fernando Cardoso Bentes","person_code":26,"username":"mfcbentes","email":"mfc@mail.com","password":"senha-segura-123"}`

func post(t *testing.T, f *fakeRegisterer, body string) *httptest.ResponseRecorder {
	t.Helper()

	router := httpapi.NewRouter(slog.New(slog.NewTextHandler(io.Discard, nil)), httpapi.Services{Register: f})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/register", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	router.ServeHTTP(rec, req)
	return rec
}

func errorCode(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()

	var body struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("corpo não é JSON de erro: %v (%s)", err, rec.Body.String())
	}
	return body.Error.Code
}

// ---- Testes ----

func TestRegister_Sucesso(t *testing.T) {
	f := &fakeRegisterer{user: &user.User{
		ID: 1, FullName: "Manoel Fernando Cardoso Bentes", PersonCode: 26,
		Username: "mfcbentes", Email: "mfc@mail.com", PasswordHash: "hash-secreto",
	}}

	rec := post(t, f, validBody)

	if rec.Code != http.StatusCreated {
		t.Fatalf("status esperado 201, obtido %d (%s)", rec.Code, rec.Body.String())
	}
	if f.got.Password != "senha-segura-123" || f.got.Username != "mfcbentes" {
		t.Fatalf("handler não repassou os dados ao caso de uso: %+v", f.got)
	}

	body := rec.Body.String()
	if strings.Contains(body, "hash-secreto") || strings.Contains(body, "password") {
		t.Fatalf("resposta vaza dado sensível: %s", body)
	}

	var resp httpapi.UserResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.ID != 1 || resp.Username != "mfcbentes" || resp.PersonCode != 26 {
		t.Fatalf("resposta inesperada: %+v", resp)
	}
}

func TestRegister_JSONInvalido(t *testing.T) {
	rec := post(t, &fakeRegisterer{}, `{isto não é json`)

	if rec.Code != http.StatusBadRequest || errorCode(t, rec) != "invalid_json" {
		t.Fatalf("esperava 400/invalid_json, obtido %d (%s)", rec.Code, rec.Body.String())
	}
}

func TestRegister_MapeamentoDeErros(t *testing.T) {
	tests := []struct {
		name       string
		err        error
		wantStatus int
		wantCode   string
	}{
		{"username em uso", user.ErrUsernameTaken, http.StatusConflict, "username_taken"},
		{"e-mail em uso", user.ErrEmailTaken, http.StatusConflict, "email_taken"},
		{"e-mail inválido", user.ErrEmailInvalid, http.StatusUnprocessableEntity, "email_invalid"},
		{"senha curta", auth.ErrPasswordTooShort, http.StatusUnprocessableEntity, "password_too_short"},
		{"erro embrulhado", fmt.Errorf("camada: %w", user.ErrUsernameTaken), http.StatusConflict, "username_taken"},
		{"erro inesperado", errors.New("disk I/O error em /var/db"), http.StatusInternalServerError, "internal_error"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := post(t, &fakeRegisterer{err: tt.err}, validBody)

			if rec.Code != tt.wantStatus {
				t.Fatalf("status esperado %d, obtido %d", tt.wantStatus, rec.Code)
			}
			if got := errorCode(t, rec); got != tt.wantCode {
				t.Fatalf("code esperado %q, obtido %q", tt.wantCode, got)
			}
			if strings.Contains(rec.Body.String(), "disk I/O") {
				t.Fatal("detalhe interno vazou na resposta")
			}
		})
	}
}
