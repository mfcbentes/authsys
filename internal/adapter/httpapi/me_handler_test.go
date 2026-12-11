package httpapi_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/mfcbentes/authsys/internal/adapter/httpapi"
	"github.com/mfcbentes/authsys/internal/application/auth"
	"github.com/mfcbentes/authsys/internal/domain/user"
)

type fakeVerifier struct {
	claims   auth.AccessClaims
	err      error
	gotToken string
}

func (f *fakeVerifier) VerifyAccessToken(raw string) (auth.AccessClaims, error) {
	f.gotToken = raw
	return f.claims, f.err
}

type fakeProfile struct {
	user  *user.User
	err   error
	calls int
	gotID uint64
}

func (f *fakeProfile) Execute(_ context.Context, id uint64) (*user.User, error) {
	f.calls++
	f.gotID = id
	return f.user, f.err
}

func getMe(t *testing.T, v *fakeVerifier, p *fakeProfile, authHeader string) *httptest.ResponseRecorder {
	t.Helper()
	router := httpapi.NewRouter(slog.New(slog.NewTextHandler(io.Discard, nil)),
		httpapi.Services{Verifier: v, Profile: p})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/me", nil)
	if authHeader != "" {
		req.Header.Set("Authorization", authHeader)
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

func TestMe_Sucesso(t *testing.T) {
	v := &fakeVerifier{claims: auth.AccessClaims{UserID: 7}}
	p := &fakeProfile{user: &user.User{ID: 7, Username: "mfcbentes", Email: "mfc@mail.com", PasswordHash: "hash-secreto"}}

	rec := getMe(t, v, p, "bearer tok-ok") // esquema em minúsculas também vale

	if rec.Code != http.StatusOK {
		t.Fatalf("esperava 200, obtive %d (%s)", rec.Code, rec.Body.String())
	}
	if v.gotToken != "tok-ok" || p.gotID != 7 {
		t.Fatalf("token/ID não foram repassados: %q / %d", v.gotToken, p.gotID)
	}

	var resp httpapi.UserResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Username != "mfcbentes" || resp.ID != 7 {
		t.Fatalf("resposta inesperada: %+v", resp)
	}
}

func TestMe_NaoAutenticado(t *testing.T) {
	tests := []struct {
		name       string
		header     string
		verifyErr  error
		wantStatus int
		wantCode   string
	}{
		{"sem cabeçalho", "", nil, http.StatusUnauthorized, "missing_token"},
		{"esquema errado", "Basic abc123", nil, http.StatusUnauthorized, "missing_token"},
		{"Bearer vazio", "Bearer ", nil, http.StatusUnauthorized, "missing_token"},
		{"token inválido", "Bearer lixo", auth.ErrInvalidToken, http.StatusUnauthorized, "invalid_token"},
		{"token expirado", "Bearer velho", auth.ErrTokenExpired, http.StatusUnauthorized, "token_expired"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := &fakeVerifier{err: tt.verifyErr}
			p := &fakeProfile{}

			rec := getMe(t, v, p, tt.header)

			if rec.Code != tt.wantStatus || errorCode(t, rec) != tt.wantCode {
				t.Fatalf("esperava %d/%s, obtive %d (%s)", tt.wantStatus, tt.wantCode, rec.Code, rec.Body.String())
			}
			if rec.Header().Get("WWW-Authenticate") != "Bearer" {
				t.Error("401 deve trazer WWW-Authenticate: Bearer")
			}
			if p.calls != 0 {
				t.Fatal("o handler protegido NÃO pode executar sem autenticação")
			}
		})
	}
}

func TestMe_UsuarioRemovidoOuFalhaDeInfra(t *testing.T) {
	v := &fakeVerifier{claims: auth.AccessClaims{UserID: 7}}

	t.Run("usuário removido", func(t *testing.T) {
		rec := getMe(t, v, &fakeProfile{err: auth.ErrInvalidToken}, "Bearer tok")
		if rec.Code != http.StatusUnauthorized || errorCode(t, rec) != "invalid_token" {
			t.Fatalf("esperava 401/invalid_token, obtive %d (%s)", rec.Code, rec.Body.String())
		}
	})

	t.Run("falha de infra", func(t *testing.T) {
		rec := getMe(t, v, &fakeProfile{err: errors.New("disk I/O error")}, "Bearer tok")
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("esperava 500, obtive %d", rec.Code)
		}
	})
}
