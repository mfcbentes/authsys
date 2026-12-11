package httpapi_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mfcbentes/authsys/internal/adapter/httpapi"
	"github.com/mfcbentes/authsys/internal/application/auth"
)

type fakeAuthenticator struct {
	result *auth.LoginResult
	err    error
}

func (f *fakeAuthenticator) Execute(context.Context, auth.LoginInput) (*auth.LoginResult, error) {
	return f.result, f.err
}

func postLogin(t *testing.T, f *fakeAuthenticator, body string) *httptest.ResponseRecorder {
	t.Helper()
	router := httpapi.NewRouter(slog.New(slog.NewTextHandler(io.Discard, nil)), httpapi.Services{Login: f})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

const loginBody = `{"username":"mfcbentes","password":"senha-segura-123"}`

func TestLogin_Sucesso(t *testing.T) {
	f := &fakeAuthenticator{result: &auth.LoginResult{Tokens: auth.TokenPair{
		Access:  auth.AccessToken{Value: "abc.def.ghi", ExpiresAt: time.Unix(2_000_000_000, 0).UTC()},
		Refresh: auth.IssuedRefreshToken{Value: "refresh-opaco", ExpiresAt: time.Unix(2_100_000_000, 0).UTC()},
	}}}

	rec := postLogin(t, f, loginBody)

	if rec.Code != http.StatusOK {
		t.Fatalf("esperava 200, obtive %d (%s)", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Error("resposta com token deve ter Cache-Control: no-store")
	}

	var resp httpapi.TokenResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.AccessToken != "abc.def.ghi" || resp.TokenType != "Bearer" || resp.RefreshToken != "refresh-opaco" {
		t.Fatalf("resposta inesperada: %+v", resp)
	}
}

func TestLogin_Erros(t *testing.T) {
	tests := []struct {
		name       string
		err        error
		wantStatus int
		wantCode   string
	}{
		{"credenciais inválidas", auth.ErrInvalidCredentials, http.StatusUnauthorized, "invalid_credentials"},
		{"erro inesperado", errors.New("disk I/O error"), http.StatusInternalServerError, "internal_error"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := postLogin(t, &fakeAuthenticator{err: tt.err}, loginBody)

			if rec.Code != tt.wantStatus || errorCode(t, rec) != tt.wantCode {
				t.Fatalf("esperava %d/%s, obtive %d (%s)", tt.wantStatus, tt.wantCode, rec.Code, rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), "disk I/O") {
				t.Fatal("detalhe interno vazou na resposta")
			}
		})
	}
}

func TestLogin_JSONInvalido(t *testing.T) {
	rec := postLogin(t, &fakeAuthenticator{}, `{quebrado`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("esperava 400, obtive %d", rec.Code)
	}
}
