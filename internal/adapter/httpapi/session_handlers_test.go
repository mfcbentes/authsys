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

type fakeRefresher struct {
	pair     *auth.TokenPair
	err      error
	gotToken string
}

func (f *fakeRefresher) Refresh(_ context.Context, raw string) (*auth.TokenPair, error) {
	f.gotToken = raw
	return f.pair, f.err
}

type fakeCloser struct {
	err      error
	gotToken string
}

func (f *fakeCloser) Logout(_ context.Context, raw string) error {
	f.gotToken = raw
	return f.err
}

func postJSON(t *testing.T, svc httpapi.Services, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	router := httpapi.NewRouter(slog.New(slog.NewTextHandler(io.Discard, nil)), svc)

	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

const refreshBody = `{"refresh_token":"tok-antigo"}`

func TestRefresh_Sucesso(t *testing.T) {
	f := &fakeRefresher{pair: &auth.TokenPair{
		Access:  auth.AccessToken{Value: "novo.access.jwt", ExpiresAt: time.Unix(2_000_000_000, 0).UTC()},
		Refresh: auth.IssuedRefreshToken{Value: "tok-novo", ExpiresAt: time.Unix(2_100_000_000, 0).UTC()},
	}}

	rec := postJSON(t, httpapi.Services{Refresh: f}, "/api/v1/auth/refresh", refreshBody)

	if rec.Code != http.StatusOK {
		t.Fatalf("esperava 200, obtive %d (%s)", rec.Code, rec.Body.String())
	}
	if f.gotToken != "tok-antigo" {
		t.Fatalf("token não foi repassado: %q", f.gotToken)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Error("resposta com tokens deve ter Cache-Control: no-store")
	}

	var resp httpapi.TokenResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.AccessToken != "novo.access.jwt" || resp.RefreshToken != "tok-novo" {
		t.Fatalf("resposta inesperada: %+v", resp)
	}
}

func TestRefresh_Erros(t *testing.T) {
	tests := []struct {
		name       string
		err        error
		wantStatus int
		wantCode   string
	}{
		{"token inválido", auth.ErrInvalidRefreshToken, http.StatusUnauthorized, "invalid_refresh_token"},
		{"erro inesperado", errors.New("disk I/O error"), http.StatusInternalServerError, "internal_error"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := postJSON(t, httpapi.Services{Refresh: &fakeRefresher{err: tt.err}}, "/api/v1/auth/refresh", refreshBody)

			if rec.Code != tt.wantStatus || errorCode(t, rec) != tt.wantCode {
				t.Fatalf("esperava %d/%s, obtive %d (%s)", tt.wantStatus, tt.wantCode, rec.Code, rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), "disk I/O") {
				t.Fatal("detalhe interno vazou na resposta")
			}
		})
	}
}

func TestRefresh_JSONInvalido(t *testing.T) {
	rec := postJSON(t, httpapi.Services{Refresh: &fakeRefresher{}}, "/api/v1/auth/refresh", `{quebrado`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("esperava 400, obtive %d", rec.Code)
	}
}

func TestLogout_Sucesso(t *testing.T) {
	f := &fakeCloser{}

	rec := postJSON(t, httpapi.Services{Logout: f}, "/api/v1/auth/logout", refreshBody)

	if rec.Code != http.StatusNoContent || rec.Body.Len() != 0 {
		t.Fatalf("esperava 204 sem corpo, obtive %d (%q)", rec.Code, rec.Body.String())
	}
	if f.gotToken != "tok-antigo" {
		t.Fatalf("token não foi repassado: %q", f.gotToken)
	}
}

func TestLogout_FalhaDeInfra(t *testing.T) {
	rec := postJSON(t, httpapi.Services{Logout: &fakeCloser{err: errors.New("disk I/O error")}}, "/api/v1/auth/logout", refreshBody)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("esperava 500, obtive %d", rec.Code)
	}
}
