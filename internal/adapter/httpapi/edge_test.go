package httpapi_test

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mfcbentes/authsys/internal/adapter/httpapi"
	"github.com/mfcbentes/authsys/internal/logging"
)

// ---- Helpers compartilhados com ratelimit_test.go ----

func serve(t *testing.T, svc httpapi.Services, req *http.Request, opts ...httpapi.Option) *httptest.ResponseRecorder {
	t.Helper()
	router := httpapi.NewRouter(slog.New(slog.NewTextHandler(io.Discard, nil)), svc, opts...)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

func jsonReq(method, path, body string) *http.Request {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	return req
}

// ---- Request ID ----

func TestRequestID_GeraQuandoAusente(t *testing.T) {
	rec := serve(t, httpapi.Services{}, httptest.NewRequest(http.MethodGet, "/healthz", nil))

	if id := rec.Header().Get("X-Request-ID"); len(id) != 16 {
		t.Fatalf("esperava um ID gerado de 16 caracteres, obtive %q", id)
	}
}

func TestRequestID_AceitaSomenteFormatoSeguro(t *testing.T) {
	tests := []struct {
		name, sent string
		wantEcho   bool
	}{
		{"válido", "meu-id_12345", true},
		{"curto demais", "abc", false},
		{"com espaço", "id com espaco", false},
		{"com aspas e quebra de linha", "id\"x\n12345678", false},
		{"longo demais", strings.Repeat("a", 65), false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
			req.Header.Set("X-Request-ID", tt.sent)

			got := serve(t, httpapi.Services{}, req).Header().Get("X-Request-ID")

			if (got == tt.sent) != tt.wantEcho {
				t.Fatalf("enviado %q, devolvido %q (eco esperado: %v)", tt.sent, got, tt.wantEcho)
			}
		})
	}
}

func TestRequestID_AparecenosLogs(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(logging.NewHandler(slog.NewJSONHandler(&buf, nil)))
	router := httpapi.NewRouter(log, httpapi.Services{})

	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.Header.Set("X-Request-ID", "meu-id-12345")
	router.ServeHTTP(httptest.NewRecorder(), req)

	if !strings.Contains(buf.String(), `"request_id":"meu-id-12345"`) {
		t.Fatalf("o log da requisição deveria trazer o request_id: %s", buf.String())
	}
}

// ---- Cabeçalhos de segurança ----

func TestSecurityHeaders(t *testing.T) {
	rec := serve(t, httpapi.Services{}, httptest.NewRequest(http.MethodGet, "/healthz", nil))

	want := map[string]string{
		"X-Content-Type-Options":  "nosniff",
		"Referrer-Policy":         "no-referrer",
		"X-Frame-Options":         "DENY",
		"Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'", // texto exato: erro de digitação = sem proteção
		"Cache-Control":           "no-store",
	}
	for header, value := range want {
		if got := rec.Header().Get(header); got != value {
			t.Errorf("%s: esperava %q, obtive %q", header, value, got)
		}
	}
}

// ---- CORS ----

const allowedOrigin = "http://localhost:5173"

func preflight(origin string) *http.Request {
	req := httptest.NewRequest(http.MethodOptions, "/api/v1/auth/login", nil)
	req.Header.Set("Origin", origin)
	req.Header.Set("Access-Control-Request-Method", "POST")
	req.Header.Set("Access-Control-Request-Headers", "content-type,authorization")
	return req
}

func TestCORS_PreflightDeOrigemPermitida(t *testing.T) {
	rec := serve(t, httpapi.Services{}, preflight(allowedOrigin), httpapi.WithCORS([]string{allowedOrigin}))

	if rec.Code != http.StatusNoContent {
		t.Fatalf("esperava 204, obtive %d", rec.Code)
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != allowedOrigin {
		t.Errorf("Allow-Origin esperado %q, obtido %q", allowedOrigin, got)
	}
	if !strings.Contains(strings.ToLower(rec.Header().Get("Access-Control-Allow-Headers")), "authorization") {
		t.Errorf("Allow-Headers deveria incluir Authorization: %q", rec.Header().Get("Access-Control-Allow-Headers"))
	}
}

func TestCORS_OrigemNaoListadaNaoRecebeCabecalhos(t *testing.T) {
	rec := serve(t, httpapi.Services{}, preflight("http://evil.example"), httpapi.WithCORS([]string{allowedOrigin}))

	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("origem não listada não pode receber Allow-Origin, obtive %q", got)
	}
}

func TestCORS_SemConfiguracaoNaoHaCabecalhos(t *testing.T) {
	rec := serve(t, httpapi.Services{}, preflight(allowedOrigin)) // sem WithCORS

	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("sem origens configuradas o CORS deve ficar desligado, obtive %q", got)
	}
}

func TestCORS_RespostaNormalExpoeCabecalhosUteis(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.Header.Set("Origin", allowedOrigin)

	rec := serve(t, httpapi.Services{}, req, httpapi.WithCORS([]string{allowedOrigin}))

	if rec.Header().Get("Access-Control-Allow-Origin") != allowedOrigin {
		t.Fatal("origem permitida deveria receber Allow-Origin")
	}
	expose := rec.Header().Get("Access-Control-Expose-Headers")
	if !strings.Contains(expose, "X-Request-Id") || !strings.Contains(expose, "Retry-After") {
		t.Errorf("deveria expor X-Request-ID e Retry-After: %q", expose)
	}
}
