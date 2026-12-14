package httpapi_test

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mfcbentes/authsys/internal/adapter/httpapi"
	"github.com/mfcbentes/authsys/internal/application/auth"
)

type fakeLimiter struct {
	allow bool
	wait  time.Duration
	keys  []string
}

func (f *fakeLimiter) Allow(key string) (bool, time.Duration) {
	f.keys = append(f.keys, key)
	return f.allow, f.wait
}

type spyAuth struct{ calls int }

func (s *spyAuth) Execute(context.Context, auth.LoginInput) (*auth.LoginResult, error) {
	s.calls++
	return nil, auth.ErrInvalidCredentials
}

func TestRateLimit_LoginPorIP(t *testing.T) {
	spy := &spyAuth{}
	lim := &fakeLimiter{allow: false, wait: 2500 * time.Millisecond}

	rec := serve(t, httpapi.Services{Login: spy},
		jsonReq(http.MethodPost, "/api/v1/auth/login", `{"username":"ana","password":"x"}`),
		httpapi.WithLimits(httpapi.Limits{LoginByIP: lim}))

	if rec.Code != http.StatusTooManyRequests || errorCode(t, rec) != "rate_limited" {
		t.Fatalf("esperava 429/rate_limited, obtive %d (%s)", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Retry-After"); got != "3" { // 2,5s arredondado para cima
		t.Errorf("Retry-After esperado 3, obtido %q", got)
	}
	if !strings.Contains(rec.Body.String(), `"request_id"`) {
		t.Error("o erro deveria trazer o request_id")
	}
	if spy.calls != 0 {
		t.Fatal("o caso de uso não pode executar quando o limite estoura")
	}
	if len(lim.keys) != 1 || lim.keys[0] != "192.0.2.1" { // IP padrão do httptest
		t.Fatalf("a chave deveria ser o IP da conexão: %v", lim.keys)
	}
}

func TestRateLimit_LoginPorUsername(t *testing.T) {
	longName := strings.Repeat("a", 100)

	tests := []struct {
		name       string
		body       string
		allow      bool
		wantStatus int
		wantKeys   []string
		wantCalls  int
	}{
		{"bloqueado (chave normalizada)", `{"username":"  ANA ","password":"x"}`, false, http.StatusTooManyRequests, []string{"ana"}, 0},
		{"permitido", `{"username":"  ANA ","password":"x"}`, true, http.StatusUnauthorized, []string{"ana"}, 1},
		{"nome gigante nem usa o limitador", `{"username":"` + longName + `","password":"x"}`, false, http.StatusUnauthorized, nil, 1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			spy := &spyAuth{}
			lim := &fakeLimiter{allow: tt.allow, wait: time.Second}

			rec := serve(t, httpapi.Services{Login: spy},
				jsonReq(http.MethodPost, "/api/v1/auth/login", tt.body),
				httpapi.WithLimits(httpapi.Limits{LoginByUsername: lim}))

			if rec.Code != tt.wantStatus || spy.calls != tt.wantCalls {
				t.Fatalf("esperava status %d e %d chamadas; obtive %d e %d", tt.wantStatus, tt.wantCalls, rec.Code, spy.calls)
			}
			if strings.Join(lim.keys, ",") != strings.Join(tt.wantKeys, ",") {
				t.Fatalf("chaves esperadas %v, obtidas %v", tt.wantKeys, lim.keys)
			}
		})
	}
}

func TestRateLimit_TrocaDeSenhaPorUsuario(t *testing.T) {
	v := &fakeVerifier{claims: auth.AccessClaims{UserID: 7}}
	p := &fakePasswordChanger{}
	lim := &fakeLimiter{allow: false, wait: time.Minute}

	req := jsonReq(http.MethodPut, "/api/v1/me/password", passwordBody)
	req.Header.Set("Authorization", "Bearer tok")

	rec := serve(t, httpapi.Services{Verifier: v, PasswordChanger: p}, req,
		httpapi.WithLimits(httpapi.Limits{PasswordByUser: lim}))

	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "60" {
		t.Fatalf("esperava 429 com Retry-After 60; obtive %d / %q", rec.Code, rec.Header().Get("Retry-After"))
	}
	if len(lim.keys) != 1 || lim.keys[0] != "user:7" {
		t.Fatalf("a chave deveria ser o ID do usuário autenticado: %v", lim.keys)
	}
	if p.calls != 0 {
		t.Fatal("o serviço não pode executar quando o limite estoura")
	}
}

func TestRateLimit_SoDepoisDaAutenticacao(t *testing.T) {
	lim := &fakeLimiter{allow: true}

	rec := serve(t, httpapi.Services{Verifier: &fakeVerifier{}, PasswordChanger: &fakePasswordChanger{}},
		jsonReq(http.MethodPut, "/api/v1/me/password", passwordBody), // sem Authorization
		httpapi.WithLimits(httpapi.Limits{PasswordByUser: lim}))

	if rec.Code != http.StatusUnauthorized || len(lim.keys) != 0 {
		t.Fatalf("sem autenticação deveria dar 401 sem consultar o limitador; obtive %d, chaves=%v", rec.Code, lim.keys)
	}
}
