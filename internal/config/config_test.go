package config_test

import (
	"bytes"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/mfcbentes/authsys/internal/config"
)

const goodSecret = "um-segredo-de-teste-com-mais-de-32-caracteres"

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestLoad_Padroes(t *testing.T) {
	cfg, err := config.Load(env(map[string]string{"JWT_SECRET": goodSecret}))
	if err != nil {
		t.Fatal(err)
	}

	if cfg.Env != config.EnvDevelopment || cfg.Addr != ":8080" || cfg.DBPath != "authsys.db" ||
		cfg.JWTTTL != 15*time.Minute || cfg.RefreshTTL != 168*time.Hour ||
		len(cfg.CORSOrigins) != 0 || len(cfg.TrustedProxies) != 0 {
		t.Fatalf("padrões inesperados: %+v", cfg)
	}
}

func TestLoad_Erros(t *testing.T) {
	tests := []struct {
		name     string
		vars     map[string]string
		noSecret bool
		want     string
	}{
		{"sem segredo", nil, true, "JWT_SECRET"},
		{"ambiente inválido", map[string]string{"APP_ENV": "staging"}, false, "APP_ENV"},
		{"jwt ttl ilegível", map[string]string{"JWT_TTL": "abc"}, false, "JWT_TTL"},
		{"jwt ttl negativo", map[string]string{"JWT_TTL": "-5m"}, false, "JWT_TTL"},
		{"jwt ttl acima do limite", map[string]string{"JWT_TTL": "2h"}, false, "JWT_TTL não pode passar"},
		{"refresh menor que access", map[string]string{"JWT_TTL": "1h", "REFRESH_TTL": "30m"}, false, "REFRESH_TTL"},
		{"origem com barra final", map[string]string{"CORS_ALLOWED_ORIGINS": "http://localhost:5173/"}, false, "origem inválida"},
		{"origem coringa", map[string]string{"CORS_ALLOWED_ORIGINS": "*"}, false, "origem inválida"},
		{"proxy inválido", map[string]string{"TRUSTED_PROXIES": "abc"}, false, "TRUSTED_PROXIES"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			vars := map[string]string{}
			if !tt.noSecret {
				vars["JWT_SECRET"] = goodSecret
			}
			for k, v := range tt.vars {
				vars[k] = v
			}

			_, err := config.Load(env(vars))

			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("esperava erro contendo %q, obtive %v", tt.want, err)
			}
		})
	}
}

func TestLoad_ReportaTodosOsErrosDeUmaVez(t *testing.T) {
	_, err := config.Load(env(map[string]string{"APP_ENV": "x", "JWT_TTL": "abc"}))

	if err == nil {
		t.Fatal("esperava erro")
	}
	for _, want := range []string{"APP_ENV", "JWT_TTL", "JWT_SECRET"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("o erro deveria mencionar %s: %v", want, err)
		}
	}
}

func TestLoad_ListasSeparadasPorVirgula(t *testing.T) {
	cfg, err := config.Load(env(map[string]string{
		"JWT_SECRET":           goodSecret,
		"CORS_ALLOWED_ORIGINS": "http://localhost:5173, https://app.exemplo.com",
		"TRUSTED_PROXIES":      "10.0.0.0/8, 127.0.0.1",
	}))
	if err != nil {
		t.Fatal(err)
	}

	if len(cfg.CORSOrigins) != 2 || cfg.CORSOrigins[1] != "https://app.exemplo.com" ||
		len(cfg.TrustedProxies) != 2 || cfg.TrustedProxies[0] != "10.0.0.0/8" {
		t.Fatalf("listas incorretas: %+v", cfg)
	}
}

func TestSecret_NaoVazaEmImpressoes(t *testing.T) {
	cfg, err := config.Load(env(map[string]string{"JWT_SECRET": goodSecret}))
	if err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	slog.New(slog.NewTextHandler(&buf, nil)).Info("cfg", slog.Any("config", cfg), slog.Any("segredo", cfg.JWTSecret))

	for _, out := range []string{
		fmt.Sprintf("%v", cfg), fmt.Sprintf("%+v", cfg), fmt.Sprintf("%#v", cfg), buf.String(),
	} {
		if strings.Contains(out, goodSecret) {
			t.Fatalf("o segredo vazou: %s", out)
		}
	}
	if string(cfg.JWTSecret) != goodSecret {
		t.Fatal("o valor real precisa continuar acessível com string()")
	}
}
