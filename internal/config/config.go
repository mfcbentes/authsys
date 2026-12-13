package config

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"strings"
	"time"
)

const (
	EnvDevelopment = "development"
	EnvProduction  = "production"

	maxAccessTTL = time.Hour
)

// Secret guarda um valor sensível. Qualquer impressão (fmt, slog) mostra [REDACTED];
// para usar o valor real é preciso pedir de forma explícita: string(secret).
type Secret string

func (Secret) String() string       { return "[REDACTED]" }
func (Secret) GoString() string     { return "[REDACTED]" } // verbo %#v
func (Secret) LogValue() slog.Value { return slog.StringValue("[REDACTED]") }

type Config struct {
	Env            string
	Addr           string
	DBPath         string
	JWTSecret      Secret
	JWTTTL         time.Duration
	RefreshTTL     time.Duration
	CORSOrigins    []string
	TrustedProxies []string
}

func (c Config) IsProduction() bool { return c.Env == EnvProduction }

func LoadFromEnv() (Config, error) { return Load(os.Getenv) }

// Load lê a configuração de getenv (injetável: os testes não tocam no ambiente real)
// e devolve TODOS os problemas encontrados, juntos.
func Load(getenv func(string) string) (Config, error) {
	var errs []error
	fail := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }

	get := func(key, fallback string) string {
		if v := strings.TrimSpace(getenv(key)); v != "" {
			return v
		}
		return fallback
	}
	duration := func(key, fallback string) time.Duration {
		raw := get(key, fallback)
		d, err := time.ParseDuration(raw)
		if err != nil || d <= 0 {
			fail("%s inválido (%q): use uma duração positiva, ex.: 15m, 168h", key, raw)
			return 0
		}
		return d
	}

	cfg := Config{
		Env:        get("APP_ENV", EnvDevelopment),
		Addr:       get("ADDR", ":8080"),
		DBPath:     get("DB_PATH", "authsys.db"),
		JWTSecret:  Secret(getenv("JWT_SECRET")),
		JWTTTL:     duration("JWT_TTL", "15m"),
		RefreshTTL: duration("REFRESH_TTL", "168h"),
	}

	if cfg.Env != EnvDevelopment && cfg.Env != EnvProduction {
		fail("APP_ENV inválido (%q): use %q ou %q", cfg.Env, EnvDevelopment, EnvProduction)
	}
	if cfg.JWTSecret == "" {
		fail("JWT_SECRET é obrigatório (gere com: openssl rand -base64 48)")
	}
	if cfg.JWTTTL > maxAccessTTL {
		fail("JWT_TTL não pode passar de %s (access token longo enfraquece a revogação)", maxAccessTTL)
	}
	if cfg.JWTTTL > 0 && cfg.RefreshTTL > 0 && cfg.RefreshTTL <= cfg.JWTTTL {
		fail("REFRESH_TTL (%s) deve ser maior que JWT_TTL (%s)", cfg.RefreshTTL, cfg.JWTTTL)
	}

	for _, origin := range splitList(getenv("CORS_ALLOWED_ORIGINS")) {
		if err := validateOrigin(origin); err != nil {
			errs = append(errs, err)
			continue
		}
		cfg.CORSOrigins = append(cfg.CORSOrigins, origin)
	}
	for _, p := range splitList(getenv("TRUSTED_PROXIES")) {
		if !validProxy(p) {
			fail("TRUSTED_PROXIES: %q não é um IP nem um CIDR", p)
			continue
		}
		cfg.TrustedProxies = append(cfg.TrustedProxies, p)
	}

	return cfg, errors.Join(errs...)
}

func splitList(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// validateOrigin exige esquema://host[:porta]: o navegador compara a origem como TEXTO
// exato, então barra final, caminho ou coringa nunca casariam (ou, pior, abririam demais).
func validateOrigin(o string) error {
	u, err := url.Parse(o)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" ||
		u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return fmt.Errorf("CORS_ALLOWED_ORIGINS: origem inválida %q (use esquema://host[:porta], sem barra final nem caminho)", o)
	}
	return nil
}

func validProxy(p string) bool {
	if net.ParseIP(p) != nil {
		return true
	}
	_, _, err := net.ParseCIDR(p)
	return err == nil
}
