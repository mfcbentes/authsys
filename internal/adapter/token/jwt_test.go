package token

import (
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

var testSecret = []byte(strings.Repeat("s", 32))

func TestJWTIssuer_EmiteTokenValido(t *testing.T) {
	fixed := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	iss, err := NewJWTIssuer(testSecret, "authsys", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	iss.now = func() time.Time { return fixed }

	tok, err := iss.IssueAccessToken(42)
	if err != nil {
		t.Fatal(err)
	}
	if !tok.ExpiresAt.Equal(fixed.Add(15 * time.Minute)) {
		t.Fatalf("expiração inesperada: %v", tok.ExpiresAt)
	}

	// Valida como o middleware fará: algoritmo restrito + relógio controlado.
	claims := &jwt.RegisteredClaims{}
	_, err = jwt.ParseWithClaims(tok.Value, claims,
		func(*jwt.Token) (any, error) { return testSecret, nil },
		jwt.WithValidMethods([]string{"HS256"}),
		jwt.WithIssuer("authsys"),
		jwt.WithTimeFunc(func() time.Time { return fixed.Add(time.Minute) }),
	)
	if err != nil {
		t.Fatalf("token deveria ser válido: %v", err)
	}
	if claims.Subject != "42" {
		t.Fatalf("sub esperado 42, obtido %q", claims.Subject)
	}
}

func TestJWTIssuer_TokenExpiraEAssinaturaImporta(t *testing.T) {
	fixed := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	iss, _ := NewJWTIssuer(testSecret, "authsys", 15*time.Minute)
	iss.now = func() time.Time { return fixed }
	tok, _ := iss.IssueAccessToken(1)

	parse := func(secret []byte, at time.Time) error {
		_, err := jwt.ParseWithClaims(tok.Value, &jwt.RegisteredClaims{},
			func(*jwt.Token) (any, error) { return secret, nil },
			jwt.WithValidMethods([]string{"HS256"}),
			jwt.WithTimeFunc(func() time.Time { return at }),
		)
		return err
	}

	if err := parse(testSecret, fixed.Add(16*time.Minute)); err == nil {
		t.Error("token vencido deveria ser rejeitado")
	}
	if err := parse([]byte(strings.Repeat("x", 32)), fixed); err == nil {
		t.Error("token validado com segredo diferente deveria ser rejeitado")
	}
}

func TestNewJWTIssuer_SegredoCurto(t *testing.T) {
	if _, err := NewJWTIssuer([]byte("curto"), "authsys", time.Minute); err != ErrSecretTooShort {
		t.Fatalf("esperava ErrSecretTooShort, obtive %v", err)
	}
}
