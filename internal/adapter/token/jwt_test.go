package token

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/mfcbentes/authsys/internal/application/auth"
)

var testSecret = []byte(strings.Repeat("s", 32))

func TestJWT_EmiteTokenValido(t *testing.T) {
	fixed := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	iss, err := NewJWT(testSecret, "authsys", 15*time.Minute)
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

func TestJWT_TokenExpiraEAssinaturaImporta(t *testing.T) {
	fixed := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	iss, _ := NewJWT(testSecret, "authsys", 15*time.Minute)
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

func TestNewJWT_SegredoCurto(t *testing.T) {
	if _, err := NewJWT([]byte("curto"), "authsys", time.Minute); err != ErrSecretTooShort {
		t.Fatalf("esperava ErrSecretTooShort, obtive %v", err)
	}
}

func TestVerifyAccessToken(t *testing.T) {
	fixed := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	otherSecret := []byte(strings.Repeat("x", 32))

	claims := func(mutate func(*jwt.RegisteredClaims)) jwt.RegisteredClaims {
		c := jwt.RegisteredClaims{
			Issuer:    "authsys",
			Subject:   "7",
			IssuedAt:  jwt.NewNumericDate(fixed),
			ExpiresAt: jwt.NewNumericDate(fixed.Add(15 * time.Minute)),
		}
		if mutate != nil {
			mutate(&c)
		}
		return c
	}
	sign := func(m jwt.SigningMethod, key any, c jwt.RegisteredClaims) string {
		s, err := jwt.NewWithClaims(m, c).SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}

	tests := []struct {
		name    string
		token   string
		at      time.Time
		wantID  uint64
		wantErr error
	}{
		{"válido", sign(jwt.SigningMethodHS256, testSecret, claims(nil)), fixed.Add(time.Minute), 7, nil},
		{"expirado", sign(jwt.SigningMethodHS256, testSecret, claims(nil)), fixed.Add(16 * time.Minute), 0, auth.ErrTokenExpired},
		{"segredo diferente", sign(jwt.SigningMethodHS256, otherSecret, claims(nil)), fixed, 0, auth.ErrInvalidToken},
		{"alg none", sign(jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType, claims(nil)), fixed, 0, auth.ErrInvalidToken},
		{"outro algoritmo (HS512)", sign(jwt.SigningMethodHS512, testSecret, claims(nil)), fixed, 0, auth.ErrInvalidToken},
		{"issuer errado", sign(jwt.SigningMethodHS256, testSecret, claims(func(c *jwt.RegisteredClaims) { c.Issuer = "outro" })), fixed, 0, auth.ErrInvalidToken},
		{"sem exp", sign(jwt.SigningMethodHS256, testSecret, claims(func(c *jwt.RegisteredClaims) { c.ExpiresAt = nil })), fixed, 0, auth.ErrInvalidToken},
		{"sub não numérico", sign(jwt.SigningMethodHS256, testSecret, claims(func(c *jwt.RegisteredClaims) { c.Subject = "abc" })), fixed, 0, auth.ErrInvalidToken},
		{"lixo", "isto-nao-e-um-jwt", fixed, 0, auth.ErrInvalidToken},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			iss, err := NewJWT(testSecret, "authsys", 15*time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			iss.now = func() time.Time { return tt.at }

			got, err := iss.VerifyAccessToken(tt.token)

			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("erro esperado %v, obtido %v", tt.wantErr, err)
			}
			if got.UserID != tt.wantID {
				t.Fatalf("UserID esperado %d, obtido %d", tt.wantID, got.UserID)
			}
		})
	}
}
