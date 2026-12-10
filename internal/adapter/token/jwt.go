package token

import (
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/mfcbentes/authsys/internal/application/auth"
)

var _ auth.TokenIssuer = (*JWTIssuer)(nil)

const minSecretBytes = 32 // HS256 pede segredo de ao menos 256 bits

var ErrSecretTooShort = fmt.Errorf("segredo JWT deve ter ao menos %d bytes", minSecretBytes)

type JWTIssuer struct {
	secret []byte
	issuer string
	ttl    time.Duration
	now    func() time.Time // injetável para testes
}

func NewJWTIssuer(secret []byte, issuer string, ttl time.Duration) (*JWTIssuer, error) {
	if len(secret) < minSecretBytes {
		return nil, ErrSecretTooShort
	}
	if ttl <= 0 {
		return nil, errors.New("ttl do token deve ser positivo")
	}
	return &JWTIssuer{secret: secret, issuer: issuer, ttl: ttl, now: time.Now}, nil
}

func (j *JWTIssuer) IssueAccessToken(userID uint64) (auth.AccessToken, error) {
	now := j.now().UTC()
	expiresAt := now.Add(j.ttl)

	claims := jwt.RegisteredClaims{
		Issuer:    j.issuer,
		Subject:   strconv.FormatUint(userID, 10),
		IssuedAt:  jwt.NewNumericDate(now),
		ExpiresAt: jwt.NewNumericDate(expiresAt),
	}

	signed, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(j.secret)
	if err != nil {
		return auth.AccessToken{}, fmt.Errorf("assinando token: %w", err)
	}
	return auth.AccessToken{Value: signed, ExpiresAt: expiresAt}, nil
}
