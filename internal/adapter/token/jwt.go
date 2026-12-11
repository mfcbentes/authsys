package token

import (
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/mfcbentes/authsys/internal/application/auth"
)

var _ auth.TokenIssuer = (*JWT)(nil)
var _ auth.TokenVerifier = (*JWT)(nil)

const minSecretBytes = 32 // HS256 pede segredo de ao menos 256 bits

var ErrSecretTooShort = fmt.Errorf("segredo JWT deve ter ao menos %d bytes", minSecretBytes)

type JWT struct {
	secret []byte
	issuer string
	ttl    time.Duration
	now    func() time.Time // injetável para testes
}

func NewJWT(secret []byte, issuer string, ttl time.Duration) (*JWT, error) {
	if len(secret) < minSecretBytes {
		return nil, ErrSecretTooShort
	}
	if ttl <= 0 {
		return nil, errors.New("ttl do token deve ser positivo")
	}
	return &JWT{secret: secret, issuer: issuer, ttl: ttl, now: time.Now}, nil
}

func (j *JWT) IssueAccessToken(userID uint64) (auth.AccessToken, error) {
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

func (j *JWT) VerifyAccessToken(raw string) (auth.AccessClaims, error) {
	claims := &jwt.RegisteredClaims{}

	_, err := jwt.ParseWithClaims(raw, claims,
		func(*jwt.Token) (any, error) { return j.secret, nil },
		jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}), // fecha "alg":"none" e troca de algoritmo
		jwt.WithIssuer(j.issuer),
		jwt.WithExpirationRequired(), // token sem exp é rejeitado
		jwt.WithTimeFunc(j.now),
	)
	if err != nil {
		if errors.Is(err, jwt.ErrTokenExpired) {
			return auth.AccessClaims{}, auth.ErrTokenExpired
		}
		return auth.AccessClaims{}, auth.ErrInvalidToken
	}

	id, err := strconv.ParseUint(claims.Subject, 10, 64)
	if err != nil || id == 0 {
		return auth.AccessClaims{}, auth.ErrInvalidToken
	}
	return auth.AccessClaims{UserID: id}, nil
}
