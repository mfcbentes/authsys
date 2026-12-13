package auth

import (
	"context"
	"errors"
	"time"
)

var (
	ErrInvalidToken           = errors.New("token inválido")
	ErrTokenExpired           = errors.New("token expirado")
	ErrInvalidRefreshToken    = errors.New("refresh token inválido ou expirado")
	ErrAccountInactive        = errors.New("conta inativa")
	ErrCurrentPasswordInvalid = errors.New("senha atual incorreta")
	ErrPasswordUnchanged      = errors.New("a nova senha deve ser diferente da atual")
)

type PasswordHasher interface {
	Hash(plain string) (string, error)
	// Compare devolve true se plain corresponde ao hash.
	// Senha incorreta NÃO é erro (ok=false, err=nil); erro é falha real (ex.: hash corrompido).
	Compare(hash, plain string) (ok bool, err error)
}

// AccessToken é o resultado da emissão de um token de acesso.
type AccessToken struct {
	Value     string
	ExpiresAt time.Time
}

// TokenIssuer é a porta de saída para emissão de tokens.
type TokenIssuer interface {
	IssueAccessToken(userID uint64) (AccessToken, error)
}

// AccessClaims é o que o sistema extrai de um token válido.
type AccessClaims struct {
	UserID uint64
}

// TokenVerifier é a porta de entrada de tokens: valida e devolve as claims.
// Só devolve ErrTokenExpired ou ErrInvalidToken.
type TokenVerifier interface {
	VerifyAccessToken(raw string) (AccessClaims, error)
}

// IssuedRefreshToken é o refresh token em texto puro, devolvido UMA vez ao cliente.
type IssuedRefreshToken struct {
	Value     string
	ExpiresAt time.Time
}

type TokenPair struct {
	Access  AccessToken
	Refresh IssuedRefreshToken
}

// SessionStarter é a porta que o Login usa para abrir uma sessão.
type SessionStarter interface {
	Start(ctx context.Context, userID uint64) (*TokenPair, error)
}
