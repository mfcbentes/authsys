package auth

import (
	"time"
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
