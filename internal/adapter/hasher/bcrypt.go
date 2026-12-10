package hasher

import (
	"errors"

	"golang.org/x/crypto/bcrypt"

	"github.com/mfcbentes/authsys/internal/application/auth"
)

// Garantia em tempo de compilação: *Bcrypt satisfaz a porta.
var _ auth.PasswordHasher = (*Bcrypt)(nil)

type Bcrypt struct {
	cost int
}

// NewBcrypt recebe o custo (cada +1 dobra o tempo de hash).
func NewBcrypt(cost int) *Bcrypt {
	return &Bcrypt{cost: cost}
}

func (b *Bcrypt) Hash(plain string) (string, error) {
	h, err := bcrypt.GenerateFromPassword([]byte(plain), b.cost)
	if err != nil {
		return "", err
	}
	return string(h), nil
}

func (b *Bcrypt) Compare(hash, plain string) (bool, error) {
	err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(plain))
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, bcrypt.ErrMismatchedHashAndPassword):
		return false, nil // senha errada: situação normal
	default:
		return false, err // hash malformado etc.: falha real
	}
}
