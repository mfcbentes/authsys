package hasher

import (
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
