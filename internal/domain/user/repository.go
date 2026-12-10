package user

import (
	"context"
	"errors"
)

var (
	ErrUsernameTaken = errors.New("nome de usuário já está em uso")
	ErrEmailTaken    = errors.New("e-mail já está em uso")
)

// Repository é a porta de saída para persistência de usuários.
type Repository interface {
	// Create persiste o usuário, preenche u.ID e devolve
	// ErrUsernameTaken ou ErrEmailTaken em caso de duplicidade.
	Create(ctx context.Context, u *User) error
}
