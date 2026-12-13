package user

import (
	"context"
	"errors"
)

var (
	ErrUsernameTaken = errors.New("nome de usuário já está em uso")
	ErrEmailTaken    = errors.New("e-mail já está em uso")
	ErrNotFound      = errors.New("usuário não encontrado")
)

// Repository é a porta de saída para persistência de usuários.
type Repository interface {
	// Create persiste o usuário, preenche u.ID e devolve
	// ErrUsernameTaken ou ErrEmailTaken em caso de duplicidade.
	Create(ctx context.Context, u *User) error
	// FindByUsername devolve ErrNotFound quando não existe.
	FindByUsername(ctx context.Context, username string) (*User, error)
	// FindByID devolve ErrNotFound quando não existe.
	FindByID(ctx context.Context, id uint64) (*User, error)
	// SetActive ativa ou inativa o usuário (idempotente). ErrNotFound se não existir.
	SetActive(ctx context.Context, id uint64, active bool) error
	// UpdatePasswordHash troca o hash da senha. ErrNotFound se não existir.
	UpdatePasswordHash(ctx context.Context, id uint64, hash string) error
}
