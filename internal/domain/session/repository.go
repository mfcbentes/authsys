package session

import (
	"context"
	"errors"
	"time"
)

var (
	ErrNotFound       = errors.New("refresh token não encontrado")
	ErrAlreadyRevoked = errors.New("refresh token já foi revogado")
)

type Repository interface {
	Create(ctx context.Context, t *RefreshToken) error

	// FindByHash devolve ErrNotFound se não existir.
	FindByHash(ctx context.Context, hash string) (*RefreshToken, error)

	// Rotate revoga o token oldID e cria next, ATOMICAMENTE.
	// Devolve ErrAlreadyRevoked (sem criar nada) se oldID já estava revogado.
	Rotate(ctx context.Context, oldID uint64, next *RefreshToken, now time.Time) error

	// RevokeFamily revoga todos os tokens ainda ativos da família.
	RevokeFamily(ctx context.Context, familyID string, now time.Time) error

	// DeleteByUser encerra TODAS as sessões do usuário, removendo seus tokens.
	DeleteByUser(ctx context.Context, userID uint64) error

	// DeleteExpired remove os tokens vencidos antes de now e devolve quantos foram.
	DeleteExpired(ctx context.Context, now time.Time) (int64, error)
}
