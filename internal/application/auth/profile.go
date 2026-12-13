package auth

import (
	"context"
	"errors"
	"fmt"

	"github.com/mfcbentes/authsys/internal/domain/user"
)

// ProfileService devolve o usuário autenticado.
type ProfileService struct {
	users user.Repository
}

func NewProfileService(users user.Repository) *ProfileService {
	return &ProfileService{users: users}
}

func (s *ProfileService) Execute(ctx context.Context, userID uint64) (*user.User, error) {
	u, err := s.users.FindByID(ctx, userID)
	if err != nil {
		if errors.Is(err, user.ErrNotFound) {
			// Token válido para um usuário que não existe mais: a sessão não vale.
			return nil, ErrInvalidToken
		}
		return nil, fmt.Errorf("buscando usuário %d: %w", userID, err)
	}

	if !u.Active {
		return nil, ErrInvalidToken // token válido de conta inativa: a sessão não vale
	}

	return u, nil
}
