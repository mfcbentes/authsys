package auth

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/mfcbentes/authsys/internal/domain/session"
	"github.com/mfcbentes/authsys/internal/domain/user"
)

// SetActiveService ativa ou inativa uma conta. Inativar também encerra todas as sessões.
type SetActiveService struct {
	users    user.Repository
	sessions session.Repository
	log      *slog.Logger
}

func NewSetActiveService(users user.Repository, sessions session.Repository, log *slog.Logger) *SetActiveService {
	return &SetActiveService{users: users, sessions: sessions, log: log.With(slog.String("layer", "service"))}
}

func (s *SetActiveService) Execute(ctx context.Context, userID uint64, active bool) error {
	// 1º muda a conta: a partir daqui login e refresh já recusam o usuário.
	if err := s.users.SetActive(ctx, userID, active); err != nil {
		return err // inclui user.ErrNotFound
	}

	// 2º encerra as sessões. Se falhar, os tokens que sobrarem já são inúteis (o refresh
	// checa a conta); o erro é devolvido e repetir a operação é seguro (idempotente).
	if !active {
		if err := s.sessions.DeleteByUser(ctx, userID); err != nil {
			return fmt.Errorf("encerrando sessões do usuário %d: %w", userID, err)
		}
	}

	s.log.InfoContext(ctx, "situação da conta alterada", slog.Uint64("user_id", userID), slog.Bool("active", active))
	return nil
}
