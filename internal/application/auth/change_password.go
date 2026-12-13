package auth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/mfcbentes/authsys/internal/domain/session"
	"github.com/mfcbentes/authsys/internal/domain/user"
)

type ChangePasswordInput struct {
	UserID          uint64
	CurrentPassword string
	NewPassword     string
}

type ChangePasswordService struct {
	users    user.Repository
	sessions session.Repository
	hasher   PasswordHasher
	log      *slog.Logger
}

func NewChangePasswordService(users user.Repository, sessions session.Repository, hasher PasswordHasher, log *slog.Logger) *ChangePasswordService {
	return &ChangePasswordService{users: users, sessions: sessions, hasher: hasher, log: log.With(slog.String("layer", "service"))}
}

func (s *ChangePasswordService) Execute(ctx context.Context, in ChangePasswordInput) error {
	u, err := s.users.FindByID(ctx, in.UserID)
	if err != nil {
		if errors.Is(err, user.ErrNotFound) {
			return ErrInvalidToken // sessão de um usuário que não existe mais
		}
		return fmt.Errorf("buscando usuário: %w", err)
	}
	if !u.Active {
		return ErrInvalidToken
	}

	// 1º prova que quem está na sessão conhece a senha atual (um token roubado não basta).
	if len(in.CurrentPassword) > PasswordMaxBytes {
		return ErrCurrentPasswordInvalid
	}
	ok, err := s.hasher.Compare(u.PasswordHash, in.CurrentPassword)
	if err != nil {
		return fmt.Errorf("comparando senha atual: %w", err)
	}
	if !ok {
		s.log.InfoContext(ctx, "troca de senha recusada: senha atual incorreta", slog.Uint64("user_id", u.ID))
		return ErrCurrentPasswordInvalid
	}

	// 2º aplica a MESMA política do cadastro à senha nova.
	if err := validatePassword(in.NewPassword, u.Username); err != nil {
		return err
	}
	if in.NewPassword == in.CurrentPassword {
		return ErrPasswordUnchanged
	}

	hash, err := s.hasher.Hash(in.NewPassword)
	if err != nil {
		return fmt.Errorf("gerando hash da nova senha: %w", err)
	}
	if err := s.users.UpdatePasswordHash(ctx, u.ID, hash); err != nil {
		return fmt.Errorf("salvando nova senha: %w", err)
	}

	// 3º derruba todas as sessões: quem tinha a senha antiga (inclusive um invasor) perde o acesso.
	if err := s.sessions.DeleteByUser(ctx, u.ID); err != nil {
		return fmt.Errorf("encerrando sessões após troca de senha: %w", err)
	}

	s.log.InfoContext(ctx, "senha alterada; sessões encerradas", slog.Uint64("user_id", u.ID))
	return nil
}
