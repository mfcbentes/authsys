package auth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/mfcbentes/authsys/internal/domain/user"
)

// ErrInvalidCredentials é a ÚNICA resposta para "usuário inexistente" e
// "senha errada": quem tenta entrar não pode distinguir os dois casos.
var ErrInvalidCredentials = errors.New("credenciais inválidas")

type LoginInput struct {
	Username string
	Password string
}

type LoginResult struct {
	User   *user.User
	Tokens TokenPair
}

type LoginService struct {
	users     user.Repository
	hasher    PasswordHasher
	sessions  SessionStarter // ← no lugar de TokenIssuer
	log       *slog.Logger
	dummyHash string
}

func NewLoginService(users user.Repository, hasher PasswordHasher, sessions SessionStarter, log *slog.Logger) (*LoginService, error) {
	dummy, err := hasher.Hash("senha-descartavel-para-timing")
	if err != nil {
		return nil, fmt.Errorf("gerando hash descartável: %w", err)
	}
	return &LoginService{
		users:     users,
		hasher:    hasher,
		sessions:  sessions,
		log:       log.With(slog.String("layer", "service")),
		dummyHash: dummy,
	}, nil
}

func (s *LoginService) Execute(ctx context.Context, in LoginInput) (*LoginResult, error) {
	// Senha acima do limite do bcrypt nunca pode ser válida: recusa sem gastar CPU.
	if len(in.Password) > PasswordMaxBytes {
		return nil, ErrInvalidCredentials
	}

	username := strings.ToLower(strings.TrimSpace(in.Username)) // mesma normalização do cadastro

	u, err := s.users.FindByUsername(ctx, username)
	hash := s.dummyHash
	switch {
	case err == nil:
		hash = u.PasswordHash
	case errors.Is(err, user.ErrNotFound):
		// segue com o hash descartável: o Compare abaixo gasta o mesmo tempo
	default:
		return nil, fmt.Errorf("buscando usuário: %w", err)
	}

	ok, err := s.hasher.Compare(hash, in.Password)
	if err != nil {
		return nil, fmt.Errorf("comparando senha: %w", err)
	}
	if u == nil || !ok {
		s.log.InfoContext(ctx, "login recusado", slog.String("username", username))
		return nil, ErrInvalidCredentials
	}

	// A senha estava correta, então revelar a situação da conta não ajuda um atacante.
	if !u.Active {
		s.log.InfoContext(ctx, "login recusado: conta inativa", slog.Uint64("user_id", u.ID))
		return nil, ErrAccountInactive
	}

	tokens, err := s.sessions.Start(ctx, u.ID)
	if err != nil {
		return nil, fmt.Errorf("emitindo token: %w", err)
	}

	s.log.InfoContext(ctx, "login realizado", slog.Uint64("user_id", u.ID))
	return &LoginResult{User: u, Tokens: *tokens}, nil
}
