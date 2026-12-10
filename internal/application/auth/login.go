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
	User        *user.User
	AccessToken AccessToken
}

type LoginService struct {
	users     user.Repository
	hasher    PasswordHasher
	tokens    TokenIssuer
	log       *slog.Logger
	dummyHash string // hash descartável para igualar o tempo de resposta
}

func NewLoginService(users user.Repository, hasher PasswordHasher, tokens TokenIssuer, log *slog.Logger) (*LoginService, error) {
	dummy, err := hasher.Hash("senha-descartavel-para-timing")
	if err != nil {
		return nil, fmt.Errorf("gerando hash descartável: %w", err)
	}
	return &LoginService{
		users:     users,
		hasher:    hasher,
		tokens:    tokens,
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

	token, err := s.tokens.IssueAccessToken(u.ID)
	if err != nil {
		return nil, fmt.Errorf("emitindo token: %w", err)
	}

	s.log.InfoContext(ctx, "login realizado", slog.Uint64("user_id", u.ID))
	return &LoginResult{User: u, AccessToken: token}, nil
}
