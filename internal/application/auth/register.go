package auth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/mfcbentes/authsys/internal/domain/user"
)

const (
	PasswordMinLen   = 8  // em caracteres
	PasswordMaxBytes = 72 // limite do bcrypt: ignora/rejeita o que passar disso
)

var (
	ErrPasswordTooShort             = fmt.Errorf("senha deve ter no mínimo %d caracteres", PasswordMinLen)
	ErrPasswordTooLong              = fmt.Errorf("senha deve ter no máximo %d bytes", PasswordMaxBytes)
	ErrPasswordNeedsLetterAndNumber = errors.New("senha deve conter letras e números")
	ErrPasswordEqualsUsername       = errors.New("senha não pode ser igual ao nome de usuário")
)

// RegisterInput são os dados vindos de fora (HTTP, CLI...). Aqui a senha ainda é texto puro.
type RegisterInput struct {
	FullName   string
	PersonCode uint64
	Username   string
	Email      string
	Password   string
}

// RegisterService é o caso de uso "cadastrar usuário".
type RegisterService struct {
	users  user.Repository
	hasher PasswordHasher
	log    *slog.Logger
}

func NewRegisterService(users user.Repository, hasher PasswordHasher, log *slog.Logger) *RegisterService {
	return &RegisterService{users: users, hasher: hasher, log: log}
}

func (s *RegisterService) Execute(ctx context.Context, in RegisterInput) (*user.User, error) {
	if err := validatePassword(in.Password, in.Username); err != nil {
		return nil, err
	}

	hash, err := s.hasher.Hash(in.Password)
	if err != nil {
		return nil, fmt.Errorf("gerando hash da senha: %w", err)
	}

	u, err := user.NewUser(user.NewUserParams{
		FullName:     in.FullName,
		PersonCode:   in.PersonCode,
		Username:     in.Username,
		Email:        in.Email,
		PasswordHash: hash,
	})
	if err != nil {
		return nil, err
	}

	if err := s.users.Create(ctx, u); err != nil {
		if !errors.Is(err, user.ErrUsernameTaken) && !errors.Is(err, user.ErrEmailTaken) {
			s.log.ErrorContext(ctx, "falha ao criar usuário", slog.Any("error", err))
		}
		return nil, err
	}

	s.log.InfoContext(ctx, "usuário registrado",
		slog.Uint64("user_id", u.ID),
		slog.String("username", u.Username),
	)
	return u, nil
}

func validatePassword(password, username string) error {
	if utf8.RuneCountInString(password) < PasswordMinLen {
		return ErrPasswordTooShort
	}
	if len(password) > PasswordMaxBytes {
		return ErrPasswordTooLong
	}

	var hasLetter, hasDigit bool
	for _, r := range password {
		switch {
		case unicode.IsLetter(r):
			hasLetter = true
		case unicode.IsDigit(r):
			hasDigit = true
		}
	}
	if !hasLetter || !hasDigit {
		return ErrPasswordNeedsLetterAndNumber
	}

	if strings.EqualFold(password, strings.TrimSpace(username)) {
		return ErrPasswordEqualsUsername
	}
	return nil
}
