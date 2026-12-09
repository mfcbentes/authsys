package user

import (
	"errors"
	"net/mail"
	"strings"
)

// Erros de domínio: ficam no domínio para que qualquer adaptador
// (HTTP, CLI, gRPC) possa reconhecê-los com errors.Is.
var (
	ErrFullNameRequired   = errors.New("nome completo é obrigatório")
	ErrPersonCodeRequired = errors.New("código de pessoa é obrigatório")
	ErrUsernameInvalid    = errors.New("nome de usuário deve ter entre 3 e 30 caracteres, sem espaços")
	ErrEmailInvalid       = errors.New("e-mail inválido")
	ErrPasswordHashEmpty  = errors.New("hash da senha é obrigatório")
)

// User é a entidade central do domínio.
type User struct {
	ID           uint
	FullName     string
	PersonCode   uint64 // vínculo futuro com Pessoa
	Username     string // Único (a unicidade é garantida pelo banco/repositório)
	PasswordHash string // NUNCA a senha em texto puro
	Email        string
}

// NewUser cria um usuário válido ou devolve um erro.
// Recebe o HASH da senha: quem faz o hash é um serviço (próximo passo).
func NewUser(fullName string, personCode uint64, username, email, passwordHash string) (*User, error) {
	u := &User{
		FullName:     strings.TrimSpace(fullName),
		PersonCode:   personCode, // número não precisa de TrimSpace
		Username:     strings.ToLower(strings.TrimSpace(username)),
		Email:        strings.ToLower(strings.TrimSpace(email)),
		PasswordHash: passwordHash,
	}

	if err := u.validate(); err != nil {
		return nil, err
	}
	return u, nil
}

func (u *User) validate() error {
	if u.FullName == "" {
		return ErrFullNameRequired
	}
	if u.PersonCode == 0 {
		return ErrPersonCodeRequired
	}
	if n := len(u.Username); n < 3 || n > 30 || strings.ContainsAny(u.Username, " \t\n") {
		return ErrUsernameInvalid
	}
	if _, err := mail.ParseAddress(u.Email); err != nil {
		return ErrEmailInvalid
	}
	if u.PasswordHash == "" {
		return ErrPasswordHashEmpty
	}
	return nil
}
