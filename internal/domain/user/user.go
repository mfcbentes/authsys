package user

import (
	"errors"
	"fmt"
	"net/mail"
	"strings"
)

const (
	UsernameMinLen = 3
	UsernameMaxLen = 15
)

var (
	ErrFullNameRequired   = errors.New("nome completo é obrigatório")
	ErrPersonCodeRequired = errors.New("código de pessoa é obrigatório")
	ErrUsernameInvalid    = fmt.Errorf("nome de usuário deve ter entre %d e %d caracteres, sem espaços", UsernameMinLen, UsernameMaxLen)
	ErrEmailInvalid       = errors.New("e-mail inválido")
	ErrPasswordHashEmpty  = errors.New("hash da senha é obrigatório")
)

// User é a entidade central do domínio.
type User struct {
	ID           uint64
	FullName     string
	PersonCode   uint64 // vínculo futuro com Pessoa
	Username     string // Único (a unicidade é garantida pelo banco/repositório)
	PasswordHash string // NUNCA a senha em texto puro
	Email        string
	Active       bool // se o usuário está ativo ou desativado
}

// NewUserParams agrupa os dados de criação. Com campos nomeados,
// é impossível trocar username por email sem perceber.
type NewUserParams struct {
	FullName     string
	PersonCode   uint64
	Username     string
	Email        string
	PasswordHash string
	Active       bool
}

func NewUser(p NewUserParams) (*User, error) {
	u := &User{
		FullName:     strings.TrimSpace(p.FullName),
		PersonCode:   p.PersonCode,
		Username:     strings.ToLower(strings.TrimSpace(p.Username)),
		Email:        strings.ToLower(strings.TrimSpace(p.Email)),
		PasswordHash: p.PasswordHash,
		Active:       true, // por padrão, o usuário nasce ativo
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
	if n := len(u.Username); n < UsernameMinLen || n > UsernameMaxLen || strings.ContainsAny(u.Username, " \t\n") {
		return ErrUsernameInvalid
	}
	addr, err := mail.ParseAddress(u.Email)
	if err != nil || addr.Address != u.Email {
		return ErrEmailInvalid
	}
	if u.PasswordHash == "" {
		return ErrPasswordHashEmpty
	}
	return nil
}
