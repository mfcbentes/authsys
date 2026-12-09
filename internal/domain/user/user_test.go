package user_test

import (
	"errors"
	"testing"

	"github.com/mfcbentes/authsys/internal/domain/user"
)

func TestNewUser(t *testing.T) {
	tests := []struct {
		name       string
		fullName   string
		personCode uint64
		username   string
		email      string
		hash       string
		wantErr    error
	}{
		{"válido", "Manoel Fernando Cardoso Bentes", 26, "mfcbentes", "mfcbentes.stm@mail.com", "hash", nil},
		{"sem nome", "", 26, "fernando", "f@mail.com", "hash", user.ErrFullNameRequired},
		{"sem código", "Fernando", 0, "fernando", "f@mail.com", "hash", user.ErrPersonCodeRequired},
		{"username curto", "Fernando", 1, "fe", "f@mail.com", "hash", user.ErrUsernameInvalid},
		{"username com espaço", "Fernando", 1, "fer nando", "f@mail.com", "hash", user.ErrUsernameInvalid},
		{"e-mail inválido", "Fernando", 1, "fernando", "invalido", "hash", user.ErrEmailInvalid},
		{"sem hash", "Fernando", 1, "fernando", "f@mail.com", "", user.ErrPasswordHashEmpty},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			u, err := user.NewUser(tt.fullName, tt.personCode, tt.username, tt.email, tt.hash)

			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("erro esperado %v, obtido %v", tt.wantErr, err)
			}
			if tt.wantErr == nil && u == nil {
				t.Fatal("esperava um usuário, obtive nil")
			}
		})
	}
}

func TestNewUser_NormalizaUsernameEEmail(t *testing.T) {
	u, err := user.NewUser("Fernando", 1, "  FeRnAnDo ", "  F@Mail.COM ", "hash")
	//                                 ^ número, sem aspas
	if err != nil {
		t.Fatal(err)
	}
	if u.Username != "fernando" || u.Email != "f@mail.com" {
		t.Fatalf("normalização falhou: %q / %q", u.Username, u.Email)
	}
}
