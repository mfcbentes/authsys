package user_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/mfcbentes/authsys/internal/domain/user"
)

// validParams devolve um conjunto válido; cada teste altera só o campo que quer quebrar.
func validParams() user.NewUserParams {
	return user.NewUserParams{
		FullName:     "Manoel Fernando Cardoso Bentes",
		PersonCode:   26,
		Username:     "mfcbentes",
		Email:        "mfcbentes.stm@gmail.com",
		PasswordHash: "hash",
	}
}

func TestNewUser(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(p *user.NewUserParams)
		wantErr error
	}{
		{"válido", func(p *user.NewUserParams) {}, nil},
		{"sem nome", func(p *user.NewUserParams) { p.FullName = "" }, user.ErrFullNameRequired},
		{"sem código", func(p *user.NewUserParams) { p.PersonCode = 0 }, user.ErrPersonCodeRequired},
		{"username curto", func(p *user.NewUserParams) { p.Username = "mf" }, user.ErrUsernameInvalid},
		{"username longo", func(p *user.NewUserParams) { p.Username = "usuario_com_nome_muito_longo" }, user.ErrUsernameInvalid},
		{"username com espaço", func(p *user.NewUserParams) { p.Username = "mf c bentes" }, user.ErrUsernameInvalid},
		{"e-mail inválido", func(p *user.NewUserParams) { p.Email = "invalido" }, user.ErrEmailInvalid},
		{"sem hash", func(p *user.NewUserParams) { p.PasswordHash = "" }, user.ErrPasswordHashEmpty},
		{"username com 15 (limite)", func(p *user.NewUserParams) { p.Username = strings.Repeat("a", user.UsernameMaxLen) }, nil},
		{"username com 16 (excede)", func(p *user.NewUserParams) { p.Username = strings.Repeat("a", user.UsernameMaxLen+1) }, user.ErrUsernameInvalid},
		{"username com 3 (limite)", func(p *user.NewUserParams) { p.Username = strings.Repeat("a", user.UsernameMinLen) }, nil},
		{"username com 2 (abaixo do limite)", func(p *user.NewUserParams) { p.Username = strings.Repeat("a", user.UsernameMinLen-1) }, user.ErrUsernameInvalid},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := validParams()
			tt.mutate(&p)

			u, err := user.NewUser(p)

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
	p := validParams()
	p.Username = "  MfCBentes "
	p.Email = "  MFC@Mail.COM "

	u, err := user.NewUser(p)
	if err != nil {
		t.Fatal(err)
	}
	if u.Username != "mfcbentes" || u.Email != "mfc@mail.com" {
		t.Fatalf("normalização falhou: %q / %q", u.Username, u.Email)
	}
}

func TestNewUser_ComecaAtivo(t *testing.T) {
	u, err := user.NewUser(validParams())
	if err != nil {
		t.Fatal(err)
	}
	if !u.Active {
		t.Fatal("usuário novo deveria nascer ativo")
	}
}
