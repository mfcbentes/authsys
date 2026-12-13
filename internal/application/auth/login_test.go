package auth_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/mfcbentes/authsys/internal/application/auth"
	"github.com/mfcbentes/authsys/internal/domain/user"
)

// ---- Fakes específicos do login (fakeRepo e fakeHasher vêm de register_test.go) ----

type fakeTokens struct{}

func (fakeTokens) IssueAccessToken(userID uint64) (auth.AccessToken, error) {
	return auth.AccessToken{
		Value:     fmt.Sprintf("token-%d", userID),
		ExpiresAt: time.Unix(1_000_000, 0),
	}, nil
}

// spyHasher conta quantas vezes o Compare foi chamado.
type spyHasher struct {
	fakeHasher
	compareCalls int
}

func (h *spyHasher) Compare(hash, plain string) (bool, error) {
	h.compareCalls++
	return h.fakeHasher.Compare(hash, plain)
}

// brokenRepo simula falha de infraestrutura na busca.
type brokenRepo struct{ *fakeRepo }

func (brokenRepo) FindByUsername(context.Context, string) (*user.User, error) {
	return nil, errors.New("disk I/O error")
}

// ---- Helpers ----

func newLoginService(t *testing.T, repo user.Repository, h auth.PasswordHasher) *auth.LoginService {
	t.Helper()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc, err := auth.NewLoginService(repo, h, fakeStarter{}, log)
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

// seededRepo devolve um repositório com o usuário mfcbentes / senha-segura-123.
func seededRepo(t *testing.T) *fakeRepo {
	t.Helper()
	repo := newFakeRepo()
	u, err := user.NewUser(user.NewUserParams{
		FullName: "Manoel Fernando Cardoso Bentes", PersonCode: 26,
		Username: "mfcbentes", Email: "mfc@mail.com",
		PasswordHash: "hashed:senha-segura-123", // o que o fakeHasher produziria
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.Create(context.Background(), u); err != nil {
		t.Fatal(err)
	}
	return repo
}

// ---- Testes ----

func TestLogin_Sucesso(t *testing.T) {
	svc := newLoginService(t, seededRepo(t), fakeHasher{})

	// username com espaços e maiúsculas: deve normalizar como no cadastro
	res, err := svc.Execute(context.Background(), auth.LoginInput{Username: "  MFCBentes ", Password: "senha-segura-123"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Tokens.Access.Value != "token-1" || res.User.Username != "mfcbentes" {
		t.Fatalf("resultado inesperado: %+v", res)
	}
}

func TestLogin_CredenciaisInvalidas(t *testing.T) {
	tests := []struct {
		name  string
		input auth.LoginInput
	}{
		{"senha errada", auth.LoginInput{Username: "mfcbentes", Password: "senha-errada-999"}},
		{"usuário inexistente", auth.LoginInput{Username: "fantasma", Password: "senha-segura-123"}},
		{"senha acima do limite", auth.LoginInput{Username: "mfcbentes", Password: strings.Repeat("a", 73)}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc := newLoginService(t, seededRepo(t), fakeHasher{})

			_, err := svc.Execute(context.Background(), tt.input)

			// Mesmo erro em todos os casos: não dá para distinguir "não existe" de "senha errada".
			if !errors.Is(err, auth.ErrInvalidCredentials) {
				t.Fatalf("esperava ErrInvalidCredentials, obtive %v", err)
			}
		})
	}
}

func TestLogin_UsuarioInexistenteAindaExecutaCompare(t *testing.T) {
	spy := &spyHasher{}
	svc := newLoginService(t, seededRepo(t), spy)
	spy.compareCalls = 0 // ignora chamadas da construção

	_, _ = svc.Execute(context.Background(), auth.LoginInput{Username: "fantasma", Password: "qualquer-coisa1"})

	if spy.compareCalls != 1 {
		t.Fatalf("Compare deveria rodar mesmo sem usuário (anti-timing); chamadas: %d", spy.compareCalls)
	}
}

func TestLogin_FalhaDeInfraNaoViraCredencialInvalida(t *testing.T) {
	svc := newLoginService(t, brokenRepo{newFakeRepo()}, fakeHasher{})

	_, err := svc.Execute(context.Background(), auth.LoginInput{Username: "mfcbentes", Password: "senha-segura-123"})

	if err == nil || errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatalf("falha de infraestrutura deveria ser erro interno, obtive %v", err)
	}
}

func (brokenRepo) FindByID(context.Context, uint64) (*user.User, error) {
	return nil, errors.New("disk I/O error")
}

type fakeStarter struct{}

func (fakeStarter) Start(_ context.Context, userID uint64) (*auth.TokenPair, error) {
	return &auth.TokenPair{
		Access:  auth.AccessToken{Value: fmt.Sprintf("token-%d", userID), ExpiresAt: time.Unix(1_000_000, 0)},
		Refresh: auth.IssuedRefreshToken{Value: fmt.Sprintf("refresh-%d", userID), ExpiresAt: time.Unix(2_000_000, 0)},
	}, nil
}

func TestLogin_ContaInativa(t *testing.T) {
	repo := seededRepo(t)
	repo.byUsername["mfcbentes"].Active = false
	svc := newLoginService(t, repo, fakeHasher{})

	// Senha correta: o sistema informa que a conta está inativa.
	_, err := svc.Execute(context.Background(), auth.LoginInput{Username: "mfcbentes", Password: "senha-segura-123"})
	if !errors.Is(err, auth.ErrAccountInactive) {
		t.Fatalf("esperava ErrAccountInactive, obtive %v", err)
	}

	// Senha errada: indistinguível de qualquer outra tentativa falha.
	_, err = svc.Execute(context.Background(), auth.LoginInput{Username: "mfcbentes", Password: "senha-errada-999"})
	if !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatalf("senha errada não deve revelar a situação da conta, obtive %v", err)
	}
}
