package auth_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/mfcbentes/authsys/internal/application/auth"
	"github.com/mfcbentes/authsys/internal/domain/user"
)

// ---- Fakes (adaptadores de teste) ----

type fakeRepo struct {
	byUsername map[string]*user.User
	byEmail    map[string]*user.User
	nextID     uint64
}

func newFakeRepo() *fakeRepo {
	return &fakeRepo{
		byUsername: map[string]*user.User{},
		byEmail:    map[string]*user.User{},
	}
}

func (r *fakeRepo) Create(_ context.Context, u *user.User) error {
	if _, ok := r.byUsername[u.Username]; ok {
		return user.ErrUsernameTaken
	}
	if _, ok := r.byEmail[u.Email]; ok {
		return user.ErrEmailTaken
	}
	r.nextID++
	u.ID = r.nextID
	r.byUsername[u.Username] = u
	r.byEmail[u.Email] = u
	return nil
}

type fakeHasher struct{}

func (fakeHasher) Hash(plain string) (string, error) { return "hashed:" + plain, nil }

// ---- Helpers ----

func newService() (*auth.RegisterService, *fakeRepo) {
	repo := newFakeRepo()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	return auth.NewRegisterService(repo, fakeHasher{}, log), repo
}

func validInput() auth.RegisterInput {
	return auth.RegisterInput{
		FullName:   "Manoel Fernando Cardoso Bentes",
		PersonCode: 26,
		Username:   "mfcbentes",
		Email:      "mfcbentes.stm@gmail.com",
		Password:   "senha-segura-123",
	}
}

// ---- Testes ----

func TestRegister_Sucesso(t *testing.T) {
	svc, repo := newService()
	in := validInput()

	u, err := svc.Execute(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if u.ID == 0 {
		t.Error("esperava ID preenchido pelo repositório")
	}
	if u.PasswordHash == in.Password {
		t.Error("a senha foi guardada em texto puro!")
	}
	if _, ok := repo.byUsername["mfcbentes"]; !ok {
		t.Error("usuário não foi persistido")
	}
}

func TestRegister_Erros(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(in *auth.RegisterInput)
		wantErr error
	}{
		{"senha curta", func(in *auth.RegisterInput) { in.Password = "1234567" }, auth.ErrPasswordTooShort},
		{"senha longa demais", func(in *auth.RegisterInput) { in.Password = strings.Repeat("a", 73) }, auth.ErrPasswordTooLong},
		{"e-mail inválido (erro de domínio propaga)", func(in *auth.RegisterInput) { in.Email = "invalido" }, user.ErrEmailInvalid},
		{"senha sem números", func(in *auth.RegisterInput) { in.Password = "somenteletras" }, auth.ErrPasswordNeedsLetterAndNumber},
		{"senha sem letras", func(in *auth.RegisterInput) { in.Password = "123456789" }, auth.ErrPasswordNeedsLetterAndNumber},
		{"senha igual ao username", func(in *auth.RegisterInput) { in.Username = "mfcbentes1"; in.Password = "mfcbentes1" }, auth.ErrPasswordEqualsUsername},
		{"senha igual ao username (maiúsculas)", func(in *auth.RegisterInput) { in.Username = "mfcbentes1"; in.Password = "MFCBentes1" }, auth.ErrPasswordEqualsUsername},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc, _ := newService()
			in := validInput()
			tt.mutate(&in)

			_, err := svc.Execute(context.Background(), in)

			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("esperava %v, obtive %v", tt.wantErr, err)
			}
		})
	}
}

func TestRegister_Duplicidade(t *testing.T) {
	svc, _ := newService()
	if _, err := svc.Execute(context.Background(), validInput()); err != nil {
		t.Fatal(err)
	}

	t.Run("username repetido", func(t *testing.T) {
		in := validInput()
		in.Email = "outro@mail.com"
		_, err := svc.Execute(context.Background(), in)
		if !errors.Is(err, user.ErrUsernameTaken) {
			t.Fatalf("esperava ErrUsernameTaken, obtive %v", err)
		}
	})

	t.Run("e-mail repetido", func(t *testing.T) {
		in := validInput()
		in.Username = "outrouser"
		_, err := svc.Execute(context.Background(), in)
		if !errors.Is(err, user.ErrEmailTaken) {
			t.Fatalf("esperava ErrEmailTaken, obtive %v", err)
		}
	})
}

func (r *fakeRepo) FindByUsername(_ context.Context, username string) (*user.User, error) {
	u, ok := r.byUsername[username]
	if !ok {
		return nil, user.ErrNotFound
	}
	return u, nil
}

func (fakeHasher) Compare(hash, plain string) (bool, error) { return hash == "hashed:"+plain, nil }

func (r *fakeRepo) FindByID(_ context.Context, id uint64) (*user.User, error) {
	for _, u := range r.byUsername {
		if u.ID == id {
			return u, nil
		}
	}
	return nil, user.ErrNotFound
}

func (r *fakeRepo) SetActive(_ context.Context, id uint64, active bool) error {
	for _, u := range r.byUsername {
		if u.ID == id {
			u.Active = active
			return nil
		}
	}
	return user.ErrNotFound
}

func (r *fakeRepo) UpdatePasswordHash(_ context.Context, id uint64, hash string) error {
	for _, u := range r.byUsername {
		if u.ID == id {
			u.PasswordHash = hash
			return nil
		}
	}
	return user.ErrNotFound
}
