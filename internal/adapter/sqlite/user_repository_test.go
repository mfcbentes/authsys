package sqlite_test

import (
	"context"
	"database/sql"
	"errors"
	"math"
	"path/filepath"
	"testing"

	"github.com/mfcbentes/authsys/internal/adapter/sqlite"
	"github.com/mfcbentes/authsys/internal/adapter/sqlite/sqlcgen"
	"github.com/mfcbentes/authsys/internal/domain/user"
)

func newTestDB(t *testing.T) *sql.DB {
	t.Helper()

	db, err := sqlite.Open(context.Background(), filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func newDomainUser(t *testing.T, username, email string) *user.User {
	t.Helper()

	u, err := user.NewUser(user.NewUserParams{
		FullName:     "Manoel Fernando Cardoso Bentes",
		PersonCode:   26,
		Username:     username,
		Email:        email,
		PasswordHash: "hash",
	})
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestUserRepository_Create(t *testing.T) {
	db := newTestDB(t)
	repo := sqlite.NewUserRepository(db)
	ctx := context.Background()

	u := newDomainUser(t, "mfcbentes", "mfc@mail.com")
	if err := repo.Create(ctx, u); err != nil {
		t.Fatal(err)
	}
	if u.ID == 0 {
		t.Fatal("esperava ID preenchido")
	}

	// Confere o que realmente foi gravado, usando a query GetUserByUsername.
	got, err := sqlcgen.New(db).GetUserByUsername(ctx, "mfcbentes")
	if err != nil {
		t.Fatal(err)
	}
	if uint64(got.ID) != u.ID || got.PersonCode != 26 ||
		got.Email != "mfc@mail.com" || got.PasswordHash != "hash" {
		t.Fatalf("dados gravados não conferem: %+v", got)
	}
}

func TestUserRepository_Create_Duplicidade(t *testing.T) {
	repo := sqlite.NewUserRepository(newTestDB(t))
	ctx := context.Background()

	if err := repo.Create(ctx, newDomainUser(t, "mfcbentes", "mfc@mail.com")); err != nil {
		t.Fatal(err)
	}

	t.Run("username repetido", func(t *testing.T) {
		err := repo.Create(ctx, newDomainUser(t, "mfcbentes", "outro@mail.com"))
		if !errors.Is(err, user.ErrUsernameTaken) {
			t.Fatalf("esperava ErrUsernameTaken, obtive %v", err)
		}
	})

	t.Run("e-mail repetido", func(t *testing.T) {
		err := repo.Create(ctx, newDomainUser(t, "outrouser", "mfc@mail.com"))
		if !errors.Is(err, user.ErrEmailTaken) {
			t.Fatalf("esperava ErrEmailTaken, obtive %v", err)
		}
	})
}

func TestUserRepository_Create_PersonCodeForaDoIntervalo(t *testing.T) {
	repo := sqlite.NewUserRepository(newTestDB(t))

	u := newDomainUser(t, "mfcbentes", "mfc@mail.com")
	u.PersonCode = math.MaxUint64

	if err := repo.Create(context.Background(), u); err == nil {
		t.Fatal("esperava erro para código acima de MaxInt64")
	}
}

func TestUserRepository_FindByUsername(t *testing.T) {
	repo := sqlite.NewUserRepository(newTestDB(t))
	ctx := context.Background()

	created := newDomainUser(t, "mfcbentes", "mfc@mail.com")
	if err := repo.Create(ctx, created); err != nil {
		t.Fatal(err)
	}

	got, err := repo.FindByUsername(ctx, "mfcbentes")
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != created.ID || got.PersonCode != 26 || got.PasswordHash != "hash" {
		t.Fatalf("usuário recuperado difere do criado: %+v", got)
	}
}

func TestUserRepository_FindByUsername_NaoEncontrado(t *testing.T) {
	repo := sqlite.NewUserRepository(newTestDB(t))

	_, err := repo.FindByUsername(context.Background(), "fantasma")
	if !errors.Is(err, user.ErrNotFound) {
		t.Fatalf("esperava ErrNotFound, obtive %v", err)
	}
}

func TestUserRepository_FindByID(t *testing.T) {
	repo := sqlite.NewUserRepository(newTestDB(t))
	ctx := context.Background()

	created := newDomainUser(t, "mfcbentes", "mfc@mail.com")
	if err := repo.Create(ctx, created); err != nil {
		t.Fatal(err)
	}

	got, err := repo.FindByID(ctx, created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Username != "mfcbentes" || got.PasswordHash != "hash" {
		t.Fatalf("usuário recuperado difere do criado: %+v", got)
	}
}

func TestUserRepository_FindByID_NaoEncontrado(t *testing.T) {
	repo := sqlite.NewUserRepository(newTestDB(t))

	for _, id := range []uint64{999, math.MaxUint64} {
		if _, err := repo.FindByID(context.Background(), id); !errors.Is(err, user.ErrNotFound) {
			t.Fatalf("id %d: esperava ErrNotFound, obtive %v", id, err)
		}
	}
}

func TestUserRepository_SetActive(t *testing.T) {
	repo := sqlite.NewUserRepository(newTestDB(t))
	ctx := context.Background()

	u := newDomainUser(t, "mfcbentes", "mfc@mail.com")
	if err := repo.Create(ctx, u); err != nil {
		t.Fatal(err)
	}

	steps := []struct {
		set  bool
		want bool
	}{{false, false}, {false, false}, {true, true}} // repetir inativação é idempotente

	for _, s := range steps {
		if err := repo.SetActive(ctx, u.ID, s.set); err != nil {
			t.Fatal(err)
		}
		got, err := repo.FindByID(ctx, u.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.Active != s.want {
			t.Fatalf("Active esperado %v, obtido %v", s.want, got.Active)
		}
	}

	if err := repo.SetActive(ctx, 999, false); !errors.Is(err, user.ErrNotFound) {
		t.Fatalf("esperava ErrNotFound, obtive %v", err)
	}
}

func TestUserRepository_UpdatePasswordHash(t *testing.T) {
	repo := sqlite.NewUserRepository(newTestDB(t))
	ctx := context.Background()

	u := newDomainUser(t, "mfcbentes", "mfc@mail.com")
	if err := repo.Create(ctx, u); err != nil {
		t.Fatal(err)
	}

	if err := repo.UpdatePasswordHash(ctx, u.ID, "novo-hash"); err != nil {
		t.Fatal(err)
	}
	got, _ := repo.FindByID(ctx, u.ID)
	if got.PasswordHash != "novo-hash" {
		t.Fatalf("hash não foi atualizado: %q", got.PasswordHash)
	}

	if err := repo.UpdatePasswordHash(ctx, 999, "x"); !errors.Is(err, user.ErrNotFound) {
		t.Fatalf("esperava ErrNotFound, obtive %v", err)
	}
}
