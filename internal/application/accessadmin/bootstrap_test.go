package accessadmin_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/mfcbentes/authsys/internal/adapter/hasher"
	"github.com/mfcbentes/authsys/internal/adapter/sqlite"
	"github.com/mfcbentes/authsys/internal/application/accessadmin"
	"github.com/mfcbentes/authsys/internal/application/auth"
	"github.com/mfcbentes/authsys/internal/domain/access"
	"github.com/mfcbentes/authsys/internal/domain/user"
)

func newBootstrap(t *testing.T) (*accessadmin.BootstrapService, *sqlite.UserRepository, *sqlite.AccessRepository) {
	t.Helper()

	db, err := sqlite.Open(context.Background(), filepath.Join(t.TempDir(), "boot.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })

	users := sqlite.NewUserRepository(db)
	acc := sqlite.NewAccessRepository(db)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	register := auth.NewRegisterService(users, hasher.NewBcrypt(bcrypt.MinCost), log)
	fixed := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

	svc := accessadmin.NewBootstrapService(acc, users, register, log, func() time.Time { return fixed })
	return svc, users, acc
}

func adminInput() accessadmin.AdminInput {
	return accessadmin.AdminInput{
		FullName: "Administrador do Sistema", PersonCode: 1, Username: "admin",
		Email: "admin@hospital.local", Password: "senha-admin-123",
	}
}

func TestBootstrap_CriaAdministrador(t *testing.T) {
	svc, users, acc := newBootstrap(t)
	ctx := context.Background()

	res, err := svc.Execute(ctx, adminInput())
	if err != nil {
		t.Fatal(err)
	}
	if !res.Created || !res.ProfileGranted || res.Reactivated {
		t.Fatalf("resultado inesperado: %+v", res)
	}

	u, err := users.FindByUsername(ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(u.PasswordHash, "$2") {
		t.Error("a senha deveria estar guardada como hash bcrypt")
	}

	profiles, err := acc.UserProfiles(ctx, u.ID)
	if err != nil || len(profiles) != 1 || !profiles[0].Profile.IsSystem || !profiles[0].IsDefault {
		t.Fatalf("esperava só o perfil de sistema como padrão (err=%v, perfis=%+v)", err, profiles)
	}
	if n, _ := acc.CountActiveAdmins(ctx); n != 1 {
		t.Fatalf("esperava 1 administrador ativo, obtive %d", n)
	}
}

func TestBootstrap_Idempotente(t *testing.T) {
	svc, _, acc := newBootstrap(t)
	ctx := context.Background()

	if _, err := svc.Execute(ctx, adminInput()); err != nil {
		t.Fatal(err)
	}
	res, err := svc.Execute(ctx, adminInput())
	if err != nil {
		t.Fatal(err)
	}

	if res.Created || res.Reactivated || res.ProfileGranted {
		t.Fatalf("segunda execução não deveria alterar nada: %+v", res)
	}
	if n, _ := acc.CountActiveAdmins(ctx); n != 1 {
		t.Fatalf("esperava 1 administrador ativo, obtive %d", n)
	}
}

func TestBootstrap_RepararAcessoPerdido(t *testing.T) {
	svc, users, acc := newBootstrap(t)
	ctx := context.Background()

	first, err := svc.Execute(ctx, adminInput())
	if err != nil {
		t.Fatal(err)
	}
	hashBefore := first.User.PasswordHash

	// O "desastre": conta inativada e sem nenhum perfil.
	if err := users.SetActive(ctx, first.User.ID, false); err != nil {
		t.Fatal(err)
	}
	if err := acc.SetUserProfiles(ctx, first.User.ID, nil, 0); err != nil {
		t.Fatal(err)
	}

	in := adminInput()
	in.Password = "" // ao reparar, a senha não é usada nem exigida
	res, err := svc.Execute(ctx, in)
	if err != nil {
		t.Fatal(err)
	}

	if res.Created || !res.Reactivated || !res.ProfileGranted {
		t.Fatalf("esperava reativação e concessão sem criação: %+v", res)
	}
	after, _ := users.FindByUsername(ctx, "admin")
	if !after.Active || after.PasswordHash != hashBefore {
		t.Fatal("a conta deve voltar ativa, com a MESMA senha")
	}
	if n, _ := acc.CountActiveAdmins(ctx); n != 1 {
		t.Fatalf("esperava 1 administrador ativo, obtive %d", n)
	}
}

func TestBootstrap_PreservaOutrosPerfisDoUsuario(t *testing.T) {
	svc, users, acc := newBootstrap(t)
	ctx := context.Background()

	existing, err := user.NewUser(user.NewUserParams{
		FullName: "Admin Antigo", PersonCode: 2, Username: "admin", Email: "a@x.com", PasswordHash: "hash",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := users.Create(ctx, existing); err != nil {
		t.Fatal(err)
	}
	other, _ := access.NewProfile("Outro Perfil", time.Now())
	if err := acc.CreateProfile(ctx, other); err != nil {
		t.Fatal(err)
	}
	if err := acc.SetUserProfiles(ctx, existing.ID, []uint64{other.ID}, other.ID); err != nil {
		t.Fatal(err)
	}

	res, err := svc.Execute(ctx, adminInput())
	if err != nil {
		t.Fatal(err)
	}
	if res.Created || !res.ProfileGranted {
		t.Fatalf("esperava concessão ao usuário existente: %+v", res)
	}

	profiles, _ := acc.UserProfiles(ctx, existing.ID)
	if len(profiles) != 2 {
		t.Fatalf("esperava 2 perfis (o antigo + o de sistema), obtive %d", len(profiles))
	}
	for _, up := range profiles {
		if up.IsDefault && up.Profile.ID != other.ID {
			t.Error("o perfil padrão anterior deveria ter sido mantido")
		}
	}
}

func TestBootstrap_SenhaFracaNaCriacao(t *testing.T) {
	svc, users, _ := newBootstrap(t)
	in := adminInput()
	in.Password = "curta1"

	_, err := svc.Execute(context.Background(), in)

	if !errors.Is(err, auth.ErrPasswordTooShort) {
		t.Fatalf("esperava ErrPasswordTooShort, obtive %v", err)
	}
	if _, err := users.FindByUsername(context.Background(), "admin"); !errors.Is(err, user.ErrNotFound) {
		t.Fatal("nenhum usuário pode ter sido criado")
	}
}
