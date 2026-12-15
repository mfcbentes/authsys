package sqlite_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/mfcbentes/authsys/internal/adapter/sqlite"
	"github.com/mfcbentes/authsys/internal/domain/access"
	"github.com/mfcbentes/authsys/internal/domain/user"
)

func newAccessFixture(t *testing.T) (*sqlite.AccessRepository, *sqlite.UserRepository, *access.Profile) {
	t.Helper()
	db := newTestDB(t)

	repo := sqlite.NewAccessRepository(db)
	system, err := repo.SyncCatalog(context.Background(), access.Catalog(), t0)
	if err != nil {
		t.Fatal(err)
	}
	return repo, sqlite.NewUserRepository(db), system
}

func mustProfile(t *testing.T, repo *sqlite.AccessRepository, name string) *access.Profile {
	t.Helper()
	p, err := access.NewProfile(name, t0)
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.CreateProfile(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	return p
}

func mustUser(t *testing.T, repo *sqlite.UserRepository, username string) *user.User {
	t.Helper()
	u := newDomainUser(t, username, username+"@mail.com")
	if err := repo.Create(context.Background(), u); err != nil {
		t.Fatal(err)
	}
	return u
}

func featureCodes(fs []access.Feature) string {
	codes := make([]string, len(fs))
	for i, f := range fs {
		codes[i] = f.Code
	}
	return strings.Join(codes, ",")
}

func TestMigration_ApenasUmPerfilDeSistema(t *testing.T) {
	db := newTestDB(t)
	const ins = `INSERT INTO profiles (name, name_key, is_system, created_at) VALUES (?, ?, 1, 0)`

	if _, err := db.ExecContext(context.Background(), ins, "A", "a"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(context.Background(), ins, "B", "b"); err == nil {
		t.Fatal("o índice parcial deveria rejeitar um segundo perfil de sistema")
	}
}

func TestAccessRepository_SyncCatalog(t *testing.T) {
	repo, _, system := newAccessFixture(t)
	ctx := context.Background()
	want := len(access.Catalog())

	if !system.IsSystem || !system.Active || system.Name != access.SystemProfileName {
		t.Fatalf("perfil de sistema inesperado: %+v", system)
	}
	granted, err := repo.ProfileFeatures(ctx, system.ID)
	if err != nil || len(granted) != want {
		t.Fatalf("o perfil de sistema deveria ter as %d funções do catálogo (tem %d, err=%v)", want, len(granted), err)
	}

	// Idempotente: mesma identidade, nada duplicado.
	again, err := repo.SyncCatalog(ctx, access.Catalog(), t0)
	if err != nil || again.ID != system.ID {
		t.Fatalf("segunda sincronização deveria devolver o mesmo perfil (err=%v)", err)
	}
	if all, _ := repo.ListFeatures(ctx); len(all) != want {
		t.Fatalf("funções duplicadas após ressincronizar: %d", len(all))
	}

	// Função nova no catálogo chega sozinha ao perfil de sistema.
	defs := append(access.Catalog(), access.FeatureDef{Code: "nova_funcao", Name: "Nova função"})
	if _, err := repo.SyncCatalog(ctx, defs, t0); err != nil {
		t.Fatal(err)
	}
	if granted, _ = repo.ProfileFeatures(ctx, system.ID); len(granted) != want+1 {
		t.Fatalf("a função nova deveria ter sido concedida ao perfil de sistema: %d", len(granted))
	}
}

func TestAccessRepository_NomesDePerfilSaoUnicos(t *testing.T) {
	repo, _, _ := newAccessFixture(t)
	mustProfile(t, repo, "Recepção Internação - Operacional")

	for _, name := range []string{
		"  recepção   INTERNAÇÃO - operacional ", // caixa e espaços
		"administrador do sistema",               // colide com o perfil de sistema
	} {
		p, err := access.NewProfile(name, t0)
		if err != nil {
			t.Fatal(err)
		}
		if err := repo.CreateProfile(context.Background(), p); !errors.Is(err, access.ErrProfileNameTaken) {
			t.Errorf("%q: esperava ErrProfileNameTaken, obtive %v", name, err)
		}
	}
}

func TestAccessRepository_PerfilDeSistemaProtegido(t *testing.T) {
	repo, _, system := newAccessFixture(t)
	ctx := context.Background()

	if err := repo.SetProfileActive(ctx, system.ID, false); !errors.Is(err, access.ErrSystemProfileProtected) {
		t.Errorf("inativar: esperava ErrSystemProfileProtected, obtive %v", err)
	}
	err := repo.SetProfileFeatures(ctx, system.ID, []string{access.FeatureSystemAdmin})
	if !errors.Is(err, access.ErrSystemProfileProtected) {
		t.Errorf("alterar funções: esperava ErrSystemProfileProtected, obtive %v", err)
	}
	if err := repo.CreateProfile(ctx, access.NewSystemProfile(t0)); !errors.Is(err, access.ErrSystemProfileProtected) {
		t.Errorf("criar outro de sistema: esperava ErrSystemProfileProtected, obtive %v", err)
	}

	got, _ := repo.GetProfile(ctx, system.ID)
	granted, _ := repo.ProfileFeatures(ctx, system.ID)
	if !got.Active || len(granted) != len(access.Catalog()) {
		t.Fatal("o perfil de sistema deve continuar ativo e com todas as funções")
	}
}

func TestAccessRepository_SetProfileActive(t *testing.T) {
	repo, _, _ := newAccessFixture(t)
	ctx := context.Background()
	p := mustProfile(t, repo, "Recepção Internação - Operacional")

	for _, active := range []bool{false, true} {
		if err := repo.SetProfileActive(ctx, p.ID, active); err != nil {
			t.Fatal(err)
		}
		if got, _ := repo.GetProfile(ctx, p.ID); got.Active != active {
			t.Fatalf("Active esperado %v, obtido %v", active, got.Active)
		}
	}
	if err := repo.SetProfileActive(ctx, 999, false); !errors.Is(err, access.ErrProfileNotFound) {
		t.Fatalf("esperava ErrProfileNotFound, obtive %v", err)
	}
}

func TestAccessRepository_SetProfileFeatures(t *testing.T) {
	repo, _, _ := newAccessFixture(t)
	ctx := context.Background()
	p := mustProfile(t, repo, "Recepção Internação - Operacional")

	set := func(codes ...string) error { return repo.SetProfileFeatures(ctx, p.ID, codes) }
	current := func() string {
		fs, err := repo.ProfileFeatures(ctx, p.ID)
		if err != nil {
			t.Fatal(err)
		}
		return featureCodes(fs)
	}

	if err := set(access.FeatureDemoAdmission, access.FeatureDemoPatientRecord); err != nil {
		t.Fatal(err)
	}
	if got := current(); got != "demo_admission,demo_patient_record" {
		t.Fatalf("funções inesperadas: %q", got)
	}

	// Substitui, não soma.
	if err := set(access.FeatureDemoAdmission); err != nil || current() != "demo_admission" {
		t.Fatalf("deveria ter substituído (err=%v, atual=%q)", err, current())
	}

	// Código desconhecido: erro, e NADA muda (nem as válidas da mesma chamada).
	err := set(access.FeatureDemoPatientRecord, "inexistente")
	if !errors.Is(err, access.ErrFeatureNotFound) || current() != "demo_admission" {
		t.Fatalf("esperava ErrFeatureNotFound sem alterações (err=%v, atual=%q)", err, current())
	}

	// Lista vazia limpa; perfil inexistente é erro.
	if err := set(); err != nil || current() != "" {
		t.Fatalf("lista vazia deveria limpar (err=%v, atual=%q)", err, current())
	}
	if err := repo.SetProfileFeatures(ctx, 999, nil); !errors.Is(err, access.ErrProfileNotFound) {
		t.Fatalf("esperava ErrProfileNotFound, obtive %v", err)
	}
}

func TestAccessRepository_SetUserProfiles(t *testing.T) {
	repo, users, _ := newAccessFixture(t)
	ctx := context.Background()
	maria := mustUser(t, users, "maria")
	rec := mustProfile(t, repo, "Recepção Internação - Operacional")
	uti := mustProfile(t, repo, "UTI - Médico")

	defaultOf := func() (count int, def uint64) {
		ups, err := repo.UserProfiles(ctx, maria.ID)
		if err != nil {
			t.Fatal(err)
		}
		for _, up := range ups {
			if up.IsDefault {
				def = up.Profile.ID
			}
		}
		return len(ups), def
	}

	if err := repo.SetUserProfiles(ctx, maria.ID, []uint64{rec.ID, uti.ID}, uti.ID); err != nil {
		t.Fatal(err)
	}
	if n, def := defaultOf(); n != 2 || def != uti.ID {
		t.Fatalf("esperava 2 perfis com padrão UTI; obtive n=%d padrão=%d", n, def)
	}

	// Substitui o conjunto.
	if err := repo.SetUserProfiles(ctx, maria.ID, []uint64{rec.ID}, rec.ID); err != nil {
		t.Fatal(err)
	}
	if n, def := defaultOf(); n != 1 || def != rec.ID {
		t.Fatalf("esperava 1 perfil padrão Recepção; obtive n=%d padrão=%d", n, def)
	}

	// Atribuições inválidas.
	if err := repo.SetUserProfiles(ctx, maria.ID, []uint64{rec.ID, rec.ID}, rec.ID); !errors.Is(err, access.ErrInvalidAssignment) {
		t.Errorf("repetido: esperava ErrInvalidAssignment, obtive %v", err)
	}
	if err := repo.SetUserProfiles(ctx, maria.ID, []uint64{rec.ID}, uti.ID); !errors.Is(err, access.ErrInvalidAssignment) {
		t.Errorf("padrão fora da lista: esperava ErrInvalidAssignment, obtive %v", err)
	}

	// Perfil inexistente: erro e a atribuição anterior permanece.
	if err := repo.SetUserProfiles(ctx, maria.ID, []uint64{rec.ID, 999}, rec.ID); !errors.Is(err, access.ErrProfileNotFound) {
		t.Errorf("esperava ErrProfileNotFound, obtive %v", err)
	}
	if n, def := defaultOf(); n != 1 || def != rec.ID {
		t.Errorf("a atribuição anterior deveria ter sido preservada; n=%d padrão=%d", n, def)
	}

	// Usuário inexistente.
	if err := repo.SetUserProfiles(ctx, 999, []uint64{rec.ID}, rec.ID); !errors.Is(err, user.ErrNotFound) {
		t.Errorf("esperava user.ErrNotFound, obtive %v", err)
	}
}

func TestAccessRepository_CountActiveAdmins(t *testing.T) {
	repo, users, system := newAccessFixture(t)
	ctx := context.Background()
	admin := mustUser(t, users, "admin")
	maria := mustUser(t, users, "maria")
	rec := mustProfile(t, repo, "Recepção Internação - Operacional")

	count := func() int {
		n, err := repo.CountActiveAdmins(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}

	if count() != 0 {
		t.Fatal("sem vínculos não há administradores")
	}
	if err := repo.SetUserProfiles(ctx, admin.ID, []uint64{system.ID}, system.ID); err != nil {
		t.Fatal(err)
	}
	if err := repo.SetUserProfiles(ctx, maria.ID, []uint64{rec.ID}, rec.ID); err != nil {
		t.Fatal(err)
	}
	if count() != 1 {
		t.Fatalf("esperava 1 administrador, obtive %d", count())
	}

	if err := users.SetActive(ctx, admin.ID, false); err != nil {
		t.Fatal(err)
	}
	if count() != 0 {
		t.Fatal("administrador inativo não conta")
	}
}

func TestAccessRepository_DeleteProfile(t *testing.T) {
	repo, users, _ := newAccessFixture(t)
	ctx := context.Background()
	maria := mustUser(t, users, "maria")

	profile := mustProfile(t, repo, "Recepção Internação - Operacional")
	if err := repo.SetProfileFeatures(ctx, profile.ID, []string{access.FeatureDemoAdmission}); err != nil {
		t.Fatal(err)
	}
	if err := repo.SetUserProfiles(ctx, maria.ID, []uint64{profile.ID}, profile.ID); err != nil {
		t.Fatal(err)
	}

	// 1) Com usuário vinculado: recusado, e NADA muda (nem as funções do perfil).
	if err := repo.DeleteProfile(ctx, profile.ID); !errors.Is(err, access.ErrProfileInUse) {
		t.Fatalf("esperava ErrProfileInUse, obtive %v", err)
	}
	if _, err := repo.GetProfile(ctx, profile.ID); err != nil {
		t.Fatalf("o perfil deveria continuar existindo: %v", err)
	}
	if fs, _ := repo.ProfileFeatures(ctx, profile.ID); featureCodes(fs) != "demo_admission" {
		t.Fatal("a exclusão recusada não pode ter apagado as funções do perfil")
	}

	// 2) Desvinculado: a exclusão passa e leva as funções junto (CASCADE).
	if err := repo.SetUserProfiles(ctx, maria.ID, nil, 0); err != nil {
		t.Fatal(err)
	}
	if err := repo.DeleteProfile(ctx, profile.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.GetProfile(ctx, profile.ID); !errors.Is(err, access.ErrProfileNotFound) {
		t.Fatalf("o perfil deveria ter sido excluído, obtive %v", err)
	}
	if fs, _ := repo.ProfileFeatures(ctx, profile.ID); len(fs) != 0 {
		t.Fatalf("sobraram funções órfãs: %s", featureCodes(fs))
	}
}

func TestAccessRepository_DeleteProfile_Protegidos(t *testing.T) {
	repo, _, system := newAccessFixture(t)
	ctx := context.Background()

	if err := repo.DeleteProfile(ctx, system.ID); !errors.Is(err, access.ErrSystemProfileProtected) {
		t.Errorf("perfil de sistema: esperava ErrSystemProfileProtected, obtive %v", err)
	}
	if _, err := repo.GetProfile(ctx, system.ID); err != nil {
		t.Error("o perfil de sistema deve continuar existindo")
	}

	if err := repo.DeleteProfile(ctx, 999); !errors.Is(err, access.ErrProfileNotFound) {
		t.Errorf("inexistente: esperava ErrProfileNotFound, obtive %v", err)
	}
}
