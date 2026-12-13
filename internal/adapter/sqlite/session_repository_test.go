package sqlite_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mfcbentes/authsys/internal/adapter/sqlite"
	"github.com/mfcbentes/authsys/internal/domain/session"
	"github.com/mfcbentes/authsys/internal/domain/user"
)

var t0 = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

// newSessionFixture cria um banco com um usuário (a FK exige que ele exista).
func newSessionFixture(t *testing.T) (*sqlite.SessionRepository, *user.User) {
	t.Helper()
	db := newTestDB(t)

	u := newDomainUser(t, "mfcbentes", "mfc@mail.com")
	if err := sqlite.NewUserRepository(db).Create(context.Background(), u); err != nil {
		t.Fatal(err)
	}
	return sqlite.NewSessionRepository(db), u
}

func newRefresh(userID uint64, family, hash string) *session.RefreshToken {
	return &session.RefreshToken{
		UserID: userID, FamilyID: family, TokenHash: hash,
		ExpiresAt: t0.Add(7 * 24 * time.Hour), CreatedAt: t0,
	}
}

func TestSessionRepository_CreateEFindByHash(t *testing.T) {
	repo, u := newSessionFixture(t)
	ctx := context.Background()

	tok := newRefresh(u.ID, "fam-1", "hash-1")
	if err := repo.Create(ctx, tok); err != nil {
		t.Fatal(err)
	}
	if tok.ID == 0 {
		t.Fatal("esperava ID preenchido")
	}

	got, err := repo.FindByHash(ctx, "hash-1")
	if err != nil {
		t.Fatal(err)
	}
	if got.UserID != u.ID || got.FamilyID != "fam-1" || !got.ExpiresAt.Equal(tok.ExpiresAt) || got.IsRevoked() {
		t.Fatalf("token recuperado difere do criado: %+v", got)
	}

	if _, err := repo.FindByHash(ctx, "inexistente"); !errors.Is(err, session.ErrNotFound) {
		t.Fatalf("esperava ErrNotFound, obtive %v", err)
	}
}

func TestSessionRepository_Create_ExigeUsuarioExistente(t *testing.T) {
	repo, _ := newSessionFixture(t)

	if err := repo.Create(context.Background(), newRefresh(9999, "fam", "h")); err == nil {
		t.Fatal("esperava erro de chave estrangeira para usuário inexistente")
	}
}

func TestSessionRepository_Rotate(t *testing.T) {
	repo, u := newSessionFixture(t)
	ctx := context.Background()

	old := newRefresh(u.ID, "fam-1", "old")
	if err := repo.Create(ctx, old); err != nil {
		t.Fatal(err)
	}

	if err := repo.Rotate(ctx, old.ID, newRefresh(u.ID, "fam-1", "next"), t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}

	gotOld, _ := repo.FindByHash(ctx, "old")
	if !gotOld.IsRevoked() {
		t.Error("token antigo deveria estar revogado")
	}
	gotNext, err := repo.FindByHash(ctx, "next")
	if err != nil || gotNext.IsRevoked() {
		t.Errorf("token novo deveria existir e estar ativo: %v", err)
	}

	// Segunda rotação do mesmo token: rejeitada, e NADA pode ser criado (atomicidade).
	err = repo.Rotate(ctx, old.ID, newRefresh(u.ID, "fam-1", "again"), t0.Add(2*time.Minute))
	if !errors.Is(err, session.ErrAlreadyRevoked) {
		t.Fatalf("esperava ErrAlreadyRevoked, obtive %v", err)
	}
	if _, err := repo.FindByHash(ctx, "again"); !errors.Is(err, session.ErrNotFound) {
		t.Fatal("rotação rejeitada não pode deixar token criado")
	}
}

func TestSessionRepository_Rotate_Concorrente(t *testing.T) {
	repo, u := newSessionFixture(t)
	ctx := context.Background()

	old := newRefresh(u.ID, "fam-1", "old")
	if err := repo.Create(ctx, old); err != nil {
		t.Fatal(err)
	}

	const workers = 5
	var wg sync.WaitGroup
	var wins, losses atomic.Int32
	unexpected := make(chan error, workers)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			next := newRefresh(u.ID, "fam-1", fmt.Sprintf("next-%d", i))

			switch err := repo.Rotate(ctx, old.ID, next, t0); {
			case err == nil:
				wins.Add(1)
			case errors.Is(err, session.ErrAlreadyRevoked):
				losses.Add(1)
			default:
				unexpected <- err
			}
		}(i)
	}
	wg.Wait()
	close(unexpected)

	for err := range unexpected {
		t.Errorf("erro inesperado: %v", err)
	}
	if wins.Load() != 1 || losses.Load() != workers-1 {
		t.Fatalf("esperava 1 vitória e %d derrotas; obtive %d e %d", workers-1, wins.Load(), losses.Load())
	}
}

func TestSessionRepository_RevokeFamily(t *testing.T) {
	repo, u := newSessionFixture(t)
	ctx := context.Background()

	for _, tok := range []*session.RefreshToken{
		newRefresh(u.ID, "fam-1", "a"),
		newRefresh(u.ID, "fam-1", "b"),
		newRefresh(u.ID, "fam-2", "c"),
	} {
		if err := repo.Create(ctx, tok); err != nil {
			t.Fatal(err)
		}
	}

	if err := repo.RevokeFamily(ctx, "fam-1", t0); err != nil {
		t.Fatal(err)
	}

	for hash, wantRevoked := range map[string]bool{"a": true, "b": true, "c": false} {
		got, err := repo.FindByHash(ctx, hash)
		if err != nil {
			t.Fatal(err)
		}
		if got.IsRevoked() != wantRevoked {
			t.Errorf("token %q: revogado=%v, esperado %v", hash, got.IsRevoked(), wantRevoked)
		}
	}
}

func TestSessionRepository_DeleteByUser(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	users := sqlite.NewUserRepository(db)
	repo := sqlite.NewSessionRepository(db)

	ana := newDomainUser(t, "ana", "ana@mail.com")
	beto := newDomainUser(t, "beto", "beto@mail.com")
	for _, u := range []*user.User{ana, beto} {
		if err := users.Create(ctx, u); err != nil {
			t.Fatal(err)
		}
	}
	for _, tok := range []*session.RefreshToken{
		newRefresh(ana.ID, "fam-a", "a1"),
		newRefresh(ana.ID, "fam-b", "a2"),
		newRefresh(beto.ID, "fam-c", "b1"),
	} {
		if err := repo.Create(ctx, tok); err != nil {
			t.Fatal(err)
		}
	}

	if err := repo.DeleteByUser(ctx, ana.ID); err != nil {
		t.Fatal(err)
	}

	for _, hash := range []string{"a1", "a2"} {
		if _, err := repo.FindByHash(ctx, hash); !errors.Is(err, session.ErrNotFound) {
			t.Errorf("token %q deveria ter sido removido (err=%v)", hash, err)
		}
	}
	if _, err := repo.FindByHash(ctx, "b1"); err != nil {
		t.Errorf("token de outro usuário não pode ser afetado: %v", err)
	}
}

func TestSessionRepository_DeleteExpired(t *testing.T) {
	repo, u := newSessionFixture(t)
	ctx := context.Background()

	soon := newRefresh(u.ID, "fam-1", "soon")
	soon.ExpiresAt = t0.Add(time.Hour)
	later := newRefresh(u.ID, "fam-2", "later")
	later.ExpiresAt = t0.Add(10 * time.Hour)
	for _, tok := range []*session.RefreshToken{soon, later} {
		if err := repo.Create(ctx, tok); err != nil {
			t.Fatal(err)
		}
	}

	n, err := repo.DeleteExpired(ctx, t0.Add(2*time.Hour))
	if err != nil || n != 1 {
		t.Fatalf("esperava 1 removido sem erro; obtive n=%d err=%v", n, err)
	}
	if _, err := repo.FindByHash(ctx, "soon"); !errors.Is(err, session.ErrNotFound) {
		t.Error("token vencido deveria ter sido removido")
	}
	if _, err := repo.FindByHash(ctx, "later"); err != nil {
		t.Errorf("token vigente deve permanecer: %v", err)
	}
}
