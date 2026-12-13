package auth_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/mfcbentes/authsys/internal/application/auth"
	"github.com/mfcbentes/authsys/internal/domain/session"
	"github.com/mfcbentes/authsys/internal/domain/user"
)

func seedToken(t *testing.T, s *fakeSessions, userID uint64, hash string) {
	t.Helper()
	err := s.Create(context.Background(), &session.RefreshToken{
		UserID: userID, FamilyID: "fam", TokenHash: hash, ExpiresAt: time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
}

func newSetActive(t *testing.T) (*auth.SetActiveService, *fakeRepo, *fakeSessions) {
	t.Helper()
	users, sessions := seededRepo(t), newFakeSessions()
	svc := auth.NewSetActiveService(users, sessions, slog.New(slog.NewTextHandler(io.Discard, nil)))
	return svc, users, sessions
}

func TestSetActive_InativarEncerraAsSessoes(t *testing.T) {
	svc, users, sessions := newSetActive(t)
	seedToken(t, sessions, 1, "t1")
	seedToken(t, sessions, 1, "t2")

	if err := svc.Execute(context.Background(), 1, false); err != nil {
		t.Fatal(err)
	}

	if users.byUsername["mfcbentes"].Active {
		t.Error("usuário deveria estar inativo")
	}
	if len(sessions.byHash) != 0 {
		t.Errorf("todas as sessões deveriam ter sido encerradas, restaram %d", len(sessions.byHash))
	}
}

func TestSetActive_ReativarNaoMexeEmSessoes(t *testing.T) {
	svc, users, sessions := newSetActive(t)
	users.byUsername["mfcbentes"].Active = false
	seedToken(t, sessions, 1, "t1")

	if err := svc.Execute(context.Background(), 1, true); err != nil {
		t.Fatal(err)
	}

	if !users.byUsername["mfcbentes"].Active {
		t.Error("usuário deveria estar ativo")
	}
	if len(sessions.byHash) != 1 {
		t.Error("reativar não deve apagar sessões")
	}
}

func TestSetActive_UsuarioInexistente(t *testing.T) {
	svc, _, _ := newSetActive(t)

	if err := svc.Execute(context.Background(), 999, false); !errors.Is(err, user.ErrNotFound) {
		t.Fatalf("esperava ErrNotFound, obtive %v", err)
	}
}
