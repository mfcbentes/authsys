package auth_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/mfcbentes/authsys/internal/application/auth"
	"github.com/mfcbentes/authsys/internal/domain/session"
	"github.com/mfcbentes/authsys/internal/domain/user"
)

// ---- Fakes ----

type fakeSessions struct {
	byHash map[string]*session.RefreshToken
	nextID uint64
}

func newFakeSessions() *fakeSessions {
	return &fakeSessions{byHash: map[string]*session.RefreshToken{}}
}

func (r *fakeSessions) Create(_ context.Context, t *session.RefreshToken) error {
	r.nextID++
	t.ID = r.nextID
	cp := *t
	r.byHash[t.TokenHash] = &cp
	return nil
}

func (r *fakeSessions) FindByHash(_ context.Context, hash string) (*session.RefreshToken, error) {
	t, ok := r.byHash[hash]
	if !ok {
		return nil, session.ErrNotFound
	}
	cp := *t
	return &cp, nil
}

func (r *fakeSessions) Rotate(ctx context.Context, oldID uint64, next *session.RefreshToken, now time.Time) error {
	for _, t := range r.byHash {
		if t.ID == oldID {
			if t.RevokedAt != nil {
				return session.ErrAlreadyRevoked
			}
			revoked := now
			t.RevokedAt = &revoked
			return r.Create(ctx, next)
		}
	}
	return session.ErrNotFound
}

func (r *fakeSessions) RevokeFamily(_ context.Context, familyID string, now time.Time) error {
	for _, t := range r.byHash {
		if t.FamilyID == familyID && t.RevokedAt == nil {
			revoked := now
			t.RevokedAt = &revoked
		}
	}
	return nil
}

// lostRaceSessions simula perder a corrida na rotação.
type lostRaceSessions struct{ *fakeSessions }

func (lostRaceSessions) Rotate(context.Context, uint64, *session.RefreshToken, time.Time) error {
	return session.ErrAlreadyRevoked
}

type fakeClock struct{ t time.Time }

func (c *fakeClock) Now() time.Time          { return c.t }
func (c *fakeClock) Advance(d time.Duration) { c.t = c.t.Add(d) }

// ---- Helpers ----

// sha recalcula o hash de forma independente: o teste também confere o FORMATO guardado.
func sha(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func newClock() *fakeClock {
	return &fakeClock{t: time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)}
}

func newSessionService(t *testing.T, users user.Repository, sessions session.Repository, clock *fakeClock) *auth.SessionService {
	t.Helper()
	svc, err := auth.NewSessionService(fakeTokens{}, users, sessions, 7*24*time.Hour, clock.Now,
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

// ---- Testes ----

func TestSession_StartGuardaApenasOHash(t *testing.T) {
	repo := newFakeSessions()
	svc := newSessionService(t, seededRepo(t), repo, newClock())

	pair, err := svc.Start(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}

	raw := pair.Refresh.Value
	if len(raw) < 40 {
		t.Fatalf("refresh token curto demais (%d caracteres)", len(raw))
	}
	if _, ok := repo.byHash[raw]; ok {
		t.Fatal("o token em texto puro foi guardado!")
	}
	stored, ok := repo.byHash[sha(raw)]
	if !ok {
		t.Fatal("o hash SHA-256 do token deveria ter sido guardado")
	}
	if stored.UserID != 1 || stored.FamilyID == "" {
		t.Fatalf("registro inesperado: %+v", stored)
	}
}

func TestSession_RefreshRotaciona(t *testing.T) {
	repo := newFakeSessions()
	clock := newClock()
	svc := newSessionService(t, seededRepo(t), repo, clock)
	ctx := context.Background()

	first, _ := svc.Start(ctx, 1)
	clock.Advance(time.Hour)

	second, err := svc.Refresh(ctx, first.Refresh.Value)
	if err != nil {
		t.Fatal(err)
	}

	if second.Refresh.Value == first.Refresh.Value {
		t.Fatal("a rotação deve emitir um token novo")
	}
	oldRec, newRec := repo.byHash[sha(first.Refresh.Value)], repo.byHash[sha(second.Refresh.Value)]
	if oldRec.RevokedAt == nil {
		t.Error("token antigo deveria estar revogado")
	}
	if oldRec.FamilyID != newRec.FamilyID {
		t.Error("o token novo deve pertencer à mesma família")
	}

	// O novo token funciona.
	if _, err := svc.Refresh(ctx, second.Refresh.Value); err != nil {
		t.Fatalf("token rotacionado deveria ser válido: %v", err)
	}
}

func TestSession_ReutilizacaoDerrubaASessao(t *testing.T) {
	svc := newSessionService(t, seededRepo(t), newFakeSessions(), newClock())
	ctx := context.Background()

	first, _ := svc.Start(ctx, 1)
	second, err := svc.Refresh(ctx, first.Refresh.Value) // uso legítimo
	if err != nil {
		t.Fatal(err)
	}

	// O token antigo reaparece (replay): recusado...
	if _, err := svc.Refresh(ctx, first.Refresh.Value); !errors.Is(err, auth.ErrInvalidRefreshToken) {
		t.Fatalf("replay deveria ser recusado, obtive %v", err)
	}
	// ...e o token legítimo mais novo também foi invalidado (família revogada).
	if _, err := svc.Refresh(ctx, second.Refresh.Value); !errors.Is(err, auth.ErrInvalidRefreshToken) {
		t.Fatalf("a família inteira deveria estar revogada, obtive %v", err)
	}
}

func TestSession_RefreshExpirado(t *testing.T) {
	clock := newClock()
	svc := newSessionService(t, seededRepo(t), newFakeSessions(), clock)
	ctx := context.Background()

	pair, _ := svc.Start(ctx, 1)
	clock.Advance(7*24*time.Hour + time.Second)

	if _, err := svc.Refresh(ctx, pair.Refresh.Value); !errors.Is(err, auth.ErrInvalidRefreshToken) {
		t.Fatalf("esperava ErrInvalidRefreshToken, obtive %v", err)
	}
}

func TestSession_RefreshDesconhecido(t *testing.T) {
	svc := newSessionService(t, seededRepo(t), newFakeSessions(), newClock())

	for _, raw := range []string{"", "nao-existe"} {
		if _, err := svc.Refresh(context.Background(), raw); !errors.Is(err, auth.ErrInvalidRefreshToken) {
			t.Errorf("token %q: esperava ErrInvalidRefreshToken, obtive %v", raw, err)
		}
	}
}

func TestSession_PerderACorridaNaoDerrubaAFamilia(t *testing.T) {
	repo := newFakeSessions()
	clock := newClock()
	ctx := context.Background()

	pair, _ := newSessionService(t, seededRepo(t), repo, clock).Start(ctx, 1)

	racy := newSessionService(t, seededRepo(t), lostRaceSessions{repo}, clock)
	if _, err := racy.Refresh(ctx, pair.Refresh.Value); !errors.Is(err, auth.ErrInvalidRefreshToken) {
		t.Fatalf("esperava ErrInvalidRefreshToken, obtive %v", err)
	}

	// Não foi tratado como replay: o token original segue ativo.
	if repo.byHash[sha(pair.Refresh.Value)].RevokedAt != nil {
		t.Fatal("perder a corrida não deve revogar a família")
	}
}

func TestSession_Logout(t *testing.T) {
	svc := newSessionService(t, seededRepo(t), newFakeSessions(), newClock())
	ctx := context.Background()

	pair, _ := svc.Start(ctx, 1)
	if err := svc.Logout(ctx, pair.Refresh.Value); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Refresh(ctx, pair.Refresh.Value); !errors.Is(err, auth.ErrInvalidRefreshToken) {
		t.Fatalf("após logout o refresh deve falhar, obtive %v", err)
	}

	if err := svc.Logout(ctx, "token-desconhecido"); err != nil {
		t.Fatalf("logout deve ser idempotente, obtive %v", err)
	}
}

func (r *fakeSessions) DeleteByUser(_ context.Context, userID uint64) error {
	for hash, t := range r.byHash {
		if t.UserID == userID {
			delete(r.byHash, hash) // remover durante o range é seguro em Go
		}
	}
	return nil
}

func (r *fakeSessions) DeleteExpired(_ context.Context, now time.Time) (int64, error) {
	var n int64
	for hash, t := range r.byHash {
		if t.ExpiresAt.Before(now) {
			delete(r.byHash, hash)
			n++
		}
	}
	return n, nil
}

func TestSession_RefreshDeContaInativaEhRecusado(t *testing.T) {
	users := seededRepo(t)
	svc := newSessionService(t, users, newFakeSessions(), newClock())
	ctx := context.Background()

	pair, err := svc.Start(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	users.byUsername["mfcbentes"].Active = false

	if _, err := svc.Refresh(ctx, pair.Refresh.Value); !errors.Is(err, auth.ErrInvalidRefreshToken) {
		t.Fatalf("esperava ErrInvalidRefreshToken, obtive %v", err)
	}
}

func TestSession_PurgeExpired(t *testing.T) {
	repo := newFakeSessions()
	clock := newClock()
	svc := newSessionService(t, seededRepo(t), repo, clock)
	ctx := context.Background()

	if _, err := svc.Start(ctx, 1); err != nil {
		t.Fatal(err)
	}
	clock.Advance(7*24*time.Hour + time.Second)

	n, err := svc.PurgeExpired(ctx)
	if err != nil || n != 1 || len(repo.byHash) != 0 {
		t.Fatalf("esperava 1 token removido e nenhum restante; n=%d restantes=%d err=%v", n, len(repo.byHash), err)
	}
}
