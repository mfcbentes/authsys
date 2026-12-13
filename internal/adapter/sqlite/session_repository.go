package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/mfcbentes/authsys/internal/adapter/sqlite/sqlcgen"
	"github.com/mfcbentes/authsys/internal/domain/session"
)

var _ session.Repository = (*SessionRepository)(nil)

type SessionRepository struct {
	db *sql.DB // necessário para abrir transações
	q  *sqlcgen.Queries
}

func NewSessionRepository(db *sql.DB) *SessionRepository {
	return &SessionRepository{db: db, q: sqlcgen.New(db)}
}

func (r *SessionRepository) Create(ctx context.Context, t *session.RefreshToken) error {
	id, err := r.q.CreateRefreshToken(ctx, createParams(t))
	if err != nil {
		return fmt.Errorf("criando refresh token: %w", err)
	}
	t.ID = uint64(id)
	return nil
}

func (r *SessionRepository) FindByHash(ctx context.Context, hash string) (*session.RefreshToken, error) {
	row, err := r.q.GetRefreshTokenByHash(ctx, hash)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, session.ErrNotFound
		}
		return nil, fmt.Errorf("buscando refresh token: %w", err)
	}
	return toSession(row), nil
}

func (r *SessionRepository) Rotate(ctx context.Context, oldID uint64, next *session.RefreshToken, now time.Time) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("iniciando transação: %w", err)
	}
	defer tx.Rollback() // desfaz tudo se sairmos antes do Commit; é no-op depois dele

	qtx := r.q.WithTx(tx) // as MESMAS queries, agora dentro da transação

	// A escrita vem primeiro: quem perder a corrida recebe 0 linhas afetadas.
	n, err := qtx.RevokeRefreshToken(ctx, sqlcgen.RevokeRefreshTokenParams{
		RevokedAt: sql.NullInt64{Int64: now.Unix(), Valid: true},
		ID:        int64(oldID),
	})
	if err != nil {
		return fmt.Errorf("revogando refresh token: %w", err)
	}
	if n == 0 {
		return session.ErrAlreadyRevoked
	}

	id, err := qtx.CreateRefreshToken(ctx, createParams(next))
	if err != nil {
		return fmt.Errorf("criando refresh token rotacionado: %w", err)
	}
	next.ID = uint64(id)

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("confirmando transação: %w", err)
	}
	return nil
}

func (r *SessionRepository) RevokeFamily(ctx context.Context, familyID string, now time.Time) error {
	err := r.q.RevokeRefreshTokenFamily(ctx, sqlcgen.RevokeRefreshTokenFamilyParams{
		RevokedAt: sql.NullInt64{Int64: now.Unix(), Valid: true},
		FamilyID:  familyID,
	})
	if err != nil {
		return fmt.Errorf("revogando família: %w", err)
	}
	return nil
}

func createParams(t *session.RefreshToken) sqlcgen.CreateRefreshTokenParams {
	return sqlcgen.CreateRefreshTokenParams{
		UserID:    int64(t.UserID),
		FamilyID:  t.FamilyID,
		TokenHash: t.TokenHash,
		ExpiresAt: t.ExpiresAt.Unix(),
		CreatedAt: t.CreatedAt.Unix(),
	}
}

func toSession(row sqlcgen.RefreshToken) *session.RefreshToken {
	t := &session.RefreshToken{
		ID:        uint64(row.ID),
		UserID:    uint64(row.UserID),
		FamilyID:  row.FamilyID,
		TokenHash: row.TokenHash,
		ExpiresAt: time.Unix(row.ExpiresAt, 0).UTC(),
		CreatedAt: time.Unix(row.CreatedAt, 0).UTC(),
	}
	if row.RevokedAt.Valid {
		revoked := time.Unix(row.RevokedAt.Int64, 0).UTC()
		t.RevokedAt = &revoked
	}
	return t
}

func (r *SessionRepository) DeleteByUser(ctx context.Context, userID uint64) error {
	if userID > math.MaxInt64 {
		return nil // nenhum registro pode existir para esse id
	}
	if err := r.q.DeleteRefreshTokensByUser(ctx, int64(userID)); err != nil {
		return fmt.Errorf("encerrando sessões do usuário: %w", err)
	}
	return nil
}

func (r *SessionRepository) DeleteExpired(ctx context.Context, now time.Time) (int64, error) {
	n, err := r.q.DeleteExpiredRefreshTokens(ctx, now.Unix())
	if err != nil {
		return 0, fmt.Errorf("removendo refresh tokens expirados: %w", err)
	}
	return n, nil
}
