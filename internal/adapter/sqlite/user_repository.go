package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"strings"

	msqlite "modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"

	"github.com/mfcbentes/authsys/internal/adapter/sqlite/sqlcgen"
	"github.com/mfcbentes/authsys/internal/domain/user"
)

// Garantia em tempo de compilação: cumpre a porta do domínio.
var _ user.Repository = (*UserRepository)(nil)

type UserRepository struct {
	q *sqlcgen.Queries
}

func NewUserRepository(db *sql.DB) *UserRepository {
	return &UserRepository{q: sqlcgen.New(db)}
}

func (r *UserRepository) Create(ctx context.Context, u *user.User) error {
	// SQLite só guarda inteiros com sinal; protegemos a conversão uint64 -> int64.
	if u.PersonCode > math.MaxInt64 {
		return fmt.Errorf("código de pessoa fora do intervalo suportado: %d", u.PersonCode)
	}

	id, err := r.q.CreateUser(ctx, sqlcgen.CreateUserParams{
		FullName:     u.FullName,
		PersonCode:   int64(u.PersonCode),
		Username:     u.Username,
		Email:        u.Email,
		PasswordHash: u.PasswordHash,
	})
	if err != nil {
		return translateError(err)
	}

	u.ID = uint64(id)
	return nil
}

func (r *UserRepository) FindByUsername(ctx context.Context, username string) (*user.User, error) {
	row, err := r.q.GetUserByUsername(ctx, username)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, user.ErrNotFound // tradução: erro do database/sql → erro de domínio
		}
		return nil, fmt.Errorf("buscando usuário por username: %w", err)
	}

	return toDomain(row), nil
}

// translateError converte erros do driver em erros do domínio.
func translateError(err error) error {
	var sqliteErr *msqlite.Error
	if !errors.As(err, &sqliteErr) || sqliteErr.Code() != sqlite3.SQLITE_CONSTRAINT_UNIQUE {
		return err
	}

	// O SQLite informa a coluna na mensagem: "UNIQUE constraint failed: users.username"
	msg := sqliteErr.Error()
	switch {
	case strings.Contains(msg, "users.username"):
		return user.ErrUsernameTaken
	case strings.Contains(msg, "users.email"):
		return user.ErrEmailTaken
	default:
		return err
	}
}

func (r *UserRepository) FindByID(ctx context.Context, id uint64) (*user.User, error) {
	if id > math.MaxInt64 {
		return nil, user.ErrNotFound // nenhum id desse tamanho existe no banco
	}

	row, err := r.q.GetUserByID(ctx, int64(id))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, user.ErrNotFound
		}
		return nil, fmt.Errorf("buscando usuário por id: %w", err)
	}
	return toDomain(row), nil
}

func (r *UserRepository) SetActive(ctx context.Context, id uint64, active bool) error {
	if id > math.MaxInt64 {
		return user.ErrNotFound
	}

	n, err := r.q.SetUserActive(ctx, sqlcgen.SetUserActiveParams{Active: boolToInt(active), ID: int64(id)})
	if err != nil {
		return fmt.Errorf("alterando situação do usuário: %w", err)
	}
	if n == 0 {
		return user.ErrNotFound
	}
	return nil
}

func (r *UserRepository) UpdatePasswordHash(ctx context.Context, id uint64, hash string) error {
	if id > math.MaxInt64 {
		return user.ErrNotFound
	}

	n, err := r.q.UpdateUserPasswordHash(ctx, sqlcgen.UpdateUserPasswordHashParams{PasswordHash: hash, ID: int64(id)})
	if err != nil {
		return fmt.Errorf("atualizando hash da senha: %w", err)
	}
	if n == 0 {
		return user.ErrNotFound
	}
	return nil
}

func boolToInt(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

func toDomain(row sqlcgen.User) *user.User {
	return &user.User{
		ID:           uint64(row.ID),
		FullName:     row.FullName,
		PersonCode:   uint64(row.PersonCode),
		Username:     row.Username,
		Email:        row.Email,
		PasswordHash: row.PasswordHash,
		Active:       row.Active == 1, // SQLite não tem bool: 1 = ativo
	}
}
