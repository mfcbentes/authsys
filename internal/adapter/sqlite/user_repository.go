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
