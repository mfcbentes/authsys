package sqlite

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/mfcbentes/authsys/internal/adapter/sqlite/sqlcgen"
)

// withTx executa fn numa transação: confirma se fn devolver nil e desfaz caso contrário.
// O SessionRepository.Rotate tem a mesma estrutura escrita "à mão" (veja o desafio).
func withTx(ctx context.Context, db *sql.DB, q *sqlcgen.Queries, fn func(q *sqlcgen.Queries) error) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("iniciando transação: %w", err)
	}
	defer tx.Rollback()

	if err := fn(q.WithTx(tx)); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("confirmando transação: %w", err)
	}
	return nil
}
