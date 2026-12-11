package sqlite_test

import (
	"context"
	"testing"
)

func TestOpen_ForeignKeysAtivas(t *testing.T) {
	db := newTestDB(t)

	var on int
	if err := db.QueryRowContext(context.Background(), "PRAGMA foreign_keys").Scan(&on); err != nil {
		t.Fatal(err)
	}
	if on != 1 {
		t.Fatal("foreign_keys deveria estar ligado em toda conexão")
	}
}
