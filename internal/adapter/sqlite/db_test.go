package sqlite_test

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/mfcbentes/authsys/internal/adapter/sqlite"
	_ "modernc.org/sqlite"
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

func schemaVersion(t *testing.T, db *sql.DB) int {
	t.Helper()

	var v int
	err := db.QueryRowContext(context.Background(),
		"SELECT COALESCE(MAX(version_id), 0) FROM goose_db_version").Scan(&v)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func tableExists(t *testing.T, db *sql.DB, name string) bool {
	t.Helper()

	var n int
	err := db.QueryRowContext(context.Background(),
		"SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?", name).Scan(&n)
	if err != nil {
		t.Fatal(err)
	}
	return n == 1
}

func TestOpen_AplicaMigrations(t *testing.T) {
	db := newTestDB(t)

	for _, table := range []string{"users", "refresh_tokens"} {
		if !tableExists(t, db, table) {
			t.Errorf("tabela %q deveria existir após as migrations", table)
		}
	}
	if v := schemaVersion(t, db); v < 2 {
		t.Errorf("versão do schema esperada >= 2, obtida %d", v)
	}
}

func TestOpen_ReabrirNaoReaplicaMigrations(t *testing.T) {
	path := filepath.Join(t.TempDir(), "reopen.db")
	ctx := context.Background()

	db1, err := sqlite.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	first := schemaVersion(t, db1)
	_, err = db1.ExecContext(ctx, `INSERT INTO users (full_name, person_code, username, email, password_hash)
		VALUES ('Ana', 1, 'ana', 'ana@mail.com', 'h')`)
	if err != nil {
		t.Fatal(err)
	}
	db1.Close()

	db2, err := sqlite.Open(ctx, path)
	if err != nil {
		t.Fatalf("reabrir o banco não pode falhar: %v", err)
	}
	defer db2.Close()

	if got := schemaVersion(t, db2); got != first {
		t.Errorf("versão mudou ao reabrir: %d -> %d", first, got)
	}
	var n int
	if err := db2.QueryRowContext(ctx, "SELECT COUNT(*) FROM users").Scan(&n); err != nil || n != 1 {
		t.Errorf("os dados deveriam seguir intactos (n=%d, err=%v)", n, err)
	}
}

// legacyUsersDDL é a "foto" do schema criado pelo nosso antigo migrate caseiro:
// a tabela existe, mas NÃO há controle de versão (goose_db_version).
const legacyUsersDDL = `CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    full_name     TEXT    NOT NULL,
    person_code   INTEGER NOT NULL,
    username      TEXT    NOT NULL UNIQUE,
    email         TEXT    NOT NULL UNIQUE,
    password_hash TEXT    NOT NULL
);`

func TestOpen_AdotaBancoLegadoSemPerderDados(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	ctx := context.Background()

	// 1) Simula um banco da era pré-goose, já com dados.
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		legacyUsersDDL,
		`INSERT INTO users (full_name, person_code, username, email, password_hash)
		 VALUES ('Usuário Legado', 7, 'legado', 'legado@mail.com', 'hash-antigo')`,
	} {
		if _, err := raw.ExecContext(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	raw.Close()

	// 2) O novo Open deve adotá-lo: registrar as versões e completar o schema.
	db, err := sqlite.Open(ctx, path)
	if err != nil {
		t.Fatalf("adotar banco legado não pode falhar: %v", err)
	}
	defer db.Close()

	if v := schemaVersion(t, db); v < 2 {
		t.Errorf("versão esperada >= 2 após adoção, obtida %d", v)
	}
	if !tableExists(t, db, "refresh_tokens") {
		t.Error("migration 002 deveria ter criado refresh_tokens no banco legado")
	}

	var hash string
	err = db.QueryRowContext(ctx, "SELECT password_hash FROM users WHERE username = 'legado'").Scan(&hash)
	if err != nil || hash != "hash-antigo" {
		t.Fatalf("dados legados deveriam estar intactos (hash=%q, err=%v)", hash, err)
	}

	var active int
	err = db.QueryRowContext(ctx, "SELECT active FROM users WHERE username = 'legado'").Scan(&active)
	if err != nil || active != 1 {
		t.Fatalf("usuário legado deveria nascer ativo (active=%d, err=%v)", active, err)
	}
}
