// Comando seed: sincroniza o catálogo de funções e cria (ou repara) o administrador.
//
//	read -rs ADMIN_PASSWORD && export ADMIN_PASSWORD        # a senha NUNCA vai em flag
//	go run ./cmd/seed -username admin -email admin@hospital.local
//
// Se o usuário já existir, a senha não é usada: ele é reativado e recebe o perfil de sistema.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/mfcbentes/authsys/internal/adapter/hasher"
	"github.com/mfcbentes/authsys/internal/adapter/sqlite"
	"github.com/mfcbentes/authsys/internal/application/accessadmin"
	"github.com/mfcbentes/authsys/internal/application/auth"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "erro:", err)
		os.Exit(1)
	}
}

func run() error {
	username := flag.String("username", "admin", "nome de usuário do administrador")
	fullName := flag.String("full-name", "Administrador do Sistema", "nome completo (ao criar)")
	email := flag.String("email", "", "e-mail (obrigatório ao criar)")
	personCode := flag.Uint64("person-code", 1, "código de pessoa (ao criar)")
	flag.Parse()

	dbPath := os.Getenv("DB_PATH")
	if dbPath == "" {
		dbPath = "authsys.db" // o mesmo padrão do servidor
	}

	ctx := context.Background()
	db, err := sqlite.Open(ctx, dbPath)
	if err != nil {
		return err
	}
	defer db.Close()

	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	users := sqlite.NewUserRepository(db)
	acc := sqlite.NewAccessRepository(db)
	register := auth.NewRegisterService(users, hasher.NewBcrypt(bcrypt.DefaultCost), log)

	res, err := accessadmin.NewBootstrapService(acc, users, register, log, time.Now).Execute(ctx, accessadmin.AdminInput{
		FullName:   *fullName,
		PersonCode: *personCode,
		Username:   *username,
		Email:      *email,
		Password:   os.Getenv("ADMIN_PASSWORD"),
	})
	if err != nil {
		return err
	}

	fmt.Printf("banco: %s\ncatálogo de funções: sincronizado\n", dbPath)
	fmt.Printf("administrador %q (id %d): criado=%v reativado=%v perfil_de_sistema_concedido=%v\n",
		res.User.Username, res.User.ID, res.Created, res.Reactivated, res.ProfileGranted)
	return nil
}
