package auth_test

import (
	"context"
	"errors"
	"testing"

	"github.com/mfcbentes/authsys/internal/application/auth"
)

func TestProfile_Sucesso(t *testing.T) {
	svc := auth.NewProfileService(seededRepo(t))

	u, err := svc.Execute(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	if u.Username != "mfcbentes" {
		t.Fatalf("usuário inesperado: %+v", u)
	}
}

func TestProfile_UsuarioRemovidoViraTokenInvalido(t *testing.T) {
	svc := auth.NewProfileService(seededRepo(t))

	_, err := svc.Execute(context.Background(), 999)

	if !errors.Is(err, auth.ErrInvalidToken) {
		t.Fatalf("esperava ErrInvalidToken, obtive %v", err)
	}
}

func TestProfile_FalhaDeInfraNaoViraTokenInvalido(t *testing.T) {
	svc := auth.NewProfileService(brokenRepo{newFakeRepo()})

	_, err := svc.Execute(context.Background(), 1)

	if err == nil || errors.Is(err, auth.ErrInvalidToken) {
		t.Fatalf("falha de infraestrutura deveria ser erro interno, obtive %v", err)
	}
}

func TestProfile_UsuarioInativoViraTokenInvalido(t *testing.T) {
	repo := seededRepo(t)
	repo.byUsername["mfcbentes"].Active = false
	svc := auth.NewProfileService(repo)

	if _, err := svc.Execute(context.Background(), 1); !errors.Is(err, auth.ErrInvalidToken) {
		t.Fatalf("esperava ErrInvalidToken, obtive %v", err)
	}
}
