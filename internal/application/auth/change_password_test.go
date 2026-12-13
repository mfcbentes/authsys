package auth_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"

	"github.com/mfcbentes/authsys/internal/application/auth"
)

func newPasswordChanger(t *testing.T) (*auth.ChangePasswordService, *fakeRepo, *fakeSessions) {
	t.Helper()
	users, sessions := seededRepo(t), newFakeSessions()
	svc := auth.NewChangePasswordService(users, sessions, fakeHasher{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	return svc, users, sessions
}

func TestChangePassword_Sucesso(t *testing.T) {
	svc, users, sessions := newPasswordChanger(t)
	seedToken(t, sessions, 1, "t1")

	err := svc.Execute(context.Background(), auth.ChangePasswordInput{
		UserID: 1, CurrentPassword: "senha-segura-123", NewPassword: "nova-senha-456",
	})
	if err != nil {
		t.Fatal(err)
	}

	if got := users.byUsername["mfcbentes"].PasswordHash; got != "hashed:nova-senha-456" {
		t.Errorf("hash não foi atualizado: %q", got)
	}
	if len(sessions.byHash) != 0 {
		t.Error("todas as sessões deveriam ter sido encerradas")
	}
}

func TestChangePassword_Recusas(t *testing.T) {
	tests := []struct {
		name    string
		in      auth.ChangePasswordInput
		prepare func(r *fakeRepo)
		wantErr error
	}{
		{"senha atual errada", auth.ChangePasswordInput{UserID: 1, CurrentPassword: "errada-999", NewPassword: "nova-senha-456"}, nil, auth.ErrCurrentPasswordInvalid},
		{"nova senha curta", auth.ChangePasswordInput{UserID: 1, CurrentPassword: "senha-segura-123", NewPassword: "curta1"}, nil, auth.ErrPasswordTooShort},
		{"nova senha só com letras", auth.ChangePasswordInput{UserID: 1, CurrentPassword: "senha-segura-123", NewPassword: "somenteletras"}, nil, auth.ErrPasswordNeedsLetterAndNumber},
		{"nova senha igual à atual", auth.ChangePasswordInput{UserID: 1, CurrentPassword: "senha-segura-123", NewPassword: "senha-segura-123"}, nil, auth.ErrPasswordUnchanged},
		{"usuário inexistente", auth.ChangePasswordInput{UserID: 999, CurrentPassword: "senha-segura-123", NewPassword: "nova-senha-456"}, nil, auth.ErrInvalidToken},
		{"conta inativa", auth.ChangePasswordInput{UserID: 1, CurrentPassword: "senha-segura-123", NewPassword: "nova-senha-456"},
			func(r *fakeRepo) { r.byUsername["mfcbentes"].Active = false }, auth.ErrInvalidToken},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc, users, sessions := newPasswordChanger(t)
			seedToken(t, sessions, 1, "t1")
			if tt.prepare != nil {
				tt.prepare(users)
			}

			err := svc.Execute(context.Background(), tt.in)

			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("esperava %v, obtive %v", tt.wantErr, err)
			}
			if users.byUsername["mfcbentes"].PasswordHash != "hashed:senha-segura-123" {
				t.Error("o hash não pode mudar quando a troca é recusada")
			}
			if len(sessions.byHash) != 1 {
				t.Error("as sessões não podem ser encerradas quando a troca é recusada")
			}
		})
	}
}
