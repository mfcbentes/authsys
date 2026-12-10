package hasher_test

import (
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/mfcbentes/authsys/internal/adapter/hasher"
)

func TestBcrypt_Hash(t *testing.T) {
	// MinCost deixa o teste rápido; em produção usamos bcrypt.DefaultCost ou mais.
	h := hasher.NewBcrypt(bcrypt.MinCost)
	const plain = "senha-segura-123"

	hash, err := h.Hash(plain)
	if err != nil {
		t.Fatal(err)
	}
	if hash == plain {
		t.Fatal("o hash não pode ser igual à senha")
	}
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(plain)); err != nil {
		t.Fatalf("hash não confere com a senha: %v", err)
	}
}

func TestBcrypt_HashUsaSalt(t *testing.T) {
	h := hasher.NewBcrypt(bcrypt.MinCost)

	a, _ := h.Hash("mesma-senha")
	b, _ := h.Hash("mesma-senha")

	if a == b {
		t.Fatal("hashes da mesma senha deveriam diferir (salt aleatório)")
	}
}
