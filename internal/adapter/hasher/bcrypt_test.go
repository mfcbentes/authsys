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

func TestBcrypt_Compare(t *testing.T) {
	h := hasher.NewBcrypt(bcrypt.MinCost)
	hash, err := h.Hash("senha-segura-123")
	if err != nil {
		t.Fatal(err)
	}

	if ok, err := h.Compare(hash, "senha-segura-123"); err != nil || !ok {
		t.Fatalf("senha correta: ok=%v err=%v", ok, err)
	}
	if ok, err := h.Compare(hash, "outra-senha-456"); err != nil || ok {
		t.Fatalf("senha errada deveria dar ok=false sem erro: ok=%v err=%v", ok, err)
	}
	if _, err := h.Compare("isto-nao-e-um-hash", "x"); err == nil {
		t.Fatal("hash malformado deveria retornar erro")
	}
}
