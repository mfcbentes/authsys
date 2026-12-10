package auth

// PasswordHasher é a porta de saída para proteção de senhas.
type PasswordHasher interface {
	Hash(plain string) (string, error)
}
