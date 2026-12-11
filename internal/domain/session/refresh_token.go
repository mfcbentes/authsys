package session

import "time"

// RefreshToken é o registro de um refresh token emitido. O valor em texto puro
// NUNCA é guardado: apenas o hash.
type RefreshToken struct {
	ID        uint64
	UserID    uint64
	FamilyID  string // identifica a sessão (todos os tokens descendentes do mesmo login)
	TokenHash string
	ExpiresAt time.Time
	CreatedAt time.Time
	RevokedAt *time.Time // nil = ativo
}

func (t *RefreshToken) IsRevoked() bool { return t.RevokedAt != nil }

func (t *RefreshToken) IsExpired(now time.Time) bool { return !now.Before(t.ExpiresAt) }
