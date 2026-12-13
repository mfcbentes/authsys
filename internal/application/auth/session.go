package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/mfcbentes/authsys/internal/domain/session"
	"github.com/mfcbentes/authsys/internal/domain/user"
)

const refreshTokenBytes = 32 // 256 bits de aleatoriedade

var _ SessionStarter = (*SessionService)(nil)

// SessionService gerencia o ciclo de vida das sessões: iniciar, renovar e encerrar.
type SessionService struct {
	tokens   TokenIssuer
	users    user.Repository
	sessions session.Repository
	ttl      time.Duration
	now      func() time.Time
	log      *slog.Logger
}

func NewSessionService(tokens TokenIssuer, users user.Repository, sessions session.Repository, refreshTTL time.Duration, now func() time.Time, log *slog.Logger) (*SessionService, error) {
	if refreshTTL <= 0 {
		return nil, errors.New("ttl do refresh token deve ser positivo")
	}
	return &SessionService{
		tokens:   tokens,
		users:    users,
		sessions: sessions,
		ttl:      refreshTTL,
		now:      now,
		log:      log.With(slog.String("layer", "service")),
	}, nil
}

// Start abre uma sessão nova (nova família), logo após um login bem-sucedido.
func (s *SessionService) Start(ctx context.Context, userID uint64) (*TokenPair, error) {
	familyID, err := randomToken(16)
	if err != nil {
		return nil, fmt.Errorf("gerando id da sessão: %w", err)
	}
	return s.issue(ctx, userID, familyID, nil)
}

// Refresh troca um refresh token válido por um novo par, rotacionando o token.
func (s *SessionService) Refresh(ctx context.Context, raw string) (*TokenPair, error) {
	current, err := s.sessions.FindByHash(ctx, hashToken(raw))
	if err != nil {
		if errors.Is(err, session.ErrNotFound) {
			return nil, ErrInvalidRefreshToken
		}
		return nil, fmt.Errorf("buscando refresh token: %w", err)
	}

	now := s.now()

	if current.IsRevoked() {
		// Um token já usado voltou: alguém tem uma cópia. Derruba a sessão inteira.
		if err := s.sessions.RevokeFamily(ctx, current.FamilyID, now); err != nil {
			return nil, fmt.Errorf("revogando sessão comprometida: %w", err)
		}
		s.log.WarnContext(ctx, "reutilização de refresh token detectada; sessão revogada",
			slog.Uint64("user_id", current.UserID),
			slog.String("family_id", current.FamilyID),
		)
		return nil, ErrInvalidRefreshToken
	}
	if current.IsExpired(now) {
		return nil, ErrInvalidRefreshToken
	}

	u, err := s.users.FindByID(ctx, current.UserID)
	switch {
	case err == nil && u.Active:
		// segue
	case err == nil, errors.Is(err, user.ErrNotFound):
		return nil, ErrInvalidRefreshToken // conta inativa ou removida
	default:
		return nil, fmt.Errorf("verificando usuário: %w", err)
	}

	pair, err := s.issue(ctx, current.UserID, current.FamilyID, current)
	if err != nil {
		if errors.Is(err, session.ErrAlreadyRevoked) {
			// Perdemos a corrida para outra requisição com o MESMO token.
			return nil, ErrInvalidRefreshToken
		}
		return nil, err
	}
	return pair, nil
}

// Logout encerra a sessão à qual o refresh token pertence. É idempotente.
func (s *SessionService) Logout(ctx context.Context, raw string) error {
	current, err := s.sessions.FindByHash(ctx, hashToken(raw))
	if err != nil {
		if errors.Is(err, session.ErrNotFound) {
			return nil // já não existe: o objetivo (sessão encerrada) está cumprido
		}
		return fmt.Errorf("buscando refresh token: %w", err)
	}

	if err := s.sessions.RevokeFamily(ctx, current.FamilyID, s.now()); err != nil {
		return fmt.Errorf("encerrando sessão: %w", err)
	}
	s.log.InfoContext(ctx, "logout realizado", slog.Uint64("user_id", current.UserID))
	return nil
}

// issue emite o par de tokens. Com rotateFrom != nil, troca o token antigo pelo novo atomicamente.
func (s *SessionService) issue(ctx context.Context, userID uint64, familyID string, rotateFrom *session.RefreshToken) (*TokenPair, error) {
	now := s.now()

	access, err := s.tokens.IssueAccessToken(userID) // sem efeitos colaterais: vem antes do banco
	if err != nil {
		return nil, fmt.Errorf("emitindo access token: %w", err)
	}

	raw, err := randomToken(refreshTokenBytes)
	if err != nil {
		return nil, fmt.Errorf("gerando refresh token: %w", err)
	}

	next := &session.RefreshToken{
		UserID:    userID,
		FamilyID:  familyID,
		TokenHash: hashToken(raw),
		ExpiresAt: now.Add(s.ttl),
		CreatedAt: now,
	}

	if rotateFrom == nil {
		err = s.sessions.Create(ctx, next)
	} else {
		err = s.sessions.Rotate(ctx, rotateFrom.ID, next, now)
	}
	if err != nil {
		return nil, fmt.Errorf("persistindo refresh token: %w", err)
	}

	return &TokenPair{
		Access:  access,
		Refresh: IssuedRefreshToken{Value: raw, ExpiresAt: next.ExpiresAt},
	}, nil
}

// randomToken devolve n bytes aleatórios do gerador criptográfico, em Base64URL.
func randomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func hashToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// PurgeExpired remove refresh tokens vencidos. Chamado periodicamente em segundo plano.
func (s *SessionService) PurgeExpired(ctx context.Context) (int64, error) {
	n, err := s.sessions.DeleteExpired(ctx, s.now())
	if err != nil {
		return 0, fmt.Errorf("removendo refresh tokens expirados: %w", err)
	}
	return n, nil
}
