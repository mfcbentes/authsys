package accessadmin

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/mfcbentes/authsys/internal/application/auth"
	"github.com/mfcbentes/authsys/internal/domain/access"
	"github.com/mfcbentes/authsys/internal/domain/user"
)

// Interfaces mínimas, definidas pelo CONSUMIDOR: o serviço só enxerga o que usa.
type accessStore interface {
	SyncCatalog(ctx context.Context, defs []access.FeatureDef, now time.Time) (*access.Profile, error)
	UserProfiles(ctx context.Context, userID uint64) ([]access.UserProfile, error)
	SetUserProfiles(ctx context.Context, userID uint64, profileIDs []uint64, defaultID uint64) error
}

type userStore interface {
	FindByUsername(ctx context.Context, username string) (*user.User, error)
	SetActive(ctx context.Context, id uint64, active bool) error
}

type registerer interface {
	Execute(ctx context.Context, in auth.RegisterInput) (*user.User, error)
}

type AdminInput struct {
	FullName   string
	PersonCode uint64
	Username   string
	Email      string
	Password   string // só é usada (e exigida) quando o usuário ainda não existe
}

type BootstrapResult struct {
	User           *user.User
	Created        bool // o usuário foi criado agora
	Reactivated    bool // a conta estava inativa e foi reativada
	ProfileGranted bool // o perfil de sistema foi concedido agora
}

// BootstrapService cria ou REPARA o administrador: sincroniza o catálogo, garante o usuário
// (ativo) e o perfil de sistema. Idempotente, serve também para recuperar o acesso.
type BootstrapService struct {
	store    accessStore
	users    userStore
	register registerer
	log      *slog.Logger
	now      func() time.Time
}

func NewBootstrapService(store accessStore, users userStore, register registerer, log *slog.Logger, now func() time.Time) *BootstrapService {
	return &BootstrapService{
		store:    store,
		users:    users,
		register: register,
		log:      log.With(slog.String("layer", "service")),
		now:      now,
	}
}

func (s *BootstrapService) Execute(ctx context.Context, in AdminInput) (*BootstrapResult, error) {
	defs := access.Catalog()
	if err := access.ValidateCatalog(defs); err != nil {
		return nil, fmt.Errorf("catálogo de funções inválido: %w", err)
	}

	system, err := s.store.SyncCatalog(ctx, defs, s.now())
	if err != nil {
		return nil, fmt.Errorf("sincronizando catálogo: %w", err)
	}

	res := &BootstrapResult{}
	username := strings.ToLower(strings.TrimSpace(in.Username)) // mesma normalização do cadastro

	u, err := s.users.FindByUsername(ctx, username)
	switch {
	case err == nil:
		if !u.Active {
			if err := s.users.SetActive(ctx, u.ID, true); err != nil {
				return nil, fmt.Errorf("reativando administrador: %w", err)
			}
			u.Active = true
			res.Reactivated = true
		}
	case errors.Is(err, user.ErrNotFound):
		u, err = s.register.Execute(ctx, auth.RegisterInput{
			FullName:   in.FullName,
			PersonCode: in.PersonCode,
			Username:   in.Username,
			Email:      in.Email,
			Password:   in.Password, // a política de senha do cadastro vale aqui também
		})
		if err != nil {
			return nil, err
		}
		res.Created = true
	default:
		return nil, fmt.Errorf("buscando administrador: %w", err)
	}
	res.User = u

	granted, err := s.grantSystemProfile(ctx, u.ID, system)
	if err != nil {
		return nil, err
	}
	res.ProfileGranted = granted

	s.log.InfoContext(ctx, "bootstrap do administrador concluído",
		slog.Uint64("user_id", u.ID),
		slog.Bool("created", res.Created),
		slog.Bool("reactivated", res.Reactivated),
		slog.Bool("profile_granted", res.ProfileGranted),
	)
	return res, nil
}

// grantSystemProfile ACRESCENTA o perfil de sistema, preservando os demais perfis do usuário
// e o padrão que ele já tinha.
func (s *BootstrapService) grantSystemProfile(ctx context.Context, userID uint64, system *access.Profile) (bool, error) {
	current, err := s.store.UserProfiles(ctx, userID)
	if err != nil {
		return false, fmt.Errorf("listando perfis do administrador: %w", err)
	}

	ids := make([]uint64, 0, len(current)+1)
	var defaultID uint64
	for _, up := range current {
		if up.Profile.ID == system.ID {
			return false, nil // já está em ordem
		}
		ids = append(ids, up.Profile.ID)
		if up.IsDefault {
			defaultID = up.Profile.ID
		}
	}
	ids = append(ids, system.ID)
	if defaultID == 0 {
		defaultID = system.ID
	}

	if err := s.store.SetUserProfiles(ctx, userID, ids, defaultID); err != nil {
		return false, fmt.Errorf("concedendo perfil de sistema: %w", err)
	}
	return true, nil
}
