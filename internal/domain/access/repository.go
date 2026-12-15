package access

import (
	"context"
	"time"
)

// Repository é a porta de persistência do módulo de acesso.
type Repository interface {
	// SyncCatalog garante, numa única transação: (1) as funções do catálogo existem (e têm o
	// nome atual); (2) o perfil de sistema existe; (3) o perfil de sistema possui TODAS as
	// funções. É idempotente e devolve o perfil de sistema.
	SyncCatalog(ctx context.Context, defs []FeatureDef, now time.Time) (*Profile, error)
	ListFeatures(ctx context.Context) ([]Feature, error)

	// CreateProfile cria um perfil COMUM. ErrProfileNameTaken se o nome já existir.
	CreateProfile(ctx context.Context, p *Profile) error
	GetProfile(ctx context.Context, id uint64) (*Profile, error) // ErrProfileNotFound
	ListProfiles(ctx context.Context) ([]Profile, error)
	// SetProfileActive: ErrProfileNotFound; ErrSystemProfileProtected ao inativar o de sistema.
	SetProfileActive(ctx context.Context, id uint64, active bool) error

	ProfileFeatures(ctx context.Context, profileID uint64) ([]Feature, error)
	// SetProfileFeatures SUBSTITUI as funções do perfil (atômico). ErrProfileNotFound,
	// ErrFeatureNotFound (nada muda) e ErrSystemProfileProtected.
	SetProfileFeatures(ctx context.Context, profileID uint64, featureCodes []string) error

	UserProfiles(ctx context.Context, userID uint64) ([]UserProfile, error)
	// SetUserProfiles SUBSTITUI os perfis do usuário (atômico). ErrInvalidAssignment,
	// ErrProfileNotFound (nada muda) e user.ErrNotFound.
	SetUserProfiles(ctx context.Context, userID uint64, profileIDs []uint64, defaultID uint64) error

	// CountActiveAdmins conta usuários ATIVOS que possuem o perfil de sistema.
	CountActiveAdmins(ctx context.Context) (int, error)

	// DeleteProfile exclui um perfil COMUM e as funções liberadas a ele. ErrProfileNotFound,
	// ErrSystemProfileProtected e ErrProfileInUse (há usuários vinculados: inative em vez de excluir).
	DeleteProfile(ctx context.Context, id uint64) error
}
