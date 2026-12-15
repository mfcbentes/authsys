package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	msqlite "modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"

	"github.com/mfcbentes/authsys/internal/adapter/sqlite/sqlcgen"
	"github.com/mfcbentes/authsys/internal/domain/access"
	"github.com/mfcbentes/authsys/internal/domain/user"
)

var _ access.Repository = (*AccessRepository)(nil)

type AccessRepository struct {
	db *sql.DB
	q  *sqlcgen.Queries
}

func NewAccessRepository(db *sql.DB) *AccessRepository {
	return &AccessRepository{db: db, q: sqlcgen.New(db)}
}

// ---- Catálogo e perfil de sistema ----

func (r *AccessRepository) SyncCatalog(ctx context.Context, defs []access.FeatureDef, now time.Time) (*access.Profile, error) {
	var system *access.Profile

	err := withTx(ctx, r.db, r.q, func(q *sqlcgen.Queries) error {
		for _, d := range defs {
			if err := q.UpsertFeature(ctx, sqlcgen.UpsertFeatureParams{Code: d.Code, Name: d.Name}); err != nil {
				return fmt.Errorf("sincronizando função %q: %w", d.Code, err)
			}
		}

		row, err := ensureSystemProfile(ctx, q, now)
		if err != nil {
			return err
		}
		system = toProfile(row)

		features, err := q.ListFeatures(ctx)
		if err != nil {
			return fmt.Errorf("listando funções: %w", err)
		}
		for _, f := range features {
			err := q.AddProfileFeature(ctx, sqlcgen.AddProfileFeatureParams{ProfileID: row.ID, FeatureID: f.ID})
			if err != nil {
				return fmt.Errorf("concedendo %q ao perfil de sistema: %w", f.Code, err)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return system, nil
}

func ensureSystemProfile(ctx context.Context, q *sqlcgen.Queries, now time.Time) (sqlcgen.Profile, error) {
	row, err := q.GetSystemProfile(ctx)
	if err == nil {
		return row, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return sqlcgen.Profile{}, fmt.Errorf("buscando perfil de sistema: %w", err)
	}

	p := access.NewSystemProfile(now)
	id, err := q.CreateProfile(ctx, sqlcgen.CreateProfileParams{
		Name:      p.Name,
		NameKey:   access.NameKey(p.Name),
		IsSystem:  1,
		CreatedAt: p.CreatedAt.Unix(),
	})
	if err != nil {
		return sqlcgen.Profile{}, translateProfileCreateError(err)
	}

	row, err = q.GetProfileByID(ctx, id)
	if err != nil {
		return sqlcgen.Profile{}, fmt.Errorf("lendo perfil de sistema criado: %w", err)
	}
	return row, nil
}

func (r *AccessRepository) ListFeatures(ctx context.Context) ([]access.Feature, error) {
	rows, err := r.q.ListFeatures(ctx)
	if err != nil {
		return nil, fmt.Errorf("listando funções: %w", err)
	}

	out := make([]access.Feature, 0, len(rows))
	for _, f := range rows {
		out = append(out, access.Feature{ID: uint64(f.ID), Code: f.Code, Name: f.Name})
	}
	return out, nil
}

// ---- Perfis ----

func (r *AccessRepository) CreateProfile(ctx context.Context, p *access.Profile) error {
	if p.IsSystem {
		return access.ErrSystemProfileProtected // o perfil de sistema nasce só em SyncCatalog
	}

	id, err := r.q.CreateProfile(ctx, sqlcgen.CreateProfileParams{
		Name:      p.Name,
		NameKey:   access.NameKey(p.Name),
		IsSystem:  0,
		CreatedAt: p.CreatedAt.Unix(),
	})
	if err != nil {
		return translateProfileCreateError(err)
	}
	p.ID = uint64(id)
	return nil
}

func (r *AccessRepository) GetProfile(ctx context.Context, id uint64) (*access.Profile, error) {
	return getProfile(ctx, r.q, id)
}

func (r *AccessRepository) ListProfiles(ctx context.Context) ([]access.Profile, error) {
	rows, err := r.q.ListProfiles(ctx)
	if err != nil {
		return nil, fmt.Errorf("listando perfis: %w", err)
	}

	out := make([]access.Profile, 0, len(rows))
	for _, row := range rows {
		out = append(out, *toProfile(row))
	}
	return out, nil
}

func (r *AccessRepository) SetProfileActive(ctx context.Context, id uint64, active bool) error {
	p, err := getProfile(ctx, r.q, id)
	if err != nil {
		return err
	}
	if !active {
		if err := p.EnsureCanDeactivate(); err != nil {
			return err
		}
	}

	n, err := r.q.SetProfileActive(ctx, sqlcgen.SetProfileActiveParams{Active: boolToInt(active), ID: int64(id)})
	if err != nil {
		return fmt.Errorf("alterando situação do perfil: %w", err)
	}
	if n == 0 {
		return access.ErrProfileNotFound
	}
	return nil
}

// ---- Perfil × Funções ----

func (r *AccessRepository) ProfileFeatures(ctx context.Context, profileID uint64) ([]access.Feature, error) {
	if profileID > math.MaxInt64 {
		return []access.Feature{}, nil
	}

	rows, err := r.q.ListProfileFeatures(ctx, int64(profileID))
	if err != nil {
		return nil, fmt.Errorf("listando funções do perfil: %w", err)
	}

	out := make([]access.Feature, 0, len(rows))
	for _, f := range rows {
		out = append(out, access.Feature{ID: uint64(f.ID), Code: f.Code, Name: f.Name})
	}
	return out, nil
}

func (r *AccessRepository) SetProfileFeatures(ctx context.Context, profileID uint64, codes []string) error {
	return withTx(ctx, r.db, r.q, func(q *sqlcgen.Queries) error {
		p, err := getProfile(ctx, q, profileID)
		if err != nil {
			return err
		}
		if err := p.EnsureFeaturesEditable(); err != nil {
			return err
		}

		all, err := q.ListFeatures(ctx)
		if err != nil {
			return fmt.Errorf("listando funções: %w", err)
		}
		idByCode := make(map[string]int64, len(all))
		for _, f := range all {
			idByCode[f.Code] = f.ID
		}

		// Valida TUDO antes de gravar qualquer coisa.
		ids := make([]int64, 0, len(codes))
		for _, code := range codes {
			id, ok := idByCode[code]
			if !ok {
				return fmt.Errorf("%w: %q", access.ErrFeatureNotFound, code)
			}
			ids = append(ids, id)
		}

		if err := q.ClearProfileFeatures(ctx, int64(profileID)); err != nil {
			return fmt.Errorf("limpando funções do perfil: %w", err)
		}
		for _, id := range ids {
			err := q.AddProfileFeature(ctx, sqlcgen.AddProfileFeatureParams{ProfileID: int64(profileID), FeatureID: id})
			if err != nil {
				return fmt.Errorf("liberando função ao perfil: %w", err)
			}
		}
		return nil
	})
}

// ---- Usuário × Perfil ----

func (r *AccessRepository) UserProfiles(ctx context.Context, userID uint64) ([]access.UserProfile, error) {
	if userID > math.MaxInt64 {
		return []access.UserProfile{}, nil
	}

	rows, err := r.q.ListUserProfiles(ctx, int64(userID))
	if err != nil {
		return nil, fmt.Errorf("listando perfis do usuário: %w", err)
	}

	out := make([]access.UserProfile, 0, len(rows))
	for _, row := range rows {
		out = append(out, access.UserProfile{
			Profile: access.Profile{
				ID:        uint64(row.ID),
				Name:      row.Name,
				IsSystem:  row.IsSystem == 1,
				Active:    row.Active == 1,
				CreatedAt: time.Unix(row.CreatedAt, 0).UTC(),
			},
			IsDefault: row.IsDefault == 1,
		})
	}
	return out, nil
}

func (r *AccessRepository) SetUserProfiles(ctx context.Context, userID uint64, profileIDs []uint64, defaultID uint64) error {
	if err := access.ValidateAssignment(profileIDs, defaultID); err != nil {
		return err
	}
	if userID > math.MaxInt64 {
		return user.ErrNotFound
	}

	return withTx(ctx, r.db, r.q, func(q *sqlcgen.Queries) error {
		for _, id := range profileIDs {
			if _, err := getProfile(ctx, q, id); err != nil {
				return err // ErrProfileNotFound: nada foi alterado ainda
			}
		}

		if err := q.ClearUserProfiles(ctx, int64(userID)); err != nil {
			return fmt.Errorf("limpando perfis do usuário: %w", err)
		}
		for _, id := range profileIDs {
			err := q.AddUserProfile(ctx, sqlcgen.AddUserProfileParams{
				UserID:    int64(userID),
				ProfileID: int64(id),
				IsDefault: boolToInt(id == defaultID),
			})
			if err != nil {
				if foreignKeyViolation(err) {
					return user.ErrNotFound // os perfis já foram verificados: o que falta é o usuário
				}
				return fmt.Errorf("vinculando perfil %d ao usuário: %w", id, err)
			}
		}
		return nil
	})
}

func (r *AccessRepository) CountActiveAdmins(ctx context.Context) (int, error) {
	n, err := r.q.CountActiveAdmins(ctx)
	if err != nil {
		return 0, fmt.Errorf("contando administradores ativos: %w", err)
	}
	return int(n), nil
}

// ---- Auxiliares ----

func getProfile(ctx context.Context, q *sqlcgen.Queries, id uint64) (*access.Profile, error) {
	if id > math.MaxInt64 {
		return nil, access.ErrProfileNotFound
	}

	row, err := q.GetProfileByID(ctx, int64(id))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, access.ErrProfileNotFound
		}
		return nil, fmt.Errorf("buscando perfil: %w", err)
	}
	return toProfile(row), nil
}

func toProfile(row sqlcgen.Profile) *access.Profile {
	return &access.Profile{
		ID:        uint64(row.ID),
		Name:      row.Name,
		IsSystem:  row.IsSystem == 1,
		Active:    row.Active == 1,
		CreatedAt: time.Unix(row.CreatedAt, 0).UTC(),
	}
}

func translateProfileCreateError(err error) error {
	var se *msqlite.Error
	if errors.As(err, &se) && se.Code() == sqlite3.SQLITE_CONSTRAINT_UNIQUE &&
		strings.Contains(se.Error(), "profiles.name_key") {
		return access.ErrProfileNameTaken
	}
	return fmt.Errorf("criando perfil: %w", err)
}

func foreignKeyViolation(err error) bool {
	var se *msqlite.Error
	if !errors.As(err, &se) {
		return false
	}
	if se.Code()&0xff != sqlite3.SQLITE_CONSTRAINT {
		return false
	}
	return strings.Contains(se.Error(), "FOREIGN KEY constraint failed")
}

func (r *AccessRepository) DeleteProfile(ctx context.Context, id uint64) error {
	p, err := getProfile(ctx, r.q, id) // ErrProfileNotFound
	if err != nil {
		return err
	}
	if err := p.EnsureCanDelete(); err != nil {
		return err
	}

	n, err := r.q.DeleteProfile(ctx, int64(id))
	if err != nil {
		if foreignKeyViolation(err) {
			return access.ErrProfileInUse // o ON DELETE RESTRICT de user_profiles recusou
		}
		return fmt.Errorf("excluindo perfil: %w", err)
	}
	if n == 0 {
		return access.ErrProfileNotFound // sumiu entre a leitura e a exclusão
	}
	return nil
}
