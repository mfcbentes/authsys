package access

import (
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	SystemProfileName = "Administrador do Sistema"

	ProfileNameMinLen = 3
	ProfileNameMaxLen = 80
)

var (
	ErrProfileNameInvalid     = fmt.Errorf("nome do perfil deve ter entre %d e %d caracteres", ProfileNameMinLen, ProfileNameMaxLen)
	ErrProfileNameTaken       = errors.New("já existe um perfil com esse nome")
	ErrProfileNotFound        = errors.New("perfil não encontrado")
	ErrFeatureNotFound        = errors.New("função não encontrada no catálogo")
	ErrSystemProfileProtected = errors.New("o perfil Administrador do Sistema é protegido")
	ErrInvalidAssignment      = errors.New("vínculo de perfis inválido: sem repetições e com um perfil padrão entre os informados")
	ErrProfileInUse           = errors.New("o perfil possui usuários vinculados; inative-o em vez de excluir")
)

type Profile struct {
	ID        uint64
	Name      string
	IsSystem  bool
	Active    bool
	CreatedAt time.Time
}

// UserProfile é um perfil vinculado a um usuário.
type UserProfile struct {
	Profile   Profile
	IsDefault bool
}

// NormalizeName remove espaços das pontas e colapsa espaços repetidos.
func NormalizeName(name string) string {
	return strings.Join(strings.Fields(name), " ")
}

// NameKey é a chave de unicidade do nome: normalizado e em minúsculas (Unicode).
// Acentos continuam importando: "Recepção" e "Recepcao" são nomes diferentes.
func NameKey(name string) string {
	return strings.ToLower(NormalizeName(name))
}

// NewProfile cria um perfil comum (ativo e sem funções).
func NewProfile(name string, now time.Time) (*Profile, error) {
	name = NormalizeName(name)
	if n := utf8.RuneCountInString(name); n < ProfileNameMinLen || n > ProfileNameMaxLen {
		return nil, ErrProfileNameInvalid
	}
	return &Profile{Name: name, Active: true, CreatedAt: now.UTC()}, nil
}

// NewSystemProfile cria o perfil de sistema. Só a sincronização do catálogo o utiliza.
func NewSystemProfile(now time.Time) *Profile {
	return &Profile{Name: SystemProfileName, IsSystem: true, Active: true, CreatedAt: now.UTC()}
}

// EnsureCanDeactivate: o perfil de sistema nunca pode ser inativado.
func (p *Profile) EnsureCanDeactivate() error {
	if p.IsSystem {
		return ErrSystemProfileProtected
	}
	return nil
}

// EnsureFeaturesEditable: as funções do perfil de sistema são gerenciadas só pela
// sincronização do catálogo (ele sempre possui todas).
func (p *Profile) EnsureFeaturesEditable() error {
	if p.IsSystem {
		return ErrSystemProfileProtected
	}
	return nil
}

// ValidateAssignment valida o conjunto de perfis de um usuário: sem repetições, sem IDs
// zerados, e com UM perfil padrão que esteja entre os informados. Lista vazia é válida
// (remove todos os perfis), mas então não pode haver padrão.
func ValidateAssignment(profileIDs []uint64, defaultID uint64) error {
	if len(profileIDs) == 0 {
		if defaultID != 0 {
			return ErrInvalidAssignment
		}
		return nil
	}

	seen := make(map[uint64]bool, len(profileIDs))
	for _, id := range profileIDs {
		if id == 0 || seen[id] {
			return ErrInvalidAssignment
		}
		seen[id] = true
	}
	if !seen[defaultID] {
		return ErrInvalidAssignment
	}
	return nil
}

// EnsureCanDelete: o perfil de sistema nunca pode ser excluído.
func (p *Profile) EnsureCanDelete() error {
	if p.IsSystem {
		return ErrSystemProfileProtected
	}
	return nil
}
