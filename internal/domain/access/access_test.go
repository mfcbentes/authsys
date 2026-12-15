package access_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/mfcbentes/authsys/internal/domain/access"
)

var now = time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

func TestNewProfile(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		wantName string
		wantErr  error
	}{
		{"válido", "Recepção Internação - Operacional", "Recepção Internação - Operacional", nil},
		{"colapsa espaços", "  UTI   -  Médico ", "UTI - Médico", nil},
		{"conta caracteres, não bytes", strings.Repeat("ç", 80), strings.Repeat("ç", 80), nil},
		{"curto demais", "ab", "", access.ErrProfileNameInvalid},
		{"vazio", "   ", "", access.ErrProfileNameInvalid},
		{"longo demais", strings.Repeat("ç", 81), "", access.ErrProfileNameInvalid},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := access.NewProfile(tt.input, now)

			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("erro esperado %v, obtido %v", tt.wantErr, err)
			}
			if err == nil && (p.Name != tt.wantName || !p.Active || p.IsSystem) {
				t.Fatalf("perfil inesperado: %+v", p)
			}
		})
	}
}

func TestNameKey(t *testing.T) {
	if access.NameKey("  Recepção   INTERNAÇÃO ") != access.NameKey("recepção internação") {
		t.Error("caixa e espaços não deveriam diferenciar nomes")
	}
	if access.NameKey("Recepção") == access.NameKey("Recepcao") {
		t.Error("acentos continuam diferenciando nomes (comportamento documentado)")
	}
}

func TestSystemProfile_Protegido(t *testing.T) {
	system := access.NewSystemProfile(now)
	if !system.IsSystem || !system.Active || system.Name != access.SystemProfileName {
		t.Fatalf("perfil de sistema inesperado: %+v", system)
	}
	if !errors.Is(system.EnsureCanDeactivate(), access.ErrSystemProfileProtected) ||
		!errors.Is(system.EnsureFeaturesEditable(), access.ErrSystemProfileProtected) {
		t.Fatal("o perfil de sistema não pode ser inativado nem ter funções alteradas")
	}
	if !errors.Is(system.EnsureCanDelete(), access.ErrSystemProfileProtected) {
		t.Fatal("o perfil de sistema não pode ser excluído")
	}

	common, _ := access.NewProfile("Recepção Internação - Operacional", now)
	if common.EnsureCanDeactivate() != nil || common.EnsureFeaturesEditable() != nil {
		t.Fatal("perfis comuns são totalmente editáveis")
	}
	if common.EnsureCanDelete() != nil {
		t.Fatal("perfis comuns podem ser excluídos")
	}
}

func TestValidateAssignment(t *testing.T) {
	tests := []struct {
		name    string
		ids     []uint64
		def     uint64
		wantErr error
	}{
		{"um perfil", []uint64{1}, 1, nil},
		{"dois perfis", []uint64{1, 2}, 2, nil},
		{"lista vazia remove tudo", nil, 0, nil},
		{"vazia com padrão", nil, 1, access.ErrInvalidAssignment},
		{"repetido", []uint64{1, 1}, 1, access.ErrInvalidAssignment},
		{"id zero", []uint64{0}, 0, access.ErrInvalidAssignment},
		{"padrão fora da lista", []uint64{1}, 2, access.ErrInvalidAssignment},
		{"sem padrão", []uint64{1, 2}, 0, access.ErrInvalidAssignment},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := access.ValidateAssignment(tt.ids, tt.def); !errors.Is(err, tt.wantErr) {
				t.Fatalf("esperava %v, obtive %v", tt.wantErr, err)
			}
		})
	}
}

func TestValidateCatalog(t *testing.T) {
	if err := access.ValidateCatalog(access.Catalog()); err != nil {
		t.Fatalf("o catálogo do sistema deve ser válido: %v", err)
	}

	admin := access.FeatureDef{Code: access.FeatureSystemAdmin, Name: "Administração"}
	invalid := map[string][]access.FeatureDef{
		"sem system_admin":     {{Code: "outra", Name: "Outra"}},
		"código com maiúscula": {admin, {Code: "Bad", Name: "x"}},
		"código com hífen":     {admin, {Code: "bad-code", Name: "x"}},
		"código duplicado":     {admin, admin},
		"sem nome":             {admin, {Code: "ok_code", Name: "  "}},
	}
	for name, defs := range invalid {
		t.Run(name, func(t *testing.T) {
			if err := access.ValidateCatalog(defs); err == nil {
				t.Fatal("esperava erro")
			}
		})
	}
}
