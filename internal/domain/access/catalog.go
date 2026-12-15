package access

import (
	"fmt"
	"regexp"
	"strings"
)

// Códigos das funções. O código é o que o sistema CHECA; o nome é só exibição.
const (
	FeatureSystemAdmin       = "system_admin"
	FeatureDemoAdmission     = "demo_admission"      // demonstração: sai quando o módulo real chegar
	FeatureDemoPatientRecord = "demo_patient_record" // demonstração: idem
)

var featureCodePattern = regexp.MustCompile(`^[a-z][a-z0-9_]{1,63}$`)

type Feature struct {
	ID   uint64
	Code string
	Name string
}

// FeatureDef é a declaração de uma função no catálogo (em código).
type FeatureDef struct {
	Code string
	Name string
}

// Catalog devolve as funções conhecidas pelo sistema. Cada módulo novo acrescenta as suas aqui.
func Catalog() []FeatureDef {
	return []FeatureDef{
		{FeatureSystemAdmin, "Administração do Sistema"},
		{FeatureDemoAdmission, "Demonstração: Internação"},
		{FeatureDemoPatientRecord, "Demonstração: Prontuário do Paciente"},
	}
}

// ValidateCatalog garante códigos bem formados e únicos, nomes preenchidos e a função de
// administração presente (sem ela o sistema não teria como ser administrado).
func ValidateCatalog(defs []FeatureDef) error {
	seen := make(map[string]bool, len(defs))
	for _, d := range defs {
		if !featureCodePattern.MatchString(d.Code) {
			return fmt.Errorf("código de função inválido: %q", d.Code)
		}
		if strings.TrimSpace(d.Name) == "" {
			return fmt.Errorf("função %q sem nome", d.Code)
		}
		if seen[d.Code] {
			return fmt.Errorf("código de função duplicado: %q", d.Code)
		}
		seen[d.Code] = true
	}
	if !seen[FeatureSystemAdmin] {
		return fmt.Errorf("o catálogo deve conter a função %q", FeatureSystemAdmin)
	}
	return nil
}
