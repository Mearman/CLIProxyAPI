package config

import (
	"fmt"
	"math"
	"slices"
	"strings"
)

// Reserve assigns one prefixed pool to an owner. Omitted borrowing is disabled.
type Reserve struct {
	DedicatedFor string       `yaml:"dedicated_for" json:"dedicated_for"`
	BorrowPolicy BorrowPolicy `yaml:"borrow_policy" json:"-"`
}

// BorrowPolicy binds authenticated keys to their permitted project. Header values confer no rights.
type BorrowPolicy struct {
	Enabled        bool              `yaml:"enabled"`
	Owner          string            `yaml:"owner"`
	Projects       []string          `yaml:"projects"`
	ClientProjects map[string]string `yaml:"client_projects"`
	Reserve        float64           `yaml:"reserve_7d_percent"`
	Ceiling        float64           `yaml:"ceiling_5h_percent"`
}

func (c *Config) validateReserves() error {
	for key, project := range c.ClientKeyProjects {
		if strings.TrimSpace(key) == "" || strings.TrimSpace(project) == "" || key != strings.TrimSpace(key) || project != strings.TrimSpace(project) {
			return fmt.Errorf("client-key-projects requires non-empty keys and project names without surrounding whitespace")
		}
	}
	seen := map[string]bool{}
	for prefix, r := range c.Routing.Reserves {
		p := r.BorrowPolicy
		if strings.Trim(prefix, " /") != prefix || prefix == "" || strings.Contains(prefix, "/") || strings.TrimSpace(r.DedicatedFor) == "" || len(c.PrefixClientKeys[prefix]) == 0 || !c.ForceModelPrefix {
			return fmt.Errorf("reserve requires a dedicated owner, force-model-prefix and restricted prefix")
		}
		if !p.Enabled {
			continue
		}
		if p.Owner != "proxy" || !c.Routing.SessionAffinity || len(p.Projects) == 0 || len(p.ClientProjects) == 0 || math.IsNaN(p.Reserve) || math.IsNaN(p.Ceiling) || p.Reserve <= 0 || p.Reserve >= 100 || p.Ceiling <= 0 || p.Ceiling >= 100 {
			return fmt.Errorf("invalid borrow policy for %s", prefix)
		}
		for _, project := range p.Projects {
			if strings.TrimSpace(project) == "" || strings.TrimSpace(project) != project || project == "*" || project == r.DedicatedFor {
				return fmt.Errorf("invalid borrower list for %s", prefix)
			}
		}
		for key, project := range p.ClientProjects {
			if strings.TrimSpace(key) == "" || strings.TrimSpace(project) == "" || !slices.Contains(p.Projects, project) || slices.Contains(c.PrefixClientKeys[prefix], key) || seen[key] {
				return fmt.Errorf("invalid or ambiguous borrower for %s", prefix)
			}
			if mapped, ok := c.ClientKeyProjects[key]; ok && project != mapped {
				return fmt.Errorf("client project conflicts with borrower mapping for %s", prefix)
			}
			seen[key] = true
		}
	}
	return nil
}
