// Package checkdef parses declarative check metadata (ID, name,
// description, dependencies, ...) out of an embedded definition file, so a
// reusable check package can keep that metadata in YAML/TOML/JSON instead
// of hand-assembling it in Go. It's a separate package from the root
// harnessx package so the core engine does not depend on a YAML/TOML parser —
// only importers that actually parse definition files compile one in.
package checkdef

import (
	"errors"
	"fmt"
	"strings"

	"github.com/cerberauth/harnessx"
)

// CheckDef mirrors the descriptive fields of harnessx.Check (everything
// except behavior — Skip, Run, RunResource, Scope, Timeout, Concurrency).
// Findings are finding IDs; resolve them with Catalog.Resolve before NewCheck.
type CheckDef struct {
	ID          string   `yaml:"id" toml:"id" json:"id"`
	Name        string   `yaml:"name" toml:"name" json:"name"`
	Description string   `yaml:"description" toml:"description" json:"description"`
	Tags        []string `yaml:"tags" toml:"tags" json:"tags"`
	DependsOn   []string `yaml:"depends_on" toml:"depends_on" json:"depends_on"`
	Findings    []string `yaml:"findings" toml:"findings" json:"findings"`
	Confidence  string   `yaml:"confidence" toml:"confidence" json:"confidence"`
	Cost        CostDef  `yaml:"cost" toml:"cost" json:"cost"`
	Intrusive   bool     `yaml:"intrusive" toml:"intrusive" json:"intrusive"`
	Internal    bool     `yaml:"internal" toml:"internal" json:"internal"`

	// Extra holds def-specific fields this package doesn't know about yet,
	// nested under an "extra" key so it parses the same way across
	// YAML/TOML/JSON (none of the three parsers support catch-all/inline
	// remainder maps consistently).
	Extra map[string]any `yaml:"extra" toml:"extra" json:"extra"`

	resolved []FindingDef
}

// CostDef is the declarative form of harnessx.Cost.
type CostDef struct {
	Requests int    `yaml:"requests" toml:"requests" json:"requests"`
	Weight   string `yaml:"weight" toml:"weight" json:"weight"`
}

// FindingDefs returns the definitions attached by Catalog.Resolve, in the
// order of Findings.
func (d CheckDef) FindingDefs() []FindingDef {
	return d.resolved
}

// Validate reports every problem that would make d unusable as a check: an
// empty ID, an empty or self-referencing depends_on entry, an empty or
// repeated finding, an unknown confidence, an empty tag, or an invalid cost. It returns nil for a valid definition. The
// Parse* functions call it, so a definition file is checked as it is loaded.
func (d CheckDef) Validate() error {
	var errs []error
	if strings.TrimSpace(d.ID) == "" {
		errs = append(errs, errors.New("id is required"))
	}
	seen := map[string]bool{}
	for _, f := range d.Findings {
		switch {
		case strings.TrimSpace(f) == "":
			errs = append(errs, errors.New("findings has an empty entry"))
		case seen[f]:
			errs = append(errs, fmt.Errorf("findings lists %q twice", f))
		}
		seen[f] = true
	}
	if err := harnessx.Confidence(d.Confidence).Validate(); err != nil {
		errs = append(errs, fmt.Errorf("confidence: %w", err))
	}
	switch harnessx.Weight(d.Cost.Weight) {
	case "", harnessx.WeightLight, harnessx.WeightMedium, harnessx.WeightHeavy:
	default:
		errs = append(errs, fmt.Errorf("cost.weight %q is not light, medium or heavy", d.Cost.Weight))
	}
	if d.Cost.Requests < 0 {
		errs = append(errs, fmt.Errorf("cost.requests %d is negative", d.Cost.Requests))
	}
	for _, dep := range d.DependsOn {
		switch {
		case strings.TrimSpace(dep) == "":
			errs = append(errs, errors.New("depends_on has an empty entry"))
		case dep == d.ID:
			errs = append(errs, fmt.Errorf("depends_on lists the check itself (%q)", dep))
		}
	}
	for _, tag := range d.Tags {
		if strings.TrimSpace(tag) == "" {
			errs = append(errs, errors.New("tags has an empty entry"))
			break
		}
	}
	return errors.Join(errs...)
}

// DependsOnIDs converts DependsOn to []harnessx.CheckID for direct use in
// Check.DependsOn.
func (d CheckDef) DependsOnIDs() []harnessx.CheckID {
	ids := make([]harnessx.CheckID, len(d.DependsOn))
	for i, s := range d.DependsOn {
		ids[i] = harnessx.CheckID(s)
	}
	return ids
}

// WithName returns a copy of d with Name set, e.g. to relabel a check
// loaded from a shared definition file.
func (d CheckDef) WithName(name string) CheckDef {
	d.Name = name
	return d
}

// WithDescription returns a copy of d with Description set.
func (d CheckDef) WithDescription(description string) CheckDef {
	d.Description = description
	return d
}

// WithTags returns a copy of d with Tags set.
func (d CheckDef) WithTags(tags ...string) CheckDef {
	d.Tags = tags
	return d
}

// WithDependsOn returns a copy of d with DependsOn set.
func (d CheckDef) WithDependsOn(ids ...string) CheckDef {
	d.DependsOn = ids
	return d
}

// WithFindings returns a copy of d with Findings set. Resolve it again before
// NewCheck.
func (d CheckDef) WithFindings(ids ...string) CheckDef {
	d.Findings = ids
	d.resolved = nil
	return d
}

// WithConfidence returns a copy of d with Confidence set.
func (d CheckDef) WithConfidence(confidence harnessx.Confidence) CheckDef {
	d.Confidence = string(confidence)
	return d
}

// WithCost returns a copy of d with Cost set.
func (d CheckDef) WithCost(requests int, weight harnessx.Weight) CheckDef {
	d.Cost = CostDef{Requests: requests, Weight: string(weight)}
	return d
}

// WithIntrusive returns a copy of d with Intrusive set.
func (d CheckDef) WithIntrusive(intrusive bool) CheckDef {
	d.Intrusive = intrusive
	return d
}

// WithExtra returns a copy of d with Extra set.
func (d CheckDef) WithExtra(extra map[string]any) CheckDef {
	d.Extra = extra
	return d
}
