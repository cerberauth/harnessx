package harnessx

import (
	"errors"
	"fmt"
	"slices"
	"sort"
)

// ErrUndeclaredFinding marks an observation whose finding its check does not
// declare, or that names none while the check declares several.
var ErrUndeclaredFinding = errors.New("harnessx: undeclared finding")

// ErrConflictingFinding is returned by Run when two checks declare the same
// finding ID with different definitions.
var ErrConflictingFinding = errors.New("harnessx: conflicting finding definitions")

func validateFindings(checks []Check) error {
	seen := map[FindingID]Finding{}
	owner := map[FindingID]CheckID{}
	for _, c := range checks {
		for _, f := range c.Findings {
			prev, ok := seen[f.ID]
			if !ok {
				seen[f.ID], owner[f.ID] = f, c.ID
				continue
			}
			if !prev.equal(f) {
				return fmt.Errorf("%w: %q differs between checks %q and %q", ErrConflictingFinding, f.ID, owner[f.ID], c.ID)
			}
		}
	}
	return nil
}

// checkFindings fills the FindingID of the observations of a check that
// declares a single finding, and drops, with an error, those naming a finding
// the check does not declare.
func checkFindings(chk Check, obs []Observation) ([]Observation, error) {
	if len(obs) == 0 {
		return obs, nil
	}
	var bad []string
	out := obs[:0:0]
	for _, o := range obs {
		switch {
		case o.Informational && o.FindingID == "":
		case o.FindingID == "" && len(chk.Findings) == 1:
			o.FindingID = chk.Findings[0].ID
		case o.FindingID == "" && len(chk.Findings) > 1:
			bad = append(bad, fmt.Sprintf("%q names no finding", o.Title))
			continue
		case o.FindingID != "" && !slices.ContainsFunc(chk.Findings, func(f Finding) bool { return f.ID == o.FindingID }):
			bad = append(bad, fmt.Sprintf("%q reports %q", o.Title, o.FindingID))
			continue
		}
		out = append(out, o)
	}
	if len(bad) > 0 {
		return out, fmt.Errorf("%w: check %q: %v", ErrUndeclaredFinding, chk.ID, bad)
	}
	return out, nil
}

// shortCircuit decides whether one run of chk (a resource, an identity run)
// is skipped as covered, or would be in shadow mode. An observation less
// certain than the check's Confidence does not cover it. A check that others
// depend on is never skipped. An intrusive check is skipped, whatever the
// mode, when non-intrusive checks cover all its findings.
func (s *scan) shortCircuit(chk Check, resource string, identities []string) (CheckID, ShortCircuitOutcome) {
	if len(chk.Findings) == 0 || s.hasDependents[chk.ID] {
		return "", ""
	}
	if chk.Intrusive {
		if by, ok := coveredBy(s.idx.nonIntrusive, chk, resource, identities); ok {
			return by, ShortCircuitSkipped
		}
	}
	if s.mode == ShortCircuitOff {
		return "", ""
	}
	by, ok := coveredBy(s.idx.covered, chk, resource, identities)
	if !ok {
		return "", ""
	}
	if s.mode == ShortCircuitOn {
		return by, ShortCircuitSkipped
	}
	return by, ShortCircuitWouldSkip
}

// shadowOutcome tells whether a run that would have been skipped reported a
// finding that no earlier check had observed directly.
func (s *scan) shadowOutcome(obs []Observation, identities []string) ShortCircuitOutcome {
	for _, o := range obs {
		if o.Informational {
			continue
		}
		ids := o.Identities
		if len(ids) == 0 {
			ids = identities
		}
		if _, ok := s.idx.direct[coverageKey{o.FindingID, o.ResourceID, joinIdentities(ids)}]; !ok {
			return ShortCircuitWouldSkipMissed
		}
	}
	return ShortCircuitWouldSkip
}

func mergeShortCircuit(covered []CheckID, outcomes []ShortCircuitOutcome) (CheckID, ShortCircuitOutcome) {
	if len(outcomes) == 0 {
		return "", ""
	}
	var by CheckID
	skipped, would, missed := 0, 0, 0
	for i, o := range outcomes {
		switch o {
		case ShortCircuitSkipped:
			skipped++
		case ShortCircuitWouldSkip:
			would++
		case ShortCircuitWouldSkipMissed:
			missed++
		default:
			continue
		}
		if by == "" {
			by = covered[i]
		}
	}
	switch {
	case skipped == len(outcomes):
		return by, ShortCircuitSkipped
	case missed > 0:
		return by, ShortCircuitWouldSkipMissed
	case would > 0 && would == len(outcomes):
		return by, ShortCircuitWouldSkip
	}
	return "", ""
}

// estimate is the requests one check is expected to make in this level.
func (s *scan) estimate(chk Check, snapshot ResultStore) int {
	n := max(chk.Cost.Requests, 1)
	if chk.Scope == ScopePerResource {
		n *= max(len(snapshot.Resources()), 1)
	}
	if len(chk.Variants) > 0 {
		n *= len(chk.Variants)
	}
	if chk.IdentityMode != IdentitiesNone {
		n *= max(len(identityRuns(chk.IdentityMode, s.target.Identities)), 1)
	}
	return n
}

// budgetExclusions picks the checks of a level that WithBudget leaves out.
func (s *scan) budgetExclusions(level []Check, snapshot ResultStore) map[CheckID]bool {
	if s.budget <= 0 {
		return nil
	}
	remaining := s.budget - int(s.used.Load())
	found := map[FindingID]coverers{}
	for k, c := range s.idx.covered {
		merged := found[k.finding]
		for rank, id := range c {
			if id != "" {
				merged[rank] = id
			}
		}
		found[k.finding] = merged
	}
	type candidate struct {
		chk   Check
		cost  int
		value int
	}
	var optional []candidate
	for _, c := range level {
		cost := s.estimate(c, snapshot)
		if len(c.Findings) == 0 || s.hasDependents[c.ID] {
			remaining -= cost
			continue
		}
		value := 0
		for _, f := range c.Findings {
			if _, ok := found[f.ID].atLeast(c.Confidence); !ok {
				value++
			}
		}
		optional = append(optional, candidate{c, cost, value})
	}
	sort.SliceStable(optional, func(i, j int) bool {
		a, b := optional[i], optional[j]
		if l, r := a.value*b.cost, b.value*a.cost; l != r {
			return l > r
		}
		return costLess(a.chk, b.chk)
	})
	excluded := map[CheckID]bool{}
	for _, c := range optional {
		if c.cost <= remaining {
			remaining -= c.cost
			continue
		}
		excluded[c.chk.ID] = true
	}
	return excluded
}

func (s *scan) summarizeFindings(all, selected []Check) {
	s.mu.Lock()
	defer s.mu.Unlock()
	kept := make(map[CheckID]bool, len(selected))
	var ran []Check
	for _, c := range selected {
		kept[c.ID] = true
		if !c.Internal {
			ran = append(ran, c)
		}
	}
	var filtered []Check
	for _, c := range all {
		if !kept[c.ID] && !c.Internal {
			filtered = append(filtered, c)
		}
	}
	s.summary.Requests = 0
	for _, r := range s.summary.Results {
		s.summary.Requests += r.Requests
	}
	s.summary.Coverage = buildCoverage(ran, filtered, s.summary.Results)
}
