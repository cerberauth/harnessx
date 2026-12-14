package harnessx

import (
	"fmt"
	"slices"
	"sort"
	"strings"
)

// runConfig holds per-run check selection, scoped to a single Engine.Run call.
type runConfig struct {
	only       map[CheckID]struct{}
	exclude    map[CheckID]struct{}
	predicates []func(Check) bool
	reporters  []Reporter

	shortCircuit ShortCircuitMode
	budget       int
}

// RunOption customizes which registered checks execute for a single Engine.Run call.
type RunOption func(*runConfig)

// WithOnly restricts a run to the given check IDs. Combine with WithExclude to
// further narrow the set; excluded IDs win over included ones. Run and
// RunScenario return ErrUnknownCheckID, naming them, if an ID matches no check.
// (FilterChecks, which has no error to return, ignores such IDs.)
func WithOnly(ids ...CheckID) RunOption {
	return func(cfg *runConfig) {
		if cfg.only == nil {
			cfg.only = make(map[CheckID]struct{}, len(ids))
		}
		for _, id := range ids {
			cfg.only[id] = struct{}{}
		}
	}
}

// WithExclude removes the given check IDs from a run.
func WithExclude(ids ...CheckID) RunOption {
	return func(cfg *runConfig) {
		if cfg.exclude == nil {
			cfg.exclude = make(map[CheckID]struct{}, len(ids))
		}
		for _, id := range ids {
			cfg.exclude[id] = struct{}{}
		}
	}
}

// WithFilter restricts a run to checks for which keep returns true. Multiple
// WithFilter options (and the WithCVSS*/WithCWEID/WithCAPECID/WithOWASP
// helpers, which are built on it) are AND-combined. A check that a selected
// check depends on is kept even when it fails the filter, so the dependency
// graph stays valid — only WithExclude drops a dependency.
func WithFilter(keep func(Check) bool) RunOption {
	return func(cfg *runConfig) {
		cfg.predicates = append(cfg.predicates, keep)
	}
}

// anyFinding keeps a check when at least one of its findings satisfies keep.
func anyFinding(keep func(Finding) bool) func(Check) bool {
	return func(c Check) bool {
		for _, f := range c.Findings {
			if keep(f) {
				return true
			}
		}
		return false
	}
}

// WithMinCVSSScore keeps only checks with a finding whose CVSSScore is >= minScore.
func WithMinCVSSScore(minScore float64) RunOption {
	return WithFilter(anyFinding(func(f Finding) bool { return f.CVSSScore >= minScore }))
}

// WithMaxCVSSScore keeps only checks with a finding whose CVSSScore is <= maxScore.
func WithMaxCVSSScore(maxScore float64) RunOption {
	return WithFilter(anyFinding(func(f Finding) bool { return f.CVSSScore <= maxScore }))
}

// WithCVSSScoreRange keeps only checks with a finding whose CVSSScore is within [minScore, maxScore].
func WithCVSSScoreRange(minScore, maxScore float64) RunOption {
	return WithFilter(anyFinding(func(f Finding) bool { return f.CVSSScore >= minScore && f.CVSSScore <= maxScore }))
}

// WithCVSSVector keeps only checks with a finding whose CVSSVector equals one
// of the given vectors, ignoring case.
func WithCVSSVector(vectors ...string) RunOption {
	return WithFilter(anyFinding(func(f Finding) bool { return inFold(f.CVSSVector, vectors) }))
}

// WithCWEID keeps only checks with a finding whose CWEID matches one of the
// given IDs (case-insensitive, e.g. "CWE-345").
func WithCWEID(ids ...string) RunOption {
	return WithFilter(anyFinding(func(f Finding) bool { return inFold(f.CWEID, ids) }))
}

// WithCAPECID keeps only checks with a finding whose CAPECID matches one of
// the given IDs (case-insensitive, e.g. "CAPEC-31").
func WithCAPECID(ids ...string) RunOption {
	return WithFilter(anyFinding(func(f Finding) bool { return inFold(f.CAPECID, ids) }))
}

// WithOWASP keeps only checks with a finding whose OWASP identifier matches
// one of the given values (case-insensitive, e.g. "API2:2023" or "A01:2021").
func WithOWASP(ids ...string) RunOption {
	return WithFilter(anyFinding(func(f Finding) bool { return inFold(f.OWASP, ids) }))
}

// WithFindingID keeps only checks that can report one of the given findings.
func WithFindingID(ids ...FindingID) RunOption {
	return WithFilter(anyFinding(func(f Finding) bool { return slices.Contains(ids, f.ID) }))
}

// WithoutIntrusive leaves out the checks marked Intrusive.
func WithoutIntrusive() RunOption {
	return WithFilter(func(c Check) bool { return !c.Intrusive })
}

// WithShortCircuit sets the short-circuit mode of a run. With
// ShortCircuitOn a check is skipped, and reported as covered, when no other
// check of the run depends on it and every finding it can report was already
// observed, or implied by an observed finding, for the same resource and
// identities by a check that completed before it started. Checks of a
// dependency level that share findings run one after the other, cheaper
// first, so the decision is deterministic. ShortCircuitShadow orders the
// checks the same way and runs them all, recording on each Result what would
// have been skipped. The default is ShortCircuitOff.
func WithShortCircuit(mode ShortCircuitMode) RunOption {
	return func(cfg *runConfig) {
		cfg.shortCircuit = mode
	}
}

// WithBudget caps the requests of a run. At the start of each dependency
// level the checks are ranked by uncovered findings per estimated request
// (Cost.Requests times resources, variants and identity runs) and kept while
// the requests left allow it. Checks that others depend on and checks
// without findings always run. The others are skipped with
// SkipReasonOverBudget and their findings reported not tested. requests <= 0
// means no budget.
func WithBudget(requests int) RunOption {
	return func(cfg *runConfig) {
		cfg.budget = requests
	}
}

// WithRunReporters sets the reporters that receive the callbacks of this call,
// instead of the engine's (see WithReporters) — and, for RunScenario, instead of
// Scenario.Reporters. A shared engine can thus give every caller its own
// reporters without building a Scenario. Calling it again adds to the list.
func WithRunReporters(reporters ...Reporter) RunOption {
	return func(cfg *runConfig) {
		cfg.reporters = append(cfg.reporters, reporters...)
	}
}

func inFold(v string, set []string) bool {
	for _, s := range set {
		if strings.EqualFold(v, s) {
			return true
		}
	}
	return false
}

// FilterChecks returns the subset of checks selected by opts, applying the
// same rules as Engine.Run: WithOnly, WithExclude and the WithFilter family,
// plus the transitive DependsOn closure of every selected check (WithExclude
// still wins over the closure). With no opts, checks is returned unchanged.
// Use it to know how many checks a run will execute before starting it.
func FilterChecks(checks []Check, opts ...RunOption) []Check {
	return newRunConfig(opts).filter(checks)
}

func newRunConfig(opts []RunOption) runConfig {
	var cfg runConfig
	for _, opt := range opts {
		opt(&cfg)
	}
	return cfg
}

// unknownOnly returns an ErrUnknownCheckID error naming the WithOnly IDs that
// match none of checks, or nil. A typo in WithOnly would otherwise silently
// select nothing.
func (cfg runConfig) unknownOnly(checks []Check) error {
	if len(cfg.only) == 0 {
		return nil
	}
	known := make(map[CheckID]struct{}, len(checks))
	for _, c := range checks {
		known[c.ID] = struct{}{}
	}
	var unknown []string
	for id := range cfg.only {
		if _, ok := known[id]; !ok {
			unknown = append(unknown, string(id))
		}
	}
	if len(unknown) == 0 {
		return nil
	}
	sort.Strings(unknown)
	return fmt.Errorf("%w: %s", ErrUnknownCheckID, strings.Join(unknown, ", "))
}

func (cfg runConfig) matches(c Check) bool {
	for _, p := range cfg.predicates {
		if !p(c) {
			return false
		}
	}
	return true
}

func (cfg runConfig) filter(checks []Check) []Check {
	if len(cfg.only) == 0 && len(cfg.exclude) == 0 && len(cfg.predicates) == 0 {
		return checks
	}

	byID := make(map[CheckID]Check, len(checks))
	for _, c := range checks {
		byID[c.ID] = c
	}

	selected := make(map[CheckID]struct{}, len(checks))
	for _, c := range checks {
		if _, ok := cfg.exclude[c.ID]; ok {
			continue
		}
		if len(cfg.only) > 0 {
			if _, ok := cfg.only[c.ID]; !ok {
				continue
			}
		}
		if !cfg.matches(c) {
			continue
		}
		selected[c.ID] = struct{}{}
	}

	// Pull in the transitive dependencies of every selected check, even
	// when they don't match only/predicates — otherwise levels fails
	// with ErrUnknownDependency. WithExclude still wins: an explicitly
	// excluded ID is never re-added.
	queue := make([]CheckID, 0, len(selected))
	for id := range selected {
		queue = append(queue, id)
	}
	for len(queue) > 0 {
		id := queue[len(queue)-1]
		queue = queue[:len(queue)-1]
		c, ok := byID[id]
		if !ok {
			continue
		}
		for _, dep := range c.DependsOn {
			if _, excluded := cfg.exclude[dep]; excluded {
				continue
			}
			if _, has := selected[dep]; has {
				continue
			}
			selected[dep] = struct{}{}
			queue = append(queue, dep)
		}
	}

	filtered := make([]Check, 0, len(selected))
	for _, c := range checks {
		if _, ok := selected[c.ID]; ok {
			filtered = append(filtered, c)
		}
	}
	return filtered
}
