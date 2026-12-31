package harnessx

import (
	"context"
	"fmt"
	"slices"
	"time"
)

// SkipDecision decides at run time whether a check (or one of its resources)
// is skipped. The zero value never skips. Build one with SkipAlways, SkipWhen
// or SkipResourceWhen.
type SkipDecision struct {
	fn         func(ctx context.Context, target Target, store ResultStore) string
	resourceFn func(ctx context.Context, target Target, resource Resource, store ResultStore) string
}

// SkipAlways returns a SkipDecision that always skips the check with reason.
func SkipAlways(reason string) SkipDecision {
	return SkipDecision{fn: func(_ context.Context, _ Target, _ ResultStore) string {
		return reason
	}}
}

// SkipWhen builds a skip decision evaluated once per check, before it runs.
// fn returns a non-empty reason to skip the check, or "" to run it. It sees the
// results of the checks in earlier dependency levels.
func SkipWhen(fn func(ctx context.Context, target Target, store ResultStore) string) SkipDecision {
	return SkipDecision{fn: fn}
}

// SkipResourceWhen builds a skip decision evaluated once per resource for a
// ScopePerResource check, instead of once for the whole check. Use this when
// the decision depends on the resource itself (e.g. its security scheme)
// rather than on the target or environment.
func SkipResourceWhen(fn func(ctx context.Context, target Target, resource Resource, store ResultStore) string) SkipDecision {
	return SkipDecision{resourceFn: fn}
}

// Eval runs the skip decision and returns a non-empty skip reason if the
// check should be skipped, or "" if it should run.
func (s SkipDecision) Eval(ctx context.Context, target Target, store ResultStore) string {
	if s.fn == nil {
		return ""
	}
	return s.fn(ctx, target, store)
}

// EvalResource runs the per-resource skip decision, falling back to Eval
// (the check-wide decision) when no resource-specific decision was set.
func (s SkipDecision) EvalResource(ctx context.Context, target Target, resource Resource, store ResultStore) string {
	if s.resourceFn != nil {
		return s.resourceFn(ctx, target, resource, store)
	}
	return s.Eval(ctx, target, store)
}

// CheckID uniquely identifies a check within an Engine or Scenario.
type CheckID string

// CheckScope selects how often a check runs: once for the whole target
// (ScopeGlobal) or once per discovered resource (ScopePerResource).
// The zero value is ScopeGlobal.
type CheckScope int

const (
	// ScopeGlobal checks run once, through Check.Run (or Check.RunVariant).
	// They may discover resources via Result.Resources.
	ScopeGlobal CheckScope = iota
	// ScopePerResource checks run once for every resource known when their
	// dependency level starts, through Check.RunResource (or
	// Check.RunResourceVariant). Resources come from earlier levels, so a
	// per-resource check needs a DependsOn on the check that discovers them;
	// with no resources available the check is skipped.
	ScopePerResource
)

// Observation is an issue or noteworthy outcome reported by a check. A check
// need not set CheckID, ResourceID or Variant: the engine fills each one left
// empty with the check, the resource (for a ScopePerResource check) and the
// variant (for a check with Variants) that produced the observation.
//
// Identities is filled the same way with the identity, or ordered identity
// pair, of a check with an IdentityMode.
//
// FindingID names the finding type observed. It must be one the check declares
// in Check.Findings; the engine fills an empty one when the check declares a
// single finding, and rejects the observation otherwise. An Informational
// observation is a note, not a finding: it needs no FindingID and never
// counts a finding as found.
//
// The engine fills an empty Confidence with Check.Confidence, except on an
// Informational observation. Set it to say this observation is more or less
// certain than usual for the check.
type Observation struct {
	CheckID     CheckID
	FindingID   FindingID
	ResourceID  string
	Variant     string
	Identities  []string
	Title       string
	Description string
	Evidence    string
	Metadata    map[string]string
	Confidence  Confidence
	// Exchange is the decisive request and response, and Baseline the one it
	// was compared to when the observation comes from a comparison. Both are
	// optional. The reporters of this module do not write them.
	Exchange *Exchange
	Baseline *Exchange

	Informational bool
}

// Result is the outcome of one check execution (one resource, for a
// ScopePerResource check). The engine sets CheckID, ResourceID and Duration on
// the results it records, so a check function does not need to.
//
// A non-nil Err marks the check as failed; Observations report findings and do
// not by themselves fail it. Data carries a check's output to later checks,
// which read it with GetData or DataAs.
type Result struct {
	CheckID      CheckID
	ResourceID   string
	Observations []Observation
	Resources    []Resource
	Skipped      bool
	SkipReason   string
	Duration     time.Duration
	Metadata     map[string]string
	Data         any
	Err          error
	Attempts     []Attempt
	// Identities is the identity, or ordered identity pair, the result was
	// produced as; empty for a check without an IdentityMode.
	Identities []string

	// Findings is the outcome of each finding type the check declares.
	Findings []FindingResult
	// Requests is how many requests the run made (see AddRequests).
	Requests int
	// CoveredBy is the check whose observations covered this one, when it
	// was skipped by short-circuit or by the intrusive rule.
	CoveredBy CheckID
	// ShortCircuit records the short-circuit decision taken on this result.
	ShortCircuit ShortCircuitOutcome
}

// ResultStatus classifies a Result; see Result.Status.
type ResultStatus string

const (
	// StatusPassed: the check ran, returned no error and made no observations.
	StatusPassed ResultStatus = "passed"
	// StatusFailed: the check ran without error but made observations that
	// are not all informational.
	StatusFailed ResultStatus = "failed"
	// StatusSkipped: the check, or the resource, was skipped.
	StatusSkipped ResultStatus = "skipped"
	// StatusError: the check returned an error or panicked.
	StatusError ResultStatus = "error"
)

// Status classifies r. An error wins over everything else, so a failed check is
// never reported as skipped or passed; then skipped; then observations.
func (r Result) Status() ResultStatus {
	switch {
	case r.Err != nil:
		return StatusError
	case r.Skipped:
		return StatusSkipped
	case slices.ContainsFunc(r.Observations, func(o Observation) bool { return !o.Informational }):
		return StatusFailed
	default:
		return StatusPassed
	}
}

// Attempt is the outcome of one variant of a check with Variants, recorded in
// Result.Attempts in the order of Check.Variants, or of one identity or
// identity pair of a check with an IdentityMode, recorded in the order of
// Target.Identities.
type Attempt struct {
	Variant      string
	Identities   []string
	Observations []Observation
	Resources    []Resource
	Skipped      bool
	SkipReason   string
	Duration     time.Duration
	Data         any
	Err          error
	Requests     int
}

// ResultStore is a read-only view of the results recorded so far. A check's
// Skip decision, Conditions and run function receive a snapshot taken when
// their dependency level started, so they see the results of earlier levels
// only — never those of checks in the same level.
//
// A ScopePerResource check is recorded once per resource, readable with
// GetForResource. Get returns a rolled-up check-level Result for it, available
// once every resource has run: its Observations are all the resources'
// observations, its Err is the first resource error, and it is Skipped only if
// every resource was skipped. Data and Resources are not aggregated; read them
// per resource.
type ResultStore interface {
	// Get returns the result recorded for a check, and whether one exists. For
	// a ScopePerResource check it is the aggregate described above.
	Get(id CheckID) (Result, bool)
	// GetForResource returns the result of a ScopePerResource check for one
	// resource, and whether one exists.
	GetForResource(id CheckID, resourceID string) (Result, bool)
	// Observations returns every observation recorded so far. Each is
	// returned once, whether it comes from a global or a per-resource result.
	Observations() []Observation
	// Resources returns every resource discovered so far.
	Resources() []Resource
}

// CheckFunc is the run function of a ScopeGlobal check.
type CheckFunc func(ctx context.Context, target Target, store ResultStore) (Result, error)

// ResourceCheckFunc is the run function of a ScopePerResource check; it is
// called once per resource.
type ResourceCheckFunc func(ctx context.Context, target Target, resource Resource, store ResultStore) (Result, error)

// VariantCheckFunc is the run function of a ScopeGlobal check with Variants; it
// is called once per variant.
type VariantCheckFunc func(ctx context.Context, target Target, variant string, store ResultStore) (Result, error)

// VariantResourceCheckFunc is the run function of a ScopePerResource check with
// Variants; it is called once per resource and variant.
type VariantResourceCheckFunc func(ctx context.Context, target Target, resource Resource, variant string, store ResultStore) (Result, error)

// Condition reports whether a check should run, given the results of earlier
// dependency levels. See IfCheckPassed, IfCheckObserved, IfCheckSkipped, All,
// Any and Not.
type Condition func(store ResultStore) bool

// VariantMode selects how the variants of a check are scheduled.
type VariantMode int

const (
	// VariantsSequential runs the variants one at a time, in order (the default).
	VariantsSequential VariantMode = iota
	// VariantsParallel runs the variants concurrently, at most
	// Check.VariantConcurrency at a time when it is positive.
	VariantsParallel
)

// Check is a unit of work in the dependency graph. Set Scope and the matching
// run function: Run for ScopeGlobal, RunResource for ScopePerResource — or,
// when Variants is non-empty, RunVariant / RunResourceVariant instead.
//
// Timeout bounds each invocation of the run function (each resource, for a
// per-resource check) and, for a check with Variants, the whole variant set;
// set VariantTimeout to bound each variant too. It defaults to the engine's
// default timeout (see WithDefaultTimeout). Concurrency overrides the engine's
// per-resource concurrency for this check.
//
// A check holds a slot of the engine's level-wide concurrency limit
// (WithMaxConcurrency) for as long as it runs, including while a per-resource
// check fans out over its resources, so up to WithMaxConcurrency ×
// WithMaxResourceConcurrency resource invocations can be in flight at once.
type Check struct {
	ID          CheckID
	Name        string
	Description string
	Tags        []string
	DependsOn   []CheckID
	Conditions  []Condition

	// Findings are the finding types the check can report; a check without
	// any is reconnaissance. Run-time selection (WithMinCVSSScore, WithCWEID,
	// ...) and coverage work on them.
	Findings []Finding
	// Confidence is the default confidence of the check's observations, see
	// Observation.Confidence. It belongs to the check, not to the finding:
	// several checks can report the same finding with different certainty.
	Confidence Confidence
	// Cost is the approximate cost of one run, see Cost.
	Cost Cost
	// Intrusive marks a check whose probes change state on the target (cache
	// poisoning, races). It runs after the non-intrusive checks it overlaps
	// and is skipped when one of them already observed all its findings.
	Intrusive bool

	Skip SkipDecision

	Scope       CheckScope
	Run         CheckFunc
	RunResource ResourceCheckFunc

	Variants           []string
	VariantMode        VariantMode
	RunVariant         VariantCheckFunc
	RunResourceVariant VariantResourceCheckFunc

	// VariantTimeout, when positive, bounds each variant on its own; Timeout
	// still bounds the variant set as a whole. VariantConcurrency, when
	// positive, caps how many variants run at once in VariantsParallel mode.
	VariantTimeout     time.Duration
	VariantConcurrency int

	Timeout     time.Duration
	Concurrency int

	// Internal marks a plumbing check (fetch, baseline, context): it runs and
	// its result is readable by dependent checks, but reporters and the
	// ScanSummary never see it.
	Internal bool

	// IdentityMode fans the check out over Target.Identities: once per
	// identity, or once per ordered pair of distinct identities. Each run is
	// recorded as an Attempt, and its result is readable with GetForIdentity.
	// The runs of a ScopePerResource check share its per-resource concurrency.
	IdentityMode IdentityMode
	// RequiresIdentities is how many identities the check needs; with fewer
	// configured it is skipped. IdentityPairs needs at least 2 and
	// IdentitiesEach at least 1 whatever its value.
	RequiresIdentities int
}

// skipReason returns why c should not run against store, or "" if it should:
// its Skip decision first, then its Conditions.
func (c Check) skipReason(ctx context.Context, target Target, store ResultStore) string {
	if reason := c.Skip.Eval(ctx, target, store); reason != "" {
		return reason
	}
	for _, cond := range c.Conditions {
		if !cond(store) {
			return "condition not met"
		}
	}
	return ""
}

// validate reports a configuration error in c that would stop it from running:
// an unknown Scope, a per-resource skip decision on a global check, or a
// missing run function for its Scope and Variants.
func (c Check) validate() error {
	if c.Scope != ScopeGlobal && c.Scope != ScopePerResource {
		return fmt.Errorf("harnessx: check %q has invalid Scope %d", c.ID, c.Scope)
	}
	if c.IdentityMode < IdentitiesNone || c.IdentityMode > IdentityPairs {
		return fmt.Errorf("harnessx: check %q has invalid IdentityMode %d", c.ID, c.IdentityMode)
	}
	if c.IdentityMode != IdentitiesNone && len(c.Variants) > 0 {
		return fmt.Errorf("harnessx: check %q sets both Variants and an IdentityMode", c.ID)
	}
	if err := c.Confidence.Validate(); err != nil {
		return fmt.Errorf("harnessx: check %q: %w", c.ID, err)
	}
	switch c.Cost.Weight {
	case "", WeightLight, WeightMedium, WeightHeavy:
	default:
		return fmt.Errorf("harnessx: check %q has invalid cost weight %q", c.ID, c.Cost.Weight)
	}
	if c.Cost.Requests < 0 {
		return fmt.Errorf("harnessx: check %q has a negative cost", c.ID)
	}
	seenFinding := map[FindingID]bool{}
	for _, f := range c.Findings {
		if f.ID == "" {
			return fmt.Errorf("harnessx: check %q declares a finding without ID", c.ID)
		}
		if seenFinding[f.ID] {
			return fmt.Errorf("harnessx: check %q declares finding %q twice", c.ID, f.ID)
		}
		seenFinding[f.ID] = true
	}
	if c.Scope == ScopeGlobal && c.Skip.resourceFn != nil {
		return fmt.Errorf("harnessx: check %q has ScopeGlobal but a per-resource Skip decision (SkipResourceWhen); use SkipWhen", c.ID)
	}

	var run, field string
	switch {
	case c.Scope == ScopeGlobal && len(c.Variants) > 0:
		run, field = "RunVariant", "ScopeGlobal with Variants"
		if c.RunVariant != nil {
			return nil
		}
	case c.Scope == ScopeGlobal:
		run, field = "Run", "ScopeGlobal"
		if c.Run != nil {
			return nil
		}
	case len(c.Variants) > 0:
		run, field = "RunResourceVariant", "ScopePerResource with Variants"
		if c.RunResourceVariant != nil {
			return nil
		}
	default:
		run, field = "RunResource", "ScopePerResource"
		if c.RunResource != nil {
			return nil
		}
	}
	if len(c.Variants) == 0 && (c.RunVariant != nil || c.RunResourceVariant != nil) {
		return fmt.Errorf("harnessx: check %q has %s but no %s set; RunVariant and RunResourceVariant are only used when Variants is non-empty", c.ID, field, run)
	}
	return fmt.Errorf("harnessx: check %q has %s but no %s set", c.ID, field, run)
}

func (c Check) variantLimits() variantLimits {
	return variantLimits{concurrency: c.VariantConcurrency, timeout: c.VariantTimeout}
}

// Invoke runs c once outside the engine: for resource, or for the whole target
// when resource is nil. A check with Variants fans out over them with its own
// VariantMode, VariantConcurrency and VariantTimeout and returns the merged
// Result, exactly as the engine does. Timeout and panic recovery are left to
// the caller.
func (c Check) Invoke(ctx context.Context, target Target, resource *Resource, store ResultStore) (Result, error) {
	if err := c.validate(); err != nil {
		return Result{}, err
	}
	if resource == nil && c.Scope == ScopePerResource {
		return Result{}, fmt.Errorf("harnessx: check %q has ScopePerResource but no resource was given", c.ID)
	}
	if resource != nil && c.Scope == ScopeGlobal {
		resource = nil
	}
	return c.invoke(target, store, resource)(ctx)
}

// invoke returns the function that executes c once: for res, or for the whole
// target when res is nil. It picks between the plain and the variant run
// functions, so callers need not branch on Variants.
func (c Check) invoke(target Target, store ResultStore, res *Resource) func(context.Context) (Result, error) {
	switch {
	case res == nil && len(c.Variants) == 0:
		return func(ctx context.Context) (Result, error) { return c.Run(ctx, target, store) }
	case res == nil:
		return func(ctx context.Context) (Result, error) {
			return runVariants(ctx, c.Variants, c.VariantMode, c.variantLimits(), func(vctx context.Context, variant string) (Result, error) {
				return c.RunVariant(vctx, target, variant, store)
			}), nil
		}
	case len(c.Variants) == 0:
		return func(ctx context.Context) (Result, error) { return c.RunResource(ctx, target, *res, store) }
	default:
		return func(ctx context.Context) (Result, error) {
			return runVariants(ctx, c.Variants, c.VariantMode, c.variantLimits(), func(vctx context.Context, variant string) (Result, error) {
				return c.RunResourceVariant(vctx, target, *res, variant, store)
			}), nil
		}
	}
}
