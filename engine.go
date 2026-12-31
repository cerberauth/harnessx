package harnessx

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"runtime/debug"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cerberauth/harnessx/internal/reqcount"
	"github.com/cerberauth/harnessx/internal/semaphore"
)

type resultStore struct {
	mu      sync.RWMutex
	results map[CheckID]Result
	perRes  map[checkResourceKey]Result
	// aggregates holds, for each ScopePerResource check, a check-level Result
	// rolled up from its per-resource results. It is served by Get but kept out
	// of Observations so findings are not counted twice.
	aggregates map[CheckID]Result
	resources  []Resource
	resourceAt map[string]int // index in resources, by Resource.ID
	merge      ResourceMergeFunc
	// perIdentity holds the result of each identity run of a check with an
	// IdentityMode.
	perIdentity map[identityResultKey]Result
}

type checkResourceKey struct {
	checkID    CheckID
	resourceID string
}

func newResultStore(merge ResourceMergeFunc) *resultStore {
	if merge == nil {
		merge = KeepFirstResource
	}
	return &resultStore{
		results:    make(map[CheckID]Result),
		perRes:     make(map[checkResourceKey]Result),
		aggregates: make(map[CheckID]Result),
		resourceAt: make(map[string]int),
		merge:      merge,

		perIdentity: make(map[identityResultKey]Result),
	}
}

func (s *resultStore) setForIdentity(id CheckID, resourceID string, r Result) {
	s.mu.Lock()
	s.perIdentity[newIdentityResultKey(id, resourceID, r.Identities)] = r
	s.mu.Unlock()
}

func (s *resultStore) set(id CheckID, r Result) {
	s.mu.Lock()
	s.results[id] = r
	s.mu.Unlock()
}

func (s *resultStore) setForResource(id CheckID, resourceID string, r Result) {
	s.mu.Lock()
	s.perRes[checkResourceKey{id, resourceID}] = r
	s.mu.Unlock()
}

func (s *resultStore) setAggregate(id CheckID, r Result) {
	s.mu.Lock()
	s.aggregates[id] = r
	s.mu.Unlock()
}

// mergeResources adds resources to the store. A resource whose ID is already
// known is not added again, so a resource that two checks both emit is run
// against once; the engine's ResourceMergeFunc decides which version is kept.
func (s *resultStore) mergeResources(resources []Resource) {
	if len(resources) == 0 {
		return
	}
	s.mu.Lock()
	for _, res := range resources {
		if i, dup := s.resourceAt[res.ID]; dup {
			s.resources[i] = s.merge(s.resources[i], res)
			continue
		}
		s.resourceAt[res.ID] = len(s.resources)
		s.resources = append(s.resources, res)
	}
	s.mu.Unlock()
}

func (s *resultStore) snapshot() ResultStore {
	s.mu.RLock()
	defer s.mu.RUnlock()

	results := make(map[CheckID]Result, len(s.results))
	for k, v := range s.results {
		results[k] = v
	}
	perRes := make(map[checkResourceKey]Result, len(s.perRes))
	for k, v := range s.perRes {
		perRes[k] = v
	}
	aggregates := make(map[CheckID]Result, len(s.aggregates))
	for k, v := range s.aggregates {
		aggregates[k] = v
	}
	resources := make([]Resource, len(s.resources))
	copy(resources, s.resources)
	perIdentity := make(map[identityResultKey]Result, len(s.perIdentity))
	for k, v := range s.perIdentity {
		perIdentity[k] = v
	}

	return &storeSnapshot{results: results, perRes: perRes, aggregates: aggregates, resources: resources, perIdentity: perIdentity}
}

type storeSnapshot struct {
	results     map[CheckID]Result
	perRes      map[checkResourceKey]Result
	aggregates  map[CheckID]Result
	resources   []Resource
	perIdentity map[identityResultKey]Result
}

// GetForIdentity implements IdentityResultStore. A check run as one fixed
// identity, such as a baseline captured with CaptureBaselineCheckConfig.Identity,
// is found through its Result.Identities.
func (s *storeSnapshot) GetForIdentity(id CheckID, resourceID string, identities ...string) (Result, bool) {
	if r, ok := s.perIdentity[newIdentityResultKey(id, resourceID, identities)]; ok {
		return r, true
	}
	var (
		r  Result
		ok bool
	)
	if resourceID == "" {
		r, ok = s.results[id]
	} else {
		r, ok = s.perRes[checkResourceKey{id, resourceID}]
	}
	if ok && len(r.Identities) > 0 && sameIdentities(r.Identities, identities) {
		return r, true
	}
	return Result{}, false
}

func (s *storeSnapshot) Get(id CheckID) (Result, bool) {
	if r, ok := s.results[id]; ok {
		return r, true
	}
	r, ok := s.aggregates[id]
	return r, ok
}

func (s *storeSnapshot) GetForResource(id CheckID, resourceID string) (Result, bool) {
	r, ok := s.perRes[checkResourceKey{id, resourceID}]
	return r, ok
}

// Observations returns every observation, ordered by check ID and then resource
// ID so that the result is stable between calls.
func (s *storeSnapshot) Observations() []Observation {
	ids := make([]CheckID, 0, len(s.results))
	for id := range s.results {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	keys := sortedKeys(s.perRes)

	var out []Observation
	for _, id := range ids {
		out = append(out, s.results[id].Observations...)
	}
	for _, k := range keys {
		out = append(out, s.perRes[k].Observations...)
	}
	return out
}

func (s *storeSnapshot) Resources() []Resource {
	return s.resources
}

// sortedKeys returns the keys of perRes ordered by check ID, then resource ID.
func sortedKeys(perRes map[checkResourceKey]Result) []checkResourceKey {
	keys := make([]checkResourceKey, 0, len(perRes))
	for k := range perRes {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b checkResourceKey) int {
		return cmp.Or(
			strings.Compare(string(a.checkID), string(b.checkID)),
			strings.Compare(a.resourceID, b.resourceID),
		)
	})
	return keys
}

// Engine is safe for concurrent Run/RunScenario calls, including a
// RunScenario issued reentrantly from inside another check's
// Run/RunResource callback on the same engine: each call gets its own
// resultStore and semaphores, e.checks is only read (not written) outside
// Register, and e.cfg is immutable after New().
type Engine struct {
	cfg    engineConfig
	checks []Check
	mu     sync.RWMutex

	// initErr is the error from registering the WithChecks checks in New, which
	// has no way to return it; Run reports it instead of running a partial set.
	initErr error
}

// New returns an Engine configured by opts. By default it runs as many checks,
// and as many resources per check, concurrently as there are CPUs, with a 30
// second check timeout and no reporters.
//
// Checks passed with WithChecks are registered immediately. New cannot return
// a registration error such as a duplicate check ID, so Run returns it instead
// and runs nothing; use Register to see it right away.
func New(opts ...Option) *Engine {
	cfg := defaultConfig()
	for _, o := range opts {
		o(&cfg)
	}
	e := &Engine{cfg: cfg}
	if len(cfg.initialChecks) > 0 {
		e.initErr = e.Register(cfg.initialChecks...)
	}
	return e
}

// Register adds checks to the engine. It is all or nothing: if any check's ID
// is already registered or repeated in checks, it returns ErrDuplicateCheckID
// wrapped with the ID; if a check cannot run (an unknown Scope, or no run
// function for its Scope and Variants), it returns an error naming it. Either
// way none of them is registered. Unknown dependencies and cycles span several
// checks and are reported by Run. Register is safe to call concurrently with
// Run.
func (e *Engine) Register(checks ...Check) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	if err := validateChecks(slices.Concat(e.checks, checks)); err != nil {
		return err
	}
	e.checks = append(e.checks, checks...)
	return nil
}

// Checks returns the registered checks, in registration order.
func (e *Engine) Checks() []Check {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return slices.Clone(e.checks)
}

// Run executes the registered checks against target and returns a summary.
//
// Checks are grouped into levels by their DependsOn graph; the checks of a
// level run concurrently, bounded by WithMaxConcurrency, and a level starts
// once the previous one is done. opts narrow the registered checks for this
// call only; see WithOnly, WithExclude and the metadata filters.
//
// Run returns ErrNoChecks if no check is left to run; ErrDuplicateCheckID,
// ErrUnknownDependency or ErrCycleDetected (wrapped with the offending ID) for
// an invalid graph, including a duplicate among the WithChecks checks passed to
// New; ErrUnknownCheckID if WithOnly names an ID that matches no check; an error
// for a check with an invalid Scope or a missing run function; or the context's
// error if ctx is cancelled, in which case every check that did not get to run
// is recorded as skipped ("scan cancelled"). A failing or panicking check does
// not stop the scan: it is counted in ScanSummary.Failed and its error is on its
// Result. Reporter.OnScanComplete is called in every case.
func (e *Engine) Run(ctx context.Context, target Target, opts ...RunOption) (ScanSummary, error) {
	e.mu.RLock()
	checks := make([]Check, len(e.checks))
	copy(checks, e.checks)
	e.mu.RUnlock()

	cfg := newRunConfig(opts)
	preErr := e.initErr
	if preErr == nil {
		preErr = cfg.unknownOnly(checks)
	}
	return e.run(ctx, target, checks, cfg, cfg.reporters, preErr)
}

// RunScenario executes the checks in scenario against target using the
// engine's concurrency limits and default timeout. It does not consult or
// modify the engine's registered check list — scenario.Checks is fully
// self-contained.
//
// opts narrow scenario.Checks exactly as they narrow the registered checks in
// Run, including the transitive dependency closure: a kept check's
// dependencies still run unless excluded.
//
// If scenario.Reporters is non-empty it is used instead of the engine's
// configured reporters (see [WithReporters]), so a shared engine can give
// each caller its own reporters. [WithRunReporters] in opts takes precedence
// over both.
//
// Reporter.OnScanComplete is always called before returning, even if
// scenario.Checks is empty.
func (e *Engine) RunScenario(ctx context.Context, target Target, scenario Scenario, opts ...RunOption) (ScanSummary, error) {
	checks := make([]Check, len(scenario.Checks))
	copy(checks, scenario.Checks)
	cfg := newRunConfig(opts)
	reporters := scenario.Reporters
	if len(cfg.reporters) > 0 {
		reporters = cfg.reporters
	}
	return e.run(ctx, target, checks, cfg, reporters, cfg.unknownOnly(checks))
}

// scan is the state of one Run or RunScenario call.
type scan struct {
	cfg       engineConfig
	target    Target
	reporters []Reporter
	store     *resultStore
	levelSem  *semaphore.Semaphore

	// order is the dependency level of each check, used to sort the summary.
	order map[CheckID]int
	// internal holds the checks hidden from reporters and the summary.
	internal map[CheckID]bool

	checks        map[CheckID]Check
	mode          ShortCircuitMode
	budget        int
	used          atomic.Int64
	implied       map[FindingID][]FindingID
	intrusive     map[CheckID]bool
	hasDependents map[CheckID]bool
	// idx and overBudget are set before a level starts and only read while it runs.
	idx        coverageIndex
	overBudget map[CheckID]bool

	mu      sync.Mutex // guards summary
	summary ScanSummary
}

// validateChecks rejects duplicate IDs and checks that cannot run.
func validateChecks(checks []Check) error {
	seen := make(map[CheckID]int, len(checks))
	for i, c := range checks {
		if prev, dup := seen[c.ID]; dup {
			return fmt.Errorf("%w: %q is used by %s and %s", ErrDuplicateCheckID, c.ID, describeCheck(checks[prev], prev), describeCheck(c, i))
		}
		seen[c.ID] = i
		if err := c.validate(); err != nil {
			return err
		}
	}
	return nil
}

func describeCheck(c Check, i int) string {
	if c.Name != "" {
		return fmt.Sprintf("%q", c.Name)
	}
	return fmt.Sprintf("check #%d", i+1)
}

func (e *Engine) run(ctx context.Context, target Target, all []Check, rc runConfig, callReporters []Reporter, preErr error) (ScanSummary, error) {
	start := time.Now()
	checks := rc.filter(all)
	mode := cmp.Or(rc.shortCircuit, ShortCircuitOff)

	s := &scan{
		cfg:       e.cfg,
		target:    target,
		reporters: e.cfg.reporters,
		store:     newResultStore(e.cfg.resourceMerge),
		levelSem:  semaphore.New(e.cfg.maxConcurrency),
		summary:   ScanSummary{Target: target, ShortCircuit: mode, Budget: max(rc.budget, 0)},
		mode:      mode,
		budget:    rc.budget,
	}
	if len(callReporters) > 0 {
		s.reporters = callReporters
	}

	finalize := func(err error) (ScanSummary, error) {
		s.sortSummary()
		s.summarizeFindings(all, checks)
		s.summary.Duration = time.Since(start)
		s.summary.Err = err
		for _, r := range s.reporters {
			r.OnScanComplete(s.summary)
		}
		return s.summary, err
	}

	if preErr == nil {
		preErr = validateIdentities(target.Identities)
	}
	if preErr != nil {
		return finalize(preErr)
	}
	if len(checks) == 0 {
		return finalize(ErrNoChecks)
	}
	if err := validateChecks(checks); err != nil {
		return finalize(err)
	}
	if err := validateFindings(checks); err != nil {
		return finalize(err)
	}
	dagLevels, err := levels(checks)
	if err != nil {
		return finalize(err)
	}
	s.implied = implications(checks)
	s.checks = make(map[CheckID]Check, len(checks))
	s.intrusive = map[CheckID]bool{}
	s.hasDependents = map[CheckID]bool{}
	for _, c := range checks {
		s.checks[c.ID] = c
		if c.Intrusive {
			s.intrusive[c.ID] = true
		}
		for _, dep := range c.DependsOn {
			s.hasDependents[dep] = true
		}
	}
	var ordered [][]Check
	for _, level := range dagLevels {
		ordered = append(ordered, splitLevel(level, s.implied, mode != ShortCircuitOff)...)
	}

	s.order = make(map[CheckID]int, len(checks))
	s.internal = make(map[CheckID]bool)
	for i, level := range ordered {
		for _, c := range level {
			s.order[c.ID] = i
			if c.Internal {
				s.internal[c.ID] = true
			}
		}
	}

	s.summary.TotalChecks = len(checks) - len(s.internal)
	for _, r := range s.reporters {
		r.OnScanStart(target, s.summary.TotalChecks)
	}

	for i, level := range ordered {
		if ctx.Err() != nil {
			// Record every check that did not get to run, so the counts add up.
			for _, rest := range ordered[i:] {
				for _, chk := range rest {
					s.recordCancelled(chk)
				}
			}
			return finalize(ctx.Err())
		}
		s.runLevel(ctx, level)
	}

	if ctx.Err() != nil {
		return finalize(ctx.Err())
	}
	return finalize(nil)
}

// runLevel runs the checks of one dependency level concurrently, bounded by
// WithMaxConcurrency, against a snapshot of the results of the earlier levels.
//
// Checks acquire their slot in level order (cheaper first, see splitLevel).
func (s *scan) runLevel(ctx context.Context, level []Check) {
	snapshot := s.store.snapshot()
	s.idx = newCoverageIndex(snapshot.Observations(), s.implied, s.intrusive)
	s.overBudget = s.budgetExclusions(level, snapshot)

	var wg sync.WaitGroup
	for i, chk := range level {
		if !s.levelSem.Acquire(ctx.Done()) {
			for _, rest := range level[i:] {
				s.recordCancelled(rest)
			}
			break
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer s.levelSem.Release()
			s.runCheck(ctx, chk, snapshot)
		}()
	}
	wg.Wait()
}

func (s *scan) runCheck(ctx context.Context, chk Check, snapshot ResultStore) {
	reason := identitySkipReason(chk, s.target)
	if reason == "" {
		reason = chk.skipReason(ctx, s.target, snapshot)
	}
	if reason == "" && s.overBudget[chk.ID] {
		reason = SkipReasonOverBudget
	}
	if reason != "" {
		skipped := Result{CheckID: chk.ID, Skipped: true, SkipReason: reason}
		s.store.set(chk.ID, skipped)
		s.record(skipped)
		return
	}

	if chk.Scope == ScopeGlobal {
		s.runGlobal(ctx, chk, snapshot)
		return
	}
	s.runPerResource(ctx, chk, snapshot)
}

func (s *scan) runGlobal(ctx context.Context, chk Check, snapshot ResultStore) {
	s.reportStart(chk, nil)
	var result Result
	if chk.IdentityMode != IdentitiesNone {
		sem := semaphore.New(s.resourceConcurrency(chk))
		result = s.executeIdentities(ctx, chk, nil, snapshot, sem)
	} else {
		result = s.execute(ctx, chk, nil, snapshot, nil)
	}
	s.store.set(chk.ID, result)
	s.store.mergeResources(result.Resources)
	s.record(result)
}

func (s *scan) runPerResource(ctx context.Context, chk Check, snapshot ResultStore) {
	resources := snapshot.Resources()
	if len(resources) == 0 {
		reason := "no resources discovered"
		if len(chk.DependsOn) == 0 {
			reason += ": a ScopePerResource check needs DependsOn on the check that discovers its resources"
		}
		skipped := Result{CheckID: chk.ID, Skipped: true, SkipReason: reason}
		s.store.set(chk.ID, skipped)
		s.record(skipped)
		return
	}

	for _, r := range s.reporters {
		if pr, ok := r.(ResourcePlanReporter); ok && !chk.Internal {
			pr.OnResourcesDiscovered(chk, len(resources))
		}
	}

	resSem := semaphore.New(s.resourceConcurrency(chk))

	fanStart := time.Now()
	results := make([]Result, len(resources))
	ran := make([]bool, len(resources))

	var wg sync.WaitGroup
	for i, res := range resources {
		wg.Add(1)
		if chk.IdentityMode != IdentitiesNone {
			go func() {
				defer wg.Done()
				var result Result
				if reason := chk.Skip.EvalResource(ctx, s.target, res, snapshot); reason != "" {
					result = Result{CheckID: chk.ID, ResourceID: res.ID, Skipped: true, SkipReason: reason}
				} else {
					s.reportStart(chk, &res)
					result = s.executeIdentities(ctx, chk, &res, snapshot, resSem)
					s.store.mergeResources(result.Resources)
				}
				s.store.setForResource(chk.ID, res.ID, result)
				results[i], ran[i] = result, true
				s.record(result)
			}()
			continue
		}
		go func() {
			defer wg.Done()
			if !resSem.Acquire(ctx.Done()) {
				result := Result{CheckID: chk.ID, ResourceID: res.ID, Skipped: true, SkipReason: reasonCancelled}
				s.store.setForResource(chk.ID, res.ID, result)
				results[i], ran[i] = result, true
				s.record(result)
				return
			}
			defer resSem.Release()

			var result Result
			if reason := chk.Skip.EvalResource(ctx, s.target, res, snapshot); reason != "" {
				result = Result{CheckID: chk.ID, ResourceID: res.ID, Skipped: true, SkipReason: reason}
			} else {
				s.reportStart(chk, &res)
				result = s.execute(ctx, chk, &res, snapshot, nil)
				s.store.mergeResources(result.Resources)
			}
			s.store.setForResource(chk.ID, res.ID, result)
			results[i], ran[i] = result, true
			s.record(result)
		}()
	}
	wg.Wait()
	s.store.setAggregate(chk.ID, aggregateResources(chk.ID, results, ran, time.Since(fanStart)))
}

const reasonCancelled = "scan cancelled"

func (s *scan) resourceConcurrency(chk Check) int {
	if chk.Concurrency > 0 {
		return chk.Concurrency
	}
	return s.cfg.maxResourceConcurrency
}

// executeIdentities runs chk once per identity, or ordered identity pair, of
// the target, for res or for the whole target when res is nil. Every run holds
// a slot of sem, so the runs of all resources share one limit. Each run is
// stored for GetForIdentity and recorded as an Attempt, in identity order.
func (s *scan) executeIdentities(ctx context.Context, chk Check, res *Resource, snapshot ResultStore, sem *semaphore.Semaphore) Result {
	resourceID := ""
	if res != nil {
		resourceID = res.ID
	}
	start := time.Now()
	runs := identityRuns(chk.IdentityMode, s.target.Identities)
	attempts := make([]Attempt, len(runs))
	covered := make([]CheckID, len(runs))
	outcomes := make([]ShortCircuitOutcome, len(runs))

	var wg sync.WaitGroup
	for i, run := range runs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var r Result
			if !sem.Acquire(ctx.Done()) {
				r = Result{CheckID: chk.ID, ResourceID: resourceID, Err: ctx.Err()}
			} else {
				r = s.execute(run.bind(ctx), chk, res, snapshot, run.names)
				sem.Release()
			}
			r.Identities = run.names
			r.Observations = fillIdentities(r.Observations, run.names)
			s.store.setForIdentity(chk.ID, resourceID, r)
			covered[i], outcomes[i] = r.CoveredBy, r.ShortCircuit
			attempts[i] = Attempt{
				Identities:   run.names,
				Observations: r.Observations,
				Resources:    r.Resources,
				Skipped:      r.Skipped,
				SkipReason:   r.SkipReason,
				Duration:     r.Duration,
				Data:         r.Data,
				Err:          r.Err,
				Requests:     r.Requests,
			}
		}()
	}
	wg.Wait()

	result := aggregateAttempts(attempts)
	result.CheckID, result.ResourceID, result.Duration = chk.ID, resourceID, time.Since(start)
	result.CoveredBy, result.ShortCircuit = mergeShortCircuit(covered, outcomes)
	if len(attempts) > 0 && result.Skipped {
		result.SkipReason = cmp.Or(attempts[0].SkipReason, "all identities skipped")
	}
	return result
}

// fillIdentities returns a copy of obs with each empty Identities set to names.
func fillIdentities(obs []Observation, names []string) []Observation {
	if len(obs) == 0 {
		return obs
	}
	out := slices.Clone(obs)
	for i := range out {
		if len(out[i].Identities) == 0 {
			out[i].Identities = names
		}
	}
	return out
}

// recordCancelled records chk as skipped because the scan was cancelled before
// it could run, so that Executed + Skipped + Failed still accounts for it.
func (s *scan) recordCancelled(chk Check) {
	skipped := Result{CheckID: chk.ID, Skipped: true, SkipReason: reasonCancelled}
	s.store.set(chk.ID, skipped)
	s.record(skipped)
}

// sortSummary puts Results and Observations in a stable order — dependency
// level, then check ID, then resource ID — instead of completion order.
func (s *scan) sortSummary() {
	s.mu.Lock()
	defer s.mu.Unlock()

	sort.SliceStable(s.summary.Results, func(i, j int) bool {
		a, b := s.summary.Results[i], s.summary.Results[j]
		if la, lb := s.order[a.CheckID], s.order[b.CheckID]; la != lb {
			return la < lb
		}
		if a.CheckID != b.CheckID {
			return a.CheckID < b.CheckID
		}
		return a.ResourceID < b.ResourceID
	})

	s.summary.Observations = nil
	for _, r := range s.summary.Results {
		s.summary.Observations = append(s.summary.Observations, r.Observations...)
	}
}

// execute runs chk once, for res or, when res is nil, for the whole target. It
// applies the check's timeout (or the engine default), recovers panics, and
// fills in the CheckID and ResourceID of the result and of its observations.
func (s *scan) execute(ctx context.Context, chk Check, res *Resource, snapshot ResultStore, identities []string) Result {
	resourceID := ""
	if res != nil {
		resourceID = res.ID
	}
	by, outcome := s.shortCircuit(chk, resourceID, identities)
	if outcome == ShortCircuitSkipped {
		return Result{CheckID: chk.ID, ResourceID: resourceID, Skipped: true, SkipReason: "covered by " + string(by), CoveredBy: by, ShortCircuit: outcome}
	}

	timeout := chk.Timeout
	if timeout == 0 {
		timeout = s.cfg.defaultTimeout
	}
	cctx, counter := reqcount.With(ctx)
	result := runSafe(cctx, chk.ID, timeout, chk.invoke(s.target, snapshot, res))
	result.Requests = counter.Load()
	s.used.Add(int64(result.Requests))
	result.CheckID = chk.ID
	result.ResourceID = resourceID
	var errs []error
	var err error
	result.Observations = fillObservations(result.Observations, result.CheckID, result.ResourceID, "")
	if result.Observations, err = checkFindings(chk, result.Observations); err != nil {
		errs = append(errs, err)
	}
	if result.Observations, err = fillConfidence(chk, result.Observations); err != nil && len(result.Attempts) == 0 {
		errs = append(errs, err)
	}
	for i := range result.Attempts {
		result.Attempts[i].Observations = fillObservations(result.Attempts[i].Observations, result.CheckID, result.ResourceID, "")
		if result.Attempts[i].Observations, err = checkFindings(chk, result.Attempts[i].Observations); err != nil {
			errs = append(errs, err)
		}
		if result.Attempts[i].Observations, err = fillConfidence(chk, result.Attempts[i].Observations); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 {
		result.Err = errors.Join(append([]error{result.Err}, errs...)...)
	}
	if outcome == ShortCircuitWouldSkip {
		result.CoveredBy, result.ShortCircuit = by, s.shadowOutcome(result.Observations, identities)
	}
	return result
}

// fillObservations returns a copy of obs in which each empty CheckID,
// ResourceID and Variant is set to the given one. It copies so that a slice a
// check returns more than once, such as a package-level value, is never written
// to, possibly from several goroutines.
func fillObservations(obs []Observation, id CheckID, resourceID, variant string) []Observation {
	if len(obs) == 0 {
		return obs
	}
	out := slices.Clone(obs)
	for i := range out {
		o := &out[i]
		o.CheckID = cmp.Or(o.CheckID, id)
		o.ResourceID = cmp.Or(o.ResourceID, resourceID)
		o.Variant = cmp.Or(o.Variant, variant)
	}
	return out
}

// fillConfidence returns a copy of obs in which each observation that is not
// informational and has no confidence gets the check's. An invalid one is
// replaced by it too, and reported in the error, so the finding is kept.
func fillConfidence(chk Check, obs []Observation) ([]Observation, error) {
	if len(obs) == 0 {
		return obs, nil
	}
	var errs []error
	out := slices.Clone(obs)
	for i := range out {
		o := &out[i]
		if err := o.Confidence.Validate(); err != nil {
			errs = append(errs, fmt.Errorf("harnessx: check %q: %q: %w", chk.ID, o.Title, err))
			o.Confidence = ""
		}
		if !o.Informational {
			o.Confidence = cmp.Or(o.Confidence, chk.Confidence)
		}
	}
	return out, errors.Join(errs...)
}

func (s *scan) reportStart(chk Check, res *Resource) {
	if chk.Internal {
		return
	}
	for _, r := range s.reporters {
		r.OnCheckStart(chk, s.target, res)
	}
}

// record reports a finished result to the reporters and adds it to the
// summary, unless it belongs to an internal check.
func (s *scan) record(result Result) {
	if s.internal[result.CheckID] {
		return
	}
	result.Findings = findingResults(s.checks[result.CheckID], result)
	for _, r := range s.reporters {
		r.OnCheckComplete(result)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	switch result.Status() {
	case StatusError:
		s.summary.Failed++
	case StatusSkipped:
		s.summary.Skipped++
	default:
		s.summary.Executed++
	}
	// Observations are collected from the sorted Results by sortSummary.
	s.summary.Results = append(s.summary.Results, result)
}

// aggregateResources rolls the per-resource results of one check up into the
// check-level Result served by ResultStore.Get. ran marks the resources that
// actually produced a result (none are missing unless the scan was cancelled).
//
// The aggregate holds every resource's observations, the first error in
// resource order, and is Skipped only when every resource was skipped. It is
// kept out of the scan summary, which counts the per-resource results.
func aggregateResources(id CheckID, results []Result, ran []bool, duration time.Duration) Result {
	agg := Result{CheckID: id, Duration: duration}
	completed, skipped := 0, 0
	for i, r := range results {
		if !ran[i] {
			continue
		}
		completed++
		agg.Requests += r.Requests
		agg.Observations = append(agg.Observations, r.Observations...)
		switch {
		case r.Err != nil:
			if agg.Err == nil {
				agg.Err = r.Err
			}
		case r.Skipped:
			skipped++
		}
	}
	if completed > 0 && skipped == completed {
		agg.Skipped = true
		agg.SkipReason = "all resources skipped"
	}
	return agg
}

// tagScanErrors sets CheckID on any recovered-panic ScanError in result that
// does not have one yet. RunVariants records variant panics without knowing the
// check they belong to.
func tagScanErrors(id CheckID, result *Result) {
	tag := func(err error) {
		var se *ScanError
		if errors.As(err, &se) && se.CheckID == "" {
			se.CheckID = id
		}
	}
	tag(result.Err)
	for i := range result.Attempts {
		tag(result.Attempts[i].Err)
	}
}

func runSafe(ctx context.Context, id CheckID, timeout time.Duration, fn func(context.Context) (Result, error)) (result Result) {
	checkCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := time.Now()
	defer func() {
		result.Duration = time.Since(start)
		if r := recover(); r != nil {
			result.Err = &ScanError{CheckID: id, Cause: fmt.Errorf("panic: %v", r), Stack: debug.Stack()}
		}
	}()

	var err error
	result, err = fn(checkCtx)
	if err != nil && result.Err == nil {
		result.Err = err
	}
	tagScanErrors(id, &result)
	return result
}
