package harnessx

import (
	"context"
	"slices"
	"sort"
	"strings"

	"github.com/cerberauth/harnessx/internal/reqcount"
)

// FindingID identifies a finding type: a weakness a check can report.
type FindingID string

// Finding is a finding type with its classification. Checks declare the
// findings they can report in Check.Findings, and each Observation names one.
// Implies lists the findings this one makes redundant: once it is observed,
// a check that could only report implied findings is covered.
type Finding struct {
	ID          FindingID
	Name        string
	Description string
	Link        string
	CVSSVector  string
	CVSSScore   float64
	CWEID       string
	CAPECID     string
	OWASP       string
	Tags        []string
	Implies     []FindingID
}

func (f Finding) equal(o Finding) bool {
	return f.ID == o.ID && f.Name == o.Name && f.Description == o.Description && f.Link == o.Link &&
		f.CVSSVector == o.CVSSVector && f.CVSSScore == o.CVSSScore && f.CWEID == o.CWEID &&
		f.CAPECID == o.CAPECID && f.OWASP == o.OWASP && slices.Equal(f.Tags, o.Tags) && slices.Equal(f.Implies, o.Implies)
}

// FindingStatus is the outcome of one finding type in one Result.
type FindingStatus string

const (
	// FindingFound: the check observed the finding.
	FindingFound FindingStatus = "found"
	// FindingClean: the check ran without error and did not observe it.
	FindingClean FindingStatus = "clean"
	// FindingCovered: the check was skipped because another check had already
	// observed the finding, or one that implies it (see FindingResult.CoveredBy).
	FindingCovered FindingStatus = "covered"
	// FindingNotTested: the check could not test it (see FindingResult.Reason).
	FindingNotTested FindingStatus = "not_tested"
)

// Reasons a finding was not tested.
const (
	NotTestedError      = "error"
	NotTestedSkipped    = "skipped"
	NotTestedCancelled  = "cancelled"
	NotTestedFiltered   = "filtered"
	NotTestedOverBudget = "over_budget"
)

// FindingResult is the outcome of one finding type a check declares.
type FindingResult struct {
	FindingID FindingID
	Status    FindingStatus
	CoveredBy CheckID
	Reason    string
}

// FindingCoverage is the run-level outcome of one finding type: Status is the
// best outcome over every result that declares it (found, then clean, then
// covered, then not tested), and the counts add up those results.
type FindingCoverage struct {
	Finding   Finding
	Status    FindingStatus
	Checks    []CheckID
	CoveredBy CheckID
	Reason    string
	Found     int
	Clean     int
	Covered   int
	NotTested int
}

// Weight is the declared cost class of a check.
type Weight string

const (
	WeightLight  Weight = "light"
	WeightMedium Weight = "medium"
	WeightHeavy  Weight = "heavy"
)

func (w Weight) rank() int {
	switch w {
	case WeightLight:
		return 0
	case WeightHeavy:
		return 2
	default:
		return 1
	}
}

// Cost is the approximate cost of one run of a check: Requests per resource
// (per variant and identity run too), and a Weight class. It orders checks
// within a dependency level and drives WithBudget.
type Cost struct {
	Requests int
	Weight   Weight
}

// AddRequests counts n requests against the check running with ctx, for a
// check that does not send them through probe. The total is Result.Requests.
func AddRequests(ctx context.Context, n int) {
	reqcount.Add(ctx, n)
}

// ShortCircuitMode selects whether a check whose findings are all covered is
// skipped. See WithShortCircuit.
type ShortCircuitMode string

const (
	ShortCircuitOff    ShortCircuitMode = "off"
	ShortCircuitShadow ShortCircuitMode = "shadow"
	ShortCircuitOn     ShortCircuitMode = "on"
)

// ShortCircuitOutcome records a short-circuit decision on a Result.
type ShortCircuitOutcome string

const (
	// ShortCircuitSkipped: the check was skipped as covered.
	ShortCircuitSkipped ShortCircuitOutcome = "skipped"
	// ShortCircuitWouldSkip: shadow mode, the check would have been skipped
	// and reported nothing new.
	ShortCircuitWouldSkip ShortCircuitOutcome = "would-skip"
	// ShortCircuitWouldSkipMissed: shadow mode, the check would have been
	// skipped but reported a finding no earlier check had.
	ShortCircuitWouldSkipMissed ShortCircuitOutcome = "would-skip-missed"
)

// SkipReasonOverBudget is the SkipReason of a check left out by WithBudget.
const SkipReasonOverBudget = "over budget"

func findingResults(chk Check, r Result) []FindingResult {
	if len(chk.Findings) == 0 {
		return nil
	}
	observed := make(map[FindingID]bool, len(r.Observations))
	for _, o := range r.Observations {
		if !o.Informational {
			observed[o.FindingID] = true
		}
	}
	out := make([]FindingResult, 0, len(chk.Findings))
	for _, f := range chk.Findings {
		fr := FindingResult{FindingID: f.ID}
		switch {
		case observed[f.ID]:
			fr.Status = FindingFound
		case r.Err != nil:
			fr.Status, fr.Reason = FindingNotTested, NotTestedError
		case r.Skipped && r.CoveredBy != "":
			fr.Status, fr.CoveredBy = FindingCovered, r.CoveredBy
		case r.Skipped && r.SkipReason == SkipReasonOverBudget:
			fr.Status, fr.Reason = FindingNotTested, NotTestedOverBudget
		case r.Skipped && r.SkipReason == reasonCancelled:
			fr.Status, fr.Reason = FindingNotTested, NotTestedCancelled
		case r.Skipped:
			fr.Status, fr.Reason = FindingNotTested, NotTestedSkipped
		default:
			fr.Status = FindingClean
		}
		out = append(out, fr)
	}
	return out
}

func statusRank(s FindingStatus) int {
	switch s {
	case FindingFound:
		return 0
	case FindingClean:
		return 1
	case FindingCovered:
		return 2
	default:
		return 3
	}
}

func buildCoverage(ran []Check, filtered []Check, results []Result) []FindingCoverage {
	byID := map[FindingID]*FindingCoverage{}
	get := func(f Finding) *FindingCoverage {
		c, ok := byID[f.ID]
		if !ok {
			c = &FindingCoverage{Finding: f, Status: FindingNotTested}
			byID[f.ID] = c
		}
		return c
	}
	for _, chk := range ran {
		for _, f := range chk.Findings {
			c := get(f)
			c.Checks = append(c.Checks, chk.ID)
		}
	}
	for _, chk := range filtered {
		for _, f := range chk.Findings {
			if c := get(f); len(c.Checks) == 0 && c.Reason == "" {
				c.Reason = NotTestedFiltered
			}
		}
	}
	seen := map[FindingID]bool{}
	for _, r := range results {
		for _, fr := range r.Findings {
			c, ok := byID[fr.FindingID]
			if !ok {
				continue
			}
			switch fr.Status {
			case FindingFound:
				c.Found++
			case FindingClean:
				c.Clean++
			case FindingCovered:
				c.Covered++
			default:
				c.NotTested++
			}
			if !seen[fr.FindingID] || statusRank(fr.Status) < statusRank(c.Status) {
				seen[fr.FindingID] = true
				c.Status, c.CoveredBy, c.Reason = fr.Status, fr.CoveredBy, fr.Reason
			}
		}
	}
	out := make([]FindingCoverage, 0, len(byID))
	for _, c := range byID {
		slices.Sort(c.Checks)
		c.Checks = slices.Compact(c.Checks)
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Finding.ID < out[j].Finding.ID })
	return out
}

type coverageKey struct {
	finding    FindingID
	resource   string
	identities string
}

func joinIdentities(ids []string) string { return strings.Join(ids, "\x00") }

// implications returns, for each finding, every finding it implies
// transitively, itself included.
func implications(checks []Check) map[FindingID][]FindingID {
	direct := map[FindingID][]FindingID{}
	for _, c := range checks {
		for _, f := range c.Findings {
			direct[f.ID] = f.Implies
		}
	}
	out := make(map[FindingID][]FindingID, len(direct))
	for id := range direct {
		seen := map[FindingID]bool{id: true}
		queue := []FindingID{id}
		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			for _, next := range direct[cur] {
				if !seen[next] {
					seen[next] = true
					queue = append(queue, next)
				}
			}
		}
		list := make([]FindingID, 0, len(seen))
		for f := range seen {
			list = append(list, f)
		}
		slices.Sort(list)
		out[id] = list
	}
	return out
}

// coverageIndex records, for each (finding, resource, identities), the first
// check (by check ID) that observed it directly, and the first that covers it
// through an implication, per confidence of the observation.
type coverageIndex struct {
	direct  map[coverageKey]CheckID
	covered map[coverageKey]coverers
	// nonIntrusive is covered restricted to observations of non-intrusive checks.
	nonIntrusive map[coverageKey]coverers
}

// coverers is the smallest ID of the checks covering a finding, indexed by the
// rank of the observation's Confidence; index 0 is unspecified.
type coverers [4]CheckID

// atLeast returns the smallest ID among the checks that observed the finding
// with at least the confidence minimum, and whether there is one.
func (c coverers) atLeast(minimum Confidence) (CheckID, bool) {
	var by CheckID
	for rank, id := range c {
		if id == "" || (rank > 0 && rank < minimum.rank()) {
			continue
		}
		if by == "" || id < by {
			by = id
		}
	}
	return by, by != ""
}

func newCoverageIndex(obs []Observation, implied map[FindingID][]FindingID, intrusive map[CheckID]bool) coverageIndex {
	idx := coverageIndex{direct: map[coverageKey]CheckID{}, covered: map[coverageKey]coverers{}, nonIntrusive: map[coverageKey]coverers{}}
	put := func(m map[coverageKey]coverers, k coverageKey, rank int, id CheckID) {
		c := m[k]
		if c[rank] == "" || id < c[rank] {
			c[rank] = id
			m[k] = c
		}
	}
	for _, o := range obs {
		if o.FindingID == "" || o.Informational {
			continue
		}
		ik := joinIdentities(o.Identities)
		direct := coverageKey{o.FindingID, o.ResourceID, ik}
		if prev, ok := idx.direct[direct]; !ok || o.CheckID < prev {
			idx.direct[direct] = o.CheckID
		}
		targets := implied[o.FindingID]
		if len(targets) == 0 {
			targets = []FindingID{o.FindingID}
		}
		for _, f := range targets {
			k := coverageKey{f, o.ResourceID, ik}
			put(idx.covered, k, o.Confidence.rank(), o.CheckID)
			if !intrusive[o.CheckID] {
				put(idx.nonIntrusive, k, o.Confidence.rank(), o.CheckID)
			}
		}
	}
	return idx
}

// coveredBy reports whether every finding of chk is covered for resource and
// identities in m, and by which check (the smallest ID among the coverers). An
// observation less certain than chk.Confidence covers nothing for chk.
func coveredBy(m map[coverageKey]coverers, chk Check, resource string, identities []string) (CheckID, bool) {
	if len(chk.Findings) == 0 {
		return "", false
	}
	ik := joinIdentities(identities)
	var by CheckID
	for _, f := range chk.Findings {
		id, ok := m[coverageKey{f.ID, resource, ik}].atLeast(chk.Confidence)
		if !ok || id == chk.ID {
			return "", false
		}
		if by == "" || id < by {
			by = id
		}
	}
	return by, true
}

func overlaps(a, b Check, implied map[FindingID][]FindingID) bool {
	for _, fa := range a.Findings {
		for _, fb := range b.Findings {
			if fa.ID == fb.ID || slices.Contains(implied[fa.ID], fb.ID) || slices.Contains(implied[fb.ID], fa.ID) {
				return true
			}
		}
	}
	return false
}

func costLess(a, b Check) bool {
	if ra, rb := a.Cost.Weight.rank(), b.Cost.Weight.rank(); ra != rb {
		return ra < rb
	}
	if a.Cost.Requests != b.Cost.Requests {
		return a.Cost.Requests < b.Cost.Requests
	}
	return a.ID < b.ID
}

// splitLevel orders a dependency level by cost and splits it so that checks
// that overlap run in successive sub-levels, cheaper first. With all false only
// intrusive checks are held back behind the non-intrusive checks they overlap.
func splitLevel(level []Check, implied map[FindingID][]FindingID, all bool) [][]Check {
	sorted := slices.Clone(level)
	slices.SortStableFunc(sorted, func(a, b Check) int {
		if a.Intrusive != b.Intrusive {
			if a.Intrusive {
				return 1
			}
			return -1
		}
		if costLess(a, b) {
			return -1
		}
		if costLess(b, a) {
			return 1
		}
		return 0
	})
	var subs [][]Check
	placed := map[CheckID]int{}
	for i, c := range sorted {
		sub := 0
		for _, prev := range sorted[:i] {
			if !overlaps(c, prev, implied) {
				continue
			}
			if !all && (!c.Intrusive || prev.Intrusive) {
				continue
			}
			if placed[prev.ID]+1 > sub {
				sub = placed[prev.ID] + 1
			}
		}
		placed[c.ID] = sub
		for len(subs) <= sub {
			subs = append(subs, nil)
		}
		subs[sub] = append(subs[sub], c)
	}
	return subs
}
