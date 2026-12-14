package harnessx

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"

	"github.com/cerberauth/harnessx/probe"
)

const idCheap = "cheap"

func fnd(id FindingID, implies ...FindingID) Finding {
	return Finding{ID: id, Name: string(id), CWEID: "CWE-1", Implies: implies}
}

func observing(ids ...FindingID) CheckFunc {
	return func(context.Context, Target, ResultStore) (Result, error) {
		var r Result
		for _, id := range ids {
			r.Observations = append(r.Observations, Observation{FindingID: id, Title: string(id)})
		}
		return r, nil
	}
}

func runChecks(t *testing.T, checks []Check, opts ...RunOption) map[CheckID]Result {
	t.Helper()
	e := New(WithMaxConcurrency(4))
	if err := e.Register(checks...); err != nil {
		t.Fatalf("register: %v", err)
	}
	summary, err := e.Run(context.Background(), testTarget, opts...)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	out := map[CheckID]Result{}
	for _, r := range summary.Results {
		out[r.CheckID] = r
	}
	return out
}

func TestEngine_UndeclaredObservationRejected(t *testing.T) {
	res := runChecks(t, []Check{
		{ID: "single", Findings: []Finding{fnd("f1")}, Run: observing("")},
		{ID: "undeclared", Findings: []Finding{fnd("f1")}, Run: observing("f1", "other")},
		{ID: "ambiguous", Findings: []Finding{fnd("f1"), fnd("f2")}, Run: observing("")},
	})

	if r := res["single"]; r.Err != nil || r.Observations[0].FindingID != "f1" || r.Findings[0].Status != FindingFound {
		t.Errorf("single: want the finding filled in and found, got %+v", r)
	}
	r := res["undeclared"]
	if !errors.Is(r.Err, ErrUndeclaredFinding) {
		t.Fatalf("undeclared: want ErrUndeclaredFinding, got %v", r.Err)
	}
	if len(r.Observations) != 1 || r.Observations[0].FindingID != "f1" {
		t.Errorf("undeclared: want only the declared observation kept, got %+v", r.Observations)
	}
	if !errors.Is(res["ambiguous"].Err, ErrUndeclaredFinding) {
		t.Errorf("ambiguous: want ErrUndeclaredFinding, got %v", res["ambiguous"].Err)
	}
}

func TestEngine_ConflictingFindingDefinitions(t *testing.T) {
	e := New()
	f := fnd("f1")
	g := f
	g.CVSSScore = 9
	_ = e.Register(Check{ID: "a", Findings: []Finding{f}, Run: stubRun}, Check{ID: "b", Findings: []Finding{g}, Run: stubRun})
	if _, err := e.Run(context.Background(), testTarget); !errors.Is(err, ErrConflictingFinding) {
		t.Fatalf("want ErrConflictingFinding, got %v", err)
	}
}

func TestShortCircuit_SkipsCoveredCheck(t *testing.T) {
	checks := []Check{
		{ID: idCheap, Findings: []Finding{fnd("f1")}, Cost: Cost{Requests: 1, Weight: WeightLight}, Run: observing("f1")},
		{ID: "costly", Findings: []Finding{fnd("f1")}, Cost: Cost{Requests: 50, Weight: WeightHeavy}, Run: observing("f1")},
	}
	for range 20 {
		res := runChecks(t, checks, WithShortCircuit(ShortCircuitOn))
		r := res["costly"]
		if !r.Skipped || r.CoveredBy != idCheap || r.ShortCircuit != ShortCircuitSkipped || r.Status() != StatusSkipped {
			t.Fatalf("costly: want skipped as covered by cheap, got %+v", r)
		}
		if r.Findings[0].Status != FindingCovered || r.Findings[0].CoveredBy != idCheap {
			t.Fatalf("costly findings: got %+v", r.Findings)
		}
		if res[idCheap].Skipped {
			t.Fatal("cheap must run")
		}
	}

	res := runChecks(t, checks)
	if res["costly"].Skipped {
		t.Error("short-circuit off: costly must run")
	}
}

func TestShortCircuit_DependencyNeverSkipped(t *testing.T) {
	res := runChecks(t, []Check{
		{ID: "a", Findings: []Finding{fnd("f1")}, Run: observing("f1")},
		{ID: "b", Findings: []Finding{fnd("f1")}, DependsOn: []CheckID{"a"}, Run: observing("f1")},
		{ID: "c", DependsOn: []CheckID{"b"}, Run: stubRun},
	}, WithShortCircuit(ShortCircuitOn))
	if res["b"].Skipped {
		t.Fatalf("b is a dependency and must run, got %+v", res["b"])
	}
}

func TestShortCircuit_PartialOverlapRuns(t *testing.T) {
	res := runChecks(t, []Check{
		{ID: "a", Findings: []Finding{fnd("f1")}, Cost: Cost{Weight: WeightLight}, Run: observing("f1")},
		{ID: "b", Findings: []Finding{fnd("f1"), fnd("f2")}, Cost: Cost{Weight: WeightHeavy}, Run: observing("f2")},
	}, WithShortCircuit(ShortCircuitOn))
	r := res["b"]
	if r.Skipped {
		t.Fatalf("b can report f2, which nobody covers: it must run, got %+v", r)
	}
	if r.Findings[0].Status != FindingClean || r.Findings[1].Status != FindingFound {
		t.Errorf("b findings: got %+v", r.Findings)
	}
}

func TestShortCircuit_ImpliedFindingCovers(t *testing.T) {
	res := runChecks(t, []Check{
		{ID: "not-verified", Findings: []Finding{fnd("jwt-not-verified", "jwt-alg-none")}, Cost: Cost{Weight: WeightLight}, Run: observing("jwt-not-verified")},
		{ID: "alg-none", Findings: []Finding{fnd("jwt-alg-none")}, Cost: Cost{Weight: WeightMedium}, Run: observing("jwt-alg-none")},
	}, WithShortCircuit(ShortCircuitOn))
	if r := res["alg-none"]; !r.Skipped || r.CoveredBy != "not-verified" {
		t.Fatalf("alg-none: want covered by not-verified, got %+v", r)
	}
}

func TestShortCircuit_ShadowRecordsMisses(t *testing.T) {
	res := runChecks(t, []Check{
		{ID: "a", Findings: []Finding{fnd("g", "f")}, Cost: Cost{Weight: WeightLight}, Run: observing("g")},
		{ID: "missed", Findings: []Finding{fnd("f")}, Cost: Cost{Weight: WeightHeavy}, Run: observing("f")},
		{ID: "redundant", Findings: []Finding{fnd("g", "f")}, Cost: Cost{Weight: WeightHeavy}, Run: observing("g")},
	}, WithShortCircuit(ShortCircuitShadow))

	if r := res["missed"]; r.Skipped || r.ShortCircuit != ShortCircuitWouldSkipMissed || r.CoveredBy != "a" {
		t.Errorf("missed: want run and would-skip-missed, got %+v", r)
	}
	if r := res["redundant"]; r.Skipped || r.ShortCircuit != ShortCircuitWouldSkip {
		t.Errorf("redundant: want run and would-skip, got %+v", r)
	}
	if r := res["a"]; r.ShortCircuit != "" {
		t.Errorf("a: want no decision, got %q", r.ShortCircuit)
	}
}

func TestShortCircuit_IntrusiveAlwaysAfterNonIntrusive(t *testing.T) {
	res := runChecks(t, []Check{
		{ID: "poison", Intrusive: true, Findings: []Finding{fnd("f")}, Cost: Cost{Weight: WeightLight}, Run: observing("f")},
		{ID: "passive", Findings: []Finding{fnd("f")}, Cost: Cost{Weight: WeightHeavy}, Run: observing("f")},
	})
	if r := res["poison"]; !r.Skipped || r.CoveredBy != "passive" {
		t.Fatalf("poison: want skipped after passive found f, got %+v", r)
	}
	if res["passive"].Skipped {
		t.Fatal("passive must run")
	}

	res = runChecks(t, []Check{
		{ID: "poison", Intrusive: true, Findings: []Finding{fnd("f")}, Run: observing("f")},
		{ID: "other", Run: stubRun},
	}, WithoutIntrusive())
	if _, ok := res["poison"]; ok || len(res) != 1 {
		t.Fatalf("WithoutIntrusive: want only other, got %v", res)
	}
}

func TestEngine_CheaperFirstWithinLevel(t *testing.T) {
	var mu sync.Mutex
	var order []CheckID
	rec := func(id CheckID) CheckFunc {
		return func(context.Context, Target, ResultStore) (Result, error) {
			mu.Lock()
			order = append(order, id)
			mu.Unlock()
			return Result{}, nil
		}
	}
	e := New(WithMaxConcurrency(1))
	_ = e.Register(
		Check{ID: "heavy", Cost: Cost{Requests: 1, Weight: WeightHeavy}, Run: rec("heavy")},
		Check{ID: "light-b", Cost: Cost{Requests: 5, Weight: WeightLight}, Run: rec("light-b")},
		Check{ID: "light-a", Cost: Cost{Requests: 5, Weight: WeightLight}, Run: rec("light-a")},
		Check{ID: "medium", Cost: Cost{Requests: 1}, Run: rec("medium")},
		Check{ID: "lightest", Cost: Cost{Requests: 1, Weight: WeightLight}, Run: rec("lightest")},
	)
	if _, err := e.Run(context.Background(), testTarget); err != nil {
		t.Fatal(err)
	}
	want := []CheckID{"lightest", "light-a", "light-b", "medium", "heavy"}
	if !slices.Equal(order, want) {
		t.Fatalf("order: want %v, got %v", want, order)
	}
}

func TestBudget_Selection(t *testing.T) {
	requests := func(n int, ids ...FindingID) CheckFunc {
		return func(ctx context.Context, _ Target, _ ResultStore) (Result, error) {
			AddRequests(ctx, n)
			return observing(ids...)(ctx, testTarget, nil)
		}
	}
	checks := []Check{
		{ID: idDiscover, Cost: Cost{Requests: 2}, Run: requests(2)},
		{ID: "broad", DependsOn: []CheckID{idDiscover}, Findings: []Finding{fnd("f1"), fnd("f2"), fnd("f3")}, Cost: Cost{Requests: 3}, Run: requests(3)},
		{ID: "narrow", DependsOn: []CheckID{idDiscover}, Findings: []Finding{fnd("f4")}, Cost: Cost{Requests: 3}, Run: requests(3)},
		{ID: "expensive", DependsOn: []CheckID{idDiscover}, Findings: []Finding{fnd("f5")}, Cost: Cost{Requests: 50}, Run: requests(50)},
	}

	e := New()
	_ = e.Register(checks...)
	summary, err := e.Run(context.Background(), testTarget, WithBudget(10))
	if err != nil {
		t.Fatal(err)
	}
	res := map[CheckID]Result{}
	for _, r := range summary.Results {
		res[r.CheckID] = r
	}
	if res[idDiscover].Requests != 2 || res["broad"].Skipped || res["narrow"].Skipped {
		t.Fatalf("want discover, broad and narrow to run, got %+v", res)
	}
	r := res["expensive"]
	if !r.Skipped || r.SkipReason != SkipReasonOverBudget || r.Findings[0].Reason != NotTestedOverBudget {
		t.Fatalf("expensive: want over budget, got %+v", r)
	}
	if summary.Requests != 8 || summary.Budget != 10 {
		t.Errorf("summary: want 8 requests out of 10, got %d/%d", summary.Requests, summary.Budget)
	}

	res = runChecks(t, checks, WithBudget(6))
	if res["broad"].Skipped || !res["narrow"].Skipped {
		t.Fatalf("budget 6: want broad (3 findings) kept over narrow, got broad=%v narrow=%v", res["broad"].Skipped, res["narrow"].Skipped)
	}
}

func TestCoverage_Summary(t *testing.T) {
	e := New()
	_ = e.Register(
		Check{ID: "found", Findings: []Finding{fnd("f1"), fnd("f2")}, Run: observing("f1")},
		Check{ID: idBroken, Findings: []Finding{fnd("f3")}, Run: func(context.Context, Target, ResultStore) (Result, error) {
			return Result{}, errors.New("boom")
		}},
		Check{ID: "excluded", Findings: []Finding{fnd("f4")}, Run: stubRun},
		Check{ID: "recon", Run: stubRun},
	)
	summary, err := e.Run(context.Background(), testTarget, WithExclude("excluded"))
	if err != nil {
		t.Fatal(err)
	}
	got := map[FindingID]FindingCoverage{}
	for _, c := range summary.Coverage {
		got[c.Finding.ID] = c
	}
	if len(got) != 4 {
		t.Fatalf("coverage: want 4 findings, got %+v", summary.Coverage)
	}
	check := func(id FindingID, status FindingStatus, reason string) {
		t.Helper()
		if c := got[id]; c.Status != status || c.Reason != reason {
			t.Errorf("%s: want %s/%s, got %s/%s", id, status, reason, c.Status, c.Reason)
		}
	}
	check("f1", FindingFound, "")
	check("f2", FindingClean, "")
	check("f3", FindingNotTested, NotTestedError)
	check("f4", FindingNotTested, NotTestedFiltered)
	if got["f1"].Found != 1 || !slices.Equal(got["f1"].Checks, []CheckID{"found"}) {
		t.Errorf("f1: got %+v", got["f1"])
	}
}

func TestShortCircuit_PerResourceAndIdentityKeys(t *testing.T) {
	discover := Check{ID: idDiscover, Run: func(context.Context, Target, ResultStore) (Result, error) {
		return Result{Resources: []Resource{{ID: "r1"}, {ID: "r2"}}}, nil
	}}
	only := func(resource string, id FindingID) ResourceCheckFunc {
		return func(_ context.Context, _ Target, res Resource, _ ResultStore) (Result, error) {
			if res.ID != resource {
				return Result{}, nil
			}
			return Result{Observations: []Observation{{FindingID: id, Title: "x"}}}, nil
		}
	}
	e := New()
	_ = e.Register(discover,
		Check{ID: "a", Scope: ScopePerResource, DependsOn: []CheckID{idDiscover}, Findings: []Finding{fnd("f")}, Cost: Cost{Weight: WeightLight}, RunResource: only("r1", "f")},
		Check{ID: "b", Scope: ScopePerResource, DependsOn: []CheckID{idDiscover}, Findings: []Finding{fnd("f")}, Cost: Cost{Weight: WeightHeavy}, RunResource: only("r2", "f")},
	)
	summary, err := e.Run(context.Background(), testTarget, WithShortCircuit(ShortCircuitOn))
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range summary.Results {
		if r.CheckID != "b" {
			continue
		}
		switch r.ResourceID {
		case "r1":
			if !r.Skipped || r.CoveredBy != "a" {
				t.Errorf("b/r1: want covered by a, got %+v", r)
			}
		case "r2":
			if r.Skipped || r.Findings[0].Status != FindingFound {
				t.Errorf("b/r2: want run and found, got %+v", r)
			}
		}
	}
}

func TestEngine_CountsProbeRequests(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer srv.Close()
	p := probe.New()
	res := runChecks(t, []Check{{ID: "two", Run: func(ctx context.Context, _ Target, _ ResultStore) (Result, error) {
		for range 2 {
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
			if _, err := probe.DoResponse(ctx, p, req); err != nil {
				return Result{}, err
			}
		}
		return Result{}, nil
	}}})
	if r := res["two"]; r.Err != nil || r.Requests != 2 {
		t.Fatalf("want 2 requests, got %d (%v)", r.Requests, r.Err)
	}
}

func TestEngine_InformationalObservations(t *testing.T) {
	note := func(context.Context, Target, ResultStore) (Result, error) {
		return Result{Observations: []Observation{{Title: "note", Informational: true}}}, nil
	}
	res := runChecks(t, []Check{
		{ID: "a", Findings: []Finding{fnd("f")}, Cost: Cost{Weight: WeightLight}, Run: note},
		{ID: "b", Findings: []Finding{fnd("f"), fnd("g")}, Cost: Cost{Weight: WeightHeavy}, Run: note},
	}, WithShortCircuit(ShortCircuitOn))
	for _, id := range []CheckID{"a", "b"} {
		r := res[id]
		if r.Err != nil || r.Skipped || r.Status() != StatusPassed || r.Findings[0].Status != FindingClean || r.Observations[0].FindingID != "" {
			t.Errorf("%s: want a passed run with a clean finding and the note kept, got %+v", id, r)
		}
	}
}
