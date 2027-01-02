package harnessx_test

import (
	"context"
	"errors"
	"testing"

	"github.com/cerberauth/harnessx"
)

func TestConfidenceValidate(t *testing.T) {
	for _, c := range []harnessx.Confidence{"", harnessx.ConfidenceTentative, harnessx.ConfidenceFirm, harnessx.ConfidenceConfirmed} {
		if err := c.Validate(); err != nil {
			t.Errorf("%q: %v", c, err)
		}
	}
	if err := harnessx.Confidence("certain").Validate(); !errors.Is(err, harnessx.ErrInvalidConfidence) {
		t.Errorf("error = %v, want ErrInvalidConfidence", err)
	}
}

func TestConfidenceAtLeast(t *testing.T) {
	cases := []struct {
		c, minimum harnessx.Confidence
		want       bool
	}{
		{harnessx.ConfidenceTentative, harnessx.ConfidenceFirm, false},
		{harnessx.ConfidenceFirm, harnessx.ConfidenceFirm, true},
		{harnessx.ConfidenceConfirmed, harnessx.ConfidenceFirm, true},
		{"", harnessx.ConfidenceConfirmed, true},
		{harnessx.ConfidenceTentative, "", true},
	}
	for _, tc := range cases {
		if got := tc.c.AtLeast(tc.minimum); got != tc.want {
			t.Errorf("%q.AtLeast(%q) = %v, want %v", tc.c, tc.minimum, got, tc.want)
		}
	}
}

func confidenceCheck(id harnessx.CheckID, confidence harnessx.Confidence, obs ...harnessx.Observation) harnessx.Check {
	return harnessx.Check{
		ID:         id,
		Confidence: confidence,
		Findings:   []harnessx.Finding{{ID: "f"}},
		Run: func(context.Context, harnessx.Target, harnessx.ResultStore) (harnessx.Result, error) {
			return harnessx.Result{Observations: obs}, nil
		},
	}
}

func TestEngineFillsObservationConfidence(t *testing.T) {
	chk := confidenceCheck("a", harnessx.ConfidenceFirm,
		harnessx.Observation{Title: "default"},
		harnessx.Observation{Title: "raised", Confidence: harnessx.ConfidenceConfirmed},
		harnessx.Observation{Title: "note", Informational: true},
	)
	variants := harnessx.Check{
		ID:         "b",
		Confidence: harnessx.ConfidenceTentative,
		Variants:   []string{"x"},
		RunVariant: func(context.Context, harnessx.Target, string, harnessx.ResultStore) (harnessx.Result, error) {
			return harnessx.Result{Observations: []harnessx.Observation{{Title: "variant"}}}, nil
		},
	}
	e := harnessx.New()
	if err := e.Register(chk, variants); err != nil {
		t.Fatal(err)
	}
	summary, err := e.Run(context.Background(), harnessx.Target{})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]harnessx.Confidence{
		"default": harnessx.ConfidenceFirm,
		"raised":  harnessx.ConfidenceConfirmed,
		"note":    "",
		"variant": harnessx.ConfidenceTentative,
	}
	if len(summary.Observations) != len(want) {
		t.Fatalf("got %d observations, want %d", len(summary.Observations), len(want))
	}
	for _, o := range summary.Observations {
		if o.Confidence != want[o.Title] {
			t.Errorf("%s: confidence = %q, want %q", o.Title, o.Confidence, want[o.Title])
		}
	}
	for _, r := range summary.Results {
		for _, a := range r.Attempts {
			for _, o := range a.Observations {
				if o.Confidence != harnessx.ConfidenceTentative {
					t.Errorf("attempt confidence = %q", o.Confidence)
				}
			}
		}
	}
}

func TestEngineKeepsObservationWithInvalidConfidence(t *testing.T) {
	e := harnessx.New()
	if err := e.Register(confidenceCheck("a", harnessx.ConfidenceFirm, harnessx.Observation{Confidence: "certain"})); err != nil {
		t.Fatal(err)
	}
	summary, err := e.Run(context.Background(), harnessx.Target{})
	if err != nil {
		t.Fatal(err)
	}
	if len(summary.Observations) != 1 || summary.Observations[0].Confidence != harnessx.ConfidenceFirm {
		t.Fatalf("observations = %+v", summary.Observations)
	}
	if !errors.Is(summary.Results[0].Err, harnessx.ErrInvalidConfidence) {
		t.Errorf("error = %v, want ErrInvalidConfidence", summary.Results[0].Err)
	}
}

func TestRegisterRejectsInvalidConfidence(t *testing.T) {
	err := harnessx.New().Register(confidenceCheck("a", "certain"))
	if !errors.Is(err, harnessx.ErrInvalidConfidence) {
		t.Errorf("error = %v, want ErrInvalidConfidence", err)
	}
}

func TestShortCircuitNeedsEnoughConfidence(t *testing.T) {
	cases := []struct {
		name            string
		first, observed harnessx.Confidence
		second          harnessx.Confidence
		skipped         bool
	}{
		{name: "less certain does not cover", first: harnessx.ConfidenceTentative, second: harnessx.ConfidenceConfirmed},
		{name: "lowered at run time does not cover", first: harnessx.ConfidenceConfirmed, observed: harnessx.ConfidenceTentative, second: harnessx.ConfidenceFirm},
		{name: "raised at run time covers", first: harnessx.ConfidenceTentative, observed: harnessx.ConfidenceConfirmed, second: harnessx.ConfidenceConfirmed, skipped: true},
		{name: "as certain covers", first: harnessx.ConfidenceFirm, second: harnessx.ConfidenceFirm, skipped: true},
		{name: "unspecified observation covers", second: harnessx.ConfidenceConfirmed, skipped: true},
		{name: "unspecified check is covered", first: harnessx.ConfidenceTentative, skipped: true},
	}
	for _, intrusive := range []bool{false, true} {
		for _, tc := range cases {
			name := tc.name
			opts := []harnessx.RunOption{harnessx.WithShortCircuit(harnessx.ShortCircuitOn)}
			if intrusive {
				name, opts = "intrusive "+name, nil
			}
			t.Run(name, func(t *testing.T) {
				first := confidenceCheck("a", tc.first, harnessx.Observation{Confidence: tc.observed})
				first.Cost.Requests = 1
				second := confidenceCheck("b", tc.second)
				second.Cost.Requests = 2
				second.Intrusive = intrusive
				e := harnessx.New()
				if err := e.Register(first, second); err != nil {
					t.Fatal(err)
				}
				summary, err := e.Run(context.Background(), harnessx.Target{}, opts...)
				if err != nil {
					t.Fatal(err)
				}
				for _, r := range summary.Results {
					if r.CheckID == "b" && r.Skipped != tc.skipped {
						t.Errorf("skipped = %v, want %v", r.Skipped, tc.skipped)
					}
				}
			})
		}
	}
}

func TestEngineReportsInvalidConfidenceOfAVariant(t *testing.T) {
	e := harnessx.New()
	err := e.Register(harnessx.Check{
		ID:       "a",
		Variants: []string{"x"},
		RunVariant: func(context.Context, harnessx.Target, string, harnessx.ResultStore) (harnessx.Result, error) {
			return harnessx.Result{Observations: []harnessx.Observation{{Confidence: "certain"}}}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	summary, err := e.Run(context.Background(), harnessx.Target{})
	if err != nil {
		t.Fatal(err)
	}
	if !errors.Is(summary.Results[0].Err, harnessx.ErrInvalidConfidence) {
		t.Errorf("error = %v, want ErrInvalidConfidence", summary.Results[0].Err)
	}
}

func TestBudgetKeepsACheckMoreCertainThanWhatWasFound(t *testing.T) {
	for observed, kept := range map[harnessx.Confidence]bool{
		harnessx.ConfidenceTentative: true,
		harnessx.ConfidenceConfirmed: false,
	} {
		first := confidenceCheck("a", observed, harnessx.Observation{})
		first.Internal = true
		second := confidenceCheck("b", harnessx.ConfidenceConfirmed)
		second.DependsOn = []harnessx.CheckID{"a"}
		other := harnessx.Check{
			ID:         "c",
			DependsOn:  []harnessx.CheckID{"a"},
			Confidence: harnessx.ConfidenceConfirmed,
			Findings:   []harnessx.Finding{{ID: "g"}},
			Run:        second.Run,
		}
		e := harnessx.New()
		if err := e.Register(first, second, other); err != nil {
			t.Fatal(err)
		}
		summary, err := e.Run(context.Background(), harnessx.Target{}, harnessx.WithBudget(1))
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range summary.Results {
			if r.CheckID == "b" && r.Skipped == kept {
				t.Errorf("%s observed: b skipped = %v, want %v", observed, r.Skipped, !kept)
			}
		}
	}
}
