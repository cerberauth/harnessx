package embed_test

import (
	"context"
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/embed"
)

const packURL = "http://confidence.example.test"

func TestChecksKeepConfidence(t *testing.T) {
	pack := []harnessx.Check{{
		ID:         cacheCheck,
		Scope:      harnessx.ScopeGlobal,
		Confidence: harnessx.ConfidenceTentative,
		Run: func(context.Context, harnessx.Target, harnessx.ResultStore) (harnessx.Result, error) {
			return harnessx.Result{Observations: []harnessx.Observation{
				{Title: "default"},
				{Title: "raised", Confidence: harnessx.ConfidenceConfirmed},
			}}, nil
		},
	}}
	want := map[string]harnessx.Confidence{"default": harnessx.ConfidenceTentative, "raised": harnessx.ConfidenceConfirmed}
	for _, scope := range []harnessx.CheckScope{harnessx.ScopeGlobal, harnessx.ScopePerResource} {
		checks, err := embed.Checks(pack, embed.Options{Scope: scope, Prefix: "proxy."})
		if err != nil {
			t.Fatal(err)
		}
		if got := checks[0].Confidence; got != harnessx.ConfidenceTentative {
			t.Errorf("check confidence = %q", got)
		}
		if scope == harnessx.ScopePerResource {
			checks[0].DependsOn = []harnessx.CheckID{hostDiscover}
			checks = append(checks, discover("a"))
		}
		summary, err := harnessx.New(harnessx.WithChecks(checks...)).Run(context.Background(), harnessx.Target{URL: packURL})
		if err != nil {
			t.Fatal(err)
		}
		if len(summary.Observations) != len(want) {
			t.Fatalf("observations = %+v", summary.Observations)
		}
		for _, o := range summary.Observations {
			if o.Confidence != want[o.Title] {
				t.Errorf("%s: confidence = %q, want %q", o.Title, o.Confidence, want[o.Title])
			}
		}
	}
}
