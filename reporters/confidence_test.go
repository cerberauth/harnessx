package reporters_test

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/reporters"
)

func TestReportersWriteConfidence(t *testing.T) {
	for name, tc := range map[string]struct {
		reporter func(*bytes.Buffer) harnessx.Reporter
		want     string
	}{
		"json": {func(b *bytes.Buffer) harnessx.Reporter { return reporters.NewJSONReporter(b) }, `"confidence":"firm"`},
		"text": {func(b *bytes.Buffer) harnessx.Reporter { return reporters.NewTextReporter(b) }, "(firm)"},
	} {
		var buf bytes.Buffer
		e := harnessx.New(harnessx.WithReporters(tc.reporter(&buf)))
		err := e.Register(harnessx.Check{
			ID:         "a",
			Confidence: harnessx.ConfidenceFirm,
			Run: func(context.Context, harnessx.Target, harnessx.ResultStore) (harnessx.Result, error) {
				return harnessx.Result{Observations: []harnessx.Observation{{Title: "seen"}}}, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.Run(context.Background(), harnessx.Target{}); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(buf.String(), tc.want) {
			t.Errorf("%s: output does not contain %q:\n%s", name, tc.want, buf.String())
		}
	}
}
