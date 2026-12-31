package checkdef

import (
	"context"
	"strings"
	"testing"

	"github.com/cerberauth/harnessx"
)

func TestParseCheckDef_Confidence(t *testing.T) {
	for _, p := range parsers() {
		valid := map[string]string{
			formatYAML: "id: a\nconfidence: firm\n",
			formatJSON: `{"id":"a","confidence":"firm"}`,
			formatTOML: "id = \"a\"\nconfidence = \"firm\"\n",
		}[p.name]
		def, err := p.parse([]byte(valid))
		if err != nil {
			t.Fatalf("%s: %v", p.name, err)
		}
		check := NewCheck(def, func(context.Context, harnessx.Target, harnessx.ResultStore) (harnessx.Result, error) {
			return harnessx.Result{}, nil
		})
		if check.Confidence != harnessx.ConfidenceFirm {
			t.Errorf("%s: confidence = %q", p.name, check.Confidence)
		}
		if _, err := p.parse([]byte(strings.Replace(valid, "firm", "sure", 1))); err == nil || !strings.Contains(err.Error(), "confidence") {
			t.Errorf("%s: error = %v, want it to name the confidence", p.name, err)
		}
	}
}

func TestCheckDef_WithConfidence(t *testing.T) {
	def := CheckDef{ID: "a"}
	if got := def.WithConfidence(harnessx.ConfidenceTentative).Confidence; got != "tentative" {
		t.Errorf("confidence = %q", got)
	}
	if def.Confidence != "" {
		t.Error("WithConfidence changed the original")
	}
}
