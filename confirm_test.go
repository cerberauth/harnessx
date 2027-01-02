package harnessx_test

import (
	"errors"
	"testing"

	"github.com/cerberauth/harnessx"
)

func TestConfirm(t *testing.T) {
	tests := []struct {
		name       string
		confidence harnessx.Confidence
		status     int
		holds      bool
		err        error
		want       harnessx.Confidence
		reported   bool
	}{
		{name: "holds", status: 200, holds: true, reported: true},
		{name: "keeps the level", confidence: harnessx.ConfidenceTentative, status: 200, holds: true, want: harnessx.ConfidenceTentative, reported: true},
		{name: "transient", status: 200},
		{name: "error", err: errors.New("reset"), want: harnessx.ConfidenceFirm, reported: true},
		{name: "rate limited", confidence: harnessx.ConfidenceConfirmed, status: 429, want: harnessx.ConfidenceFirm, reported: true},
		{name: "never raises", confidence: harnessx.ConfidenceTentative, status: 429, want: harnessx.ConfidenceTentative, reported: true},
	}
	for _, tt := range tests {
		got, reported := harnessx.Confirm(tt.confidence, func() (int, bool, error) { return tt.status, tt.holds, tt.err })
		if got != tt.want || reported != tt.reported {
			t.Errorf("%s: got (%q, %v), want (%q, %v)", tt.name, got, reported, tt.want, tt.reported)
		}
	}
}

func TestConfirmVerdict(t *testing.T) {
	tests := []struct {
		name       string
		confidence harnessx.Confidence
		holds      bool
		err        error
		want       harnessx.Confidence
		reported   bool
	}{
		{name: "holds", confidence: harnessx.ConfidenceConfirmed, holds: true, want: harnessx.ConfidenceConfirmed, reported: true},
		{name: "does not hold", confidence: harnessx.ConfidenceConfirmed},
		{name: "error", confidence: harnessx.ConfidenceConfirmed, err: errors.New("reset"), want: harnessx.ConfidenceFirm, reported: true},
	}
	for _, tt := range tests {
		got, reported := harnessx.ConfirmVerdict(tt.confidence, func() (bool, error) { return tt.holds, tt.err })
		if got != tt.want || reported != tt.reported {
			t.Errorf("%s: got (%q, %v), want (%q, %v)", tt.name, got, reported, tt.want, tt.reported)
		}
	}
}
