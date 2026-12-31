package harnessx

import (
	"errors"
	"fmt"
)

// Confidence says how sure a check is that what it observed is real. The empty
// value means unspecified.
type Confidence string

const (
	// ConfidenceConfirmed: the behaviour was observed and verified (against a
	// baseline, a callback, a cracked secret), or is a plain fact of the
	// response, such as a missing header.
	ConfidenceConfirmed Confidence = "confirmed"
	// ConfidenceFirm: a strong signal from one response, not verified.
	ConfidenceFirm Confidence = "firm"
	// ConfidenceTentative: a heuristic, or something a legitimate target could
	// answer the same way.
	ConfidenceTentative Confidence = "tentative"
)

// ErrInvalidConfidence marks a confidence that is neither empty nor one of the
// Confidence constants.
var ErrInvalidConfidence = errors.New("harnessx: invalid confidence")

// Validate returns ErrInvalidConfidence, wrapped with the value, unless c is
// empty or one of the Confidence constants.
func (c Confidence) Validate() error {
	if c != "" && c.rank() == 0 {
		return fmt.Errorf("%w %q: not tentative, firm or confirmed", ErrInvalidConfidence, string(c))
	}
	return nil
}

// rank orders the levels from least (1) to most (3) certain; 0 is unspecified
// or unknown.
func (c Confidence) rank() int {
	switch c {
	case ConfidenceTentative:
		return 1
	case ConfidenceFirm:
		return 2
	case ConfidenceConfirmed:
		return 3
	default:
		return 0
	}
}

// AtLeast reports whether c is at least as certain as minimum. An unspecified c
// always passes and an unspecified minimum matches everything.
func (c Confidence) AtLeast(minimum Confidence) bool {
	if c.rank() == 0 || minimum.rank() == 0 {
		return true
	}
	return c.rank() >= minimum.rank()
}
