package harnessx

import "net/http"

// AtMost returns c lowered to maximum. An unspecified c, the default of its
// check, is taken as above it.
func (c Confidence) AtMost(maximum Confidence) Confidence {
	if c == "" || c.AtLeast(maximum) {
		return maximum
	}
	return c
}

// Confirm repeats the decisive request of a comparison once, to rule out a
// transient response. repeat sends it again and returns the status it got and
// whether the verdict still holds. It returns the confidence of the finding,
// and false when it must not be reported. A verdict which cannot be repeated,
// after an error or a rate limited answer, is at most firm. Use ConfirmVerdict
// when a rate limited answer is itself a verdict.
//
// An empty confidence is lowered to firm, so a check whose default is tentative
// passes its default.
func Confirm(confidence Confidence, repeat func() (status int, holds bool, err error)) (Confidence, bool) {
	status, holds, err := repeat()
	if err == nil && status == http.StatusTooManyRequests {
		return confidence.AtMost(ConfidenceFirm), true
	}
	return ConfirmVerdict(confidence, func() (bool, error) { return holds, err })
}

// ConfirmVerdict is Confirm for a check testing whether requests are throttled
// or blocked: a rate limited answer is judged by repeat like any other, and only
// an error leaves the verdict unrepeated.
func ConfirmVerdict(confidence Confidence, repeat func() (holds bool, err error)) (Confidence, bool) {
	holds, err := repeat()
	switch {
	case err != nil:
		return confidence.AtMost(ConfidenceFirm), true
	case !holds:
		return "", false
	default:
		return confidence, true
	}
}
