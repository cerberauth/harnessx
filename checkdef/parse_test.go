package checkdef

const (
	testCheckID          = "alg_none"
	testCheckName        = "Algorithm None"
	testCheckDescription = "Tests if the server accepts tokens with the algorithm set to 'none'."
	testCheckTag         = "algorithm"
	testCheckDep1        = "baseline"
	testCheckDep2        = "no_verification"
	testCheckFinding     = "jwt-alg-none"
	testCheckRequests    = 4
	testCheckWeight      = "light"
	testCheckExtraKey    = "custom_field"
	testCheckExtraValue  = "custom_value"
)

func wantTestCheckDef() CheckDef {
	return CheckDef{
		ID:          testCheckID,
		Name:        testCheckName,
		Description: testCheckDescription,
		Tags:        []string{testCheckTag},
		DependsOn:   []string{testCheckDep1, testCheckDep2},
		Findings:    []string{testCheckFinding},
		Cost:        CostDef{Requests: testCheckRequests, Weight: testCheckWeight},
		Intrusive:   true,
		Extra:       map[string]any{testCheckExtraKey: testCheckExtraValue},
	}
}
