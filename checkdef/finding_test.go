package checkdef

import (
	"os"
	"strings"
	"testing"

	"github.com/cerberauth/harnessx"
)

const testCWE = "CWE-1"

func testCatalog(t *testing.T) *Catalog {
	t.Helper()
	c, err := LoadCatalog(os.DirFS("testdata"), "findings/*")
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	return c
}

func TestLoadCatalog(t *testing.T) {
	c := testCatalog(t)
	if err := c.Validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	all := c.All()
	if len(all) != 2 || all[0].ID != testCheckFinding || all[1].ID != "jwt-not-verified" {
		t.Fatalf("All: got %#v", all)
	}
	f := all[1].Finding()
	if f.ID != "jwt-not-verified" || len(f.Implies) != 1 || f.Implies[0] != harnessx.FindingID(testCheckFinding) {
		t.Errorf("Finding: got %#v", f)
	}
}

func TestFindingDef_Validate(t *testing.T) {
	const vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N"
	testCases := []struct {
		name string
		def  FindingDef
		err  string
	}{
		{"no vector", FindingDef{ID: "a", Name: "A", CWEID: testCWE}, ""},
		{"matching score", FindingDef{ID: "a", Name: "A", CWEID: testCWE, CVSSVector: vector, CVSSScore: 8.6}, ""},
		{"wrong score", FindingDef{ID: "a", Name: "A", CWEID: testCWE, CVSSVector: vector, CVSSScore: 8.2}, "which scores 8.6"},
		{"invalid vector", FindingDef{ID: "a", Name: "A", CWEID: testCWE, CVSSVector: "CVSS:4.0/AV:N", CVSSScore: 1}, "invalid CVSS v4.0 vector"},
		{"score without vector", FindingDef{ID: "a", Name: "A", CWEID: testCWE, CVSSScore: 5}, "without cvss_vector"},
		{"cwe required", FindingDef{ID: "a", Name: "A"}, "cwe_id is required"},
		{"self implies", FindingDef{ID: "a", Name: "A", CWEID: testCWE, Implies: []string{"a"}}, "implies lists the finding itself"},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.def.Validate()
			switch {
			case tc.err == "" && err != nil:
				t.Fatalf("unexpected error: %v", err)
			case tc.err != "" && (err == nil || !strings.Contains(err.Error(), tc.err)):
				t.Fatalf("got %v, want error containing %q", err, tc.err)
			}
		})
	}
}

func TestCatalog_MergeAndValidate(t *testing.T) {
	a, err := NewCatalog(FindingDef{ID: "a", Name: "A", CWEID: testCWE, Implies: []string{"b"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Validate(); err == nil || !strings.Contains(err.Error(), `implies unknown finding "b"`) {
		t.Fatalf("Validate: got %v", err)
	}
	b, _ := NewCatalog(FindingDef{ID: "b", Name: "B", CWEID: "CWE-2"})
	m, err := a.Merge(b)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Validate(); err != nil {
		t.Fatalf("merged Validate: %v", err)
	}
	if _, err := m.Merge(b); err == nil || !strings.Contains(err.Error(), "defined twice") {
		t.Fatalf("duplicate Merge: got %v", err)
	}
}

func TestCatalog_Resolve(t *testing.T) {
	c := testCatalog(t)
	if _, err := c.Resolve(CheckDef{ID: "x", Findings: []string{"missing"}}); err == nil || !strings.Contains(err.Error(), "unknown finding(s) missing") {
		t.Fatalf("Resolve: got %v", err)
	}
	def, err := c.Resolve(CheckDef{ID: "x", Findings: []string{testCheckFinding}})
	if err != nil || len(def.FindingDefs()) != 1 {
		t.Fatalf("Resolve: %v %#v", err, def)
	}
}

func TestNewCheck_PanicsOnUnresolvedFindings(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("expected panic")
		}
	}()
	NewCheck(CheckDef{ID: "x", Findings: []string{testCheckFinding}}, nil)
}
