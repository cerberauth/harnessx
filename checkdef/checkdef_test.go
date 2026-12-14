package checkdef

import (
	"reflect"
	"testing"

	"github.com/cerberauth/harnessx"
)

const testCheckID1 = "check-1"

func TestCheckDef_DependsOnIDs(t *testing.T) {
	tests := []struct {
		name      string
		dependsOn []string
		expected  []harnessx.CheckID
	}{
		{
			name:      "empty depends on",
			dependsOn: []string{},
			expected:  []harnessx.CheckID{},
		},
		{
			name:      "nil depends on",
			dependsOn: nil,
			expected:  []harnessx.CheckID{},
		},
		{
			name:      "multiple items",
			dependsOn: []string{testCheckID1, "check-2"},
			expected:  []harnessx.CheckID{"check-1", "check-2"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := CheckDef{DependsOn: tt.dependsOn}
			got := d.DependsOnIDs()
			if !reflect.DeepEqual(got, tt.expected) {
				t.Errorf("want %#v, got %#v", tt.expected, got)
			}
		})
	}
}

func TestCheckDef_WithSetters(t *testing.T) {
	orig := CheckDef{
		Name: "orig",
	}

	got := orig.
		WithName("new name").
		WithDescription("new description").
		WithTags("a", "b").
		WithDependsOn(testCheckID1).
		WithFindings("f1").
		WithCost(3, harnessx.WeightHeavy).
		WithIntrusive(true).
		WithExtra(map[string]any{"k": "v"})

	want := CheckDef{
		Name:        "new name",
		Description: "new description",
		Tags:        []string{"a", "b"},
		DependsOn:   []string{testCheckID1},
		Findings:    []string{"f1"},
		Cost:        CostDef{Requests: 3, Weight: "heavy"},
		Intrusive:   true,
		Extra:       map[string]any{"k": "v"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("want %#v, got %#v", want, got)
	}

	if orig.Name != "orig" || orig.Findings != nil {
		t.Errorf("WithX must not mutate the receiver, orig changed: %#v", orig)
	}
}
