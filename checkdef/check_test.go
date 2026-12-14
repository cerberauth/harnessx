package checkdef

import (
	"context"
	"testing"
	"time"

	"github.com/cerberauth/harnessx"
)

func TestNewCheck(t *testing.T) {
	def := testCatalog(t).MustResolve("checkdef_test", wantTestCheckDef())
	run := func(_ context.Context, _ harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
		return harnessx.Result{}, nil
	}

	check := NewCheck(def, run)

	if check.ID != harnessx.CheckID(def.ID) {
		t.Errorf("ID: want %q, got %q", def.ID, check.ID)
	}
	if check.Name != def.Name {
		t.Errorf("Name: want %q, got %q", def.Name, check.Name)
	}
	if check.Description != def.Description {
		t.Errorf("Description: want %q, got %q", def.Description, check.Description)
	}
	if len(check.Findings) != 1 || check.Findings[0].ID != testCheckFinding || check.Findings[0].CVSSScore != 9.3 {
		t.Errorf("Findings: want the resolved %q, got %#v", testCheckFinding, check.Findings)
	}
	if check.Cost != (harnessx.Cost{Requests: testCheckRequests, Weight: harnessx.WeightLight}) || !check.Intrusive {
		t.Errorf("Cost/Intrusive: got %#v/%v", check.Cost, check.Intrusive)
	}
	if len(check.DependsOn) != len(def.DependsOn) {
		t.Fatalf("DependsOn: want %d entries, got %d", len(def.DependsOn), len(check.DependsOn))
	}
	if check.Scope != harnessx.ScopeGlobal {
		t.Errorf("Scope: want ScopeGlobal, got %v", check.Scope)
	}
	if check.Run == nil {
		t.Error("Run: want non-nil")
	}
	if check.RunResource != nil {
		t.Error("RunResource: want nil on a NewCheck")
	}
}

func TestNewCheck_Options(t *testing.T) {
	def := testCatalog(t).MustResolve("checkdef_test", wantTestCheckDef())
	run := func(_ context.Context, _ harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
		return harnessx.Result{}, nil
	}
	skip := harnessx.SkipAlways("disabled")
	cond := harnessx.IfCheckSkipped("baseline")

	check := NewCheck(def, run,
		WithSkip(skip),
		WithConditions(cond),
		WithTimeout(5*time.Second),
	)

	if got := check.Skip.Eval(context.Background(), harnessx.Target{}, harnessx.NewStaticResultStore()); got != "disabled" {
		t.Errorf("Skip: want %q, got %q", "disabled", got)
	}
	if len(check.Conditions) != 1 {
		t.Errorf("Conditions: want 1, got %d", len(check.Conditions))
	}
	if check.Timeout != 5*time.Second {
		t.Errorf("Timeout: want 5s, got %v", check.Timeout)
	}
}

func TestNewResourceCheck(t *testing.T) {
	def := testCatalog(t).MustResolve("checkdef_test", wantTestCheckDef())
	run := func(_ context.Context, _ harnessx.Target, _ harnessx.Resource, _ harnessx.ResultStore) (harnessx.Result, error) {
		return harnessx.Result{}, nil
	}

	check := NewResourceCheck(def, run, WithConcurrency(4))

	if check.Scope != harnessx.ScopePerResource {
		t.Errorf("Scope: want ScopePerResource, got %v", check.Scope)
	}
	if check.RunResource == nil {
		t.Error("RunResource: want non-nil")
	}
	if check.Run != nil {
		t.Error("Run: want nil on a NewResourceCheck")
	}
	if check.Concurrency != 4 {
		t.Errorf("Concurrency: want 4, got %d", check.Concurrency)
	}
}

func TestNewVariantCheck(t *testing.T) {
	def := testCatalog(t).MustResolve("checkdef_test", wantTestCheckDef())
	run := func(_ context.Context, _ harnessx.Target, _ string, _ harnessx.ResultStore) (harnessx.Result, error) {
		return harnessx.Result{}, nil
	}

	check := NewVariantCheck(def, run, WithVariants("none", "NONE", "None"))

	if check.Scope != harnessx.ScopeGlobal {
		t.Errorf("Scope: want ScopeGlobal, got %v", check.Scope)
	}
	if check.RunVariant == nil {
		t.Error("RunVariant: want non-nil")
	}
	if check.Run != nil {
		t.Error("Run: want nil on a NewVariantCheck")
	}
	if len(check.Variants) != 3 {
		t.Fatalf("Variants: want 3, got %d", len(check.Variants))
	}
	if check.VariantMode != harnessx.VariantsSequential {
		t.Errorf("VariantMode: want VariantsSequential (default), got %v", check.VariantMode)
	}
}

func TestNewVariantCheck_ParallelMode(t *testing.T) {
	def := testCatalog(t).MustResolve("checkdef_test", wantTestCheckDef())
	run := func(_ context.Context, _ harnessx.Target, _ string, _ harnessx.ResultStore) (harnessx.Result, error) {
		return harnessx.Result{}, nil
	}

	check := NewVariantCheck(def, run,
		WithVariants("none", "NONE"),
		WithVariantMode(harnessx.VariantsParallel),
	)

	if check.VariantMode != harnessx.VariantsParallel {
		t.Errorf("VariantMode: want VariantsParallel, got %v", check.VariantMode)
	}
}

func TestNewVariantResourceCheck(t *testing.T) {
	def := testCatalog(t).MustResolve("checkdef_test", wantTestCheckDef())
	run := func(_ context.Context, _ harnessx.Target, _ harnessx.Resource, _ string, _ harnessx.ResultStore) (harnessx.Result, error) {
		return harnessx.Result{}, nil
	}

	check := NewVariantResourceCheck(def, run, WithVariants("v1", "v2"), WithConcurrency(4))

	if check.Scope != harnessx.ScopePerResource {
		t.Errorf("Scope: want ScopePerResource, got %v", check.Scope)
	}
	if check.RunResourceVariant == nil {
		t.Error("RunResourceVariant: want non-nil")
	}
	if check.RunResource != nil {
		t.Error("RunResource: want nil on a NewVariantResourceCheck")
	}
	if len(check.Variants) != 2 {
		t.Fatalf("Variants: want 2, got %d", len(check.Variants))
	}
	if check.Concurrency != 4 {
		t.Errorf("Concurrency: want 4, got %d", check.Concurrency)
	}
}

func TestNewCheck_Internal(t *testing.T) {
	def := MustParseCheckDefYAML("internal", []byte("id: pack.fetch\nname: Fetch\ninternal: true\n"))
	check := NewCheck(def, func(context.Context, harnessx.Target, harnessx.ResultStore) (harnessx.Result, error) {
		return harnessx.Result{}, nil
	})
	if !check.Internal {
		t.Error("Internal not carried from the definition")
	}
}

func TestNewResourceCheck_IdentityOptions(t *testing.T) {
	check := NewResourceCheck(testCatalog(t).MustResolve("checkdef_test", wantTestCheckDef()), func(context.Context, harnessx.Target, harnessx.Resource, harnessx.ResultStore) (harnessx.Result, error) {
		return harnessx.Result{}, nil
	}, WithIdentityMode(harnessx.IdentityPairs), WithRequiresIdentities(3))
	if check.IdentityMode != harnessx.IdentityPairs || check.RequiresIdentities != 3 {
		t.Errorf("IdentityMode = %v, RequiresIdentities = %d", check.IdentityMode, check.RequiresIdentities)
	}
}
