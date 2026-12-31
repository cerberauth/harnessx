# harnessx

[![GitHub Workflow Status](https://img.shields.io/github/actions/workflow/status/cerberauth/harnessx/ci.yml?branch=main&label=core%20build&style=for-the-badge)](https://github.com/cerberauth/harnessx/actions/workflows/ci.yml)
![Latest version](https://img.shields.io/github/v/release/cerberauth/harnessx?sort=semver&style=for-the-badge)
![Codecov](https://img.shields.io/codecov/c/gh/cerberauth/harnessx?token=BD1WPXJDAW&style=for-the-badge)
[![GoDoc reference](https://img.shields.io/badge/godoc-reference-5272B4.svg?style=for-the-badge)](https://godoc.org/github.com/cerberauth/harnessx)

**harnessx** is a concurrent, dependency-aware check orchestration engine for Go. It lets you define a graph of checks with explicit dependencies, run them in parallel waves, and collect structured observations — without writing any scheduling or concurrency boilerplate. Common use cases include security scanning, compliance checks, health checks, and quality gates.

---

## Features

| Feature | Description |
|---|---|
| DAG scheduling | Checks are topologically sorted and executed in parallel waves |
| Two execution scopes | `ScopeGlobal` runs once per target; `ScopePerResource` fans out over discovered resources |
| Resource discovery | Global checks can emit `Resource` objects consumed by downstream per-resource checks |
| Conditional execution | Skip checks based on prior results using composable `Condition` predicates |
| Skip decisions | Skip a whole check or individual resources at runtime via `SkipAlways` / `SkipWhen` / `SkipResourceWhen` |
| Variants | Run one check definition as several attempt variants (e.g. `alg: none` casings) — sequential by default, or parallel |
| Bounded concurrency | Separate semaphores for level-wide and per-resource parallelism |
| Panic recovery | A panicking check is recorded as failed; the scan continues uninterrupted |
| Context cancellation | Full `context.Context` propagation with per-check timeouts |
| Reporter hooks | Real-time `OnCheckStart` / `OnCheckComplete` / `OnScanComplete` callbacks |
| Structured observations | Checks emit typed observations with title, description, evidence, and free-form metadata |
| Scenarios | Run named check subsets (REST scan, GraphQL scan) without executing all registered checks |
| Baseline comparison | Capture an expected response per resource and flag deviations, with pluggable comparison logic |
| Minimal dependencies | The root package needs only `golang.org/x/time` (for `probe`'s rate limiter); the YAML/TOML parsers and OpenTelemetry are compiled in only when you import `checkdef` / `reporters` |

---

## Installation

```bash
go get github.com/cerberauth/harnessx
```

Requires **Go 1.26+**.

---

## Quick Start

```go
package main

import (
    "context"
    "fmt"
    "net/http"

    "github.com/cerberauth/harnessx"
)

func main() {
    // 1. Describe the target.
    target := harnessx.Target{URL: "https://example.com", Host: "example.com"}

    // 2. Define checks.
    tlsCheck := harnessx.Check{
        ID:    "tls",
        Name:  "TLS configuration",
        Scope: harnessx.ScopeGlobal,
        Run: func(ctx context.Context, t harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
            resp, err := http.Get(t.URL)
            if err != nil || !resp.TLS.HandshakeComplete {
                return harnessx.Result{
                    Observations: []harnessx.Observation{{
                        Title: "TLS not negotiated",
                    }},
                }, nil
            }
            return harnessx.Result{}, nil
        },
    }

    headerCheck := harnessx.Check{
        ID:        "headers",
        Name:      "Security headers",
        Scope:     harnessx.ScopeGlobal,
        DependsOn: []harnessx.CheckID{"tls"},
        // Only runs if TLS passed cleanly.
        Conditions: []harnessx.Condition{harnessx.IfCheckPassed("tls")},
        Run: func(ctx context.Context, t harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
            resp, err := http.Get(t.URL)
            if err != nil {
                return harnessx.Result{}, err
            }
            var observations []harnessx.Observation
            if resp.Header.Get("Strict-Transport-Security") == "" {
                observations = append(observations, harnessx.Observation{
                    Title: "Missing HSTS header",
                })
            }
            return harnessx.Result{Observations: observations}, nil
        },
    }

    // 3. Create the engine and register checks.
    engine := harnessx.New(
        harnessx.WithMaxConcurrency(4),
        harnessx.WithChecks(tlsCheck, headerCheck),
    )

    // 4. Run the scan.
    summary, err := engine.Run(context.Background(), target)
    if err != nil {
        panic(err)
    }

    fmt.Printf("Executed: %d  Skipped: %d  Failed: %d\n",
        summary.Executed, summary.Skipped, summary.Failed)
    for _, o := range summary.Observations {
        fmt.Printf("%s: %s\n", o.Title, o.Description)
    }
}
```

---

## Concepts

### Checks

A `Check` is the fundamental unit of work. Each check has a unique `ID`, an execution `Scope`, and either a `Run` or `RunResource` function.

```go
type Check struct {
    ID          CheckID
    Name        string
    Description string
    Tags        []string

    // Dependency graph
    DependsOn  []CheckID
    Conditions []Condition // AND-evaluated; any false → skip

    // Skip control
    Skip SkipDecision // static/dynamic skip, optionally per-resource

    // Execution
    Scope       CheckScope     // ScopeGlobal or ScopePerResource
    Run         CheckFunc      // used when Scope == ScopeGlobal
    RunResource ResourceCheckFunc // used when Scope == ScopePerResource

    // Variants: run the same check definition once per variant instead
    // (mutually exclusive with Run/RunResource — see "Variants" below).
    Variants           []string
    VariantMode        VariantMode // VariantsSequential (default) or VariantsParallel
    RunVariant         VariantCheckFunc         // used when Scope == ScopeGlobal
    RunResourceVariant VariantResourceCheckFunc // used when Scope == ScopePerResource

    Timeout     time.Duration  // 0 → engine default (30s)
    Concurrency int            // per-resource parallelism; 0 → engine default
    Internal    bool           // plumbing check hidden from reporters and the summary
}
```

### Check Definitions

Hand-assembling `ID`, `Name`, `Description`, `Tags`, `DependsOn`, `Findings` and `Cost` in Go gets repetitive for a reusable check package. The `checkdef` subpackage parses that metadata from an embedded YAML, TOML, or JSON file instead:

```go
import "github.com/cerberauth/harnessx/checkdef"

type CheckDef = checkdef.CheckDef // ID, Name, Description, Tags, DependsOn, Findings, Confidence, Cost, Intrusive, Internal, Extra

func ParseCheckDefYAML(data []byte) (CheckDef, error)
func ParseCheckDefTOML(data []byte) (CheckDef, error)
func ParseCheckDefJSON(data []byte) (CheckDef, error)

// Panic (prefixed with pkg) instead of returning an error — for definitions embedded in the program.
func MustParseCheckDefYAML(pkg string, data []byte) CheckDef
func MustParseCheckDefTOML(pkg string, data []byte) CheckDef
func MustParseCheckDefJSON(pkg string, data []byte) CheckDef

func (d CheckDef) Validate() error // id required, no empty or self depends_on, valid findings and cost, ...
```

The parsers are strict: an unknown key (a typo such as `depend_on`) is an error rather than a silently dropped field, and the result is checked with `Validate`.

Each `MustParse*` panics (prefixed with `pkg`) on malformed input — definitions are typically parsed once at `init()` time from an `//go:embed`ded file, so a bad definition is a build-time bug, not a runtime error to recover from.

```yaml
# check.yaml
id: alg_none
name: "Algorithm None"
description: "Tests if the server accepts tokens with the algorithm set to 'none'."
tags:
  - algorithm
depends_on:
  - baseline
findings: [jwt-alg-none]
confidence: confirmed
cost:
  requests: 4
  weight: light
extra:
  custom_field: custom_value # def-specific fields this package doesn't model yet
```

`NewCheck` / `NewResourceCheck` turn a `CheckDef` plus a run function into a `harnessx.Check`, so a check only supplies what makes it different — the metadata fields are wired for you:

```go
func NewCheck(def CheckDef, run harnessx.CheckFunc, opts ...Option) harnessx.Check         // Scope: ScopeGlobal
func NewResourceCheck(def CheckDef, run harnessx.ResourceCheckFunc, opts ...Option) harnessx.Check // Scope: ScopePerResource

// Same wiring, but run is invoked once per WithVariants entry — see "Variants".
func NewVariantCheck(def CheckDef, run harnessx.VariantCheckFunc, opts ...Option) harnessx.Check                 // Scope: ScopeGlobal
func NewVariantResourceCheck(def CheckDef, run harnessx.VariantResourceCheckFunc, opts ...Option) harnessx.Check // Scope: ScopePerResource

func WithSkip(s harnessx.SkipDecision) Option
func WithConditions(c ...harnessx.Condition) Option
func WithTimeout(d time.Duration) Option
func WithConcurrency(n int) Option // NewResourceCheck / NewVariantResourceCheck only
func WithVariants(variants ...string) Option
func WithVariantMode(mode harnessx.VariantMode) Option // default VariantsSequential
```

```go
//go:embed check.yaml
var checkYAML []byte

var def = checkdef.MustParseCheckDefYAML("algnone", checkYAML)

var Check = checkdef.NewCheck(def, run,
    checkdef.WithSkip(harnessx.SkipWhen(func(ctx context.Context, t harnessx.Target, _ harnessx.ResultStore) string {
        if offline {
            return "requires live server"
        }
        return ""
    })),
)
```

`checkdef` is a separate package (in the same module) from root `harnessx`, so the YAML/TOML parsers are only compiled into binaries that import `checkdef`.

#### Findings

A check is not a finding. Findings are defined in their own files, with the classification, and loaded into a `checkdef.Catalog`; check definitions list the finding IDs they can report and are resolved against it:

```yaml
# findings/jwt-alg-none.yaml
id: jwt-alg-none
name: "JWT None Algorithm Accepted"
link: "https://example.com/vulnerabilities/jwt-alg-none"
cvss_vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N"
cvss_score: 9.3
cwe_id: "CWE-345"
capec_id: "CAPEC-31"
owasp: "API2:2023"
implies: []
```

```go
//go:embed findings/*.yaml
var files embed.FS

var Catalog = checkdef.MustLoadCatalog("findings", files, "findings/*.yaml")

var def = Catalog.MustParseCheckDefYAML("algnone", checkYAML)
```

`cvss.Score` computes the CVSS v4.0 score of a vector exactly as the [CerberAuth CVSS 4.0 calculator](https://www.cerberauth.com/tools/cvss-calculator/) does, and loading a finding fails when its `cvss_score` does not match its `cvss_vector`. Observations name their finding in `FindingID`, each `Result` reports every declared finding as `found`, `clean`, `covered` or `not_tested`, and `ScanSummary.Coverage` rolls them up per finding. `WithShortCircuit`, `WithBudget` and `Check.Intrusive` use findings and `Check.Cost` to skip redundant or expensive checks; see [Concepts](https://www.cerberauth.com/docs/harnessx/concepts/#findings).

#### Confidence

`Check.Confidence` (`confidence` in a check definition) says how sure the check's observations are:

| Level | Meaning |
|---|---|
| `confirmed` | Observed and verified (against a baseline, a callback, a cracked secret), or a plain fact of the response, such as a missing header |
| `firm` | Strong signal from one response, not verified |
| `tentative` | Heuristic, or a legitimate target could answer the same |
| empty | Unspecified, passes every filter |

The engine fills an observation's empty `Confidence` with its check's, except on informational observations, and a check can set it to raise or lower it for one observation. It belongs to the check rather than the finding, so several checks can report the same finding with different certainty. With short-circuit, or for an intrusive check, an observation less certain than a check's confidence does not cover it.

#### Proof

An observation can carry its decisive request and response in `Exchange`, and in `Baseline` the one it was compared to. `NewExchange` records them, bodies capped at `MaxExchangeBodySize`. They hold the credentials sent: redact them before writing a report. The reporters of this module do not write them.

A check whose verdict comes from comparing responses repeats the decisive request with `Confirm`: a verdict which does not hold is dropped, and one which cannot be repeated, after an error or a `429`, is at most `firm`. A check testing throttling or blocking uses `ConfirmVerdict`, where a `429` is an answer like any other. A `tentative` check passes its level to both, as an empty one is lowered to `firm`.

### Scopes

| Scope | Runs | Function |
|---|---|---|
| `ScopeGlobal` | Once per scan | `Run(ctx, target, store) (Result, error)` |
| `ScopePerResource` | Once per resource discovered so far | `RunResource(ctx, target, resource, store) (Result, error)` |

### Variants

Some checks are one exploit with several equivalent forms — a JWT `alg: none` bypass tried as `"none"`, `"NONE"`, `"None"`. Rather than registering three near-duplicate checks (same `ID`, `Skip`, `Conditions`, `DependsOn`), give a single check a `Variants` list and a variant-aware run function. The engine invokes it once per variant and merges the results back into one `Result`:

```go
algNone := harnessx.Check{
    ID:       "alg-none",
    Scope:    harnessx.ScopeGlobal,
    Variants: []string{"none", "NONE", "None"},
    RunVariant: func(ctx context.Context, t harnessx.Target, variant string, _ harnessx.ResultStore) (harnessx.Result, error) {
        if accepted := tryAlgNone(ctx, t, variant); accepted {
            return harnessx.Result{
                Observations: []harnessx.Observation{{Title: "server accepted alg=" + variant}},
            }, nil
        }
        return harnessx.Result{}, nil
    },
}
```

- `VariantMode` controls how variants run: `VariantsSequential` (the default, zero value) runs them one at a time in list order; `VariantsParallel` runs them concurrently.
- Each variant's outcome is recorded as an `Attempt` on the merged `Result.Attempts`, so a check that "found nothing" but tried five variants is distinguishable from one that never ran.
- `Observation.Variant` is auto-filled with the variant name when a variant's run function leaves it empty, so downstream reporters and the `Result.Observations` slice know which variant produced each finding.
- A panic in one variant is recovered and recorded on that variant's `Attempt.Err` — it does not abort the other variants.
- `ScopePerResource` checks use `RunResourceVariant` instead of `RunVariant`, and run every variant against every resource.
- Code outside the engine — a wrapper that fans a variant check out per resource, say — can call `harnessx.RunVariants(ctx, variants, mode, fn)` to get exactly this fan-out and merge. `Result.Err` is the first failing variant in list order (deterministic even in parallel mode), observations and resources are concatenated in list order, and a panicking variant becomes a `*ScanError` on its `Attempt`.

```go
type VariantCheckFunc func(ctx context.Context, target Target, variant string, store ResultStore) (Result, error)
type VariantResourceCheckFunc func(ctx context.Context, target Target, resource Resource, variant string, store ResultStore) (Result, error)

type VariantMode int
const (
    VariantsSequential VariantMode = iota // default
    VariantsParallel
)

type Attempt struct {
    Variant      string
    Observations []Observation
    Resources    []Resource
    Skipped      bool
    SkipReason   string
    Duration     time.Duration
    Data         any
    Err          error
}
```

`checkdef.NewVariantCheck` / `checkdef.NewVariantResourceCheck` wire a `CheckDef` plus a variant run function the same way `NewCheck` / `NewResourceCheck` do — see [Check Definitions](#check-definitions) above.

### Resource Discovery

A `ScopeGlobal` check can return a `Resources` slice in its result. Those resources are accumulated in the engine's store and made available to all subsequent `ScopePerResource` checks.

```go
crawl := harnessx.Check{
    ID:    "crawl",
    Scope: harnessx.ScopeGlobal,
    Run: func(ctx context.Context, t harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
        endpoints := discover(ctx, t.URL) // returns []Resource
        return harnessx.Result{Resources: endpoints}, nil
    },
}

probe := harnessx.Check{
    ID:          "probe",
    Scope:       harnessx.ScopePerResource,
    DependsOn:   []harnessx.CheckID{"crawl"},
    RunResource: func(ctx context.Context, t harnessx.Target, r harnessx.Resource, _ harnessx.ResultStore) (harnessx.Result, error) {
        // called once for each Resource returned by "crawl"
        return test(ctx, r), nil
    },
}
```

### Conditions

Conditions gate whether a check runs. All conditions in a check's `Conditions` slice must pass (AND semantics). Built-in predicates:

| Predicate | Description |
|---|---|
| `IfCheckPassed(id)` | Prior check completed with no observations and no error |
| `IfCheckObserved(id)` | Prior check produced at least one observation |
| `IfCheckSkipped(id)` | Prior check was skipped |
| `All(c1, c2, ...)` | All conditions must hold |
| `Any(c1, c2, ...)` | At least one condition must hold |
| `Not(c)` | Negates a condition |

```go
// Run "deep-probe" only if "detect" produced any observations.
deepProbe := harnessx.Check{
    ID:         "deep-probe",
    Scope:      harnessx.ScopeGlobal,
    DependsOn:  []harnessx.CheckID{"detect"},
    Conditions: []harnessx.Condition{
        harnessx.IfCheckObserved("detect"),
    },
    Run: ...,
}
```

### Skip Decisions

`Skip` gates whether a check (or, for `ScopePerResource` checks, an individual resource) runs at all — evaluated before `Conditions` and before the check function. A non-empty reason skips and records `Result.SkipReason`; reporters still receive `OnCheckComplete` for it.

```go
type SkipDecision struct { /* built via SkipAlways / SkipWhen / SkipResourceWhen */ }

func SkipAlways(reason string) SkipDecision
func SkipWhen(fn func(ctx context.Context, target Target, store ResultStore) string) SkipDecision
func SkipResourceWhen(fn func(ctx context.Context, target Target, resource Resource, store ResultStore) string) SkipDecision
```

- `SkipAlways` / `SkipWhen` are check-wide: for a `ScopePerResource` check, a non-empty reason skips the **entire check** once, before it fans out over resources.
- `SkipResourceWhen` is evaluated **once per resource**, so different resources on the same check can be skipped for different reasons (or not at all).
- If a check's `Skip` has no per-resource decision, per-resource evaluation falls back to the check-wide one.

```go
// Skip the whole check if the target isn't HTTPS.
tlsOnly := harnessx.Check{
    ID:   "hsts-header",
    Skip: harnessx.SkipWhen(func(ctx context.Context, t harnessx.Target, _ harnessx.ResultStore) string {
        if !strings.HasPrefix(t.URL, "https://") {
            return "target is not HTTPS"
        }
        return ""
    }),
    Run: ...,
}

// Skip only resources that opted out via metadata.
endpointAuth := harnessx.Check{
    ID:    "endpoint-auth",
    Scope: harnessx.ScopePerResource,
    Skip: harnessx.SkipResourceWhen(func(ctx context.Context, t harnessx.Target, r harnessx.Resource, _ harnessx.ResultStore) string {
        if r.Metadata["auth"] == "none" {
            return "endpoint declares no auth"
        }
        return ""
    }),
    RunResource: ...,
}
```

### Execution Model

1. Checks are validated and sorted into parallel **levels** via Kahn's topological sort.
2. All checks within a level execute concurrently, bounded by `WithMaxConcurrency`.
3. Each level receives a **frozen snapshot** of the result store taken before any check in that level starts — intra-level races are impossible by design.
4. `ScopePerResource` checks within a level fan out over all currently known resources, bounded by `WithMaxResourceConcurrency` (or the check's own `Concurrency` field).

### Scenarios

A `Scenario` groups a named set of checks to be executed together. Use `RunScenario` instead of `Run` to execute only that subset — the engine's registered checks are ignored.

```go
restScenario := harnessx.Scenario{
    ID:   "rest-api",
    Name: "REST API Scan",
    Checks: []harnessx.Check{discoveryCheck, authCheck, schemaCheck},
}

summary, err := engine.RunScenario(ctx, target, restScenario)
```

`RunScenario` also accepts the run options described under [Selecting checks for a run](#selecting-checks-for-a-run), so a scenario can be narrowed per call: `engine.RunScenario(ctx, target, restScenario, harnessx.WithExclude("schema-check"))`. Dependencies of the kept checks still run. `harnessx.FilterChecks(checks, opts...)` applies the same selection without running anything.

To share business logic across scenarios while varying the dependency order, define the `Run` function as a variable and reference it in multiple `Check` values with different `DependsOn` fields:

```go
var checkAuthFn harnessx.CheckFunc = func(...) (harnessx.Result, error) { ... }

// REST: auth after endpoint discovery
restAuth := harnessx.Check{ID: "rest-auth", DependsOn: []harnessx.CheckID{"rest-discovery"}, Run: checkAuthFn}

// GraphQL: same logic, wired after schema introspection
gqlAuth  := harnessx.Check{ID: "gql-auth",  DependsOn: []harnessx.CheckID{"gql-introspection"}, Run: checkAuthFn}
```

### Selecting checks for a run

`WithOnly` and `WithExclude` narrow a single `Engine.Run` call to a subset of the engine's registered checks, without touching the registration itself. Unlike `Scenario`, the dependency graph is still built from `Register`/`WithChecks` — dropping a check that another depends on fails with `ErrUnknownDependency`, same as `RunScenario`.

```go
// Only run these checks this time.
summary, err := engine.Run(ctx, target, harnessx.WithOnly("auth-check", "schema-check"))

// Run everything except these.
summary, err := engine.Run(ctx, target, harnessx.WithExclude("slow-check"))
```

`WithExclude` wins over `WithOnly` when both are passed and an ID appears in each.

#### Selecting by security metadata

The metadata `RunOption`s narrow a run by the classification of the findings a
check can report (a check is kept when one of its findings matches) instead of
by ID:

```go
// Critical findings only this run.
summary, err := engine.Run(ctx, target, harnessx.WithMinCVSSScore(9.0))

// Only checks mapped to specific OWASP API categories / CWEs.
summary, err := engine.Run(ctx, target,
    harnessx.WithOWASP("API2:2023", "API3:2023"),
    harnessx.WithCWEID("CWE-287"),
)

// Arbitrary predicate.
summary, err := engine.Run(ctx, target, harnessx.WithFilter(func(c harnessx.Check) bool {
    return !c.Intrusive
}))
```

Available: `WithFilter`, `WithMinCVSSScore`, `WithMaxCVSSScore`,
`WithCVSSScoreRange`, `WithCVSSVector`, `WithCWEID`, `WithCAPECID`, `WithOWASP`,
`WithFindingID`, `WithoutIntrusive`.
They are AND-combined with each other and with `WithOnly`; `WithCWEID` /
`WithCAPECID` / `WithOWASP` match case-insensitively against any of the values
passed. **Dependencies are never dropped by a metadata filter** — when a
selected check `DependsOn` a check that doesn't match, that dependency is pulled
back in so the graph stays valid. Only `WithExclude` removes a dependency.

### Reporter

Implement the `Reporter` interface to receive real-time events:

```go
type Reporter interface {
    OnScanStart(target Target, totalChecks int)
    OnCheckStart(check Check, target Target, resource *Resource)
    OnCheckComplete(result Result)
    OnScanComplete(summary ScanSummary)
}
```

`OnScanStart` fires before any check runs with the number of checks that will run — after run-option filtering and dependency closure — so use it to initialise a progress bar. A per-resource check counts once there, but `OnCheckStart`/`OnCheckComplete` fire once per resource; a reporter that also implements the optional `ResourcePlanReporter` gets the per-resource count:

```go
type ResourcePlanReporter interface {
    OnResourcesDiscovered(check Check, resources int)
}
```

It is called once per `ScopePerResource` check, just before it fans out, and not when the check is skipped for lack of resources. `OnScanComplete` is **always** called — even after a context cancellation or early error.

For a check with `Variants`, `OnCheckComplete` still fires once with the merged `Result` — inspect `Result.Attempts` to see the outcome of each variant individually (the built-in `OTelReporter` records one span event per attempt, tagged with its variant).

```go
engine := harnessx.New(
    harnessx.WithReporters(myReporter, otherReporter),
)
```

### Baseline Comparison

Baseline comparison detects the case where an endpoint's response *changes* in a way that indicates a bug — the canonical example being an endpoint that normally answers `401 Unauthorized` but, because of a broken authorization check, answers `200 OK` instead.

A `Baseline` is just a `Snapshot{StatusCode int, Header http.Header, Body []byte, Duration time.Duration, Data any, Truncated bool}` — by default only the status code is compared, but `Header`/`Body`/`Duration` carry the full response, and `Data` can carry anything else, for custom comparators to inspect.

```go
type Snapshot struct {
    StatusCode int
    Header     http.Header
    Body       []byte
    Duration   time.Duration
    Data       any
    Truncated  bool   // Body was cut at probe.DefaultMaxBodySize (10 MiB)
    BodyHash   uint64 // SimHash of Body, set by CaptureSnapshot
}
type Baseline = Snapshot

type BaselineSource func(ctx context.Context, target Target, resource Resource, store ResultStore) (Baseline, bool)
type BaselineComparator func(baseline, current Snapshot) []Observation
```

A baseline is obtained one of two ways:

- **Baseline probe** — a dedicated check captures the expected response at scan time and stores it via `NewCaptureBaselineCheck`; downstream checks read it back with `BaselineFromCheck(id)`.
- **Manual** — a fixed value via `StaticBaseline(b)`, or a per-resource value attached to `Resource.Data` at discovery time and read back with `BaselineFromResource()`.

`NewBaselineCheck` wires a `BaselineSource`, a `Capture` function, and an optional `Compare` (defaults to `CompareStatusCode`) into a normal `Check`:

```go
// Baseline captured once, at runtime, per resource.
probeCheck := harnessx.NewCaptureBaselineCheck(harnessx.CaptureBaselineCheckConfig{
    ID:        "baseline-probe",
    Name:      "Baseline Probe",
    DependsOn: []harnessx.CheckID{"discovery"}, // the check that discovers the resources
    Capture: func(ctx context.Context, t harnessx.Target, r harnessx.Resource, _ harnessx.ResultStore) (harnessx.Snapshot, error) {
        return captureUnauthenticated(ctx, r.URL) // your capture logic
    },
})

// Compared against a later, potentially malicious, attempt.
bypassCheck := harnessx.NewBaselineCheck(harnessx.BaselineCheckConfig{
    ID:        "auth-bypass",
    DependsOn: []harnessx.CheckID{"baseline-probe"},
    Baseline:  harnessx.BaselineFromCheck("baseline-probe"),
    Capture: func(ctx context.Context, t harnessx.Target, r harnessx.Resource, _ harnessx.ResultStore) (harnessx.Snapshot, error) {
        return captureWithForgedHeader(ctx, r.URL) // your capture logic
    },
    // Compare defaults to CompareStatusCode; override for custom semantics,
    // e.g. only flag a denied -> allowed transition:
    Compare: func(baseline, current harnessx.Snapshot) []harnessx.Observation {
        if baseline.StatusCode >= 400 && current.StatusCode < 300 {
            return []harnessx.Observation{{Title: "Authorization bypass"}}
        }
        return nil
    },
})
```

For targets with no per-resource dimension (a single token, a single endpoint), use the `ScopeGlobal` counterparts — `NewGlobalBaselineCheck`, `NewCaptureGlobalBaselineCheck`, `StaticGlobalBaseline`, `BaselineFromGlobalCheck` — same shape, minus the `Resource` param.

For checks that probe by swapping/omitting a credential (token, API key, session ID), `harnessx.ProbeAndCompareBaseline` takes a `probe.RequestBuilder` and skips the `Capture`/`Compare` wiring entirely:

```go
_, vulnerable, err := harnessx.ProbeAndCompareBaseline(ctx, p,
    func(ctx context.Context) (*http.Request, error) {
        return probe.NewRequest(ctx, http.MethodGet, resource.URL, nil, probe.WithBearerToken(forgedToken))
    }, store, "baseline-probe")
```

It builds the request via `probe.NewRequest` plus a named credential mutator (`WithBearerToken`, `WithBasicAuth`, `WithAPIKeyHeader`, `WithAPIKeyQuery`, `WithAuthCookie`, `WithFormCredential`), sends it via `probe.DoResponse` (response bodies are capped at 10 MiB; `Snapshot.Truncated` reports a cut body, `probe.WithMaxBodySize` changes the cap), and diffs the resulting `Snapshot` against the baseline stored under `"baseline-probe"`.

#### Soft 404s and richer comparators

Status-only comparison can't tell a real page from a catch-all/SPA route that answers `200` for every path (a "soft 404"). Capture a baseline from a path that certainly doesn't exist with `CaptureSnapshot`, then compare with a body-aware comparator:

```go
base, _ := harnessx.CaptureSnapshot(ctx, p, getRandomPath)           // e.g. GET /<random>
store := harnessx.NewStaticResultStore(harnessx.ResultData("baseline-probe", base))

_, exposed, _ := harnessx.ProbeAndCompareBaseline(ctx, p, getBackupZip, store, "baseline-probe",
    harnessx.CompareSimilarity(0.8))
```

| Comparator | Flags a deviation when |
|---|---|
| `CompareStatusCode` (default) | status code differs |
| `CompareStatusAndLength(tolerance)` | status differs, or body length moves outside ±`tolerance` of the baseline's (`0.1` = ±10%) |
| `CompareSimilarity(threshold)` | status differs, or the bodies' SimHash similarity (0..1) is below `threshold`; `0.8`–`0.95` is typical |

They are plain `BaselineComparator` values: pass one as `BaselineCheckConfig.Compare`, or pass any number to `ProbeAndCompareBaseline`, which reports a deviation if any of them does.

See the [Baseline Comparison guide](/guides/baseline) and [`examples/baseline-scan`](./examples/baseline-scan/main.go) for a full runnable scenario.

---

### Check Packs

A check pack is the set of checks a harnessx-based tool ships. Pack IDs are `<pack>.<snake_case>`, findings are `Observations`, plumbing checks are `Internal`, and the pack exposes one context constructor and one function returning its checks. `harnessx/embed` registers a pack in another engine, converting scope, scoping the store to the current resource and prefixing IDs:

```go
checks, err := embed.Checks(pack.Checks(), embed.Options{
    Scope:     harnessx.ScopePerResource,
    DependsOn: []harnessx.CheckID{"api.discover"},
    Context: func(ctx context.Context, target harnessx.Target, res *harnessx.Resource) (any, error) {
        return pack.NewContext(res.URL), nil
    },
})
```

See the [Check Packs guide](https://www.cerberauth.com/docs/harnessx/guides/check-packs/) and [`examples/check-pack`](./examples/check-pack/main.go).

### Out-of-band Callbacks

The `callback` package confirms that a target made an outbound request to a URL the scanner supplied (`jku` / `x5u` injection, SSRF). A built-in listener and a polling client for a user-run collector share one interface; `WaitReceived` returns as soon as the request arrives.

```go
l, _ := callback.Listen(ctx, callback.ListenerOptions{Addr: ":8089", PublicURL: "http://scanner.example.com:8089"})
u, id := l.NewToken("proxy.ssrf.open_forward_proxy", "")
// ... make the target request u ...
if hit, ok := callback.WaitReceived(ctx, l, id, 5*time.Second); ok {
    fmt.Println(hit) // GET /<id> from 203.0.113.7:51234 at ...
}
```

See the [Out-of-band Callbacks guide](https://www.cerberauth.com/docs/harnessx/guides/callback/) for the polling contract, network requirements and authorisation notice.

---

### Multiple Identities

`Target.Identities` carries named credential sets (`Name`, `Metadata` such as role or tenant, opaque `Data`). A check with `IdentityMode: IdentitiesEach` runs once per identity and one with `IdentityPairs` once per ordered pair, sharing the per-resource concurrency limit; `RequiresIdentities` skips a check when too few are configured. Each run is an `Attempt` with its `Identities`, and `GetForIdentity(store, id, resourceID, "alice")` reads it back. With no identities configured, nothing changes.

```go
bola := harnessx.Check{
    ID:           "api.bola",
    Scope:        harnessx.ScopePerResource,
    DependsOn:    []harnessx.CheckID{"api.capture"},
    IdentityMode: harnessx.IdentityPairs,
    RunResource: func(ctx context.Context, _ harnessx.Target, res harnessx.Resource, store harnessx.ResultStore) (harnessx.Result, error) {
        pair, _ := harnessx.IdentityPairFrom(ctx)
        owner, _ := harnessx.GetForIdentity(store, "api.capture", res.ID, pair.First.Name)
        other, _ := harnessx.GetForIdentity(store, "api.capture", res.ID, pair.Second.Name)
        return compare(owner, other), nil
    },
}
```

See the [Multiple Identities guide](https://www.cerberauth.com/docs/harnessx/guides/identities/) and [`examples/multi-identity`](./examples/multi-identity/main.go).

## Examples

- [Advanced Scan](./examples/advanced-scan/main.go): A comprehensive example demonstrating multi-level dependencies, resource discovery, custom conditions, and a pretty-printing reporter.
- [Multi-Scenario Scan](./examples/multi-scenario/main.go): REST API and GraphQL API scenarios sharing business logic with different dependency graphs. Select a scenario at runtime via CLI argument.
- [Baseline Scan](./examples/baseline-scan/main.go): Detects an authorization bypass by comparing live HTTP responses against a per-resource baseline — one captured at runtime, one defined manually.
- [Check Pack](./examples/check-pack/main.go): Embeds a small ScopeGlobal check pack in a host engine that runs it once per discovered endpoint, with an internal fetch check.
- [Multi-Identity](./examples/multi-identity/main.go): Captures every user's response for each object, then compares each ordered pair of users to detect broken object level authorization.

---

## API Reference

### Engine

```go
// New creates a new Engine with the given options.
func New(opts ...Option) *Engine

// Register adds checks to the engine. Returns ErrDuplicateCheckID if any ID conflicts.
func (e *Engine) Register(checks ...Check) error

// Checks returns the registered checks, in registration order.
func (e *Engine) Checks() []Check

// Run executes all registered checks against target, optionally narrowed
// by WithOnly / WithExclude for this call only.
// Always calls Reporter.OnScanComplete before returning.
func (e *Engine) Run(ctx context.Context, target Target, opts ...RunOption) (ScanSummary, error)

// WithOnly restricts a Run call to the given check IDs.
func WithOnly(ids ...CheckID) RunOption

// WithExclude removes the given check IDs from a Run call.
func WithExclude(ids ...CheckID) RunOption

// RunScenario executes only the checks in scenario against target.
// Ignores checks registered via Register or WithChecks.
// Always calls Reporter.OnScanComplete before returning.
func (e *Engine) RunScenario(ctx context.Context, target Target, scenario Scenario, opts ...RunOption) (ScanSummary, error)

// FilterChecks returns the checks selected by opts, with the same
// dependency closure Run and RunScenario apply.
func FilterChecks(checks []Check, opts ...RunOption) []Check
```

### Skip Decisions

```go
// SkipAlways always returns reason — the check (or resource) is always skipped.
func SkipAlways(reason string) SkipDecision

// SkipWhen evaluates fn once for the whole check.
func SkipWhen(fn func(ctx context.Context, target Target, store ResultStore) string) SkipDecision

// SkipResourceWhen evaluates fn once per resource, for ScopePerResource checks.
func SkipResourceWhen(fn func(ctx context.Context, target Target, resource Resource, store ResultStore) string) SkipDecision
```

### Baseline Comparison

```go
type Snapshot struct { StatusCode int; Header http.Header; Body []byte; Duration time.Duration; Data any; Truncated bool; BodyHash uint64 }
type Baseline = Snapshot

// BaselineSource resolves the baseline for a resource; ok=false skips the check.
type BaselineSource func(ctx context.Context, target Target, resource Resource, store ResultStore) (Baseline, bool)

func StaticBaseline(b Baseline) BaselineSource
func BaselineFromResource() BaselineSource
func BaselineFromCheck(id CheckID) BaselineSource

// BaselineComparator judges the baseline against a freshly captured snapshot.
type BaselineComparator func(baseline, current Snapshot) []Observation

// CompareStatusCode is the default BaselineComparator.
func CompareStatusCode(baseline, current Snapshot) []Observation

type BaselineCheckConfig struct {
    ID, Name, Description string
    DependsOn             []CheckID
    Baseline              BaselineSource
    Capture               func(ctx context.Context, target Target, resource Resource, store ResultStore) (Snapshot, error)
    Compare               BaselineComparator // nil -> CompareStatusCode
    Timeout               time.Duration
    Concurrency           int
}

// NewBaselineCheck builds a ScopePerResource Check from cfg.
func NewBaselineCheck(cfg BaselineCheckConfig) Check

// NewCaptureBaselineCheck builds a ScopePerResource Check that captures a
// Snapshot per resource and stores it as Result.Data — the "baseline probe".
func NewCaptureBaselineCheck(cfg CaptureBaselineCheckConfig) Check

// ScopeGlobal counterparts, for targets with no per-resource dimension.
type GlobalBaselineSource func(ctx context.Context, target Target, store ResultStore) (Baseline, bool)
type GlobalCapture func(ctx context.Context, target Target, store ResultStore) (Snapshot, error)

func StaticGlobalBaseline(b Baseline) GlobalBaselineSource
func BaselineFromGlobalCheck(id CheckID) GlobalBaselineSource

type GlobalBaselineCheckConfig struct {
    ID, Name, Description string
    DependsOn              []CheckID
    Baseline               GlobalBaselineSource
    Capture                GlobalCapture
    Compare                BaselineComparator // nil -> CompareStatusCode
    Timeout                time.Duration
}

func NewGlobalBaselineCheck(cfg GlobalBaselineCheckConfig) Check
func NewCaptureGlobalBaselineCheck(cfg CaptureGlobalBaselineCheckConfig) Check

// probe package: build a request from method+URL, then apply small
// composable mutators to it.
type RequestMutator func(*http.Request) error
type RequestBuilder func(ctx context.Context) (*http.Request, error)

func NewRequest(ctx context.Context, method, target string, body io.Reader, mutators ...RequestMutator) (*http.Request, error)
func WithHeader(name, value string) RequestMutator
func WithCookie(cookie *http.Cookie) RequestMutator
func WithQuery(name, value string) RequestMutator

// Named credential mutators — one per auth use case.
func WithBearerToken(token string) RequestMutator
func WithBasicAuth(username, password string) RequestMutator
func WithAPIKeyHeader(name, value string) RequestMutator
func WithAPIKeyQuery(name, value string) RequestMutator
func WithAuthCookie(name, value string) RequestMutator
func WithFormCredential(name, value string) RequestMutator

// Runtime-chosen credential placement (header, cookie, query or body).
// NewCredentialRequest builds a fresh GET carrying only the credential.
// ApplyCredential places it on a request you already built, returning a copy that
// keeps your method, URL, headers, cookies and body; the original is not modified.
// loc.In == "body" replaces the body with a urlencoded form and switches to POST.
func NewCredentialRequest(ctx context.Context, target, value string, loc CredentialLocation) (*http.Request, error)
func ApplyCredential(req *http.Request, value string, loc CredentialLocation) (*http.Request, error)

// NewRequestFromResource builds a request for r, defaulting to GET when
// r.Method is empty.
func NewRequestFromResource(ctx context.Context, r Resource, mutators ...probe.RequestMutator) (*http.Request, error)

// ProbeAndCompareBaseline sends the request returned by build via probe.DoResponse,
// and compares the resulting Snapshot against the baseline stored under baselineID.
func ProbeAndCompareBaseline(ctx context.Context, client probe.Doer, build probe.RequestBuilder, store ResultStore, baselineID CheckID, comparators ...BaselineComparator) (Snapshot, bool, error)

// CaptureSnapshot sends the request from build through client (a *probe.Probe or
// a plain *http.Client) and returns it as a Snapshot.
func CaptureSnapshot(ctx context.Context, client probe.Doer, build probe.RequestBuilder, opts ...probe.DoOption) (Snapshot, error)

// CompareStatusAndLength flags a status change or a body length outside ±tolerance.
func CompareStatusAndLength(tolerance float64) BaselineComparator

// CompareSimilarity flags a status change or a body SimHash similarity below threshold.
func CompareSimilarity(threshold float64) BaselineComparator
```

### Variants

```go
type VariantCheckFunc func(ctx context.Context, target Target, variant string, store ResultStore) (Result, error)
type VariantResourceCheckFunc func(ctx context.Context, target Target, resource Resource, variant string, store ResultStore) (Result, error)

type VariantMode int
const (
    VariantsSequential VariantMode = iota // default: variants run one at a time, in order
    VariantsParallel                      // variants run concurrently
)

// RunVariants calls fn once per variant and merges the outcomes into one
// Result, exactly as the engine does for a check with Variants.
func RunVariants(ctx context.Context, variants []string, mode VariantMode, fn func(context.Context, string) (Result, error)) Result

// Attempt records the outcome of a single variant run.
type Attempt struct {
    Variant      string
    Observations []Observation
    Resources    []Resource
    Skipped      bool
    SkipReason   string
    Duration     time.Duration
    Data         any
    Err          error
}

// checkdef helpers, same wiring as NewCheck / NewResourceCheck.
func checkdef.NewVariantCheck(def CheckDef, run harnessx.VariantCheckFunc, opts ...checkdef.Option) harnessx.Check
func checkdef.NewVariantResourceCheck(def CheckDef, run harnessx.VariantResourceCheckFunc, opts ...checkdef.Option) harnessx.Check
func checkdef.WithVariants(variants ...string) checkdef.Option
func checkdef.WithVariantMode(mode harnessx.VariantMode) checkdef.Option
```

### Options

| Option | Default | Description |
|---|---|---|
| `WithMaxConcurrency(n)` | `runtime.NumCPU()` | Maximum checks running concurrently within a level |
| `WithMaxResourceConcurrency(n)` | `runtime.NumCPU()` | Default maximum resource goroutines per check |
| `WithDefaultTimeout(d)` | `30s` | Per-check timeout when `Check.Timeout` is zero |
| `WithReporters(reporters...)` | `NoopReporter` | Real-time event callbacks (multiple reporters supported) |
| `WithChecks(checks...)` | — | Register checks at construction time |
| `WithResourceMerge(fn)` | `KeepFirstResource` | Which version to keep when two checks discover the same resource ID (`KeepFirstResource`, `KeepLastResource`, or your own) |

Per call, `WithRunReporters(reporters...)` gives one `Run` or `RunScenario` its own reporters, replacing the engine's (and `Scenario.Reporters`). The `reporters` package ships `TextReporter` (human-readable lines), `JSONReporter` (JSON Lines) and `OTelReporter` (OpenTelemetry spans and metrics).

### Errors

| Error | Meaning |
|---|---|
| `ErrNoChecks` | `Run` was called with no checks registered |
| `ErrDuplicateCheckID` | Two checks share the same `CheckID` |
| `ErrUnknownDependency` | A `DependsOn` entry references a non-existent check |
| `ErrCycleDetected` | The dependency graph contains a cycle |
| `*ScanError` | A check's `Run`/`RunResource` returned an error or panicked |

---

## License

This repository is licensed under the [MIT License](https://github.com/cerberauth/harnessx/blob/main/LICENSE) @ [CerberAuth](https://www.cerberauth.com/).

