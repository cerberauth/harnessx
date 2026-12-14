package checkdef

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"path"
	"slices"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"
	"go.yaml.in/yaml/v3"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/cvss"
)

// FindingDef is the declarative form of a harnessx.Finding: a weakness with
// its classification, loaded from a finding definition file. Link is its
// documentation page.
type FindingDef struct {
	ID          string   `yaml:"id" toml:"id" json:"id"`
	Name        string   `yaml:"name" toml:"name" json:"name"`
	Description string   `yaml:"description" toml:"description" json:"description"`
	Link        string   `yaml:"link" toml:"link" json:"link"`
	CVSSVector  string   `yaml:"cvss_vector" toml:"cvss_vector" json:"cvss_vector"`
	CVSSScore   float64  `yaml:"cvss_score" toml:"cvss_score" json:"cvss_score"`
	CWEID       string   `yaml:"cwe_id" toml:"cwe_id" json:"cwe_id"`
	CAPECID     string   `yaml:"capec_id" toml:"capec_id" json:"capec_id"`
	OWASP       string   `yaml:"owasp" toml:"owasp" json:"owasp"`
	Tags        []string `yaml:"tags" toml:"tags" json:"tags"`
	Implies     []string `yaml:"implies" toml:"implies" json:"implies"`
}

// Validate reports every problem that makes d unusable: an empty ID, name or
// CWE, a score outside [0, 10] or that does not match its vector (see
// ValidateCVSS), or an empty or self-referencing implies entry.
func (d FindingDef) Validate() error {
	var errs []error
	if strings.TrimSpace(d.ID) == "" {
		errs = append(errs, errors.New("id is required"))
	}
	if strings.TrimSpace(d.Name) == "" {
		errs = append(errs, errors.New("name is required"))
	}
	if strings.TrimSpace(d.CWEID) == "" {
		errs = append(errs, errors.New("cwe_id is required"))
	}
	if math.IsNaN(d.CVSSScore) || d.CVSSScore < 0 || d.CVSSScore > 10 {
		errs = append(errs, fmt.Errorf("cvss_score %v is outside [0, 10]", d.CVSSScore))
	} else if err := d.ValidateCVSS(); err != nil {
		errs = append(errs, err)
	}
	for _, id := range d.Implies {
		switch {
		case strings.TrimSpace(id) == "":
			errs = append(errs, errors.New("implies has an empty entry"))
		case id == d.ID:
			errs = append(errs, fmt.Errorf("implies lists the finding itself (%q)", id))
		}
	}
	for _, tag := range d.Tags {
		if strings.TrimSpace(tag) == "" {
			errs = append(errs, errors.New("tags has an empty entry"))
			break
		}
	}
	return errors.Join(errs...)
}

// ValidateCVSS checks that CVSSVector is a valid CVSS v4.0 vector and that
// CVSSScore is the score the FIRST calculator gives it. A definition without
// a vector must have a zero score.
func (d FindingDef) ValidateCVSS() error {
	if d.CVSSVector == "" {
		if d.CVSSScore != 0 {
			return fmt.Errorf("finding %q: cvss_score %v without cvss_vector", d.ID, d.CVSSScore)
		}
		return nil
	}
	score, err := cvss.Score(d.CVSSVector)
	if err != nil {
		return fmt.Errorf("finding %q: %w", d.ID, err)
	}
	if math.Abs(score-d.CVSSScore) > 1e-9 {
		return fmt.Errorf("finding %q: cvss_score %v does not match %s, which scores %v", d.ID, d.CVSSScore, d.CVSSVector, score)
	}
	return nil
}

// Finding converts d to a harnessx.Finding.
func (d FindingDef) Finding() harnessx.Finding {
	implies := make([]harnessx.FindingID, len(d.Implies))
	for i, id := range d.Implies {
		implies[i] = harnessx.FindingID(id)
	}
	return harnessx.Finding{
		ID:          harnessx.FindingID(d.ID),
		Name:        d.Name,
		Description: d.Description,
		Link:        d.Link,
		CVSSVector:  d.CVSSVector,
		CVSSScore:   d.CVSSScore,
		CWEID:       d.CWEID,
		CAPECID:     d.CAPECID,
		OWASP:       d.OWASP,
		Tags:        slices.Clone(d.Tags),
		Implies:     implies,
	}
}

// ParseFindingDefYAML decodes and validates a YAML finding definition.
// Unknown keys are an error.
func ParseFindingDefYAML(data []byte) (FindingDef, error) {
	var def FindingDef
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&def); err != nil && !errors.Is(err, io.EOF) {
		return FindingDef{}, err
	}
	return validated(def)
}

// ParseFindingDefJSON decodes and validates a JSON finding definition.
// Unknown keys and trailing data are an error.
func ParseFindingDefJSON(data []byte) (FindingDef, error) {
	var def FindingDef
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&def); err != nil {
		return FindingDef{}, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return FindingDef{}, errors.New("unexpected data after the JSON document")
	}
	return validated(def)
}

// ParseFindingDefTOML decodes and validates a TOML finding definition.
// Unknown keys are an error.
func ParseFindingDefTOML(data []byte) (FindingDef, error) {
	var def FindingDef
	md, err := toml.Decode(string(data), &def)
	if err != nil {
		return FindingDef{}, err
	}
	if undecoded := md.Undecoded(); len(undecoded) > 0 {
		keys := make([]string, len(undecoded))
		for i, k := range undecoded {
			keys[i] = k.String()
		}
		return FindingDef{}, fmt.Errorf("unknown key(s): %s", strings.Join(keys, ", "))
	}
	return validated(def)
}

func validated(def FindingDef) (FindingDef, error) {
	if err := def.Validate(); err != nil {
		return FindingDef{}, fmt.Errorf("invalid finding definition: %w", err)
	}
	return def, nil
}

// Catalog is a set of finding definitions, keyed by ID, that check
// definitions are resolved against.
type Catalog struct {
	defs map[string]FindingDef
}

// NewCatalog builds a Catalog from defs. Every definition is validated, and
// an ID may appear only once.
func NewCatalog(defs ...FindingDef) (*Catalog, error) {
	c := &Catalog{defs: make(map[string]FindingDef, len(defs))}
	var errs []error
	for _, d := range defs {
		if err := d.Validate(); err != nil {
			errs = append(errs, fmt.Errorf("finding %q: %w", d.ID, err))
			continue
		}
		if _, dup := c.defs[d.ID]; dup {
			errs = append(errs, fmt.Errorf("finding %q is defined twice", d.ID))
			continue
		}
		c.defs[d.ID] = d
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return c, nil
}

// LoadCatalog parses every file of fsys matching pattern (path.Match syntax,
// e.g. "findings/*.yaml"), by extension: .yaml/.yml, .json or .toml.
func LoadCatalog(fsys fs.FS, pattern string) (*Catalog, error) {
	files, err := fs.Glob(fsys, pattern)
	if err != nil {
		return nil, err
	}
	defs := make([]FindingDef, 0, len(files))
	for _, name := range files {
		data, err := fs.ReadFile(fsys, name)
		if err != nil {
			return nil, err
		}
		var def FindingDef
		switch path.Ext(name) {
		case ".yaml", ".yml":
			def, err = ParseFindingDefYAML(data)
		case ".json":
			def, err = ParseFindingDefJSON(data)
		case ".toml":
			def, err = ParseFindingDefTOML(data)
		default:
			err = fmt.Errorf("unsupported extension %q", path.Ext(name))
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		defs = append(defs, def)
	}
	return NewCatalog(defs...)
}

// MustLoadCatalog is LoadCatalog for definitions embedded in the program. It
// panics, prefixed with pkg, on any error.
func MustLoadCatalog(pkg string, fsys fs.FS, pattern string) *Catalog {
	c, err := LoadCatalog(fsys, pattern)
	if err != nil {
		panic(pkg + ": failed to load findings: " + err.Error())
	}
	return c
}

// Merge returns a Catalog with the definitions of c and others. An ID defined
// in more than one is an error.
func (c *Catalog) Merge(others ...*Catalog) (*Catalog, error) {
	all := c.All()
	for _, o := range others {
		all = append(all, o.All()...)
	}
	return NewCatalog(all...)
}

// MustMerge is Merge that panics, prefixed with pkg, on error.
func (c *Catalog) MustMerge(pkg string, others ...*Catalog) *Catalog {
	m, err := c.Merge(others...)
	if err != nil {
		panic(pkg + ": failed to merge findings: " + err.Error())
	}
	return m
}

// Get returns the definition of id.
func (c *Catalog) Get(id string) (FindingDef, bool) {
	if c == nil {
		return FindingDef{}, false
	}
	d, ok := c.defs[id]
	return d, ok
}

// All returns every definition, ordered by ID.
func (c *Catalog) All() []FindingDef {
	if c == nil {
		return nil
	}
	out := make([]FindingDef, 0, len(c.defs))
	for _, d := range c.defs {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Validate reports implies entries that name a finding missing from c.
func (c *Catalog) Validate() error {
	var errs []error
	for _, d := range c.All() {
		for _, id := range d.Implies {
			if _, ok := c.defs[id]; !ok {
				errs = append(errs, fmt.Errorf("finding %q implies unknown finding %q", d.ID, id))
			}
		}
	}
	return errors.Join(errs...)
}

// Resolve returns def with the definitions of its findings attached, as
// NewCheck needs them. Every finding ID must be in c.
func (c *Catalog) Resolve(def CheckDef) (CheckDef, error) {
	resolved := make([]FindingDef, 0, len(def.Findings))
	var missing []string
	for _, id := range def.Findings {
		f, ok := c.Get(id)
		if !ok {
			missing = append(missing, id)
			continue
		}
		resolved = append(resolved, f)
	}
	if len(missing) > 0 {
		return CheckDef{}, fmt.Errorf("check %q: unknown finding(s) %s", def.ID, strings.Join(missing, ", "))
	}
	def.resolved = resolved
	return def, nil
}

// MustParseCheckDefYAML parses a YAML check definition, like the package
// function, and resolves its findings against c. It panics, prefixed with
// pkg, on any error.
func (c *Catalog) MustParseCheckDefYAML(pkg string, data []byte) CheckDef {
	def, err := c.Resolve(MustParseCheckDefYAML(pkg, data))
	if err != nil {
		panic(pkg + ": " + err.Error())
	}
	return def
}

// MustResolve is Resolve that panics, prefixed with pkg, on error.
func (c *Catalog) MustResolve(pkg string, def CheckDef) CheckDef {
	def, err := c.Resolve(def)
	if err != nil {
		panic(pkg + ": " + err.Error())
	}
	return def
}
