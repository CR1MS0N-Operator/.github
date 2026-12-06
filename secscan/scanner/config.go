package scanner

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// DefaultConfigPath is where a repository keeps its scan configuration.
const DefaultConfigPath = ".security/secscan.json"

// Config is the per-repository configuration. Every field is optional; the
// zero value scans everything with every rule and fails on high.
type Config struct {
	// Exclude lists path globs (with ** for any depth) that are not scanned.
	Exclude []string `json:"exclude,omitempty"`
	// DisableRules turns rules off for this repository. Every entry needs a
	// reason, recorded in the report, so a disabled rule is a visible decision.
	DisableRules []Decision `json:"disable_rules,omitempty"`
	// SeverityOverrides re-rates a rule for this repository's real exposure.
	SeverityOverrides map[string]string `json:"severity_overrides,omitempty"`
	// FailOn is the lowest severity that makes the scan exit non-zero.
	FailOn string `json:"fail_on,omitempty"`
	// Baseline is a file of accepted findings, relative to the scan root.
	Baseline string `json:"baseline,omitempty"`
	// ScanDocs and ScanTests apply every rule, not only the secrets rules, to
	// documentation and test files.
	ScanDocs  bool `json:"scan_docs,omitempty"`
	ScanTests bool `json:"scan_tests,omitempty"`
	// MaxFileBytes skips larger files; 0 means 2 MiB.
	MaxFileBytes int64 `json:"max_file_bytes,omitempty"`
}

// Decision is a rule that a repository turned off, and why.
type Decision struct {
	Rule   string `json:"rule"`
	Reason string `json:"reason"`
}

// BaselineEntry is one accepted finding. It matches on fingerprint, which
// survives line moves but not a change to the matched text.
type BaselineEntry struct {
	Fingerprint string `json:"fingerprint"`
	Rule        string `json:"rule"`
	Path        string `json:"path"`
	Reason      string `json:"reason"`
	Owner       string `json:"owner,omitempty"`
	Expires     string `json:"expires,omitempty"`
}

// Baseline is the file named by Config.Baseline.
type Baseline struct {
	Accepted []BaselineEntry `json:"accepted"`
}

var defaultExcludes = []string{
	".git/**", "**/node_modules/**", "**/vendor/**", "**/.next/**", "**/dist/**",
	"**/build/**", "**/target/**", "**/*.min.js", "**/*.map", "**/*.lock",
	"**/package-lock.json", "**/go.sum",
}

// LoadConfig reads path. A missing file is not an error when the path is the
// default, so a repository can be scanned before it carries a config.
func LoadConfig(path string, required bool) (Config, error) {
	var c Config
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) && !required {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return c, fmt.Errorf("%s: %w", path, err)
	}
	return c, c.validate()
}

func (c Config) validate() error {
	known := map[string]bool{}
	for _, r := range Rules {
		known[r.ID] = true
	}
	for _, d := range c.DisableRules {
		if !known[d.Rule] {
			return fmt.Errorf("disable_rules: unknown rule %q", d.Rule)
		}
		if strings.TrimSpace(d.Reason) == "" {
			return fmt.Errorf("disable_rules: %s has no reason", d.Rule)
		}
	}
	for id, s := range c.SeverityOverrides {
		if !known[id] {
			return fmt.Errorf("severity_overrides: unknown rule %q", id)
		}
		if _, err := ParseSeverity(s); err != nil {
			return fmt.Errorf("severity_overrides: %s: %w", id, err)
		}
	}
	if c.FailOn != "" {
		if _, err := ParseSeverity(c.FailOn); err != nil {
			return fmt.Errorf("fail_on: %w", err)
		}
	}
	for _, g := range c.Exclude {
		if _, err := globRegexp(g); err != nil {
			return fmt.Errorf("exclude: %w", err)
		}
	}
	return nil
}

// LoadBaseline reads the baseline file; every entry needs a reason.
func LoadBaseline(path string) (Baseline, error) {
	var b Baseline
	raw, err := os.ReadFile(path)
	if err != nil {
		return b, err
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b); err != nil {
		return b, fmt.Errorf("%s: %w", path, err)
	}
	for _, e := range b.Accepted {
		if e.Fingerprint == "" || strings.TrimSpace(e.Reason) == "" {
			return b, fmt.Errorf("%s: every accepted entry needs a fingerprint and a reason", path)
		}
	}
	return b, nil
}

// globRegexp turns a slash-separated glob into an anchored regexp:
// ** matches any number of path segments, * and ? stay within one segment.
func globRegexp(glob string) (*regexp.Regexp, error) {
	glob = filepath.ToSlash(glob)
	var b strings.Builder
	b.WriteString("^")
	for i := 0; i < len(glob); i++ {
		ch := glob[i]
		switch {
		case ch == '*' && i+1 < len(glob) && glob[i+1] == '*':
			i++
			if i+1 < len(glob) && glob[i+1] == '/' {
				i++
				b.WriteString("(?:.*/)?")
			} else {
				b.WriteString(".*")
			}
		case ch == '*':
			b.WriteString("[^/]*")
		case ch == '?':
			b.WriteString("[^/]")
		default:
			b.WriteString(regexp.QuoteMeta(string(ch)))
		}
	}
	b.WriteString("$")
	return regexp.Compile(b.String())
}
