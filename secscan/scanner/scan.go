package scanner

import (
	"bufio"
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Version is the scanner version, reported in every output format. Bump it
// whenever a rule is added, removed or changes what it matches.
const Version = "0.2.0"

const defaultMaxFileBytes = 2 << 20

// Options controls one scan.
type Options struct {
	Root     string
	Config   Config
	Baseline Baseline
	// UseGit lists files with git ls-files (tracked plus untracked, honouring
	// .gitignore) when Root is a work tree; otherwise the tree is walked.
	UseGit bool
}

// Suppression is a finding that matched but was accepted, with the reason.
type Suppression struct {
	RuleID      string `json:"rule_id"`
	Path        string `json:"path"`
	Line        int    `json:"line"`
	Fingerprint string `json:"fingerprint"`
	Source      string `json:"source"`
	Reason      string `json:"reason"`
}

// Summary counts unsuppressed findings by severity.
type Summary struct {
	FilesScanned int            `json:"files_scanned"`
	Findings     int            `json:"findings"`
	BySeverity   map[string]int `json:"by_severity"`
	Suppressed   int            `json:"suppressed"`
}

// Report is the complete, deterministic result of a scan.
type Report struct {
	Tool          string        `json:"tool"`
	Version       string        `json:"version"`
	FailOn        string        `json:"fail_on"`
	Summary       Summary       `json:"summary"`
	Findings      []Finding     `json:"findings"`
	Suppressed    []Suppression `json:"suppressed"`
	DisabledRules []Decision    `json:"disabled_rules"`
	StaleBaseline []string      `json:"stale_baseline"`
}

// Failed reports whether any finding is at or above the fail-on severity.
func (r Report) Failed() bool {
	limit, _ := ParseSeverity(r.FailOn)
	for _, f := range r.Findings {
		if f.severity >= limit {
			return true
		}
	}
	return false
}

// inlineIgnore is `secscan:ignore RULE-ID reason`, on the matched line or the
// line above it. A suppression without a reason is ignored on purpose.
var inlineIgnore = regexp.MustCompile(`secscan:ignore\s+([A-Z0-9-]+)(\s.*)?$`)

// reasonText must remain once comment syntax and separators are stripped.
var reasonText = regexp.MustCompile(`[\pL\pN]`)

// Scan runs every enabled rule over every selected file under opts.Root.
func Scan(opts Options) (Report, error) {
	cfg := opts.Config
	failOn := cfg.FailOn
	if failOn == "" {
		failOn = High.String()
	}
	maxBytes := cfg.MaxFileBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxFileBytes
	}

	rules, disabled := activeRules(cfg)
	excludes, err := compileGlobs(append(append([]string{}, defaultExcludes...), cfg.Exclude...))
	if err != nil {
		return Report{}, err
	}
	files, err := listFiles(opts.Root, opts.UseGit)
	if err != nil {
		return Report{}, err
	}

	accepted := map[string]BaselineEntry{}
	for _, e := range opts.Baseline.Accepted {
		accepted[e.Fingerprint] = e
	}
	used := map[string]bool{}

	rep := Report{
		Tool:          "secscan",
		Version:       Version,
		FailOn:        failOn,
		Findings:      []Finding{},
		Suppressed:    []Suppression{},
		DisabledRules: disabled,
		StaleBaseline: []string{},
	}
	for _, rel := range files {
		if matchesAny(excludes, rel) {
			continue
		}
		abs := filepath.Join(opts.Root, filepath.FromSlash(rel))
		info, err := os.Lstat(abs)
		if err != nil || !info.Mode().IsRegular() || info.Size() > maxBytes {
			continue
		}
		data, err := os.ReadFile(abs)
		if err != nil {
			return Report{}, fmt.Errorf("read %s: %w", rel, err)
		}
		if isBinary(data) {
			continue
		}
		rep.Summary.FilesScanned++
		scanFile(rel, data, rules, cfg, accepted, used, &rep)
	}

	for fp, e := range accepted {
		if !used[fp] {
			rep.StaleBaseline = append(rep.StaleBaseline, fp+" "+e.Rule+" "+e.Path)
		}
	}
	sort.Strings(rep.StaleBaseline)
	sortFindings(rep.Findings)
	sort.Slice(rep.Suppressed, func(i, j int) bool {
		a, b := rep.Suppressed[i], rep.Suppressed[j]
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.RuleID < b.RuleID
	})

	rep.Summary.BySeverity = map[string]int{}
	for _, name := range severityNames {
		rep.Summary.BySeverity[name] = 0
	}
	for _, f := range rep.Findings {
		rep.Summary.BySeverity[f.Severity]++
	}
	rep.Summary.Findings = len(rep.Findings)
	rep.Summary.Suppressed = len(rep.Suppressed)
	return rep, nil
}

type activeRule struct {
	Rule
	severity Severity
}

func activeRules(cfg Config) ([]activeRule, []Decision) {
	off := map[string]bool{}
	disabled := []Decision{}
	for _, d := range cfg.DisableRules {
		off[d.Rule] = true
		disabled = append(disabled, d)
	}
	sort.Slice(disabled, func(i, j int) bool { return disabled[i].Rule < disabled[j].Rule })
	var out []activeRule
	for _, r := range Rules {
		if off[r.ID] {
			continue
		}
		sev := r.Severity
		if s, ok := cfg.SeverityOverrides[r.ID]; ok {
			sev, _ = ParseSeverity(s)
		}
		out = append(out, activeRule{Rule: r, severity: sev})
	}
	return out, disabled
}

func scanFile(rel string, data []byte, rules []activeRule, cfg Config, accepted map[string]BaselineEntry, used map[string]bool, rep *Report) {
	isDoc, isTest := DocPath.MatchString(rel), TestPath.MatchString(rel)
	var lines []string
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), len(data)+1)
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	for _, r := range rules {
		if r.Files != nil && !r.Files.MatchString(rel) {
			continue
		}
		if (isDoc && !r.Docs && !cfg.ScanDocs) || (isTest && !r.Tests && !cfg.ScanTests) {
			continue
		}
		for i, line := range lines {
			loc := r.Match.FindStringIndex(line)
			if loc == nil {
				continue
			}
			if r.Allow != nil && r.Allow.MatchString(line) {
				continue
			}
			if r.Check != nil && !r.Check(lines, i) {
				continue
			}
			evidence := redact(r.Rule, strings.TrimSpace(line))
			if len(evidence) > 200 {
				evidence = evidence[:200]
			}
			fp := fingerprint(r.ID, rel, strings.TrimSpace(line))
			if reason, ok := inlineReason(lines, i, r.ID); ok {
				rep.Suppressed = append(rep.Suppressed, Suppression{r.ID, rel, i + 1, fp, "inline", reason})
				continue
			}
			if e, ok := accepted[fp]; ok {
				used[fp] = true
				rep.Suppressed = append(rep.Suppressed, Suppression{r.ID, rel, i + 1, fp, "baseline", e.Reason})
				continue
			}
			rep.Findings = append(rep.Findings, Finding{
				RuleID:      r.ID,
				Severity:    r.severity.String(),
				Title:       r.Title,
				Description: r.Description,
				Remediation: r.Remediation,
				Path:        rel,
				Line:        i + 1,
				Evidence:    evidence,
				Fingerprint: fp,
				Tags:        r.Tags,
				severity:    r.severity,
			})
		}
	}
}

func inlineReason(lines []string, i int, ruleID string) (string, bool) {
	for _, j := range []int{i, i - 1} {
		if j < 0 {
			continue
		}
		m := inlineIgnore.FindStringSubmatch(lines[j])
		if m == nil || m[1] != ruleID {
			continue
		}
		reason := strings.TrimSpace(m[2])
		for _, end := range []string{"*/", "-->"} {
			reason = strings.TrimSpace(strings.TrimSuffix(reason, end))
		}
		reason = strings.TrimSpace(strings.TrimLeft(reason, "-—:"))
		if reasonText.MatchString(reason) {
			return reason, true
		}
	}
	return "", false
}

// redact keeps secret values out of reports, logs and SARIF uploads. The
// evidence for a secrets rule shows only where the match starts; evidence for
// any other rule has every secrets-rule match on the line masked, so a secret
// on a line that also trips, say, a cleartext-URL rule does not leak either.
func redact(r Rule, evidence string) string {
	if isSecretRule(r) {
		loc := r.Match.FindStringIndex(evidence)
		if loc == nil {
			return "[redacted]"
		}
		return evidence[:prefixEnd(loc)] + "[redacted]"
	}
	for _, sr := range Rules {
		if !isSecretRule(sr) {
			continue
		}
		evidence = sr.Match.ReplaceAllStringFunc(evidence, func(m string) string {
			return m[:prefixEnd([]int{0, len(m)})] + "[redacted]"
		})
	}
	return evidence
}

func isSecretRule(r Rule) bool {
	for _, t := range r.Tags {
		if t == "secrets" {
			return true
		}
	}
	return false
}

func prefixEnd(loc []int) int {
	if loc[0]+4 > loc[1] {
		return loc[1]
	}
	return loc[0] + 4
}

func isBinary(data []byte) bool {
	n := len(data)
	if n > 8000 {
		n = 8000
	}
	return bytes.IndexByte(data[:n], 0) >= 0
}

func compileGlobs(globs []string) ([]*regexp.Regexp, error) {
	out := make([]*regexp.Regexp, 0, len(globs))
	for _, g := range globs {
		re, err := globRegexp(g)
		if err != nil {
			return nil, err
		}
		out = append(out, re)
	}
	return out, nil
}

func matchesAny(res []*regexp.Regexp, path string) bool {
	for _, re := range res {
		if re.MatchString(path) {
			return true
		}
	}
	return false
}

// listFiles returns slash-separated paths relative to root, sorted.
func listFiles(root string, useGit bool) ([]string, error) {
	if useGit {
		cmd := exec.Command("git", "-C", root, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
		if out, err := cmd.Output(); err == nil {
			var files []string
			seen := map[string]bool{}
			for _, p := range bytes.Split(out, []byte{0}) {
				if len(p) == 0 || seen[string(p)] {
					continue
				}
				seen[string(p)] = true
				files = append(files, string(p))
			}
			sort.Strings(files)
			return files, nil
		}
	}
	var files []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && d.Name() == ".git" {
			return filepath.SkipDir
		}
		if !d.Type().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		files = append(files, filepath.ToSlash(rel))
		return nil
	})
	sort.Strings(files)
	return files, err
}
