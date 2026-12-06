// Package scanner implements the deterministic source scan: a fixed set of
// rules applied to a fixed set of files, producing findings in a fixed order.
// No network, no clock, no randomness — the same tree always yields the same
// report, byte for byte, so a scan can be diffed and baselined.
package scanner

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
)

// Severity is the fixed scale shared by the rules, the baseline and the exit code.
type Severity int

const (
	Info Severity = iota
	Low
	Medium
	High
	Critical
)

var severityNames = [...]string{"info", "low", "medium", "high", "critical"}

func (s Severity) String() string {
	if int(s) < 0 || int(s) >= len(severityNames) {
		return "unknown"
	}
	return severityNames[s]
}

// ParseSeverity accepts the names printed by String, case-insensitively.
func ParseSeverity(s string) (Severity, error) {
	for i, name := range severityNames {
		if strings.EqualFold(name, s) {
			return Severity(i), nil
		}
	}
	return Info, fmt.Errorf("unknown severity %q (want one of %s)", s, strings.Join(severityNames[:], ", "))
}

// Finding is one rule match at one location.
type Finding struct {
	RuleID      string   `json:"rule_id"`
	Severity    string   `json:"severity"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Remediation string   `json:"remediation"`
	Path        string   `json:"path"`
	Line        int      `json:"line"`
	Evidence    string   `json:"evidence"`
	Fingerprint string   `json:"fingerprint"`
	Tags        []string `json:"tags,omitempty"`

	severity Severity
}

// fingerprint identifies a finding across unrelated edits to the rest of the
// file: rule, path and the matched text, but never the line number, so moving
// code does not retire a baseline entry.
func fingerprint(ruleID, path, evidence string) string {
	sum := sha256.Sum256([]byte(ruleID + "\x00" + path + "\x00" + evidence))
	return hex.EncodeToString(sum[:])[:16]
}

// sortFindings puts the report in its canonical order: path, then line, then
// rule, then fingerprint. Every tie is broken, so the order never depends on
// map iteration or on how the files were walked.
func sortFindings(f []Finding) {
	sort.Slice(f, func(i, j int) bool {
		a, b := f[i], f[j]
		switch {
		case a.Path != b.Path:
			return a.Path < b.Path
		case a.Line != b.Line:
			return a.Line < b.Line
		case a.RuleID != b.RuleID:
			return a.RuleID < b.RuleID
		default:
			return a.Fingerprint < b.Fingerprint
		}
	})
}
