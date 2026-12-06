package scanner

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// WriteJSON writes the report as indented JSON with a trailing newline.
func WriteJSON(w io.Writer, r Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(r)
}

// WriteText writes a human-readable report, one finding per block.
func WriteText(w io.Writer, r Report) error {
	var b strings.Builder
	for _, f := range r.Findings {
		fmt.Fprintf(&b, "%s:%d: [%s] %s %s\n", f.Path, f.Line, f.Severity, f.RuleID, f.Title)
		fmt.Fprintf(&b, "    evidence:    %s\n", f.Evidence)
		fmt.Fprintf(&b, "    remediation: %s\n", f.Remediation)
		fmt.Fprintf(&b, "    fingerprint: %s\n", f.Fingerprint)
	}
	for _, d := range r.DisabledRules {
		fmt.Fprintf(&b, "disabled rule %s: %s\n", d.Rule, d.Reason)
	}
	for _, s := range r.StaleBaseline {
		fmt.Fprintf(&b, "stale baseline entry (no longer matches, remove it): %s\n", s)
	}
	s := r.Summary
	fmt.Fprintf(&b, "secscan %s: %d files, %d findings (critical %d, high %d, medium %d, low %d, info %d), %d suppressed, fail-on %s: %s\n",
		r.Version, s.FilesScanned, s.Findings,
		s.BySeverity["critical"], s.BySeverity["high"], s.BySeverity["medium"], s.BySeverity["low"], s.BySeverity["info"],
		s.Suppressed, r.FailOn, map[bool]string{true: "FAIL", false: "PASS"}[r.Failed()])
	_, err := io.WriteString(w, b.String())
	return err
}

// WriteSARIF writes SARIF 2.1.0, the format GitHub code scanning ingests.
// partialFingerprints carries the scanner's own fingerprint so alerts track
// the same finding across commits.
func WriteSARIF(w io.Writer, r Report) error {
	type msg struct {
		Text string `json:"text"`
	}
	type rule struct {
		ID               string            `json:"id"`
		Name             string            `json:"name"`
		ShortDescription msg               `json:"shortDescription"`
		FullDescription  msg               `json:"fullDescription"`
		Help             msg               `json:"help"`
		Properties       map[string]any    `json:"properties"`
		DefaultConfig    map[string]string `json:"defaultConfiguration"`
	}
	type region struct {
		StartLine int `json:"startLine"`
	}
	type artifact struct {
		URI string `json:"uri"`
	}
	type physical struct {
		ArtifactLocation artifact `json:"artifactLocation"`
		Region           region   `json:"region"`
	}
	type location struct {
		PhysicalLocation physical `json:"physicalLocation"`
	}
	type result struct {
		RuleID              string            `json:"ruleId"`
		RuleIndex           int               `json:"ruleIndex"`
		Level               string            `json:"level"`
		Message             msg               `json:"message"`
		Locations           []location        `json:"locations"`
		PartialFingerprints map[string]string `json:"partialFingerprints"`
		Properties          map[string]any    `json:"properties"`
	}

	index := map[string]int{}
	rules := make([]rule, 0, len(Rules))
	for i, r := range Rules {
		index[r.ID] = i
		rules = append(rules, rule{
			ID:               r.ID,
			Name:             r.ID,
			ShortDescription: msg{r.Title},
			FullDescription:  msg{r.Description},
			Help:             msg{r.Remediation},
			Properties: map[string]any{
				"tags":              r.Tags,
				"security-severity": securitySeverity(r.Severity),
			},
			DefaultConfig: map[string]string{"level": sarifLevel(r.Severity)},
		})
	}
	results := make([]result, 0, len(r.Findings))
	for _, f := range r.Findings {
		sev, _ := ParseSeverity(f.Severity)
		results = append(results, result{
			RuleID:    f.RuleID,
			RuleIndex: index[f.RuleID],
			Level:     sarifLevel(sev),
			Message:   msg{f.Title + ": " + f.Evidence},
			Locations: []location{{physical{artifact{f.Path}, region{f.Line}}}},
			PartialFingerprints: map[string]string{
				"secscan/v1": f.Fingerprint,
			},
			Properties: map[string]any{"security-severity": securitySeverity(sev)},
		})
	}
	doc := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []any{map[string]any{
			"tool": map[string]any{"driver": map[string]any{
				"name":           "secscan",
				"version":        r.Version,
				"informationUri": "https://github.com/CR1MS0N-Operator/.github/tree/main/secscan",
				"rules":          rules,
			}},
			"results": results,
		}},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(doc)
}

func sarifLevel(s Severity) string {
	switch {
	case s >= High:
		return "error"
	case s >= Medium:
		return "warning"
	default:
		return "note"
	}
}

// securitySeverity maps onto GitHub's numeric scale (critical >= 9.0,
// high >= 7.0, medium >= 4.0, low > 0).
func securitySeverity(s Severity) string {
	return [...]string{"0.0", "3.0", "5.5", "8.0", "9.5"}[s]
}
