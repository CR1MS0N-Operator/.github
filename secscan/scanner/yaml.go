package scanner

import (
	"regexp"
	"strings"
)

var (
	// usesRe finds every `uses` key on a line: block style (`- uses:`,
	// `uses:`) and flow style (`{uses: …}`), with the key optionally quoted.
	usesRe      = regexp.MustCompile(`(^\s*(?:-\s+)?|[{,]\s*)(['"]?)uses(['"]?):\s*(['"]?)([^'"\s#,{}]*)`)
	listItemRe  = regexp.MustCompile(`^\s*-(?:\s|$)`)
	jobsKeyRe   = regexp.MustCompile(`^\s*(['"]?)jobs(['"]?):\s*(?:#.*)?$`)
	shaRef      = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)
	digestRef   = regexp.MustCompile(`@sha256:[0-9a-fA-F]{64}$`)
	scriptKeyRe = regexp.MustCompile(`^\s*(?:-\s+)?(['"]?)(?:run|script)(['"]?):(?:\s|$)`)
)

// mutableUses reports whether a `uses:` reference on line i is anything other
// than a local action, a digest-pinned container or an action pinned to a full
// commit sha. Only the value itself counts; a sha in a trailing comment does
// not. A block-style `uses` key is a reference only where a step or a job may
// hold one, so an env variable or input named `uses` is not.
func mutableUses(lines []string, i int) bool {
	for _, m := range usesRe.FindAllStringSubmatch(lines[i], -1) {
		block := !strings.ContainsAny(m[1], "{,")
		if block && !usesIsReference(lines, i) {
			continue
		}
		if mutableRef(m[5]) {
			return true
		}
	}
	return false
}

func mutableRef(ref string) bool {
	switch {
	case ref == "":
		return false
	case strings.HasPrefix(ref, "./"):
		return false
	case strings.HasPrefix(ref, "docker://"):
		return !digestRef.MatchString(ref)
	}
	at := strings.LastIndexByte(ref, '@')
	return at < 0 || !shaRef.MatchString(ref[at+1:])
}

// usesIsReference: `- uses:` starts a step; a `uses:` inside a list item is a
// step key; a `uses:` directly under a job id (itself under `jobs:`) calls a
// reusable workflow. Anything else (env, with, inputs) is plain data.
func usesIsReference(lines []string, i int) bool {
	if listItemRe.MatchString(lines[i]) {
		return true
	}
	p := parentLine(lines, i)
	if p < 0 {
		return false
	}
	if listItemRe.MatchString(lines[p]) {
		return true
	}
	pp := parentLine(lines, p)
	return pp >= 0 && jobsKeyRe.MatchString(lines[pp])
}

// parentLine is the nearest earlier non-blank, non-comment line indented less
// than line i, or -1.
func parentLine(lines []string, i int) int {
	ind := indent(lines[i])
	for j := i - 1; j >= 0; j-- {
		t := strings.TrimSpace(lines[j])
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if indent(lines[j]) < ind {
			return j
		}
	}
	return -1
}

// inScriptValue reports whether line i is part of a `run:` (shell) or
// `script:` (actions/github-script) value: the key's own line, or a line of
// its block or multi-line scalar. An `env:` binding is not, which is the
// remediation the injection rule recommends.
func inScriptValue(lines []string, i int) bool {
	if scriptKeyRe.MatchString(lines[i]) {
		return true
	}
	ind := indent(lines[i])
	for j := i - 1; j >= 0 && ind > 0; j-- {
		l := lines[j]
		if strings.TrimSpace(l) == "" || indent(l) >= ind {
			continue
		}
		if scriptKeyRe.MatchString(l) {
			return true
		}
		ind = indent(l)
	}
	return false
}

func indent(l string) int {
	return len(l) - len(strings.TrimLeft(l, " \t"))
}
