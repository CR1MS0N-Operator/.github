package scanner

import (
	"regexp"
	"strings"
)

var (
	usesRe      = regexp.MustCompile(`^\s*(?:-\s+)?uses:\s*(['"]?)([^'"\s#]*)`)
	shaRef      = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)
	digestRef   = regexp.MustCompile(`@sha256:[0-9a-fA-F]{64}$`)
	scriptKeyRe = regexp.MustCompile(`^\s*(?:-\s+)?(?:run|script):(?:\s|$)`)
)

// mutableUses reports whether the `uses:` value on line i is anything other
// than a local action, a digest-pinned container or an action pinned to a full
// commit sha. Only the value itself counts; a sha in a trailing comment does not.
func mutableUses(lines []string, i int) bool {
	m := usesRe.FindStringSubmatch(lines[i])
	if m == nil {
		return false
	}
	ref := m[2]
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
