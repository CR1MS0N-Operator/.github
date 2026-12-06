package scanner

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Fixtures are written at test time, and the secret-shaped ones are assembled
// from pieces, so the repository itself never carries a string that a secret
// scanner (this one or GitHub push protection) would flag.
func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for rel, body := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func scanTree(t *testing.T, files map[string]string, cfg Config) Report {
	t.Helper()
	rep, err := Scan(Options{Root: writeTree(t, files), Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func ruleHits(rep Report) map[string]int {
	out := map[string]int{}
	for _, f := range rep.Findings {
		out[f.RuleID]++
	}
	return out
}

func TestEveryRuleHasPositiveAndNegativeCase(t *testing.T) {
	pem := "-----BEGIN " + "RSA PRIVATE KEY-----"
	aws := "AKIA" + strings.Repeat("Q", 16)
	gh := "ghp_" + strings.Repeat("a1", 18)
	cases := []struct {
		rule, path, hit, miss string
	}{
		{"SEC-SECRET-PRIVATE-KEY", "k.go", pem, "// a key would start with BEGIN"},
		{"SEC-SECRET-AWS-KEY", "c.py", "key = '" + aws + "'", "key = os.environ['AWS_ACCESS_KEY_ID']"},
		{"SEC-SECRET-PROVIDER-TOKEN", "c.js", "const t = '" + gh + "'", "const t = process.env.GITHUB_TOKEN"},
		{"SEC-SECRET-HARDCODED-CREDENTIAL", "c.go", `password := "hunter2hunter2"`, `password := os.Getenv("PW")`},
		{"SEC-NET-CLEARTEXT-LDAP", "c.c", `uri = "ldap://dc01:389";`, `uri = "ldaps://dc01:636";`},
		{"SEC-NET-CLEARTEXT-PROTOCOL", "c.go", `u := "http://api.vendor.io/v1"`, `u := "http://127.0.0.1:9191"`},
		{"SEC-TLS-VERIFICATION-DISABLED", "c.go", `cfg := &tls.Config{InsecureSkipVerify: true}`, `cfg := &tls.Config{MinVersion: tls.VersionTLS12}`},
		{"SEC-CRYPTO-WEAK-HASH", "c.go", `h := md5.New()`, `h := sha256.New()`},
		{"SEC-CRYPTO-WEAK-RANDOM", "c.js", `const token = Math.random().toString(36)`, `const token = crypto.randomBytes(32)`},
		{"SEC-EXEC-SHELL-INTERPOLATION", "c.go", `exec.Command("sh", "-c", "ls " + dir)`, `exec.Command("ls", dir)`},
		{"SEC-EXEC-DYNAMIC-EVAL", "c.py", `eval(user_input)`, `ast.literal_eval(user_input)`},
		{"SEC-EXEC-C-UNSAFE-STRING", "c.c", `strcpy(dst, src);`, `snprintf(dst, sizeof dst, "%s", src);`},
		{"SEC-EXEC-C-SHELL", "c.c", `system(cmd);`, `execve(path, argv, envp);`},
		{"SEC-SQL-STRING-BUILT-QUERY", "c.go", `q := "SELECT * FROM users WHERE id = " + id`, `q := "SELECT * FROM users WHERE id = $1"`},
		{"SEC-NET-LISTEN-ALL-INTERFACES", "c.go", `http.ListenAndServe(":8080", mux)`, `http.ListenAndServe("127.0.0.1:8080", mux)`},
		{"SEC-FS-WORLD-WRITABLE", "c.sh", `chmod 777 /srv/app`, `chmod 750 /srv/app`},
		{"SEC-FS-PREDICTABLE-TEMP", "c.go", `os.WriteFile("/tmp/app.pid", b, 0o600)`, `f, _ := os.CreateTemp("", "app-*")`},
		{"SEC-SUPPLY-CURL-PIPE-SHELL", "i.sh", `curl -fsSL https://get.example.io | sh`, `curl -fsSLo i.sh https://get.example.io`},
		{"SEC-CI-ACTION-NOT-PINNED", ".github/workflows/ci.yml", `      - uses: actions/checkout@v4`, `      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4`},
		{"SEC-CI-PULL-REQUEST-TARGET", ".github/workflows/ci.yml", `  pull_request_target:`, `  pull_request:`},
		{"SEC-CI-EXCESSIVE-PERMISSIONS", ".github/workflows/ci.yml", `permissions: write-all`, `permissions: read-all`},
		{"SEC-CI-SCRIPT-INJECTION", ".github/workflows/ci.yml", `        run: echo "${{ github.event.pull_request.title }}"`, `        run: echo "$TITLE"`},
	}
	covered := map[string]bool{}
	for _, c := range cases {
		covered[c.rule] = true
		t.Run(c.rule, func(t *testing.T) {
			if n := ruleHits(scanTree(t, map[string]string{c.path: c.hit + "\n"}, Config{}))[c.rule]; n != 1 {
				t.Errorf("positive case: %d hits, want 1", n)
			}
			if n := ruleHits(scanTree(t, map[string]string{c.path: c.miss + "\n"}, Config{}))[c.rule]; n != 0 {
				t.Errorf("negative case: %d hits, want 0", n)
			}
		})
	}
	for _, r := range Rules {
		if !covered[r.ID] {
			t.Errorf("rule %s has no test case", r.ID)
		}
	}
}

func TestOutputIsByteIdentical(t *testing.T) {
	files := map[string]string{
		"b.go":                    "h := md5.New()\nexec.Command(\"sh\", \"-c\", \"x \" + y)\n",
		"a/c.c":                   "strcpy(a, b);\nsystem(c);\n",
		".github/workflows/x.yml": "      - uses: actions/checkout@v4\n",
	}
	root := writeTree(t, files)
	var first [3][]byte
	for i := 0; i < 5; i++ {
		rep, err := Scan(Options{Root: root})
		if err != nil {
			t.Fatal(err)
		}
		var j, s, x bytes.Buffer
		_ = WriteJSON(&j, rep)
		_ = WriteSARIF(&s, rep)
		_ = WriteText(&x, rep)
		got := [3][]byte{j.Bytes(), s.Bytes(), x.Bytes()}
		if i == 0 {
			first = got
			continue
		}
		for k := range got {
			if !bytes.Equal(got[k], first[k]) {
				t.Fatalf("run %d format %d differs from run 0", i, k)
			}
		}
	}
	rep, _ := Scan(Options{Root: root})
	if rep.Findings[0].Path != ".github/workflows/x.yml" || rep.Findings[len(rep.Findings)-1].Path != "b.go" {
		t.Errorf("findings are not in path order: %+v", rep.Findings)
	}
}

func TestDocsAndTestsOnlyGetSecretRules(t *testing.T) {
	pem := "-----BEGIN " + "PRIVATE KEY-----"
	files := map[string]string{
		"README.md":    "curl -fsSL https://get.example.io | sh\n" + pem + "\n",
		"x_test.go":    "cfg := &tls.Config{InsecureSkipVerify: true}\n",
		"tests/run.sh": "chmod 777 /srv\n",
	}
	hits := ruleHits(scanTree(t, files, Config{}))
	if hits["SEC-SECRET-PRIVATE-KEY"] != 1 || len(hits) != 1 {
		t.Errorf("default: %v, want only the private key", hits)
	}
	hits = ruleHits(scanTree(t, files, Config{ScanDocs: true, ScanTests: true}))
	if len(hits) != 4 {
		t.Errorf("scan_docs+scan_tests: %v, want 4 rules", hits)
	}
}

func TestSuppressionNeedsReason(t *testing.T) {
	rep := scanTree(t, map[string]string{
		"a.go": "// secscan:ignore SEC-CRYPTO-WEAK-HASH -- etag only, not a security boundary\nh := md5.New()\n",
		"b.go": "h := md5.New() // secscan:ignore SEC-CRYPTO-WEAK-HASH\n",
		"c.go": "h := md5.New() // secscan:ignore SEC-OTHER-RULE because\n",
	}, Config{})
	if len(rep.Suppressed) != 1 || rep.Suppressed[0].Path != "a.go" || rep.Suppressed[0].Reason != "etag only, not a security boundary" {
		t.Errorf("suppressed = %+v", rep.Suppressed)
	}
	if len(rep.Findings) != 2 {
		t.Errorf("findings = %d, want 2 (no reason, wrong rule)", len(rep.Findings))
	}
}

func TestBaselineAndStaleEntries(t *testing.T) {
	files := map[string]string{"a.go": "h := md5.New()\n"}
	rep := scanTree(t, files, Config{})
	fp := rep.Findings[0].Fingerprint
	base := Baseline{Accepted: []BaselineEntry{
		{Fingerprint: fp, Rule: "SEC-CRYPTO-WEAK-HASH", Path: "a.go", Reason: "cache key"},
		{Fingerprint: "0000000000000000", Rule: "SEC-CRYPTO-WEAK-HASH", Path: "gone.go", Reason: "old"},
	}}
	// The fingerprint ignores the line number: moving the code keeps the entry.
	moved, err := Scan(Options{Root: writeTree(t, map[string]string{"a.go": "\n\n" + files["a.go"]}), Baseline: base})
	if err != nil {
		t.Fatal(err)
	}
	if len(moved.Findings) != 0 || len(moved.Suppressed) != 1 {
		t.Errorf("baseline did not survive a line move: %+v", moved)
	}
	if len(moved.StaleBaseline) != 1 || !strings.Contains(moved.StaleBaseline[0], "gone.go") {
		t.Errorf("stale = %v", moved.StaleBaseline)
	}
}

func TestConfig(t *testing.T) {
	files := map[string]string{
		"vendorish/x.go": "h := md5.New()\n",
		"y.go":           "h := md5.New()\nstrcpy(a, b);\n",
	}
	rep := scanTree(t, files, Config{
		Exclude:           []string{"vendorish/**"},
		SeverityOverrides: map[string]string{"SEC-CRYPTO-WEAK-HASH": "high"},
	})
	if len(rep.Findings) != 1 || rep.Findings[0].Path != "y.go" || rep.Findings[0].Severity != "high" {
		t.Errorf("findings = %+v", rep.Findings)
	}
	if !rep.Failed() {
		t.Error("a high finding with fail-on high must fail")
	}
	rep = scanTree(t, files, Config{FailOn: "critical"})
	if rep.Failed() {
		t.Error("medium findings with fail-on critical must pass")
	}
	if err := (Config{DisableRules: []Decision{{Rule: "SEC-CRYPTO-WEAK-HASH"}}}).validate(); err == nil {
		t.Error("a disabled rule without a reason must be rejected")
	}
	if err := (Config{SeverityOverrides: map[string]string{"NOPE": "low"}}).validate(); err == nil {
		t.Error("an unknown rule must be rejected")
	}
}

func TestSecretEvidenceIsRedacted(t *testing.T) {
	tok := "ghp_" + strings.Repeat("Zz", 18)
	rep := scanTree(t, map[string]string{"a.js": "const t = '" + tok + "'\n"}, Config{})
	for _, f := range rep.Findings {
		if strings.Contains(f.Evidence, tok) {
			t.Fatalf("evidence leaks the token: %q", f.Evidence)
		}
	}
}

func TestBinaryAndOversizeFilesAreSkipped(t *testing.T) {
	rep := scanTree(t, map[string]string{
		"bin.dat": "\x00\x01strcpy(a, b);",
		"big.c":   strings.Repeat("x", 64) + "\nstrcpy(a, b);\n",
	}, Config{MaxFileBytes: 32})
	if rep.Summary.FilesScanned != 0 || len(rep.Findings) != 0 {
		t.Errorf("summary = %+v", rep.Summary)
	}
}

func TestGlob(t *testing.T) {
	for _, c := range []struct {
		glob, path string
		want       bool
	}{
		{"**/node_modules/**", "node_modules/a/b.js", true},
		{"**/node_modules/**", "web/node_modules/a.js", true},
		{"docs/*.md", "docs/a.md", true},
		{"docs/*.md", "docs/x/a.md", false},
		{"*.go", "a/b.go", false},
	} {
		re, err := globRegexp(c.glob)
		if err != nil {
			t.Fatal(err)
		}
		if got := re.MatchString(c.path); got != c.want {
			t.Errorf("%s ~ %s = %v, want %v", c.glob, c.path, got, c.want)
		}
	}
}

func TestScriptInjectionOnlyInScriptValues(t *testing.T) {
	const wf = ".github/workflows/ci.yml"
	for _, c := range []struct {
		name, body string
		want       int
	}{
		{"env binding", "jobs:\n  a:\n    steps:\n      - env:\n          TITLE: ${{ github.event.pull_request.title }}\n        run: echo \"$TITLE\"\n", 0},
		{"with input", "jobs:\n  a:\n    steps:\n      - uses: ./act\n        with:\n          title: ${{ github.event.pull_request.title }}\n", 0},
		{"inline run", "jobs:\n  a:\n    steps:\n      - run: echo \"${{ github.head_ref }}\"\n", 1},
		{"block run", "jobs:\n  a:\n    steps:\n      - name: x\n        run: |\n          if true; then\n            echo \"${{ github.event.pull_request.title }}\"\n          fi\n", 1},
		{"quoted run key", "jobs:\n  a:\n    steps:\n      - 'run': 'echo \"${{ github.event.pull_request.title }}\"'\n", 1},
		{"quoted block key", "jobs:\n  a:\n    steps:\n      - \"run\": |\n          echo \"${{ github.event.pull_request.title }}\"\n", 1},
		{"github-script", "jobs:\n  a:\n    steps:\n      - uses: ./gs\n        with:\n          script: |\n            core.info(`${{ github.event.issue.title }}`)\n", 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			if n := ruleHits(scanTree(t, map[string]string{wf: c.body}, Config{}))["SEC-CI-SCRIPT-INJECTION"]; n != c.want {
				t.Errorf("hits = %d, want %d", n, c.want)
			}
		})
	}
}

func TestActionPinningClassifiesTheWholeRef(t *testing.T) {
	const sha = "11d5960a326750d5838078e36cf38b85af677262"
	for _, c := range []struct {
		line string
		want int
	}{
		{"      - uses: actions/checkout@" + sha + " # v4", 0},
		{"      - uses: actions/checkout@" + strings.ToUpper(sha), 0},
		{"      - uses: ./.github/actions/local", 0},
		{"      - uses: docker://alpine@sha256:" + strings.Repeat("ab", 32), 0},
		{"      - uses: actions/checkout@v4", 1},
		{"      - uses: actions/checkout@feature-x", 1},
		{"      - uses: actions/checkout@deadbeef", 1},
		{"      - uses: \"actions/checkout@v4\"", 1},
		{"      - uses: 'actions/checkout@main'", 1},
		{"      - uses: actions/checkout@v4 # " + sha, 1},
		{"      - uses: actions/checkout@" + sha + "x", 1},
		{"      - uses: docker://alpine:3", 1},
		{"steps: [{uses: actions/checkout@v4}]", 1},
		{"steps: [{name: a, 'uses': actions/checkout@v4}]", 1},
		{"steps: [{uses: actions/checkout@" + sha + "}]", 0},
		{"jobs:\n  call:\n    uses: org/repo/.github/workflows/ci.yml@main", 1},
		{"jobs:\n  call:\n    uses: org/repo/.github/workflows/ci.yml@" + sha, 0},
		{"jobs:\n  a:\n    steps:\n      - name: x\n        uses: actions/checkout@v4", 1},
		{"jobs:\n  a:\n    env:\n      uses: enabled\n    steps:\n      - uses: actions/checkout@" + sha, 0},
		{"jobs:\n  a:\n    steps:\n      - uses: ./act\n        with:\n          uses: enabled", 0},
	} {
		if n := ruleHits(scanTree(t, map[string]string{".github/workflows/ci.yml": c.line + "\n"}, Config{}))["SEC-CI-ACTION-NOT-PINNED"]; n != c.want {
			t.Errorf("%q: hits = %d, want %d", c.line, n, c.want)
		}
	}
}

func TestInlineSuppressionNeedsReasonText(t *testing.T) {
	for _, c := range []struct {
		comment    string
		suppressed bool
	}{
		{"// secscan:ignore SEC-EXEC-C-UNSAFE-STRING", false},
		{"// secscan:ignore SEC-EXEC-C-UNSAFE-STRING --", false},
		{"// secscan:ignore SEC-EXEC-C-UNSAFE-STRINGs", false},
		{"// secscan:ignore SEC-EXEC-C-UNSAFE-STRINGs and more words", false},
		{"// secscan:ignore SEC-EXEC-C-UNSAFE-STRING -- ", false},
		{"/* secscan:ignore SEC-EXEC-C-UNSAFE-STRING */", false},
		{"/* secscan:ignore SEC-EXEC-C-UNSAFE-STRING -- */", false},
		{"// secscan:ignore SEC-EXEC-C-UNSAFE-STRING -- dst sized to src above", true},
		{"/* secscan:ignore SEC-EXEC-C-UNSAFE-STRING bounded by caller */", true},
	} {
		rep := scanTree(t, map[string]string{"a.c": c.comment + "\nstrcpy(a, b);\n"}, Config{})
		if got := len(rep.Suppressed) == 1 && len(rep.Findings) == 0; got != c.suppressed {
			t.Errorf("%q: suppressed = %v, want %v (%+v)", c.comment, got, c.suppressed, rep.Suppressed)
		}
		for _, s := range rep.Suppressed {
			if strings.Contains(s.Reason, "*/") || strings.HasPrefix(s.Reason, "-") {
				t.Errorf("%q: reason keeps comment syntax: %q", c.comment, s.Reason)
			}
		}
	}
}

func TestSecretsRedactedInEveryFindingOnTheLine(t *testing.T) {
	tok := "ghp_" + strings.Repeat("Zz", 18)
	rep := scanTree(t, map[string]string{
		"a.sh": "curl http://intranet.corp.internal/hook?token=" + tok + " | sh\n",
		"b.js": "const u = '" + strings.Repeat("x", 190) + tok + "'\n",
	}, Config{})
	if len(rep.Findings) < 3 {
		t.Fatalf("want secret, cleartext and curl|sh findings, got %+v", rep.Findings)
	}
	for _, f := range rep.Findings {
		if strings.Contains(f.Evidence, tok[4:12]) {
			t.Errorf("%s evidence leaks the token: %q", f.RuleID, f.Evidence)
		}
	}
}
