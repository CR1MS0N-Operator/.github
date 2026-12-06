package scanner

import "regexp"

// Rule is one deterministic pattern. A rule matches a single line; multi-line
// reasoning is deliberately out of scope, because line-local matches are what
// a baseline can be kept stable against.
type Rule struct {
	ID          string
	Title       string
	Severity    Severity
	Description string
	Remediation string
	Tags        []string

	// Match is applied to each line of every file the rule selects.
	Match *regexp.Regexp
	// Files selects by path; nil means every scanned file.
	Files *regexp.Regexp
	// Allow suppresses a match on the same line (a documented counter-example,
	// a localhost URL, a test fixture marker).
	Allow *regexp.Regexp
	// Docs and Tests opt the rule into documentation and test files. Only the
	// secrets rules do by default: a key in a README is still a leaked key,
	// while a cleartext URL in prose or an insecure option in a test is not
	// shipped behaviour. Config.ScanDocs / ScanTests widen every rule.
	Docs  bool
	Tests bool
	// Check, when set, must also accept the match: it sees the whole file so a
	// rule can require YAML context or classify a value the regexp extracted.
	Check func(lines []string, i int) bool
}

// DocPath and TestPath classify a slash-separated path relative to the root.
var (
	DocPath  = regexp.MustCompile(`(?i)\.(md|markdown|mdx|txt|rst|adoc|html?)$|(^|/)(LICENSE|NOTICE|COPYING|AUTHORS)[^/]*$|(^|/)\.gitignore$`)
	TestPath = regexp.MustCompile(`_test\.(go|py)$|\.(test|spec)\.[cm]?[jt]sx?$|(^|/)test_[^/]+\.py$|(^|/)(tests?|__tests__|testdata|fixtures?)/`)
)

var (
	cLike      = regexp.MustCompile(`\.(c|h|cc|cpp|hpp)$`)
	workflowRe = regexp.MustCompile(`(^|/)\.github/workflows/[^/]+\.ya?ml$`)
	// loopback hosts, placeholder hosts and XML namespace/identifier URIs,
	// none of which is a network endpoint that traffic is sent to.
	localhost = regexp.MustCompile(`://(127\.\d+\.\d+\.\d+|localhost|\[::1\]|host\.(containers|docker)\.internal|[a-z0-9.-]*example\.(com|org|net)|target\.(com|tld)|your-)|xmlns|libosinfo|schemas?\.|\.w3\.org|purl\.org`)
)

// Rules is the full rule set, in a fixed order. Adding a rule never changes
// the identity of an existing finding: identity is the rule id, the path and
// the matched text.
var Rules = []Rule{
	// ---- secrets -----------------------------------------------------
	{
		ID:          "SEC-SECRET-PRIVATE-KEY",
		Title:       "Private key material committed to the repository",
		Severity:    Critical,
		Description: "A PEM private key block is present in tracked source. Anything committed is permanently in the history of every clone and fork.",
		Remediation: "Remove the key, rotate it, and load it at runtime from a secret store or an environment variable.",
		Tags:        []string{"secrets", "cwe-798"},
		Match:       regexp.MustCompile(`-----BEGIN (RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----`),
		Docs:        true,
		Tests:       true,
	},
	{
		ID:          "SEC-SECRET-AWS-KEY",
		Title:       "AWS access key id in source",
		Severity:    Critical,
		Description: "A literal that matches the AWS access key id format is present in tracked source.",
		Remediation: "Remove and rotate the key; read credentials from the environment or an instance role.",
		Tags:        []string{"secrets", "cwe-798"},
		Match:       regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`),
		Docs:        true,
		Tests:       true,
	},
	{
		ID:          "SEC-SECRET-PROVIDER-TOKEN",
		Title:       "Provider access token in source",
		Severity:    Critical,
		Description: "A literal matching a GitHub, Slack or OpenAI token format is present in tracked source.",
		Remediation: "Revoke the token and read it from the environment or the CI secret store.",
		Tags:        []string{"secrets", "cwe-798"},
		Match:       regexp.MustCompile(`\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,}|xox[abprs]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9]{32,})\b`),
		Docs:        true,
		Tests:       true,
	},
	{
		ID:          "SEC-SECRET-HARDCODED-CREDENTIAL",
		Title:       "Hard-coded credential assigned to a variable",
		Severity:    High,
		Description: "A password, secret, token or api key is assigned a non-empty string literal rather than read from configuration.",
		Remediation: "Read the value from the environment, a secret manager or a config file that is not tracked, and keep the literal out of the repository.",
		Tags:        []string{"secrets", "cwe-798"},
		Match:       regexp.MustCompile(`(?i)\b(password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret)\b\s*(:=|[:=])\s*["'][^"'$\{]{8,}["']`),
		Allow:       regexp.MustCompile(`(?i)getenv|os\.environ|process\.env|\$\{|<[a-z-]+>|example|placeholder|changeme|xxx+|redact|your[_-]?|dummy|fake|secscan:fixture`),
		Docs:        true,
		Tests:       true,
	},

	// ---- transport and crypto ----------------------------------------
	{
		ID:          "SEC-NET-CLEARTEXT-LDAP",
		Title:       "Cleartext LDAP URI",
		Severity:    High,
		Description: "An ldap:// URI carries simple-bind credentials and directory responses in cleartext on the wire.",
		Remediation: "Use ldaps:// (or StartTLS on 389) and fail closed when TLS cannot be negotiated.",
		Tags:        []string{"transport", "cwe-319"},
		Match:       regexp.MustCompile(`ldap://`),
	},
	{
		ID:          "SEC-NET-CLEARTEXT-PROTOCOL",
		Title:       "Cleartext network protocol to a remote host",
		Severity:    Medium,
		Description: "A non-loopback http://, ftp:// or telnet:// endpoint sends its payload, and any credential in it, in cleartext.",
		Remediation: "Use the TLS form of the protocol, or document why the endpoint is loopback-only.",
		Tags:        []string{"transport", "cwe-319"},
		Match:       regexp.MustCompile(`\b(http|ftp|telnet)://[A-Za-z0-9.\-]+`),
		Allow:       localhost,
	},
	{
		ID:          "SEC-TLS-VERIFICATION-DISABLED",
		Title:       "TLS certificate verification disabled",
		Severity:    High,
		Description: "The code or command turns off certificate verification, which removes the only defence against an active network attacker.",
		Remediation: "Verify certificates; to trust a private CA, add that CA to the trust store instead of disabling verification.",
		Tags:        []string{"transport", "cwe-295"},
		Match:       regexp.MustCompile(`InsecureSkipVerify\s*:\s*true|verify\s*=\s*False|rejectUnauthorized\s*:\s*false|--no-check-certificate|curl\s[^|&;]*\s-{1,2}(k|-insecure)\b|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0`),
	},
	{
		ID:          "SEC-CRYPTO-WEAK-HASH",
		Title:       "Broken hash used for a security decision",
		Severity:    Medium,
		Description: "MD5 or SHA-1 is used where collision resistance matters; both are broken for signatures, integrity and password storage.",
		Remediation: "Use SHA-256 or better; use argon2/bcrypt/scrypt for passwords. If the hash is a non-security checksum, suppress it with a secscan:ignore comment naming the reason.",
		Tags:        []string{"crypto", "cwe-327"},
		Match:       regexp.MustCompile(`\b(md5\.New|md5\.Sum|sha1\.New|sha1\.Sum|MD5\(|SHA1\(|hashlib\.(md5|sha1)|createHash\(['"](md5|sha1)['"]\))`),
	},
	{
		ID:          "SEC-CRYPTO-WEAK-RANDOM",
		Title:       "Non-cryptographic randomness in a security context",
		Severity:    Medium,
		Description: "math/rand, Math.random and random.* are deterministic generators; a token, key, nonce or password derived from them is predictable.",
		Remediation: "Use crypto/rand, secrets.token_bytes or crypto.randomBytes for anything a third party must not guess.",
		Tags:        []string{"crypto", "cwe-338"},
		Match:       regexp.MustCompile(`(?i)(math/rand|math\.rand|Math\.random\(\)|random\.(randint|choice|random)\()[^\n]*\b(token|key|nonce|secret|password|salt|session|iv)\b|\b(token|key|nonce|secret|password|salt|session|iv)\b[^\n]*(math\.rand|Math\.random\(\)|random\.(randint|choice|random)\()`),
	},

	// ---- injection and unsafe execution -------------------------------
	{
		ID:          "SEC-EXEC-SHELL-INTERPOLATION",
		Title:       "Shell command built from an interpolated value",
		Severity:    High,
		Description: "A shell is invoked with a command string containing an interpolated value, so a value carrying shell metacharacters executes as a command.",
		Remediation: "Execute the program directly with an argument list (exec.Command(bin, args...), subprocess without shell=True) instead of handing a string to a shell.",
		Tags:        []string{"injection", "cwe-78"},
		Match:       regexp.MustCompile(`exec\.Command\(\s*"(?:/bin/)?(?:ba)?sh"\s*,\s*"-c"\s*,[^)]*(\+|fmt\.Sprintf|%s)|subprocess\.(run|call|Popen|check_output)\([^)]*shell\s*=\s*True|child_process\.exec\(\s*[` + "`" + `'"][^` + "`" + `'"]*\$\{`),
	},
	{
		ID:          "SEC-EXEC-DYNAMIC-EVAL",
		Title:       "Dynamic evaluation of a runtime value",
		Severity:    High,
		Description: "eval, exec or an equivalent executes data as code; any value reaching it becomes code execution.",
		Remediation: "Parse the value instead of evaluating it: a lookup table, json.Unmarshal, or a purpose-built parser.",
		Tags:        []string{"injection", "cwe-95"},
		Match:       regexp.MustCompile(`\b(eval\(|new Function\(|exec\(compile\(|pickle\.loads\(|yaml\.load\((?:[^)]*Loader\s*=\s*yaml\.(Unsafe|Full)Loader)?\))`),
		Allow:       regexp.MustCompile(`SafeLoader|secscan:fixture`),
	},
	{
		ID:          "SEC-EXEC-C-UNSAFE-STRING",
		Title:       "Unbounded C string function",
		Severity:    High,
		Description: "strcpy, strcat, sprintf and gets write without a destination bound, which is the classic stack overflow primitive.",
		Remediation: "Use the bounded forms (snprintf, strlcpy/strncat with an explicit size and a forced terminator) and check the return value for truncation.",
		Tags:        []string{"memory", "cwe-120"},
		Files:       cLike,
		Match:       regexp.MustCompile(`\b(strcpy|strcat|sprintf|gets|vsprintf)\s*\(`),
	},
	{
		ID:          "SEC-EXEC-C-SHELL",
		Title:       "C program hands a string to a shell",
		Severity:    High,
		Description: "system() and popen() run their argument through /bin/sh, so any attacker-influenced byte in the string is a command.",
		Remediation: "Use fork/execve with an argument vector; never build a shell string.",
		Tags:        []string{"injection", "cwe-78"},
		Files:       cLike,
		Match:       regexp.MustCompile(`\b(system|popen)\s*\(`),
	},
	{
		ID:          "SEC-SQL-STRING-BUILT-QUERY",
		Title:       "SQL statement assembled by string building",
		Severity:    High,
		Description: "A SQL statement is concatenated or formatted from values rather than parameterised.",
		Remediation: "Use placeholders and pass the values as query arguments.",
		Tags:        []string{"injection", "cwe-89"},
		Match:       regexp.MustCompile(`(?i)(select|insert into|update|delete from)\s[^"'` + "`" + `\n]*("\s*\+|\+\s*"|%s|%d|\$\{|f")`),
		Allow:       regexp.MustCompile(`secscan:fixture`),
	},

	// ---- exposure and filesystem --------------------------------------
	{
		ID:          "SEC-NET-LISTEN-ALL-INTERFACES",
		Title:       "Service listens on every interface",
		Severity:    Medium,
		Description: "Binding 0.0.0.0 (or :: ) exposes the service to every network the host is on, which turns a local-only daemon into a remote one.",
		Remediation: "Bind 127.0.0.1 unless the service is meant to be reachable remotely; when it is, require authentication and TLS on it.",
		Tags:        []string{"exposure", "cwe-668"},
		Match:       regexp.MustCompile(`["']0\.0\.0\.0:\d+["']|["']\[::\]:\d+["']|ListenAndServe\(\s*["']:\d+["']|--host[= ]0\.0\.0\.0`),
	},
	{
		ID:          "SEC-FS-WORLD-WRITABLE",
		Title:       "World-writable permissions",
		Severity:    Medium,
		Description: "A path is created or chmod-ed world-writable, so any local account can replace its contents — including a script or config another process trusts.",
		Remediation: "Use 0750 for directories and 0640 for files, owned by the service account.",
		Tags:        []string{"filesystem", "cwe-732"},
		Match:       regexp.MustCompile(`\bchmod\s+(-R\s+)?(0?[0-7]?[0-7][2367]|[ao]*\+[rx]*w)\b|os\.(Chmod|Mkdir|MkdirAll|WriteFile|OpenFile)\([^)]*\b0o?[0-7]?[0-7][2367]\)|\bchmod\([^)]*\b0[0-7]?[0-7][2367]\)`),
	},
	{
		ID:          "SEC-FS-PREDICTABLE-TEMP",
		Title:       "Fixed path under a shared temporary directory",
		Severity:    Medium,
		Description: "A predictable /tmp path lets a local account pre-create or symlink the target before the program writes it.",
		Remediation: "Create the file with os.CreateTemp / mktemp, or place it under a directory the service owns with 0700.",
		Tags:        []string{"filesystem", "cwe-377"},
		Match:       regexp.MustCompile(`["'/](/tmp/[A-Za-z0-9_.\-]+)["'\s;)]`),
		Allow:       regexp.MustCompile(`mktemp|CreateTemp|TempDir|XXXXXX|\$\$`),
	},
	{
		ID:          "SEC-SUPPLY-CURL-PIPE-SHELL",
		Title:       "Remote script piped into a shell",
		Severity:    High,
		Description: "curl | sh executes whatever the endpoint serves at that moment, with no pin and no integrity check.",
		Remediation: "Download to a file, verify a pinned checksum or signature, then execute it.",
		Tags:        []string{"supply-chain", "cwe-494"},
		Match:       regexp.MustCompile(`(curl|wget)\s[^|\n]*\|\s*(sudo\s+)?(ba)?sh\b`),
	},

	// ---- CI / GitHub Actions -------------------------------------------
	{
		ID:          "SEC-CI-ACTION-NOT-PINNED",
		Title:       "GitHub Action used by a mutable reference",
		Severity:    High,
		Description: "A tag or branch reference is mutable: whoever controls the action's repository can change what runs in this workflow, with the workflow's token.",
		Remediation: "Pin the action to a full 40-character commit sha and keep the version in a trailing comment.",
		Tags:        []string{"supply-chain", "ci", "cwe-494"},
		Files:       workflowRe,
		Match:       usesRe,
		Check:       mutableUses,
	},
	{
		ID:          "SEC-CI-PULL-REQUEST-TARGET",
		Title:       "Workflow triggered by pull_request_target",
		Severity:    High,
		Description: "pull_request_target runs with the base repository's secrets and a write token; checking out or executing the pull request's code under it hands those to the contributor.",
		Remediation: "Use pull_request, or keep pull_request_target to steps that never check out or run the contributor's code.",
		Tags:        []string{"ci", "cwe-269"},
		Files:       workflowRe,
		Match:       regexp.MustCompile(`^\s*pull_request_target\s*:`),
	},
	{
		ID:          "SEC-CI-EXCESSIVE-PERMISSIONS",
		Title:       "Workflow token granted write-all",
		Severity:    Medium,
		Description: "write-all gives every step of the job full write access to the repository, including its contents and releases.",
		Remediation: "Declare the narrowest permissions the job needs, starting from contents: read.",
		Tags:        []string{"ci", "cwe-250"},
		Files:       workflowRe,
		Match:       regexp.MustCompile(`permissions:\s*write-all`),
	},
	{
		ID:          "SEC-CI-SCRIPT-INJECTION",
		Title:       "Untrusted workflow context interpolated into a run step",
		Severity:    High,
		Description: "A pull request title, branch name or body interpolated directly into run: is executed by the runner's shell with the job's token.",
		Remediation: "Pass the value through env: and reference the environment variable inside the script, quoted.",
		Tags:        []string{"ci", "cwe-78"},
		Files:       workflowRe,
		Match:       regexp.MustCompile(`\$\{\{\s*github\.(event\.(issue|pull_request|comment|head_commit)\.[A-Za-z_.]*(title|body|message|name|label)|head_ref)[^}]*\}\}`),
		Check:       inScriptValue,
	},
}
