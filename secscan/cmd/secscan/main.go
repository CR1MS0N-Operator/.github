// Command secscan is the estate's deterministic security scanner: a fixed rule
// set, no network, byte-identical output for the same tree. It is meant to be
// run the same way by a person, a CI job or any agent.
//
//	secscan scan  [-config FILE] [-format text|json|sarif] [-out FILE] [-fail-on SEV] [DIR]
//	secscan rules [-format text|json]
//	secscan version
//
// Exit status: 0 no finding at or above fail-on, 1 findings, 2 usage or I/O error.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/CR1MS0N-Operator/secscan/scanner"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	switch args[0] {
	case "scan":
		return scan(args[1:], stdout, stderr)
	case "rules":
		return rules(args[1:], stdout, stderr)
	case "version", "-version", "--version":
		fmt.Fprintln(stdout, "secscan", scanner.Version)
		return 0
	case "help", "-h", "-help", "--help":
		usage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "secscan: unknown command %q\n", args[0])
		usage(stderr)
		return 2
	}
}

func usage(w io.Writer) {
	fmt.Fprint(w, `usage:
  secscan scan  [-config FILE] [-format text|json|sarif] [-out FILE] [-fail-on SEVERITY] [-no-git] [DIR]
  secscan rules [-format text|json]
  secscan version

exit status: 0 pass, 1 findings at or above fail-on, 2 usage or I/O error
`)
}

func scan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "config file (default DIR/"+scanner.DefaultConfigPath+" when present)")
	format := fs.String("format", "text", "output format: text, json or sarif")
	out := fs.String("out", "", "write the report to this file instead of stdout")
	failOn := fs.String("fail-on", "", "lowest severity that fails the scan (overrides the config; default high)")
	noGit := fs.Bool("no-git", false, "walk the directory instead of listing files with git")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	switch *format {
	case "text", "json", "sarif":
	default:
		fmt.Fprintf(stderr, "secscan: unknown format %q (text, json or sarif)\n", *format)
		return 2
	}
	root := "."
	switch fs.NArg() {
	case 0:
	case 1:
		root = fs.Arg(0)
	default:
		fmt.Fprintln(stderr, "secscan scan: at most one directory")
		return 2
	}

	required := *configPath != ""
	path := *configPath
	if path == "" {
		path = filepath.Join(root, filepath.FromSlash(scanner.DefaultConfigPath))
	}
	cfg, err := scanner.LoadConfig(path, required)
	if err != nil {
		fmt.Fprintln(stderr, "secscan:", err)
		return 2
	}
	if *failOn != "" {
		if _, err := scanner.ParseSeverity(*failOn); err != nil {
			fmt.Fprintln(stderr, "secscan:", err)
			return 2
		}
		cfg.FailOn = *failOn
	}
	var base scanner.Baseline
	if cfg.Baseline != "" {
		base, err = scanner.LoadBaseline(filepath.Join(root, filepath.FromSlash(cfg.Baseline)))
		if err != nil {
			fmt.Fprintln(stderr, "secscan:", err)
			return 2
		}
	}

	rep, err := scanner.Scan(scanner.Options{Root: root, Config: cfg, Baseline: base, UseGit: !*noGit})
	if err != nil {
		fmt.Fprintln(stderr, "secscan:", err)
		return 2
	}

	// Render fully before touching -out, so a failure never leaves a
	// truncated or emptied report behind.
	var buf bytes.Buffer
	switch *format {
	case "text":
		err = scanner.WriteText(&buf, rep)
	case "json":
		err = scanner.WriteJSON(&buf, rep)
	case "sarif":
		err = scanner.WriteSARIF(&buf, rep)
	}
	if err == nil {
		if *out != "" {
			err = os.WriteFile(*out, buf.Bytes(), 0o644)
		} else {
			_, err = stdout.Write(buf.Bytes())
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, "secscan:", err)
		return 2
	}
	if *out != "" {
		s := rep.Summary
		fmt.Fprintf(stderr, "secscan %s: %d files, %d findings, %d suppressed, fail-on %s\n",
			rep.Version, s.FilesScanned, s.Findings, s.Suppressed, rep.FailOn)
	}
	if rep.Failed() {
		return 1
	}
	return 0
}

func rules(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("rules", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "text", "output format: text or json")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	type row struct {
		ID          string   `json:"id"`
		Severity    string   `json:"severity"`
		Title       string   `json:"title"`
		Description string   `json:"description"`
		Remediation string   `json:"remediation"`
		Tags        []string `json:"tags"`
	}
	rows := make([]row, 0, len(scanner.Rules))
	for _, r := range scanner.Rules {
		rows = append(rows, row{r.ID, r.Severity.String(), r.Title, r.Description, r.Remediation, r.Tags})
	}
	switch *format {
	case "json":
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rows); err != nil {
			return 2
		}
	case "text":
		for _, r := range rows {
			fmt.Fprintf(stdout, "%-34s %-8s %s\n", r.ID, r.Severity, r.Title)
		}
	default:
		fmt.Fprintln(stderr, "secscan rules: unknown format", *format)
		return 2
	}
	return 0
}
