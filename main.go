package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/msjurset/swho/internal/who"
)

var version = "0.1.0"

type palette struct {
	reset   string
	cyan    string
	green   string
	yellow  string
	blue    string
	magenta string
	red     string
	dim     string
}

func newPalette(useColor bool) palette {
	if !useColor {
		return palette{}
	}
	return palette{
		reset:   "\033[0m",
		cyan:    "\033[36m",
		green:   "\033[32m",
		yellow:  "\033[33m",
		blue:    "\033[34m",
		magenta: "\033[35m",
		red:     "\033[31m",
		dim:     "\033[2m",
	}
}

func shouldUseColor(f *os.File) bool {
	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

func isPipedStdin(f *os.File) bool {
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) == 0
}

func readTargetsFromReader(r io.Reader) []string {
	var targets []string
	scanner := bufio.NewScanner(io.LimitReader(r, 64*1024))
	for scanner.Scan() {
		for _, tok := range strings.Fields(scanner.Text()) {
			tok = strings.TrimSpace(tok)
			if tok != "" {
				targets = append(targets, tok)
			}
		}
	}
	return targets
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("swho", flag.ContinueOnError)
	fs.SetOutput(stderr)

	jsonOut := fs.Bool("json", false, "output structured JSON")
	verbose := fs.Bool("v", false, "show elapsed probe timing")
	compShell := fs.String("completion", "", "print shell completion script (zsh or bash)")
	showVer := fs.Bool("version", false, "print version and exit")

	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: %s [-json] [-v] [-completion zsh|bash] [-version] [target...]\n\n", filepath.Base(os.Args[0]))
		fmt.Fprintf(stderr, "Examples:\n")
		fmt.Fprintf(stderr, "  swho                     # Active developer identity dashboard\n")
		fmt.Fprintf(stderr, "  swho :5432               # Port listener owner, ancestry chain, signing\n")
		fmt.Fprintf(stderr, "  swho pid:2651            # Process owner, ancestry chain, signing\n")
		fmt.Fprintf(stderr, "  swho uv                  # Running process attribution\n")
		fmt.Fprintf(stderr, "  swho README.md           # File owner:group, mode, git contributors\n")
		fmt.Fprintf(stderr, "  swho Spotless            # macOS app signing, Team ID, notarization\n")
		fmt.Fprintf(stderr, "  swho github.com          # RDAP registrar/registrant + TLS cert\n\n")
		fmt.Fprintf(stderr, "Flags:\n")
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}

	if *showVer {
		fmt.Fprintf(stdout, "swho %s\n", version)
		return 0
	}

	if *compShell != "" {
		return printCompletion(*compShell, stdout, stderr)
	}

	useColor := false
	if f, ok := stdout.(*os.File); ok {
		useColor = shouldUseColor(f)
	}
	pal := newPalette(useColor)

	targets := fs.Args()
	if len(targets) == 0 && isPipedStdin(os.Stdin) {
		targets = readTargetsFromReader(os.Stdin)
	}

	if len(targets) == 0 {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		dash := who.RunDashboard(ctx)
		cancel()

		if *jsonOut {
			return writeJSON(stdout, dash)
		}
		renderDashboard(stdout, dash, pal, *verbose)
		return 0
	}

	var results []who.TargetResult
	exitCode := 0

	for i, target := range targets {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		res := who.RunTarget(ctx, target)
		cancel()

		if *jsonOut {
			results = append(results, res)
			if !res.Found() {
				exitCode = 1
			}
			continue
		}

		if i > 0 {
			fmt.Fprintln(stdout)
		}
		if len(targets) > 1 {
			fmt.Fprintf(stdout, "%s=== %s ===%s\n", pal.dim, target, pal.reset)
		}
		if !renderTarget(stdout, stderr, res, pal, *verbose) {
			exitCode = 1
		}
	}

	if *jsonOut {
		if len(results) == 1 {
			if code := writeJSON(stdout, results[0]); code != 0 {
				return code
			}
		} else {
			if code := writeJSON(stdout, results); code != 0 {
				return code
			}
		}
	}

	return exitCode
}

func writeJSON(w io.Writer, v any) int {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return 1
	}
	return 0
}

func tagPrefix(p palette, color, tag string) string {
	raw := "[" + tag + "]"
	pad := " "
	if len(raw) < 10 {
		pad = strings.Repeat(" ", 10-len(raw))
	}
	return color + raw + p.reset + pad
}

func renderDashboard(w io.Writer, d who.DashboardResult, p palette, verbose bool) {
	if d.User != nil {
		fmt.Fprintf(w, "%s%s\n", tagPrefix(p, p.cyan, "user"), d.User.Summary)
	}
	if d.Git != nil {
		line := d.Git.Name
		if d.Git.Email != "" {
			if line != "" {
				line += " <" + d.Git.Email + ">"
			} else {
				line = d.Git.Email
			}
		}
		if d.Git.Scope != "" {
			line += fmt.Sprintf(" %s(%s)%s", p.dim, d.Git.Scope, p.reset)
		}
		fmt.Fprintf(w, "%s%s\n", tagPrefix(p, p.magenta, "git"), line)
	}
	for _, gh := range d.GitHub {
		fmt.Fprintf(w, "%s%s %s(%s)%s\n", tagPrefix(p, p.green, "gh"), gh.User, p.dim, gh.Host, p.reset)
	}
	for _, op := range d.OnePass {
		line := op.Email
		if op.URL != "" {
			if line != "" {
				line += fmt.Sprintf(" %s(%s)%s", p.dim, op.URL, p.reset)
			} else {
				line = op.URL
			}
		}
		fmt.Fprintf(w, "%s%s\n", tagPrefix(p, p.blue, "op"), line)
	}
	if d.GCloud != nil {
		parts := []string{}
		if d.GCloud.Account != "" {
			parts = append(parts, d.GCloud.Account)
		}
		if d.GCloud.Project != "" {
			parts = append(parts, fmt.Sprintf("%sproject=%s%s", p.dim, d.GCloud.Project, p.reset))
		}
		fmt.Fprintf(w, "%s%s\n", tagPrefix(p, p.blue, "gcloud"), strings.Join(parts, " "))
	}
	if d.AWS != nil {
		parts := []string{}
		if d.AWS.Profile != "" {
			parts = append(parts, "profile="+d.AWS.Profile)
		}
		if d.AWS.Region != "" {
			parts = append(parts, fmt.Sprintf("%sregion=%s%s", p.dim, d.AWS.Region, p.reset))
		}
		fmt.Fprintf(w, "%s%s\n", tagPrefix(p, p.yellow, "aws"), strings.Join(parts, " "))
	}
	for _, k := range d.SSH {
		line := k.Type
		if k.Comment != "" {
			if line != "" {
				line += " " + k.Comment
			} else {
				line = k.Comment
			}
		}
		fmt.Fprintf(w, "%s%s\n", tagPrefix(p, p.yellow, "ssh"), line)
	}
	if verbose {
		fmt.Fprintf(w, "%s%dms\n", tagPrefix(p, p.dim, "time"), d.ElapsedMs)
	}
}

func renderTarget(stdout, stderr io.Writer, r who.TargetResult, p palette, verbose bool) bool {
	if !r.Found() {
		fmt.Fprintf(stderr, "%s: not found\n", r.Target)
		return false
	}

	if r.App != nil {
		idPart := ""
		if r.App.Signed != nil && r.App.Signed.Identifier != "" {
			idPart = fmt.Sprintf(" %s(%s)%s", p.dim, r.App.Signed.Identifier, p.reset)
		}
		fmt.Fprintf(stdout, "%s%s%s\n", tagPrefix(p, p.cyan, "app"), r.App.Path, idPart)
		renderCodesign(stdout, r.App.Signed, p)
	}

	for _, proc := range r.Processes {
		line := fmt.Sprintf("%s %s(pid %d, user %s)%s", proc.Name, p.dim, proc.PID, proc.User, p.reset)
		if proc.ExecPath != "" {
			line += fmt.Sprintf(" %s-> %s%s", p.dim, proc.ExecPath, p.reset)
		}
		fmt.Fprintf(stdout, "%s%s\n", tagPrefix(p, p.red, "proc"), line)
		if len(proc.Ancestry) > 0 {
			fmt.Fprintf(stdout, "%s%s\n", tagPrefix(p, p.yellow, "tree"), who.FormatAncestry(proc.Ancestry))
		}
		renderCodesign(stdout, proc.Signed, p)
	}

	if r.File != nil {
		ownerGroup := r.File.Owner
		if r.File.Group != "" {
			ownerGroup += ":" + r.File.Group
		}
		fmt.Fprintf(stdout, "%s%s  %s%s%s  %s\n",
			tagPrefix(p, p.cyan, "file"), ownerGroup, p.dim, r.File.Mode, p.reset, r.File.Path)
		if len(r.File.Contributors) > 0 {
			parts := make([]string, 0, len(r.File.Contributors))
			for _, c := range r.File.Contributors {
				parts = append(parts, fmt.Sprintf("%s (%d)", c.Author, c.Commits))
			}
			fmt.Fprintf(stdout, "%s%s\n", tagPrefix(p, p.magenta, "git"), strings.Join(parts, ", "))
		}
		if r.File.LastCommit != "" {
			fmt.Fprintf(stdout, "%slast: %s\n", tagPrefix(p, p.magenta, "git"), r.File.LastCommit)
		}
	}

	if r.Domain != nil {
		parts := []string{}
		if r.Domain.Registrant != "" {
			parts = append(parts, "registrant="+r.Domain.Registrant)
		}
		if r.Domain.Registrar != "" {
			parts = append(parts, "registrar="+r.Domain.Registrar)
		}
		if len(parts) > 0 {
			fmt.Fprintf(stdout, "%s%s %s(%s)%s\n",
				tagPrefix(p, p.blue, "domain"), strings.Join(parts, ", "), p.dim, r.Domain.Root, p.reset)
		}
	}

	if r.Cert != nil {
		parts := []string{}
		if r.Cert.Organization != "" {
			parts = append(parts, r.Cert.Organization)
		}
		if r.Cert.CommonName != "" {
			parts = append(parts, "CN="+r.Cert.CommonName)
		}
		if r.Cert.Issuer != "" {
			parts = append(parts, fmt.Sprintf("%sissuer=%s%s", p.dim, r.Cert.Issuer, p.reset))
		}
		fmt.Fprintf(stdout, "%s%s\n", tagPrefix(p, p.green, "cert"), strings.Join(parts, ", "))
	}

	if verbose {
		fmt.Fprintf(stdout, "%s%dms\n", tagPrefix(p, p.dim, "time"), r.ElapsedMs)
	}
	return true
}

func renderCodesign(w io.Writer, sig *who.CodesignInfo, p palette) {
	if sig == nil {
		return
	}
	parts := []string{}
	if sig.Authority != "" {
		parts = append(parts, sig.Authority)
	}
	if sig.TeamID != "" && !strings.Contains(sig.Authority, sig.TeamID) {
		parts = append(parts, fmt.Sprintf("TeamID=%s", sig.TeamID))
	}
	if sig.Notarization != "" {
		parts = append(parts, fmt.Sprintf("%s[%s]%s", p.green, sig.Notarization, p.reset))
	}
	if len(parts) > 0 {
		fmt.Fprintf(w, "%s%s\n", tagPrefix(p, p.dim, "signed"), strings.Join(parts, " "))
	}
}
