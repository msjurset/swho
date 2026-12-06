package who

import (
	"context"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ClassifyTarget determines the primary target kind for routing probes.
func ClassifyTarget(target string) string {
	s := strings.TrimSpace(target)
	lower := strings.ToLower(s)

	if strings.HasPrefix(lower, "pid:") {
		if _, err := strconv.Atoi(strings.TrimPrefix(lower, "pid:")); err == nil {
			return "process"
		}
	}

	if _, port := parsePortSpec(s); port != "" {
		return "port"
	}

	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		return "domain"
	}

	cleaned := strings.TrimRight(s, "/")
	if strings.HasSuffix(strings.ToLower(cleaned), ".app") {
		if fi, err := os.Stat(cleaned); err == nil && fi.IsDir() {
			return "app"
		}
	}

	if _, err := os.Lstat(s); err == nil {
		return "file"
	}

	if looksLikeDomain(s) {
		return "domain"
	}

	return "name"
}

func looksLikeDomain(s string) bool {
	if strings.ContainsAny(s, " \t/") || !strings.Contains(s, ".") {
		return false
	}
	if strings.HasPrefix(s, ".") || strings.HasSuffix(s, ".") {
		return false
	}
	labels := strings.Split(s, ".")
	if len(labels) < 2 {
		return false
	}
	tld := labels[len(labels)-1]
	if len(tld) < 2 {
		return false
	}
	for _, r := range tld {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')) {
			return false
		}
	}
	for _, lbl := range labels {
		if lbl == "" {
			return false
		}
		for _, r := range lbl {
			if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-') {
				return false
			}
		}
	}
	return true
}

// RunTarget dispatches the appropriate attribution probes for a single target argument.
func RunTarget(ctx context.Context, target string) TargetResult {
	start := time.Now()
	kind := ClassifyTarget(target)
	res := TargetResult{
		Target: target,
		Kind:   kind,
	}

	switch kind {
	case "port":
		res.Processes = ProbePort(ctx, target)

	case "process":
		pidStr := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(target)), "pid:")
		if pid, err := strconv.Atoi(pidStr); err == nil {
			res.Processes = ProbePID(ctx, pid)
		}

	case "app":
		res.App = ProbeApp(ctx, target)

	case "file":
		res.File = ProbeFile(ctx, target)

	case "domain":
		res.Domain, res.Cert = ProbeDomain(ctx, target)

	default:
		// Bare name (e.g. "Spotless", "Ghostty", "uv"): check macOS app bundle and running processes concurrently.
		var appInfo *AppInfo
		var procs []ProcessInfo
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			appInfo = ProbeApp(ctx, target)
		}()
		go func() {
			defer wg.Done()
			procs = ProbeProcessName(ctx, target)
		}()
		wg.Wait()

		res.App = appInfo
		res.Processes = procs
		if appInfo != nil && len(procs) == 0 {
			res.Kind = "app"
		} else if len(procs) > 0 && appInfo == nil {
			res.Kind = "process"
		} else if appInfo != nil {
			res.Kind = "app"
		}
	}

	res.ElapsedMs = time.Since(start).Milliseconds()
	return res
}
