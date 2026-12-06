package who

import (
	"bufio"
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	procProbeTimeout     = 2 * time.Second
	codesignProbeTimeout = 1 * time.Second
	maxProcessesReported = 5
)

// ParsePSTable parses output of `ps -axo pid=,ppid=,user=,comm=` into a PID-indexed map.
func ParsePSTable(output string) map[int]ProcessNode {
	table := make(map[int]ProcessNode)
	scanner := bufio.NewScanner(strings.NewReader(output))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		// Extract first 3 whitespace-delimited fields (pid, ppid, user), keeping remainder as comm/path.
		pidStr, rest, ok := cutField(line)
		if !ok {
			continue
		}
		ppidStr, rest, ok := cutField(rest)
		if !ok {
			continue
		}
		usr, comm, ok := cutField(rest)
		if !ok {
			continue
		}
		pid, err1 := strconv.Atoi(pidStr)
		ppid, err2 := strconv.Atoi(ppidStr)
		if err1 != nil || err2 != nil {
			continue
		}
		comm = strings.TrimSpace(comm)
		name := filepath.Base(comm)
		if name == "." || name == "/" || name == "" {
			name = comm
		}
		table[pid] = ProcessNode{
			PID:  pid,
			PPID: ppid,
			User: usr,
			Name: name,
			Path: comm,
		}
	}
	return table
}

func cutField(s string) (field, rest string, ok bool) {
	s = strings.TrimLeft(s, " \t")
	if s == "" {
		return "", "", false
	}
	i := strings.IndexAny(s, " \t")
	if i < 0 {
		return s, "", true
	}
	return s[:i], strings.TrimLeft(s[i:], " \t"), true
}

// BuildAncestry builds the root-to-target parent ancestry chain for pid from a process table.
func BuildAncestry(pid int, table map[int]ProcessNode) []ProcessNode {
	var chain []ProcessNode
	visited := make(map[int]bool)
	cur := pid
	for depth := 0; depth < 64; depth++ {
		if visited[cur] {
			break
		}
		node, ok := table[cur]
		if !ok {
			break
		}
		visited[cur] = true
		chain = append(chain, node)
		if node.PPID <= 0 || node.PPID == node.PID {
			break
		}
		cur = node.PPID
	}
	// Reverse to root -> ... -> target order.
	for i, j := 0, len(chain)-1; i < j; i, j = i+1, j-1 {
		chain[i], chain[j] = chain[j], chain[i]
	}
	return chain
}

// FormatAncestry formats an ancestry chain as "launchd(1) -> ... -> proc(123)".
func FormatAncestry(nodes []ProcessNode) string {
	parts := make([]string, 0, len(nodes))
	for _, n := range nodes {
		parts = append(parts, fmt.Sprintf("%s(%d)", n.Name, n.PID))
	}
	return strings.Join(parts, " -> ")
}

func snapshotPSTable(ctx context.Context) map[int]ProcessNode {
	pctx, cancel := context.WithTimeout(ctx, procProbeTimeout)
	defer cancel()
	out, err := exec.CommandContext(pctx, "ps", "-axo", "pid=,ppid=,user=,comm=").Output()
	if err != nil {
		return nil
	}
	return ParsePSTable(string(out))
}

// ProbePort resolves processes bound to a port spec such as ":5432", "tcp:5432", or "udp:53".
func ProbePort(ctx context.Context, portSpec string) []ProcessInfo {
	proto, port := parsePortSpec(portSpec)
	if port == "" {
		return nil
	}

	pids := lsofPIDsForPort(ctx, proto, port)
	if len(pids) == 0 {
		return nil
	}
	return buildProcessInfos(ctx, pids, portSpec)
}

func parsePortSpec(s string) (proto, port string) {
	s = strings.TrimSpace(s)
	lower := strings.ToLower(s)
	switch {
	case strings.HasPrefix(lower, "tcp:"):
		proto = "TCP"
		port = strings.TrimPrefix(lower, "tcp:")
	case strings.HasPrefix(lower, "udp:"):
		proto = "UDP"
		port = strings.TrimPrefix(lower, "udp:")
	case strings.HasPrefix(s, ":"):
		port = strings.TrimPrefix(s, ":")
	default:
		return "", ""
	}
	if _, err := strconv.Atoi(port); err != nil {
		return "", ""
	}
	return proto, port
}

func lsofPIDsForPort(ctx context.Context, proto, port string) []int {
	if _, err := exec.LookPath("lsof"); err != nil {
		return nil
	}
	target := ":" + port
	if proto != "" {
		target = proto + ":" + port
	}

	// Prefer listening TCP sockets first when protocol is unspecified or TCP.
	if proto == "" || proto == "TCP" {
		pctx, cancel := context.WithTimeout(ctx, procProbeTimeout)
		out, _ := exec.CommandContext(pctx, "lsof", "-nP", "-t", "-i", target, "-sTCP:LISTEN").Output()
		cancel()
		if pids := parsePIDLines(string(out)); len(pids) > 0 {
			return pids
		}
	}

	pctx, cancel := context.WithTimeout(ctx, procProbeTimeout)
	defer cancel()
	out, _ := exec.CommandContext(pctx, "lsof", "-nP", "-t", "-i", target).Output()
	return parsePIDLines(string(out))
}

// ProbePID resolves ownership, ancestry, and code signing for a single PID.
func ProbePID(ctx context.Context, pid int) []ProcessInfo {
	if pid <= 0 {
		return nil
	}
	return buildProcessInfos(ctx, []int{pid}, "")
}

// ProbeProcessName resolves processes matching name via pgrep.
func ProbeProcessName(ctx context.Context, name string) []ProcessInfo {
	if _, err := exec.LookPath("pgrep"); err != nil {
		return nil
	}
	pctx, cancel := context.WithTimeout(ctx, procProbeTimeout)
	out, _ := exec.CommandContext(pctx, "pgrep", "-x", name).Output()
	cancel()
	pids := parsePIDLines(string(out))
	if len(pids) == 0 {
		pctx2, cancel2 := context.WithTimeout(ctx, procProbeTimeout)
		out2, _ := exec.CommandContext(pctx2, "pgrep", "-ix", name).Output()
		cancel2()
		pids = parsePIDLines(string(out2))
	}
	if len(pids) == 0 {
		return nil
	}
	return buildProcessInfos(ctx, pids, "")
}

func parsePIDLines(output string) []int {
	seen := make(map[int]bool)
	var pids []int
	scanner := bufio.NewScanner(strings.NewReader(output))
	for scanner.Scan() {
		s := strings.TrimSpace(scanner.Text())
		if s == "" {
			continue
		}
		pid, err := strconv.Atoi(s)
		if err != nil || pid <= 0 || seen[pid] {
			continue
		}
		seen[pid] = true
		pids = append(pids, pid)
	}
	sort.Ints(pids)
	return pids
}

func buildProcessInfos(ctx context.Context, pids []int, portLabel string) []ProcessInfo {
	table := snapshotPSTable(ctx)
	if len(table) == 0 {
		return nil
	}

	if len(pids) > maxProcessesReported {
		pids = pids[:maxProcessesReported]
	}

	var results []ProcessInfo
	signedCache := make(map[string]*CodesignInfo)

	for _, pid := range pids {
		node, ok := table[pid]
		if !ok {
			continue
		}
		ancestry := BuildAncestry(pid, table)
		info := ProcessInfo{
			PID:      node.PID,
			User:     node.User,
			Name:     node.Name,
			ExecPath: node.Path,
			Port:     portLabel,
			Ancestry: ancestry,
		}
		if node.Path != "" && strings.HasPrefix(node.Path, "/") {
			if cached, exists := signedCache[node.Path]; exists {
				info.Signed = cached
			} else {
				sig := probeCodesign(ctx, node.Path, false)
				signedCache[node.Path] = sig
				info.Signed = sig
			}
		}
		results = append(results, info)
	}
	return results
}

func probeCodesign(ctx context.Context, path string, checkNotarization bool) *CodesignInfo {
	if _, err := exec.LookPath("codesign"); err != nil {
		return nil
	}
	pctx, cancel := context.WithTimeout(ctx, codesignProbeTimeout)
	defer cancel()

	// codesign -dvv writes details to stderr.
	out, _ := exec.CommandContext(pctx, "codesign", "-dvv", path).CombinedOutput()
	info := ParseCodesignOutput(string(out))

	if checkNotarization && info != nil && info.Notarization == "" {
		if _, err := exec.LookPath("spctl"); err == nil {
			sctx, scancel := context.WithTimeout(ctx, codesignProbeTimeout)
			sout, _ := exec.CommandContext(sctx, "spctl", "-a", "-vv", path).CombinedOutput()
			scancel()
			if note := parseSpctlNotarization(string(sout)); note != "" {
				info.Notarization = note
			}
		}
	}
	return info
}

// ParseCodesignOutput parses `codesign -dvv` stderr output for Authority, TeamIdentifier, Identifier, and Notarization Ticket.
func ParseCodesignOutput(output string) *CodesignInfo {
	var info CodesignInfo
	scanner := bufio.NewScanner(strings.NewReader(output))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		switch k {
		case "Identifier":
			if info.Identifier == "" {
				info.Identifier = v
			}
		case "Authority":
			// First Authority line is the leaf developer/organization certificate.
			if info.Authority == "" {
				info.Authority = v
			}
		case "TeamIdentifier":
			if v != "" && v != "not set" {
				info.TeamID = v
			}
		case "Notarization Ticket":
			if v != "" {
				info.Notarization = v
			}
		}
	}
	if info.Authority == "" && info.TeamID == "" && info.Identifier == "" && info.Notarization == "" {
		return nil
	}
	return &info
}

func parseSpctlNotarization(output string) string {
	scanner := bufio.NewScanner(strings.NewReader(output))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "source=") {
			src := strings.TrimPrefix(line, "source=")
			if strings.Contains(strings.ToLower(src), "notarized") {
				return "notarized"
			}
			return src
		}
	}
	return ""
}
