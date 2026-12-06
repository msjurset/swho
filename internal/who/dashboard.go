package who

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	dashboardProbeTimeout = 400 * time.Millisecond
	opProbeTimeout        = 300 * time.Millisecond
)

// RunDashboard concurrently probes active developer identities.
func RunDashboard(ctx context.Context) DashboardResult {
	start := time.Now()
	var res DashboardResult
	var mu sync.Mutex
	var wg sync.WaitGroup

	runProbe := func(fn func()) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			fn()
		}()
	}

	runProbe(func() {
		u := probeUser(ctx)
		if u != nil {
			mu.Lock()
			res.User = u
			mu.Unlock()
		}
	})

	runProbe(func() {
		g := probeGitIdentity(ctx)
		if g != nil {
			mu.Lock()
			res.Git = g
			mu.Unlock()
		}
	})

	runProbe(func() {
		gh := probeGHAuth(ctx)
		if len(gh) > 0 {
			mu.Lock()
			res.GitHub = gh
			mu.Unlock()
		}
	})

	runProbe(func() {
		op := probeOPAccounts(ctx)
		if len(op) > 0 {
			mu.Lock()
			res.OnePass = op
			mu.Unlock()
		}
	})

	runProbe(func() {
		gc := probeGCloud()
		if gc != nil {
			mu.Lock()
			res.GCloud = gc
			mu.Unlock()
		}
	})

	runProbe(func() {
		aws := probeAWS()
		if aws != nil {
			mu.Lock()
			res.AWS = aws
			mu.Unlock()
		}
	})

	runProbe(func() {
		keys := probeSSHAgent(ctx)
		if len(keys) > 0 {
			mu.Lock()
			res.SSH = keys
			mu.Unlock()
		}
	})

	wg.Wait()
	res.ElapsedMs = time.Since(start).Milliseconds()
	return res
}

func probeUser(ctx context.Context) *UserIdentity {
	u, err := user.Current()
	if err != nil {
		return nil
	}
	id := &UserIdentity{
		Username: u.Username,
		UID:      u.Uid,
		GID:      u.Gid,
		Name:     u.Name,
	}

	pctx, cancel := context.WithTimeout(ctx, dashboardProbeTimeout)
	defer cancel()
	out, err := exec.CommandContext(pctx, "/usr/bin/who").Output()
	if err == nil {
		sessions := 0
		scanner := bufio.NewScanner(bytes.NewReader(out))
		for scanner.Scan() {
			fields := strings.Fields(scanner.Text())
			if len(fields) > 0 && fields[0] == u.Username {
				sessions++
			}
		}
		id.Sessions = sessions
	}

	if id.Sessions == 1 {
		id.Summary = fmt.Sprintf("%s (1 session)", id.Username)
	} else if id.Sessions > 1 {
		id.Summary = fmt.Sprintf("%s (%d sessions)", id.Username, id.Sessions)
	} else {
		id.Summary = id.Username
	}
	return id
}

func probeGitIdentity(ctx context.Context) *GitIdentity {
	pctx, cancel := context.WithTimeout(ctx, dashboardProbeTimeout)
	defer cancel()

	name, nameScope := gitConfigValue(pctx, "user.name")
	email, emailScope := gitConfigValue(pctx, "user.email")
	if name == "" && email == "" {
		return nil
	}

	scope := "global"
	if nameScope == "repo" || emailScope == "repo" {
		scope = "repo"
	}
	return &GitIdentity{
		Name:  name,
		Email: email,
		Scope: scope,
	}
}

func gitConfigValue(ctx context.Context, key string) (string, string) {
	out, err := exec.CommandContext(ctx, "git", "config", "--show-scope", "--get", key).Output()
	if err != nil {
		return "", ""
	}
	line := strings.TrimSpace(string(out))
	if line == "" {
		return "", ""
	}
	parts := strings.SplitN(line, "\t", 2)
	if len(parts) != 2 {
		return strings.TrimSpace(line), "global"
	}
	scope := strings.TrimSpace(parts[0])
	val := strings.TrimSpace(parts[1])
	if scope == "local" || scope == "worktree" {
		return val, "repo"
	}
	return val, "global"
}

func probeGHAuth(ctx context.Context) []GHAccount {
	if _, err := exec.LookPath("gh"); err != nil {
		return nil
	}
	pctx, cancel := context.WithTimeout(ctx, dashboardProbeTimeout)
	defer cancel()

	cmd := exec.CommandContext(pctx, "gh", "auth", "status")
	// gh auth status writes to stderr or stdout depending on version.
	out, _ := cmd.CombinedOutput()
	if len(out) == 0 {
		return nil
	}
	return ParseGHAuthStatus(string(out))
}

// ParseGHAuthStatus extracts active GitHub CLI accounts from `gh auth status` output without tokens.
func ParseGHAuthStatus(output string) []GHAccount {
	var accounts []GHAccount
	var current *GHAccount

	scanner := bufio.NewScanner(strings.NewReader(output))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if idx := strings.Index(line, "Logged in to "); idx >= 0 {
			rest := line[idx+len("Logged in to "):]
			fields := strings.Fields(rest)
			if len(fields) >= 3 && fields[1] == "account" {
				if current != nil {
					accounts = append(accounts, *current)
				}
				current = &GHAccount{
					Host:   fields[0],
					User:   strings.TrimRight(fields[2], ",()"),
					Active: true,
				}
			}
			continue
		}
		if current != nil && strings.Contains(line, "Active account:") {
			if strings.Contains(line, "false") {
				current.Active = false
			} else if strings.Contains(line, "true") {
				current.Active = true
			}
		}
	}
	if current != nil {
		accounts = append(accounts, *current)
	}

	var active []GHAccount
	for _, a := range accounts {
		if a.Active {
			active = append(active, a)
		}
	}
	if len(active) > 0 {
		return active
	}
	return accounts
}

func probeOPAccounts(ctx context.Context) []OPAccount {
	if _, err := exec.LookPath("op"); err != nil {
		return nil
	}
	pctx, cancel := context.WithTimeout(ctx, opProbeTimeout)
	defer cancel()

	cmd := exec.CommandContext(pctx, "op", "account", "list", "--format=json")
	cmd.Env = append(os.Environ(), "OP_BIOMETRIC_UNLOCK_ENABLED=false")
	out, err := cmd.Output()
	if err != nil || len(out) == 0 {
		return nil
	}
	var raw []struct {
		URL   string `json:"url"`
		Email string `json:"email"`
	}
	if err := json.Unmarshal(out, &raw); err != nil {
		return nil
	}
	var res []OPAccount
	for _, item := range raw {
		if item.Email != "" || item.URL != "" {
			res = append(res, OPAccount{
				URL:   item.URL,
				Email: item.Email,
			})
		}
	}
	return res
}

func probeGCloud() *GCloudIdentity {
	cfgDir := os.Getenv("CLOUDSDK_CONFIG")
	if cfgDir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil
		}
		cfgDir = filepath.Join(home, ".config", "gcloud")
	}

	activeName := "default"
	if data, err := os.ReadFile(filepath.Join(cfgDir, "active_config")); err == nil {
		if s := strings.TrimSpace(string(data)); s != "" {
			activeName = s
		}
	}

	cfgPath := filepath.Join(cfgDir, "configurations", "config_"+activeName)
	f, err := os.Open(cfgPath)
	if err != nil {
		return nil
	}
	defer f.Close()

	gc := ParseGCloudConfig(f)
	if gc == nil {
		return nil
	}
	gc.Config = activeName
	return gc
}

// ParseGCloudConfig parses a gcloud INI configuration file for core.account and core.project.
func ParseGCloudConfig(r io.Reader) *GCloudIdentity {
	var account, project string
	section := ""
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			continue
		}
		if section != "core" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.TrimSpace(v)
		switch k {
		case "account":
			account = v
		case "project":
			project = v
		}
	}
	if account == "" && project == "" {
		return nil
	}
	return &GCloudIdentity{
		Account: account,
		Project: project,
	}
}

func probeAWS() *AWSIdentity {
	profile := os.Getenv("AWS_PROFILE")
	if profile == "" {
		profile = os.Getenv("AWS_DEFAULT_PROFILE")
	}
	region := os.Getenv("AWS_REGION")
	if region == "" {
		region = os.Getenv("AWS_DEFAULT_REGION")
	}
	if profile == "" && region == "" {
		return nil
	}
	return &AWSIdentity{
		Profile: profile,
		Region:  region,
	}
}

func probeSSHAgent(ctx context.Context) []SSHKey {
	if _, err := exec.LookPath("ssh-add"); err != nil {
		return nil
	}
	pctx, cancel := context.WithTimeout(ctx, dashboardProbeTimeout)
	defer cancel()

	out, err := exec.CommandContext(pctx, "ssh-add", "-l").Output()
	if err != nil || len(out) == 0 {
		return nil
	}
	return ParseSSHAddList(string(out))
}

// ParseSSHAddList extracts key types and comments from `ssh-add -l` output.
func ParseSSHAddList(output string) []SSHKey {
	var keys []SSHKey
	scanner := bufio.NewScanner(strings.NewReader(output))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.Contains(line, "no identities") {
			continue
		}
		// Format: <bits> <fingerprint> <comment...> (<TYPE>)
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		last := fields[len(fields)-1]
		keyType := ""
		commentParts := fields[2:]
		if strings.HasPrefix(last, "(") && strings.HasSuffix(last, ")") {
			keyType = strings.TrimSuffix(strings.TrimPrefix(last, "("), ")")
			commentParts = fields[2 : len(fields)-1]
		}
		comment := strings.Join(commentParts, " ")
		if keyType == "" && comment == "" {
			continue
		}
		keys = append(keys, SSHKey{
			Type:    keyType,
			Comment: comment,
		})
	}
	return keys
}
