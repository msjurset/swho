package who

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const gitFileProbeTimeout = 1500 * time.Millisecond

// ProbeFile inspects filesystem ownership, permissions, and git contributors for path.
func ProbeFile(ctx context.Context, path string) *FileInfo {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil
	}

	owner := ""
	group := ""
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		uidStr := strconv.FormatUint(uint64(st.Uid), 10)
		gidStr := strconv.FormatUint(uint64(st.Gid), 10)
		if u, err := user.LookupId(uidStr); err == nil {
			owner = u.Username
		} else {
			owner = uidStr
		}
		if g, err := user.LookupGroupId(gidStr); err == nil {
			group = g.Name
		} else {
			group = gidStr
		}
	}

	absPath, err := filepath.Abs(path)
	if err != nil {
		absPath = path
	}

	info := &FileInfo{
		Path:  path,
		Owner: owner,
		Group: group,
		Mode:  fi.Mode().String(),
		IsDir: fi.IsDir(),
	}

	gitDir := absPath
	if !fi.IsDir() {
		gitDir = filepath.Dir(absPath)
	}

	if _, err := exec.LookPath("git"); err == nil {
		pctx, cancel := context.WithTimeout(ctx, gitFileProbeTimeout)
		defer cancel()

		// Pass HEAD explicitly so `git shortlog` never blocks waiting on stdin.
		shortOut, err := exec.CommandContext(pctx, "git", "-C", gitDir, "shortlog", "-sn", "HEAD", "--", absPath).Output()
		if err == nil && len(shortOut) > 0 {
			info.Contributors = ParseGitShortlog(string(shortOut), 3)
		}

		logOut, err := exec.CommandContext(pctx, "git", "-C", gitDir, "log", "-1", "--format=%an <%ae> (%ar)", "--", absPath).Output()
		if err == nil {
			if s := strings.TrimSpace(string(logOut)); s != "" {
				info.LastCommit = s
			}
		}
	}

	return info
}

// ParseGitShortlog parses `git shortlog -sn` lines and returns up to limit contributors.
func ParseGitShortlog(output string, limit int) []GitContributor {
	var out []GitContributor
	scanner := bufio.NewScanner(strings.NewReader(output))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		countStr, author, ok := cutField(line)
		if !ok || author == "" {
			continue
		}
		n, err := strconv.Atoi(countStr)
		if err != nil {
			continue
		}
		out = append(out, GitContributor{
			Commits: n,
			Author:  strings.TrimSpace(author),
		})
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out
}
