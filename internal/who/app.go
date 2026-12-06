package who

import (
	"context"
	"os"
	"path/filepath"
	"strings"
)

// ProbeApp locates a macOS .app bundle by name or path and inspects its code signature.
func ProbeApp(ctx context.Context, target string) *AppInfo {
	appPath := findAppBundle(target)
	if appPath == "" {
		return nil
	}
	name := strings.TrimSuffix(filepath.Base(appPath), ".app")
	sig := probeCodesign(ctx, appPath, true)
	return &AppInfo{
		Name:   name,
		Path:   appPath,
		Signed: sig,
	}
}

func findAppBundle(target string) string {
	cleaned := strings.TrimRight(target, "/")
	if strings.HasSuffix(strings.ToLower(cleaned), ".app") {
		if fi, err := os.Stat(cleaned); err == nil && fi.IsDir() {
			return cleaned
		}
	}

	want := strings.ToLower(strings.TrimSuffix(filepath.Base(cleaned), ".app")) + ".app"
	var dirs []string
	dirs = append(dirs, "/Applications", "/Applications/Utilities")
	if home, err := os.UserHomeDir(); err == nil {
		dirs = append(dirs, filepath.Join(home, "Applications"))
	}
	dirs = append(dirs, "/System/Applications", "/System/Applications/Utilities")

	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if strings.ToLower(e.Name()) == want {
				return filepath.Join(dir, e.Name())
			}
		}
	}
	return ""
}
