package who

import (
	"strings"
	"testing"
)

func TestBuildAncestry(t *testing.T) {
	psSample := `
    1     0 root      /sbin/launchd
  100     1 testuser  /Applications/Ghostty.app/Contents/MacOS/ghostty
  250   100 testuser  /bin/zsh
 2651   250 testuser  /opt/homebrew/opt/postgresql/bin/postgres
`
	table := ParsePSTable(psSample)
	chain := BuildAncestry(2651, table)
	got := FormatAncestry(chain)
	want := "launchd(1) -> ghostty(100) -> zsh(250) -> postgres(2651)"
	if got != want {
		t.Fatalf("FormatAncestry = %q, want %q", got, want)
	}
	if chain[len(chain)-1].User != "testuser" {
		t.Errorf("leaf user = %q, want testuser", chain[len(chain)-1].User)
	}
	if chain[1].Path != "/Applications/Ghostty.app/Contents/MacOS/ghostty" {
		t.Errorf("path with spaces parsed as %q", chain[1].Path)
	}
}

func TestBuildAncestryCycleProtection(t *testing.T) {
	table := map[int]ProcessNode{
		10: {PID: 10, PPID: 20, User: "testuser", Name: "procA"},
		20: {PID: 20, PPID: 10, User: "testuser", Name: "procB"},
	}
	chain := BuildAncestry(10, table)
	if len(chain) != 2 {
		t.Fatalf("expected cycle to terminate at length 2, got %d", len(chain))
	}
}

func TestParseRDAP(t *testing.T) {
	payload := []byte(`{
  "ldhName": "example.com",
  "entities": [
    {
      "roles": ["registrar"],
      "vcardArray": [
        "vcard",
        [
          ["version", {}, "text", "4.0"],
          ["fn", {}, "text", "Example Registrar, Inc."]
        ]
      ]
    },
    {
      "roles": ["registrant"],
      "vcardArray": [
        "vcard",
        [
          ["version", {}, "text", "4.0"],
          ["org", {}, "text", "Example Org LLC"]
        ]
      ]
    }
  ]
}`)

	info := ParseRDAP(payload, "www.example.com", "example.com")
	if info == nil {
		t.Fatal("ParseRDAP returned nil")
	}
	if info.Registrar != "Example Registrar, Inc." {
		t.Errorf("Registrar = %q, want %q", info.Registrar, "Example Registrar, Inc.")
	}
	if info.Registrant != "Example Org LLC" {
		t.Errorf("Registrant = %q, want %q", info.Registrant, "Example Org LLC")
	}
}

func TestNormalizeDomain(t *testing.T) {
	tests := []struct {
		in       string
		wantHost string
		wantRoot string
	}{
		{"example.com", "example.com", "example.com"},
		{"https://sub.example.com/path?q=1", "sub.example.com", "example.com"},
		{"https://docs.example.co.uk:8443/index", "docs.example.co.uk", "example.co.uk"},
		{"EXAMPLE.ORG.", "example.org", "example.org"},
	}
	for _, tc := range tests {
		host, root := NormalizeDomain(tc.in)
		if host != tc.wantHost || root != tc.wantRoot {
			t.Errorf("NormalizeDomain(%q) = (%q, %q), want (%q, %q)", tc.in, host, root, tc.wantHost, tc.wantRoot)
		}
	}
}

func TestParseGCloudConfig(t *testing.T) {
	ini := `
# gcloud default configuration
[core]
account = alice@example.com
project = example-prod-123
disable_usage_reporting = True

[compute]
region = us-central1
`
	gc := ParseGCloudConfig(strings.NewReader(ini))
	if gc == nil {
		t.Fatal("ParseGCloudConfig returned nil")
	}
	if gc.Account != "alice@example.com" {
		t.Errorf("Account = %q, want alice@example.com", gc.Account)
	}
	if gc.Project != "example-prod-123" {
		t.Errorf("Project = %q, want example-prod-123", gc.Project)
	}
}

func TestParseGCloudConfigEmpty(t *testing.T) {
	ini := `[compute]
region = us-east1
`
	if gc := ParseGCloudConfig(strings.NewReader(ini)); gc != nil {
		t.Fatalf("expected nil for config without core section, got %+v", gc)
	}
}

func TestParseCodesignOutput(t *testing.T) {
	sample := `
Executable=/Applications/Example.app/Contents/MacOS/Example
Identifier=com.example.app
Authority=Developer ID Application: Example Corp (ABCDE12345)
Authority=Developer ID Certification Authority
Authority=Apple Root CA
TeamIdentifier=ABCDE12345
Notarization Ticket=stapled
`
	sig := ParseCodesignOutput(sample)
	if sig == nil {
		t.Fatal("ParseCodesignOutput returned nil")
	}
	if sig.Identifier != "com.example.app" {
		t.Errorf("Identifier = %q", sig.Identifier)
	}
	if sig.Authority != "Developer ID Application: Example Corp (ABCDE12345)" {
		t.Errorf("Authority = %q", sig.Authority)
	}
	if sig.TeamID != "ABCDE12345" {
		t.Errorf("TeamID = %q", sig.TeamID)
	}
	if sig.Notarization != "stapled" {
		t.Errorf("Notarization = %q", sig.Notarization)
	}
}

func TestParseGHAuthStatus(t *testing.T) {
	sample := `github.com
  ✓ Logged in to github.com account alice (keyring)
  - Active account: true
  - Token: gho_************************************

  ✓ Logged in to github.com account testuser (keyring)
  - Active account: false
`
	accs := ParseGHAuthStatus(sample)
	if len(accs) != 1 {
		t.Fatalf("expected 1 active account, got %d: %+v", len(accs), accs)
	}
	if accs[0].Host != "github.com" || accs[0].User != "alice" {
		t.Errorf("got %+v", accs[0])
	}
}

func TestParseSSHAddList(t *testing.T) {
	sample := `256 SHA256:abcdef1234567890 alice@example.com (ED25519)
4096 SHA256:0987654321fedcba testuser laptop (RSA)
`
	keys := ParseSSHAddList(sample)
	if len(keys) != 2 {
		t.Fatalf("expected 2 keys, got %d", len(keys))
	}
	if keys[0].Type != "ED25519" || keys[0].Comment != "alice@example.com" {
		t.Errorf("key[0] = %+v", keys[0])
	}
	if keys[1].Type != "RSA" || keys[1].Comment != "testuser laptop" {
		t.Errorf("key[1] = %+v", keys[1])
	}
}

func TestParseGitShortlog(t *testing.T) {
	sample := `    42	Alice Example
    17	Test User
     5	Bob Example
     2	Carol Example
`
	contribs := ParseGitShortlog(sample, 3)
	if len(contribs) != 3 {
		t.Fatalf("expected 3 contributors, got %d", len(contribs))
	}
	if contribs[0].Commits != 42 || contribs[0].Author != "Alice Example" {
		t.Errorf("contribs[0] = %+v", contribs[0])
	}
}

func TestClassifyTarget(t *testing.T) {
	tests := []struct {
		target string
		want   string
	}{
		{":5432", "port"},
		{"tcp:8080", "port"},
		{"udp:53", "port"},
		{"pid:2651", "process"},
		{"https://example.com", "domain"},
		{"example.com", "domain"},
		{"Spotless", "name"},
	}
	for _, tc := range tests {
		if got := ClassifyTarget(tc.target); got != tc.want {
			t.Errorf("ClassifyTarget(%q) = %q, want %q", tc.target, got, tc.want)
		}
	}
}
