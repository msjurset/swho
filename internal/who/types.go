package who

// DashboardResult holds the concurrent identity dashboard snapshot for `swho` with no arguments.
type DashboardResult struct {
	User      *UserIdentity   `json:"user,omitempty"`
	Git       *GitIdentity    `json:"git,omitempty"`
	GitHub    []GHAccount     `json:"github,omitempty"`
	OnePass   []OPAccount     `json:"onepassword,omitempty"`
	GCloud    *GCloudIdentity `json:"gcloud,omitempty"`
	AWS       *AWSIdentity    `json:"aws,omitempty"`
	SSH       []SSHKey        `json:"ssh,omitempty"`
	ElapsedMs int64           `json:"elapsed_ms"`
}

// Found reports whether any identity information was gathered.
func (d DashboardResult) Found() bool {
	return d.User != nil || d.Git != nil || len(d.GitHub) > 0 ||
		len(d.OnePass) > 0 || d.GCloud != nil || d.AWS != nil || len(d.SSH) > 0
}

// UserIdentity holds the current Unix user and active TTY session summary.
type UserIdentity struct {
	Username string `json:"username"`
	UID      string `json:"uid,omitempty"`
	GID      string `json:"gid,omitempty"`
	Name     string `json:"name,omitempty"`
	Sessions int    `json:"sessions"`
	Summary  string `json:"summary"`
}

// GitIdentity holds the effective git user.name and user.email and their scope.
type GitIdentity struct {
	Name  string `json:"name,omitempty"`
	Email string `json:"email,omitempty"`
	Scope string `json:"scope,omitempty"` // "repo" or "global"
}

// GHAccount holds an active GitHub CLI account without tokens.
type GHAccount struct {
	Host   string `json:"host"`
	User   string `json:"user"`
	Active bool   `json:"active"`
}

// OPAccount holds a non-interactive 1Password CLI account entry.
type OPAccount struct {
	URL   string `json:"url"`
	Email string `json:"email"`
}

// GCloudIdentity holds the active gcloud configuration's account and project.
type GCloudIdentity struct {
	Config  string `json:"config,omitempty"`
	Account string `json:"account,omitempty"`
	Project string `json:"project,omitempty"`
}

// AWSIdentity holds active AWS profile and region environment variables.
type AWSIdentity struct {
	Profile string `json:"profile,omitempty"`
	Region  string `json:"region,omitempty"`
}

// SSHKey holds a loaded SSH agent key's type and comment (never private key material).
type SSHKey struct {
	Type    string `json:"type"`
	Comment string `json:"comment,omitempty"`
}

// TargetResult holds all attribution probes for a single target argument.
type TargetResult struct {
	Target    string        `json:"target"`
	Kind      string        `json:"kind"` // "process", "port", "file", "app", "domain"
	Processes []ProcessInfo `json:"processes,omitempty"`
	File      *FileInfo     `json:"file,omitempty"`
	App       *AppInfo      `json:"app,omitempty"`
	Domain    *DomainInfo   `json:"domain,omitempty"`
	Cert      *CertInfo     `json:"cert,omitempty"`
	ElapsedMs int64         `json:"elapsed_ms"`
}

// Found reports whether any probe produced attribution data for this target.
func (r TargetResult) Found() bool {
	return len(r.Processes) > 0 || r.File != nil || r.App != nil || r.Domain != nil || r.Cert != nil
}

// ProcessNode represents one process in a parent ancestry chain.
type ProcessNode struct {
	PID  int    `json:"pid"`
	PPID int    `json:"ppid"`
	User string `json:"user"`
	Name string `json:"name"`
	Path string `json:"path,omitempty"`
}

// ProcessInfo holds resolved process ownership, ancestry chain, and signing info.
type ProcessInfo struct {
	PID      int           `json:"pid"`
	User     string        `json:"user"`
	Name     string        `json:"name"`
	ExecPath string        `json:"exec_path,omitempty"`
	Port     string        `json:"port,omitempty"`
	Ancestry []ProcessNode `json:"ancestry,omitempty"`
	Signed   *CodesignInfo `json:"signed,omitempty"`
}

// CodesignInfo holds macOS code signing and notarization details.
type CodesignInfo struct {
	Identifier   string `json:"identifier,omitempty"`
	Authority    string `json:"authority,omitempty"`
	TeamID       string `json:"team_id,omitempty"`
	Notarization string `json:"notarization,omitempty"`
}

// FileInfo holds filesystem ownership and git attribution for a file or directory.
type FileInfo struct {
	Path         string           `json:"path"`
	Owner        string           `json:"owner"`
	Group        string           `json:"group"`
	Mode         string           `json:"mode"`
	IsDir        bool             `json:"is_dir,omitempty"`
	Contributors []GitContributor `json:"contributors,omitempty"`
	LastCommit   string           `json:"last_commit,omitempty"`
}

// GitContributor holds a commit count and author name from git shortlog.
type GitContributor struct {
	Commits int    `json:"commits"`
	Author  string `json:"author"`
}

// AppInfo holds macOS application bundle location and signing details.
type AppInfo struct {
	Name   string        `json:"name"`
	Path   string        `json:"path"`
	Signed *CodesignInfo `json:"signed,omitempty"`
}

// DomainInfo holds RDAP registrar and registrant organization details.
type DomainInfo struct {
	Domain     string `json:"domain"`
	Root       string `json:"root"`
	Registrar  string `json:"registrar,omitempty"`
	Registrant string `json:"registrant,omitempty"`
}

// CertInfo holds leaf TLS certificate subject and issuer details.
type CertInfo struct {
	Host         string `json:"host"`
	CommonName   string `json:"common_name,omitempty"`
	Organization string `json:"organization,omitempty"`
	Issuer       string `json:"issuer,omitempty"`
}
