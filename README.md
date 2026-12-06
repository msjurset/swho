# swho

`swho` is a fast, zero-dependency Go CLI for local identity, ownership, and process-tree attribution. It completes the 5 W's + H toolkit (`swhatis`, `swhere`, `when`, `swho`, `how`, `why`, `explain`).

## Features

- **Identity Dashboard (`swho`)**: Concurrently checks active developer identities (each with a tight 400ms timeout, never blocking or triggering biometric prompts):
  - System user and active TTY session count (`/usr/bin/who`)
  - Git identity (`user.name`, `user.email`, repo vs. global scope)
  - GitHub CLI active account and host (`gh auth status`, never tokens)
  - 1Password CLI accounts (`op account list --format=json`, non-interactive, 300ms timeout)
  - Google Cloud active account and project (reads `~/.config/gcloud/configurations/config_<active>` directly in Go)
  - AWS profile and region environment variables (`AWS_PROFILE`, `AWS_REGION`)
  - SSH agent loaded key types and comments (`ssh-add -l`, never private keys)
- **Port & Process Attribution (`swho :5432`, `swho pid:2651`, `swho uv`)**:
  - Resolves listening or running PIDs via `lsof` / `pgrep`
  - Builds the full parent process ancestry chain (`launchd(1) -> ... -> postgres(2651)`)
  - Reports owning Unix user, executable path, and macOS `codesign` developer/Team ID authority
- **File & Directory Ownership (`swho README.md`, `swho .`)**:
  - Filesystem `owner:group` and permissions mode
  - Top 3 git contributors (`git shortlog -sn`) and last committer (`git log -1`)
- **macOS App Signing (`swho Spotless`, `swho Ghostty`)**:
  - Locates `.app` bundles across `/Applications`, `~/Applications`, and `/System/Applications` (case-insensitive)
  - Reports Developer/Organization (`Authority`), `TeamIdentifier`, bundle `Identifier`, and notarization status
- **Domain & TLS Certificate Ownership (`swho github.com`, `swho https://apple.com`)**:
  - Queries `https://rdap.org/domain/<root>` for registrar and registrant organization
  - Performs a TLS handshake to report certificate Organization, CN, and Issuer
- **Pipe-Aware & Scriptable**: Accepts targets from stdin when piped, supports `-json` structured output, and respects `NO_COLOR`.

## Installation

```sh
make all
make install
```

This installs:
- Binary to `~/.local/bin/swho` (and `~/workspace/go/bin/swho` if present)
- Man page to `~/.local/share/man/man1/swho.1`
- Zsh completions to `~/.oh-my-zsh/custom/completions/_swho`

## Usage

```sh
# Active developer identity dashboard
swho

# Port listener, PID, or process name
swho :5432
swho pid:2651
swho uv

# File or directory owner and git contributors
swho README.md
swho .

# macOS app bundle signing and notarization
swho Spotless
swho Ghostty

# Domain RDAP and TLS certificate ownership
swho github.com
swho https://apple.com

# JSON output and timing
swho -json :5432
swho -v

# Piped targets
printf "README.md\n:5432\n" | swho
```

## Flags

| Flag | Description |
|------|-------------|
| `-json` | Output structured JSON |
| `-v` | Show elapsed probe timing in milliseconds |
| `-completion <shell>` | Print shell completion script (`zsh` or `bash`) |
| `-version` | Print version and exit |

## Interactive `who` Zsh Wrapper

An optional Zsh wrapper (`~/.zsh.d/swho.zsh`) provides a `who()` function with full POSIX parity:
- Standard POSIX `/usr/bin/who` flags (`-a`, `-b`, `-d`, `-H`, `-l`, `-m`, `-p`, `-q`, `-r`, `-s`, `-t`, `-T`, `-u`, `am`) delegate directly to `/usr/bin/who`.
- All other invocations delegate to `swho`.
- Non-interactive scripts continue calling `/usr/bin/who` directly.

## License

MIT License. Copyright (c) 2026 Mark Sjurseth.
