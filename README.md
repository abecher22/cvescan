# cvescan

A single-binary CLI that detects known CVEs affecting software installed on
your machine (macOS, Linux, and Windows), using the [NVD](https://nvd.nist.gov/developers)
(National Vulnerability Database) API and [OSV.dev](https://osv.dev) for
language packages. Results open in an interactive k9s-style TUI; pass
`--no-tui` (or pipe the output) for the plain table, `--json` for
machine-readable output, or `--sarif` for SARIF 2.1.0 (GitHub code scanning).

## Installation

### macOS — Homebrew

```sh
brew install abecher22/tap/cvescan
```

### Linux — Debian and Ubuntu

Download the `.deb` for your architecture from the
[releases page](https://github.com/abecher22/cvescan/releases) and install
it with `dpkg`:

```sh
sudo dpkg -i cvescan_<version>_amd64.deb   # x86_64
sudo dpkg -i cvescan_<version>_arm64.deb   # ARM64
```

### Windows

Download the `.zip` for your architecture from the
[releases page](https://github.com/abecher22/cvescan/releases), extract it,
and run the executable:

```powershell
# Extract cvescan_<version>_windows_amd64.zip
.\cvescan.exe
```

Or install with [WinGet](https://github.com/microsoft/winget-pkgs) (when available):

```powershell
winget install cvescan
```

### Any platform with Go — go install

```sh
go install github.com/abecher22/cvescan/cmd/cvescan@latest
```

### From source

```sh
make build   # builds ./bin/cvescan
```

## How it works

1. **Inventory** — enumerates installed applications with
   `system_profiler SPApplicationsDataType` (on Linux the inventory comes
   from the distro package manager — see [Linux support](#linux-support)),
   then fills gaps by scanning the
   standard app directories on disk (`/Applications`,
   `/System/Applications`, …). Recent macOS hides system-protected bundles
   like Safari from `system_profiler` (and hosts them behind symlinks into
   `/System/Cryptexes/...`), so the disk pass matters. Homebrew formulae —
   software `system_profiler` never reports — come from `brew list`; see
   [Homebrew formulae](#homebrew-formulae). Language packages installed by
   pip, npm, gem, cargo, and `go install` come from those managers; see
   [Language packages](#language-packages). The macOS version itself comes
   from `sw_vers`. Browser extensions live inside the browsers rather than
   in `/Applications`, so they are enumerated separately from the profile
   directories — see [Browser extensions](#browser-extensions).
2. **CPE resolution** — maps each app name to a product in the NVD CPE
   dictionary (e.g. `Safari` → `cpe:2.3:a:apple:safari`). Candidates are
   scored by title match, and the installed version is used to disambiguate
   products that share a name but live on different version tracks — this
   is what keeps Docker Desktop (4.x) from inheriting Docker Engine (18.x)
   CVEs. Apps with no plausible CPE are skipped and reported.
3. **CVE fetch** — pulls every CVE that references the product via the NVD
   API's `virtualMatchString` query, with pagination.
4. **Local version matching** — evaluates each CVE's `cpeMatch` version
   ranges (`versionStartIncluding`, `versionEndExcluding`, …) against the
   version you actually have installed, so results are version-accurate
   rather than keyword noise.
5. **Exploit intelligence** — cross-references every finding against the
   CISA Known Exploited Vulnerabilities catalog and FIRST.org's EPSS
   scores, so the report says which CVEs are confirmed exploited in the
   wild and how likely the rest are — see
   [Exploit intelligence](#exploit-intelligence).

Language packages take a different route: the NVD CPE dictionary has almost
no CPEs for them, so they are checked against **OSV.dev** — the open
vulnerability database that records advisories per package ecosystem — which
matches the installed version server-side in one request per package; see
[Language packages](#language-packages).

On Debian and Ubuntu, distro packages take a third route: they are checked
against the distribution's own security data — published to OSV.dev and
recording backported fixes — rather than NVD's upstream version matching;
see [Linux support](#linux-support).

A scan reports what it could not check, too: targets whose lookups failed
are listed in the result's `errors` array — and, in SARIF, as run-level
notifications — so a consumer can tell "never checked" from
"checked-and-clean". The table shows the count; `--verbose` lists them.

Responses are cached on disk in `~/Library/Caches/cvescan` (CPE dictionary
for 30 days, CVE data for 24 hours), so repeat scans are fast and need far
fewer API calls. Once the 24-hour window has passed, a product's CVE list is
not re-fetched in full: the scan asks NVD only for the CVEs modified since the
list was last written (its `lastModStartDate`) and merges them into the stored
set, so a scan days apart costs a handful of requests instead of the product's
whole history. A list older than NVD's 120-day date-range window — or one
named by `--refresh` — is re-fetched in full. The cache also bounds its own
growth: every run drops cached responses that have outlived the longest TTL
(30 days), and `--clean-cache` removes all of it on demand — the response
cache, the per-product CVE store, and the remediation entries — keeping the
scan history. Scan targets are processed by a worker pool sized from the NVD
rate limit in effect (four workers without an API key, sixteen with one); the
NVD client's rate limiter keeps the request rate inside the API's published
limits, so the pool speeds a scan up without ever outpacing what NVD allows.
`--workers` (or `workers` in the config file) overrides the pool size.

## Risk score

Every scan ends with an overall **system risk score** (0–100) and a level,
using industry-standard conventions:

- Each finding carries its **CVSS** base score (FIRST.org), the standard
  metric for vulnerability severity.
- The system's risk is anchored to its **worst finding** — the same model
  scanners such as Nessus, Qualys, and OpenVAS use when they assign a host a
  single risk factor. The worst CVSS is rescaled to 0–100 (`score = CVSS × 10`).
- The level is the CVSS qualitative band of that worst finding:
  **CRITICAL** ≥ 9.0, **HIGH** ≥ 7.0, **MEDIUM** ≥ 4.0, **LOW** > 0.

The score appears at the **end** of the text report, in the TUI **header
banner** (right side), and as a `risk` object in `--json` output (`score`,
`level`, `worstCve`, `worstApp`). In the TUI it updates live as findings are
confirmed. Under the score in the header, a tally counts the CVEs found and
breaks them down by severity band — e.g. `12 CVEs · 2C 5H 3M 2L`. With a
filter active, the tally counts the matching findings instead, shown against
the whole — `3 of 12 CVEs · …` — so the filtered view never reads as the
system. The score itself stays system-wide: it is the machine's risk, not
the filtered subset's. Acknowledged findings never anchor the score — they
are decided — and the tally counts them separately (`· 1 acked`).

## Exploit intelligence

Every scan ends by cross-referencing its findings against two public
sources of exploit intelligence:

- **CISA KEV** — the [Known Exploited Vulnerabilities
  catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog):
  CVEs confirmed exploited in the wild. A finding in the catalog carries
  the catalog's remediation due date.
- **EPSS** — FIRST.org's [Exploit Prediction Scoring
  System](https://www.first.org/epss/): the probability (0–1) that a CVE
  is exploited in the wild within 30 days.

Where they show up:

- The TUI marks a KEV finding's CVE with a ⚡ in the table, and the detail
  pane carries an **Exploit intelligence** section (KEV membership and due
  date, EPSS score).
- `--json` carries `kev`, `kevDueDate`, and `epss` on each finding.
- `--sarif` carries them as result properties (`kev`, `kevDueDate`,
  `epss`).
- The AI remediation prompt includes them, so suggestions weigh confirmed
  exploitation.

Both feeds are cached on disk for 24 hours, like the NVD and OSV data, and
the lookup is best-effort: a source that cannot be reached is reported as a
warning and the scan continues without it.

## Usage

```sh
cd cvescan
go build -o bin/cvescan ./cmd/cvescan
# or: make build

# Scan everything (opens the TUI; --no-tui prints the plain table instead)
./bin/cvescan

# Only specific apps (substring match, comma-separated)
./bin/cvescan --apps safari,chrome,docker

# Machine-readable output (always headless)
./bin/cvescan --json > results.json

# SARIF 2.1.0 for code scanning platforms (GitHub, GitLab, …)
./bin/cvescan --sarif > results.sarif.json

# The upgrade commands for the findings — what to run, per package
# manager (nothing is executed)
./bin/cvescan --fix

# Plain table in a terminal
./bin/cvescan --no-tui

# Include every bundle system_profiler reports (helper tools, plugins, …)
./bin/cvescan --all

# Force re-fetch, ignoring the cache
./bin/cvescan --refresh

# Open a previously saved --json result in the TUI, without scanning
./bin/cvescan --load results.json

# Compare a scan against a previous saved result — what changed?
./bin/cvescan --diff baseline.json

# Scan a repository for pinned dependencies instead of the installed software
./bin/cvescan --repo . --prod

# Exit non-zero (code 2) when anything HIGH or worse is found —
# for cron jobs and CI gates
./bin/cvescan --json --fail-on high > results.json
```

Progress and diagnostics go to **stderr**, so `--json > file` stays clean. On
a terminal, progress is shown as a spinner; with `--verbose` (or when stderr
is piped) it falls back to a per-app progress list.

### Flags

| Flag | Default | Purpose |
| --- | --- | --- |
| `--json` | off | Print results as JSON instead of a table |
| `--sarif` | off | Print results as SARIF 2.1.0 instead of a table (mutually exclusive with `--json`) |
| `--fix` | off | Print the upgrade commands for the findings and exit (mutually exclusive with the other outputs — see [Upgrade commands](#upgrade-commands)) |
| `--sbom` | — | Export the installed-software inventory as an SBOM: `spdx` or `cyclonedx` (mutually exclusive with the other outputs — see [SBOM export](#sbom-export)) |
| `--vex` | off | Export the findings as an OpenVEX document (mutually exclusive with the other outputs — see [VEX export and import](#vex-export-and-import)) |
| `--repo` | — | Scan a repository for pinned dependencies instead of the installed inventory; repeatable (see [Repository scans](#repository-scans)) |
| `--prod` | off | Skip development dependencies in `--repo` mode |
| `--apps` | all | Comma-separated terms; only scan apps whose name contains one |
| `--all` | off | Include everything, not just the user-facing applications |
| `--no-os` | off | Skip the built-in OS target (macOS, Linux kernel) |
| `--no-extensions` | off | Skip browser extension scanning |
| `--tui` | auto | Open the interactive TUI (default when stdout is a terminal) |
| `--no-tui` | off | Print the table instead of opening the TUI |
| `--load` | — | Load a saved `--json` result instead of scanning (`last` for the most recent — see [Scan history](#scan-history)) |
| `--diff` | — | Compare against a saved `--json` result and report what changed (`last` for the most recent) |
| `--no-history` | off | Do not save this scan to the scan history |
| `--refresh` | off | Ignore cached NVD responses |
| `--clean-cache` | off | Remove every cached response, CVE store, and remediation entry, and exit (the scan history is kept) |
| `--fail-on` | — | Exit non-zero when a finding reaches this severity: `critical`, `high`, `medium`, `low` |
| `--api-key` | `$NVD_API_KEY` | NVD API key |
| `--timeout` | 90s | Per-request HTTP timeout |
| `--workers` | adaptive | Parallel scan workers (default: 4 without an API key, 16 with one) |
| `--resume` | off | Resume an interrupted scan from its checkpoint instead of scanning again |
| `--config` | — | Path to a YAML config file (default: the cvescan config directory — see [Config file](#config-file)) |
| `--verbose` | off | Show skipped apps and the CPE each app resolved to |
| `--version` | off | Print the cvescan version and exit |
| `--completion` | — | Print a shell completion script (`bash`, `zsh`, or `fish`) and exit — see [Shell completion](#shell-completion) |
| `--ack` | — | Acknowledge a CVE — write it to the acknowledgement list — and exit (see [Acknowledging CVEs](#acknowledging-cves)) |
| `--unack` | — | Remove a CVE's acknowledgements from the list and exit |
| `--list-acks` | off | Print the acknowledgement list and exit |
| `--import-vex` | — | Import an OpenVEX document: acknowledge its `not_affected` statements and exit (see [VEX export and import](#vex-export-and-import)) |
| `--ack-app` | — | Scope `--ack`/`--unack` to one app; the default covers every app |
| `--ack-reason` | — | Reason recorded with `--ack` |
| `--ack-expires` | — | Expiry for `--ack`: a date such as `2027-01-01` |

## Config file

Recurring settings can live in a YAML config file instead of being
re-exported or re-typed each run. cvescan reads it from

- **macOS:** `~/Library/Application Support/cvescan/config.yaml`
- **Linux:** `$XDG_CONFIG_HOME/cvescan/config.yaml` (or `~/.config/cvescan/config.yaml`)

`--config PATH` points at a different file; a missing file at the default
location simply means "scan without one", while a missing file named by
`--config` is an error.

```yaml
# NVD API key — the same value NVD_API_KEY and --api-key carry.
nvd_api_key: "your-key-here"

# Per-request HTTP timeout (a Go duration: 90s, 2m, …).
timeout: 120s

# Default --fail-on severity gate for --json / cron runs.
fail_on: high

# Parallel scan workers; omit to let cvescan size the pool from the
# NVD rate limit (4 without a key, 16 with one).
workers: 16

# Remediation AI defaults (see AI recommendations).
ai:
  provider: xai        # auto, xai, chatgpt, gemini, claude, antigravity, opencode
  model: grok-4.7      # model override for the selected provider
```

Every key is optional. The precedence is **flag, then environment, then
config file, then the built-in default** — so `--fail-on low` on the command
line beats `fail_on: high` in the file, and `NVD_API_KEY` in the environment
beats `nvd_api_key` in the file. The `ai` keys are exported into the
environment the AI client reads, so `CVESCAN_AI_PROVIDER` and the provider's
model variable still win over them.

The CVE acknowledgement list ([see below](#acknowledging-cves)) lives in the
same directory as `acknowledged.yaml`.

## Shell completion

`--completion SHELL` prints a completion script for `bash`, `zsh`, or `fish`
— it completes the flag names, the value sets (`--sbom`, `--fail-on`,
`--completion`), and the paths of the file-valued flags (`--load`, `--diff`,
`--config`). Install it the way your shell expects:

```sh
# bash (Linux; macOS also works with this)
cvescan --completion bash > ~/.local/share/bash-completion/completions/cvescan

# zsh (drop it on fpath)
cvescan --completion zsh > "${fpath[1]}/_cvescan"

# fish
cvescan --completion fish > ~/.config/fish/completions/cvescan.fish
```

Open a new shell afterwards (or `source` the script) and `<TAB>` completes.

## Scan diffing

`--diff FILE` compares the run against a previously saved `--json` result
and reports what moved: findings that are **new**, findings that are
**resolved**, and findings whose **severity or score changed**. It works
with a fresh scan or with `--load` (which compares two saved files), and
the comparison rides along in the output — a `Changes since …` section in
the table, a `diff` object in `--json`:

```sh
# Save a baseline, then check back after updates
./bin/cvescan --json > baseline.json
# … a week later …
./bin/cvescan --diff baseline.json          # table with the changes section
./bin/cvescan --json --diff baseline.json   # machine-readable
```

A diff run is always headless — the TUI does not open — because the
comparison is a report, not a session. Exit codes are unchanged:
`--fail-on` still gates on the current findings.

## Scan history

Every fresh scan is saved to an on-disk history — the twenty most recent
results under `~/Library/Caches/cvescan/history` on a Mac
(`~/.cache/cvescan/history` on Linux) — so the previous scan never has to
be tracked by hand:

```sh
./bin/cvescan                # scan; the result joins the history
./bin/cvescan --diff last    # compare against the most recent scan
./bin/cvescan --load last    # reopen the most recent scan in the TUI
```

`--load` and `--diff` accept `last` in place of a file path. History files
are plain `--json` results, so they work anywhere a saved baseline does.
A `--load` session replays a file that is already on disk and does not
extend the history; `--no-history` skips saving a scan entirely.

## Acknowledging CVEs

A CVE you have decided to accept — not reachable in your configuration,
waiting on a vendor release, covered by a compensating control — can be
**acknowledged** instead of re-triaged every scan. An acknowledged finding
stays visible, marked, but drops out of the risk score, the summary, the
`--fail-on` gate, and the SARIF output:

```sh
./bin/cvescan --fail-on high    # an acknowledged HIGH no longer fails the gate
```

In the TUI, press **`x`** on a finding to acknowledge it (a prompt asks
for an optional reason; `enter` saves, `esc` cancels), and press **`x`**
again to remove the acknowledgement. Acknowledged rows render dimmed with
a ✓ beside the CVE, the header tally counts them, and the detail pane
shows when, why, and until when each was recorded.

The same list is manageable without the TUI — the operations act on the
list and exit, none of them scans:

```sh
./bin/cvescan --ack CVE-2021-44228 --ack-app Log4j \
  --ack-reason "not reachable in our configuration" \
  --ack-expires 2027-01-01   # acknowledge; the scope and expiry are optional
./bin/cvescan --list-acks    # print the list, expired entries marked
./bin/cvescan --unack CVE-2021-44228            # remove every entry for the CVE
./bin/cvescan --unack CVE-2021-44228 --ack-app Log4j   # or just the entries
                                                        # suppressing that app
```

The list lives in a YAML file next to the config file —
`~/Library/Application Support/cvescan/acknowledged.yaml` on a Mac,
`~/.config/cvescan/acknowledged.yaml` on Linux — and can be hand-edited;
`--clean-cache` keeps it, like the scan history:

```yaml
- cve: CVE-2021-44228
  app: Log4j            # optional: scope the entry to one app; empty covers all
  reason: not reachable in our configuration
  expires: 2027-01-01   # optional: the entry stops acknowledging on this date
  acknowledged: 2026-12-19T14:03:00Z
```

A finding is suppressed when its CVE matches and the entry's `app` is
empty or matches (case-insensitive). Entries past `expires` stop
acknowledging but stay in the file until the next edit replaces or removes
them. The TUI and `--ack` write entries scoped to the finding's app (or to
`--ack-app`); an entry with no `app` covers the CVE everywhere.

## Upgrade commands

`--fix` prints the exact commands that upgrade the software behind the
findings — one per line, deduplicated, worst findings first — and exits.
The inventory names the package or formula manager that installed each
piece of software, so the report is not "upgrade if the vendor has
released a fix" but the command itself:

```sh
./bin/cvescan --fix

cvescan — 3 upgrade commands

brew upgrade openssl@3
sudo apt-get install --only-upgrade libcurl4
pip install --upgrade requests

3 of 5 active findings have a command; 2 do not — app bundles, the built-in OS, and browser extensions are updated outside a package manager.
Verify each command before running it.
```

The report covers Homebrew, dpkg, rpm, pacman, snap, flatpak, pip, npm,
gem, cargo, and `go install`. App bundles, the built-in OS target, and
browser extensions have no manager to upgrade through and are counted, not
listed. Acknowledged findings are decided and left out. `--fix` is headless
like the other outputs, works with `--load`, and never executes anything —
verify each command before running it. In the TUI, press **`F`** to view the
same upgrade commands interactively (with `y` / `Y` to copy one or all of
them to the clipboard).

## SARIF output

`--sarif` prints the scan as a [SARIF 2.1.0](https://sarifspecs.info/)
document — the format code scanning platforms ingest. Each CVE becomes a
rule; each finding becomes a result referencing it, carrying the affected
app, version, and range in the message and the CVSS score in the
`security-severity` property platforms sort and filter by. The SARIF level
mirrors the severity band: CRITICAL and HIGH are `error`s, MEDIUM a
`warning`, LOW and unrated findings `note`s.

Each result also carries a `partialFingerprints` value — a stable hash of
the CVE, the app, and its version — so code scanning platforms dedupe
findings across uploads instead of re-reporting everything as new. Scan
targets that failed to scan ride along as invocation execution notifications,
so an incomplete scan is visible to the platform too. Acknowledged findings
are not reported — a platform would keep them open as alerts forever — and an
execution notification carries the exclusion's count.

```sh
# Scan and upload to GitHub code scanning
./bin/cvescan --sarif > results.sarif.json
gh api repos/OWNER/REPO/code-scanning/sarifs \
  -f sarif="$(cat results.sarif.json)" -f commit_sha="$(git rev-parse HEAD)" \
  -f ref="refs/heads/main" -f tool="cvescan"

# A saved result re-reports as SARIF without rescanning
./bin/cvescan --load results.json --sarif > results.sarif.json
```

SARIF runs are always headless (like `--json`), and `--fail-on` gates on
the findings exactly as it does for the other outputs. `--json` and
`--sarif` are mutually exclusive. A `--diff` comparison rides along in
`--json` output; the SARIF document describes the current findings only.
For a scheduled workflow that combines SARIF uploads with `--diff`
baselines and issue tracking, see [Scheduled scans in CI](#scheduled-scans-in-ci).

## Scheduled scans in CI

`.github/workflows/scan.yml` turns a repository into an always-on
watcher: every Monday at 06:00 UTC it runs `cvescan --repo . --prod`
against the repository's pinned dependencies, uploads the SARIF to GitHub
code scanning, and keeps the JSON result as an artifact that becomes the
next run's `--diff` baseline. When the diff finds new CVEs, the workflow
opens — or updates — a single tracked issue. It can also be triggered on
demand with `workflow_dispatch`.

The workflow is self-contained: it installs `cvescan` from the latest
release of the repository it lives in, so copying `scan.yml` into any
repository is enough to watch that repository's pinned dependencies. Set an
optional `NVD_API_KEY` repository secret to lift NVD rate limits; without
it the scan still runs, just with the unauthenticated quota.

| Step | What it does |
| --- | --- |
| Install cvescan | Downloads the latest release tarball for `ubuntu-latest` |
| Fetch previous scan baseline | Downloads the newest `cvescan-scan` artifact from the previous `scan.yml` run |
| Scan | `cvescan --json [--diff <baseline>] --repo . --prod --fail-on high`, recording the exit code |
| Render SARIF | `cvescan --load last --sarif` re-reports the saved result — no second scan |
| Upload SARIF | `github/codeql-action/upload-sarif@v3` feeds code scanning |
| Upload scan artifact | Saves the JSON result with 90-day retention as next week's baseline |
| Open or update the tracked issue | When the diff reports new findings, opens or comments on the `cvescan-scan` issue |
| Surface the scan result | Re-exits with the scan's code so the gate still reddens the run |

Notes:

- The SARIF upload needs code scanning available for the repository — free
  for public repositories, part of GitHub Advanced Security on private
  ones.
- A gate exit (`--fail-on high` reached, exit code 2) does not fail the
  scan step itself: the SARIF upload and artifact still happen, and the run
  goes red at the end via the final step. A red run is the gate doing its
  job — high-or-worse findings stay outstanding until they are fixed,
  acknowledged, or drop out of NVD.
- The first scheduled run has no baseline: it establishes one and stays
  quiet. Diffs resume the following week.
- One tracked issue per repository: later runs with new findings update the
  open issue (title and comment) instead of opening duplicates. Close the
  issue to start a fresh thread.
- The baseline is the previous run's artifact rather than a cache entry —
  artifacts are immutable and never evicted mid-week, so a weekly schedule
  never races for them.
- For a single-step, no-baseline version of this — any repository, no issue
  tracking — see [GitHub Action](#github-action).

## GitHub Action

The [first-party action](action/) does the scan in one step:

```yaml
name: cve-scan
on:
  push:
    branches: [main]
  workflow_dispatch:

permissions:
  contents: read
  security-events: write

jobs:
  cve-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: abecher22/cvescan/action@v1
        with:
          api-key: ${{ secrets.NVD_API_KEY }}  # optional; lifts the NVD rate limit
          fail-on: high                        # optional; gates the build
          prod: "true"                         # optional; skip development dependencies
```

The action installs cvescan from the latest release of this repository —
it never builds the checked-out source — so it works in any repository,
including forks; the workflow just has to check the repository out first.
It scans the repository's pinned dependencies headless with `--sarif`,
uploads the document to GitHub code scanning, and re-exits with the scan's
code, so `fail-on` reddens the run the same way it does in `scan.yml`.

| Input | Default | What it does |
| --- | --- | --- |
| `repo` | `.` | Directory to scan, relative to the workspace root (or absolute) |
| `prod` | `false` | Set `"true"` to skip development and test dependencies |
| `api-key` | *(empty)* | NVD API key; 16 workers instead of 4 |
| `fail-on` | *(empty)* | Gate threshold: `critical`, `high`, `medium`, or `low` |
| `timeout` | *(empty)* | Per-request HTTP timeout (Go duration; default 90s) |
| `args` | *(empty)* | Extra cvescan flags, space-separated |
| `version` | *(empty)* | Release tag to install, e.g. `v1.2.3`; empty = latest release |
| `upload-sarif` | `true` | Set `false` to skip the code scanning upload |

Notes:

- Pin the action to a release tag — `abecher22/cvescan/action@v1.2.3` — and
  set `version` to the same tag for a fully reproducible scan; without
  `version`, every run installs the latest release.
- The SARIF upload needs code scanning — free for public repositories,
  GitHub Advanced Security on private ones — and the
  `security-events: write` permission. With `upload-sarif: false`, neither
  is required.
- The action exposes an `exit-code` output — `0` = clean or below the gate,
  `2` = gate reached, anything else = the scan failed — for workflows that
  want to branch on the result.

## SBOM export

`--sbom spdx` or `--sbom cyclonedx` writes the machine's installed software
as a [Software Bill of Materials](https://en.wikipedia.org/wiki/Software_bill_of_materials)
— the inventory a vulnerability scanner or supply-chain tool consumes, not a
list of CVEs. The document describes every enumerated piece of software:
applications, Homebrew formulae, distro packages, language packages, and
browser extensions, each with its name and version.

```sh
# SPDX 2.3 JSON
./bin/cvescan --sbom spdx > sbom.spdx.json

# CycloneDX 1.5 JSON
./bin/cvescan --sbom cyclonedx > sbom.cdx.json
```

Language packages additionally carry a [Package URL](https://github.com/package-url/purl-spec)
(purl) — `pkg:pypi/…`, `pkg:npm/…`, `pkg:gem/…`, `pkg:cargo/…`,
`pkg:golang/…` — the ecosystem identifier dependency tooling matches
advisories against. Distro packages carry a `pkg:deb/…` or `pkg:rpm/…` purl
too, written against the packaged version and qualified by the distribution
release (`pkg:deb/ubuntu/curl@8.5.0-2ubuntu10.4?distro=24.04`). The remaining
sources have no standard purl type and are listed by name and version alone;
each CycloneDX component records its inventory source as a `cvescan:source`
property.

An SBOM run is always headless (like `--json` and `--sarif`), never touches
the scan history, and makes no NVD or OSV calls — it only enumerates the
installed software. It cannot be combined with `--json`, `--sarif`, `--load`,
or `--diff`.

## Repository scans

`--repo` scans a repository instead of the machine: cvescan discovers the
dependencies pinned in the repository's lock and manifest files and checks
each pinned version against OSV.dev. It answers the supply-chain question
the inventory cannot: not "what is installed here", but "what does this code
pin, and is any of it vulnerable".

The parsers read `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`,
`bun.lock`, `poetry.lock`, `uv.lock`, `pdm.lock`, `Pipfile.lock`,
`requirements.txt`, `go.mod`, `Cargo.lock`, `Gemfile.lock`, `composer.lock`,
`packages.lock.json`, `gradle.lockfile`, `pom.xml`, `mix.lock`,
`Package.resolved`, `pubspec.lock`, `conan.lock`, and `vcpkg.json`.

```sh
# Scan the current repository
./bin/cvescan --repo .

# Several repositories at once, production dependencies only
./bin/cvescan --repo ~/code/api --repo ~/code/web --prod

# Gate CI on a HIGH or worse among the pinned dependencies
./bin/cvescan --repo . --json --fail-on high > repo-scan.json
```

`--prod` skips development dependencies — the test and build tools a lock
file marks as dev; without it, every pinned dependency is checked.

The scan is always headless — the TUI's software screen shows the installed
inventory, which a repository scan does not read — and it makes a single
batched OSV.dev call for every queryable dependency. Conan and vcpkg
dependencies are listed but not checked: OSV has no ecosystem for them. A
dependency pinned by version range or reference rather than an exact version
is listed, not scanned.

The result carries the repository paths and the number of dependencies
checked, and every finding names the ecosystem that pinned it. A repository
scan cannot be combined with `--sbom` (which exports the installed
inventory), `--fix` (whose commands upgrade installed software — a pinned
dependency is fixed by updating its manifest and lockfile), or `--load` (a
replay is not a scan); `--json`, `--sarif`, `--vex`, `--diff`, and
`--fail-on` all compose with it.

## Container image scans

`--image` scans a container image instead of this machine: cvescan pulls the
image from its registry — over the registry v2 protocol, with no container
runtime or Docker daemon involved — and inventories the packages the image's
package database records. The same matching engine a host scan uses then
checks the image's packages: when the image's distro is one OSV publishes
security data for (Debian, Ubuntu, Alpine), every package is checked against
OSV.dev, which sees the distro's backported fixes; any other distro falls
back to the NVD CPE path, and the run says so.

```sh
# Scan a tagged image
./bin/cvescan --image alpine:3.20

# A multi-arch image resolves to the image for this host's architecture
./bin/cvescan --image debian:bookworm

# Pin the exact manifest and gate CI on a HIGH or worse in the image
./bin/cvescan --image myorg/app@sha256:abc123… --json --fail-on high > image-scan.json
```

The image's layers are walked without running them: cvescan keeps the
topmost occurrence of `/etc/os-release` and of the package database, so a
later layer that updates the distro or its packages is the one read. Layer
blobs are pulled as plain gzip (or zstd) tars over HTTPS.

cvescan reads three package databases, the ones the common base images use:

- **dpkg** (`/var/lib/dpkg/status`) — Debian and Ubuntu images.
- **apk** (`/lib/apk/db/installed`) — Alpine images.
- **rpm** — RHEL, CentOS, Rocky, and Fedora images. RHEL 8 and earlier keep
  their package database in a Berkeley DB hash file
  (`/var/lib/rpm/Packages`), RHEL 9 and later in a SQLite database
  (`/var/lib/rpm/rpmdb.sqlite`), read with the write-ahead log's committed
  pages when the image carries a non-empty one; an image that carries both
  databases — an in-place upgrade — keeps the newer one's record.

Authentication follows what the registry asks for: an anonymous pull when the
registry allows it, and a bearer token otherwise — with the credentials
`~/.docker/config.json` records for the registry host, when it has any. The
pull happens every run; cvescan keeps no local image cache.

An image scan has no OS target, no extensions, and no checkpoint: there is
nothing on the image beyond its distro and its packages, and an interrupted
run is simply re-run. The result carries the image's fully-qualified
reference and its resolved manifest digest, and every finding is reported
per-image. `--image` cannot be combined with `--repo`, `--sbom`, `--fix`, or
`--load`; `--json`, `--sarif`, `--vex`, `--diff`, `--apps`, `--fail-on`,
`--refresh`, `--timeout`, `--workers`, and `--api-key` all compose with it.

## VEX export and import

`--vex` writes the findings as an [OpenVEX](https://openvex.dev) document —
the standard format for recording which products a vulnerability affects, and
why or why not. cvescan does not make exploitability decisions, so the
statuses are deliberately conservative: an acknowledged finding becomes
`not_affected` (you have already adjudicated it), and an unacknowledged one
becomes `under_review` (a candidate match with version evidence, not a
confirmed exploitable).

```sh
# Write the findings as a VEX document
./bin/cvescan --vex > findings.vex.json
```

Each statement identifies its product by a
[Package URL](https://github.com/package-url/purl-spec) when a package
manager installed the software (`pkg:brew/…`, `pkg:golang/…`, `pkg:deb/…`)
and by a `cvescan:app/<name>` identifier otherwise.

A VEX run is headless like `--json` and `--sarif`, and unlike an SBOM run it
is a scan-result format: it works on a fresh scan and on a `--load` replay
alike. It cannot be combined with `--json`, `--sarif`, `--fix`, or `--sbom`.

`--import-vex` closes the loop: it acknowledges the document's
`not_affected` statements, writing each one to the acknowledgement list, and
then acts on the list and exits — it never scans. Statements with any other
status are left alone, because they are not adjudications.

```sh
# Acknowledge the not_affected statements of a reviewed document
./bin/cvescan --import-vex findings.vex.json
cvescan: imported 3 acknowledgements from findings.vex.json
```

## NVD API key (recommended)

Without a key the API allows **5 requests per 30 seconds**, which makes a
first full scan slow (roughly an hour for ~200 apps; results are cached
afterwards). With a free key the limit is **50 requests per 30 seconds**
(~10x faster).

Request a key at <https://nvd.nist.gov/developers/request-an-api-key>, then
either export it or drop it in the [config file](#config-file):

```sh
export NVD_API_KEY=your-key-here
./bin/cvescan
```

```yaml
# ~/.config/cvescan/config.yaml (or the macOS equivalent)
nvd_api_key: "your-key-here"
```

A key does more than raise the rate limit: the scan's worker pool sizes
itself from the limit in effect — 4 workers without a key, 16 with one — so a
keyed scan uses the extra headroom automatically. `--workers` overrides both.

## AI recommendations (optional)

The TUI detail pane always shows **rule-based remediation tips** derived from
the finding (affected version range, Apple vs third-party, browser
extensions, and so on). When the inventory names the package or formula
manager that installed the software — Homebrew, dpkg, rpm, pacman, snap,
flatpak, pip, npm, gem, cargo, `go install` — the tips carry the exact
upgrade command (`brew upgrade openssl@3`,
`sudo apt-get install --only-upgrade libcurl4`, …) instead of leaving the
how to guess.

Press **`a`** in the detail pane to ask an AI agent for additional
Mac-specific suggestions. Choose a provider with `CVESCAN_AI_PROVIDER`:

| Value | Backend | Requirements |
| --- | --- | --- |
| `auto` (default) | First available: xAI → ChatGPT → Gemini → Claude → Antigravity → OpenCode | see rows below |
| `xai` / `spacexsi` | [SpaceXSI / xAI](https://docs.x.ai) Chat Completions | `XAI_API_KEY` |
| `chatgpt` / `openai` | [OpenAI](https://platform.openai.com/docs) Chat Completions | `OPENAI_API_KEY` |
| `gemini` / `google` | [Gemini](https://ai.google.dev/gemini-api/docs) `generateContent` | `GEMINI_API_KEY` (or `GOOGLE_API_KEY`) |
| `claude` | [Claude Code](https://docs.anthropic.com/en/docs/claude-code) CLI | `claude` on `PATH` |
| `antigravity` / `agy` | [Google Antigravity](https://antigravity.google) CLI | `agy` on `PATH` |
| `opencode` | [OpenCode](https://opencode.ai) CLI | `opencode` on `PATH` |

Optional model overrides: `XAI_MODEL` (default `grok-4.7`), `OPENAI_MODEL`
(default `gpt-4o-mini`), `GEMINI_MODEL` (default `gemini-2.0-flash`),
`CLAUDE_MODEL`, `ANTIGRAVITY_MODEL` (or `AGY_MODEL`), `OPENCODE_MODEL`, or the
shared `CVESCAN_AI_MODEL` for whichever provider is selected. The same two
settings can live in the [config file](#config-file) as `ai.provider` and
`ai.model`, so you can pin both without exporting anything.

```sh
# xAI (HTTP API)
export CVESCAN_AI_PROVIDER=xai
export XAI_API_KEY=your-key-here

# or ChatGPT / OpenAI
export CVESCAN_AI_PROVIDER=chatgpt
export OPENAI_API_KEY=your-key-here

# or Gemini
export CVESCAN_AI_PROVIDER=gemini
export GEMINI_API_KEY=your-key-here

# or Claude Code CLI
export CVESCAN_AI_PROVIDER=claude

# or Google Antigravity CLI
export CVESCAN_AI_PROVIDER=antigravity

# or OpenCode CLI
export CVESCAN_AI_PROVIDER=opencode

./bin/cvescan
```

AI answers are **advisory** — verify before applying changes. Responses are
cached under `~/Library/Caches/cvescan/remediate` for seven days (keyed by
provider, CVE, app, version, and affected range). Press **esc** while a
request is in flight to cancel it. Without a usable provider, rule-based tips
still appear; only the on-demand AI step is unavailable.

## Browser extensions

Browser extensions are not application bundles, so `system_profiler` never
reports them. cvescan enumerates them separately, from the profile
directories browsers keep — `~/Library/Application Support` on a Mac, the
XDG config directory, the snap and flatpak sandboxes, and the Firefox profile
roots on Linux:

- **Chromium-family browsers** — Chrome (and Canary/Dev/Beta), Chromium,
  Edge, Brave, Vivaldi, Opera, DuckDuckGo, Arc: every
  `<profile>/Extensions/<id>/<version>` with a readable `manifest.json`.
  Names are resolved through the extension's `_locales` files when the
  manifest uses a `__MSG_…__` reference, and the version comes from the
  manifest (the version directory carries a Chrome revision suffix).
- **Firefox** — every profile under `Firefox/Profiles`, with add-ons read
  from the profile's `extensions/` directory (`.xpi` archives and unpacked
  directories).
- **On Linux** — the Chromium family is read from `~/.config` (or
  `$XDG_CONFIG_HOME`): Chrome and its channels, Chromium, Edge and its
  channels, Brave, Vivaldi, Opera. Sandboxed installs are read too: the snap
  sandboxes under `~/snap/<name>/current/.config` (Brave, Chromium, Opera)
  and the flatpak sandboxes under `~/.var/app/<app-id>/config` (Brave,
  Chromium, Edge, Vivaldi). Firefox is read from all three profile roots:
  the native install (`~/.mozilla/firefox`), the Ubuntu snap
  (`~/snap/firefox/common/.mozilla/firefox`), and the flatpak install.

The same extension found in several profiles or version folders is
enumerated once, at its highest version.

Each extension is then scanned like any other app: its name is resolved to
a CPE in the NVD dictionary and its version is checked against the CVE
ranges. Two rules keep the results honest, because the NVD has almost no
CPEs for browser extensions and the ones it has describe host applications:

- An extension whose name matches an installed application is **skipped**
  (the CPE for that name describes the application, so matching it would
  misattribute the application's CVEs to the extension). macOS also
  registers some Chrome Web Applications (installed PWAs) as applications,
  so a few extensions appear in both inventories; those are skipped on the
  extension side, and `--all` scans them through the application inventory.
- An extension only accepts an **exact** CPE title match; partial matches
  are treated as "no CPE".

Extensions that produce findings carry `"extension": true` in `--json`
output. Pass `--no-extensions` to skip them entirely.

Known gaps: Safari extensions are installed and managed by the App Store
and have no reliable on-disk representation, so they are not covered;
extensions Chrome keeps only in packed form (policy-installed components in
`extensions_crx_cache`) are not parsed; Firefox profiles outside the
default `Profiles/` directory are not followed.

## Homebrew formulae

Homebrew installs a lot of software that `system_profiler` never reports:
the CLI tools and libraries under the brew prefix (`/opt/homebrew` on Apple
Silicon, `/usr/local` on Intel). cvescan enumerates them with
`brew list --versions --formula` and scans them like any other application:

- The formula name is kept as brew spells it (`openssl@3`), but CPE
  resolution searches for the upstream product (`openssl`) — the installed
  version then disambiguates the product's version track, the same way it
  does for applications.
- The version is reduced to the upstream form: a trailing Homebrew
  packaging revision is dropped (`3.5.1_1` is reported as `3.5.1`), because
  NVD CPE ranges are written against the upstream version. The full
  version, revision included, names the Cellar directory used for the
  installed-date lookup.
- Cask apps are not enumerated separately: they install into
  `/Applications` and are already covered by the bundle passes.
- Enumeration is best-effort: when `brew` is missing or reports nothing,
  the scan proceeds without it. Formulae with no CPE in the NVD dictionary
  are reported as skipped, like applications.

## Language packages

Language package managers install a large amount of software that neither
`system_profiler` nor the distro package manager reports. cvescan enumerates
them best-effort — a manager that is missing or fails to answer simply
contributes nothing:

- **pip / pip3** — `pip list --format=json` (the two-column `pip list`
  output of older pip versions is parsed as a fallback).
- **npm** — the global tree (`npm ls --global --depth=0`).
- **gem** — `gem list`, keeping the highest version when several are
  installed side by side.
- **cargo** — `cargo install --list`.
- **go install** — the binaries in `$GOBIN` (or `$(go env GOPATH)/bin`),
  each named by the module it was built from (read from the binary's own
  build info with `go version -m`). Binaries without module version info are
  not enumerated; the list is capped at 200 binaries.

These packages are checked against **[OSV.dev](https://osv.dev)** rather
than the NVD CPE dictionary, which has almost no CPEs for them. OSV records
advisories per package ecosystem (PyPI, npm, RubyGems, crates.io, Go), and
its query API matches the installed version server-side — one request per
package, no API key, no rate-limit pressure. Each finding carries the
advisory's CVE ID when it has one — through an alias, or through a distro
advisory's `upstream` field when it addresses exactly one CVE (an advisory
bundling several CVEs keeps its own ID, e.g. `LSN-…`) — the affected version
range, and the references.

When an advisory publishes no CVSS vector — only the data source's severity
label — the finding is scored at the bottom of its band (CRITICAL 9.0, HIGH
7.0, MEDIUM 4.0, LOW 0.1), so the risk score and the report's sort stay in
agreement with the label.

A language package and an application (or a package of another ecosystem)
can share a name — `certifi` is a Homebrew formula and a pip package — and
they are separate software scanned through separate data sources, so both
are kept as scan targets. OSV responses are cached on disk for 24 hours
like the NVD data, and `--refresh` re-fetches them.

## Linux support

cvescan runs on the major Linux distributions. The inventory comes from the
distro's package manager — whichever of these is installed, in this order:

- **Debian and Ubuntu** (and derivatives): the dpkg database, keeping only
  installed packages.
- **Fedora, RHEL, openSUSE** (and derivatives): `rpm -qa`.
- **Arch** (and derivatives): `pacman -Q`.

Sandboxed installs are enumerated in addition to the package manager, so
snap- and flatpak-installed applications are scanned too: `snap list` for
snaps, and `flatpak list --app --columns=name,version` for flatpak apps.
They join the package list rather than replacing it, and a sandbox tool that
is present but fails to answer simply contributes nothing.

It is the same best-effort, no-root approach as everywhere else:

- Packaged versions are reduced to the upstream form NVD CPE ranges are
  written against: dpkg's `[epoch:]upstream[-revision]` and Arch's
  `[epoch:]pkgver-pkgrel` lose their epoch and packaging revision
  (`3.0.13-0ubuntu3.1` is reported as `3.0.13`); rpm's version field is
  already upstream. The same reduction Homebrew formulae get, and snaps
  shed their numeric packaging revision (`138.0.4-1` is reported as
  `138.0.4`). Debian and Ubuntu packages are the exception on the scan
  side: they are matched against the distribution's security data on their
  full packaged version, below.
- Every installed package is a scan target — on Linux the package database
  *is* the inventory. Narrow a run with `--apps`.
- The OS version comes from `/etc/os-release` (`Ubuntu 24.04.3 LTS`).
- The running kernel is scanned as the OS target — NVD's `linux_kernel`
  CPE family, matched against the upstream version from `uname -r`
  (`6.8.0-52-generic` is matched as `6.8.0`).
- Linuxbrew works like on a Mac: formulae under the brew prefix are
  enumerated and scanned too.
- The TUI's helpers work on Linux too: reference links open with
  `xdg-open`, and yanking a CVE copies it with `wl-copy`, `xclip`, or
  `xsel` — whichever the session provides.

On **Debian and Ubuntu**, the packages of the dpkg database are checked
against the distribution's own security data rather than NVD's upstream
version matching. That data — published to OSV.dev under the `Debian:12`
and `Ubuntu:24.04` ecosystems — is what records a backported fix: it is
keyed on the source package and the full packaged version, so a package the
distribution has already patched is not reported as still vulnerable, and a
finding's affected range is the distribution's own. Only releases OSV
actually covers are routed this way — Debian 7 through 14 and the
long-term-support and current Ubuntu releases; an older or interim release
whose security data is not published there falls back to NVD, which
answers for it rather than silently reporting the host clean. NVD keeps the
distributions OSV does not cover (Fedora, RHEL, openSUSE, Arch) and the
kernel target.

## Windows support

cvescan runs on Windows 10 and Windows 11 (both x86_64 and ARM64). The
inventory comes from multiple sources:

- **Registry** — the Windows Registry stores uninstall entries for installed
  software under `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`
  (system-wide installs) and `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`
  (per-user installs). cvescan reads the `DisplayName`, `DisplayVersion`,
  and `InstallLocation` from each subkey.
- **Package managers** — cvescan enumerates installed software from the
  major Windows package managers, in this order:
  - **winget** (Windows Package Manager) — the official Microsoft manager.
  - **Chocolatey** — the community package manager.
  - **Scoop** — the console package manager.
- **Disk** — standard installation directories are scanned for executables:
  `C:\Program Files`, `C:\Program Files (x86)`, and
  `%LOCALAPPDATA%\Programs`.

It is the same best-effort, no-admin approach as everywhere else:

- Versions are extracted from registry entries and executable file metadata,
  then reduced to the upstream form NVD CPE ranges are written against.
- Every installed package is a scan target — on Windows the registry and
  package managers together *are* the inventory. Narrow a run with `--apps`.
- The OS version comes from the registry (`HKLM\SOFTWARE\Microsoft\Windows
  NT\CurrentVersion\ProductName`), e.g. `Windows 11 Pro`.
- The running kernel is scanned as the OS target — NVD's `windows` CPE
  family, matched against the version from the registry
  (`10.0.22621` is reported as `10.0`).
- The TUI's helpers work on Windows too: reference links open with the
  default browser, and yanking a CVE copies it with the system clipboard.

Windows support is new and may have gaps in package manager detection and
version extraction. If a piece of software is not detected, please
[open an issue](https://github.com/abecher22/cvescan/issues).

## TUI

cvescan opens a k9s-style full-screen interface by default, behind an
animated intro banner that any key skips. The scan already runs while the
banner plays — its progress shows along the bottom of the intro screen.
The header carries the cvescan logo with the version and tagline in small
print and the overall risk score on the right (it collapses to a one-line
title on narrow terminals). Progress streams through the status line while
findings stream into the table as
they are confirmed; the table is kept sorted by severity, then app name,
while it builds.
`--load results.json` opens a previously saved `--json` result instead,
without scanning. Pressing `R` restarts the scan from scratch at any point
— a scan in progress is cancelled, and the on-disk NVD cache makes a
restart cheap.

The TUI opens only when stdout is a terminal; `--json`, `--no-tui`, and
piped or redirected output always stay headless, so `--json > file` and
cron jobs behave exactly as before. `--tui` forces the TUI even when the
output is piped.

The main pane is the table of CVE findings, with severity color-coded
(CRITICAL magenta, HIGH red, MEDIUM yellow, LOW blue); a finding the CISA
catalog confirms is exploited in the wild carries a ⚡ beside its CVE, and
an acknowledged one carries a ✓ and renders dimmed (see
[Acknowledging CVEs](#acknowledging-cves)).
Pressing `enter` (or `d`) on a row opens a detail pane with everything the
scan kept about that CVE: affected app and version, affected range,
published/modified dates, CVSS score, vector, and version, an Exploit
intelligence section when the scan enriched the finding (CISA KEV
membership and due date, EPSS), the full description, and every reference
URL. `--json` output carries the same detail (references, CVSS vector,
last-modified, the `source` that installed the software), plus a
`schemaVersion` field identifying the output format.

Pressing `s` opens the **installed software** screen: every application,
Homebrew formula, and language package (the same set the scan targets, plus
bundles under `~/Applications`) and every browser extension, each with its
version and installed date (the bundle's creation time on this machine). One
enumeration pass runs in the background at startup and is shared by the
scan and this screen — the list is cached for the session, so the screen
opens instantly, with or without `--load`; press `R` there to re-enumerate
it. Sort with `n` (name), `v` (version), `d` (installed date), or `t`
(type) — press the same key again to reverse the direction — and press `e`
to show only browser extensions. `/` filters this screen's list,
independently of the findings filter.

Keys (k9s conventions):

| Key | Action |
| --- | --- |
| `j`/`k`, `↑`/`↓` | move |
| `g` / `G` | top / bottom |
| `ctrl-d` / `ctrl-u`, `pgdn` / `pgup` | half page / page |
| `/` | filter (CVE, app, version, severity, affected range) |
| `S` / `o` / `a` / `v` / `c` / `f` | sort by severity / score / app / version / CVE / affected range |
| `s` | installed software screen |
| `F` | upgrade commands screen (`--fix` results; `y` yanks one, `Y` yanks all, `enter` filters findings to that package) |
| `R` | rescan from scratch (cancels a scan in progress) |
| `r` | resume an interrupted scan from its checkpoint |
| `enter` / `d` | open CVE details |
| `x` | acknowledge the selected CVE (prompt for an optional reason); `x` again removes it |
| `y` | yank the selected CVE as JSON (system clipboard) |
| `?` | help |
| `esc` | clear the filter; go back from details/help/software/fix |
| `q`, `ctrl-c` | quit |

On the CVE list, `S` / `o` / `a` / `v` / `c` / `f` sort by severity / score /
app / version / CVE / affected range — the risk columns (`S`, `o`) open
worst-first, the name-like columns open ascending, and pressing the same key
again reverses the direction; the sorted column's header is underlined.

On the software screen: `n` / `v` / `d` / `t` sort by name / version /
installed date / type (press again to reverse), `e` toggles a
browser-extensions-only view, and `R` re-enumerates the list.

## What counts as a match

A CVE is reported for an installed app when one of its `cpeMatch` entries
names the app's CPE product **and** covers the installed version:

- **Bounded ranges** (`versionStartIncluding` / `versionEndExcluding` / …)
  are evaluated with a numeric, component-wise version comparison.
- **Pinned versions** in the criteria must equal the installed version.
- **Unconstrained entries** (wildcard or `-` version with no bounds) are
  *not* reported when the installed version is known. NVD data cannot
  establish applicability for them — they are almost always pre-2002
  artifacts or paired "fixed in" markers (e.g. CVE-2024-54559 carries both
  a correct `<15.2` entry and a stray unconstrained one). When the version
  is unknown, such entries are reported as "all versions" instead.
- **`vulnerable: false` entries** mark fixed configurations and never
  match. (NVD's own server-side matcher appears to ignore this flag; we
  side with the data's semantics.)
- Configuration trees with AND/OR operators are evaluated conservatively:
  operands referring to products we did not resolve count as false, so an
  AND node can under-report impact that depends on other software.

Language packages are matched by OSV.dev instead: an advisory is reported
when its package entry names the installed package **and** its version
ranges cover the installed version — the matching happens server-side, in
the same request.

Distro packages on Debian and Ubuntu are matched the same way, against the
distribution's own security data — keyed on the source package and the full
packaged version, so a backported fix clears the package.

## Limitations

- **CPE coverage**: not every Mac app has a CPE in the NVD dictionary (many
  Apple system components don't). Those are reported as skipped. Browser
  extensions are even sparser in the dictionary; they are enumerated and
  matched best-effort — see [Browser extensions](#browser-extensions).
- **Version-track and platform ambiguity in NVD data**: a product's CPE
  family sometimes spans versioning schemes or platforms — e.g. the
  DuckDuckGo browser CPE family covers iOS/Android version numbers, so
  iOS CVEs can be attributed to the Mac app by pure version comparison.
  The `AFFECTED` range and description usually make this visible; use your
  judgment (and `--json`) when triaging.
- **Version matching** uses a component-wise numeric/lexicographic
  comparison of dot-separated versions. Exotic versioning schemes may match
  imperfectly.
- **Distro-backported kernel fixes** are invisible to upstream version
  matching: NVD writes kernel CVEs against upstream versions, so a distro
  kernel carrying backported fixes for an older branch can still be
  reported as affected by those CVEs. Debian and Ubuntu *packages* are not
  subject to this — they are matched against the distribution's own security
  data, which records backported fixes — but the kernel target still uses
  NVD's upstream matching; a scan of a distribution kernel build carries a
  note saying so, and the distribution's security tracker is the authority
  on backported kernel fixes.
- **Distro security data coverage**: on Debian and Ubuntu, packages are
  matched against the distribution's own security data (published to
  OSV.dev). A package the distribution does not track — one from a PPA, the
  `universe` repository, or built locally — has no entry there and is
  reported clean even if an upstream CVE affects it. Releases OSV does not
  index (older Debian, interim Ubuntu releases) are not routed through this
  data at all: cvescan falls back to NVD for them, since an OSV query for
  an uncovered ecosystem answers with zero results rather than an error.
- **First-run scan time** is dominated by NVD rate limits; see the API key
  note above. Language packages are not part of this: they are checked
  against OSV.dev, which needs no key and answers in one request per
  package.
- **OSV coverage** follows the OSV data sources. An advisory that names no
  affected version range (an explicit version list only) is reported with
  the version list as its range; one that publishes no CVSS vector at all
  carries the severity label's band floor as its score (see
  [Language packages](#language-packages)).

## Exit code

| Code | Meaning |
| --- | --- |
| `0` | the scan succeeded and no finding reached the `--fail-on` threshold |
| `1` | the scan failed (bad flag, NVD error, …) |
| `2` | `--fail-on` was reached: at least one finding is at or above the requested severity |

Without `--fail-on`, a successful scan always exits `0`, findings or not.
With it, the threshold is checked on whatever result the run ends with — a
fresh scan or a `--load`ed file — and applies to TUI sessions too: quitting
the TUI still exits with the code the findings earned. Acknowledged
findings ([see below](#acknowledging-cves)) never fail the gate: they are
decided, not outstanding.

## Development

```sh
make build      # build ./bin/cvescan
make test       # run the tests
make coverage   # run the tests with coverage and print the total
make fuzz       # fuzz the version matcher, CVE evaluator, and CPE parser
```

The version comparison, CPE range evaluation, CPE parsing, and CVSS vector
parsing that the scan correctness rests on are fuzz-tested: the seed inputs
run under `make test`, and `make fuzz` drives each target (a `FUZZTIME`
duration, 30s by default).

CI runs `golangci-lint`, `go vet`, gofmt, and the tests with a coverage
floor on macOS and Ubuntu, plus a short fuzzing pass. The fuzz job is
advisory — a hit is a bug to triage, not a gate that blocks unrelated
changes.