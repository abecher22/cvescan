# cvescan GitHub Action

Scan a runner for known CVEs with [cvescan](../README.md), optionally gate
the build on the findings, and upload the results as SARIF 2.1.0 to GitHub
code scanning — in one step.

The action installs the prebuilt cvescan release from
[abecher22/cvescan](https://github.com/abecher22/cvescan) — it never builds
the checked-out source — so it works in any repository, including forks,
with no checkout step.

## Usage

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
      - uses: abecher22/cvescan/action@v1
        with:
          api-key: ${{ secrets.NVD_API_KEY }}  # optional; lifts the NVD rate limit
          fail-on: high                         # optional; gates the build
          args: --no-os --no-extensions         # optional; extra flags
```

The workflow needs `security-events: write` for the SARIF upload. With
`upload-sarif: false` only `contents: read` is required.

## Inputs

| Input | Default | What it does |
| --- | --- | --- |
| `api-key` | *(empty)* | NVD API key; 16 workers instead of 4 |
| `fail-on` | *(empty)* | Gate threshold: `critical`, `high`, `medium`, or `low` |
| `timeout` | *(empty)* | Per-request HTTP timeout (Go duration; default 90s) |
| `args` | *(empty)* | Extra cvescan flags, space-separated |
| `version` | *(empty)* | Release tag to install, e.g. `v1.2.3`; empty = latest release |
| `upload-sarif` | `true` | Set `false` to skip the code scanning upload |

## Outputs

| Output | Value |
| --- | --- |
| `exit-code` | `0` = clean or below the gate, `2` = gate reached, anything else = the scan failed |
| `sarif-file` | Path of the SARIF document the scan produced |

## Notes

- Pin the action to a release tag — `abecher22/cvescan/action@v1.2.3` — and
  set `version` to the same tag for a fully reproducible scan. Without
  `version`, every run installs the latest release.
- The SARIF upload needs code scanning — free for public repositories, part
  of GitHub Advanced Security on private ones.
- A gate exit (`fail-on` reached, exit code 2) does not fail the scan step
  itself: the SARIF upload still happens, and the run goes red at the end
  via the final step — a red run is the gate doing its job.
