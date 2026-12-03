# Web Buddy

Web application security testing framework for bug bounty hunters and penetration testers. Pluggable modules cover subdomain enumeration, fuzzing, content discovery, vulnerability checks, and more. It includes an intelligence layer that ranks findings and assets to build comprehensive target reports.

## Installation

### Requirements

- `git` and `curl`
- Python 3.10+ with `pip`
- For the external tools you choose to install:
  - [Go](https://go.dev/dl)
  - [Rust / Cargo](https://rustup.rs)

### Install

```bash
git clone https://github.com/jaiden2600/webbuddy.git
cd webbuddy
./install.sh
```

Open a new shell (or `source ~/.bashrc`) so the PATH changes apply, then check the install:

```bash
webbuddy --version
webbuddy modules
```

To install only the Python package, without external tools or wordlists: `python3 -m pip install -e .` Python dependencies: `pyyaml`, `aiohttp`.

## Usage

```
webbuddy <command> [options]

commands:
  run       Run modules against a target
  watch     Re-scan on an interval and alert on new findings/assets
  modules   List available modules by category
  intel     Analyse a workspace: queue, correlate, profile, report, diff
  export    Rebuild the browsable .txt view (+ bin/) from a webbuddy.db
  profiles  List scan profiles (module bundles)
```

Only a target passed is shorthand for `run`: `webbuddy example.com http-probe`.

### Listing modules

```
$ webbuddy modules

  99 modules across 7 categories

  content-discovery (10) -----------------------------------------------------------
  api-fuzz ····················· Fuzzes API routes, then fuzzes discovered routes one…
  api-fuzz-assetnote ··········· Fuzzes each host for API routes using Assetnote's…
  backup-finder ················ Guesses backup/archive filenames from the domain name…
```

`--category <name>` shows one category; `--full` adds full descriptions, extra flags and required tools.

### Selecting modules

```bash
webbuddy run subdomains-passive dns-resolve http-probe --target example.com
webbuddy run --profile recon --target example.com
webbuddy run --all --target example.com
webbuddy run lfi-check --target 'http://x.com/page.php?id=1'
webbuddy run lfi-check --file urls.txt
```

Modules declare dependencies, so the order you name them in doesn't matter. Enumeration modules (osint, subdomains, dns, probe and batch tools) run first and grow the host list; content-discovery, web and vulnerability modules then run against every discovered host.

**Note:** Press **Ctrl+C** once to skip the running module, twice within 2 seconds to quit.


### Workspaces

Without `-w`or `--save` a run is ephemeral: results print and nothing is kept.

```bash
webbuddy run --profile recon --target example.com -w example/    # persist / resume
webbuddy run --profile bugbounty -w example/                     # layer more modules on
webbuddy run http-probe --target example.com --save              # ./example.com/
webbuddy run http-probe --target example.com -o out.txt          # one flat results file
```

A workspace directory holds `webbuddy.db` (source of truth), one `<module>.txt` per module and `bin/` with raw tool output. Re-running skips module runs that already completed; `--force` re-runs them.

### Intelligence

```bash
webbuddy intel queue example/              # ranked "attack this first" list
webbuddy intel correlate example/ --top 20
webbuddy intel profile example/ --predict
webbuddy intel report example/ --format html|md|txt|json|sarif|mcp [--template executive]
webbuddy intel diff old/ new/
```

Outputs land in `intel-<timestamp>/` inside the workspace.

### Watching a target

```bash
webbuddy watch --profile recon --target example.com -w example/ --interval 6h --notify
```

Each cycle re-runs the modules and reports only new findings and hosts.

## Configuration

`~/.webbuddy/config.yaml` (all keys optional):

```yaml
rate: 0.1
concurrency: 50
host_limit: 10
resolvers: [1.1.1.1, 8.8.8.8]
proxy: http://127.0.0.1:8080
insecure: true
headers: {X-Api-Key: abc}
cookies: {session: xyz}
timeouts: {default: 3600, httpx: 1800}
retries: {default: 1}
notify:
  webhook: https://hooks.slack.com/services/...
  min_severity: high
```

## Extending

Drop files into `~/.webbuddy/` (user files override built-ins of the same name):

| Directory | Contents |
|-----------|----------|
| `modules/<category>/` | A `.py` file with a `@Module(...)` function, or a declarative `.yaml` module |
| `profiles/` | `*.yaml` with `description:` and `modules:` |
| `report_templates/` | `*.yaml` report template for `intel report --template` |

A Python module:

```python
from webbuddy.sdk import Finding, Module, http


@Module(dependencies=["http-probe"], description="Flags a missing X-Frame-Options header")
def FrameOptions(target, context):
    Response = http.Get(f"https://{target}", rate=context.rate)
    if Response.status and "x-frame-options" not in Response.headers:
        return Finding("Missing X-Frame-Options", target, severity="low")
```

A finding is identified by module, target and title; re-running a scan updates its `evidence` rather than adding a copy, so evidence may contain random markers or timings. If one target can yield several findings with the same title (two forms, two secrets), pass a stable `key=` to tell them apart.

Make out-of-scope-safe requests through `webbuddy.sdk.http`; pass `isExternal=True` only for third-party data sources, never for the target.

A YAML module (`{target}`, `{targets_file}`, `{input_file}`, `{output_file}` and `{payload}` are shell-quoted for you):

```yaml
description: Banner grab with curl
run:
  shell: "curl -sI {target}"
findings:
  - when: {regex: "Server: Apache/2\\.2"}
    title: "Outdated Apache on {target}"
    severity: medium
```
