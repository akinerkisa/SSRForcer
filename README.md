# SSRForcer

[![CI](https://github.com/akinerkisa/SSRForcer/actions/workflows/ci.yml/badge.svg)](https://github.com/akinerkisa/SSRForcer/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue.svg)](pyproject.toml)

> Behavior-aware SSRF detection for authorized security testing.

SSRForcer finds Server-Side Request Forgery in web applications. It discovers
injectable parameters (query, forms, JSON/XML/GraphQL/multipart bodies,
headers, cookies), sends payload variants, and decides whether the server really
made the outbound request by combining out-of-band callbacks, response
differentials, timing, and content signatures. Every finding carries a verdict
and the evidence behind it.

Only use SSRForcer against systems you own or are explicitly authorized to test.
Active scans send crafted requests to the target. See [SECURITY.md](SECURITY.md).

## Why SSRForcer?

- **Verdicts, not guesses:** a deterministic decision (`confirmed`, `probable`,
  `generic`) separates proof of an outbound fetch from input reflection, so a
  reflected payload is never reported as high confidence.
- **Blind SSRF:** built-in HTTP callback listener or an Interactsh client for
  out-of-band confirmation.
- **Scope by default:** requests, including redirects, only go to the target's
  host and port. Anything else needs `--allow-host`.
- **Bounded traffic:** per-parameter request caps (`--max-requests-per-param`,
  `--max-adaptive-requests`) and an exploitation step you can turn off
  (`--no-exploit`).
- **Structured evidence:** JSON reports with payload, attempt and request ids
  that trace every finding back to the requests that produced it
  ([schema](docs/output-schema.md)).
- **Reproducible local lab:** `--suite` runs a mock harness, and
  [renikApp](https://github.com/akinerkisa/renikApp) provides a vulnerable app
  for end-to-end smoke runs.

## Quick start

```bash
git clone https://github.com/akinerkisa/SSRForcer
cd SSRForcer
pip install -r requirements.txt

# Check the local environment
python main.py doctor

# Detection only, no exploitation step
python main.py -u "https://example.com/fetch?url=test" --no-exploit

# Save a JSON report
python main.py -u "https://example.com/fetch?url=test" -o report.json
```

Try it without touching anything external: `python main.py --suite --suite-output suite.json`.

## What it tests

| Area | Coverage |
| --- | --- |
| Payload families | URL encoding, IP obfuscation, DNS rebinding, whitelist bypass, protocol payloads (`http`, `file`, `gopher`, `dict`, `ftp`) |
| Injection points | Query parameters, HTML forms, JSON/XML/GraphQL/multipart bodies, request headers, cookies |
| Detection signals | OOB callback, connection-error hints, internal-IP and cloud-metadata signatures, baseline/structured differentials, timing anomalies, proxy fingerprints |
| Blind SSRF | Built-in HTTP listener or Interactsh |
| Exploitation (optional) | Cloud metadata endpoints at every depth; internal service probes at `medium`/`high`; localhost/admin paths at `high` (`--exploit-depth`) |
| Workflows | Multi-step flows with variables (`--flow-config`, see `WORKFLOW.md` and `flow_examples/`) |
| Adaptive mode | Feedback-driven payload mutation (`--adaptive`, profiles `stealth`/`balanced`/`aggressive`) |

## Usage

```bash
# URL list with deep analysis
python main.py -l urls.txt --deep-crawl -o result.json

# Blind SSRF through Interactsh
python main.py -u "https://example.com/fetch?url=test" --use-interactsh

# Add a destination to the request scope
python main.py -u "https://example.com/fetch?url=test" --allow-host cdn.example.com:8443

# Multi-step flow
python main.py --flow-config flow_examples/csrf_form_flow.json

# Summaries and smoke checks
python main.py report-summary report.json
python main.py smoke   # needs the renikApp lab next to the repo
```

| Flag | Description | Default |
| --- | --- | --- |
| `-u`, `--url` | Target URL | none |
| `-l`, `--list` | File with one URL per line | none |
| `--deep-crawl` | Fetch HTML/JSON content to discover more parameters | off |
| `-o`, `--output` | Write results to a JSON file | none |
| `--report-mode` | `full` or `compact` JSON report | `full` |
| `--allow-host HOST[:PORT]` | Extra allowed request destination (repeatable); `HOST` allows any port | target host and port only |
| `--no-exploit` | Detection and reporting only | exploitation on |
| `--exploit-depth` | `low`, `medium` or `high` | `low` |
| `--protocols` | Comma-separated protocol payloads | `http,file,gopher,dict,ftp` |
| `--max-requests-per-param` | Initial payload cap per parameter | 80 |
| `--adaptive` | Adaptive payload mutation | off |
| `--adaptive-profile` | `stealth`, `balanced` or `aggressive` | `balanced` |
| `--max-adaptive-requests` | Adaptive payload cap per parameter | 20 |
| `--flow-config` | JSON file for multi-step flows | none |
| `--oob-domain` | OOB callback domain | from config |
| `--oob-port` | Local OOB HTTP callback port | 8080 |
| `--disable-oob` | Turn off OOB monitoring and OOB-focused payloads | off |
| `--use-interactsh` | Use the Interactsh client | off |
| `--interactsh-path` | Path to the `interactsh-client` binary (otherwise only `PATH` is searched) | none |
| `--interactsh-server` | Custom Interactsh server | public server |
| `--suite` | Run the local mock suite | off |
| `--suite-output` | Write the suite report to a JSON file | none |
| `--suite-harness-port` | Local harness port | 9091 |
| `--suite-oob-port` | OOB callback port used by the suite | from config |

Run `python main.py -h` for the same list from the CLI.

## Safe operation

By default, requests (including redirects) only go to the target URL's host and
port; a default-port target also allows its http/https counterpart. Form
actions, links, or endpoints found in target content that point elsewhere are
skipped with a warning. Use `--no-exploit` when you only need detection, keep
`--max-requests-per-param` conservative, and run against an approved scope.

`--safe-mode`, `--dry-run`, and URL-prefix scope rules are not implemented yet
(see the roadmap). Until then, confirm the target is in scope before every scan.

## Reporting and confidence

Findings are typed `confirmed_ssrf` or `potential_ssrf` and include the
parameter, confidence, verdict reasons, observed capabilities, and evidence
(payload ids, attempt ids, request ids, OOB events, response signals). A finding
is a lead, not a substitute for reproducing the behavior in the target
environment. Verdicts follow fixed rules: `confirmed` needs an OOB callback;
proof of a fetch without a callback (connection-error hint, unreflected
internal-IP or metadata content) is `probable`; differential, timing, and
proxy-fingerprint signals alone stay `generic`.

`python main.py report-summary report.json` prints the report's `summary` block
(counts and distributions), and `scripts/redact_report.py -i report.json`
replaces host:port in URLs with `[REDACTED]` before you share a report.

## Project layout

- `main.py`: CLI entry point and scan orchestration.
- `modules/`: payload generation, request engine, OOB monitor, response analysis, verdicts, flows, exploitation.
- `utils/`: configuration and logging.
- `tests/`: automated tests (`pytest -q`).
- `scripts/`: smoke validation, report comparison, CLI doc check.
- `flow_examples/`, `WORKFLOW.md`: multi-step flow samples.

## Roadmap

- `--safe-mode`, `--dry-run`, and URL-prefix scope rules.
- Advanced DNS rebinding automation.
- HTML/PDF report export.
- Interactive CLI for manual follow-up.

## Project health

- [Security policy](SECURITY.md)
- [Contributing guide](CONTRIBUTING.md)
- [Output schema](docs/output-schema.md)
- [License (MIT)](LICENSE)

## Disclaimer

This tool is for educational purposes and authorized security testing only.
Using SSRForcer against targets without explicit permission is illegal and
unethical. The developers are not responsible for misuse or damage caused by
this software.
