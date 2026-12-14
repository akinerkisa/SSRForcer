# SSRForcer

[![CI](https://github.com/akinerkisa/SSRForcer/actions/workflows/ci.yml/badge.svg)](https://github.com/akinerkisa/SSRForcer/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue.svg)](pyproject.toml)

> Behavior-aware SSRF detection for authorized security testing.

SSRForcer finds Server-Side Request Forgery in web applications. It discovers
injectable parameters (query strings, forms, JSON/XML/GraphQL/multipart bodies,
headers, cookies), sends payload variants, and decides whether the server really
made the outbound request by combining out-of-band callbacks, response
differentials, timing, and content signatures. Every finding carries a verdict
and the evidence behind it.

Only use SSRForcer against systems you own or are explicitly authorized to test.
Active scans send crafted requests to the target. See [SECURITY.md](SECURITY.md).

## Why SSRForcer?

- Verdicts instead of guesses: a deterministic decision (`confirmed`,
  `probable`, `generic`) separates proof of an outbound fetch from input
  reflection
- Blind SSRF through a built-in HTTP callback listener or an Interactsh client
- Request scope enforced by default: the target's host and port only, extended
  with `--allow-host`
- Bounded traffic: per-parameter request caps and an exploitation step you can
  turn off (`--no-exploit`)
- Structured JSON evidence that traces every finding back to the payloads,
  attempts, and requests that produced it
- Multi-step flows, adaptive payload mutation, and a local mock suite for
  regression checks
- A reproducible local lab through [renikApp](https://github.com/akinerkisa/renikApp)

## Quick start

```bash
git clone https://github.com/akinerkisa/SSRForcer.git
cd SSRForcer
python -m pip install -r requirements.txt

# Check the local environment
python main.py doctor

# Detection only: no exploitation step
python main.py -u "https://example.com/fetch?url=test" --no-exploit

# Authorized scan with a report and a per-parameter request ceiling
python main.py -u "https://example.com/fetch?url=test" --max-requests-per-param 40 -o report.json
```

For development:

```bash
python -m pip install pytest
pytest -q
python scripts/validate_cli_docs.py
```

Try it without touching anything external: `python main.py --suite --suite-output suite.json`
runs the built-in mock harness on loopback.

## Current scope

| Area | Support |
| --- | --- |
| Injection points | Query parameters, HTML forms, JSON/XML/GraphQL/multipart bodies, request headers, cookies |
| Payload families | External callback (OOB), localhost, internal IPs, cloud metadata, filter and whitelist bypass, `file`/`gopher`/`dict`/`ftp` |
| Detection | OOB callbacks, baseline and structured differentials, connection-error hints, internal-IP and metadata signatures, timing, proxy fingerprints |
| Blind SSRF | Built-in HTTP listener or Interactsh |
| Exploitation (optional) | Cloud metadata and internal service probes, three depth levels |
| Workflows | Multi-step flows with variables (`--flow-config`) |
| Adaptive mode | Feedback-driven payload mutation, three profiles |
| Reports | JSON (`full` or `compact`) with a documented schema |
| Scope control | Target host and port by default, `--allow-host HOST[:PORT]` |

## Safe operation

By default, requests (including redirects) only go to the target URL's host and
port. A target on a default port also allows its http/https counterpart. Form
actions, links, or endpoints discovered in target content that point elsewhere
are skipped with a warning. Use `--no-exploit` when you only need detection,
keep `--max-requests-per-param` conservative, and run inside an approved scope.

`--safe-mode`, `--dry-run`, and URL-prefix scope rules are not implemented yet
(see the roadmap). Until then, confirm the target is in scope before every scan.
SSRForcer does not log in for you: authenticated targets need a flow
(`--flow-config`) or must be reached through a URL that already carries the
session.

## Reporting and confidence

Reports include the target, parameter, type (`confirmed_ssrf` or
`potential_ssrf`), confidence, verdict reasons, observed capabilities, and
evidence (payload ids, attempt ids, request ids, OOB events, response signals).
A positive result is not a substitute for reproducing the behavior in the target
environment: dynamic pages can produce differential and timing noise, and
payloads that a page echoes back can look like internal content.

See [SECURITY.md](SECURITY.md) for vulnerability reporting and safe-use
guidance and [CONTRIBUTING.md](CONTRIBUTING.md) for development.

> [!NOTE]
> You can try this tool with the SSRF pages of https://github.com/akinerkisa/renikApp.

## Installation

### From Source
<code>git clone https://github.com/akinerkisa/SSRForcer</code>
<p><code>cd SSRForcer</code></p>
<p><code>pip install -r requirements.txt</code></p>

Python 3.10 or newer is required. The `ssrforcer` console entry point is declared
in `pyproject.toml`, but the supported way to run the tool is
`python main.py` from the repository root.

### Optional: Interactsh
Blind SSRF confirmation through a public OOB server needs the
[interactsh-client](https://github.com/projectdiscovery/interactsh) binary. Put it
on your `PATH` or pass `--interactsh-path`. The tool never searches the current
directory for it.

## Usage
<code>python3 main.py -u "https://www.example.com/fetch?url=test"</code>

Flag | Short | Description | Example | Default | Required
--- | --- | --- | --- | --- | --- |
--url | -u | Target URL | python3 main.py -u "https://www.example.com/fetch?url=test" | N/A | Yes (one of -u or -l) |
--list | -l | File with one URL per line (`#` lines are ignored) | python3 main.py -l urls.txt | N/A | Yes (one of -u or -l) |
--deep-crawl | | Fetch HTML/JSON content to discover more parameters | python3 main.py -u ... --deep-crawl | off | No |
--output | -o | Write results to a JSON file | python3 main.py -u ... -o report.json | none | No |
--report-mode | | `full` or `compact` JSON report | python3 main.py -u ... --report-mode compact | full | No |
--allow-host | | Extra allowed request destination, `HOST` (any port) or `HOST:PORT` (repeatable) | python3 main.py -u ... --allow-host cdn.example.com:8443 | target host and port only | No |
--no-exploit | | Detection and reporting only | python3 main.py -u ... --no-exploit | exploitation on | No |
--exploit-depth | | Exploitation breadth: `low`, `medium`, `high` | python3 main.py -u ... --exploit-depth medium | low | No |
--protocols | | Comma-separated protocol payloads | python3 main.py -u ... --protocols http,gopher | http,file,gopher,dict,ftp | No |
--max-requests-per-param | | Initial payload cap per parameter | python3 main.py -u ... --max-requests-per-param 40 | 80 | No |
--adaptive | | Adaptive payload mutation | python3 main.py -u ... --adaptive | off | No |
--adaptive-profile | | `stealth`, `balanced`, `aggressive` | python3 main.py -u ... --adaptive --adaptive-profile stealth | balanced | No |
--max-adaptive-requests | | Adaptive payload cap per parameter | python3 main.py -u ... --adaptive --max-adaptive-requests 10 | 20 | No |
--flow-config | | JSON file for multi-step flows | python3 main.py -u http://127.0.0.1:5000/ssrf/json_template --flow-config flow_examples/json_api_flow.json | N/A | No |
--oob-domain | | OOB callback domain | python3 main.py -u ... --oob-domain oob.example.net | `OOB_DOMAIN` from config | No |
--oob-port | | Local OOB HTTP callback port | python3 main.py -u ... --oob-port 8081 | 8080 | No |
--disable-oob | | Turn off OOB monitoring and OOB-focused payloads | python3 main.py -u ... --disable-oob | off | No |
--use-interactsh | | Use the Interactsh client for OOB | python3 main.py -u ... --use-interactsh | off | No |
--interactsh-path | | Path to the `interactsh-client` binary | python3 main.py -u ... --use-interactsh --interactsh-path /opt/interactsh-client | search `PATH` only | No |
--interactsh-server | | Custom Interactsh server | python3 main.py -u ... --use-interactsh --interactsh-server oast.example.net | public server | No |
--suite | | Run the local mock suite | python3 main.py --suite | off | No |
--suite-output | | Write the suite report to a JSON file | python3 main.py --suite --suite-output suite.json | none | No |
--suite-harness-port | | Local harness port | python3 main.py --suite --suite-harness-port 9100 | 9091 | No |
--suite-oob-port | | OOB callback port used by the suite | python3 main.py --suite --suite-oob-port 8082 | from config | No |

Subcommands: `python main.py doctor` (environment checks),
`python main.py report-summary <report.json>` (prints the report's `summary`
block), `python main.py smoke` (full smoke matrix, needs the renikApp lab next to
the repository).

Run `python main.py -h` for the same list from the CLI.

## List File Example Format
```
# one URL per line
http://127.0.0.1:5000/ssrf/query/oob?url=http://example.com
http://127.0.0.1:5000/ssrf/query/internal?url=http://example.com
http://127.0.0.1:5000/ssrf/query/whitelist?url=http://example.com
```

## Features
- Parameter discovery from query strings, HTML forms and links, JSON, XML, GraphQL, and multipart bodies
- Header and cookie candidates derived from the discovered parameters
- Sink-aware payload selection (the parameter name and value decide which payloads are tried first)
- OOB payloads with per-payload ids so a callback maps back to the exact request
- Built-in HTTP callback listener or Interactsh integration
- Baseline comparison with stability checks for dynamic pages
- Reflection detection: payloads echoed back by the page are discounted
- Deterministic verdicts (`confirmed`, `probable`, `generic`) with reasons
- Optional adaptive mutation: protocol switching, encoding and double encoding, domain confusion, whitelist bypass variants
- Optional exploitation probes for cloud metadata and internal services
- Multi-step flows with variables
- Request scope enforcement, including redirects
- JSON reports (`full` or `compact`) with payload, attempt and request ids
- Report summary and URL redaction helpers
- Local mock suite and smoke matrix against a vulnerable lab

## How SSRForcer Decides Whether A Parameter Is Vulnerable

Every request produces **signals** that carry a score. Signals are not summed
into a verdict; they feed a small set of fixed rules.

| Signal | Score | Meaning |
| --- | --- | --- |
| `oob_callback` | 100 | The target or its backend called back to the OOB listener |
| `connection_error_ssrf_hint` | 18 | HTTP 500 plus a connection error pattern: the server tried to connect |
| `internal_ip_leakage` | 30 (5 if reflected) | Internal IP content that the page produced |
| `cloud_metadata_signature` | 35 (6 if reflected) | Cloud metadata keywords in the response |
| `baseline_differential` | up to 35 | Status, timing, size, or content differs from the baseline (reduced by 8 on dynamic pages) |
| `structured_diff` | 8 to 15 | Three or more token-level differences from the baseline |
| `timing_anomaly` | up to 20 | Response slower than 5 seconds |
| `proxy_fingerprint` | 6 | Response headers hint at an internal proxy |

### Verdict rules

1. An **OOB callback** is the only way to reach `confirmed` (confidence high).
2. **Proof of a fetch** without a callback (a connection-error hint, or
   unreflected internal-IP or metadata content) is `probable`. Confidence is
   `high` when the behavior reproduced across two or more payload variants or a
   differential signal agrees, and `medium` for a single variant.
3. Anything else, including differential, timing, and proxy-fingerprint signals
   on their own, stays `generic` with `low` confidence. It remains visible in the
   report but is never promoted.

### False-positive guards

- A response that matches the baseline and has no OOB callback is suppressed
  unless its signal score exceeds 40.
- If the payload appears reflected in the response and the signal score is below
  50, the finding is lowered to low confidence and marked with a
  `reflected_input_guard` indicator.
- Content signatures that only match because the injected payload was echoed
  back are scored at a fraction of their weight and reported as reflected.

## Blind SSRF And OOB Callbacks

Blind SSRF produces no visible response change, so SSRForcer puts a unique id
into every OOB payload and waits for a callback that carries it.

- **Built-in listener:** an HTTP server on `--oob-port` (default 8080). Use it
  when the target can reach your machine, and set `--oob-domain` to the name it
  should call.
- **Interactsh:** `--use-interactsh` starts the `interactsh-client` binary and
  uses its generated domain. Use `--interactsh-server` for a self-hosted server.
- **Disabled:** `--disable-oob` removes OOB monitoring and OOB payloads.

Callback correlation tracks the payload, attempt, and session ids, so a late
callback is attributed to the request that caused it.

## Payload Families

| Family | Examples |
| --- | --- |
| External callback | OOB URLs with identity ids |
| Localhost | `127.0.0.1`, `localhost`, `0.0.0.0` and encoded variants |
| Internal IP | `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, link-local |
| Cloud metadata | AWS, Azure, GCP, Alibaba, DigitalOcean metadata endpoints |
| Filter bypass | IP obfuscation (decimal, octal, hex, IPv6-mapped, short forms), encoded dots, userinfo and subdomain confusion |
| Whitelist bypass | Domain confusion against an allow-listed host |
| Protocols | `file`, `gopher`, `dict`, `ftp` (`--protocols`) |

## Adaptive Mode

`--adaptive` scores each payload by the signals it produced, keeps the strongest,
and generates a second stage of mutations: protocol switching, encoding and
double encoding, domain confusion, and whitelist bypass variants.

| Profile | Behavior |
| --- | --- |
| `stealth` | https switch and single encoding only; the best 8 mutations go to the second stage |
| `balanced` | Default: adds `gopher`/`file`/`dict` switches, double encoding, userinfo and fragment confusion, and whitelist-bypass variants when an allow-list is detected; best 15 |
| `aggressive` | Same mutations as `balanced`, but the best 30 go to the second stage |

`--max-adaptive-requests` caps the second stage per parameter.

## Exploitation Probes

After a finding, SSRForcer can probe what the vulnerable endpoint can reach. The
probes are sent **through the vulnerable parameter**: a GET with the parameter in
the query string, or a POST form field when the URL has no query string. The
probe targets are fixed internal and metadata URLs. `--no-exploit` skips this step.

| `--exploit-depth` | Probed through the parameter |
| --- | --- |
| `low` | Cloud metadata endpoints (AWS, Azure, GCP) and loopback ports 80, 8080, 8500 |
| `medium` | `low` plus loopback Elasticsearch (9200), Redis (6379), Kibana (5601), `8080/login` |
| `high` | `medium` plus loopback ports 5000 and 3000, `localhost/admin`, `8080/jenkins/login` |

Results are fingerprinted (for example `admin_panel`) and added to the finding.

## Scope Control

Requests are checked in one place before they are sent, and again on every
redirect.

- Default scope: the target URL's host and port.
- A target on port 80 or 443 also allows its http/https counterpart.
- `--allow-host HOST` allows any port on that host; `--allow-host HOST:PORT`
  allows one port. The option is repeatable.
- Out-of-scope requests are skipped with a warning and recorded as
  `out_of_scope` in the attempt.
- Payload URLs placed into parameters are not requests and are not checked: the
  scanner has to send them to test the vulnerability.

## Multi-Step Flows

`--flow-config` runs ordered steps so a payload can be injected into a request
that depends on earlier ones (tokens, cookies, state). It is used together with
`-u` or `-l`; the target URL is available to the steps as `target_url`. Samples are in
`flow_examples/`; `WORKFLOW.md` describes the full pipeline.

```json
{
  "steps": [
    { "name": "warmup", "method": "GET", "url": "http://127.0.0.1:5000/ssrf/json_template" },
    {
      "name": "post_json_payload",
      "method": "POST",
      "url": "http://127.0.0.1:5000/ssrf/json_template",
      "headers": { "Content-Type": "application/json" },
      "json": { "outer.url": "http://example.com" }
    }
  ]
}
```

## Configuration

Defaults live in `utils/config.py` and can be overridden with environment
variables or a `.env` file (loaded with `python-dotenv`). Do not commit your
`.env`.

| Variable | Default | Description |
| --- | --- | --- |
| `OOB_DOMAIN` | `your-domain.com` | Callback domain used for OOB payloads |
| `OOB_SERVER_PORT` | `8080` | Built-in listener port |
| `MAX_CONCURRENT_REQUESTS` | `50` | Concurrent requests |
| `REQUEST_TIMEOUT` | `10` | Per-request timeout in seconds |
| `RATE_LIMIT_DELAY` | `0.1` | Delay before each request in seconds |
| `LOG_LEVEL` | `INFO` | Logging level |

## Output Formats

`-o report.json` writes a JSON report. The schema is versioned and additive
(`schema_version: 2.0`); see [docs/output-schema.md](docs/output-schema.md).

### JSON Schema Highlights

- `findings`: entity-based findings with `type`, `confidence`, `ssrf_capabilities`, `explanation`, `recommended_next_steps`, and `evidence`
- `summary`: counts and distributions
- `analyses`: raw per-request analysis rows with their signals
- `payloads`, `attempts`: evidence maps keyed by payload id and attempt id
- `target_profile`, `flow`, `flow_insight`, `graph`: target and flow context
- `report_mode`: `full` or `compact`

```bash
python3 main.py -u "https://example.com/fetch?url=test" -o report.json
python3 main.py report-summary report.json
python3 scripts/redact_report.py -i report.json -o report.redacted.json
```

`scripts/redact_report.py` replaces host:port in URLs with `[REDACTED]` so a
report can be shared with less exposure. Review the output before you publish it.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | The run finished (findings do not change the exit code), or it was interrupted with Ctrl+C |
| `1` | A missing input file (`--list`, `--flow-config`), an unhandled error, or failing `doctor` checks |
| `2` | `--suite` finished with at least one failed case |

## Local Lab And Regression Tests

`python main.py --suite` starts a mock harness on loopback (`--suite-harness-port`,
default 9091) and its own OOB listener, runs the scanner against it, and exits
with `2` if a case fails.

For an end-to-end run, place [renikApp](https://github.com/akinerkisa/renikApp)
next to the repository (the directory is ignored by git) and run:

```bash
python scripts/smoke_validation.py
python scripts/compare_smoke_summaries.py tests/fixtures/smoke_summary_baseline.json outputs/smoke_summary.json --strict --brief
```

The lab exposes SSRF scenarios under `/ssrf/`: OOB and async OOB, internal
addresses, cloud metadata, allow-list and bypass matrices, header-based sinks,
form and JSON templates, plus negative controls (`safe_no_evidence`,
`whitelist_safe`) that must produce no findings. The comparison script exits
non-zero when a case regresses against the baseline.

## Testing

```bash
# Install test dependencies
pip install -r requirements.txt pytest

# Run all tests
pytest -q

# Check that the README documents every CLI flag
python scripts/validate_cli_docs.py
```

CI runs the same checks on Python 3.10, 3.11, and 3.12, plus the local suite.

## Known Limitations

- **Scope is host and port based.** URL-prefix rules and a dry-run mode do not exist yet. The initial page fetch follows redirects only within scope.
- **No authentication helper.** Logins, CSRF tokens, and multi-factor steps have to be expressed as a flow or handled before you pass a URL.
- **Blind confirmation needs a reachable callback.** If the target cannot reach your listener or Interactsh, blind SSRF stays `generic` or `probable` at best.
- **Dynamic pages are noisy.** Differential and timing signals alone never promote a finding past `generic`; expect manual verification for anything that is not `confirmed`.
- **Windows is the primary development platform.** CI runs on Linux; please report platform-specific problems.
- **Packaging.** Run the tool from a repository checkout; installing it as a package is not supported yet.

## Roadmap

- `--safe-mode`, `--dry-run`, and URL-prefix scope rules
- DNS rebinding payloads and automation
- HTML/PDF report export
- Interactive CLI for manual follow-up
- Installable package

## Project health

- [Security policy](SECURITY.md)
- [Contributing guide](CONTRIBUTING.md)
- [Output schema](docs/output-schema.md)
- [Workflow description](WORKFLOW.md)
- [Releases](https://github.com/akinerkisa/SSRForcer/releases)

New payload families and detection signals should come with a deterministic
local scenario, a test, documentation, and a note on their safety impact.

## Disclaimer

SSRForcer is intended for educational purposes and authorized security testing
only. Do not use this tool against systems without explicit permission. The
author is not responsible for misuse or damage caused by this tool.
