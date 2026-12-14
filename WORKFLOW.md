# SSRForcer Workflow

## Overview

SSRForcer uses a pipeline-oriented process for SSRF detection:

1. Input URL(s)
2. Parameter extraction
3. Payload generation
4. Asynchronous request fuzzing (attempt-based execution)
5. Adaptive mutation loop (optional)
6. OOB callback monitoring
7. Response analysis + signal scoring
8. Correlation and capability-aware findings
9. Post-detection exploitation (optional)

## Detailed Flow

### 1) Initialization
- Start OOB monitor.
- Use either local HTTP callback server or Interactsh integration.

### 2) Parameter Extraction
Sources:
- URL query parameters
- HTML forms (`form`, `input`, `select`, `textarea`)
- HTML links/resources (`href`, `src`)
- Recursive JSON fields

Output fields typically include:
- `type` (`query`, `form`, `json`, `link`, `path`)
- `name`
- `value`
- `url`
- `is_potential_ssrf`

### 3) Candidate Filtering
- Prefer `is_potential_ssrf=True` parameters.
- If no candidate is found, test a bounded subset.
- Extraction and execution now share an explicit injection-point contract.
- Unsupported injection point types are reported with explicit skip diagnostics instead of silent drops.

### 4) Payload Generation
Primary categories:
- External callback payloads (OOB)
- Localhost payloads
- Internal/private IP payloads
- Cloud metadata payloads
- Filter/whitelist bypass payloads
- Multi-protocol payloads (`file`, `gopher`, `dict`, `ftp`)

### 5) Adaptive Loop (Optional, `--adaptive`)
- Score response/OOB signals per payload.
- Select high-signal payloads.
- Generate next-stage mutations:
  - protocol switching
  - encoding/double encoding
  - domain confusion and whitelist bypass variants

### 6) Request Fuzzing
- Send payloads asynchronously via `RequestEngine`.
- Use concurrency + rate limiting.
- Support query/form/JSON payload injection.
- Support flow mode (`--flow-config`) with variable extraction and CSRF token reuse.
- If no fuzzable parameter is extracted, flow mode can still run independently when configured.
- Every sent request is tracked as an `Attempt` (payload execution instance).
- Flow orchestration is separated through `FlowEngine`; `RequestEngine` remains the transport adapter.

### 7) OOB Monitoring
- Record callback evidence by unique ID.
- Correlate callback IDs with payload fingerprints.
- Attach callback timing to attempts (`delta_ms`) and classify behavior (`sync|async|delayed`) when possible.

### 8) Response Analysis and Correlation
- Detect internal IP/cloud metadata/error patterns.
- Compare fuzzed responses with baseline responses.
- Emit structured signals + signal score.
- Merge OOB and response-based evidence into final findings.
- Aggregate findings by target+parameter and infer SSRF capabilities:
  - `external_callback`
  - `internal_network`
  - `cloud_metadata`
  - `file_access`
  - `protocol_smuggling`

### 9) Post-Detection Exploitation (Optional)
- Controlled probing of cloud metadata and internal services.
- Depth-aware execution (`--exploit-depth low|medium|high`).

## Output
Findings include:
- `confirmed_ssrf` (strong OOB evidence)
- `potential_ssrf` (response-based indicators)
- confidence level and payload metadata
- Output JSON also includes `flow` results (per URL step traces and `step_count`) when `--flow-config` is used.
- Output JSON v2 extensions:
  - `schema_version`
  - `payloads`
  - `attempts`
  - `target_profile`
  - `graph`
  - `flow_insight`

## Suite Mode
The local suite mode validates behavior with deterministic mock endpoints:

```bash
python main.py --suite --suite-output suite_report.json --suite-harness-port 9091 --suite-oob-port 8081
```
