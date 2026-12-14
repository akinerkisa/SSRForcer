# SSRForcer Output Schema (v2 additive)

This document describes the additive output fields produced by `-o/--output`.
The CLI and legacy fields are preserved for backward compatibility.

## Top-level fields

- `schema_version`: current additive contract version (`2.0`)
- `findings`: aggregated SSRF findings (entity-based, capability-aware)
- `summary`: counts and distributions
- `analyses`: raw analysis rows
- `flow`: flow execution traces
- `payloads`: payload evidence map by `payload_id`
- `attempts`: attempt map by `attempt_id`
- `target_profile`: profile map by target URL
- `graph`: payload/attempt/signal graph (`nodes`, `edges`)
- `flow_insight`: flow intelligence map by target URL
- `report_mode`: `full` or `compact`
- `legacy_findings`: alias for older integrations

## Finding highlights

Each finding may include:
- `finding_id`
- `target_url`
- `parameter`
- `type` (`confirmed_ssrf` or `potential_ssrf`)
- `confidence`
- `ssrf_capabilities`
- `explanation`
- `recommended_next_steps`
- `evidence`:
  - `payload_ids`
  - `attempt_ids`
  - `request_ids` (HTTP request correlation ids aligned with `attempts` and analyses)
  - `oob_events`
  - `response_signals`

## Analysis rows (`analyses[]`)

Each item includes the analyzed `response` plus, when the request was instrumented:
- `request_id`, `attempt_id` on the analysis object
- the same ids on individual `signals[]` entries for traceability

## Temporal OOB fields

OOB events include request timing hints in `raw_request` when available:
- `attempt_id`
- `request_sent_at`
- `delta_ms`
- `temporal_classification` (`sync`, `async`, `delayed`, `unknown`)

## Compatibility

- `legacy_findings` is preserved for older consumers.
- New fields are additive; existing CLI flags remain unchanged.
