# SSRForcer devlog

## 2024 - Initial Project Setup

### Completed
- Created modular project structure.
- Implemented core modules:
  - Parameter extractor
  - Payload generator
  - Request engine
  - OOB monitor
  - Response analyzer
  - Result correlator
- Implemented async request fuzzing and OOB correlation.
- Added whitelist-bypass payload support.

### Planned
- Header-based SSRF testing.
- Extended DNS rebinding payloads.
- Improved internal port scanning heuristics.
- Better baseline matching for nested JSON/form requests.

## 2026-03-16 — Stability and False Positive Reduction
- Preserved analyzer confidence in result correlation.
- Added baseline response comparison flow.
- Added per-parameter baseline request collection in main flow.
- Improved deep-fetch timeout and error handling.
- Added stockApi endpoint fallback for PortSwigger-like labs.
- Fixed exploiter/request-engine API mismatch.

## 2026-03-18 — Extraction and JSON Fuzzing Improvements
- Fixed baseline matching keying using payload_info.base_url.
- Improved HTML extraction for link href handling.
- Added nested JSON fuzzing support for extractor paths like a.b[0].c.
- Added --no-exploit mode for detection-only runs.

## 2026-03-19 — Local Suite Mode
- Added deterministic local SSRF suite harness: `modules/suite_harness.py`.
- Added suite runner: `modules/suite_runner.py`.
- Added CLI options for suite execution and report output.
- Added suite tuning options for methods and callback wait times.
- Tuned suite case inputs to reduce unnecessary payload explosion.

## 2026-03-19 — Full English Cleanup + Comment Reduction
- Converted remaining Turkish user-facing strings to English.
- Converted project documentation to English-only (`README.md`, `WORKFLOW.md`, `devlog.md`).
- Removed/trimmed non-essential inline comments and legacy explanatory comment blocks in modules.
- Verified no Turkish characters remain in repository text files.
- Re-ran local suite mode to confirm behavior remained stable (6/6 passing).

## Additional Feature Ideas
- Header injection test mode (`Host`, `X-Forwarded-Host`, `Referer`, `X-Original-URL`).
- Dedicated GraphQL SSRF case support.
- Provider-specific cloud metadata probes.
- CI step for local suite smoke run.

## 2026-03-20 — renikApp SSRF Scenarios
- `renikApp` içine SSRForcer ile uyumlu deterministic SSRF endpoint'leri eklendi:
  - OOB callback confirm (`/ssrf/query/oob`)
  - Internal IP evidence (`/ssrf/query/internal`)
  - Cloud metadata evidence (`/ssrf/query/cloud`)
  - Whitelist filter + bypass simulation (`/ssrf/query/whitelist`)
  - Form injection template (`/ssrf/form_template` + `/ssrf/receive_form`)
  - Recursive JSON injection template (`/ssrf/json_template`)
- `renikApp` ana sayfasına SSRF senaryolarına giden menü bağlantısı eklendi.
- `/ssrf/form_template` ve `/ssrf/json_template` template değerleri, SSRForcer’ın ekstra whitelist-bypass payload patlamasını azaltmak için “URL şeması içermeyen” `test` değerlerine çekildi.

## Further Ideas
- `SSRFORCER_OOB_PORT` yerine URL parametresiyle (örn. `?oob_port=8080`) callback portu override desteği eklenebilir.
- SSRF senaryoları için ayrı bir “request/response” debug sayfası eklenebilir (analiz edilen kanıtları ekranda gösterir).

## 2026-03-20 — Bulgu Dedupe İyileştirmesi
- `modules/result_correlator.py` içinde aynı `unique_id`’den gelen tekrarlı `confirmed_ssrf` ve `potential_ssrf` bulguları dedupe edilecek şekilde güncellendi.
- `python main.py --suite` çalıştırılarak tüm case’lerin geçtiği doğrulandı (6/6).

## 2026-03-20 — renikApp Heuristic ve FP Testleri
- `renikApp/app.py` içine yeni SSRF/heuristic endpoint’leri eklendi:
  - `safe_no_evidence` (false positive azaltma testi)
  - `whitelist_safe` (bypass yokken kanıt yok)
  - `whitelist_bypass_matrix` (fragment/userinfo/encoding bazlı bypass kanıtı)
  - `bypass_matrix` (decimal/octal/hex/percent-encoding/IPv6-mapped kanıtı)
  - `error_safe` (500 ama connection deseni yok)
  - `error_internal` (500 + connection + internal evidence)

## 2026-03-20 — Interactsh Binary Auto-Detect
- `modules/interactsh_client.py` güncellendi:
  - `interactsh-client` yanında `interactsh-sh` gibi varyasyonları da otomatik arar.
  - Bulabildiği adaylardan sırasıyla çalıştırıp payload domain yakalayabileni kullanır.
  - Hiçbiri çalışmazsa `--interactsh-path` ile manuel tam path isteme mesajı verir.
- Interactsh startup ve callback parsing tarafında `stderr` okuma desteği eklendi (bazı sürümler domain/callback satırlarını stderr'e basıyor).
- `main.py` içinde Interactsh startup fail -> HTTP fallback akışında `oob_monitor` mode flag'leri de doğru şekilde HTTP mode'a çevrildi.

## 2026-03-20 — Research-Grade Framework Upgrade (Phase Integration)
- Added central state model: `modules/scan_context.py` (`ScanContext`, signal/attempt/OOB event tracking).
- Added feedback-driven mutation engine: `modules/adaptive_engine.py`:
  - param type inference
  - filter behavior inference
  - payload signal scoring + next-stage mutation scheduling
- Added post-detection exploitation engine: `modules/exploit_engine.py` with depth levels (`low|medium|high`).
- Extended `payload_generator.py`:
  - multi-protocol payloads (`file://`, `gopher://`, `dict://`, `ftp://`)
  - modular gopher payload builder for Redis/basic TCP/HTTP-raw probes
  - protocol-aware generation controls
- Extended `request_engine.py`:
  - flow mode executor (`run_flow`)
  - CSRF token extraction helper
  - response extractor pipeline for multi-step request chains
- Extended `response_analyzer.py`:
  - structured signals (`signals`, `signal_score`)
  - timing and baseline differential signal scoring
- Extended `oob_monitor.py` + `result_correlator.py`:
  - payload fingerprint tracking
  - callback provider/fingerprint correlation fields
- Extended `parameter_extractor.py`:
  - basic JS endpoint parsing (`fetch`, `axios`, `XHR.open`)
  - optional OpenAPI path extraction when JSON contains swagger/openapi schema
- Extended CLI in `main.py`:
  - `--adaptive`
  - `--exploit-depth low|medium|high`
  - `--flow-config flow.json`
  - `--protocols http,file,gopher,...`

## 2026-03-20 — Adaptive Profiles + Flow Examples
- Added adaptive profiles in CLI and mutation logic:
  - `--adaptive-profile stealth|balanced|aggressive`
  - profile-aware mutation intensity and next-stage payload budget
- Added ready-to-use flow examples:
  - `flow_examples/csrf_form_flow.json`
  - `flow_examples/json_api_flow.json`
- Updated `README.md` with adaptive profile and flow usage examples.

## 2026-03-20 — Flow Reporting Improvement
- Updated `main.py` so flow execution results are returned from `test_url` as a dedicated value.
- Added run-time flow summary logging in URL loop: `Flow mode executed N step(s): <url>`.
- Added persisted report section in output JSON:
  - `flow[]` now contains per-URL flow data
  - includes `url`, raw `steps`, and `step_count`
- Fixed edge case: even when no fuzzable parameters are extracted, `--flow-config` now still executes and gets written into the report.

## Additional Feature Ideas (Flow)
- Add `flow_summary` (compact mode) to output with only step status/time/error fields to keep reports small by default.
- Add `--flow-only` mode to skip parameter extraction/fuzzing and run stateful flow validation independently.

## 2026-03-20 — Documentation Compatibility Pass
- Updated `README.md` with the current output contract:
  - documented `flow` section in JSON reports (`url`, `steps`, `step_count`)
  - documented flow behavior when no fuzzable parameter is found
- Updated `WORKFLOW.md`:
  - clarified that flow mode can execute independently from parameter extraction
  - aligned output section with flow reporting behavior

## Additional Feature Ideas (Docs/Compatibility)
- Add a dedicated `docs/output-schema.md` with versioned report schema (`v1`, `v2`) to prevent drift.
- Add a CI docs-check script that validates README CLI flags against `argparse` options in `main.py`.

## 2026-03-20 — Documentation Cleanup
- Removed low-value/redundant sections from `README.md`:
  - removed shell-specific optional `.env` copy snippet from install block
  - removed verbose architecture ASCII diagram (already covered in `WORKFLOW.md`)
  - removed long example output log block
- Kept only actionable usage, module overview, and output schema essentials.

## Additional Feature Ideas (Docs)
- Add a short "Quick Start (Windows/Linux)" split block for platform-specific setup commands.

## 2026-03-20 — Workspace Cleanup Pass
- Removed temporary verification artifacts generated during local checks:
  - `flow_test_output.json`
  - `flow_docs_check.json`
- Attempted to remove `renikApp/renikapp_live.log`, but the file is currently locked by an active process.

## Additional Feature Ideas (Cleanup/Ops)
- Add `scripts/cleanup_temp.py` to safely remove known temp artifacts (`*_check.json`, `*_output.json`, stale logs) with an allowlist.

## 2026-03-20 — README Full Sync Refresh
- Reworked `README.md` to fully align with current implementation:
  - added complete capability list (adaptive, flow, multi-protocol, exploit depth, suite)
  - added explicit CLI reference for all current flags in `main.py`
  - updated module map with new/extended modules (`scan_context`, `adaptive_engine`, `exploit_engine`, suite modules)
  - clarified flow behavior when no fuzzable parameters are extracted
  - updated output schema and config section (`LOG_LEVEL` included)

## 2026-03-21 — Signal-Correlated Engine Refactor
- Implemented strict payload identity model in `modules/payload_generator.py`:
  - `payload_id`, `session_id`, `variant_id`, `injection_point`
  - unique OOB callback fingerprint (`host + path + query`) per payload
  - backward compatibility preserved via `unique_id = payload_id`
- Reworked OOB correlation layer in `modules/oob_monitor.py`:
  - added structured `OOBEvent` model
  - payload identity parsing from path/subdomain
  - event dedup (`payload_id + method + path`) and per-payload stats (`event_count`, `first_seen`, `last_seen`)
- Reworked finding aggregation in `modules/result_correlator.py`:
  - findings are now entity-based (`target + parameter + type`)
  - payloads become evidence (`payload_ids`, `oob_events`, `response_signals`)
  - strict confirmed-over-potential priority when OOB exists
  - added payload evidence map for output JSON
- Adaptive input normalization in `modules/adaptive_engine.py`:
  - added `AdaptiveInput` model and deduped adaptive feed by `payload_id`
  - enforced OOB-highest-weight behavior in adaptive input scoring
- Request logging context in `modules/request_engine.py`:
  - structured context fields on send path: session/payload/request/flow
- Updated output model in `main.py`:
  - includes `payloads` section while preserving legacy fields
- Added unit tests (`tests/test_signal_correlation.py`):
  - payload id uniqueness
  - OOB correlation dedup
  - finding aggregation correctness

## Additional Feature Ideas (Next Hardening)
- Add explicit `request_id` propagation into response/finding models and final JSON for end-to-end traceability.
- Introduce a dedicated schema version field in output (`"schema_version": "2.0"`) for safe downstream integrations.

## 2026-03-21 — Behavior-Aware Engine Upgrade
- Added attempt-based execution model:
  - `Attempt` dataclass in `modules/scan_context.py`
  - each request now has `attempt_id` and is persisted with response hashes/timestamps
- Added graph model in `ScanContext`:
  - node types: payload / attempt / signal
  - edge relations: `triggers`, `produces`
- Added flow intelligence:
  - `critical_steps`
  - `variable_dependencies`
- Added target profiling module: `modules/target_profiler.py`
  - server/stack/url-parser/redirect/timeout profiling from existing requests
- Added predictive payload selection path in adaptive engine:
  - profile-aware pre-selection before mutation stage
- Upgraded OOB temporal model:
  - callback events now include attempt linkage and temporal classification (`sync|async|delayed`)
- Upgraded finding model in correlator:
  - payload/attempt/signal/evidence separated
  - capability inference (`external_callback`, `internal_network`, `cloud_metadata`, `file_access`, `protocol_smuggling`)
  - single entity-style finding per target+parameter with confidence/type escalation rules
- Output JSON v2 extensions added (backward compatible):
  - `attempts`, `target_profile`, `graph`, `flow_insight` + existing legacy fields preserved

## 2026-03-21 — Cleanup Pass
- Removed temporary/generated output artifacts from root and `outputs/` to keep workspace clean.
- Kept source files, flow examples, and documentation untouched.

## Additional Feature Ideas (Ops)
- Add a `python scripts/cleanup_outputs.py` helper to remove known transient report files in one command.

## 2026-03-21 — outputs/ Cleanup
- Removed all transient smoke/health JSON artifacts under `outputs/` after master tour validation.

## 2026-03-21 — Health Check Refactor Pass
- Ran full health checks (compile + unit tests + renikApp smoke scans).
- Fixed a high-priority false-positive regression in `response_analyzer.py`:
  - when baseline and fuzzed responses are effectively equivalent (no diff) and no OOB exists,
    SSRF classification is now suppressed.
- Added unit coverage for baseline no-diff suppression in `tests/test_signal_correlation.py`.
- Updated `.gitignore` to exclude transient scan artifacts:
  - `outputs/`, `*_output.json`, `*_check.json`

## 2026-03-21 — Master Tour Implementation Pass
- Sprint 0 baseline completed with live `renikApp` validation:
  - `oob` => confirmed finding
  - `safe_no_evidence`, `whitelist_safe`, `error_safe` => 0 findings
- Sprint 1 detection upgrades:
  - URL-like parameters now include bounded `internal_ip` and `cloud_metadata` payload sets
  - capability evidence quality improved on `internal` and `cloud` scenarios
- Sprint 2 OOB/temporal improvements:
  - attempt registration moved to pre-request stage for better callback correlation
  - nearest-attempt mapping in OOB layer for deterministic temporal linkage
- Sprint 3 attempt/graph cleanup:
  - graph node/edge dedupe added in `ScanContext`
- Sprint 4 profile/predictive calibration:
  - retained profile-driven selection and validated no extra request explosion during smoke checks
- Sprint 5 exploit safety/fingerprint:
  - safe probe labeling and lightweight service fingerprint fields preserved
- Sprint 6 docs/schema sync:
  - updated `README.md` + `WORKFLOW.md`
  - added `docs/output-schema.md` for additive v2 output fields

## 2026-03-21 — Development Opportunities Implementation Pass
- Hardened OOB pipeline:
  - provider-aware dedup keys
  - Interactsh callback normalization into the same OOB event model
  - improved attempt linkage in temporal metadata
- Added shared injection-point contract:
  - `modules/injection_contract.py`
  - unsupported extraction types now emit explicit skip diagnostics
- Split flow orchestration from transport:
  - added `modules/flow_engine.py`
  - `RequestEngine.run_flow()` now delegates to `FlowEngine`
- Added versioned report builder:
  - `modules/report_builder.py`
  - output now includes `schema_version`
- Added developer UX and automation assets:
  - `scripts/cleanup_outputs.py`
  - `scripts/smoke_validation.py`
  - `.github/workflows/ci.yml`
- Expanded tests:
  - output contract
  - flow dependency tracking
  - injection contract behavior
  - Interactsh callback normalization

## 2026-04-01 — renikApp SSRF Lab Hardening
- Strengthened `renikApp/app.py` SSRF helpers:
  - added shared request value resolver for query/form/json sources
  - added `/ssrf/health` deterministic health endpoint
  - added `/ssrf/query/oob_async` delayed callback scenario for temporal smoke checks
  - disabled Flask reloader in direct `app.run()` path to reduce dev-server ambiguity during local smoke runs
- Added `renikApp/tests/test_ssrf_lab.py`:
  - health endpoint validation
  - OOB trigger scheduling coverage
  - internal/cloud indicator behavior
  - safe false-positive control behavior
- Updated `renikApp/README.md` with new SSRF lab endpoints and test command.

## Additional Feature Ideas
- Add provider-mode SSRF lab knobs (`local`, `oast`, `fallback`) to exercise SSRForcer OOB provider switching.
- Add a small `/ssrf/debug/routes` endpoint or dev-only route snapshot test for route registration regressions.

## 2026-04-01 — Best-in-Class Master Plan Implementation Pass
- Detection and OOB reliability:
  - replaced fixed OOB wait model with polling-based callback wait in `main.py` + `modules/oob_monitor.py`
  - improved attempt matching to prefer session-consistent and past attempts
  - added delayed callback waiting and DNS callback unit coverage
  - fixed `ResponseAnalyzer.header_fingerprint()` and added structured token diff scoring
  - upgraded `TargetProfiler` to use early attempt behavior, not only response body strings
- Sink coverage and discovery-execution contract:
  - enabled executable strategies for `path`, `link`, `js_endpoint`, `openapi_path`, `fragment`, and `header`
  - extractor now annotates discovered points with `discovery_state` and `execution_contract`
  - added synthetic header sink discovery for proxy/fetch/webhook-like routes
  - expanded JS discovery regex coverage
- State ownership and performance:
  - moved correlation lifecycle to target-local execution inside `test_url`
  - run-level summary is now built from aggregated immutable finding lists rather than shared correlator state
  - request execution now uses chunked batching instead of single unbounded `gather(*tasks)`
  - added request caps: `--max-requests-per-param`, `--max-adaptive-requests`
  - added report verbosity switch: `--report-mode full|compact`
- Explainability and operator UX:
  - added `modules/explainability.py`
  - findings now include verdict reason, dominant evidence, and safe next-step recommendations
- Validation:
  - SSRForcer unit tests: 19 passing
  - renikApp unit tests: 6 passing
  - smoke validation script runs with timeout and compact report mode

## 2026-04-01 — Isolated Smoke Matrix Hardening
- Root cause debug:
  - confirmed that stale external `renikApp` dev server caused false 404 smoke results
  - Flask test client and live `127.0.0.1:5000` behavior were intentionally separated during diagnosis
- Fixed smoke isolation:
  - `renikApp/app.py` now supports `RENIKAPP_PORT` and `RENIKAPP_DEBUG`
  - `scripts/smoke_validation.py` now launches its own isolated `renikApp` instance on port `5001`
  - script waits for `/ssrf/health` before starting scans and always terminates the child server
- Expanded smoke matrix with expectation checks:
  - positive: `oob`, `oob_async`, `internal`, `cloud`
  - negative: `whitelist_safe`, `error_safe`, `safe_no_evidence`
  - script now validates expected confirmed counts or capability presence directly from output JSON
- Advanced response-based smoke coverage added:
  - `whitelist_bypass_matrix`
  - `bypass_matrix`
  - `error_internal`
  - these cases use tuned request budgets/adaptive args inside smoke validation where needed

## 2026-04-01 — Smoke Summary Snapshot
- `scripts/smoke_validation.py` now writes `outputs/smoke_summary.json`
- summary includes per-case:
  - `elapsed_ms`
  - `total_findings`
  - `confirmed_ssrf`
  - `potential_ssrf`
  - flattened detected `capabilities`
  - linked `report_file`
- verified end-to-end by re-running smoke validation successfully after the change
- this gives a lightweight regression/benchmark artifact without reading every full JSON report

## 2026-04-01 — Next Roadmap Implementation
- Detection and OAST:
  - `modules/oob_monitor.py` now supports queued/local DNS event ingestion and non-placeholder DNS monitoring flow
  - `modules/response_analyzer.py` now compares against multi-sample baselines and reduces differential weight on dynamic targets
  - `modules/payload_generator.py` now adapts payload shape to sink hints such as `hostname_only`, `resource_path`, and `body_url`
- Discovery and execution coverage:
  - `modules/parameter_extractor.py` now discovers GraphQL, XML, multipart, cookie, and richer header candidates
  - `modules/request_engine.py` now supports `graphql`, `xml`, `multipart`, and `cookie` executor types plus named sessions
  - `modules/injection_contract.py` expanded to cover these executor types explicitly
- Flow and auth/session:
  - `modules/flow_engine.py` now supports `when` conditions, assertions, retries, `set_vars`, and named session routing
- Exploit depth:
  - `modules/exploit_engine.py` now sends provider-aware metadata headers and fingerprints additional internal services such as Consul and Jenkins
- Operability and packaging:
  - `main.py` now exposes task-oriented commands: `doctor`, `report-summary`, and `smoke`
  - `main.py` summary/report output now includes request/attempt/payload counts and OOB wait metrics
  - `modules/report_builder.py` now includes `meta` in the report envelope
  - `scripts/smoke_validation.py` summary now includes benchmark-style counts and budget utilization
  - added `pyproject.toml` for installable packaging and `ssrforcer` console entrypoint
  - `.github/workflows/ci.yml` now runs compile/package sanity and deterministic suite across Python 3.10/3.11/3.12
- Validation:
  - unit tests: 24 passing
  - deterministic suite: passing
  - smoke validation: full matrix passing

## 2026-04-14 — Operasyon ve lab genişletmesi
- `scripts/compare_smoke_summaries.py`: `--brief` tek satır özet; `--json` çıktısına `brief` alanı.
- `scripts/validate_cli_docs.py`: `main.py --help` ile `README.md` bayrak eşlemesi; CI’da çalışır.
- `scripts/redact_report.py`: JSON rapordaki URL benzeri dizgilerde host maskeleme; `tests/test_redact_report.py`.
- `renikApp`: `/ssrf/query/header_internal` header tabanlı iç ağ kanıtı lab’ı; ana SSRF sayfası ve `/ssrf/health` senaryo listesi güncellendi.
- `modules/parameter_extractor.py`: header adayı için path tetikleyiciye `header` eklendi.
- `scripts/smoke_validation.py`: `header_internal` pozitif smoke vakası.
- `.github/workflows/smoke-e2e.yml`: tam smoke (`workflow_dispatch` + haftalık cron, 45 dk timeout).
- `README.md`, `renikApp/README.md`: dokümantasyon.

## 2026-04-14 — request_id izlenebilirliği + CI smoke compare adımı
- `modules/request_engine.py`: HTTP yanıt sözlüğüne üst seviye `request_id` ve `attempt_id` eklendi (payload_info ile aynı).
- `modules/response_analyzer.py`: `analyze_response` çıktısına ve tüm `signals[]` öğelerine trace id yayılımı (`_apply_trace_ids`).
- `modules/result_correlator.py`: bulgu `evidence` altında `request_ids` listesi (attempt_ids ile birlikte).
- `tests/test_signal_correlation.py`: analiz + bulgu üzerinde request/attempt id birim testi.
- `tests/fixtures/smoke_summary_min.json` + `.github/workflows/ci.yml`: `compare_smoke_summaries.py --strict` hızlı doğrulama adımı.
- `docs/output-schema.md` ve `README.md`: şema notları güncellendi.

## 2026-04-14 — Smoke summary karşılaştırma aracı
- `scripts/compare_smoke_summaries.py` eklendi: iki `smoke_summary.json` dosyasını vaka bazında karşılaştırır; süre, bulgu sayıları, capability eklemeleri/çıkarmaları için delta üretir.
- `--json` ile makine okunur tek çıktı; `--strict` ile smoke matrisi beklentileriyle uyumlu regresyon sezgileri (negatif vakalarda bulgu artışı, `oob`/`oob_async` için confirmed düşüşü, capability kaybı vb.) — ihlalde çıkış kodu `2`.
- `README.md` Smoke Validation bölümüne kullanım örnekleri eklendi.
- `tests/test_smoke_compare.py` ile script entegrasyon testleri eklendi.

## Additional Feature Ideas
- Add dedicated local DNS callback harness to close the remaining DNS-first realism gap without external infrastructure.
- CI’da kayıtlı bir `smoke_summary` baseline ile `compare_smoke_summaries.py --strict` adımı (isteğe bağlı, süre bütçesi ile).

## 2026-04-16 — OOB Kapalı Mod (İstekleri Kapat)
- `main.py`: `--disable-oob` eklendi; OOB monitor başlatma, callback bekleme ve OOB korelasyonu kapatıldı.
- `modules/payload_generator.py`: `enable_oob_payloads` bayrağı ile `external_callback` ve `filter_bypass` payload üretimi kapatıldı.
- `tests`: `tests/test_oob_off_payload_generation.py` ile OOB-off payload üretimi doğrulandı.

## 2026-05-07 — Stabilite + strict gate + response-only kalibrasyon
- `conftest.py` eklendi: test import bootstrap (repo root + `renikApp` path) ve test ortaminda gecici klasor ayarlari.
- `renikApp/app.py`: DB yolu `RENIKAPP_DB_PATH`/dosya-bazli hale getirildi; readonly yazma hatasinda temp DB fallback eklendi.
- `modules/result_correlator.py`: response-only bulgular icin konservatif guc e�i�i eklendi (`_is_response_evidence_strong_enough`), zayif sinyal kombinasyonlari findinge donusmuyor.
- `main.py`: `--suite` sonucu `failed_cases > 0` oldugunda process `exit 2` donuyor (strict gate davranisi).
- `.github/workflows/ci.yml`: test adimi `pytest -q` oldu, CI dependency adimina `pytest` eklendi.
- `tests/test_smoke_compare.py`: `TemporaryDirectory` yerine workspace-yerel deterministic temp dosya yazimi kullanildi (sandbox/ACL kaynakli permission hatalari giderildi).
- Dogrulama:
  - `pytest -q`: 39 passed.
  - `python main.py --suite --suite-output outputs/suite_report.json`: strict gate nedeniyle non-zero donuyor; raporda mevcut durum `passed_cases=3`, `failed_cases=3`.

## 2026-05-07 — Skor artisi: suite OOB dogrulama stabilizasyonu
- `main.py`: yeni `_apply_payload_budget` eklendi.
  - OOB acik modda `external_callback` payloadlari butce kesiminden once oncelikleniyor.
  - Bu sayede callback-korelasyonu icin kimlikli (`payload_id`) OOB payloadlari ilk dilime giriyor.
- `tests/test_contracts_and_flow.py`: `_apply_payload_budget` icin birim test eklendi (OOB payload onceligi dogrulandi).
- Dogrulama:
  - `pytest -q tests/test_contracts_and_flow.py tests/test_signal_correlation.py` -> 26 passed.
  - `python main.py --suite --suite-output outputs/suite_report.json` -> 6/6 passed.

## 2026-05-07 — Smoke E2E strict baseline gate
- .github/workflows/smoke-e2e.yml: smoke calistiktan sonra scripts/compare_smoke_summaries.py tests/fixtures/smoke_summary_baseline.json outputs/smoke_summary.json --strict --brief adimi eklendi.
- 	ests/fixtures/smoke_summary_baseline.json: 11 hedef vaka icin baseline smoke ozeti eklendi; strict regresyon kontrolu icin referans dosyasi olarak kullaniliyor.
- Dogrulama: python scripts/compare_smoke_summaries.py tests/fixtures/smoke_summary_baseline.json outputs/smoke_summary.json --strict --brief -> 
egressions=0.

## 2026-09-29 — Deterministik SSRF verdict mekanizmasi (detection-first FP azaltma)
- Sorun: canli PortSwigger "Basic SSRF" lab'inda 5 bulgunun 4'u FP (X-Original-URL, X-Rewrite-URL, callback, feed_url) ve hepsi "high". Kok neden: `internal_ip_leakage` enjekte edilen host'u YANKI olarak yakaliyor; eski reflected-guard yalniz tam-string yankisini gordugu icin parcali yanki (`10.0.0.1`) kaciyordu.
- `modules/ssrf_verdict.py` (yeni): saf/deterministik `decide_verdict(signals, variant_count)`. Sinyalleri proof-of-fetch / corroborating / reflected diye siniflar, verdict (`confirmed`/`probable`/`generic`) + gerekce dondurur. Skor esigi tahminciligi (`score>=55`) yerine gecti.
- `modules/response_analyzer.py`: internal_ip / cloud_metadata sinyalleri artik parcali yankiyi yakalar; eslesen token enjekte payload icindeyse `reflected:true` + dusuk skor, `high`'a cikmaz.
- `modules/result_correlator.py`: verdict tek karar noktasi. Detection-first: hicbir aday atilmaz, dedup ile param basina tek kayit; yeni `generic_candidate` tipi (gorunur ama low). Her bulgu `verdict` + `verdict_reasons` tasir. Admission gate hafifledi (herhangi bir ayirt-edici sinyal kabul, verdict etiketler).
- `main.py`: summary'ye `generic_candidate` sayaci.
- `tests/test_ssrf_verdict.py` (yeni): birim + uctan uca (analyzer->correlator) regresyon. Parcali-yanki FP -> generic/low; gercek conn-error SSRF -> probable/high.
- Oncelik notu: bu is DETECTION icin. Exploitation zinciri (localhost/admin otomasyonu) ayri ve sonraya birakildi.
- Dogrulama:
  - `pytest -q` -> 46 passed.
  - Deterministik e2e: FP header -> generic_candidate/low; stockApi -> potential_ssrf/high (verdict=probable, proof_of_fetch=[connection_error,internal_ip], reproduced 3 variants).
  - Canli lab: mekanizma dogrulandi; tam uctan uca cozum deep-crawl form-extraction kararsizligindan (muhtemel rate-limit) dolayi son runlarda tekrar uretilemedi.

## 2026-12-14 — Yayin hazirligi (GitHub public oncesi)
- Eklendi: MIT LICENSE, SECURITY.md, CONTRIBUTING.md, README rozet + yetkili-kullanim notu; AGENTS.md takipten cikarildi (.gitignore).
- Duzeltildi: conftest.py sabit yerel yol (CI/baska makinede kirilirdi); README 9 OOB/adaptive bayragini anmiyordu (validate_cli_docs CI adimi kirilirdi); ci.yml gitignore'daki renikApp'i derliyordu; smoke-e2e.yml lab'i checkout etmiyordu.
- Dogrulama: temiz klonda (renikApp yok) CI adimlari 1-6 rc=0, 40 passed; smoke_validation + strict baseline compare regressions=0 (yalniz yerel loopback lab).
- Acik: GitHub Actions gercek kosusu (Linux, py3.10-3.12) push sonrasi; yerel test Python 3.14/Windows. Guvenlik bayraklari (--safe-mode, --dry-run, scope allow-list) roadmap'te.
