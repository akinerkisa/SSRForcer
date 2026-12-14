# Security Policy

SSRForcer is an active security testing tool. Only run it against systems you
own or have explicit written permission to test.

## Reporting a vulnerability in SSRForcer

Please do not open a public issue for a vulnerability that could expose users
of SSRForcer. Use GitHub's private vulnerability reporting for this repository,
or contact the maintainer privately with:

- affected version and commit
- reproducible steps or a minimal proof of concept
- impact and suggested mitigation

## Safe operation

Use `--no-exploit` for detection only. `--max-requests-per-param` limits the
requests sent per parameter. Scope allow-lists and a dry-run mode are on the
roadmap; until then, confirm the target is in scope before every scan and run
against local labs when possible.

## Scope enforcement

Requests, including redirects, are restricted to the target URL's host and port
(default ports allow http/https) plus any `--allow-host` entries (`host` or `host:port`). Out-of-scope URLs found in target content (form
actions, links, JS/OpenAPI endpoints) are skipped. The initial page fetch
follows redirects only within scope. `--dry-run` and `--safe-mode` are on the
roadmap.

The Interactsh client is resolved only from `--interactsh-path` or `PATH`.
