# SSRForcer

[![CI](https://github.com/akinerkisa/SSRForcer/actions/workflows/ci.yml/badge.svg)](https://github.com/akinerkisa/SSRForcer/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue.svg)](pyproject.toml)

> Only use SSRForcer against systems you own or are explicitly authorized to test.
> Active scans send crafted requests to the target. See [SECURITY.md](SECURITY.md).

## Overview
SSRForcer is a specialized security auditing tool designed to identify and exploit Server-Side Request Forgery (SSRF) vulnerabilities in web applications. The project provides a powerful framework for security researchers and penetration testers to automate the process of discovering internal infrastructure, bypassing network filters, and exfiltrating data from cloud metadata services. With a focus on flexibility and performance, SSRForcer allows for complex multi-stage attacks and comprehensive reporting.

## Key Features
- **Dynamic Payload Generation:** Automatically generates a wide variety of SSRF payloads, including URL encoding, DNS rebinding, and IP obfuscation.
- **Internal Network Mapping:** Scans for internal services, open ports, and hidden APIs through the vulnerable endpoint.
- **Cloud Provider Integration:** Pre-configured modules for targeting AWS, Azure, Google Cloud, and DigitalOcean metadata services.
- **Workflow Automation:** Support for complex attack sequences through `WORKFLOW.md` and `flow_examples/`.
- **JSON Output:** Results are written as JSON (`-o/--output`, `--report-mode`); there is no database layer.
- **Extensible Module System:** Easily add new exploitation techniques or detection patterns via the `modules/` directory.

## Technical Architecture
The tool is built using a modular Python architecture:
- **Main Controller:** `main.py` serves as the primary entry point, orchestrating the scan flow and report output.
- **Exploitation Modules:** Located in `modules/`, these scripts handle specific SSRF techniques and service-specific probes.
- **Utility Layer:** `utils/` contains helper functions for networking, encoding, and data parsing.
- **Test Framework:** A comprehensive test suite under `tests/` ensures the reliability of detection logic.
- **Output Management:** Scan results and reports are stored in `output/` and `outputs/` for further analysis.

## Installation and Setup
To get started with SSRForcer:
1. Ensure Python 3.10+ is installed.
2. Clone the repository and navigate to the project root.
3. Install dependencies: `pip install -r requirements.txt`.
4. (Optional) Configure targets in `test_targets.txt` or use `example_urls.txt` for testing.
5. Run the tool: `python main.py --url http://target.com/api?url=`.

## Usage Examples
- **Basic Scan:** `python main.py --url "http://target.com/api?url=FUZZ"`
- **URL List + Deep Analysis:** `python main.py --list urls.txt --deep-crawl -o result.json`
- **Detection Only (no exploitation):** `python main.py --url "..." --no-exploit`
- **Blind SSRF via Interactsh:** `python main.py --url "..." --use-interactsh`
- **Multi-step Flow:** `python main.py --flow-config flow_examples/<file>.json`
- **Local Test Suite:** `python main.py --suite --suite-output suite.json`
- **Subcommands:** `python main.py doctor | report-summary <file> | smoke`

### Scope
By default requests (including redirects) only go to the target URL's host and port (a default-port target also allows its http/https counterpart). Form actions, links, or endpoints found in target content that point elsewhere are skipped with a warning. Add destinations explicitly with `--allow-host HOST` (any port) or `--allow-host HOST:PORT` (repeatable).

### Out-of-band (OOB) and adaptive options
- `--oob-domain`, `--oob-port`: callback domain and local HTTP callback port (default 8080).
- `--use-interactsh`, `--interactsh-path`, `--interactsh-server`: Interactsh client binary and custom server.
- `--disable-oob`: turn off OOB monitoring and OOB-focused payloads.
- `--adaptive-profile {stealth,balanced,aggressive}`, `--max-adaptive-requests`: adaptive mutation profile and per-parameter payload cap.
- `--suite-harness-port`, `--suite-oob-port`: ports used by the local suite.

Run `python main.py -h` for the full flag list (`--adaptive`, `--exploit-depth`, `--protocols`, `--max-requests-per-param`, ...).

## Development Roadmap
Future enhancements for SSRForcer include:
- **Advanced DNS Rebinding:** Improved automation for time-sensitive DNS rebinding attacks.
- **More Safety Controls:** `--safe-mode`, `--dry-run`, and URL-prefix scope rules.
- **Interactive CLI:** A more user-friendly interactive shell for manual exploitation.
- **Report Export:** Support for PDF and HTML report generation with visual attack maps.

## Disclaimer
This tool is for educational purposes and authorized security testing only. Using SSRForcer against targets without explicit permission is illegal and unethical. The developers are not responsible for any misuse or damage caused by this software.

## Project Structure
- `modules/`: Exploitation and detection logic.
- `utils/`: Network and encoding utilities.
- `tests/`: Automated test suite.
- `output/`: Scan results and findings.
- `flow_examples/`: Sample attack workflows.
- `main.py`: Main application logic.
- `devlog.md`: Detailed development history.
