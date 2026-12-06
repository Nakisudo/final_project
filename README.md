# SecAuto — Python Security Automation Toolkit

[![SecAuto Pipeline](https://github.com/Nakisudo/final_project/actions/workflows/secauto.yml/badge.svg)](https://github.com/Nakisudo/final_project/actions/workflows/secauto.yml)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)


**SecAuto** is a Python command-line toolkit that automates security scanning across a codebase. It orchestrates multiple scanners — secret detection, AST-based insecure-code analysis, and dependency vulnerability scanning — normalizes their output into a single prioritized report, and enforces **policy-as-code** gates so insecure code fails the build before it reaches production.

This project was built for the *DevOps Foundations: DevSecOps* final project and demonstrates the core DevSecOps principle: **security must be automated, continuous, and embedded in CI/CD — not a manual gate at the end.**

---

## Objectives

1. **Automate security checks** so they run on every commit and pull request, not just before release.
2. **Normalize heterogeneous tool output** into a single `Finding` model with consistent severity.
3. **Enforce security policy as code** — the build fails when findings exceed a configurable severity threshold.
4. **Produce actionable, human- and machine-readable reports** (JSON, Markdown, HTML).
5. **Stay fully open source** — no paid services, no cloud account required.

---

## Features

| Scanner | What it detects | Engine |
|---|---|---|
| **Secrets** | AWS keys, GitHub PATs, Slack tokens, generic API keys/secrets, private keys | Pure Python (regex, high-signal patterns) |
| **Code Patterns** | `eval`, `exec`, `pickle.loads`, `yaml.load`, `os.system`, `subprocess(shell=True)` | Pure Python (`ast` module) |
| **Dependencies** | Known CVEs in pinned packages | Wraps `pip-audit` |

**Core capabilities:**

- Unified `Finding` model with ordered severities (`INFO` → `CRITICAL`)
- **Policy-as-code** YAML gate (`fail_on` threshold + rule allowlist)
- **Inline suppression** via `# secauto:ignore` comments
- **Three report formats**: `report.json`, `report.md`, `report.html`
- **Exit codes** suitable for CI: `0` = clean, `1` = policy violation, `2` = error
- **Extensible scanner interface** — add a new scanner by subclassing `Scanner`
- **GitHub Actions** workflow that uploads reports as artifacts on every run
- **Unit tests** with `pytest` for scanners and policy logic

---

## Dependencies and Prerequisites

### System prerequisites
- **Python 3.11 or newer** (tested on 3.11–3.14)
- **pip** (bundled with Python)
- **Git** (to clone the repository)
- A terminal: PowerShell on Windows, or bash/zsh on macOS/Linux
- No cloud account, API keys, or paid services are required

### Runtime dependencies (`requirements.txt`)
| Package | Version | Purpose |
|---|---|---|
| `pip-audit` | 2.7.3 | Scans `requirements.txt` for known CVEs in dependencies |
| `PyYAML` | 6.0.1 | Parses the policy-as-code YAML file (`policies/default.yaml`) |
| `Jinja2` | 3.1.4 | Renders the HTML security report |

### Development dependencies (`requirements-dev.txt`)
| Package | Purpose |
|---|---|
| `pytest` | Runs the unit test suite |
| `ruff` | Fast linter / style checker |
| `black` | Code formatter |

### Platform notes
- On **Windows with Python 3.14**, `PyYAML` may attempt to compile from source.
  Install it with `pip install pyyaml --only-binary :all:` to force a prebuilt wheel.
- The dependency scanner invokes `pip-audit` through the same Python interpreter
  (`sys.executable -m pip_audit`), so it works on Windows without needing
  `.venv\Scripts` on `PATH`.

---

## Installation

```bash
# 1. Clone the repository
git clone https://github.com/Nakisudo/final_project.git
cd final_project

# 2. Create and activate a virtual environment
python -m venv .venv
source .venv/bin/activate          # macOS/Linux
# .venv\Scripts\activate           # Windows

# 3. Install runtime + dev dependencies
pip install -r requirements.txt -r requirements-dev.txt