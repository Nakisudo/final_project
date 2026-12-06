# SecAuto — Python Security Automation Toolkit

[![SecAuto Pipeline](https://github.com/<your-username>/secauto/actions/workflows/secauto.yml/badge.svg)](https://github.com/<your-username>/secauto/actions/workflows/secauto.yml)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

**SecAuto** is a Python command-line toolkit that automates security scanning across a codebase. It orchestrates multiple scanners — secret detection, AST-based insecure-code analysis, and dependency vulnerability scanning — normalizes their output into a single prioritized report, and enforces **policy-as-code** gates so insecure code fails the build before it reaches production.

This project was built for the *DevOps Foundations: DevSecOps* final project and demonstrates the core DevSecOps principle: **security must be automated, continuous, and embedded in CI/CD — not a manual gate at the end.**

---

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

-  Unified `Finding` model with ordered severities (`INFO` → `CRITICAL`)
- **Policy-as-code** YAML gate (`fail_on` threshold + rule allowlist)
- **Inline suppression** via `# secauto:ignore` comments
- **Three report formats**: `report.json`, `report.md`, `report.html`
- **Exit codes** suitable for CI: `0` = clean, `1` = policy violation, `2` = error
-**Extensible scanner interface** — add a new scanner by subclassing `Scanner`
- **GitHub Actions** workflow that uploads reports as artifacts on every run
-**Unit tests** with `pytest` for scanners and policy logic

---

