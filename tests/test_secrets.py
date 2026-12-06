from pathlib import Path

from app.scanners.secrets import SecretsScanner


def test_detects_aws_key(tmp_path: Path):
    (tmp_path / "leak.py").write_text('KEY = "AKIAABCDEFGHIJKLMNOP"\n')
    findings = SecretsScanner(tmp_path).scan()
    assert any(f.rule_id == "SEC-AWS-KEY" for f in findings)


def test_ignores_suppressed_line(tmp_path: Path):
    (tmp_path / "ok.py").write_text('KEY = "AKIAABCDEFGHIJKLMNOP"  # secauto:ignore\n')
    assert SecretsScanner(tmp_path).scan() == []