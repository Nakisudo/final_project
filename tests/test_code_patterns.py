from pathlib import Path

from app.scanners.code_patterns import CodePatternScanner


def test_flags_eval(tmp_path: Path):
    (tmp_path / "bad.py").write_text("eval(input())\n")
    ids = {f.rule_id for f in CodePatternScanner(tmp_path).scan()}
    assert "PY-EVAL" in ids