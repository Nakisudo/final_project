from app.models import Finding, Severity
from app.policy import Policy


def test_high_fails_when_threshold_high():
    p = Policy(fail_on=Severity.HIGH, allowlist=set())
    f = Finding(scanner="x", rule_id="R1", severity=Severity.HIGH, title="t")
    assert p.evaluate([f]) == [f]


def test_allowlist_suppresses():
    p = Policy(fail_on=Severity.HIGH, allowlist={"R1"})
    f = Finding(scanner="x", rule_id="R1", severity=Severity.CRITICAL, title="t")
    assert p.evaluate([f]) == []