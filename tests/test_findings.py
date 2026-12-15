import pytest

from code_police.findings import (
    Finding,
    count_by_severity,
    deduplicate,
    normalize_severity,
    severity_from_cvss,
    sort_findings,
)


def _f(**kw):
    base = dict(tool="t", rule="r", kind="code", severity="medium", title="x")
    base.update(kw)
    return Finding(**base)


@pytest.mark.parametrize(
    "score,expected",
    [("9.8", "critical"), (7.0, "high"), ("5.3", "medium"), ("0.1", "low"), ("0", "info"), ("", "medium"),
     (None, "medium")],
)
def test_severity_from_cvss(score, expected):
    assert severity_from_cvss(score) == expected


def test_normalize_severity():
    assert normalize_severity("ERROR") == "high"
    assert normalize_severity("WARNING") == "medium"
    assert normalize_severity("CRITICAL") == "critical"
    assert normalize_severity("weird") == "medium"
    assert normalize_severity(None, default="high") == "high"


def test_invalid_values_rejected():
    with pytest.raises(ValueError):
        _f(severity="urgent")
    with pytest.raises(ValueError):
        _f(kind="other")


def test_id_is_stable_and_distinct():
    a = _f(file="a.py", line=1)
    assert a.id == _f(file="a.py", line=1).id
    assert a.id != _f(file="a.py", line=2).id
    assert len(a.id) == 10


def test_deduplicate_merges_same_secret_from_two_tools():
    findings = [
        _f(tool="gitleaks", kind="secret", severity="high", file="app.py", line=3),
        _f(tool="trivy", kind="secret", severity="critical", file="app.py", line=3),
        _f(tool="trivy", kind="secret", severity="high", file="app.py", line=9),
        _f(tool="semgrep", kind="code", file="app.py", line=3),
    ]
    result = deduplicate(findings)
    assert len(result) == 3
    merged = result[0]
    assert merged.tool == "gitleaks"
    assert merged.also_reported_by == ["trivy"]
    assert merged.severity == "critical"


def test_sort_and_count():
    findings = [_f(severity="low"), _f(severity="critical"), _f(severity="medium")]
    assert [f.severity for f in sort_findings(findings)] == ["critical", "medium", "low"]
    assert count_by_severity(findings) == {"critical": 1, "high": 0, "medium": 1, "low": 1, "info": 0}


def test_to_dict_drops_empty_fields():
    d = _f(file="a.py").to_dict()
    assert "line" not in d and "cwe" not in d and "detail" not in d
    assert d["file"] == "a.py"


def test_deduplicate_merges_same_rule_same_line():
    findings = [
        _f(tool="semgrep", rule="tainted-sql-string", file="app.py", line=22, cwe=["CWE-915"], fingerprint="a"),
        _f(tool="semgrep", rule="tainted-sql-string", file="app.py", line=22, cwe=["CWE-704"], severity="high",
           fingerprint="b"),
        _f(tool="semgrep", rule="tainted-sql-string", file="app.py", line=30, fingerprint="c"),
    ]
    result = deduplicate(findings)
    assert len(result) == 2
    assert result[0].cwe == ["CWE-915", "CWE-704"] and result[0].severity == "high"
