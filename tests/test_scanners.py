import copy
from pathlib import Path

from oscompat import symlink
from samples import GITLEAKS, OSV, SEMGREP, TRIVY

from code_police.scanners import SCANNERS
from code_police.scanners import version_key as _version_key

PROJECT = Path("/proyecto")
BY_COMMAND = {s.command: s for s in SCANNERS}


def test_gitleaks_parser():
    [f] = BY_COMMAND["gitleaks"].parse(GITLEAKS, PROJECT)
    assert (f.kind, f.severity, f.file, f.line) == ("secret", "high", "config/settings.py", 3)
    assert f.rule == "stripe-access-token"
    assert "a1b2c3d4" in f.detail
    assert f.cwe == ["CWE-798"]


def test_gitleaks_args_add_no_git_outside_repos(tmp_path):
    args = BY_COMMAND["gitleaks"].build_args(tmp_path, tmp_path / "out.json", "8.21.0")
    assert "--no-git" in args and "--redact" in args
    (tmp_path / ".git").mkdir()
    assert "--no-git" not in BY_COMMAND["gitleaks"].build_args(tmp_path, tmp_path / "out.json", "8.21.0")


def test_semgrep_parser():
    sql, secret, debug = BY_COMMAND["semgrep"].parse(SEMGREP, PROJECT)
    assert (sql.kind, sql.severity, sql.file, sql.line) == ("code", "high", "app/views.py", 42)
    assert sql.rule == "sql-injection-using-raw"
    assert sql.title == "User input flows into a raw SQL query."
    assert sql.cwe == ["CWE-89"]
    assert sql.owasp == ["A05:2025 - Injection"]  # only 2025 tags are kept
    assert (secret.kind, secret.severity, secret.file) == ("secret", "medium", "config/settings.py")
    assert debug.owasp == []  # a plain string with a 2017 tag, not a list


def test_semgrep_rules_with_same_short_name_get_different_ids():
    data = {"results": [
        {"check_id": "python.django.security.injection.tainted-sql-string.tainted-sql-string",
         "path": "app.py", "start": {"line": 22}, "extra": {"message": "a", "severity": "ERROR"}},
        {"check_id": "python.flask.security.injection.tainted-sql-string.tainted-sql-string",
         "path": "app.py", "start": {"line": 22}, "extra": {"message": "b", "severity": "ERROR"}},
    ]}
    a, b = BY_COMMAND["semgrep"].parse(data, PROJECT)
    assert a.rule == b.rule == "tainted-sql-string"
    assert a.id != b.id
    assert "fingerprint" not in a.to_dict()


def test_semgrep_args_disable_metrics_and_skip_output_dir(tmp_path):
    args = BY_COMMAND["semgrep"].build_args(tmp_path, tmp_path / "o.json", None)
    assert args[args.index("--metrics") + 1] == "off"
    assert "code-police-out" in args


def test_trivy_parser_skips_passing_checks():
    findings = BY_COMMAND["trivy"].parse(TRIVY, PROJECT)
    assert len(findings) == 2
    misconfig, secret = findings
    assert (misconfig.kind, misconfig.severity, misconfig.rule, misconfig.line) == ("config", "high", "AVD-DS-0002", 1)
    assert (secret.kind, secret.severity, secret.file, secret.line) == ("secret", "critical", "config/settings.py", 3)
    # The secret's matched text is never copied into a finding.
    assert "STRIPE_KEY" not in str(secret.to_dict())


def test_osv_parser():
    [f] = BY_COMMAND["osv-scanner"].parse(OSV, PROJECT)
    assert (f.kind, f.severity, f.file) == ("dependency", "critical", "requirements.txt")
    assert f.rule == "PyPI/django"
    assert "django@3.2.0" in f.title
    assert "1 vulnerabilidad conocida (1 critical)" in f.detail
    assert "CVE-2023-12345" in f.detail and "Actualizar a 3.2.20 o superior" in f.detail  # GIT commit ignored
    assert f.cwe == ["CWE-89"]


def test_osv_groups_many_vulnerabilities_of_one_package():
    pkg = copy.deepcopy(OSV["results"][0]["packages"][0])
    second = copy.deepcopy(pkg["vulnerabilities"][0])
    second.update(id="GHSA-aaaa", aliases=["CVE-2024-1"], summary="XSS in admin")
    second["affected"][0]["ranges"][0]["events"] = [{"introduced": "0"}, {"fixed": "4.2.10"}]
    pkg["vulnerabilities"].append(second)
    pkg["groups"].append({"ids": ["GHSA-aaaa"], "aliases": ["CVE-2024-1"], "max_severity": "5.0"})
    data = {"results": [{"source": {"path": "requirements.txt"}, "packages": [pkg]}]}

    [f] = BY_COMMAND["osv-scanner"].parse(data, PROJECT)

    assert f.severity == "critical"
    assert "2 vulnerabilidades conocidas (1 critical, 1 medium)" in f.detail
    assert "Más grave: CVE-2023-12345" in f.detail
    assert "Actualizar a 4.2.10 o superior" in f.detail  # 4.2.10 > 3.2.20, compared numerically
    assert "Otras: CVE-2024-1." in f.detail


def test_version_key_compares_numbers():
    assert max(["3.2.9", "3.2.20", "3.10.0"], key=_version_key) == "3.10.0"


def test_osv_args_by_version(tmp_path):
    out = tmp_path / "o.json"
    assert BY_COMMAND["osv-scanner"].build_args(tmp_path, out, "2.0.1")[:3] == ["scan", "source", "--offline"]
    assert BY_COMMAND["osv-scanner"].build_args(tmp_path, out, None)[:3] == ["scan", "source", "--offline"]
    assert BY_COMMAND["osv-scanner"].build_args(tmp_path, out, "1.9.2")[:2] == ["--experimental-offline", "--format"]


def test_scanners_never_need_the_network():
    import pytest

    from code_police import offline

    out = PROJECT / "o.json"
    semgrep = BY_COMMAND["semgrep"].build_args(PROJECT, out, "1.90.0")
    assert "p/default" not in semgrep and str(offline.semgrep_rules()) in semgrep
    assert {"--metrics", "--disable-version-check"} <= set(semgrep)
    trivy = BY_COMMAND["trivy"].build_args(PROJECT, out, "0.56.0")
    assert {"--skip-db-update", "--skip-check-update", "--offline-scan"} <= set(trivy)
    assert trivy[trivy.index("--config") + 1] == ""  # never the reviewed repo's trivy.yaml
    offline.semgrep_rules().unlink()
    with pytest.raises(offline.OfflineDataMissing):
        BY_COMMAND["semgrep"].build_args(PROJECT, out, "1.90.0")


def test_parsers_tolerate_empty_reports():
    for scanner in SCANNERS:
        assert scanner.parse(None, PROJECT) == []
    assert BY_COMMAND["trivy"].parse({"Results": None}, PROJECT) == []


def test_absolute_paths_made_relative(tmp_path):
    data = [dict(GITLEAKS[0], File=str(tmp_path / "src" / "a.py"))]
    [f] = BY_COMMAND["gitleaks"].parse(data, tmp_path)
    assert f.file == "src/a.py"


def test_osv_marks_transitive_dependencies(tmp_path):
    (tmp_path / "requirements.txt").write_text("Django==3.2.0\n")
    data = copy.deepcopy(OSV)
    certifi = copy.deepcopy(data["results"][0]["packages"][0])
    certifi["package"]["name"] = "certifi"
    data["results"][0]["packages"].append(certifi)

    django, cert = BY_COMMAND["osv-scanner"].parse(data, tmp_path)

    assert django.title.startswith("Dependencia vulnerable: django")
    assert cert.title.startswith("Dependencia transitiva vulnerable: certifi")
    assert cert.detail.startswith("Dependencia transitiva")


def test_healthcheck_is_not_a_security_issue():
    data = {"Results": [{"Target": "Dockerfile", "Misconfigurations": [
        {"ID": "DS-0026", "Title": "No HEALTHCHECK defined", "Severity": "LOW", "Status": "FAIL"}]}]}
    [f] = BY_COMMAND["trivy"].parse(data, PROJECT)
    assert f.severity == "info"


def test_semgrep_ids_from_the_local_rules_file_look_like_the_registry_ones():
    from code_police import offline
    from code_police.scanners import _registry_id

    prefix = ".".join(offline.semgrep_rules().parent.parts[1:])
    assert _registry_id(f"{prefix}.python.django.security.x.x") == "python.django.security.x.x"
    assert _registry_id("python.flask.security.y") == "python.flask.security.y"


def test_trivy_skips_nested_dependency_and_output_folders(tmp_path):
    args = BY_COMMAND["trivy"].build_args(tmp_path, tmp_path / "o.json", None)
    skipped = [args[i + 1] for i, a in enumerate(args) if a == "--skip-dirs"]
    # A bare name skips only the top-level folder: app/node_modules or a nested code-police-out would be scanned.
    assert "**/node_modules" in skipped and "**/code-police-out" in skipped
    assert "node_modules" not in skipped


def test_manifest_behind_a_symlink_is_not_read(tmp_path):
    from code_police.scanners import _manifest_names

    (tmp_path / "real.txt").write_bytes(b"Flask==2.0\n")
    symlink(tmp_path / "requirements.txt", tmp_path / "real.txt")
    assert _manifest_names(tmp_path, "requirements.txt") is None
    assert _manifest_names(tmp_path, "real.txt") == "flask==2-0\n"
