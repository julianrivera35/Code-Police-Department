import json
import shutil
import subprocess
from pathlib import Path

import pytest
from oscompat import fake_tool, symlink
from samples import GITLEAKS, OSV, SEMGREP, TRIVY

from code_police import cli
from code_police.paths import iter_files, other_worktrees
from code_police.scan import run_scan

GIT = shutil.which("git")  # found before the tests narrow PATH to the fake scanners

# A fake scanner: writes a canned report to the path given after
# --output / --report-path, records its arguments, and exits with a set code.
FAKE = """import json, pathlib, sys
args = sys.argv[1:]
if args and args[0] in ("--version", "version", "-version"):
    print("{name} version {version}")
    sys.exit(0)
pathlib.Path({log!r}).write_text(json.dumps(args))
for flag in ("--output", "--report-path"):
    if flag in args:
        pathlib.Path(args[args.index(flag) + 1]).write_text({report!r})
sys.exit({code})
"""


def make_tool(bin_dir, name, report, *, code=0, version="2.0.0"):
    log = bin_dir / f"{name}.args.json"
    path = bin_dir / name
    fake_tool(path, FAKE.format(name=name, version=version, log=str(log), report=json.dumps(report), code=code))
    return log


@pytest.fixture
def env(tmp_path, monkeypatch):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    project = tmp_path / "proyecto"
    project.mkdir()
    monkeypatch.setenv("PATH", str(bin_dir))
    return bin_dir, project


def test_full_scan_merges_all_tools(env):
    bin_dir, project = env
    make_tool(bin_dir, "gitleaks", GITLEAKS, version="8.21.2")
    make_tool(bin_dir, "semgrep", SEMGREP, version="1.90.0")
    make_tool(bin_dir, "trivy", TRIVY, version="0.56.0")
    make_tool(bin_dir, "osv-scanner", OSV, code=1)

    result = run_scan(project)

    assert {n: r.status for n, r in result.tools.items()} == {
        "Gitleaks": "ok", "Semgrep": "ok", "Trivy": "ok", "OSV-Scanner": "ok",
    }
    assert result.tools["Gitleaks"].version == "8.21.2"
    # gitleaks + semgrep + trivy report the same secret line once each: merged into one.
    secrets = [f for f in result.findings if f.kind == "secret" and f.line == 3]
    assert len(secrets) == 1
    assert sorted(secrets[0].also_reported_by) == ["semgrep", "trivy"]
    assert secrets[0].severity == "critical"
    # Most severe first.
    assert result.findings[0].severity == "critical"

    out = project / "code-police-out"
    data = json.loads((out / "findings.json").read_text())
    assert data["mode"] == "fast"
    assert data["summary"]["critical"] == 2
    assert data["summary"]["tool_alerts"] == 7  # 1 gitleaks + 3 semgrep + 2 trivy + 1 osv
    assert data["summary"]["merged_by_code_police"] == 7 - len(result.findings)
    assert len(data["findings"]) == len(result.findings)
    assert sorted(p.name for p in (out / "raw").iterdir()) == [
        "gitleaks.json", "osv-scanner.json", "semgrep.json", "trivy.json",
    ]
    assert (out / ".gitignore").read_text().strip().endswith("*")


def test_missing_and_failing_tools_do_not_stop_the_scan(env):
    bin_dir, project = env
    make_tool(bin_dir, "semgrep", SEMGREP, code=2)  # semgrep error
    make_tool(bin_dir, "trivy", TRIVY)

    result = run_scan(project)

    assert result.tools["Gitleaks"].status == "missing"
    assert result.tools["OSV-Scanner"].status == "missing"
    assert result.tools["Semgrep"].status == "failed"
    assert "código 2" in result.tools["Semgrep"].error
    assert result.tools["Trivy"].status == "ok"
    assert {f.tool for f in result.findings} == {"trivy"}


def test_invalid_report_is_reported_as_failure(env):
    bin_dir, project = env
    make_tool(bin_dir, "trivy", "this is not json")
    result = run_scan(project, only={"trivy"})
    assert result.tools["Trivy"].status == "failed"
    assert result.tools["Gitleaks"].status == "skipped"


def test_raw_reports_from_previous_run_are_cleared(env):
    bin_dir, project = env
    stale = project / "code-police-out" / "raw" / "old.json"
    stale.parent.mkdir(parents=True)
    stale.write_text("{}")
    run_scan(project)
    assert not stale.exists()


def test_tools_run_inside_project_with_expected_args(env):
    bin_dir, project = env
    log = make_tool(bin_dir, "osv-scanner", OSV, code=128, version="1.9.0")
    run_scan(project, only={"osv-scanner"})
    args = json.loads(log.read_text())
    assert args[:3] == ["--experimental-offline", "--format", "json"]  # v1 syntax chosen from the version


def test_symlinked_output_dir_refused(env, tmp_path):
    _, project = env
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    symlink(project / "code-police-out", elsewhere)
    with pytest.raises(RuntimeError):
        run_scan(project)


def test_cli_scan_json_is_compact(env, capsys):
    bin_dir, project = env
    make_tool(bin_dir, "semgrep", SEMGREP)
    make_tool(bin_dir, "trivy", TRIVY)

    assert cli.main(["scan", str(project), "--json", "--limit", "1"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert len(data["findings"]) == 1
    assert data["not_shown"] == 3  # 5 findings, two of them the same secret
    assert data["tools"]["Gitleaks"] == {"status": "missing", "findings": 0}
    assert Path(data["findings_file"]).parts[-2:] == ("code-police-out", "findings.json")


def test_cli_scan_text_and_errors(env, capsys):
    _, project = env
    assert cli.main(["scan", str(project)]) == 0
    out = capsys.readouterr().out
    assert "0 hallazgos" in out and "code-police doctor" in out

    assert cli.main(["scan", str(project), "--tools", "nmap"]) == 2
    assert cli.main(["scan", str(project / "no-existe")]) == 2


DJANGO_TEMPLATE_RULE = {
    "results": [
        {"check_id": "python.django.security.django-no-csrf-token.django-no-csrf-token",
         "path": "templates/login.html", "start": {"line": 8},
         "extra": {"message": "Manually-created forms should specify a csrf_token.", "severity": "WARNING",
                   "metadata": {"category": "security"}}},
        {"check_id": "python.django.security.injection.tainted-sql-string.tainted-sql-string",
         "path": "app.py", "start": {"line": 3},
         "extra": {"message": "SQL string built from input.", "severity": "ERROR",
                   "metadata": {"category": "security"}}},
        {"check_id": "python.sqlalchemy.performance.batch-import.batch-import",
         "path": "seed.py", "start": {"line": 9},
         "extra": {"message": "Batch loading.", "severity": "WARNING", "metadata": {"category": "performance"}}},
    ]
}


def test_rules_of_another_framework_on_templates_and_non_security_rules_are_dropped(env):
    bin_dir, project = env
    (project / "requirements.txt").write_text("flask\n")
    make_tool(bin_dir, "semgrep", DJANGO_TEMPLATE_RULE)
    result = run_scan(project, only={"semgrep"})
    # Template rule from Django dropped (the app is Flask); code rule kept; performance rule dropped.
    assert [f.rule for f in result.findings] == ["tainted-sql-string"]
    assert result.tools["Semgrep"].discarded_not_applicable == 1


def test_django_template_rule_kept_in_a_django_project(env):
    bin_dir, project = env
    (project / "requirements.txt").write_text("django\n")
    make_tool(bin_dir, "semgrep", DJANGO_TEMPLATE_RULE)
    assert len(run_scan(project, only={"semgrep"}).findings) == 2


def test_same_vulnerable_package_in_two_manifests_is_one_finding(env):
    bin_dir, project = env
    report = json.loads(json.dumps(OSV))
    second = json.loads(json.dumps(OSV["results"][0]))
    second["source"]["path"] = "requirements-dev.txt"
    report["results"].append(second)
    make_tool(bin_dir, "osv-scanner", report, code=1)
    result = run_scan(project, only={"osv-scanner"})
    assert len(result.findings) == 1
    assert "También en: requirements-dev.txt" in result.findings[0].detail


def git(root, *args):
    subprocess.run([GIT, "-C", str(root), "-c", "user.email=t@t", "-c", "user.name=t", *args], check=True,
                   capture_output=True)


def test_other_worktrees_and_dependency_folders_are_not_the_project(env):
    bin_dir, project = env
    git(project, "init")
    (project / "pnpm-lock.yaml").write_text("x")
    git(project, "add", ".")
    git(project, "commit", "-m", "x")
    git(project, "worktree", "add", ".claude/worktrees/otra", "-b", "otra")  # where Claude Code puts them
    git(project, "worktree", "add", "ramas/arreglo", "-b", "arreglo")
    assert other_worktrees(project) == {".claude/worktrees/otra", "ramas/arreglo"}
    assert [p.relative_to(project).as_posix() for p in iter_files(project)] == ["pnpm-lock.yaml"]

    report = json.loads(json.dumps(OSV))
    for path in (".claude/worktrees/otra/pnpm-lock.yaml", "ramas/arreglo/pnpm-lock.yaml",
                 "web/node_modules/x/package-lock.json"):
        copy = json.loads(json.dumps(OSV["results"][0]))
        copy["source"]["path"] = path
        report["results"].append(copy)
    make_tool(bin_dir, "osv-scanner", report, code=1)
    result = run_scan(project, only={"osv-scanner"})
    assert result.tools["OSV-Scanner"].discarded_elsewhere == 3
    assert len(result.findings) == 1 and "También en" not in result.findings[0].detail


def test_cli_scan_compare(env, capsys, tmp_path):
    bin_dir, project = env
    make_tool(bin_dir, "semgrep", SEMGREP)
    make_tool(bin_dir, "trivy", TRIVY)
    cli.main(["scan", str(project), "--json"])
    capsys.readouterr()
    previous = tmp_path / "antes.json"
    previous.write_text((project / "code-police-out" / "findings.json").read_text())

    make_tool(bin_dir, "trivy", {"Results": []})  # the Dockerfile and the secret were fixed
    assert cli.main(["scan", str(project), "--json", "--compare", str(previous)]) == 0
    comparison = json.loads(capsys.readouterr().out)["compare"]
    assert comparison["new"] == []
    assert comparison["closed"] == ["trivy:AVD-DS-0002 Dockerfile"]
    assert comparison["persistent"] == 3


def test_dependency_already_fixed_in_the_project_venv_is_info(env):
    bin_dir, project = env
    site = project / ".venv" / "lib" / "python3.13" / "site-packages"
    (site / "Django-3.2.25.dist-info").mkdir(parents=True)
    make_tool(bin_dir, "osv-scanner", OSV, code=1)

    (project / "requirements.txt").write_text("flask==3.1\n")  # django arrives transitively
    [finding] = run_scan(project, only={"osv-scanner"}).findings
    assert finding.severity == "info" and finding.installed_version == "3.2.25"
    assert "ya está corregida" in finding.detail

    (project / "requirements.txt").write_text("django==3.2.0\n")  # pinned: production installs 3.2.0 again
    [finding] = run_scan(project, only={"osv-scanner"}).findings
    assert finding.severity == "critical" and finding.installed_version == "3.2.25"


def test_each_scan_keeps_the_previous_one_and_compare_last(env, capsys, monkeypatch):
    from code_police import cli

    bin_dir, project = env
    make_tool(bin_dir, "osv-scanner", OSV, code=1)
    run_scan(project, only={"osv-scanner"})
    out = project / "code-police-out"
    first = (out / "findings.json").read_text()
    assert not (out / "findings-anterior.json").exists()

    make_tool(bin_dir, "osv-scanner", {"results": []}, code=0)  # the dependency was fixed
    assert cli.main(["scan", str(project), "--tools", "osv-scanner", "--compare-last", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert len(data["compare"]["closed"]) == 1 and data["compare"]["new"] == []
    assert (out / "findings-anterior.json").read_text() == first

    make_tool(bin_dir, "osv-scanner", "not json", code=0)  # the tool fails: its findings are not "closed"
    make_tool(bin_dir, "osv-scanner", OSV, code=1)
    cli.main(["scan", str(project), "--tools", "osv-scanner", "--json"])
    capsys.readouterr()
    make_tool(bin_dir, "osv-scanner", "not json", code=0)
    assert cli.main(["scan", str(project), "--tools", "osv-scanner", "--compare-last", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["compare"]["closed"] == [] and data["compare"]["not_compared"] == ["osv-scanner"]


def test_scanner_without_offline_data_says_how_to_get_it(env):
    from code_police import offline

    bin_dir, project = env
    make_tool(bin_dir, "semgrep", SEMGREP, version="1.90.0")
    offline.semgrep_rules().unlink()
    run = run_scan(project, only={"semgrep"}).tools["Semgrep"]
    assert run.status == "no_data" and "code-police update" in run.error


def test_pre_releases_are_older_than_the_release():
    from code_police.scanners import version_key

    for older, newer in (("2.0.0rc1", "2.0.0"), ("2.0.0a1", "2.0.0"), ("2.0.0.dev1", "2.0.0"),
                         ("1.0.0-beta.1", "1.0.0"), ("1.9", "1.10"), ("1.10rc1", "1.10"), ("2.0", "2.0.0.post1")):
        assert version_key(older) < version_key(newer), (older, newer)
    assert version_key("2.0") == version_key("2.0.0")


def test_frameworks_in_a_subfolder_are_detected(tmp_path):
    from code_police.stack import detect_frameworks

    (tmp_path / "backend").mkdir()
    (tmp_path / "backend" / "manage.py").write_text("")
    (tmp_path / "backend" / "requirements.txt").write_text("django==5.1\n")
    assert "django" in detect_frameworks(tmp_path)


def test_scan_from_a_subfolder_writes_to_the_project(env, monkeypatch):
    from code_police import cli

    bin_dir, project = env
    (project / ".git").mkdir()
    (project / "sub").mkdir()
    make_tool(bin_dir, "gitleaks", GITLEAKS, version="8.21.2")
    monkeypatch.chdir(project / "sub")
    assert cli.main(["scan", ".", "--tools", "gitleaks", "--json"]) == 0
    assert (project / "code-police-out" / "findings.json").exists()
    assert not (project / "sub" / "code-police-out").exists()


def test_scanners_run_inside_the_system_network_block(env, monkeypatch):
    from code_police import netblock
    from code_police import scan as scan_module

    bin_dir, project = env
    make_tool(bin_dir, "gitleaks", GITLEAKS, version="8.21.2")
    seen = []
    real_run = scan_module.subprocess.run

    def spy(args, **kwargs):
        seen.append(list(args))
        return real_run(args, **kwargs)

    monkeypatch.setattr(scan_module.subprocess, "run", spy)
    run_scan(project, only={"gitleaks"})
    scanner_calls = [a for a in seen if "detect" in a]  # the scans, not the version check
    assert scanner_calls
    if netblock.available():
        assert all(a[0] == netblock.SANDBOX_EXEC for a in scanner_calls)
