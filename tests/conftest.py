import pytest


@pytest.fixture(autouse=True)
def private_run_home(tmp_path_factory, monkeypatch):
    """Each test gets its own Code Police run directory and HOME, never the user's.

    A private HOME also keeps tools the user installed in ~/.local/bin (graphify…)
    out of tests that expect them to be missing.
    """
    home = tmp_path_factory.mktemp("code-police-home")
    monkeypatch.setenv("CODE_POLICE_HOME", str(home))
    user_home = str(tmp_path_factory.mktemp("user-home"))
    monkeypatch.setenv("HOME", user_home)
    monkeypatch.setenv("USERPROFILE", user_home)  # what Path.home() reads on Windows
    _fake_offline_data()
    return home


def _fake_offline_data():
    """What `code-police update` would have downloaded, so scans run offline in tests."""
    from code_police import offline

    offline.semgrep_rules().write_text("rules: []\n")
    db = offline.osv_db_dir() / "PyPI"
    db.mkdir(parents=True, exist_ok=True)
    (db / "all.zip").write_bytes(b"PK")
