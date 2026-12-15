
from oscompat import shell_tool

from code_police.graph import GRAPH_DIR, ensure_graph

FAKE = """#!/bin/sh
printf '%s\\n' "$@" > "{log}/args"
env > "{log}/env"
mkdir -p "$PWD/graphify-out" && echo '{{}}' > "$PWD/graphify-out/graph.json"
"""


def fake_graphify(tmp_path, monkeypatch, body=FAKE):
    bin_dir, log = tmp_path / "bin", tmp_path / "log"
    bin_dir.mkdir()
    log.mkdir()
    tool = bin_dir / "graphify"
    shell_tool(tool, body.format(log=log))
    monkeypatch.setenv("PATH", f"{bin_dir}:/usr/bin:/bin")
    return log


def test_graph_is_built_code_only_without_api_keys(tmp_path, monkeypatch):
    project = tmp_path / "p"
    project.mkdir()
    log = fake_graphify(tmp_path, monkeypatch)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-not-real")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-not-real")

    assert ensure_graph(project) == "built"
    assert (log / "args").read_text().split() == ["extract", str(project), "--code-only"]
    env = (log / "env").read_text()
    assert "GRAPHIFY_QUERY_LOG_DISABLE=1" in env and "API_KEY" not in env

    assert ensure_graph(project) == "updated"  # an existing map is refreshed, code only
    assert (log / "args").read_text().split() == ["update", str(project)]


def test_graph_missing_or_failing(tmp_path, monkeypatch):
    project = tmp_path / "p"
    project.mkdir()
    monkeypatch.setenv("PATH", "/usr/bin:/bin")
    assert ensure_graph(project) == "missing"
    fake_graphify(tmp_path, monkeypatch, body="#!/bin/sh\nexit 3\n")
    assert ensure_graph(project) == "failed"
    assert not (project / GRAPH_DIR).exists()


QUERY = """#!/bin/sh
env > "{log}/env"
echo "app/seed.py:3  load()   TOKEN = 'acme_demo_ana_9f3c2b7e5d1a4c8b'"
"""


def test_graph_queries_are_lookups_only_masked_and_unlogged(tmp_path, monkeypatch):
    import pytest

    from code_police.graph import query

    project = tmp_path / "p"
    (project / GRAPH_DIR).mkdir(parents=True)
    (project / GRAPH_DIR / "graph.json").write_text("{}")
    log = fake_graphify(tmp_path, monkeypatch, body=QUERY)
    code, lines = query(project, "callers", ["load"])
    assert code == 0 and "9f3c2b7e5d1a4c8b" not in "\n".join(lines)
    assert "GRAPHIFY_QUERY_LOG_DISABLE=1" in (log / "env").read_text()
    with pytest.raises(ValueError):
        query(project, "label", ["."])  # can call an AI model: never allowed


def test_built_map_is_kept_out_of_git(tmp_path, monkeypatch):
    project = tmp_path / "p"
    project.mkdir()
    fake_graphify(tmp_path, monkeypatch)
    assert ensure_graph(project) == "built"
    assert (project / GRAPH_DIR / ".gitignore").read_text().strip().endswith("*")


OUTLINE = """#!/bin/sh
echo "app/a/forum.py:1  uno()"
echo "app/b/forum.py:1  Hilo"
echo "app/a/forum.py:4  dos()"
"""


def test_outline_keeps_only_the_requested_file_and_def_says_how_to_read(tmp_path, monkeypatch):
    from code_police.graph import query

    project = tmp_path / "p"
    (project / GRAPH_DIR).mkdir(parents=True)
    (project / GRAPH_DIR / "graph.json").write_text("{}")
    fake_graphify(tmp_path, monkeypatch, body=OUTLINE)
    _, lines = query(project, "outline", ["app/a/forum.py"])
    assert lines == ["app/a/forum.py:1  uno()", "app/a/forum.py:4  dos()"]
    _, lines = query(project, "def", ["uno"])
    assert lines[-1] == "Para leer el cuerpo: code-police show app/a/forum.py:1-41"


def test_an_existing_map_is_reused_even_if_it_cannot_be_refreshed(tmp_path, monkeypatch):
    project = tmp_path / "p"
    (project / GRAPH_DIR).mkdir(parents=True)
    (project / GRAPH_DIR / "graph.json").write_text('{"nodes": []}')  # e.g. built by the user with /graphify
    log = fake_graphify(tmp_path, monkeypatch, body='#!/bin/sh\nprintf "%s\\n" "$@" > "{log}/args"\nexit 2\n')
    assert ensure_graph(project) == "existing"
    assert (log / "args").read_text().split()[0] == "update"  # it tried to refresh, never to rebuild with AI
    assert (project / GRAPH_DIR / "graph.json").read_text() == '{"nodes": []}'
