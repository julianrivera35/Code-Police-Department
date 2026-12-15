from code_police.probe import extract_csrf


def test_extract_csrf_variants():
    assert extract_csrf('<input type="hidden" name="csrf_token" value="abc">') == ("csrf_token", "abc")
    html = "<input value='xyz' name='csrfmiddlewaretoken' type='hidden'>"
    assert extract_csrf(html) == ("csrfmiddlewaretoken", "xyz")
    assert extract_csrf('<meta name="csrf-token" content="m-1">') == ("csrf_token", "m-1")
    assert extract_csrf('<input name="_token" value="lv">') == ("_token", "lv")
    assert extract_csrf("<form><input name=q></form>") is None


def test_evidence_numbering_skips_gaps_and_never_overwrites(tmp_path):
    from code_police.probe import _next_evidence

    folder = tmp_path / "code-police-out" / "evidence"
    folder.mkdir(parents=True)
    (folder / "0001-H1.json").write_text("{}")
    (folder / "0003-H2.json").write_text("{}")  # 0002 was deleted
    (folder / "notas.json").write_text("{}")  # not evidence: ignored

    assert _next_evidence(tmp_path, "H3").name == "0004-H3.json"
    assert _next_evidence(tmp_path, None).name == "0004.json"


def test_mask_body_hides_secret_fields():
    from code_police.redact import mask_body

    form = mask_body("email=alice%40example.com&password=Sup3r&csrf_token=tok-123&q=hola")
    assert "Sup3r" not in form and "tok-123" not in form
    assert "email=alice%40example.com" in form and "q=hola" in form and "password=<hidden>" in form

    body = mask_body('{"user": "bob", "auth": {"api_key": "k-1", "new_password": "x"}, "items": [{"token": "t"}]}')
    assert "k-1" not in body and '"x"' not in body and '"t"' not in body and '"bob"' in body

    assert mask_body("texto libre sin campos") == "texto libre sin campos"
    assert mask_body(None) is None


def test_mask_body_hides_password_confirmation_fields():
    from code_police.redact import mask_body

    out = mask_body("email=a%40example.com&password=R4nd0m&confirm=R4nd0m&password2=R4nd0m")
    assert "R4nd0m" not in out and "email=a%40example.com" in out


def test_hide_secret_line_catches_credential_columns():
    from code_police.redact import HIDDEN_LINE, hide_secret_line

    assert hide_secret_line("  admin       admin@academia.example     AdminDemo123") == HIDDEN_LINE
    assert hide_secret_line("Contraseña: Hunter22") == "Contraseña: …"  # the value is masked, the line stays
    assert hide_secret_line("Usuario admin, contraseña AdminDemo123") == "Usuario admin, contraseña …"
    for result in ("===== 117 passed, 13 xfailed in 12.3s =====", "FAILED tests/t.py::test_h13_tokens_api",
                   "E   AssertionError: remember_token copiado sigue valiendo: 200"):
        assert hide_secret_line(result) == result  # test results stay readable
    assert hide_secret_line("INFO  [alembic] Running upgrade -> 0db93da93d6b") != HIDDEN_LINE


def test_windows_paths_are_not_taken_for_secrets():
    from code_police.redact import hide_secret_line, mask_secret_values

    path = r"cwd C:\Users\ana\AppData\Local\code-police\tienda-c5bfab0ceaaa\sandbox"
    assert mask_secret_values(path) == path  # "C:" is a drive, not a user before a password
    assert hide_secret_line(path) == path
    assert "Hunter2" not in mask_secret_values("admin:Hunter2-Admin!")  # a real user:password still is
