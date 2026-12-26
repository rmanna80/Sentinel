"""Starting the server and recovering a login from the command line, as someone who is stuck would meet them."""

from __future__ import annotations

import socket

from sentinel_server import cli


def test_serve_says_plainly_when_the_port_is_already_taken(settings, capsys, monkeypatch):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as other:
        other.bind(("127.0.0.1", 0))
        other.listen(1)
        port = other.getsockname()[1]
        started = []
        monkeypatch.setattr("uvicorn.run", lambda *a, **k: started.append(1))
        assert cli.main(["serve", "--port", str(port)]) == 3
    err = capsys.readouterr().err
    assert started == []  # it never got as far as starting and falling over
    assert f"port {port}" in err and "already running" in err and "stop.ps1" in err


def test_serve_starts_when_the_port_is_free(settings, monkeypatch):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    started = []
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: started.append(k.get("port")))
    assert cli.main(["serve", "--port", str(port)]) == 0
    assert started == [port]


def test_reset_password_for_an_unknown_name_lists_the_real_ones_before_asking_anything(browser, capsys, monkeypatch):
    def no_prompt(*_a, **_k):
        raise AssertionError("asked for a password before checking the username")

    monkeypatch.setattr("getpass.getpass", no_prompt)
    assert cli.main(["reset-password", "somebody-else"]) == 2
    err = capsys.readouterr().err
    assert "no user named 'somebody-else'" in err and "The usernames that can sign in are:" in err


def test_reset_password_still_works_for_a_real_user(browser, anon, capsys, monkeypatch):
    cli.main(["list-users"])
    name = capsys.readouterr().out.strip().splitlines()[0]
    monkeypatch.setattr("getpass.getpass", lambda *_a, **_k: "a-brand-new-passphrase-42")
    assert cli.main(["reset-password", name]) == 0
    assert "Password reset" in capsys.readouterr().out
    anon.cookies.clear()
    assert anon.post("/api/auth/login", json={"username": name, "password": "a-brand-new-passphrase-42"}).status_code == 200
