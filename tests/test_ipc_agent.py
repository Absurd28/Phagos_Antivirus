"""The channel between the service and its users, the agent's local web server, and the quarantine."""
from __future__ import annotations

import hashlib
import http.client
import json
import threading
import time

import pytest

from conftest import wait_for
from phagos import agent, testfile
from phagos.core.quarantine import Quarantine, QuarantineError
from phagos.ipc import Client, PhagosError, Server


@pytest.fixture
def served(ph):
    srv = Server(ph.p.ipc_address(), ph.respond, ph.subscribe, ph.unsubscribe, ph.log)
    srv.start()
    c = Client(ph.p.ipc_address(), timeout=10)
    assert wait_for(lambda: _up(c), 10)
    yield ph, c
    srv.stop()


def _up(c) -> bool:
    try:
        c.call("whoami")
        return True
    except PhagosError:
        return False


def test_the_service_knows_who_is_calling(served):
    ph, c = served
    who = c.call("whoami")
    assert who["user"] and who["admin"] is ph.p.is_admin()
    assert c.call("status")["product"] == "Phagos"
    with pytest.raises(PhagosError, match="unknown method"):
        c.call("format_disk")
    if not ph.p.is_admin():
        with pytest.raises(PhagosError, match="administrator"):
            c.call("realtime", on=False)


def test_events_reach_subscribers(served):
    ph, c = served
    got = []

    def listen():
        for ev in c.events():
            got.append(ev)
            return

    t = threading.Thread(target=listen, daemon=True)
    t.start()
    assert wait_for(lambda: len(ph.subscribers) == 1, 10)
    ph.record("threat", None, None, threat="Test.Event", path="x", action="noted")
    t.join(10)
    assert got and got[0]["threat"] == "Test.Event"


def test_many_callers_at_once(served):
    _, c = served
    errors = []

    def call():
        try:
            c.call("whoami")
        except PhagosError as exc:
            errors.append(exc)

    ts = [threading.Thread(target=call) for _ in range(12)]
    for t in ts:
        t.start()
    for t in ts:
        t.join(20)
    assert errors == []


# ---------------------------------------------------------------- the agent's web server
class FakeClient:
    def __init__(self):
        self.calls = []

    def call(self, method, timeout=None, **params):
        self.calls.append((method, params))
        return {"echo": method}


@pytest.fixture
def web(tmp_path, monkeypatch):
    monkeypatch.setattr(agent, "token_file", lambda: tmp_path / "ui.token")
    fake = FakeClient()
    srv = agent.serve(fake)
    port, token = (tmp_path / "ui.token").read_text().split()
    yield int(port), token, fake
    srv.shutdown()


def req(port, method, path, body=None, headers=None, host=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    h = {"Host": host or f"127.0.0.1:{port}", **(headers or {})}
    c.request(method, path, body=json.dumps(body) if body is not None else None, headers=h)
    r = c.getresponse()
    return r.status, r.read()


def test_the_window_needs_the_token(web):
    port, token, _ = web
    assert req(port, "GET", "/")[0] == 403
    assert req(port, "GET", "/?t=wrong")[0] == 403
    status, body = req(port, "GET", f"/?t={token}")
    assert status == 200 and token.encode() in body and b"Phagos Security" in body
    assert req(port, "GET", f"/?t={token}", host="evil.example:80")[0] == 403     # DNS rebinding
    assert req(port, "GET", "/alive")[0] == 200


def test_requests_need_the_token_and_a_known_method(web, monkeypatch):
    port, token, fake = web
    assert req(port, "POST", "/api", {"method": "status"})[0] == 403
    ok = {"X-Phagos-Token": token, "Content-Type": "application/json"}
    status, body = req(port, "POST", "/api", {"method": "status"}, ok)
    assert status == 200 and json.loads(body) == {"ok": True, "echo": "status"}
    assert req(port, "POST", "/api", {"method": "shutdown"}, ok)[0] == 400
    seen = []
    monkeypatch.setattr(agent, "admin_call", lambda m, p: seen.append((m, p)) or {"realtime": False})
    status, body = req(port, "POST", "/api", {"method": "realtime", "params": {"on": False}}, ok)
    assert json.loads(body)["realtime"] is False and seen == [("realtime", {"on": False})]
    assert ("realtime", {"on": False}) not in fake.calls          # admin actions never go straight through
    assert req(port, "OPTIONS", "/api")[0] == 403


def test_admin_helper_refuses_other_methods(tmp_path):
    inp, out = tmp_path / "in.json", tmp_path / "out.json"
    inp.write_text(json.dumps({"method": "status"}))
    assert agent.admin_main(["--in", str(inp), "--out", str(out)]) == 1
    assert "not an administrator action" in json.loads(out.read_text())["error"]


# ---------------------------------------------------------------- quarantine
def test_quarantine_round_trip(tmp_path):
    q = Quarantine(tmp_path / "q")
    f = tmp_path / "x.txt"
    data = testfile.content()
    f.write_bytes(data)
    meta = q.add(str(f), "Phagos-Test-File", "malicious", "rules")
    assert not f.exists() and meta["sha256"] == hashlib.sha256(data).hexdigest()
    blob = (tmp_path / "q" / f"{meta['id']}.q").read_bytes()
    assert testfile.signature().encode() not in blob                 # masked: nothing scans as the threat
    q.restore(meta["id"])
    assert f.read_bytes() == data and q.items() == []
    meta = q.add(str(f), "T", "malicious", "rules")
    (tmp_path / "q" / f"{meta['id']}.q").write_bytes(b"broken")
    with pytest.raises(QuarantineError, match="damaged"):
        q.restore(meta["id"])
    with pytest.raises(QuarantineError):
        q.get("../../etc/passwd")
    f.write_text("back again")
    meta2 = q.add(str(f), "T", "malicious", "rules")
    f.write_text("someone made a new file here")
    with pytest.raises(QuarantineError, match="exists again"):
        q.restore(meta2["id"])
    q.delete(meta2["id"])
    assert all(i["id"] != meta2["id"] for i in q.items())
    time.sleep(0)
