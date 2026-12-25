"""The Hub's API, plus a real Hub and a real Agent talking over a real socket."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import json
import threading
import time
from pathlib import Path

import httpx
import pytest

pytest.importorskip("fastapi")
import uvicorn
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from conftest import FakeHost
from sentinelloop.adapters.cli_adapter import current_os
from sentinelloop.adapters.remote_adapter import HubExecutor, RemoteError
from sentinelloop.agent.daemon import AgentDaemon, AgentError, AgentIdentity, websocket_url
from sentinelloop.config import Config, parse_config
from sentinelloop.hub import server as server_module
from sentinelloop.hub.registry import AgentRegistry
from sentinelloop.hub.server import Hub, HubSecrets, create_app
from sentinelloop.issue_tracker import IssueTracker

ADMIN, AGENT = "admin-token-for-tests", "agent-token-for-tests"
AUTH = {"Authorization": f"Bearer {ADMIN}"}


def make_hub(tmp_path: Path, config: Config, analyzer=None) -> Hub:
    state = tmp_path / "hub-state"
    return Hub(
        config,
        state,
        HubSecrets(ADMIN, AGENT, "signing"),
        IssueTracker(state),
        analyzer=analyzer,
        sleep=lambda _s: None,
    )


@pytest.fixture
def hub(tmp_path: Path, config: Config) -> Hub:
    return make_hub(tmp_path, config)


@pytest.fixture
def client(hub: Hub):
    with TestClient(create_app(hub)) as test_client:
        yield test_client


def wait_for(check, timeout: float = 20):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if value := check():
            return value
        time.sleep(0.05)
    raise AssertionError("timed out")


@pytest.fixture
def fake_host(monkeypatch: pytest.MonkeyPatch) -> FakeHost:
    host = FakeHost()
    monkeypatch.setattr(server_module, "resolve_executor", lambda *_a: host)
    return host


# -- access control ---------------------------------------------------------------------


def test_every_admin_route_needs_the_token(client: TestClient, hub: Hub) -> None:
    checked = 0
    for route in client.app.routes:
        path = getattr(route, "path", "")
        if not path.startswith("/api/") or path.startswith("/api/portal"):
            continue
        for method in route.methods:
            url = path.replace("{", "").replace("}", "")
            for headers in ({}, {"Authorization": "Bearer wrong"}, {"Authorization": f"Bearer {AGENT}"}):
                reply = client.request(method, url, headers=headers, json={} if method == "POST" else None)
                assert reply.status_code == 401, (method, path)
            checked += 1
    assert checked >= 20


def test_pages_have_security_headers(client: TestClient) -> None:
    for path in ("/", "/help", "/mobile"):
        reply = client.get(path)
        assert reply.status_code == 200 and "script-src 'self'" in reply.headers["content-security-policy"]
    for path in ("/help", "/mobile"):
        text = client.get(path).text
        assert "Show Technical Details (IT Only)" in text
        assert text.count('name="symptom"') == 4
    assert client.get("/docs").status_code == 404 and client.get("/openapi.json").status_code == 404


def test_agent_socket_needs_the_agent_token(client: TestClient) -> None:
    for token in ("", "Bearer wrong", f"Bearer {ADMIN}"):
        with (
            pytest.raises(WebSocketDisconnect),
            client.websocket_connect("/ws/agent", headers={"Authorization": token}) as ws,
        ):
            ws.receive_json()


def test_dashboard_socket_needs_the_admin_token(client: TestClient) -> None:
    with client.websocket_connect("/ws/dashboard") as ws:
        ws.send_json({"token": "wrong"})
        with pytest.raises(WebSocketDisconnect):
            ws.receive_json()
    with client.websocket_connect("/ws/dashboard") as ws:
        ws.send_json({"token": ADMIN})
        assert ws.receive_json() == {"topic": "ready"}


def hello(agent_id: str = "web-01", secret: str = "s" * 40) -> dict:
    return {"type": "hello", "agent_id": agent_id, "secret": secret, "os_family": "linux", "hostname": agent_id}


def test_an_agent_name_cannot_be_taken_over(client: TestClient) -> None:
    headers = {"Authorization": f"Bearer {AGENT}"}
    with client.websocket_connect("/ws/agent", headers=headers) as ws:
        ws.send_json(hello())
        assert ws.receive_json()["type"] == "welcome"
    with client.websocket_connect("/ws/agent", headers=headers) as ws:
        ws.send_json(hello(secret="x" * 40))
        with pytest.raises(WebSocketDisconnect) as closed:
            ws.receive_json()
        assert closed.value.code == 4403
    wait_for(lambda: not client.get("/api/agents/web-01", headers=AUTH).json()["online"])
    assert client.delete("/api/agents/web-01", headers=AUTH).status_code == 204
    assert client.get("/api/agents", headers=AUTH).json() == []


def test_secrets_are_created_once_and_private(tmp_path: Path) -> None:
    first = HubSecrets.load(tmp_path, {})
    assert first == HubSecrets.load(tmp_path, {})
    assert len({first.admin_token, first.agent_token, first.signing}) == 3 and len(first.admin_token) >= 40
    assert HubSecrets.load(tmp_path, {"SENTINELLOOP_ADMIN_TOKEN": "mine"}).admin_token == "mine"


# -- help portal --------------------------------------------------------------------------


def open_ticket(
    client: TestClient, hub: Hub, note: str = "The website says 502 bad gateway", key: str | None = None
) -> dict:
    device_key = f"web-01.{hub.secrets.sign('portal', 'web-01')}" if key is None else key
    body = {"symptom": "connection", "note": note, "device_key": device_key, "device": {"browser": "x"}}
    reply = client.post("/api/portal/tickets", json=body)
    assert reply.status_code == 201, reply.text
    return reply.json()


def test_a_person_gets_a_one_click_fix(client: TestClient, hub: Hub, fake_host: FakeHost) -> None:
    ticket = open_ticket(client, hub)
    headers = {"X-Ticket-Key": ticket["key"]}
    url = f"/api/portal/tickets/{ticket['id']}"
    view = wait_for(lambda: (v := client.get(url, headers=headers).json())["view"]["button"] and v)
    assert view["view"]["button"] == "Fix It Now" and view["view"]["steps"] == []
    assert not fake_host.healthy
    assert client.post(f"{url}/fix", headers=headers, json={}).status_code == 200
    done = wait_for(lambda: (v := client.get(url, headers=headers).json())["view"]["state"] == "fixed" and v)
    assert done["view"]["message"] == "All fixed! Your app is working normally again."
    assert "systemctl" not in json.dumps(done)


def test_tickets_are_private_to_the_person_who_opened_them(client: TestClient, hub: Hub, fake_host: FakeHost) -> None:
    first, second = open_ticket(client, hub), open_ticket(client, hub)
    for headers in ({}, {"X-Ticket-Key": second["key"]}):
        assert client.get(f"/api/portal/tickets/{first['id']}", headers=headers).status_code == 404
        assert client.post(f"/api/portal/tickets/{first['id']}/fix", headers=headers, json={}).status_code == 404


@pytest.mark.parametrize("key", ["", "web-01.forged", "web-01", "."])
def test_unlinked_requests_never_reach_a_computer(client: TestClient, hub: Hub, fake_host: FakeHost, key: str) -> None:
    ticket = open_ticket(client, hub, key=key)
    assert ticket["view"]["state"] == "escalated"
    time.sleep(0.1)
    assert fake_host.commands == []


def test_a_person_cannot_approve_an_admin_only_fix(tmp_path: Path, config: Config, model, fake_host: FakeHost) -> None:
    ai = {
        "technical_rca": {"summary": "s", "root_cause": "r", "five_whys": [], "diagnostics": []},
        "end_user_message": "x", "user_steps": [], "confidence": 1, "fix_kind": "command",
        "remediation_id": None, "custom_command": "systemctl restart other", "extra_diagnostics": [],
    }  # fmt: skip
    analyzer, _ = model(config, ai)
    hub = make_hub(tmp_path, config, analyzer)
    with TestClient(create_app(hub)) as client:
        ticket = open_ticket(client, hub)
        wait_for(lambda: hub.tickets[ticket["id"]].status == "awaiting_approval")
        reply = client.post(f"/api/portal/tickets/{ticket['id']}/fix", headers={"X-Ticket-Key": ticket["key"]}, json={})
        assert reply.status_code == 403 and not fake_host.healthy


def test_portal_limits(tmp_path: Path, hub: Hub, client: TestClient, fake_host: FakeHost) -> None:
    assert client.post("/api/portal/tickets", json={"symptom": "hack"}).status_code == 422
    huge = client.post("/api/portal/tickets", content=b"x" * (hub.config.hub.max_photo_bytes * 2))
    assert huge.status_code == 413
    codes = [client.post("/api/portal/tickets", json={"symptom": "slow"}).status_code for _ in range(8)]
    assert 429 in codes


def test_photos_are_checked(tmp_path: Path) -> None:
    config = parse_config({"tier": "enterprise_hub", "vision": {"enabled": True}})
    hub = make_hub(tmp_path, config)
    with TestClient(create_app(hub)) as client:
        assert client.get("/api/portal/config").json()["photos"] is True
        fake = base64.b64encode(b"<script>").decode()
        assert client.post("/api/portal/tickets", json={"symptom": "slow", "photo": fake}).status_code == 422
        real = base64.b64encode(b"\x89PNG\r\n\x1a\n123").decode()
        assert client.post("/api/portal/tickets", json={"symptom": "slow", "photo": real}).status_code == 201


# -- dashboard -------------------------------------------------------------------------------


def test_admin_ticket_flow(client: TestClient, hub: Hub, fake_host: FakeHost) -> None:
    body = {"host": "web-01", "complaint": "502 bad gateway"}
    ticket_id = client.post("/api/tickets", json=body, headers=AUTH).json()["id"]
    url = f"/api/tickets/{ticket_id}"
    ticket = wait_for(lambda: (t := client.get(url, headers=AUTH).json())["status"] == "awaiting_approval" and t)
    assert ticket["proposal"]["command"] == "sudo -n systemctl restart app"
    assert client.post(f"{url}/approve", headers=AUTH, json={}).status_code == 200
    wait_for(lambda: client.get(url, headers=AUTH).json()["status"] == "resolved")
    assert client.post(f"{url}/approve", headers=AUTH, json={}).status_code == 409
    issues = client.get("/api/issues", headers=AUTH).json()
    assert issues[0]["status"] == "resolved"
    assert client.get(f"/api/issues/{issues[0]['id']}", headers=AUTH).json()["latest_log"]
    events = [entry["event"] for entry in client.get("/api/audit", headers=AUTH).json()]
    assert {"ticket_opened", "approved", "remediation"} <= set(events)


def test_the_hub_notices_when_the_model_comes_back(tmp_path: Path, config: Config, model) -> None:
    analyzer, _ = model(config, "x")
    hub = make_hub(tmp_path, config, analyzer)
    assert hub.ai_problem()
    analyzer.llm.problem = lambda: ""
    assert hub.ai_problem(), "the answer is cached for a short time"
    hub._ai_status = (hub._ai_status[0] - 60, hub._ai_status[1])
    assert hub.ai_problem() == ""


def test_interrupted_tickets_go_to_a_person_after_a_restart(
    tmp_path: Path, config: Config, fake_host: FakeHost
) -> None:
    hub = make_hub(tmp_path, config)
    ticket = hub.engine.investigate(server_module.Ticket(complaint="502"), fake_host)
    hub.tickets[ticket.id] = ticket
    ticket.status = "fixing"
    hub._ticket_changed(ticket)
    assert make_hub(tmp_path, config).tickets[ticket.id].status == "needs_human"


def test_project_run_waits_for_approval_in_the_browser(tmp_path: Path, project: Path, model) -> None:
    from test_orchestrator import reply

    config = parse_config({"hub_projects": {"calc": str(project)}, "stability": {"pass_interval_seconds": 0}})
    analyzer, _ = model(config, reply())
    with TestClient(create_app(make_hub(tmp_path, config, analyzer))) as client:
        assert client.post("/api/runs", json={"project": "other"}, headers=AUTH).status_code == 404
        run_id = client.post("/api/runs", json={"project": "calc"}, headers=AUTH).json()["id"]
        assert client.post("/api/runs", json={"project": "calc"}, headers=AUTH).status_code == 409
        run = wait_for(lambda: (r := client.get("/api/runs", headers=AUTH).json()[0])["approval"] and r, 40)
        assert "+    return a + b" in run["approval"]["detail"]
        client.post(f"/api/runs/{run_id}/decision", json={"approve": True}, headers=AUTH)
        done = wait_for(lambda: (r := client.get("/api/runs", headers=AUTH).json()[0])["summary"] and r, 60)
        assert done["status"] == "passed", done


# -- fleet dispatch -----------------------------------------------------------------------------


@pytest.mark.parametrize(("parallel", "peak"), [(True, 4), (False, 1)])
def test_fleet_jobs_run_together_only_on_enterprise(tmp_path: Path, parallel: bool, peak: int) -> None:
    async def scenario() -> int:
        registry = AgentRegistry(tmp_path / "agents.json", parallel=parallel, max_parallel=4)
        active = highest = 0
        tasks = set()

        def connect(name: str) -> None:
            async def send(message: dict) -> None:
                async def work() -> None:
                    nonlocal active, highest
                    active += 1
                    highest = max(highest, active)
                    await asyncio.sleep(0.03)
                    active -= 1
                    registry.receive(agent, {"type": "result", "id": message["id"], "data": {"name": name}})

                task = asyncio.create_task(work())
                tasks.add(task)
                task.add_done_callback(tasks.discard)

            agent = registry.connect(hello(name), send)

        for number in range(6):
            connect(f"host-{number}")
        results = await registry.fleet("health", {})
        assert all(result["ok"] and result["data"]["name"] == name for name, result in results.items())
        assert len(results) == 6
        return highest

    assert asyncio.run(scenario()) == peak


# -- agent --------------------------------------------------------------------------------------


def test_agent_refuses_an_unencrypted_hub_unless_told() -> None:
    assert websocket_url("https://hub.example:8787/", allow_http=False) == "wss://hub.example:8787/ws/agent"
    assert websocket_url("http://127.0.0.1:8787", allow_http=False).startswith("ws://")
    assert websocket_url("http://hub.example", allow_http=True) == "ws://hub.example/ws/agent"
    with pytest.raises(AgentError, match="not encrypted"):
        websocket_url("http://hub.example", allow_http=False)
    with pytest.raises(AgentError):
        websocket_url("file:///x", allow_http=True)


def test_agent_identity_is_stable(tmp_path: Path) -> None:
    first = AgentIdentity.load(tmp_path)
    assert AgentIdentity.load(tmp_path) == first
    renamed = AgentIdentity.load(tmp_path, "other")
    assert renamed.agent_id == "other" and renamed.secret != first.secret


@pytest.fixture
def live(tmp_path: Path, config: Config):
    """A Hub on a real port with one real agent, which runs commands on this computer."""
    hub = make_hub(tmp_path, config)
    server = uvicorn.Server(uvicorn.Config(create_app(hub), host="127.0.0.1", port=0, log_level="warning"))
    threading.Thread(target=server.run, daemon=True).start()
    wait_for(lambda: server.started)
    url = f"http://127.0.0.1:{server.servers[0].sockets[0].getsockname()[1]}"
    loop = asyncio.new_event_loop()
    daemon = AgentDaemon(config, tmp_path / "agent-state", AGENT, hub_url=url, agent_id="this-pc")

    def run_agent() -> None:
        asyncio.set_event_loop(loop)
        with contextlib.suppress(RuntimeError, asyncio.CancelledError):
            loop.run_until_complete(daemon.run_forever())

    threading.Thread(target=run_agent, daemon=True).start()
    wait_for(lambda: hub.registry.is_online("this-pc"))
    yield hub, url
    loop.call_soon_threadsafe(lambda: [task.cancel() for task in asyncio.all_tasks(loop)])
    server.should_exit = True


def test_real_agent_round_trip(live, tmp_path: Path) -> None:
    hub, url = live
    executor = HubExecutor(url, ADMIN, "this-pc")
    assert executor.os_family == current_os()
    assert executor.run("whoami").ok

    target = tmp_path / "made by agent"
    change = f"New-Item -ItemType File -Path '{target}'" if current_os() == "windows" else f"touch '{target}'"
    assert executor.run(change).blocked and not target.exists()
    assert executor.run(change, approved_by="admin").ok and target.exists()

    # Skip every Hub-side check: the agent must still refuse on its own.
    raw = {"command": "rm -rf /", "timeout": 5, "approved_by": "attacker"}
    reply = hub.registry.request_sync("this-pc", "exec", raw, 20)
    assert reply["blocked"] and "Blocked" in reply["stderr"]
    with pytest.raises(RemoteError, match="does not support"):
        hub.registry.request_sync("this-pc", "no-such-job", {}, 20)

    with httpx.Client(base_url=url, headers=AUTH, timeout=60) as client:
        agent = wait_for(lambda: (a := client.get("/api/agents").json()[0])["telemetry"] and a)
        assert 0 <= agent["telemetry"]["memory_percent"] <= 100
        assert "/help#d=this-pc." in agent["help_link"]
        health = client.post("/api/fleet/health", json={}).json()
        assert health["results"]["this-pc"]["ok"] and health["parallel"] is False
    link = (tmp_path / "agent-state" / "help_link.txt").read_text(encoding="utf-8")
    assert link.startswith(f"{url}/help#d=this-pc.")
    with pytest.raises(RemoteError, match="No agent named"):
        HubExecutor(url, ADMIN, "nobody")
