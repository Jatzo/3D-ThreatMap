import asyncio
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend import main
from backend.main import Hub, build_source, create_app
from backend.simulator import AttackSimulator

ROOT = Path(__file__).resolve().parent.parent
FIXTURE = ROOT / "tests" / "fixtures" / "replay_sample.jsonl"


class FailingSource:
    mode = "simulated"

    async def stream(self):
        yield AttackSimulator(seed=1).next_event()
        raise RuntimeError("the file went away")


class FakeSocket:
    def __init__(self, hang=False):
        self.hang, self.sent, self.closed = hang, [], False

    async def send_text(self, payload):
        if self.hang:
            await asyncio.sleep(60)
        self.sent.append(payload)

    async def close(self):
        self.closed = True


def test_health_says_degraded_once_the_event_source_has_stopped():
    with TestClient(create_app(source=FailingSource())) as client:
        for _ in range(40):
            health = client.get("/api/health").json()
            if health["status"] != "ok":
                break
            time.sleep(0.05)
        assert health["status"] == "degraded"
        assert health["events_total"] == 1
        assert "event source stopped" in health["detail"]


def test_a_slow_client_is_dropped_and_the_others_still_get_the_event(monkeypatch):
    monkeypatch.setattr(main, "SEND_TIMEOUT_SECONDS", 0.05)
    hub = Hub()
    slow, quick = FakeSocket(hang=True), FakeSocket()
    hub.clients.update({slow, quick})
    started = time.monotonic()
    asyncio.run(hub.broadcast(AttackSimulator(seed=1).next_event()))
    assert time.monotonic() - started < 2
    assert hub.clients == {quick}
    assert len(quick.sent) == 1
    assert slow.closed


@pytest.mark.parametrize(
    ("setting", "value", "message"),
    [
        ("TM_RATE", "fast", "TM_RATE must be a number, for example TM_RATE=2.0"),
        ("TM_RATE", "nan", "TM_RATE must be a number"),
        ("TM_RATE", "inf", "TM_RATE must be a number"),
        ("TM_SEED", "abc", "TM_SEED must be a whole number, for example TM_SEED=1"),
    ],
)
def test_a_setting_that_is_not_a_number_names_itself_and_gives_an_example(
    monkeypatch, setting, value, message
):
    monkeypatch.setenv(setting, value)
    with pytest.raises(ValueError, match=message):
        build_source(None, None)


def test_a_replay_speed_that_is_not_a_number_names_itself(monkeypatch):
    monkeypatch.setenv("TM_SOURCE", "replay")
    monkeypatch.setenv("TM_REPLAY_FILE", str(FIXTURE))
    monkeypatch.setenv("TM_REPLAY_SPEED", "quick")
    with pytest.raises(ValueError, match="TM_REPLAY_SPEED must be a number"):
        build_source(None, None)


def run_python(code, **env):
    return subprocess.run(
        [sys.executable, "-c", code],
        cwd=ROOT,
        capture_output=True,
        text=True,
        env={**os.environ, **env},
    )


def test_importing_the_server_module_does_not_read_the_tm_settings():
    done = run_python("import backend.main", TM_SOURCE="replay", TM_RATE="0")
    assert done.returncode == 0, done.stderr


def test_the_app_is_built_when_uvicorn_asks_for_it():
    done = run_python("from backend.main import app; print(app.title)")
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == "Threat Map"
    bad = run_python("from backend.main import app", TM_SOURCE="bogus")
    assert bad.returncode != 0 and "TM_SOURCE must be" in bad.stderr


def test_an_empty_rate_is_an_error_but_an_empty_seed_means_no_seed(monkeypatch):
    monkeypatch.setenv("TM_RATE", "")
    with pytest.raises(ValueError, match="TM_RATE must be a number"):
        build_source(None, None)
    monkeypatch.setenv("TM_RATE", "2.0")
    monkeypatch.setenv("TM_SEED", "")
    assert build_source(None, None).mode == "simulated"
