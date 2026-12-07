"""Drives the real page in Chrome against a real server.

The page loads Globe.gl from a CDN, so these tests need a network. They use the Chrome that is
already installed (no browser download); set TM_BROWSER_CHANNEL to use another, such as msedge.
"""

import json
import os
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest

from backend.models import Analysis, Verdict
from backend.simulator import AttackSimulator

sync_api = pytest.importorskip("playwright.sync_api")

ROOT = Path(__file__).resolve().parent.parent
WAIT_MS = 20_000


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def start_server(port, **settings):
    env = {k: v for k, v in os.environ.items() if not k.startswith("TM_")}
    env.update({key: str(value) for key, value in settings.items()})
    process = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "backend.main:app", "--port", str(port)],
        cwd=ROOT,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    for _ in range(100):
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/health", timeout=1):
                return process
        except OSError:
            time.sleep(0.2)
    process.terminate()
    raise AssertionError(f"the server on port {port} did not start")


def stop_server(process):
    process.terminate()
    process.wait(timeout=10)


def health(port):
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/health", timeout=3) as response:
        return json.load(response)


@pytest.fixture(scope="module")
def browser():
    channel = os.environ.get("TM_BROWSER_CHANNEL", "chrome")
    with sync_api.sync_playwright() as playwright:
        opened = playwright.chromium.launch(channel=channel)
        yield opened
        opened.close()


@pytest.fixture
def page(browser):
    opened = browser.new_page(viewport={"width": 1280, "height": 720})
    yield opened
    opened.close()


def mode_of(page):
    return page.locator("#mode").inner_text()


def wait_for_mode(page, fragment, timeout=WAIT_MS):
    page.wait_for_function(
        "fragment => document.getElementById('mode').textContent.includes(fragment)",
        arg=fragment,
        timeout=timeout,
    )


def test_the_page_names_the_simulator_server_and_fills_the_feed(page):
    port = free_port()
    server = start_server(port, TM_RATE=20, TM_SEED=1)
    try:
        page.goto(f"http://127.0.0.1:{port}/")
        wait_for_mode(page, "SIMULATED FEED · SERVER")
        page.wait_for_function("document.querySelectorAll('#feed .item').length >= 5")
        assert page.locator("#sub").inner_text().lower() == "live attack telemetry"
        assert page.locator("#feed .item").count() <= 14
    finally:
        stop_server(server)


def test_the_page_falls_back_to_its_own_demo_when_the_server_is_silent(page):
    port = free_port()
    server = start_server(port, TM_RATE=0.01)
    try:
        page.goto(f"http://127.0.0.1:{port}/")
        wait_for_mode(page, "SIMULATED FEED · BROWSER", timeout=10_000)
        page.wait_for_function("document.querySelectorAll('#feed .item').length >= 1")
    finally:
        stop_server(server)


def test_the_page_goes_back_to_the_server_when_it_returns_and_drops_the_demo_counts(page):
    port = free_port()
    first = start_server(port, TM_RATE=20)
    page.goto(f"http://127.0.0.1:{port}/")
    wait_for_mode(page, "SERVER")
    stop_server(first)
    wait_for_mode(page, "BROWSER", timeout=15_000)
    page.wait_for_function("Number(document.getElementById('k-total').textContent) >= 8")
    second = start_server(port, TM_RATE=0.5)
    try:
        wait_for_mode(page, "SIMULATED FEED · SERVER", timeout=40_000)
        # The counter redraws every 0.7 s: wait until it shows the server's count, not the demo's.
        page.wait_for_function(
            "Number(document.getElementById('k-total').textContent) < 8", timeout=5_000
        )
        page_total = int(page.locator("#k-total").inner_text().replace(",", ""))
        assert page_total <= health(port)["events_total"]
    finally:
        stop_server(second)


def test_replayed_events_use_the_replay_wording_and_original_times_in_utc(page, write_replay):
    port = free_port()
    replay = write_replay([0, 30, 60])
    server = start_server(port, TM_SOURCE="replay", TM_REPLAY_FILE=replay, TM_REPLAY_SPEED=1000)
    try:
        page.goto(f"http://127.0.0.1:{port}/")
        wait_for_mode(page, "REPLAYED PUBLIC DATA · SERVER")
        page.wait_for_function("document.querySelectorAll('#feed .item').length >= 2")
        first_time = page.locator("#feed .item .top span").first.inner_text()
        assert first_time.endswith(" UTC") and "18 May 2019" in first_time
        assert page.locator("#sub").text_content() == "replayed attack telemetry"
        assert "Test dataset" in page.locator("#foot").inner_text()
    finally:
        stop_server(server)


def write_analysed_replay(path):
    simulator = AttackSimulator(seed=5)
    rules = Verdict(label="credential_guessing", reasons=["2 login attempts made"])
    lines = []
    for number in range(1, 5):
        event = simulator.next_event()
        update = {
            "id": f"evt_{number:06d}",
            "original_ts": event.ts,
            "source": "replay",
            "simulated": False,
            "dataset": "Test dataset",
            "src": event.src.model_copy(update={"ip": None}),
        }
        if number % 2 == 0:
            update["analysis"] = Analysis(rules=rules)
        lines.append(event.model_copy(update=update).model_dump_json())
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


CLICK_EACH_ITEM = """() => {
  const panel = document.getElementById('detail');
  const seen = [];
  for (const item of document.querySelectorAll('#feed .item')) {
    panel.hidden = true;
    item.click();
    seen.push({ opened: !panel.hidden, text: panel.innerText });
  }
  return seen;
}"""


def test_the_analysis_panel_opens_only_for_an_item_that_has_an_analysis(page, tmp_path):
    port = free_port()
    replay = tmp_path / "analysed.jsonl"
    write_analysed_replay(replay)
    server = start_server(port, TM_SOURCE="replay", TM_REPLAY_FILE=replay, TM_REPLAY_SPEED=1000)
    try:
        page.goto(f"http://127.0.0.1:{port}/")
        page.wait_for_function("document.querySelectorAll('#feed .item').length >= 4")
        seen = page.evaluate(CLICK_EACH_ITEM)
        opened = [entry for entry in seen if entry["opened"]]
        assert opened and len(opened) < len(seen)
        assert "Credential guessing" in opened[0]["text"]
        assert "Not run for this session" in opened[0]["text"]
        page.evaluate("document.querySelector('#feed .item').click()")
        page.evaluate(
            "() => { for (const i of document.querySelectorAll('#feed .item')) "
            "{ i.click(); if (!document.getElementById('detail').hidden) break; } }"
        )
        page.locator("#detail .close").click()
        assert page.locator("#detail").is_hidden()
    finally:
        stop_server(server)


def test_a_phone_screen_has_no_sideways_scroll_and_keeps_the_feed_above_the_footer(browser):
    port = free_port()
    server = start_server(port, TM_RATE=20, TM_SEED=1)
    narrow = browser.new_page(viewport={"width": 375, "height": 812})
    try:
        narrow.goto(f"http://127.0.0.1:{port}/")
        narrow.wait_for_function("document.querySelectorAll('#feed .item').length >= 3")
        layout = narrow.evaluate(
            """() => ({
              scroll: document.documentElement.scrollWidth,
              width: innerWidth,
              statsShown: getComputedStyle(document.getElementById('stats')).display !== 'none',
              feedBottom: document.getElementById('ticker').getBoundingClientRect().bottom,
              footerTop: document.getElementById('foot').getBoundingClientRect().top,
            })"""
        )
        assert layout["scroll"] == layout["width"]
        assert not layout["statsShown"]
        assert layout["feedBottom"] <= layout["footerTop"]
    finally:
        narrow.close()
        stop_server(server)
