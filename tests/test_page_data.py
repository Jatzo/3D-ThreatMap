"""The page keeps its own copy of the backend's data so it works on static hosting.

These tests run that copy in Node and compare it with the backend field by field, so a change
made on one side only fails here and says which value differs. Node must be installed.
"""

import json
import re
import shutil
import subprocess
from functools import cache
from pathlib import Path

import pytest

from backend.catalog import ATTACK_TYPES, SENSORS, SOURCES
from backend.classify.taxonomy import ABSTAIN, ABSTAIN_NAME, CLASSES, DISPLAY_TYPE, KEYS
from backend.models import AttackEvent

INDEX = Path(__file__).resolve().parent.parent / "frontend" / "index.html"
DEMO_EVENTS = 500

# The data block runs in a bare context with no document, window or network, so a block that
# reaches for them throws here. Math.random is replaced with a seeded one so the run repeats.
RUNNER = r"""
const fs = require('fs');
const vm = require('vm');
const block = fs.readFileSync(0, 'utf8');
const context = vm.createContext({});
vm.runInContext(`
  let seed = 12345;
  Math.random = () => {
    seed = (seed + 0x6D2B79F5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
`, context);
vm.runInContext(block, context);
const out = vm.runInContext(`JSON.stringify({
  catalog: ThreatMapData.CATALOG,
  sources: ThreatMapData.SOURCES,
  sensors: ThreatMapData.SENSORS,
  classNames: ThreatMapData.CLASS_NAMES,
  classType: ThreatMapData.CLASS_TYPE,
  events: Array.from({ length: ${process.argv[1]} }, () => ThreatMapData.makeDemoEvent()),
})`, context);
process.stdout.write(out, 'utf8');
"""


def run_block(block: str) -> subprocess.CompletedProcess:
    node = shutil.which("node")
    assert node, "Node is needed to run the page's data block. Install Node 18 or newer."
    return subprocess.run(
        [node, "-e", RUNNER, str(DEMO_EVENTS)],
        input=block.encode("utf-8"),
        capture_output=True,
        timeout=60,
    )


@cache
def page_data() -> dict:
    html = INDEX.read_text(encoding="utf-8")
    found = re.search(r'<script id="threat-map-data">(.*?)</script>', html, re.S)
    assert found, 'frontend/index.html has no <script id="threat-map-data"> block'
    done = run_block(found.group(1))
    assert done.returncode == 0, done.stderr.decode("utf-8", "replace")[:600]
    return json.loads(done.stdout.decode("utf-8"))


def test_the_page_names_the_same_attack_types_as_the_backend():
    page = page_data()["catalog"]
    assert sorted(page) == sorted(ATTACK_TYPES)
    differences = []
    for key, backend in ATTACK_TYPES.items():
        mine = page[key]
        pairs = {
            "label": (backend.label, mine["label"]),
            "ports": (list(backend.ports), mine["ports"]),
            "service": (backend.service, mine["service"]),
            "technique": ([backend.mitre_id, backend.mitre_name], mine["mitre"]),
            "severity": (backend.severity, mine["sev"]),
            "weight": (backend.weight, mine["weight"]),
            "details": (list(backend.details), mine["details"]),
            "usernames": (list(backend.usernames), mine["users"]),
        }
        for name, (want, got) in pairs.items():
            if want != got:
                differences.append(f"attack type {key!r} {name}: backend {want!r}, page {got!r}")
        if not re.fullmatch(r"#[0-9a-f]{6}", mine["color"]):
            differences.append(
                f"attack type {key!r} colour {mine['color']!r} is not a #rrggbb value"
            )
    assert not differences, "\n".join(differences)


def test_the_page_has_the_same_source_places_and_sensors_as_the_backend():
    data = page_data()
    wanted_sources = [[s.country, s.city, s.lat, s.lng, s.weight] for s in SOURCES]
    wanted_sensors = [[s.name, s.lat, s.lng] for s in SENSORS]
    only_backend = [row for row in wanted_sources if row not in data["sources"]]
    only_page = [row for row in data["sources"] if row not in wanted_sources]
    assert not only_backend and not only_page, (
        f"source places only in the backend: {only_backend}; only on the page: {only_page}"
    )
    assert data["sources"] == wanted_sources, "source places are the same but in a different order"
    assert data["sensors"] == wanted_sensors


def test_the_page_names_every_session_class_the_way_the_backend_does():
    wanted = {c.key: c.name for c in CLASSES} | {ABSTAIN: ABSTAIN_NAME}
    assert page_data()["classNames"] == wanted


def test_each_session_class_borrows_the_same_colour_category_as_the_backend_gives_it():
    page = page_data()
    # The legend lists the classes in this order, so the order is part of the match.
    assert list(page["classType"].items()) == list(DISPLAY_TYPE.items())
    # Every key a converted event can carry has a colour on the page.
    assert list(page["classType"]) == list(KEYS)
    assert set(page["classType"].values()) <= set(page["catalog"])


def test_demo_events_are_valid_events_that_match_the_backend_catalogue():
    events = page_data()["events"]
    assert len(events) == DEMO_EVENTS
    assert {e["attack_type"] for e in events} == set(ATTACK_TYPES)
    for raw in events:
        AttackEvent.model_validate(raw)
        backend = ATTACK_TYPES[raw["attack_type"]]
        assert raw["label"] == backend.label
        assert raw["mitre"] == {"id": backend.mitre_id, "name": backend.mitre_name}
        assert raw["severity"] == backend.severity
        assert raw["service"] == backend.service
        assert raw["port"] in backend.ports
        # A template with {username} must come out with a name in it, and the name must be listed.
        user = raw["username"]
        assert (user in backend.usernames) if backend.usernames else user is None
        assert raw["detail"] in {d.replace("{username}", user or "") for d in backend.details}
    assert len({e["id"] for e in events}) == DEMO_EVENTS


def test_there_is_one_data_block_and_the_page_script_holds_no_second_copy():
    html = INDEX.read_text(encoding="utf-8")
    assert html.count('<script id="threat-map-data">') == 1
    block = re.search(r'<script id="threat-map-data">(.*?)</script>', html, re.S).group(1)
    code = re.sub(r"//.*", "", block)
    # Every function in the block, not only the ones the run calls, must stay off the page.
    assert not re.search(r"\b(document|window|location|WebSocket|localStorage)\b|\bfetch\(", code)
    rest = html.replace(block, "")
    for name in ("CATALOG", "SOURCES", "SENSORS", "CLASS_NAMES", "CLASS_TYPE", "makeDemoEvent"):
        assert not re.search(rf"\b(const|let|var|function)\s+{name}\b", rest), name


@pytest.mark.parametrize("name", ["document", "window", "fetch"])
def test_a_data_block_that_reaches_for_the_page_or_the_network_fails_the_run(name):
    done = run_block(f"const ThreatMapData = {{ use: {name}.x }};")
    assert done.returncode != 0
    assert f"{name} is not defined" in done.stderr.decode("utf-8", "replace")
