"""FastAPI app: streams attack events (simulated or replayed) over a WebSocket and serves the UI."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import math
import os
from collections import Counter, deque
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Query, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse

from .models import AttackEvent
from .sources import EventSource, ReplaySource, SimulatorSource

FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"
RECENT_MAX = 200
# A client that cannot take a message in this time is dropped, so one slow reader
# cannot hold up the others.
SEND_TIMEOUT_SECONDS = 5
logger = logging.getLogger(__name__)


class Hub:
    """Tracks connected WebSocket clients plus rolling stats about recent events."""

    def __init__(self) -> None:
        self.clients: set[WebSocket] = set()
        self.recent: deque[AttackEvent] = deque(maxlen=RECENT_MAX)
        self.by_country: Counter[str] = Counter()
        self.by_type: Counter[str] = Counter()
        self.total = 0
        self.source_failed = False

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        self.clients.add(ws)

    def disconnect(self, ws: WebSocket) -> None:
        self.clients.discard(ws)

    def record(self, event: AttackEvent) -> None:
        self.recent.append(event)
        self.by_country[event.src.country] += 1
        self.by_type[event.attack_type] += 1
        self.total += 1

    async def broadcast(self, event: AttackEvent) -> None:
        if not self.clients:
            return
        payload = event.model_dump_json()
        clients = list(self.clients)
        results = await asyncio.gather(
            *(asyncio.wait_for(ws.send_text(payload), SEND_TIMEOUT_SECONDS) for ws in clients),
            return_exceptions=True,
        )
        dropped = [
            ws for ws, result in zip(clients, results, strict=True) if isinstance(result, Exception)
        ]
        for ws in dropped:
            self.disconnect(ws)
        await asyncio.gather(*(self._close(ws) for ws in dropped))

    async def _close(self, ws: WebSocket) -> None:
        with contextlib.suppress(Exception):
            await asyncio.wait_for(ws.close(), SEND_TIMEOUT_SECONDS)


def _number(name: str, default: str | None, kind: type, example: str) -> int | float | None:
    """A numeric setting, or an error that names the setting and gives an example."""
    raw = os.getenv(name, default)
    if raw is None:
        return None
    try:
        value = kind(raw)
        if kind is float and not math.isfinite(value):
            raise ValueError
    except ValueError:
        what = "a whole number" if kind is int else "a number"
        raise ValueError(
            f"{name} must be {what}, for example {name}={example}. It is {raw!r}."
        ) from None
    return value


def build_source(rate: float | None, seed: int | None) -> EventSource:
    """Pick the event source from TM_SOURCE. Any bad setting stops the server at start-up."""
    kind = os.getenv("TM_SOURCE", "sim")
    if kind == "sim":
        rate = rate if rate is not None else _number("TM_RATE", "2.0", float, "2.0")
        if seed is None and os.getenv("TM_SEED", "") != "":
            seed = _number("TM_SEED", None, int, "1")
        return SimulatorSource(rate, seed)
    if kind == "replay":
        path = os.getenv("TM_REPLAY_FILE")
        if not path:
            raise ValueError(
                "TM_SOURCE=replay needs TM_REPLAY_FILE, the path of a file made by "
                "tools/convert_cyberlab.py."
            )
        return ReplaySource(Path(path), _number("TM_REPLAY_SPEED", "1.0", float, "10"))
    raise ValueError(f"TM_SOURCE must be 'sim' or 'replay', not {kind!r}.")


def create_app(
    rate: float | None = None, seed: int | None = None, source: EventSource | None = None
) -> FastAPI:
    source = source or build_source(rate, seed)
    hub = Hub()

    async def produce() -> None:
        try:
            async for event in source.stream():
                hub.record(event)
                await hub.broadcast(event)
        except Exception:
            # The server keeps running, so /api/health has to say the feed has stopped.
            hub.source_failed = True
            logger.exception("The event source stopped, so no more events will be sent.")

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        task = asyncio.create_task(produce())
        try:
            yield
        finally:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task

    app = FastAPI(title="Threat Map", version="0.1.0", lifespan=lifespan)

    @app.get("/api/health")
    async def health() -> dict:
        health = {
            "status": "degraded" if hub.source_failed else "ok",
            "mode": source.mode,
            "clients": len(hub.clients),
            "events_total": hub.total,
        }
        if hub.source_failed:
            health["detail"] = "The event source stopped. See the server log."
        return health

    @app.get("/api/stats")
    async def stats() -> dict:
        return {
            "events_total": hub.total,
            "top_countries": hub.by_country.most_common(10),
            "by_attack_type": dict(hub.by_type),
            "clients": len(hub.clients),
        }

    @app.get("/api/events/recent")
    async def recent(limit: int = Query(50, ge=1, le=RECENT_MAX)) -> list[AttackEvent]:
        return list(hub.recent)[-limit:][::-1]

    @app.websocket("/ws")
    async def ws_endpoint(ws: WebSocket) -> None:
        await hub.connect(ws)
        try:
            while True:
                await ws.receive_text()  # we only push; this just detects disconnects
        except WebSocketDisconnect:
            pass
        finally:
            hub.disconnect(ws)

    @app.get("/")
    async def index() -> FileResponse:
        return FileResponse(FRONTEND_DIR / "index.html")

    return app


def __getattr__(name: str) -> FastAPI:
    """Build `app` when uvicorn asks for it, so importing this module never reads TM_ settings."""
    if name != "app":
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    built = create_app()
    globals()["app"] = built
    return built
