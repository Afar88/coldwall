"""Local demonstration surface. It cannot reach an operator's signer or accept key material."""

from pathlib import Path
from threading import BoundedSemaphore
from typing import Annotated

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from starlette.concurrency import run_in_threadpool

from .demo import replay, try_vote
from .policy import Policy
from .scanner import scan_pins
from .wire import SPEC, TX_VERSION

STATIC = Path(__file__).parent / "static"
app = FastAPI(title="Coldwall", docs_url=None, redoc_url=None, openapi_url=None)
app.mount("/assets", StaticFiles(directory=STATIC / "assets"), name="assets")
_slots = BoundedSemaphore(4)


class VoteInput(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    netuid: int = Field(ge=1, le=65535)
    weights: list[Annotated[int, Field(ge=0, le=65535)]] = Field(min_length=3, max_length=3)


class Pins(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    pins: str = Field(min_length=1, max_length=4096)


@app.middleware("http")
async def headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self' 'unsafe-inline'; base-uri 'none'; object-src 'none'; form-action 'self'"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response


async def _body(request: Request, model):
    if request.headers.get("content-type", "").partition(";")[0] != "application/json":
        raise HTTPException(415, "Expected application/json")
    data = bytearray()
    async for part in request.stream():
        if len(data) + len(part) > 16384:
            raise HTTPException(413, "Request exceeds 16 KiB")
        data.extend(part)
    try:
        return model.model_validate_json(data)
    except ValidationError as exc:
        raise HTTPException(422, "Invalid input. Check the values and try again.") from exc


async def _run(function, *args):
    if not _slots.acquire(blocking=False):
        raise HTTPException(429, "All demo signers are busy. Retry in a moment.")
    try:
        return await run_in_threadpool(function, *args)
    except Exception:  # noqa: BLE001
        return JSONResponse({"detail": "Demo failed. No verified result available."}, status_code=503)
    finally:
        _slots.release()


@app.get("/")
async def landing():
    return FileResponse(STATIC / "index.html")


@app.get("/console")
async def console():
    return FileResponse(STATIC / "console.html")


@app.get("/api/policy")
async def policy():
    return {"policy": Policy().to_dict(), "spec": SPEC, "tx_version": TX_VERSION}


@app.post("/api/replay")
async def simulate(request: Request):
    await _body(request, Empty)
    return await _run(replay)


class Empty(BaseModel):
    model_config = ConfigDict(extra="forbid")


@app.post("/api/vote")
async def vote(request: Request):
    data = await _body(request, VoteInput)
    return await _run(try_vote, data.netuid, tuple(data.weights))


@app.post("/api/pins")
async def check_pins(request: Request):
    data = await _body(request, Pins)
    return scan_pins(data.pins).to_dict()
