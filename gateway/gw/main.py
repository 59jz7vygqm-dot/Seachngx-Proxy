"""Privacy-Gateway vor SearXNG.

Spricht nach aussen die SearXNG-JSON-API, damit OpenWebUI es ohne Anpassung
als Suchmaschine verwenden kann. Nach innen: Filter -> Cache -> SearXNG.
Der Container hat selbst keinen Weg ins Internet (siehe docker-compose.yml).
"""

from __future__ import annotations

import time
import uuid
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse, Response

from .cache import Cache, cache_key
from .clients import FilterClient, SearxClient
from .config import settings
from .logging_setup import emit, query_for_log, setup
from .metrics import Metrics, upstream_reason
from .responses import block_response, empty_response
from .sanitize import sanitize_results
from .telemetry import (
    ACTION_ALLOWED,
    ACTION_BLOCKED,
    ACTION_ERROR,
    ACTION_REDACTED,
    Telemetry,
)

setup()
settings.validate()

state: dict = {}

# Bewusst beim Import und nicht im Lifespan: start_time_seconds soll den
# Prozessstart nennen, und /metrics soll auch dann antworten, wenn der
# Lifespan noch laeuft oder ein Backend fehlt. Prometheus-Metriken sind
# ohnehin prozessweit, ein Objekt pro Prozess ist also richtig.
metrics = Metrics(settings.version)


@asynccontextmanager
async def lifespan(_: FastAPI):
    state["filter"] = FilterClient(settings.filter_url, settings.filter_timeout)
    state["searx"] = SearxClient(settings.searx_url, settings.upstream_timeout)
    state["cache"] = Cache(settings.valkey_url, settings.cache_ttl)
    state["telemetry"] = Telemetry(settings)
    await state["telemetry"].start()
    emit(
        "gateway.start",
        block_response=settings.block_response,
        log_queries=settings.log_queries,
        cache_ttl=settings.cache_ttl,
        telemetry=state["telemetry"].enabled,
    )
    yield
    await state["telemetry"].stop()
    await state["filter"].close()
    await state["searx"].close()
    await state["cache"].close()


app = FastAPI(
    title="SearXNG Privacy Gateway",
    version="1.0.0",
    docs_url=None,
    redoc_url=None,
    lifespan=lifespan,
)


@app.get("/healthz")
async def healthz() -> dict:
    return {
        "status": "ok",
        "filter": await state["filter"].healthy(),
        "searxng": await state["searx"].healthy(),
        "telemetry": state["telemetry"].status(),
    }


@app.get("/metrics")
def metrics_endpoint() -> Response:
    """Prometheus-Endpunkt. Wird vom Proxy selbst beantwortet.

    Bewusst kein 'async def': generate_latest() ist synchron, und bei
    mehreren Workern liest es mmap-Dateien von der Platte. Als normales 'def'
    laeuft das im Threadpool und blockiert nicht die Event-Loop, in der
    gleichzeitig Suchanfragen haengen.

    Der Abruf liest nur Werte. Er zaehlt nicht als Suchanfrage, geht nicht an
    den Filter und loest keine Anfrage an SearXNG aus.
    """
    body, content_type = metrics.render()
    return Response(content=body, media_type=content_type)


def _action_of(decision: dict) -> str:
    """Filter-Aktion auf die Telemetrie-Aktion abbilden.

    'allow' und 'redact' heissen beide: die Anfrage ging raus. Der
    Unterschied ist, ob sie dabei veraendert wurde.
    """
    return ACTION_REDACTED if decision.get("action") == "redact" else ACTION_ALLOWED


async def _handle(
    q: str,
    params: dict,
    request_id: str,
) -> JSONResponse:
    t0 = time.perf_counter()

    tel: Telemetry = state["telemetry"]

    q = (q or "").strip()
    # Einmal pro Anfrage, vor allen Verzweigungen. Die Laenge ist die einzige
    # Eigenschaft der Anfrage, die in die Metriken geht.
    metrics.observe_query_length(len(q))

    if not q:
        # Zaehlt als durchgelassen: nichts gefiltert, nichts verschickt.
        tel.record(ACTION_ALLOWED, query="")
        metrics.observe_request(ACTION_ALLOWED)
        return JSONResponse(empty_response(""))
    if len(q) > settings.max_query_len:
        emit("gateway.reject", request_id=request_id, reason="query_too_long", length=len(q))
        tel.record(
            ACTION_ERROR,
            query=q,
            category="request_rejected",
            rule="gateway.max_query_len",
        )
        metrics.observe_request(ACTION_ERROR)
        raise HTTPException(status_code=413, detail="Suchanfrage zu lang")

    language = params.get("language") or settings.default_language
    lang_code = str(language).split("-")[0].lower()

    # 1) Filter. Faellt er aus, wird NICHT gesucht - fail closed.
    t_filter = time.perf_counter()
    try:
        decision = await state["filter"].analyze(q, lang_code)
    except (httpx.HTTPError, ValueError) as exc:
        emit("gateway.filter_unavailable", request_id=request_id, error=str(exc))
        tel.record(
            ACTION_ERROR,
            query=q,
            category="filter_unavailable",
            rule="filter.unavailable",
        )
        # Keine Dauer messen: ein fehlgeschlagener Aufruf ist keine Filterung,
        # und ein Timeout wuerde das Histogramm nach oben ziehen.
        metrics.observe_filter_error()
        metrics.observe_request(ACTION_ERROR)
        raise HTTPException(
            status_code=503,
            detail="Datenschutzfilter nicht erreichbar - Suche abgebrochen",
        ) from exc
    metrics.observe_filter_duration(time.perf_counter() - t_filter)
    metrics.observe_rule_hits(decision)

    redacted = decision.get("redacted_text", "")
    log_query = query_for_log(q, redacted, settings.log_queries)
    finding_types = sorted({f["type"] for f in decision.get("findings", [])})

    # 2) Blockieren oder weitergeben.
    if decision.get("action") == "block":
        blocking = decision.get("blocking_types", [])
        emit(
            "gateway.blocked",
            request_id=request_id,
            query=log_query,
            blocking_types=blocking,
            duration_ms=round((time.perf_counter() - t0) * 1000, 1),
        )
        tel.record(ACTION_BLOCKED, query=q, decision=decision)
        metrics.observe_request(ACTION_BLOCKED)
        payload = block_response(redacted, blocking, settings.block_response)
        status = 422 if settings.block_response == "error" else 200
        return JSONResponse(
            payload,
            status_code=status,
            headers={"X-Privacy-Filter": "blocked", "X-Request-Id": request_id},
        )

    # Ab hier verlaesst nur noch 'outbound' den Stack. Bei action=redact ist
    # das die geschwaerzte Fassung, nicht das Original.
    outbound = redacted if decision.get("action") == "redact" else q

    # 3) Cache.
    key = cache_key(outbound, params)
    cached = await state["cache"].get(key)
    if cached is not None:
        emit(
            "gateway.hit",
            request_id=request_id,
            query=log_query,
            cache="hit",
            findings=finding_types or None,
            results=cached.get("number_of_results"),
            duration_ms=round((time.perf_counter() - t0) * 1000, 1),
        )
        # Cache-Treffer: kein Upstream-Aufruf, also auch keine Upstream-Latenz
        # und kein neuer Wert fuer upstream_up.
        tel.record(_action_of(decision), query=q, decision=decision)
        metrics.observe_request(_action_of(decision))
        return JSONResponse(
            cached, headers={"X-Privacy-Filter": "cache", "X-Request-Id": request_id}
        )

    # 4) Upstream.
    t_up = time.perf_counter()
    try:
        raw = await state["searx"].search(outbound, params)
    except httpx.HTTPError as exc:
        latency = (time.perf_counter() - t_up) * 1000
        status = getattr(getattr(exc, "response", None), "status_code", None)
        emit(
            "gateway.upstream_error",
            request_id=request_id,
            status=status,
            error=str(exc),
        )
        tel.record(
            _action_of(decision),
            query=q,
            decision=decision,
            upstream_latency_ms=latency,
            upstream_status=status,
        )
        tel.upstream_failure(
            query=q,
            status=status,
            latency_ms=latency,
            reason=type(exc).__name__,
        )
        # Fuer Prometheus ist das Endergebnis dieser Anfrage ein Fehler: der
        # Aufrufer bekommt 502. Die aimonitor-Meldung zaehlt sie weiter als
        # allowed/redacted, damit dort die Identitaet
        # allowed + blocked + redacted + errors = requests aufgeht. Die beiden
        # Zahlen unterscheiden sich also absichtlich.
        metrics.observe_upstream_error(upstream_reason(exc))
        metrics.observe_request(ACTION_ERROR)
        raise HTTPException(status_code=502, detail="SearXNG nicht erreichbar") from exc

    upstream_seconds = time.perf_counter() - t_up
    upstream_ms = upstream_seconds * 1000
    metrics.observe_upstream_success(upstream_seconds)
    payload = sanitize_results(raw, settings.max_results, settings.max_content_len)
    payload["query"] = outbound

    # Leere Ergebnisse NICHT cachen. Sie entstehen fast immer durch eine
    # voruebergehende Stoerung - Rate-Limit einer Engine, Captcha-Wall,
    # Egress kurz weg. Gecacht blieben sie die volle TTL kleben, und der
    # Nutzer sieht weiter nichts, obwohl die Stoerung laengst vorbei ist.
    if payload["number_of_results"] > 0:
        await state["cache"].set(key, payload)

    emit(
        "gateway.hit",
        request_id=request_id,
        query=log_query,
        cache="miss",
        action=decision.get("action"),
        findings=finding_types or None,
        results=payload["number_of_results"],
        duration_ms=round((time.perf_counter() - t0) * 1000, 1),
        upstream_ms=round(upstream_ms, 1),
    )
    tel.record(
        _action_of(decision),
        query=q,
        decision=decision,
        upstream_latency_ms=upstream_ms,
        upstream_status=200,
    )
    metrics.observe_request(_action_of(decision))
    return JSONResponse(
        payload,
        headers={
            "X-Privacy-Filter": decision.get("action", "allow"),
            "X-Request-Id": request_id,
        },
    )


def _collect_params(src) -> dict:
    return {
        "categories": src.get("categories"),
        "engines": src.get("engines"),
        "language": src.get("language"),
        "pageno": src.get("pageno"),
        "time_range": src.get("time_range"),
        "safesearch": src.get("safesearch"),
    }


@app.get("/search")
async def search_get(request: Request, q: str = Query(default="")) -> JSONResponse:
    request_id = uuid.uuid4().hex[:12]
    return await _handle(q, _collect_params(request.query_params), request_id)


@app.post("/search")
async def search_post(request: Request) -> JSONResponse:
    request_id = uuid.uuid4().hex[:12]
    ctype = request.headers.get("content-type", "")
    if ctype.startswith("application/json"):
        body = await request.json()
    else:
        body = dict(await request.form())
    q = str(body.get("q", ""))
    return await _handle(q, _collect_params(body), request_id)
