"""Tests fuer den Endpunkt GET /metrics an der echten App.

Filter, Cache und SearXNG sind Attrappen - geprueft wird das Verhalten des
Gateways, nicht das des Filters. Der globale Metrics-Zaehler lebt prozessweit,
deshalb vergleichen die Tests Differenzen vor und nach einer Anfrage.
"""

from __future__ import annotations

import hashlib

import httpx
import pytest
from fastapi.testclient import TestClient

from gw import main
from gw.config import settings
from gw.telemetry import Telemetry

from test_metrics import names, samples, value

PROM_CONTENT_TYPE = "text/plain"


# --- Attrappen ------------------------------------------------------------

class FakeFilter:
    def __init__(self, decision: dict | None = None, exc: Exception | None = None) -> None:
        self.decision = decision or {
            "action": "allow",
            "blocking_types": [],
            "redacting_types": [],
            "redacted_text": "",
            "findings": [],
        }
        self.exc = exc
        self.calls: list[tuple[str, str]] = []

    async def analyze(self, text: str, language: str) -> dict:
        self.calls.append((text, language))
        if self.exc is not None:
            raise self.exc
        return self.decision


class FakeSearx:
    def __init__(self, payload: dict | None = None, exc: Exception | None = None) -> None:
        self.payload = payload or {
            "query": "x",
            "results": [{"url": "https://example.org/1", "title": "t", "content": "c"}],
        }
        self.exc = exc
        self.calls: list[str] = []

    async def search(self, query: str, params: dict) -> dict:
        self.calls.append(query)
        if self.exc is not None:
            raise self.exc
        return self.payload


class FakeCache:
    """Standard: immer Fehltreffer, damit der Upstream-Pfad durchlaufen wird."""

    def __init__(self, hit: dict | None = None) -> None:
        self.hit = hit
        self.written: list[str] = []

    async def get(self, key: str) -> dict | None:
        return self.hit

    async def set(self, key: str, value: dict) -> None:
        self.written.append(key)


def decision(action: str, *, blocking=None, redacting=None, findings=None, redacted="") -> dict:
    return {
        "action": action,
        "blocking_types": blocking or [],
        "redacting_types": redacting or [],
        "redacted_text": redacted,
        "findings": findings or [],
    }


# --- Geruest ---------------------------------------------------------------

@pytest.fixture
def client():
    """TestClient OHNE Kontextmanager: so laeuft der Lifespan nicht.

    Sonst wuerden echte Clients gegen filter:8001, searxng:8080 und Valkey
    gebaut - inklusive redis-Import, den die Testumgebung nicht hat.
    """
    main.state["telemetry"] = Telemetry(settings)  # ohne AIMON_URL = aus
    main.state["filter"] = FakeFilter()
    main.state["searx"] = FakeSearx()
    main.state["cache"] = FakeCache()
    return TestClient(main.app)


def scrape(client: TestClient) -> str:
    resp = client.get("/metrics")
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith(PROM_CONTENT_TYPE)
    return resp.text


def delta(before: str, after: str, name: str, **labels) -> float:
    a = value(before, name, **labels) or 0.0
    b = value(after, name, **labels) or 0.0
    return b - a


# --- Die vier Endergebnisse ------------------------------------------------

def test_erlaubte_anfrage(client):
    main.state["filter"] = FakeFilter(decision("allow"))
    before = scrape(client)

    resp = client.get("/search", params={"q": "aktuelle debian version"})
    assert resp.status_code == 200

    after = scrape(client)
    assert delta(before, after, "searxproxy_requests_total", action="allowed") == 1.0
    assert delta(before, after, "searxproxy_requests_total", action="blocked") == 0.0
    assert delta(before, after, "searxproxy_requests_total", action="error") == 0.0
    assert delta(before, after, "searxproxy_upstream_duration_seconds_count") == 1.0
    assert delta(before, after, "searxproxy_filter_duration_seconds_count") == 1.0
    assert delta(before, after, "searxproxy_query_length_chars_count") == 1.0
    assert value(after, "searxproxy_upstream_up") == 1.0


def test_bereinigte_anfrage(client):
    main.state["filter"] = FakeFilter(
        decision(
            "redact",
            redacting=["IP_ADDRESS"],
            redacted="server <IP_ADDRESS> neu starten",
            findings=[{
                "type": "IP_ADDRESS", "start": 7, "end": 18, "score": 0.9,
                "length": 11, "source": "pattern", "rule": "presidio.ip",
            }],
        )
    )
    before = scrape(client)

    resp = client.get("/search", params={"q": "server 192.168.10.5 neu starten"})
    assert resp.status_code == 200
    assert resp.headers["x-privacy-filter"] == "redact"
    # Nach draussen ging die geschwaerzte Fassung.
    assert main.state["searx"].calls == ["server <IP_ADDRESS> neu starten"]

    after = scrape(client)
    assert delta(before, after, "searxproxy_requests_total", action="sanitized") == 1.0
    assert delta(before, after, "searxproxy_requests_total", action="allowed") == 0.0
    assert delta(
        before, after, "searxproxy_rule_hits_total",
        action="sanitized", category="ip_address", rule="presidio.ip",
    ) == 1.0


def test_blockierte_anfrage(client):
    main.state["filter"] = FakeFilter(
        decision(
            "block",
            blocking=["PERSON", "PHONE_NUMBER"],
            redacted="telefonnummer von <PERSON> <PHONE_NUMBER>",
            findings=[
                {"type": "PERSON", "start": 18, "end": 31, "score": 0.95,
                 "length": 13, "source": "ner", "rule": "presidio.spacy"},
                {"type": "PHONE_NUMBER", "start": 32, "end": 44, "score": 1.0,
                 "length": 12, "source": "pattern", "rule": "regex.de.de_phone"},
            ],
        )
    )
    before = scrape(client)

    resp = client.get("/search", params={"q": "telefonnummer von thomas berger 0171 2345678"})
    assert resp.status_code == 200
    assert resp.headers["x-privacy-filter"] == "blocked"
    # Nichts ging nach draussen.
    assert main.state["searx"].calls == []

    after = scrape(client)
    assert delta(before, after, "searxproxy_requests_total", action="blocked") == 1.0
    assert delta(before, after, "searxproxy_rule_hits_total",
                 action="blocked", category="person_name", rule="presidio.spacy") == 1.0
    assert delta(before, after, "searxproxy_rule_hits_total",
                 action="blocked", category="phone", rule="regex.de.de_phone") == 1.0
    # Eine blockierte Anfrage erreicht SearXNG nie - keine Upstream-Messung.
    assert delta(before, after, "searxproxy_upstream_duration_seconds_count") == 0.0


def test_ausfall_von_searxng(client):
    main.state["searx"] = FakeSearx(
        exc=httpx.ConnectError("All connection attempts failed")
    )
    before = scrape(client)

    resp = client.get("/search", params={"q": "wetter morgen"})
    assert resp.status_code == 502

    after = scrape(client)
    assert delta(before, after, "searxproxy_upstream_errors_total", reason="connection") == 1.0
    assert delta(before, after, "searxproxy_upstream_errors_total", reason="timeout") == 0.0
    assert delta(before, after, "searxproxy_requests_total", action="error") == 1.0
    assert value(after, "searxproxy_upstream_up") == 0.0
    # Die Antwortzeit eines gescheiterten Aufrufs ist keine Antwortzeit.
    assert delta(before, after, "searxproxy_upstream_duration_seconds_count") == 0.0


def test_timeout_von_searxng_wird_als_timeout_gezaehlt(client):
    req = httpx.Request("GET", "http://searxng:8080/search")
    main.state["searx"] = FakeSearx(exc=httpx.ReadTimeout("zu lang", request=req))
    before = scrape(client)

    assert client.get("/search", params={"q": "wetter morgen"}).status_code == 502

    after = scrape(client)
    assert delta(before, after, "searxproxy_upstream_errors_total", reason="timeout") == 1.0


def test_ausfall_des_filters(client):
    main.state["filter"] = FakeFilter(
        exc=httpx.ConnectError("All connection attempts failed")
    )
    before = scrape(client)

    resp = client.get("/search", params={"q": "irgendwas harmloses"})
    assert resp.status_code == 503
    # fail closed: ohne Filter wird nicht gesucht.
    assert main.state["searx"].calls == []

    after = scrape(client)
    assert delta(before, after, "searxproxy_filter_errors_total") == 1.0
    assert delta(before, after, "searxproxy_requests_total", action="error") == 1.0
    assert delta(before, after, "searxproxy_filter_duration_seconds_count") == 0.0


def test_cache_treffer_misst_keine_upstream_zeit(client):
    main.state["filter"] = FakeFilter(decision("allow"))
    main.state["cache"] = FakeCache(hit={"query": "x", "number_of_results": 3, "results": []})
    before = scrape(client)

    resp = client.get("/search", params={"q": "aktuelle debian version"})
    assert resp.status_code == 200
    assert main.state["searx"].calls == []

    after = scrape(client)
    assert delta(before, after, "searxproxy_requests_total", action="allowed") == 1.0
    assert delta(before, after, "searxproxy_upstream_duration_seconds_count") == 0.0


def test_zu_lange_anfrage_zaehlt_als_fehler(client):
    before = scrape(client)
    resp = client.get("/search", params={"q": "x" * (settings.max_query_len + 1)})
    assert resp.status_code == 413
    after = scrape(client)
    assert delta(before, after, "searxproxy_requests_total", action="error") == 1.0
    assert delta(before, after, "searxproxy_filter_duration_seconds_count") == 0.0


# --- Der Abruf selbst ------------------------------------------------------

def test_abruf_zaehlt_nicht_als_suchanfrage_und_fragt_searxng_nicht(client):
    main.state["searx"] = FakeSearx(exc=AssertionError("SearXNG darf hier nie gefragt werden"))
    before = scrape(client)
    scrape(client)
    scrape(client)
    after = scrape(client)

    for action in ("allowed", "sanitized", "blocked", "error"):
        assert delta(before, after, "searxproxy_requests_total", action=action) == 0.0
    assert delta(before, after, "searxproxy_query_length_chars_count") == 0.0
    assert main.state["searx"].calls == []


def test_metrics_ist_eine_eigene_route_und_geht_nie_an_searxng(client):
    """Zur Sicherheit auch strukturell: /metrics ist nicht /search."""
    paths = {route.path for route in main.app.routes}
    assert "/metrics" in paths
    assert main.state["filter"].calls == []


def test_endpunkt_liefert_das_prometheus_textformat(client):
    body = scrape(client)
    assert "# TYPE searxproxy_requests_total counter" in body
    assert "# TYPE searxproxy_upstream_duration_seconds histogram" in body
    assert "# TYPE searxproxy_info gauge" in body
    vorhanden = names(body)
    for name in (
        "searxproxy_info",
        "searxproxy_start_time_seconds",
        "searxproxy_requests_total",
        "searxproxy_filter_errors_total",
        "searxproxy_upstream_errors_total",
        "searxproxy_upstream_duration_seconds_bucket",
        "searxproxy_filter_duration_seconds_bucket",
        "searxproxy_query_length_chars_bucket",
    ):
        assert name in vorhanden, name


# --- Datenschutz -----------------------------------------------------------

PROBE = "xylophonia zebrakaktus 7f3a9c"


def test_kein_suchtext_in_metrics(client):
    """Die zentrale Zusicherung: nichts aus der Anfrage taucht in /metrics auf.

    Durchgespielt werden alle vier Pfade. Die Suchtexte bestehen bewusst nur
    aus Kunstwoertern - so kann jedes einzelne Wort geprueft werden, ohne
    dass ein Alltagswort aus einem HELP-Text den Test verfaelscht. Geprueft
    wird der Rohtext der Antwort, nicht nur einzelne Labels.
    """
    probes = {
        "allow": f"{PROBE} quarzflimmern",
        "redact": f"{PROBE} 192.168.10.5",
        "block": f"{PROBE} bergmoorhausen 0171-2345678",
        "error": f"{PROBE} knisterbohne",
    }

    main.state["filter"] = FakeFilter(decision("allow"))
    client.get("/search", params={"q": probes["allow"]})

    main.state["filter"] = FakeFilter(
        decision("redact", redacting=["IP_ADDRESS"], redacted=f"{PROBE} mit <IP_ADDRESS>",
                 findings=[{"type": "IP_ADDRESS", "start": 0, "end": 11, "score": 0.9,
                            "length": 11, "source": "pattern", "rule": "presidio.ip"}])
    )
    client.get("/search", params={"q": probes["redact"]})

    main.state["filter"] = FakeFilter(
        decision("block", blocking=["PERSON"], redacted=f"{PROBE} <PERSON>",
                 findings=[{"type": "PERSON", "start": 0, "end": 13, "score": 0.95,
                            "length": 13, "source": "ner", "rule": "presidio.spacy"}])
    )
    client.get("/search", params={"q": probes["block"]})

    main.state["filter"] = FakeFilter(decision("allow"))
    main.state["searx"] = FakeSearx(exc=httpx.ConnectError("weg"))
    client.get("/search", params={"q": probes["error"]})

    body = scrape(client)
    lower = body.lower()

    # 1) Kein Klartext, weder ganz noch in Teilen.
    assert "xylophonia" not in lower
    assert "zebrakaktus" not in lower
    assert "7f3a9c" not in lower
    for probe in probes.values():
        assert probe.lower() not in lower
        for wort in probe.split():
            assert wort.lower() not in lower

    # 2) Auch nicht geschwaerzt.
    assert "<person>" not in lower
    assert "<ip_address>" not in lower

    # 3) Auch nicht als Hash. Ein Hash ist bei kurzen Anfragen
    #    durchprobierbar und deshalb hier gar nicht vorgesehen.
    for probe in probes.values():
        assert hashlib.sha256(probe.encode("utf-8")).hexdigest() not in lower
        assert hashlib.sha256(probe.encode("utf-8")).hexdigest()[:16] not in lower

    # 4) Keine Treffertexte, keine IP, keine Kennungen.
    assert "thomas" not in lower
    assert "berger" not in lower
    assert "192.168.10.5" not in body
    assert "0171" not in body

    # 5) Keine Client-Merkmale. 'localhost'/'testclient' kaeme nur ueber
    #    Request-Header oder Peer-Adresse hinein.
    assert "testclient" not in lower
    assert "127.0.0.1" not in body
    assert "client_id" not in lower
    assert "session" not in lower
    assert "user" not in lower

    # 6) Die Labels tragen ausschliesslich feste Werte.
    erlaubt = {"version", "action", "reason", "category", "rule", "le"}
    for _, labels in samples(body):
        assert {k for k, _ in labels} <= erlaubt


def test_labels_tragen_nur_werte_aus_der_festen_menge(client):
    body = scrape(client)
    for name, labels in samples(body):
        for key, val in labels:
            if key == "action":
                assert val in ("allowed", "sanitized", "blocked", "error")
            if key == "reason":
                assert val in ("timeout", "connection", "http_status", "other")
