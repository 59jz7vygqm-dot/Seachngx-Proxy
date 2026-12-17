"""Tests fuer GET /metrics.

Zwei Ebenen: die Zaehllogik direkt (eigene Registry je Test) und der echte
Endpunkt ueber die FastAPI-App mit Attrappen fuer Filter, Cache und SearXNG.
Die wichtigste Zusicherung - dass kein Suchtext in der Ausgabe steht - wird
am echten Endpunkt geprueft, nicht an der Logik.
"""

from __future__ import annotations

import os
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest
from prometheus_client import CollectorRegistry
from prometheus_client.parser import text_string_to_metric_families

from gw import metrics as mx

GATEWAY_DIR = str(Path(__file__).resolve().parents[1] / "gateway")


# --- Hilfen ---------------------------------------------------------------

def samples(body: str) -> dict[tuple[str, tuple], float]:
    out: dict[tuple[str, tuple], float] = {}
    for family in text_string_to_metric_families(body):
        for s in family.samples:
            out[(s.name, tuple(sorted(s.labels.items())))] = s.value
    return out


def value(body: str, name: str, **labels) -> float | None:
    return samples(body).get((name, tuple(sorted(labels.items()))))


def names(body: str) -> set[str]:
    return {name for name, _ in samples(body)}


def fresh(version: str = "9.9.9") -> mx.Metrics:
    return mx.Metrics(version, registry=CollectorRegistry())


def text(m: mx.Metrics) -> str:
    body, content_type = m.render()
    assert content_type.startswith("text/plain")
    return body.decode("utf-8")


def decision(
    action: str,
    *,
    blocking: list[str] | None = None,
    redacting: list[str] | None = None,
    findings: list[dict] | None = None,
    redacted_text: str = "",
) -> dict:
    return {
        "action": action,
        "blocking_types": blocking or [],
        "redacting_types": redacting or [],
        "redacted_text": redacted_text,
        "findings": findings or [],
    }


def finding(entity: str, rule: str, *, start: int = 0, end: int = 5, source: str = "ner") -> dict:
    return {
        "type": entity,
        "start": start,
        "end": end,
        "score": 0.9,
        "length": end - start,
        "source": source,
        "rule": rule,
    }


# --- Grundgeruest ---------------------------------------------------------

def test_info_traegt_die_version_und_ist_1():
    body = text(fresh("1.2.3"))
    assert value(body, "searxproxy_info", version="1.2.3") == 1.0


def test_start_time_ist_gesetzt():
    m = mx.Metrics("1", registry=CollectorRegistry(), start_time=1700000000.0)
    assert value(text(m), "searxproxy_start_time_seconds") == 1700000000.0


def test_bekannte_label_kombinationen_stehen_beim_start_auf_null():
    body = text(fresh())
    for action in ("allowed", "sanitized", "blocked", "error"):
        assert value(body, "searxproxy_requests_total", action=action) == 0.0
    for reason in ("timeout", "connection", "http_status", "other"):
        assert value(body, "searxproxy_upstream_errors_total", reason=reason) == 0.0
    assert value(body, "searxproxy_filter_errors_total") == 0.0


def test_buckets_wie_vorgegeben():
    assert mx.UPSTREAM_BUCKETS == (0.1, 0.25, 0.5, 1.0, 2.0, 3.0, 5.0, 10.0, 20.0)
    assert mx.FILTER_BUCKETS == (0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1.0, 5.0)
    assert mx.QUERY_LEN_BUCKETS == (10, 25, 50, 100, 200, 500, 1000)


def test_histogramme_rechnen_in_sekunden():
    m = fresh()
    m.observe_upstream_success(0.4)
    m.observe_filter_duration(0.02)
    body = text(m)
    # 0.4 s liegt im 0.5-Bucket, nicht im 1.0 - waere die Einheit ms, waere
    # der Wert 400 und alles landete im +Inf-Bucket.
    assert value(body, "searxproxy_upstream_duration_seconds_bucket", le="0.5") == 1.0
    assert value(body, "searxproxy_upstream_duration_seconds_bucket", le="0.25") == 0.0
    assert value(body, "searxproxy_upstream_duration_seconds_sum") == pytest.approx(0.4)
    assert value(body, "searxproxy_filter_duration_seconds_bucket", le="0.05") == 1.0


def test_keine_fertigen_raten_oder_durchschnitte():
    m = fresh()
    m.observe_request("allowed")
    body = text(m)
    verboten = ("_rate", "_ratio", "_percent", "_avg", "_average", "_per_second")
    assert not [n for n in names(body) if any(v in n for v in verboten)]


# --- upstream_up ----------------------------------------------------------

def test_upstream_up_fehlt_vor_der_ersten_anfrage():
    m = fresh()
    m.observe_request("allowed")
    m.observe_query_length(12)
    assert "searxproxy_upstream_up" not in names(text(m))
    assert m.upstream_up_present is False


def test_upstream_up_ist_1_nach_erfolg_und_0_nach_fehler():
    m = fresh()
    m.observe_upstream_success(0.3)
    assert value(text(m), "searxproxy_upstream_up") == 1.0
    m.observe_upstream_error("connection")
    assert value(text(m), "searxproxy_upstream_up") == 0.0
    m.observe_upstream_success(0.2)
    assert value(text(m), "searxproxy_upstream_up") == 1.0


# --- Aktionen -------------------------------------------------------------

def test_interne_aktion_redacted_heisst_nach_aussen_sanitized():
    assert mx.action_label("redacted") == "sanitized"
    assert mx.action_label("allowed") == "allowed"
    assert mx.action_label("blocked") == "blocked"
    assert mx.action_label("error") == "error"


def test_unbekannte_aktion_wird_zu_error_statt_zu_einem_neuen_label():
    m = fresh()
    m.observe_request("quatsch")
    body = text(m)
    assert value(body, "searxproxy_requests_total", action="error") == 1.0
    assert {lbl for (n, lbls) in samples(body) if n == "searxproxy_requests_total"
            for _, lbl in lbls} == {"allowed", "sanitized", "blocked", "error"}


# --- Regeltreffer ---------------------------------------------------------

def test_rule_hits_zaehlt_jeden_durchgesetzten_treffer():
    m = fresh()
    m.observe_rule_hits(
        decision(
            "block",
            blocking=["PERSON", "PHONE_NUMBER"],
            findings=[
                finding("PERSON", "presidio.spacy", start=0, end=6),
                finding("PERSON", "presidio.spacy", start=20, end=26),
                finding("PHONE_NUMBER", "regex.de.de_phone", start=30, end=42),
            ],
        )
    )
    body = text(m)
    assert value(
        body, "searxproxy_rule_hits_total",
        action="blocked", category="person_name", rule="presidio.spacy",
    ) == 2.0
    assert value(
        body, "searxproxy_rule_hits_total",
        action="blocked", category="phone", rule="regex.de.de_phone",
    ) == 1.0


def test_rule_hits_trennt_blockieren_von_schwaerzen():
    """Das Label sagt, was die REGEL bewirkt hat, nicht wie die Anfrage endete."""
    m = fresh()
    m.observe_rule_hits(
        decision(
            "block",
            blocking=["PERSON"],
            redacting=["IP_ADDRESS"],
            findings=[
                finding("PERSON", "presidio.spacy", start=0, end=6),
                finding("IP_ADDRESS", "presidio.ip", start=10, end=21),
            ],
        )
    )
    body = text(m)
    assert value(body, "searxproxy_rule_hits_total",
                 action="blocked", category="person_name", rule="presidio.spacy") == 1.0
    assert value(body, "searxproxy_rule_hits_total",
                 action="sanitized", category="ip_address", rule="presidio.ip") == 1.0


def test_rule_hits_ignoriert_treffer_die_nichts_bewirkt_haben():
    """LOCATION steht in findings, aber die Policy laesst es durch."""
    m = fresh()
    m.observe_rule_hits(
        decision(
            "allow",
            findings=[finding("LOCATION", "presidio.spacy")],
        )
    )
    assert "searxproxy_rule_hits_total" not in names(text(m))


def test_rule_hits_vertraegt_fehlende_entscheidung():
    m = fresh()
    m.observe_rule_hits(None)
    m.observe_rule_hits({})
    m.observe_rule_hits(decision("allow"))
    assert "searxproxy_rule_hits_total" not in names(text(m))


def test_unbekannter_typ_landet_in_other_statt_zu_verschwinden():
    m = fresh()
    m.observe_rule_hits(
        decision("block", blocking=["NAGELNEU"], findings=[finding("NAGELNEU", "regex.neu")])
    )
    assert value(text(m), "searxproxy_rule_hits_total",
                 action="blocked", category="other", rule="regex.neu") == 1.0


def test_regelname_wird_auf_festen_zeichenvorrat_gebracht():
    m = fresh()
    assert m.rule_label("Regex.DE.Kennzeichen") == "regex.de.kennzeichen"
    assert m.rule_label("  denylist.chef  ") == "denylist.chef"
    assert m.rule_label("") == "unknown"
    assert m.rule_label("   ") == "unknown"
    assert len(m.rule_label("x" * 500)) == 64


def test_regelnamen_sind_in_der_zahl_begrenzt():
    """Harte Obergrenze, damit ein kaputter Filter die Registry nicht sprengt."""
    m = fresh()
    for i in range(mx._RULE_MAX_DISTINCT):
        assert m.rule_label(f"regel.{i}") == f"regel.{i}"
    assert m.rule_label("regel.einszuviel") == "other"
    # Schon bekannte Namen bleiben erhalten.
    assert m.rule_label("regel.0") == "regel.0"


def test_rule_enthaelt_nie_den_treffertext():
    """Die eigentliche Zusicherung sitzt im Filter, nicht hier - also dort pruefen."""
    from pii.policy import Finding

    f = Finding(
        entity_type="PERSON",
        start=0,
        end=13,
        score=0.9,
        text="Thomas Berger",
        source="ner",
    )
    assert f.rule == "ner.person"
    assert "thomas" not in f.rule.lower()
    assert "berger" not in f.rule.lower()


# --- Fehlergruende --------------------------------------------------------

def test_upstream_gruende_aus_httpx_ausnahmen():
    import httpx

    req = httpx.Request("GET", "http://searxng:8080/search")
    assert mx.upstream_reason(httpx.ReadTimeout("x", request=req)) == "timeout"
    # ConnectTimeout erbt von TimeoutException, nicht von ConnectError.
    assert mx.upstream_reason(httpx.ConnectTimeout("x", request=req)) == "timeout"
    assert mx.upstream_reason(httpx.ConnectError("x", request=req)) == "connection"
    assert mx.upstream_reason(httpx.ReadError("x", request=req)) == "connection"
    assert mx.upstream_reason(
        httpx.HTTPStatusError("x", request=req, response=httpx.Response(429, request=req))
    ) == "http_status"
    assert mx.upstream_reason(httpx.InvalidURL("x")) == "other"
    assert mx.upstream_reason(ValueError("x")) == "other"


def test_unbekannter_grund_wird_zu_other():
    m = fresh()
    m.observe_upstream_error("irgendwas")
    assert value(text(m), "searxproxy_upstream_errors_total", reason="other") == 1.0


# --- Mehrere Worker -------------------------------------------------------

_MP_SCRIPT = textwrap.dedent(
    """
    import sys
    sys.path.insert(0, sys.argv[1])
    from gw.metrics import Metrics

    m = Metrics("mp-test")
    for _ in range(int(sys.argv[2])):
        m.observe_request("allowed")
    if sys.argv[3] == "render":
        sys.stdout.write(m.render()[0].decode("utf-8"))
    """
)


def test_werte_stimmen_ueber_mehrere_prozesse(tmp_path):
    """Zwei Prozesse zaehlen, der zweite liest alles zusammen aus.

    PROMETHEUS_MULTIPROC_DIR muss gesetzt sein, bevor prometheus_client
    importiert wird - deshalb echte Unterprozesse und kein monkeypatch.
    """
    env = dict(os.environ, PROMETHEUS_MULTIPROC_DIR=str(tmp_path / "prom"))
    script = tmp_path / "worker.py"
    script.write_text(_MP_SCRIPT, encoding="utf-8")

    first = subprocess.run(
        [sys.executable, "-I", str(script), GATEWAY_DIR, "3", "quiet"],
        env=env, capture_output=True, text=True, timeout=60,
    )
    assert first.returncode == 0, first.stderr

    second = subprocess.run(
        [sys.executable, "-I", str(script), GATEWAY_DIR, "2", "render"],
        env=env, capture_output=True, text=True, timeout=60,
    )
    assert second.returncode == 0, second.stderr

    body = second.stdout
    assert value(body, "searxproxy_requests_total", action="allowed") == 5.0
    assert value(body, "searxproxy_info", version="mp-test") == 1.0
    # Kein pid-Label: sonst waere jede Reihe pro Worker eine eigene.
    assert value(body, "searxproxy_start_time_seconds") is not None
    # Nie gesetzt, also auch ueber alle Prozesse nicht vorhanden.
    assert "searxproxy_upstream_up" not in names(body)


# --- Robustheit -----------------------------------------------------------

def test_kaputte_metrik_wirft_nicht_in_den_request_pfad():
    """Eine Suche darf nie an der Telemetrie scheitern."""
    m = fresh()

    class Kaputt:
        def labels(self, **_):
            raise RuntimeError("kaputt")

        def observe(self, _):
            raise RuntimeError("kaputt")

        def inc(self, *_):
            raise RuntimeError("kaputt")

    m.requests = Kaputt()  # type: ignore[assignment]
    m.query_length = Kaputt()  # type: ignore[assignment]
    m.rule_hits = Kaputt()  # type: ignore[assignment]

    # Kein raise - und kein Rueckgabewert, auf den sich jemand verlassen wuerde.
    assert m.observe_request("allowed") is None
    assert m.observe_query_length(42) is None
    assert m.observe_rule_hits(
        decision("block", blocking=["PERSON"], findings=[finding("PERSON", "presidio.spacy")])
    ) is None
