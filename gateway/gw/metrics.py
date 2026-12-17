"""Prometheus-Metriken des Gateways (Pull ueber GET /metrics).

Zweite, unabhaengige Senke neben der Meldung an aimonitor. Die beiden teilen
sich bewusst keinen Zustand: aimonitor bekommt kumulative Zaehler plus
einzelne Eingriffe per Push, Prometheus holt sich reine Zaehler per Pull.
Das Verhalten der aimonitor-Meldung aendert sich dadurch nicht.

Datenschutz, dieselben Regeln wie dort und nicht verhandelbar:

* In keiner Metrik und in keinem Label steht Suchtext - weder im Original
  noch geschwaerzt, noch als Hash. Ein Hash ist bei kurzen Suchanfragen
  durchprobierbar und damit kein Schutz. Deshalb gibt es hier anders als in
  der aimonitor-Meldung gar keinen Query-Hash.
* Keine Treffertexte, keine Client-IPs, keine Benutzernamen, keine
  Session-IDs.
* Labels tragen ausschliesslich feste Werte aus Code oder Konfiguration:
  die vier Aktionen, die Kategorien aus categories.py und die Regelnamen
  des Filters.

Vom Suchtext bleibt genau eine Zahl uebrig: seine Laenge in Zeichen, als
Histogramm ueber alle Anfragen. Daraus laesst sich kein Inhalt rekonstruieren.
"""

from __future__ import annotations

import functools
import json
import logging
import os
import re
import threading
import time
from typing import Any, Callable, TypeVar

from prometheus_client import (
    CONTENT_TYPE_LATEST,
    CollectorRegistry,
    Counter,
    Gauge,
    Histogram,
    disable_created_metrics,
    generate_latest,
)

from .categories import category_for
from .telemetry import (
    ACTION_ALLOWED,
    ACTION_BLOCKED,
    ACTION_ERROR,
    ACTION_REDACTED,
)

# Die _created-Zeitreihen, die der Client sonst zu jedem Counter mitliefert,
# sagen hier nichts, was searxproxy_start_time_seconds nicht schon sagt. Aus,
# damit /metrics kurz bleibt. Der Aufruf wirkt prozessweit.
disable_created_metrics()

log = logging.getLogger("gateway.metrics")

NS = "searxproxy"

_F = TypeVar("_F", bound=Callable[..., None])


def _never_fails(fn: _F) -> _F:
    """Eine kaputte Metrik darf keine Suche kosten.

    Geloggt wird nur der Name der Ausnahme, nicht ihr Text: der koennte einen
    Label-Wert enthalten, und ins lokale Log gehoert nichts, was nicht auch
    in die Metrik duerfte.
    """

    @functools.wraps(fn)
    def wrapper(self, *args, **kwargs):
        try:
            return fn(self, *args, **kwargs)
        except Exception as exc:
            log.warning(
                json.dumps(
                    {
                        "event": "metrics.record_failed",
                        "metric": fn.__name__,
                        "error": type(exc).__name__,
                    }
                )
            )
            return None

    return wrapper  # type: ignore[return-value]

# --- Label-Werte ----------------------------------------------------------
# Diese Listen sind die vollstaendige, feste Menge. Alles, was hier nicht
# steht, kann auch nicht als Label auftauchen.

ALLOWED = "allowed"
SANITIZED = "sanitized"
BLOCKED = "blocked"
ERROR = "error"
ACTIONS = (ALLOWED, SANITIZED, BLOCKED, ERROR)

REASON_TIMEOUT = "timeout"
REASON_CONNECTION = "connection"
REASON_HTTP_STATUS = "http_status"
REASON_OTHER = "other"
UPSTREAM_REASONS = (
    REASON_TIMEOUT,
    REASON_CONNECTION,
    REASON_HTTP_STATUS,
    REASON_OTHER,
)

# Intern heisst die Aktion weiter 'redacted' (so steht sie in der
# aimonitor-Meldung und in den Logs). Nach aussen heisst sie 'sanitized'.
# Umbenannt wird genau hier, damit nichts Bestehendes angefasst werden muss.
_LABEL_BY_ACTION = {
    ACTION_ALLOWED: ALLOWED,
    ACTION_REDACTED: SANITIZED,
    ACTION_BLOCKED: BLOCKED,
    ACTION_ERROR: ERROR,
}

# --- Buckets --------------------------------------------------------------
# Einheit Sekunden, nicht Millisekunden. +Inf haengt der Client selbst an.

UPSTREAM_BUCKETS = (0.1, 0.25, 0.5, 1.0, 2.0, 3.0, 5.0, 10.0, 20.0)
FILTER_BUCKETS = (0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1.0, 5.0)
QUERY_LEN_BUCKETS = (10, 25, 50, 100, 200, 500, 1000)

# --- Regelnamen -----------------------------------------------------------
# Dass in 'rule' kein Suchtext steht, garantiert der Filter: Finding.rule
# wird aus Quelle und Entity-Typ gebildet oder ist ein fester Literal aus
# der policy.yml. Die Saeuberung hier ist ein zweiter Zaun gegen
# Label-Explosion, falls eine kuenftige Filter-Version etwas anderes
# zurueckgibt - nicht die eigentliche Zusicherung.
_RULE_CHARS = re.compile(r"[^a-z0-9._:-]+")
_RULE_MAX_LEN = 64
_RULE_MAX_DISTINCT = 200


def action_label(action: str) -> str:
    """Interne Aktion auf den Label-Wert abbilden."""
    return _LABEL_BY_ACTION.get(action, ERROR)


def upstream_reason(exc: BaseException) -> str:
    """Fehler von SearXNG einem der vier festen Gruende zuordnen."""
    try:
        import httpx
    except ImportError:  # pragma: no cover - im Image immer vorhanden
        return REASON_OTHER

    # Reihenfolge zaehlt: httpx.ConnectTimeout erbt von TimeoutException,
    # nicht von ConnectError. Ein Verbindungsaufbau, der in den Timeout
    # laeuft, ist hier 'timeout'.
    if isinstance(exc, httpx.TimeoutException):
        return REASON_TIMEOUT
    if isinstance(exc, httpx.HTTPStatusError):
        return REASON_HTTP_STATUS
    if isinstance(exc, (httpx.ConnectError, httpx.NetworkError)):
        return REASON_CONNECTION
    return REASON_OTHER


class Metrics:
    """Haelt die Registry und die Zaehler eines Prozesses.

    Alle Beobachtungsmethoden werden im Request-Pfad aufgerufen und werfen
    nie. Eine kaputte Metrik darf keine Suche kosten.
    """

    def __init__(
        self,
        version: str,
        *,
        registry: CollectorRegistry | None = None,
        start_time: float | None = None,
    ) -> None:
        # Mehrere uvicorn-Worker: jeder Prozess schreibt in mmap-Dateien,
        # eingesammelt wird beim Abruf ueber alle Dateien. Ohne die Variable
        # laeuft alles in einem Prozess - so wie das Image es startet.
        self.multiproc_dir = os.getenv("PROMETHEUS_MULTIPROC_DIR", "").strip()
        if self.multiproc_dir:
            os.makedirs(self.multiproc_dir, exist_ok=True)

        self._registry = CollectorRegistry() if registry is None else registry
        self._lock = threading.Lock()
        self._upstream_up: Gauge | None = None
        self._rules_seen: set[str] = set()

        self.info = Gauge(
            f"{NS}_info",
            "Version des Proxys. Wert immer 1.",
            ["version"],
            registry=self._registry,
            multiprocess_mode="mostrecent",
        )
        self.info.labels(version=version).set(1)

        self.start_time = Gauge(
            f"{NS}_start_time_seconds",
            "Start des Prozesses als Unix-Zeit.",
            registry=self._registry,
            # Bei mehreren Workern der aelteste Start - also der des Dienstes.
            multiprocess_mode="min",
        )
        self.start_time.set(time.time() if start_time is None else start_time)

        self.requests = Counter(
            f"{NS}_requests_total",
            "Suchanfragen, je Anfrage genau einmal, nach Endergebnis.",
            ["action"],
            registry=self._registry,
        )

        self.rule_hits = Counter(
            f"{NS}_rule_hits_total",
            # 'action' sagt, was die REGEL bewirkt hat, nicht wie die Anfrage
            # endete. Eine blockierte Anfrage, in der zusaetzlich geschwaerzt
            # wurde, zaehlt in beide. Die Summe hier ist deshalb nicht die
            # Zahl der Anfragen.
            "Treffer je Filterregel. Mehrere pro Anfrage moeglich.",
            ["action", "category", "rule"],
            registry=self._registry,
        )

        self.filter_errors = Counter(
            f"{NS}_filter_errors_total",
            "Fehlgeschlagene Aufrufe des Filters. Danach wird nicht gesucht.",
            registry=self._registry,
        )

        self.upstream_errors = Counter(
            f"{NS}_upstream_errors_total",
            "Fehlgeschlagene Anfragen an SearXNG.",
            ["reason"],
            registry=self._registry,
        )

        self.upstream_duration = Histogram(
            f"{NS}_upstream_duration_seconds",
            "Antwortzeit von SearXNG. Nur erfolgreiche Anfragen.",
            registry=self._registry,
            buckets=UPSTREAM_BUCKETS,
        )

        self.filter_duration = Histogram(
            f"{NS}_filter_duration_seconds",
            "Dauer der Filterung. Nur erfolgreiche Aufrufe.",
            registry=self._registry,
            buckets=FILTER_BUCKETS,
        )

        self.query_length = Histogram(
            f"{NS}_query_length_chars",
            "Laenge der Suchanfrage in Zeichen.",
            registry=self._registry,
            buckets=QUERY_LEN_BUCKETS,
        )

        # Bekannte Label-Kombinationen mit 0 anlegen, damit der erste Treffer
        # sichtbar ist und nicht als Reihe aus dem Nichts auftaucht.
        for action in ACTIONS:
            self.requests.labels(action=action)
        for reason in UPSTREAM_REASONS:
            self.upstream_errors.labels(reason=reason)

    # -- upstream_up -------------------------------------------------------

    def _upstream_up_gauge(self) -> Gauge:
        """Erst bei der ersten echten Anfrage anlegen.

        Vorher soll die Metrik gar nicht erscheinen: eine 0 waere die Aussage
        'SearXNG ist unten', und die haben wir vor der ersten Anfrage nicht.
        Weil die Reihe erst mit dem Anlegen entsteht, gilt das in beiden
        Betriebsarten - bei mehreren Workern enthaelt vorher keine
        mmap-Datei die Reihe.
        """
        gauge = self._upstream_up
        if gauge is None:
            with self._lock:
                gauge = self._upstream_up
                if gauge is None:
                    gauge = Gauge(
                        f"{NS}_upstream_up",
                        "1 oder 0 nach der letzten echten Anfrage an SearXNG.",
                        registry=self._registry,
                        multiprocess_mode="livemostrecent",
                    )
                    self._upstream_up = gauge
        return gauge

    @property
    def upstream_up_present(self) -> bool:
        return self._upstream_up is not None

    # -- Aufnahme ----------------------------------------------------------

    @_never_fails
    def observe_query_length(self, chars: int) -> None:
        self.query_length.observe(chars)

    @_never_fails
    def observe_filter_duration(self, seconds: float) -> None:
        self.filter_duration.observe(seconds)

    @_never_fails
    def observe_filter_error(self) -> None:
        self.filter_errors.inc()

    @_never_fails
    def observe_request(self, action: str) -> None:
        self.requests.labels(action=action_label(action)).inc()

    @_never_fails
    def observe_upstream_success(self, seconds: float) -> None:
        self.upstream_duration.observe(seconds)
        self._upstream_up_gauge().set(1)

    @_never_fails
    def observe_upstream_error(self, reason: str) -> None:
        if reason not in UPSTREAM_REASONS:
            reason = REASON_OTHER
        self.upstream_errors.labels(reason=reason).inc()
        self._upstream_up_gauge().set(0)

    @_never_fails
    def observe_rule_hits(self, decision: dict[str, Any] | None) -> None:
        """Jeden durchgesetzten Treffer einer Entscheidung zaehlen.

        Gezaehlt werden nur Treffer, die tatsaechlich etwas bewirkt haben:
        die in blocking_types als 'blocked', die in redacting_types als
        'sanitized'. Treffer, die die Policy durchlaesst (LOCATION, URL,
        ...), stehen zwar in findings, haben aber nichts bewirkt und werden
        nicht gezaehlt.
        """
        if not decision:
            return
        findings = decision.get("findings") or []
        if not findings:
            return
        groups = (
            (BLOCKED, set(decision.get("blocking_types") or [])),
            (SANITIZED, set(decision.get("redacting_types") or [])),
        )
        for label, types in groups:
            if not types:
                continue
            for finding in findings:
                entity = finding.get("type")
                if entity not in types:
                    continue
                self.rule_hits.labels(
                    action=label,
                    category=category_for(str(entity)),
                    rule=self.rule_label(str(finding.get("rule") or "")),
                ).inc()

    def rule_label(self, rule: str) -> str:
        """Regelnamen auf einen festen Zeichenvorrat und eine Obergrenze bringen."""
        cleaned = _RULE_CHARS.sub("", rule.strip().lower())[:_RULE_MAX_LEN]
        if not cleaned:
            return "unknown"
        if cleaned in self._rules_seen:
            return cleaned
        if len(self._rules_seen) >= _RULE_MAX_DISTINCT:
            # Harte Grenze. Lieber ein unscharfes 'other' als eine Registry,
            # die mit jeder Anfrage waechst und den Abruf lahmlegt.
            return REASON_OTHER
        self._rules_seen.add(cleaned)
        return cleaned

    # -- Ausgabe -----------------------------------------------------------

    def render(self) -> tuple[bytes, str]:
        """Nur lesen. Loest nichts aus, vor allem keine Anfrage an SearXNG."""
        if self.multiproc_dir:
            # Lazy, weil der Import ohne gesetzte Variable nichts zu tun hat.
            from prometheus_client.multiprocess import MultiProcessCollector

            registry = CollectorRegistry()
            MultiProcessCollector(registry, path=self.multiproc_dir)
            return generate_latest(registry), CONTENT_TYPE_LATEST
        return generate_latest(self._registry), CONTENT_TYPE_LATEST
