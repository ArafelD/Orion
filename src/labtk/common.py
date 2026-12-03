"""Utilidades compartilhadas: caminhos, relógio sintético e esquema de eventos.

Todos os módulos do laboratório escrevem eventos JSON Lines com o mesmo formato
(inspirado no Elastic Common Schema). Isso permite que o Logstash ingira tudo com
um único pipeline e que o módulo `correlate` raciocine sobre fontes diferentes.
"""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable

ROOT = Path(os.environ.get("LAB_ROOT", Path(__file__).resolve().parents[2]))
DATA = ROOT / "data"
CORPUS_DIR = DATA / "corpus"
SPATIAL_DIR = DATA / "spatial"
OUTPUT = ROOT / "output"
EVENTS_DIR = OUTPUT / "events"
RAW_DIR = OUTPUT / "raw"

# --- Relógio sintético ------------------------------------------------------
# O cenário inteiro acontece em 10/06/2026 (UTC). Usar um relógio fixo torna a
# execução determinística: duas execuções produzem exatamente os mesmos eventos.
SCENARIO_DAY = datetime(2026, 6, 10, tzinfo=timezone.utc)
PCAP_START = SCENARIO_DAY.replace(hour=13, minute=0)       # tráfego capturado
ANALYSIS_START = SCENARIO_DAY.replace(hour=14, minute=0)   # sessão do analista
DEFAULT_AS_OF = SCENARIO_DAY.replace(hour=15, minute=0)    # "agora" do relatório

ORG_DOMAIN = "orionlab.test"      # organização fictícia (.test é reservado, RFC 2606)
ORG_BRAND = "orionlab"
LAB_SUBNET = "10.77.10.0/24"


def iso(ts: datetime) -> str:
    return ts.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def parse_iso(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)


def at(base: datetime, seconds: float) -> datetime:
    return base + timedelta(seconds=seconds)


# --- Esquema de eventos -----------------------------------------------------
def make_event(
    dataset: str,
    ts: datetime,
    message: str,
    *,
    evidence: str = "observation",       # observation | inference | hypothesis
    confidence: str = "medium",          # low | medium | high
    techniques: Iterable[str] | None = None,
    source_ip: str | None = None,
    dest_ip: str | None = None,
    dest_port: int | None = None,
    dns_name: str | None = None,
    **lab_fields: Any,
) -> dict[str, Any]:
    ev: dict[str, Any] = {
        "@timestamp": iso(ts),
        "message": message,
        "event": {"dataset": dataset, "kind": "event"},
        "lab": {
            "evidence_type": evidence,
            "confidence": confidence,
            "synthetic": True,
            **lab_fields,
        },
    }
    if source_ip:
        ev["source"] = {"ip": source_ip}
    if dest_ip or dest_port:
        ev["destination"] = {k: v for k, v in (("ip", dest_ip), ("port", dest_port)) if v}
    if dns_name:
        ev["dns"] = {"question": {"name": dns_name}}
    if techniques:
        ev["threat"] = {"technique": {"id": sorted(set(techniques))}}
    # ID determinístico => reingestão no Elasticsearch é idempotente (sem duplicatas)
    digest = hashlib.sha1(json.dumps(ev, sort_keys=True, ensure_ascii=False).encode()).hexdigest()
    ev["event"]["id"] = digest[:20]
    return ev


def write_events(dataset: str, events: list[dict[str, Any]]) -> Path:
    """Grava `output/events/<dataset>.jsonl` de forma atômica (novo inode)."""
    EVENTS_DIR.mkdir(parents=True, exist_ok=True)
    target = EVENTS_DIR / f"{dataset}.jsonl"
    fd, tmp = tempfile.mkstemp(dir=EVENTS_DIR, suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        for ev in events:
            fh.write(json.dumps(ev, ensure_ascii=False, sort_keys=True) + "\n")
    os.chmod(tmp, 0o644)
    os.replace(tmp, target)
    return target


def read_events(dataset: str | None = None) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    if not EVENTS_DIR.exists():
        return out
    for path in sorted(EVENTS_DIR.glob("*.jsonl")):
        if dataset and path.stem != dataset:
            continue
        with path.open(encoding="utf-8") as fh:
            out.extend(json.loads(line) for line in fh if line.strip())
    return out


def write_by_dataset(events: list[dict[str, Any]]) -> list[Path]:
    groups: dict[str, list[dict[str, Any]]] = {}
    for ev in events:
        groups.setdefault(ev["event"]["dataset"], []).append(ev)
    return [write_events(ds, evs) for ds, evs in groups.items()]
