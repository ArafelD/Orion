"""Análise de tráfego e metadados com PyShark (com fallback para Scapy).

O PyShark usa o `tshark` para decodificar o PCAP. Convertemos cada pacote em um
`PacketRecord` neutro e aplicamos detectores simples e explicáveis:

  * syn_scan        — muitas portas distintas sondadas por um único par origem→destino
  * periodic_dns    — consultas DNS com intervalos quase constantes (coeficiente de variação baixo)
  * lookalike       — consultas a domínios que imitam a marca da organização

Periodicidade NÃO é prova de maldade: o heartbeat legítimo do laboratório também é
periódico. Quem desfaz a ambiguidade é a correlação com outras fontes (módulo `correlate`).
"""
from __future__ import annotations

import statistics
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from .common import RAW_DIR, make_event
from .recon import is_lookalike

DNS_TYPES = {1: "A", 16: "TXT", 28: "AAAA", 15: "MX"}


@dataclass
class PacketRecord:
    ts: float
    src: str
    dst: str
    proto: str
    sport: int | None = None
    dport: int | None = None
    syn: bool = False
    ack: bool = False
    dns_qname: str | None = None
    dns_qtype: str | None = None
    dns_response: bool = False


# --- Leitores -----------------------------------------------------------------
def _flag(value: Any) -> bool:
    """O tshark/PyShark entrega flags como '1'/'0' ou 'True'/'False', conforme a versão."""
    return str(value).strip().lower() in ("1", "true")


def read_pyshark(path: Path) -> list[PacketRecord]:
    import pyshark  # importação tardia: exige tshark instalado

    cap = pyshark.FileCapture(str(path), keep_packets=False)
    records: list[PacketRecord] = []
    try:
        for pkt in cap:
            if not hasattr(pkt, "ip"):
                continue
            rec = PacketRecord(ts=float(pkt.sniff_timestamp), src=pkt.ip.src, dst=pkt.ip.dst, proto=pkt.transport_layer or "IP")
            if hasattr(pkt, "tcp"):
                rec.sport, rec.dport = int(pkt.tcp.srcport), int(pkt.tcp.dstport)
                rec.syn, rec.ack = _flag(pkt.tcp.flags_syn), _flag(pkt.tcp.flags_ack)
            elif hasattr(pkt, "udp"):
                rec.sport, rec.dport = int(pkt.udp.srcport), int(pkt.udp.dstport)
            if hasattr(pkt, "dns") and hasattr(pkt.dns, "qry_name"):
                rec.dns_qname = pkt.dns.qry_name.lower()
                rec.dns_qtype = DNS_TYPES.get(int(pkt.dns.qry_type), str(pkt.dns.qry_type))
                rec.dns_response = _flag(pkt.dns.flags_response)
            records.append(rec)
    finally:
        cap.close()
    return records


def read_scapy(path: Path) -> list[PacketRecord]:
    from scapy.all import DNS, IP, TCP, UDP, rdpcap  # type: ignore

    records: list[PacketRecord] = []
    for pkt in rdpcap(str(path)):
        if IP not in pkt:
            continue
        rec = PacketRecord(ts=float(pkt.time), src=pkt[IP].src, dst=pkt[IP].dst, proto="TCP" if TCP in pkt else "UDP")
        if TCP in pkt:
            flags = int(pkt[TCP].flags)
            rec.sport, rec.dport, rec.syn, rec.ack = pkt[TCP].sport, pkt[TCP].dport, bool(flags & 0x02), bool(flags & 0x10)
        elif UDP in pkt:
            rec.sport, rec.dport = pkt[UDP].sport, pkt[UDP].dport
        if DNS in pkt and pkt[DNS].qd is not None:
            qd = pkt[DNS].qd
            name = qd.qname.decode() if isinstance(qd.qname, bytes) else str(qd.qname)
            rec.dns_qname, rec.dns_qtype, rec.dns_response = name.rstrip(".").lower(), DNS_TYPES.get(int(qd.qtype), str(qd.qtype)), bool(pkt[DNS].qr)
        records.append(rec)
    return records


def load_records(path: Path, engine: str = "auto") -> tuple[list[PacketRecord], str]:
    if engine in ("auto", "pyshark"):
        try:
            return read_pyshark(path), "pyshark"
        except Exception as exc:  # tshark ausente, etc.
            if engine == "pyshark":
                raise
            print(f"[aviso] PyShark indisponível ({exc.__class__.__name__}); usando Scapy como fallback")
    return read_scapy(path), "scapy"


# --- Detectores -----------------------------------------------------------------
def detect_syn_scans(records: Iterable[PacketRecord], min_ports: int = 15, window: float = 10.0) -> list[dict[str, Any]]:
    probes: dict[tuple[str, str], list[tuple[float, int]]] = defaultdict(list)
    for r in records:
        if r.proto == "TCP" and r.syn and not r.ack and r.dport:
            probes[(r.src, r.dst)].append((r.ts, r.dport))
    findings = []
    for (src, dst), items in probes.items():
        items.sort()
        ports = {p for t, p in items if t - items[0][0] <= window}
        if len(ports) >= min_ports:
            findings.append({"type": "syn_scan", "src": src, "dst": dst, "distinct_ports": len(ports),
                             "first": items[0][0], "last": items[-1][0], "probes": len(items)})
    return findings


def detect_periodic_dns(records: Iterable[PacketRecord], min_queries: int = 6, max_cv: float = 0.25) -> list[dict[str, Any]]:
    series: dict[tuple[str, str, str], list[float]] = defaultdict(list)
    for r in records:
        if r.dns_qname and not r.dns_response:
            series[(r.src, r.dns_qname, r.dns_qtype or "?")].append(r.ts)
    findings = []
    for (src, qname, qtype), times in series.items():
        if len(times) < min_queries:
            continue
        times.sort()
        gaps = [b - a for a, b in zip(times, times[1:])]
        mean = statistics.fmean(gaps)
        cv = (statistics.pstdev(gaps) / mean) if mean else 0.0
        if cv <= max_cv:
            findings.append({"type": "periodic_dns", "src": src, "qname": qname, "qtype": qtype, "queries": len(times),
                             "interval_mean_s": round(mean, 1), "cv": round(cv, 4), "first": times[0], "last": times[-1]})
    return findings


def detect_lookalike_lookups(records: Iterable[PacketRecord]) -> list[dict[str, Any]]:
    seen: dict[tuple[str, str], list[float]] = defaultdict(list)
    for r in records:
        if r.dns_qname and not r.dns_response and is_lookalike(r.dns_qname):
            seen[(r.src, r.dns_qname)].append(r.ts)
    return [{"type": "lookalike_lookup", "src": s, "qname": q, "queries": len(t), "first": min(t), "last": max(t)}
            for (s, q), t in seen.items()]


def summarize_flows(records: Iterable[PacketRecord]) -> list[dict[str, Any]]:
    flows: dict[tuple[str, str, str, int], list[float]] = defaultdict(list)
    for r in records:
        if r.proto == "TCP" and r.syn and not r.ack and r.dport in (80, 443):
            flows[(r.src, r.dst, "tcp", r.dport)].append(r.ts)
    return [{"src": s, "dst": d, "proto": p, "dport": dp, "connections": len(t), "first": min(t), "last": max(t)}
            for (s, d, p, dp), t in sorted(flows.items())]


# --- Eventos ----------------------------------------------------------------------
def _dt(ts: float) -> datetime:
    return datetime.fromtimestamp(ts, tz=timezone.utc)


def analyze(path: Path | None = None, engine: str = "auto") -> tuple[list[dict[str, Any]], str]:
    path = path or (RAW_DIR / "scenario.pcap")
    records, used = load_records(path, engine)
    events: list[dict[str, Any]] = []

    for f in detect_syn_scans(records):
        events.append(make_event(
            "net.pcap", _dt(f["first"]),
            f"{f['src']} sondou {f['distinct_ports']} portas distintas de {f['dst']} em {f['last'] - f['first']:.1f}s (padrão de varredura SYN)",
            evidence="inference", confidence="high", techniques=["T1046", "T1595"],
            source_ip=f["src"], dest_ip=f["dst"], alert="syn_scan",
            stats={"distinct_ports": f["distinct_ports"], "probes": f["probes"]},
            fact_time=_dt(f["first"]).strftime("%Y-%m-%dT%H:%M:%SZ"),
        ))
    for f in detect_periodic_dns(records):
        events.append(make_event(
            "net.pcap", _dt(f["first"]),
            f"{f['src']} consultou {f['qname']} ({f['qtype']}) {f['queries']}x a cada ~{f['interval_mean_s']}s (CV={f['cv']}): comportamento automatizado",
            evidence="inference", confidence="medium", techniques=["T1071.004"],
            source_ip=f["src"], dns_name=f["qname"], alert="periodic_dns",
            stats={"queries": f["queries"], "interval_mean_s": f["interval_mean_s"], "cv": f["cv"], "last_seen": _dt(f["last"]).strftime("%Y-%m-%dT%H:%M:%SZ")},
            fact_time=_dt(f["first"]).strftime("%Y-%m-%dT%H:%M:%SZ"),
        ))
    for f in detect_lookalike_lookups(records):
        events.append(make_event(
            "net.pcap", _dt(f["first"]),
            f"{f['src']} resolveu {f['qname']}, domínio que imita a marca da organização",
            evidence="observation", confidence="high", techniques=["T1566.002"],
            source_ip=f["src"], dns_name=f["qname"], alert="lookalike_lookup",
            stats={"queries": f["queries"]}, fact_time=_dt(f["first"]).strftime("%Y-%m-%dT%H:%M:%SZ"),
        ))
    for f in summarize_flows(records):
        events.append(make_event(
            "net.pcap", _dt(f["first"]),
            f"Fluxo {f['src']} → {f['dst']}:{f['dport']}/{f['proto']} ({f['connections']} conexão(ões))",
            evidence="observation", confidence="high", source_ip=f["src"], dest_ip=f["dst"], dest_port=f["dport"],
            alert="flow_summary", stats={"connections": f["connections"]},
            fact_time=_dt(f["first"]).strftime("%Y-%m-%dT%H:%M:%SZ"),
        ))
    return events, used
