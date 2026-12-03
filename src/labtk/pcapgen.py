"""Gerador de tráfego SINTÉTICO com Scapy.

Importante: nada é enviado à rede. Os pacotes são construídos em memória e gravados em
um arquivo PCAP (`output/raw/scenario.pcap`) para análise offline. O cenário é fictício e
usa apenas endereços privados 10.77.10.0/24 e o bloco de documentação 203.0.113.0/24.

Cenário embutido (10/06/2026, UTC):
  13:00  host de monitoramento .12 inicia heartbeat DNS legítimo (a cada 5 min)
  13:02  host desconhecido .66 varre portas do gateway legado .30 (SYN scan)
  13:05  três colaboradores (.101-.103) resolvem o domínio parecido com o SSO
  13:10  host .45 começa a consultar TXT em update-check.<domínio parecido> a cada ~60 s
  ...    tráfego HTTP normal de fundo entre colaboradores e o servidor web .20
"""
from __future__ import annotations

import json
import random
from typing import Any

from scapy.all import DNS, DNSQR, DNSRR, IP, TCP, UDP, Ether, Raw, wrpcap  # type: ignore

from .common import PCAP_START, RAW_DIR

SEED = 1994
RESOLVER, WEB, LEGACY = "10.77.10.5", "10.77.10.20", "10.77.10.30"
SCANNER_HOST, BEACON_HOST, AGENT_HOST = "10.77.10.66", "10.77.10.45", "10.77.10.12"
EMPLOYEES = ["10.77.10.101", "10.77.10.102", "10.77.10.103", "10.77.10.104"]
LOOKALIKE, BEACON_NAME, HEARTBEAT_NAME = "orionlab-secure-login.test", "update-check.orionlab-secure-login.test", "hb.orionlab.test"
LOOKALIKE_IP = "203.0.113.77"
SCAN_PORTS = sorted({*range(20, 31), 53, 69, 79, 80, 110, 111, 135, 139, 143, 161, 389, 443, 445, 512, 513, 514,
                     873, 993, 995, 1080, 1433, 3306, 3389, 5432, 5900, 8080, 8443, 9200})
OPEN_PORTS = {21, 22, 23, 79}


def _mac(ip: str) -> str:
    return "02:00:0a:4d:%02x:%02x" % tuple(int(x) for x in ip.split(".")[2:])


def _eth(src: str, dst: str):
    return Ether(src=_mac(src), dst=_mac(dst))


def _stamp(pkt, t: float):
    pkt.time = t
    return pkt


def _dns(pkts: list, t: float, client: str, qname: str, qtype: str, answer: str, rng: random.Random) -> None:
    sport, txid = rng.randint(20000, 60000), rng.randint(0, 65535)
    qd = DNSQR(qname=qname, qtype=qtype)
    rr = DNSRR(rrname=qname, type=qtype, ttl=300, rdata=answer)
    pkts.append(_stamp(_eth(client, RESOLVER) / IP(src=client, dst=RESOLVER) / UDP(sport=sport, dport=53)
                       / DNS(id=txid, rd=1, qd=qd), t))
    pkts.append(_stamp(_eth(RESOLVER, client) / IP(src=RESOLVER, dst=client) / UDP(sport=53, dport=sport)
                       / DNS(id=txid, qr=1, rd=1, ra=1, qd=qd, an=rr), t + 0.012))


def _http(pkts: list, t: float, client: str, rng: random.Random, path: str = "/") -> None:
    sport = rng.randint(30000, 60000)
    c_seq, s_seq = rng.randint(1000, 10 ** 6), rng.randint(1000, 10 ** 6)
    req = f"GET {path} HTTP/1.1\r\nHost: www.{'orionlab.test'}\r\nUser-Agent: Mozilla/5.0\r\n\r\n".encode()
    body = b"<html><title>Orion Labs</title></html>"
    resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: %d\r\n\r\n" % len(body) + body
    ip_c, ip_s = IP(src=client, dst=WEB), IP(src=WEB, dst=client)
    seq = [
        (client, ip_c / TCP(sport=sport, dport=80, flags="S", seq=c_seq)),
        (WEB, ip_s / TCP(sport=80, dport=sport, flags="SA", seq=s_seq, ack=c_seq + 1)),
        (client, ip_c / TCP(sport=sport, dport=80, flags="A", seq=c_seq + 1, ack=s_seq + 1)),
        (client, ip_c / TCP(sport=sport, dport=80, flags="PA", seq=c_seq + 1, ack=s_seq + 1) / Raw(req)),
        (WEB, ip_s / TCP(sport=80, dport=sport, flags="PA", seq=s_seq + 1, ack=c_seq + 1 + len(req)) / Raw(resp)),
        (client, ip_c / TCP(sport=sport, dport=80, flags="FA", seq=c_seq + 1 + len(req), ack=s_seq + 1 + len(resp))),
    ]
    for i, (src, layer) in enumerate(seq):
        dst = WEB if src == client else client
        pkts.append(_stamp(_eth(src, dst) / layer, t + i * 0.003))


def _syn_scan(pkts: list, t: float, rng: random.Random) -> int:
    for i, port in enumerate(SCAN_PORTS):
        sport, seq = rng.randint(40000, 60000), rng.randint(1000, 10 ** 6)
        ts = t + i * 0.06
        pkts.append(_stamp(_eth(SCANNER_HOST, LEGACY) / IP(src=SCANNER_HOST, dst=LEGACY)
                           / TCP(sport=sport, dport=port, flags="S", seq=seq), ts))
        flags = "SA" if port in OPEN_PORTS else "RA"
        pkts.append(_stamp(_eth(LEGACY, SCANNER_HOST) / IP(src=LEGACY, dst=SCANNER_HOST)
                           / TCP(sport=port, dport=sport, flags=flags, seq=rng.randint(1000, 10 ** 6), ack=seq + 1), ts + 0.001))
        if port in OPEN_PORTS:  # o scanner fecha com RST (varredura "half-open")
            pkts.append(_stamp(_eth(SCANNER_HOST, LEGACY) / IP(src=SCANNER_HOST, dst=LEGACY)
                               / TCP(sport=sport, dport=port, flags="R", seq=seq + 1), ts + 0.002))
    return len(SCAN_PORTS)


def build(seed: int = SEED) -> tuple[list, dict[str, Any]]:
    rng = random.Random(seed)
    pkts: list = []
    t0 = PCAP_START.timestamp()

    # 1) Heartbeat legítimo (documentado na wiki): a cada 300 s, regularíssimo
    for k in range(7):
        _dns(pkts, t0 + k * 300, AGENT_HOST, HEARTBEAT_NAME, "TXT", "alive", rng)

    # 2) Varredura de portas contra o gateway legado
    scan_start = t0 + 120
    n_ports = _syn_scan(pkts, scan_start, rng)

    # 3) Colaboradores resolvem o domínio parecido (após o suposto e-mail de phishing)
    phish_times = [300, 372, 455]
    for host, off in zip(EMPLOYEES[:3], phish_times):
        _dns(pkts, t0 + off, host, LOOKALIKE, "A", LOOKALIKE_IP, rng)

    # 4) Beacon: ~60 s com jitter pequeno, durante 30 min
    beacon_times, cur = [], t0 + 600
    for _ in range(31):
        _dns(pkts, cur, BEACON_HOST, BEACON_NAME, "TXT", "ok", rng)
        beacon_times.append(cur)
        cur += 60 + rng.uniform(-3, 3)

    # 5) Ruído: navegação normal
    for _ in range(14):
        host = rng.choice(EMPLOYEES)
        off = rng.uniform(30, 1700)
        _dns(pkts, t0 + off, host, "www.orionlab.test", "A", WEB, rng)
        _http(pkts, t0 + off + 0.05, host, rng, rng.choice(["/", "/blog/ciberseguranca-no-campus.html", "/rh/vaga-analista-soc.pdf"]))

    pkts.sort(key=lambda p: float(p.time))
    manifest = {
        "seed": seed,
        "packets": len(pkts),
        "embedded": {
            "syn_scan": {"src": SCANNER_HOST, "dst": LEGACY, "distinct_ports": n_ports},
            "lookalike_lookups": {"domain": LOOKALIKE, "hosts": EMPLOYEES[:3]},
            "beacon": {"src": BEACON_HOST, "qname": BEACON_NAME, "queries": len(beacon_times), "nominal_interval_s": 60},
            "legit_heartbeat": {"src": AGENT_HOST, "qname": HEARTBEAT_NAME, "queries": 7, "interval_s": 300},
        },
    }
    return pkts, manifest


def generate(seed: int = SEED) -> dict[str, Any]:
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    pkts, manifest = build(seed)
    wrpcap(str(RAW_DIR / "scenario.pcap"), pkts)
    (RAW_DIR / "pcap_manifest.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return manifest
