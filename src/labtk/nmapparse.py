"""Converte o XML do Nmap em eventos de inventário de serviços.

O Nmap roda no container `scanner`, dentro da rede isolada `lab_net`, contra alvos
autorizados e fictícios. Aqui apenas interpretamos o resultado.
"""
from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from .common import ANALYSIS_START, RAW_DIR, at, make_event

CLEARTEXT = {"ftp", "telnet", "finger", "rlogin", "rsh"}


def parse(xml_path: Path | None = None) -> list[dict[str, Any]]:
    xml_path = xml_path or (RAW_DIR / "nmap.xml")
    root = ET.parse(xml_path).getroot()
    events: list[dict[str, Any]] = []
    i = 0
    for host in root.findall("host"):
        addr = next((a.get("addr") for a in host.findall("address") if a.get("addrtype") == "ipv4"), None)
        hostname = next((h.get("name") for h in host.findall("hostnames/hostname")), "")
        for port in host.findall("ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            svc = port.find("service")
            name = (svc.get("name") if svc is not None else None) or "unknown"
            product = (svc.get("product") if svc is not None else None) or ""
            version = (svc.get("version") if svc is not None else None) or ""
            banner = next((s.get("output", "").strip() for s in port.findall("script") if s.get("id") == "banner"), "")
            portid = int(port.get("portid", "0"))
            exposure = ["cleartext_protocol"] if name in CLEARTEXT or portid in (21, 23, 79) else []
            i += 1
            events.append(make_event(
                "net.nmap", at(ANALYSIS_START, 1200 + i * 4),
                f"Nmap: {addr or hostname}:{portid}/{port.get('protocol')} aberto — serviço {name} {product} {version}".strip(),
                evidence="observation", confidence="high",
                dest_ip=addr, dest_port=portid, hostname=hostname,
                service={"name": name, "product": product, "version": version, "banner": banner[:160]},
                exposure=exposure,
            ))
    return events
