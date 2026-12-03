"""Reconhecimento passivo sintético: RDAP/WHOIS, DNS e Certificate Transparency.

Reproduz a lógica da seção 4.1 do artigo: entender a superfície antes de investigar
relações — sem tocar em nenhum sistema.
"""
from __future__ import annotations

from datetime import date
from difflib import SequenceMatcher
from typing import Any

from .common import ANALYSIS_START, DEFAULT_AS_OF, ORG_BRAND, ORG_DOMAIN, at, make_event
from .corpus import load_registry

_HOMOGLYPHS = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "$": "s"})


def is_lookalike(fqdn: str, brand: str = ORG_BRAND, legit: str = ORG_DOMAIN) -> bool:
    """Heurística simples de domínio parecido com a marca (typosquatting/combosquatting)."""
    fqdn = fqdn.lower().rstrip(".")
    if fqdn == legit or fqdn.endswith("." + legit):
        return False
    flat = fqdn.replace("-", "").translate(_HOMOGLYPHS)
    if brand in flat:
        return True
    return any(SequenceMatcher(None, lbl.translate(_HOMOGLYPHS), brand).ratio() >= 0.85 for lbl in fqdn.split("."))


def domain_age_days(created: str, as_of=DEFAULT_AS_OF) -> int:
    y, m, d = map(int, created.split("-"))
    return (as_of.date() - date(y, m, d)).days


def lookup(domain: str) -> dict[str, Any]:
    reg = load_registry()
    return {
        "rdap": reg["domains"].get(domain),
        "dns": [r for r in reg["dns"] if r["name"] == domain or r["name"].endswith("." + domain)],
        "ct": [c for c in reg["ct"] if c["name"] == domain or c["name"].endswith("." + domain)],
    }


def run_playbook() -> list[dict[str, Any]]:
    reg = load_registry()
    events: list[dict[str, Any]] = []
    i = 0

    def ts() -> Any:
        nonlocal i
        i += 1
        return at(ANALYSIS_START, 600 + i * 3)

    for domain, rec in reg["domains"].items():
        age = domain_age_days(rec["created"])
        events.append(make_event(
            "osint.registry", ts(),
            f"RDAP de {domain}: criado em {rec['created']}, registrante {rec['registrant']}",
            confidence="high", techniques=["T1596.002"], domain=domain, record="rdap",
            fact_time=f"{rec['created']}T00:00:00Z", rdap=rec, domain_age_days=age,
        ))
        if age <= 30:
            events.append(make_event(
                "osint.registry", ts(),
                f"{domain} tem apenas {age} dia(s) de vida: domínios recentes merecem atenção, mas idade não prova intenção",
                evidence="inference", confidence="medium", domain=domain, record="age_inference",
                fact_time=f"{rec['created']}T00:00:00Z", domain_age_days=age,
            ))
        if is_lookalike(domain):
            events.append(make_event(
                "osint.registry", ts(),
                f"{domain} contém a marca '{ORG_BRAND}' mas não pertence a {ORG_DOMAIN}: padrão compatível com domínio parecido",
                evidence="inference", confidence="medium", techniques=["T1583.001"], domain=domain,
                record="lookalike_inference", fact_time=f"{rec['created']}T00:00:00Z",
            ))
    for c in reg["ct"]:
        events.append(make_event(
            "osint.registry", ts(),
            f"Certificate Transparency: certificado para {c['name']} emitido em {c['issued']} ({c['issuer']})",
            confidence="high", techniques=["T1596.003"], domain=c["name"], record="ct",
            fact_time=f"{c['issued']}T00:00:00Z", issuer=c["issuer"],
        ))
    for r in reg["dns"]:
        events.append(make_event(
            "osint.registry", ts(),
            f"DNS: {r['name']} {r['type']} {r['value']}",
            confidence="high", techniques=["T1596.001"], domain=r["name"], record="dns",
            dns_type=r["type"], dns_value=r["value"],
        ))
    return events
