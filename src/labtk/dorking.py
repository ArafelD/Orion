"""Simulador de Google Dorking sobre a base local fictícia.

Nenhuma consulta sai do seu computador: os operadores são interpretados contra
`data/corpus/corpus.jsonl`. O objetivo é treinar a *lógica* do dork — transformar uma
pesquisa genérica numa pergunta específica — e enxergar o risco da exposição involuntária.

Operadores suportados: site:  filetype:/ext:  intitle:  intext:  inurl:  "frase"  -negação
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

from .common import ANALYSIS_START, at, make_event, parse_iso
from .corpus import DORK_PLAYBOOK, load_corpus

_TOKEN = re.compile(r'(-?)(?:(site|filetype|ext|intitle|intext|inurl):)?(?:"([^"]*)"|(\S+))', re.I)


@dataclass(frozen=True)
class Term:
    op: str | None
    value: str
    negate: bool = False


def parse_query(query: str) -> list[Term]:
    terms: list[Term] = []
    for neg, op, phrase, word in _TOKEN.findall(query):
        value = (phrase or word).strip().lower()
        if value:
            terms.append(Term(op.lower() if op else None, value, bool(neg)))
    return terms


def _match(doc: dict[str, Any], term: Term) -> bool:
    host = (urlparse(doc["url"]).hostname or "").lower()
    title, content, url = doc["title"].lower(), doc["content"].lower(), doc["url"].lower()
    if term.op == "site":
        return host == term.value or host.endswith("." + term.value)
    if term.op in ("filetype", "ext"):
        return doc["filetype"].lower() == term.value.lstrip(".")
    if term.op == "intitle":
        return term.value in title
    if term.op == "intext":
        return term.value in content
    if term.op == "inurl":
        return term.value in url
    return term.value in f"{title} {content} {url}"


def search(query: str, corpus: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    corpus = corpus if corpus is not None else load_corpus()
    terms = parse_query(query)
    hits = []
    for doc in corpus:
        if all(_match(doc, t) != t.negate for t in terms):
            hits.append(doc)
    return hits


def format_hit(doc: dict[str, Any]) -> str:
    flag = {"high": "●", "medium": "◐", "low": "○"}.get(doc["reliability"], "?")
    tags = ",".join(doc["tags"])
    return f"  {flag} [{doc['filetype']:<4}] {doc['title']}\n      {doc['url']}   (indexado {doc['indexed_at']}; tags: {tags})"


def run_playbook(queries: list[str] | None = None) -> list[dict[str, Any]]:
    """Executa os dorks do playbook e transforma cada resultado em um evento."""
    events: list[dict[str, Any]] = []
    corpus = load_corpus()
    for qi, query in enumerate(queries or DORK_PLAYBOOK):
        for hi, doc in enumerate(search(query, corpus)):
            events.append(
                make_event(
                    "osint.dork",
                    at(ANALYSIS_START, qi * 30 + hi * 2),
                    f"Dork `{query}` retornou: {doc['title']} ({doc['url']})",
                    evidence="observation",
                    confidence={"high": "high", "medium": "medium", "low": "low"}[doc["reliability"]],
                    techniques=["T1593.002"],
                    query=query,
                    document={
                        "id": doc["id"], "url": doc["url"], "title": doc["title"],
                        "filetype": doc["filetype"], "tags": doc["tags"],
                        "reliability": doc["reliability"], "indexed_at": doc["indexed_at"],
                        "created": doc["created"], "metadata": doc["metadata"], "content": doc["content"],
                    },
                    fact_time=parse_iso(doc["created"] + "T00:00:00Z").strftime("%Y-%m-%dT%H:%M:%SZ"),
                )
            )
    return events
