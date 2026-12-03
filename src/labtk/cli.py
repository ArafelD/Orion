"""Interface de linha de comando: `python -m labtk <comando>` (ou `takedown <comando>`)."""
from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime

from . import __version__, corpus, correlate, dorking, nmapparse, pcapanalyze, pcapgen, recon, spatial
from .common import DEFAULT_AS_OF, EVENTS_DIR, RAW_DIR, parse_iso, write_by_dataset


def _banner() -> None:
    print(f"labtk {__version__} — Laboratório Orion (dados 100% sintéticos)\n")


def cmd_generate(_: argparse.Namespace) -> None:
    corpus.generate()
    print("✔ corpus, registry e playbook de dorks gerados em data/")


def cmd_dork(a: argparse.Namespace) -> None:
    if a.playbook or not a.query:
        events = dorking.run_playbook()
        write_by_dataset(events)
        print(f"✔ playbook executado: {len(events)} evento(s) em output/events/osint.dork.jsonl")
        return
    hits = dorking.search(a.query)
    print(f"Consulta: {a.query}\n{len(hits)} resultado(s)\n")
    for doc in hits:
        print(dorking.format_hit(doc))


def cmd_recon(a: argparse.Namespace) -> None:
    if a.domain:
        print(json.dumps(recon.lookup(a.domain), ensure_ascii=False, indent=2))
        return
    events = recon.run_playbook()
    write_by_dataset(events)
    print(f"✔ reconhecimento passivo: {len(events)} evento(s) em output/events/osint.registry.jsonl")


def cmd_nmap(a: argparse.Namespace) -> None:
    path = RAW_DIR / "nmap.xml"
    if a.xml:
        from pathlib import Path
        path = Path(a.xml)
    if not path.exists():
        print(f"✖ {path} não existe. Rode o scanner antes (`make scan`).", file=sys.stderr)
        raise SystemExit(1)
    events = nmapparse.parse(path)
    write_by_dataset(events)
    print(f"✔ {len(events)} serviço(s) aberto(s) convertidos em eventos (net.nmap)")


def cmd_pcap_gen(_: argparse.Namespace) -> None:
    m = pcapgen.generate()
    print(f"✔ {m['packets']} pacotes sintéticos gravados em output/raw/scenario.pcap (nada foi enviado à rede)")


def cmd_pcap_analyze(a: argparse.Namespace) -> None:
    events, used = pcapanalyze.analyze(engine=a.engine)
    write_by_dataset(events)
    alerts = sum(1 for e in events if e["lab"]["alert"] != "flow_summary")
    print(f"✔ análise com {used}: {alerts} alerta(s) e {len(events) - alerts} fluxo(s) em output/events/net.pcap.jsonl")


def cmd_spatial(a: argparse.Namespace) -> None:
    urls = [u for u in os.environ.get("SENSORS", "").split(",") if u]
    events, res = spatial.run(urls=urls, offline=a.offline, n=a.samples, seed=a.seed)
    write_by_dataset(events)
    est = res["estimate"]
    print(f"✔ emissor estimado em ({est['x']}, {est['y']}) m; erro real {res['error_m']} m; margem p95 {res['margin_p95_m']} m")


def cmd_correlate(a: argparse.Namespace) -> None:
    as_of: datetime = parse_iso(a.as_of) if a.as_of else DEFAULT_AS_OF
    correlate.run(as_of)
    print("✔ relatório gerado em output/report.md")


def cmd_all(a: argparse.Namespace) -> None:
    cmd_generate(a)
    cmd_dork(argparse.Namespace(playbook=True, query=None))
    cmd_recon(argparse.Namespace(domain=None))
    if not a.offline and (RAW_DIR / "nmap.xml").exists():
        cmd_nmap(argparse.Namespace(xml=None))
    elif not a.offline:
        print("• nmap.xml não encontrado: pulando a etapa do Nmap (rode `make scan`).")
    cmd_pcap_gen(a)
    cmd_pcap_analyze(argparse.Namespace(engine="auto"))
    cmd_spatial(argparse.Namespace(offline=a.offline, samples=20, seed=42))
    cmd_correlate(argparse.Namespace(as_of=None))


def cmd_clean(_: argparse.Namespace) -> None:
    removed = 0
    for p in list(EVENTS_DIR.glob("*.jsonl")) + [RAW_DIR / "scenario.pcap", RAW_DIR / "pcap_manifest.json", EVENTS_DIR.parent / "report.md"]:
        if p.exists():
            p.unlink()
            removed += 1
    print(f"✔ {removed} arquivo(s) gerado(s) removidos")


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(prog="orion", description="Laboratório Orion — investigação OSINT reproduzível com dados sintéticos")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("generate", help="gera corpus, registry e playbook").set_defaults(fn=cmd_generate)
    d = sub.add_parser("dork", help="simulador de Google Dorking sobre a base local")
    d.add_argument("query", nargs="?")
    d.add_argument("--playbook", action="store_true", help="executa todos os dorks do playbook e gera eventos")
    d.set_defaults(fn=cmd_dork)
    r = sub.add_parser("recon", help="RDAP/DNS/CT sintéticos")
    r.add_argument("domain", nargs="?")
    r.set_defaults(fn=cmd_recon)
    n = sub.add_parser("nmap-parse", help="converte output/raw/nmap.xml em eventos")
    n.add_argument("--xml")
    n.set_defaults(fn=cmd_nmap)
    sub.add_parser("pcap-gen", help="gera tráfego sintético com Scapy").set_defaults(fn=cmd_pcap_gen)
    pa = sub.add_parser("pcap-analyze", help="analisa o PCAP com PyShark (fallback: Scapy)")
    pa.add_argument("--engine", choices=["auto", "pyshark", "scapy"], default="auto")
    pa.set_defaults(fn=cmd_pcap_analyze)
    s = sub.add_parser("spatial", help="trilateração com sensores virtuais")
    s.add_argument("--offline", action="store_true", help="simula os sensores localmente, sem containers")
    s.add_argument("--samples", type=int, default=20)
    s.add_argument("--seed", type=int, default=42)
    s.set_defaults(fn=cmd_spatial)
    c = sub.add_parser("correlate", help="gera output/report.md")
    c.add_argument("--as-of", help="data/hora de referência ISO-8601 (testa a validade dos indicadores)")
    c.set_defaults(fn=cmd_correlate)
    al = sub.add_parser("all", help="executa o fluxo completo")
    al.add_argument("--offline", action="store_true", help="sem Docker: pula Nmap e simula os sensores")
    al.set_defaults(fn=cmd_all)
    sub.add_parser("clean", help="remove arquivos gerados").set_defaults(fn=cmd_clean)
    args = p.parse_args(argv)
    _banner()
    args.fn(args)


if __name__ == "__main__":
    main()
