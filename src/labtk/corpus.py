"""Base de conhecimento sintética do laboratório.

Tudo aqui é FICTÍCIO: a organização "Orion Labs", seus domínios `.test` (TLD reservado
pela RFC 2606), pessoas, documentos e metadados. Endereços externos usam o bloco de
documentação TEST-NET-3 (203.0.113.0/24, RFC 5737).

A base reproduz o que um analista encontraria em fontes abertas:
  * um "índice de buscador" (corpus.jsonl) para praticar Google Dorking;
  * registros estilo RDAP/WHOIS, DNS e Certificate Transparency (registry.json).
"""
from __future__ import annotations

import json
from typing import Any

from .common import CORPUS_DIR

ORG = "Orion Labs"

CORPUS: list[dict[str, Any]] = [
    {
        "id": "doc-01", "url": "https://www.orionlab.test/", "title": "Orion Labs — Início",
        "filetype": "html", "indexed_at": "2026-06-01", "created": "2025-09-01", "reliability": "high",
        "tags": ["baseline"],
        "content": "Orion Labs desenvolve soluções de monitoramento para laboratórios. Contato de segurança em /.well-known/security.txt.",
        "metadata": {},
    },
    {
        "id": "doc-02", "url": "https://www.orionlab.test/.well-known/security.txt", "title": "security.txt",
        "filetype": "txt", "indexed_at": "2026-06-01", "created": "2025-09-01", "reliability": "high",
        "tags": ["good_practice", "rfc9116"],
        "content": "Contact: mailto:security@orionlab.test Expires: 2027-06-01T00:00:00Z Preferred-Languages: pt, en Policy: https://www.orionlab.test/politica-divulgacao",
        "metadata": {},
    },
    {
        "id": "doc-03", "url": "https://www.orionlab.test/docs/manual-vpn-2024.pdf", "title": "Manual de acesso VPN",
        "filetype": "pdf", "indexed_at": "2024-04-10", "created": "2024-03-02", "reliability": "high",
        "tags": ["internal_doc", "tech_disclosure", "stale"],
        "content": "Confidential — uso interno. O gateway vpn.orionlab.test aceita conexões de colaboradores. Versão 2.1 do procedimento. Em caso de dúvida acione o service desk.",
        "metadata": {"author": "m.teixeira", "producer": "OfficeSuite 14.2 (Windows 10)", "created": "2024-03-02"},
    },
    {
        "id": "doc-04", "url": "https://files.orionlab.test/backup/", "title": "Index of /backup",
        "filetype": "html", "indexed_at": "2026-06-02", "created": "2026-05-15", "reliability": "high",
        "tags": ["exposure", "directory_listing"],
        "content": "Index of /backup db_dump_2025.sql.bak users_export.csv Parent Directory",
        "metadata": {},
    },
    {
        "id": "doc-05", "url": "https://files.orionlab.test/backup/users_export.csv", "title": "users_export",
        "filetype": "csv", "indexed_at": "2026-06-02", "created": "2026-05-15", "reliability": "high",
        "tags": ["exposure", "pii_synthetic"],
        "content": "CONFIDENCIAL — lista sintética de colaboradores (dados fictícios). Marina Teixeira m.teixeira@orionlab.test; Rui Alves r.alves@orionlab.test; Ana Prado a.prado@orionlab.test.",
        "metadata": {},
    },
    {
        "id": "doc-06", "url": "https://dev.orionlab.test/", "title": "Orion Dev Portal (staging)",
        "filetype": "html", "indexed_at": "2026-05-30", "created": "2026-05-20", "reliability": "high",
        "tags": ["tech_disclosure"],
        "content": "Ambiente de homologação. Framework LabPress 3.1, build 4.2.1-rc.",
        "metadata": {},
    },
    {
        "id": "doc-07", "url": "https://www.orionlab.test/rh/vaga-analista-soc.pdf", "title": "Vaga: Analista SOC Jr",
        "filetype": "pdf", "indexed_at": "2026-04-20", "created": "2026-04-15", "reliability": "high",
        "tags": ["tech_disclosure", "hiring"],
        "content": "Buscamos analista SOC Jr. Stack: Elastic, Suricata, Python. Equipe de 6 pessoas reportando ao CISO.",
        "metadata": {"author": "rh", "producer": "OfficeSuite 14.2 (Windows 10)", "created": "2026-04-15"},
    },
    {
        "id": "doc-08", "url": "https://www.orionlab.test/imprensa/foto-evento-2026.jpg", "title": "Foto do evento de lançamento",
        "filetype": "jpg", "indexed_at": "2026-06-09", "created": "2026-05-28", "reliability": "medium",
        "tags": ["metadata", "geoint"],
        "content": "Foto do evento de lançamento no pátio do campus.",
        "metadata": {
            "camera": "LabCam X1", "software": "PhotoSuite 9",
            "datetime_original": "2026-05-28T10:41:00", "published_at": "2026-06-09",
            "gps_local": {"x": 18.2, "y": 11.7, "unit": "m", "note": "grade local fictícia do campus"},
        },
    },
    {
        "id": "doc-09", "url": "https://www.orionlab.test/imprensa/release-2024.pdf", "title": "Orion Labs anuncia migração para LabCloud",
        "filetype": "pdf", "indexed_at": "2024-09-20", "created": "2024-09-12", "reliability": "medium",
        "tags": ["stale"],
        "content": "A Orion Labs migrará seus servidores de arquivos para a plataforma LabCloud ao longo de 2025.",
        "metadata": {"created": "2024-09-12"},
    },
    {
        "id": "doc-10", "url": "https://intranet.orionlab.test/wiki/monitoramento-heartbeat.html", "title": "Wiki: agente de monitoramento",
        "filetype": "html", "indexed_at": "2026-03-01", "created": "2025-11-03", "reliability": "high",
        "tags": ["exposure", "intranet_indexed", "benign_explanation"],
        "content": "O agente de monitoramento do host 10.77.10.12 envia um heartbeat DNS (TXT) a cada 5 minutos para hb.orionlab.test.",
        "metadata": {},
    },
    {
        "id": "doc-11", "url": "https://paste.example-forum.test/p/8841", "title": "Orion Labs foi invadida pelo grupo NightHeron (40GB vazados)",
        "filetype": "html", "indexed_at": "2026-06-09", "created": "2026-06-09", "reliability": "low",
        "tags": ["unverified_claim"],
        "content": "Post anônimo afirma que a Orion Labs foi invadida e que 40GB foram vazados. Não apresenta provas, amostras ou links verificáveis.",
        "metadata": {"author": "anon_4471"},
    },
    {
        "id": "doc-12", "url": "https://orionlab-secure-login.test/entrar", "title": "Orion Labs — Entrar (SSO)",
        "filetype": "html", "indexed_at": "2026-06-09", "created": "2026-06-08", "reliability": "medium",
        "tags": ["lookalike", "phishing_page"],
        "content": "Digite suas credenciais corporativas para continuar. Orion Labs SSO. Sessão expira em 5 minutos.",
        "metadata": {},
    },
    {
        "id": "doc-13", "url": "https://www.orionlab.test/blog/ciberseguranca-no-campus.html", "title": "Cibersegurança no campus: dicas para colaboradores",
        "filetype": "html", "indexed_at": "2026-05-12", "created": "2026-05-10", "reliability": "high",
        "tags": ["noise"],
        "content": "Dicas gerais: use autenticação em dois fatores e desconfie de links urgentes.",
        "metadata": {},
    },
    {
        "id": "doc-14", "url": "https://www.orionlab.test/refeitorio/cardapio-junho.pdf", "title": "Cardápio do refeitório — junho",
        "filetype": "pdf", "indexed_at": "2026-06-01", "created": "2026-05-29", "reliability": "high",
        "tags": ["noise"],
        "content": "Segunda: arroz, feijão e frango grelhado. Terça: macarrão ao sugo. Sexta: feijoada.",
        "metadata": {"author": "facilities", "producer": "OfficeSuite 14.2 (Windows 10)", "created": "2026-05-29"},
    },
    {
        "id": "doc-15", "url": "https://www.orionlab.test/governanca/ata-comite-2025.pdf", "title": "Ata do comitê de governança 2025",
        "filetype": "pdf", "indexed_at": "2025-12-05", "created": "2025-11-28", "reliability": "high",
        "tags": ["noise", "stale"],
        "content": "Classificação: confidencial. Aprovado o orçamento anual e a revisão da política de senhas.",
        "metadata": {"author": "m.teixeira", "producer": "OfficeSuite 14.2 (Windows 10)", "created": "2025-11-28"},
    },
]

REGISTRY: dict[str, Any] = {
    "domains": {
        "orionlab.test": {
            "created": "2019-02-11", "registrar": "Registro Fictício Ltda",
            "registrant": "Orion Labs (fictícia)", "privacy": False,
            "nameservers": ["ns1.orionlab.test"], "status": ["clientTransferProhibited"],
        },
        "orionlab-secure-login.test": {
            "created": "2026-06-08", "registrar": "Registro Fictício Ltda",
            "registrant": "REDACTED FOR PRIVACY", "privacy": True,
            "nameservers": ["ns.parkingnet.test"], "status": ["ok"],
        },
    },
    "dns": [
        {"name": "www.orionlab.test", "type": "A", "value": "10.77.10.20"},
        {"name": "files.orionlab.test", "type": "A", "value": "10.77.10.20"},
        {"name": "dev.orionlab.test", "type": "A", "value": "10.77.10.20"},
        {"name": "vpn.orionlab.test", "type": "A", "value": "10.77.10.30"},
        {"name": "hb.orionlab.test", "type": "A", "value": "10.77.10.25"},
        {"name": "mail.orionlab.test", "type": "A", "value": "10.77.10.28"},
        {"name": "orionlab.test", "type": "MX", "value": "10 mail.orionlab.test"},
        {"name": "orionlab.test", "type": "TXT", "value": "v=spf1 mx -all"},
        {"name": "orionlab-secure-login.test", "type": "A", "value": "203.0.113.77"},
        {"name": "update-check.orionlab-secure-login.test", "type": "A", "value": "203.0.113.77"},
    ],
    "ct": [
        {"name": "www.orionlab.test", "issued": "2025-09-01", "issuer": "Lab CA Fictícia"},
        {"name": "files.orionlab.test", "issued": "2025-09-01", "issuer": "Lab CA Fictícia"},
        {"name": "vpn.orionlab.test", "issued": "2025-09-02", "issuer": "Lab CA Fictícia"},
        {"name": "intranet.orionlab.test", "issued": "2025-11-03", "issuer": "Lab CA Fictícia"},
        {"name": "dev.orionlab.test", "issued": "2026-05-20", "issuer": "Lab CA Fictícia"},
        {"name": "orionlab-secure-login.test", "issued": "2026-06-08", "issuer": "Lab CA Fictícia"},
        {"name": "update-check.orionlab-secure-login.test", "issued": "2026-06-08", "issuer": "Lab CA Fictícia"},
    ],
}

DORK_PLAYBOOK = [
    "site:orionlab.test filetype:pdf",
    'site:orionlab.test intitle:"index of"',
    'site:orionlab.test "confidential"',
    'site:orionlab.test "confidencial"',
    "site:orionlab.test filetype:csv",
    "site:orionlab.test filetype:jpg",
    "site:intranet.orionlab.test",
    'intitle:"Orion Labs" -site:orionlab.test',
]


def generate() -> None:
    CORPUS_DIR.mkdir(parents=True, exist_ok=True)
    with (CORPUS_DIR / "corpus.jsonl").open("w", encoding="utf-8") as fh:
        for doc in CORPUS:
            fh.write(json.dumps(doc, ensure_ascii=False, sort_keys=True) + "\n")
    (CORPUS_DIR / "registry.json").write_text(
        json.dumps(REGISTRY, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    (CORPUS_DIR.parent / "dorks.txt").write_text("\n".join(DORK_PLAYBOOK) + "\n", encoding="utf-8")


def load_corpus() -> list[dict[str, Any]]:
    path = CORPUS_DIR / "corpus.jsonl"
    if not path.exists():
        return list(CORPUS)
    with path.open(encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def load_registry() -> dict[str, Any]:
    path = CORPUS_DIR / "registry.json"
    if not path.exists():
        return REGISTRY
    return json.loads(path.read_text(encoding="utf-8"))
