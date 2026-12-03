"""Motor de correlação: do evento isolado à hipótese avaliada.

Lê os eventos de TODAS as fontes e produz `output/report.md`. Cada achado separa:

  Observação — o que foi efetivamente visto na fonte
  Inferência — interpretação construída a partir de observações
  Hipótese   — explicação possível que ainda precisa de validação

e registra contra-evidências, explicações alternativas e perguntas em aberto.
A confiança nasce do número de FAMÍLIAS de fonte independentes que sustentam o achado
(dork, registros públicos, Nmap, tráfego, espacial) e cai quando há contradição ou
explicação alternativa não resolvida. Indicadores têm prazo de validade (TTL).
"""
from __future__ import annotations

import ipaddress  # [REF] usado em unsupported() em vez de split(".") frágil
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from .common import DEFAULT_AS_OF, EVENTS_DIR, LAB_SUBNET, ORG_DOMAIN, iso, parse_iso, read_events
from .spatial import distance

LEVELS = ["low", "medium", "high"]
LEVEL_PT = {"low": "baixa", "medium": "média", "high": "alta"}
FAMILY_PT = {
    "osint.dork": "busca avançada (dork)", "osint.registry": "registros públicos (RDAP/DNS/CT)",
    "net.nmap": "inventário Nmap", "net.pcap": "tráfego (PCAP)",
    "spatial.rssi": "espacial", "spatial.trilateration": "espacial",
}
TECHNIQUES = {
    "T1593.002": "Search Open Websites/Domains: Search Engines",
    "T1596.001": "Search Open Technical Databases: DNS/Passive DNS",
    "T1596.002": "Search Open Technical Databases: WHOIS",
    "T1596.003": "Search Open Technical Databases: Digital Certificates",
    "T1583.001": "Acquire Infrastructure: Domains",
    "T1566.002": "Phishing: Spearphishing Link",
    "T1046": "Network Service Discovery",
    "T1595": "Active Scanning",
    "T1071.004": "Application Layer Protocol: DNS",
}
PHOTO_TAG, FORUM_TAG = "geoint", "unverified_claim"


@dataclass
class Counter:
    text: str
    kind: str = "limit"   # limit | alternative_open | contradicts


@dataclass
class Finding:
    fid: str
    title: str
    kind: str                       # achado | hipótese
    statement: str
    observations: list[tuple[str, str]] = field(default_factory=list)
    inferences: list[str] = field(default_factory=list)
    counters: list[Counter] = field(default_factory=list)
    next_steps: list[str] = field(default_factory=list)
    families: set[str] = field(default_factory=set)
    techniques: set[str] = field(default_factory=set)

    @property
    def confidence(self) -> str:
        idx = min(len(self.families), 3) - 1
        idx -= sum(1 for c in self.counters if c.kind in ("alternative_open", "contradicts"))
        return LEVELS[max(idx, 0)]


def _fam(ev: dict[str, Any]) -> str:
    ds = ev["event"]["dataset"]
    return "spatial" if ds.startswith("spatial") else ds


def _ref(ev: dict[str, Any]) -> str:
    return f"{ev['event']['dataset']}·{ev['event']['id'][:8]}"


def _pick(events, dataset, **conds):
    out = []
    for e in events:
        if e["event"]["dataset"] != dataset:
            continue
        lab = e["lab"]
        if all(lab.get(k) == v for k, v in conds.items()):
            out.append(e)
    return out


def _docs(events) -> dict[str, tuple[dict[str, Any], dict[str, Any]]]:  # [REF] tipagem simplificada
    docs: dict[str, tuple[dict[str, Any], dict[str, Any]]] = {}
    for e in events:
        if e["event"]["dataset"] == "osint.dork":
            d = e["lab"]["document"]
            docs.setdefault(d["id"], (d, e))
    return docs


# --- Achados -------------------------------------------------------------------------------
def f1_lookalike(ev, docs) -> Finding | None:
    rdap = [e for e in _pick(ev, "osint.registry", record="rdap") if e["lab"]["domain"] == "orionlab-secure-login.test"]
    look = _pick(ev, "osint.registry", record="lookalike_inference")
    ct = [e for e in _pick(ev, "osint.registry", record="ct") if e["lab"]["domain"].endswith("orionlab-secure-login.test")]
    lookups = [e for e in _pick(ev, "net.pcap", alert="lookalike_lookup") if e["dns"]["question"]["name"] == "orionlab-secure-login.test"]
    page = [(d, e) for d, e in docs.values() if "phishing_page" in d["tags"]]
    if not (rdap and lookups):
        return None
    f = Finding("F1", "Domínio parecido com o SSO da Orion Labs", "hipótese",
                "O domínio orionlab-secure-login.test foi preparado para imitar o SSO da Orion Labs e já foi consultado por colaboradores.")
    for e in rdap:
        f.observations.append((f"RDAP: domínio criado em {e['lab']['rdap']['created']} com registrante sob privacidade ({e['lab']['domain_age_days']} dia(s) antes da análise).", _ref(e)))
    for e in ct:
        f.observations.append((f"Certificate Transparency: certificado para {e['lab']['domain']} emitido em {e['lab']['fact_time'][:10]}.", _ref(e)))
    for d, e in page:
        f.observations.append((f"Página \"{d['title']}\" indexada em {d['indexed_at']} no domínio parecido, pedindo credenciais corporativas.", _ref(e)))
    hosts = sorted({e["source"]["ip"] for e in lookups})
    f.observations.append((f"{len(hosts)} host(s) internos resolveram o domínio: {', '.join(hosts)}.", _ref(lookups[0])))
    f.inferences += [e["message"] for e in look[:1]]
    f.inferences.append("Domínio recente + marca embutida + certificado emitido no mesmo dia + página de login clonada formam um padrão compatível com preparação de phishing.")
    f.families |= {"osint.registry", "net.pcap"} | ({"osint.dork"} if page else set())
    f.techniques |= {"T1583.001", "T1566.002", "T1596.002", "T1596.003"}
    flows_to_ip = [e for e in _pick(ev, "net.pcap", alert="flow_summary") if e.get("destination", {}).get("ip") == "203.0.113.77"]
    if not flows_to_ip:
        f.counters.append(Counter("Nenhum fluxo HTTP/HTTPS para 203.0.113.77 aparece na captura: só há resolução DNS. Não há prova de que alguém tenha aberto a página ou enviado credenciais."))
    f.counters.append(Counter("A proteção de privacidade do registro impede identificar o registrante; isso NÃO permite atribuir a um agente específico."))
    f.next_steps += ["Solicitar takedown/bloqueio do domínio (com registro da evidência) e revisar logs de proxy/e-mail dos três hosts.",
                     "Forçar redefinição de credenciais dos usuários que resolveram o domínio até confirmar que não houve submissão."]
    return f


def f2_beacon(ev, docs) -> Finding | None:
    per = [e for e in _pick(ev, "net.pcap", alert="periodic_dns") if "orionlab-secure-login" in e["dns"]["question"]["name"]]
    legit = [e for e in _pick(ev, "net.pcap", alert="periodic_dns") if e["dns"]["question"]["name"] == "hb.orionlab.test"]
    if not per:
        return None
    p = per[0]
    f = Finding("F2", "Consultas DNS periódicas do host 10.77.10.45", "hipótese",
                f"O host {p['source']['ip']} pode estar se comunicando com infraestrutura ligada ao domínio parecido (canal de comando e controle via DNS).")
    f.observations.append((f"{p['source']['ip']} consultou {p['dns']['question']['name']} (TXT) {p['lab']['stats']['queries']}x, intervalo médio {p['lab']['stats']['interval_mean_s']} s, CV={p['lab']['stats']['cv']}.", _ref(p)))
    parent = [e for e in _pick(ev, "osint.registry", record="rdap") if e["lab"]["domain"] == "orionlab-secure-login.test"]
    if parent:
        f.observations.append((f"O domínio pai é o mesmo registrado em {parent[0]['lab']['rdap']['created']} sob privacidade (ver F1).", _ref(parent[0])))
        f.families.add("osint.registry")
    f.families.add("net.pcap")
    f.inferences += ["Intervalos quase constantes indicam processo automatizado, não navegação humana.",
                     "Compartilhar o domínio pai com a infraestrutura de F1 liga os dois achados por infraestrutura, mas não prova que sejam o mesmo operador."]
    f.techniques |= {"T1071.004"}
    hb_docs = [d for d, _ in docs.values() if "benign_explanation" in d["tags"]]
    if legit and hb_docs:
        f.counters.append(Counter(f"Periodicidade sozinha não prova maldade: {legit[0]['source']['ip']} também faz DNS periódico a cada {legit[0]['lab']['stats']['interval_mean_s']} s, mas é um heartbeat documentado na wiki interna ({hb_docs[0]['id']}) e usa domínio da própria organização."))
    f.counters.append(Counter("Não foi encontrada documentação interna para update-check.*; ausência de explicação benigna não é evidência de ausência de uma."))
    f.counters.append(Counter("A captura não mostra como o host 10.77.10.45 chegou a esse estado (vetor inicial desconhecido)."))
    f.next_steps += ["Isolar o host para análise forense (processos, persistência, histórico do navegador) antes de concluir.",
                     "Criar detecção para TXT recorrente a domínios com menos de 30 dias de idade."]
    return f


def f3_scan(ev, docs) -> Finding | None:
    scans = _pick(ev, "net.pcap", alert="syn_scan")
    if not scans:
        return None
    s = scans[0]
    f = Finding("F3", "Varredura de portas contra o gateway legado", "hipótese",
                f"{s['source']['ip']} fez reconhecimento ativo de serviços em {s['destination']['ip']}.")
    f.observations.append((f"{s['source']['ip']} enviou SYN para {s['lab']['stats']['distinct_ports']} portas distintas de {s['destination']['ip']} em poucos segundos.", _ref(s)))
    f.families.add("net.pcap")
    vpn_dns = [e for e in _pick(ev, "osint.registry", record="dns") if e["lab"]["dns_value"] == s["destination"]["ip"]]
    if vpn_dns:
        f.observations.append((f"Registros DNS públicos apontam {vpn_dns[0]['lab']['domain']} para {s['destination']['ip']}: o alvo é o gateway VPN conhecido.", _ref(vpn_dns[0])))
        f.families.add("osint.registry")
    vpn_doc = [(d, e) for d, e in docs.values() if "vpn" in d["content"].lower()]
    if vpn_doc:
        f.observations.append((f"O manual \"{vpn_doc[0][0]['title']}\" ({vpn_doc[0][0]['filetype']}), indexado publicamente, cita o gateway.", _ref(vpn_doc[0][1])))
        f.families.add("osint.dork")
    nm = [e for e in _pick(ev, "net.nmap") if e.get("destination", {}).get("ip") == s["destination"]["ip"]]
    if nm:
        ports = sorted(e["destination"]["port"] for e in nm)
        clear = sorted(e["destination"]["port"] for e in nm if "cleartext_protocol" in e["lab"].get("exposure", []))
        f.observations.append((f"Nmap autorizado no laboratório confirma serviços abertos nas portas {ports}; protocolos em texto claro: {clear}.", _ref(nm[0])))
        f.families.add("net.nmap")
        f.inferences.append("Os serviços legados em texto claro são justamente o que uma varredura reveladora procuraria: o alvo é plausível, não aleatório.")
    f.inferences.append("A velocidade e a cobertura de portas são típicas de ferramenta automatizada, e não de acesso legítimo a um serviço.")
    f.techniques |= {"T1046", "T1595"}
    f.counters.append(Counter(f"{s['source']['ip']} não aparece em nenhuma outra fonte. Pode ser um scanner de vulnerabilidades autorizado: é preciso checar inventário de ativos e janelas de varredura antes de tratar como hostil.", "alternative_open"))
    f.next_steps += ["Confrontar 10.77.10.66 com o inventário de ativos e o calendário de varreduras autorizadas.",
                     "Desativar ou restringir FTP, Telnet e finger no gateway; migrar o acesso para canais cifrados."]
    return f


def f4_exposure(ev, docs) -> Finding | None:
    if not docs:
        return None
    f = Finding("F4", "Superfície exposta por indexação e registros públicos", "achado",
                "A organização publica, sem perceber, informação suficiente para facilitar reconhecimento e engenharia social.")
    f.families.add("osint.dork")
    for tag, text in (("directory_listing", "Listagem de diretório aberta (\"Index of\") expondo backups e planilha de colaboradores"),
                      ("tech_disclosure", "Documentos públicos que revelam tecnologias, versões, autoria e software de produção"),
                      ("intranet_indexed", "Página de intranet indexada, revelando a rotina do agente de monitoramento")):
        for d, e in docs.values():
            if tag in d["tags"]:
                f.observations.append((f"{text}: {d['title']} ({d['url']}).", _ref(e)))
    good = [(d, e) for d, e in docs.values() if "good_practice" in d["tags"]]
    if good:
        f.observations.append(("Ponto positivo: security.txt (RFC 9116) publicado com canal de contato e política de divulgação.", _ref(good[0][1])))
    ct_intra = [e for e in _pick(ev, "osint.registry", record="ct") if e["lab"]["domain"].startswith("intranet.")]
    if ct_intra:
        f.observations.append(("O nome intranet.orionlab.test foi revelado em Certificate Transparency, mesmo sem DNS público.", _ref(ct_intra[0])))
        f.families.add("osint.registry")
    nm_clear = [e for e in _pick(ev, "net.nmap") if "cleartext_protocol" in e["lab"].get("exposure", [])]
    if nm_clear:
        ports = sorted(e["destination"]["port"] for e in nm_clear)
        f.observations.append((f"Nmap (rede isolada, alvo autorizado) encontrou serviços em texto claro nas portas {ports} do gateway legado.", _ref(nm_clear[0])))
        f.families.add("net.nmap")
    f.inferences += ["Metadados de autoria e software (ex.: OfficeSuite 14.2) ajudam um atacante a montar pretextos críveis.",
                     "Cada fragmento é inofensivo sozinho; juntos formam um mosaico sobre pessoas, stack e rotina."]
    f.techniques |= {"T1593.002", "T1596.003"}
    stale = [d for d, _ in docs.values() if "stale" in d["tags"]]
    if stale:
        f.counters.append(Counter(f"{len(stale)} documento(s) são antigos ({', '.join(d['id'] for d in stale)}): existir no índice não prova que a informação ainda é válida."))
    f.next_steps += ["Remover o listing de /backup, retirar os arquivos do ar e rotacionar o que possa ter vazado.",
                     "Higienizar metadados antes de publicar e revisar o que a intranet expõe ao buscador (noindex/robots/autenticação)."]
    return f


def f5_spatial(ev, docs) -> Finding | None:
    tri = _pick(ev, "spatial.trilateration")
    photos = [(d, e) for d, e in docs.values() if PHOTO_TAG in d["tags"]]
    if not (tri and photos):
        return None
    t, (pd, pe) = tri[0], photos[0]
    est, margin = t["lab"]["estimate"], t["lab"]["p95_margin_m"]
    gps = pd["metadata"]["gps_local"]
    dist = round(distance((est["x"], est["y"]), (gps["x"], gps["y"])), 2)
    gap = (parse_iso(t["lab"]["fact_time"]) - parse_iso(pd["metadata"]["datetime_original"] + "Z")).days
    f = Finding("F5", "O emissor estimado coincide com o local da foto?", "hipótese",
                "A posição estimada do emissor sintético seria compatível com o local registrado nos metadados da foto do evento.")
    f.observations += [(f"Trilateração com 3 sensores estimou o emissor em ({est['x']}, {est['y']}) m (margem p95 ≈ {margin} m).", _ref(t)),
                       (f"Metadados da foto indicam ({gps['x']}, {gps['y']}) m, capturada em {pd['metadata']['datetime_original'][:10]} e publicada em {pd['metadata']['published_at']}.", _ref(pe))]
    f.families |= {"spatial", "osint.dork"}
    f.inferences.append(f"As duas posições distam {dist} m.")
    if dist > margin:
        f.counters.append(Counter(f"A distância ({dist} m) é maior que a margem p95 do método ({margin} m): estão próximas, porém estatisticamente distinguíveis.", "contradicts"))
    f.counters.append(Counter(f"A foto foi capturada {gap} dias antes das medições: coincidência espacial sem coincidência temporal enfraquece qualquer vínculo.", "contradicts"))
    f.counters.append(Counter("Coordenadas EXIF podem estar ausentes, alteradas ou ter sido publicadas muito depois da captura."))
    f.next_steps += ["Não usar este vínculo como evidência. Buscar fontes independentes (imagem de satélite, referências visuais, logs de acesso físico).",
                     "Aumentar o número de sensores e amostras para reduzir a margem antes de tirar conclusões."]
    return f


def quarantine(ev, docs) -> list[str]:
    out = []
    for d, e in docs.values():
        if FORUM_TAG in d["tags"]:
            corroborated = any(d["id"] != x["lab"].get("document", {}).get("id") and "nightheron" in x["message"].lower() for x in ev)
            out.append(f"**{d['title']}** ({d['url']}, `{_ref(e)}`): confiabilidade da fonte *{LEVEL_PT.get(d['reliability'], d['reliability'])}*, sem provas ou amostras e "
                       f"{'com' if corroborated else 'sem'} corroboração independente nos registros, na rede ou na varredura. "
                       "Foi publicado um dia após o registro do domínio parecido: pode ser coincidência, ruído deliberado ou oportunismo. "
                       "Fica em quarentena até haver evidência independente.")
    return out


def unsupported(ev) -> list[str]:
    flows = _pick(ev, "net.pcap", alert="flow_summary")
    # [REF] comparação robusta via ipaddress, não split(".") frágil
    try:
        lab_net = ipaddress.ip_network(LAB_SUBNET, strict=False)
        def _is_external(ip: str) -> bool:
            try:
                return ipaddress.ip_address(ip) not in lab_net
            except ValueError:
                return False
        external = [e for e in flows if _is_external(e.get("destination", {}).get("ip", ""))]
    except Exception:
        external = []
    items = ["**Credenciais de colaboradores foram capturadas** — não há evidência de submissão: apenas resolução DNS para o domínio parecido.",
             "**Um grupo específico é o responsável** — a infraestrutura usa registro sob privacidade e a única menção é uma fonte de baixa confiabilidade."]
    if not external:
        items.append("**Houve exfiltração volumosa de dados** — a captura não contém conexões TCP/HTTP para endereços externos.")
    return items


# --- Linha do tempo, IOCs, relatório ------------------------------------------------------------
def timeline(ev) -> list[tuple[str, str, str, str]]:
    rows, seen = [], set()
    for e in ev:
        ds, lab, msg = e["event"]["dataset"], e["lab"], e["message"]
        ft = lab.get("fact_time")
        if not ft or ft < "2026-05-28":
            continue
        keep = (
            (ds == "osint.registry" and lab.get("record") in ("rdap", "ct") and "orionlab-secure-login" in lab.get("domain", ""))
            or (ds == "osint.dork" and set(lab["document"]["tags"]) & {"phishing_page", "unverified_claim", "geoint"})
            or (ds == "net.pcap" and lab.get("alert") in ("syn_scan", "periodic_dns", "lookalike_lookup"))
            or ds == "spatial.trilateration"
        )
        if keep and (ft, msg) not in seen:
            seen.add((ft, msg))
            rows.append((ft, FAMILY_PT.get(ds, ds), msg, {"observation": "observação", "inference": "inferência", "hypothesis": "hipótese"}[lab["evidence_type"]]))
    return sorted(rows)


def iocs(ev, as_of: datetime) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []

    def add(kind, value, first, last, ttl, note):
        exp = parse_iso(last) + timedelta(days=ttl)
        out.append({"kind": kind, "value": value, "first": first[:10], "last": last[:10], "ttl": ttl, "expires": exp.strftime("%Y-%m-%d"),
                    "status": "ativo" if exp >= as_of else "expirado — revalidar", "note": note})

    rdap = [e for e in _pick(ev, "osint.registry", record="rdap") if e["lab"]["domain"] == "orionlab-secure-login.test"]
    lk = [e for e in _pick(ev, "net.pcap", alert="lookalike_lookup") if e["dns"]["question"]["name"] == "orionlab-secure-login.test"]
    per = [e for e in _pick(ev, "net.pcap", alert="periodic_dns") if "orionlab-secure-login" in e["dns"]["question"]["name"]]
    scan = _pick(ev, "net.pcap", alert="syn_scan")
    if rdap and lk:
        add("domínio", "orionlab-secure-login.test", rdap[0]["lab"]["fact_time"], max(e["lab"]["fact_time"] for e in lk), 30, "imita o SSO; registro sob privacidade")
    if per:
        add("domínio", per[0]["dns"]["question"]["name"], per[0]["lab"]["fact_time"], per[0]["lab"]["stats"]["last_seen"], 30, "consultas TXT periódicas")
        add("IP interno", per[0]["source"]["ip"], per[0]["lab"]["fact_time"], per[0]["lab"]["stats"]["last_seen"], 7, "host de interesse; pode ser comprometido")
    if rdap:
        add("IP externo", "203.0.113.77", rdap[0]["lab"]["fact_time"], (lk or per)[0]["lab"]["fact_time"] if (lk or per) else rdap[0]["lab"]["fact_time"], 14, "resolução do domínio parecido (TEST-NET-3)")
    if scan:
        add("IP interno", scan[0]["source"]["ip"], scan[0]["lab"]["fact_time"], scan[0]["lab"]["fact_time"], 7, "origem da varredura; verificar se é autorizado")
    return out


def build_report(as_of: datetime = DEFAULT_AS_OF) -> str:
    ev = read_events()
    if not ev:
        raise SystemExit("Nenhum evento encontrado em output/events. Rode `orion all --offline` primeiro.")
    docs = _docs(ev)
    findings = [f for f in (f1_lookalike(ev, docs), f2_beacon(ev, docs), f3_scan(ev, docs), f4_exposure(ev, docs), f5_spatial(ev, docs)) if f]
    counts: dict[str, int] = {}
    for e in ev:
        counts[e["event"]["dataset"]] = counts.get(e["event"]["dataset"], 0) + 1

    L: list[str] = []
    w = L.append
    w("# Relatório de investigação OSINT — Cenário Orion Labs (sintético)\n")
    w("> ⚠️ **Todos os dados são fictícios** (domínios `.test`, endereços privados e TEST-NET-3). Este relatório demonstra o *método*, não um caso real.\n")
    w(f"- **Referência temporal do relatório (as-of):** {iso(as_of)}")
    w(f"- **Eventos analisados:** {len(ev)} — " + ", ".join(f"`{k}`: {v}" for k, v in sorted(counts.items())))
    w("- **Método:** observação → inferência → hipótese, com contra-evidências e confiança por famílias de fonte independentes\n")
    w("## 1. Pergunta investigativa\n")
    w("*Há indícios de que a Orion Labs está sendo alvo de reconhecimento e de phishing e, se houver, o que a defesa deve fazer agora?* "
      "O objetivo não é descobrir tudo, e sim responder a esta pergunta.\n")
    w("## 2. Resumo executivo\n")
    hi = [f for f in findings if f.confidence == "high"]
    w(f"Foram avaliados {len(findings)} achados; {len(hi)} com confiança alta. O mais sólido é a preparação de um domínio parecido com o SSO "
      "(F1), sustentado por registros públicos, índice de busca e tráfego. O padrão de DNS periódico (F2) e a varredura de portas (F3) são "
      "plausíveis, mas dependem de validação: ambos têm explicações alternativas. O vínculo espacial com a foto (F5) **não** deve ser usado como evidência.\n")
    w("## 3. Achados\n")
    for f in findings:
        w(f"### {f.fid} — {f.title}\n")
        w(f"**{f.kind.capitalize()}:** {f.statement}  ")
        w(f"**Confiança:** {LEVEL_PT[f.confidence]} — {len(f.families)} família(s) de fonte: " + ", ".join(sorted(FAMILY_PT.get(x, x) for x in f.families)) + "\n")
        w("**Observações**\n")
        for text, ref in f.observations:
            w(f"- {text} `[{ref}]`")
        w("\n**Inferências**\n")
        for t in f.inferences:
            w(f"- {t}")
        w("\n**Limites, contra-evidências e explicações alternativas**\n")
        for c in f.counters:
            tag = {"limit": "limite", "alternative_open": "alternativa em aberto", "contradicts": "enfraquece"}[c.kind]
            w(f"- *({tag})* {c.text}")
        w("\n**Próximos passos**\n")
        for s in f.next_steps:
            w(f"- {s}")
        w("")
    w("## 4. Linha do tempo reconstruída (horário do fato, UTC)\n")
    w("Cada linha usa o horário do **fato** (criação do documento, emissão do certificado, pacote na rede) e não o horário em que o analista consultou a fonte.\n")
    w("| Quando | Fonte | Evento | Tipo |\n|---|---|---|---|")
    for ft, src, msg, kind in timeline(ev):
        w(f"| {ft.replace('T', ' ').replace('Z', '')} | {src} | {msg.replace('|', '/')} | {kind} |")
    w("\n## 5. Indicadores com prazo de validade\n")
    w("Indicadores envelhecem: IPs são reutilizados e domínios mudam de dono. Cada linha tem TTL; depois dele, revalide antes de bloquear.\n")
    w("| Tipo | Valor | Primeira vez | Última vez | TTL (dias) | Expira em | Status | Nota |\n|---|---|---|---|---|---|---|---|")
    for i in iocs(ev, as_of):
        w(f"| {i['kind']} | `{i['value']}` | {i['first']} | {i['last']} | {i['ttl']} | {i['expires']} | {i['status']} | {i['note']} |")
    w("\n## 6. Mapeamento MITRE ATT&CK\n")
    w("As técnicas de reconhecimento mostram **o que um adversário também enxergaria** pelas mesmas fontes abertas.\n")
    w("| Técnica | Nome | Eventos |\n|---|---|---|")
    tc: dict[str, int] = {}
    for e in ev:
        for t in e.get("threat", {}).get("technique", {}).get("id", []):
            tc[t] = tc.get(t, 0) + 1
    for t, n in sorted(tc.items()):
        w(f"| [{t}](https://attack.mitre.org/techniques/{t.replace('.', '/')}/) | {TECHNIQUES.get(t, '—')} | {n} |")
    w("\n## 7. Informação em quarentena (não usada como evidência)\n")
    for q in quarantine(ev, docs) or ["Nenhuma."]:
        w(f"- {q}")
    w("\n## 8. Hipóteses sem sustentação\n")
    for u in unsupported(ev):
        w(f"- {u}")
    w("\n## 9. Recomendações ao SOC\n")
    for r in ["Bloquear (com revisão) o domínio parecido e seu subdomínio; manter o TTL do indicador e reavaliar na expiração.",
              "Criar detecção de **DNS periódico** (CV baixo) filtrando por idade do domínio, para não alertar o heartbeat legítimo.",
              "Monitorar Certificate Transparency para a marca (novos certificados com `orionlab` em domínios de terceiros).",
              "Corrigir as exposições de F4 e desativar os serviços em texto claro do gateway legado.",
              "Registrar esta investigação com observação/inferência/hipótese separadas, para que outro analista reproduza e conteste."]:
        w(f"- {r}")
    w("\n## 10. Metodologia e limites\n")
    w("- Reprodutível: relógio sintético fixo, sementes fixas e IDs de evento determinísticos; rode `orion all --offline` e compare.")
    w("- A confiança é um **auxílio de triagem**, não probabilidade calibrada: nasce de contagem de famílias de fonte e de penalidades explícitas.")
    w("- Correlação não é causalidade; coincidência temporal não é participação; e conclusão de modelo ou de script não é evidência até ser verificada na fonte.")
    return "\n".join(L) + "\n"


def run(as_of: datetime | None = None) -> str:
    text = build_report(as_of or DEFAULT_AS_OF)
    (EVENTS_DIR.parent / "report.md").write_text(text, encoding="utf-8")
    return text
