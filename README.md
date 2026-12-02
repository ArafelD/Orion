<div align="center">

# 🧩 Definição/guia do laboratório Orion

### Cinco pedaços de informação. Nenhum deles diz nada sozinho. Juntos, contam uma história.

*O laboratório prático do artigo **"O Rastro Que Ninguém Apagou"** — OSINT, correlação e a arte de saber o que os dados realmente significam.*

[![CI](https://github.com/SEU-USUARIO/osint-lab-takedown/actions/workflows/ci.yml/badge.svg)](https://github.com/SEU-USUARIO/osint-lab-takedown/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-2ea44f.svg)](LICENSE)
![Python](https://img.shields.io/badge/python-3.10%20%7C%203.12-3776AB?logo=python&logoColor=white)
![Docker Compose](https://img.shields.io/badge/docker-compose-2496ED?logo=docker&logoColor=white)
![Elastic Stack](https://img.shields.io/badge/Elastic%20Stack-8.15-005571?logo=elastic&logoColor=white)
![Nmap](https://img.shields.io/badge/Nmap-isolated%20network-4682B4)
![Scapy](https://img.shields.io/badge/Scapy-synthetic%20traffic-6A5ACD)
![PyShark](https://img.shields.io/badge/PyShark-0.6-1679A7?logo=wireshark&logoColor=white)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK%20mapped-B22222)
![Focus](https://img.shields.io/badge/focus-OSINT%20%C2%B7%20CTI%20%C2%B7%20Blue%20Team-8A2BE2)
![Data](https://img.shields.io/badge/data-100%25%20synthetic-2ea44f)
![Use](https://img.shields.io/badge/use-lab%20only%20%C2%B7%20defensive-orange)
![LGPD](https://img.shields.io/badge/privacy-LGPD%20aware-1F6FEB)
![Language](https://img.shields.io/badge/docs-pt--BR-009C3B)
![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20macOS%20%7C%20WSL2-lightgrey)

</div>

---

> ⚖️ **Aviso legal e ético.** Este laboratório é **educacional e defensivo**. Todos os dados são **fictícios** (organização "Orion Labs", domínios `.test`, IPs privados e do bloco de documentação). Nada é enviado a sistemas de terceiros: o Nmap roda numa rede Docker **interna** contra alvos que você mesmo sobe, e o tráfego "de ataque" existe apenas como arquivo PCAP construído em memória. No Brasil, acessar sistemas sem autorização pode configurar crime (**Lei nº 12.737/2012**, "Lei Carolina Dieckmann") e o tratamento de dados pessoais, ainda que públicos, é regulado pela **LGPD (Lei nº 13.709/2018)**. Use apenas em ambientes seus ou expressamente autorizados. Detalhes em [`docs/etica-e-escopo.md`](docs/etica-e-escopo.md).

## 📖 Índice

1. [A ideia em um minuto](#-a-ideia-em-um-minuto)
2. [Mapa do laboratório: cinco dimensões](#-mapa-do-laboratório-cinco-dimensões)
3. [Arquitetura](#-arquitetura)
4. [Início rápido](#-início-rápido)
5. [Roteiro guiado: seis missões](#-roteiro-guiado-seis-missões)
6. [Kibana: explorando o mosaico](#-kibana-explorando-o-mosaico)
7. [Gabarito do cenário (spoiler)](#-gabarito-do-cenário-spoiler)
8. [Formato dos eventos](#-formato-dos-eventos)
9. [Estrutura do repositório](#-estrutura-do-repositório)
10. [Reprodutibilidade e testes](#-reprodutibilidade-e-testes)
11. [Segurança do próprio laboratório](#-segurança-do-próprio-laboratório)
12. [Solução de problemas](#-solução-de-problemas)
13. [Roadmap e contribuição](#-roadmap-e-contribuição)

---

## 💡 A ideia em um minuto

O caso **Mitnick × Shimomura** é a **inspiração conceitual**: ele mostra que um episódio complexo só se deixa entender quando rastros de naturezas diferentes são colocados lado a lado e confrontados. O laboratório **não reproduz** o caso histórico nem nenhuma técnica de intrusão. Ele reconstrói o *raciocínio investigativo* num cenário inventado:

> A **Orion Labs** (fictícia) percebe que algo estranho acontece em torno do seu nome. Um domínio parecido com o SSO surge na internet, um host interno começa a "conversar" com um endereço desconhecido a cada minuto e alguém bate em todas as portas do gateway VPN. **Você** é o analista. Sua missão: separar **observação**, **inferência** e **hipótese** — e descobrir o que as evidências *permitem* afirmar.

O laboratório responde, na prática, à tese do artigo: **a qualidade da inteligência depende menos da quantidade de dados e mais da capacidade de conectá-los com honestidade.**

## 🗺️ Mapa do laboratório: cinco dimensões

| # | Dimensão | O que você pratica | Tecnologia | Comando | ATT&CK (visão do adversário) |
|---|---|---|---|---|---|
| 1 | **Fontes abertas** | Google Dorking numa base fictícia; RDAP/DNS/Certificate Transparency sintéticos | Python (simulador de operadores) | `dork`, `recon` | T1593.002, T1596.001-003 |
| 2 | **Correlação** | Organizar eventos, enxergar padrões temporais, ligar evidências | Elasticsearch · Logstash · Kibana | `correlate` + Kibana | — |
| 3 | **Infraestrutura e serviços** | Inventário de serviços numa rede isolada | Nmap (`-sT -sV`) em Docker | `scan` / `nmap-parse` | T1046, T1595 |
| 4 | **Tráfego e metadados** | Reconstruir uma sequência de eventos a partir de pacotes | Scapy (gera) · PyShark (analisa) | `pcap-gen`, `pcap-analyze` | T1071.004, T1566.002 |
| 5 | **Análise espacial simulada** | Estimar posição por RSSI e entender a margem de erro | 3 sensores em containers · trilateração em Python | `spatial` | — |

Cada dimensão produz **eventos** num formato único. O módulo `correlate` os lê e escreve `output/report.md`: um relatório com achados, contra-evidências, linha do tempo, indicadores com **prazo de validade** e informação **em quarentena**.

## 🏗️ Arquitetura

```mermaid
flowchart LR
  subgraph lab_net["🔒 lab_net (rede Docker INTERNA, sem internet)"]
    W["target-web<br/>nginx · 10.77.10.20"]
    L["target-legacy<br/>banners FTP/SSH/Telnet/finger · 10.77.10.30"]
    SA["sensor-a (0,0)"]
    SB["sensor-b (50,0)"]
    SC["sensor-c (25,43)"]
    N["scanner<br/>Nmap -sT -sV · 10.77.10.10"]
    T["labtk<br/>dork · recon · scapy · pyshark · trilateração · correlação"]
    LS["Logstash"]
    ES[("Elasticsearch")]
    KB["Kibana"]
  end
  N -- "varre" --> W
  N -- "varre" --> L
  SA & SB & SC -- "RSSI sintético (HTTP)" --> T
  N -- "nmap.xml" --> T
  T -- "output/events/*.jsonl" --> LS --> ES --> KB
  T -- "output/report.md" --> R(["📄 relatório"])
  KB -. "127.0.0.1:5601" .-> U(("você"))
```

| Serviço | IP | Papel |
|---|---|---|
| `target-web` | 10.77.10.20 | Site fictício com **listagem de diretório aberta** em `/backup/` e `security.txt` |
| `target-legacy` | 10.77.10.30 | "Gateway VPN legado": só devolve banners (FTP 21, SSH 22, Telnet 23, finger 79). Não implementa protocolo algum |
| `sensor-a/b/c` | 10.77.10.51–53 | Medem RSSI fictício de um emissor escondido e expõem `/rssi` |
| `scanner` | 10.77.10.10 | Nmap sem privilégios (connect scan), sob demanda |
| `labtk` | — | Todas as ferramentas Python, sob demanda |
| `elasticsearch` · `logstash` · `kibana` | — | Pipeline de ingestão e exploração (Kibana só em `127.0.0.1:5601`) |

## 🚀 Início rápido

### Opção A — Sem Docker (2 minutos, cobre 90% do aprendizado)

```bash
git clone https://github.com/SEU-USUARIO/osint-lab-takedown.git
cd osint-lab-takedown
make setup                       # cria .venv e instala dependências
source .venv/bin/activate
sudo apt install tshark          # opcional: motor do PyShark (sem ele, o laboratório usa Scapy)
make offline                     # roda o cenário inteiro e gera output/report.md
make report                      # lê o relatório
```

Sem Docker, os sensores são simulados localmente com o **mesmo** modelo físico, e a etapa do Nmap é pulada.

### Opção B — Completo, com Docker

Requisitos: Docker + Docker Compose v2, **~4 GB de RAM livres** para a Elastic Stack.

```bash
cp .env.example .env             # opcional
make up                          # alvos, sensores, Elasticsearch, Logstash, Kibana
make lab                         # Nmap isolado + cenário completo + relatório
open http://127.0.0.1:5601       # Kibana (a 1ª subida leva 1–2 min)
make down                        # ao terminar
```

> No Linux, o Elasticsearch pode exigir `sudo sysctl -w vm.max_map_count=262144`.

## 🎯 Roteiro guiado: seis missões

Em cada missão: rode, **observe**, depois responda à pergunta. Sem Docker use `python -m labtk <cmd>`; com Docker, `docker compose run --rm labtk <cmd>`.

### 🕵️ Missão 1 — O buscador que sabe demais (Google Dorking)

```bash
python -m labtk dork 'site:orionlab.test filetype:pdf'
python -m labtk dork 'site:orionlab.test intitle:"index of"'
python -m labtk dork 'intitle:"Orion Labs" -site:orionlab.test'
python -m labtk dork --playbook          # executa todos e gera eventos
```
Operadores: `site:` `filetype:`/`ext:` `intitle:` `intext:` `inurl:` `"frase"` `-negação`.
**Observe:** o diretório `/backup/` aberto, o manual da VPN com metadados de autoria e a página de login num domínio que **não** é da Orion.
**Pergunte-se:** o manual é de 2024. Ele ainda descreve a realidade? Quem publicou o post do "grupo NightHeron" e que provas ele apresenta?

### 🗂️ Missão 2 — Registros que falam (RDAP · DNS · CT)

```bash
python -m labtk recon orionlab-secure-login.test
python -m labtk recon                    # playbook completo
```
**Observe:** domínio criado **2 dias** antes, registrante sob privacidade, certificados emitidos no mesmo dia. Em Certificate Transparency aparece até o nome `intranet.orionlab.test`.
**Pergunte-se:** domínio novo é *prova* de má intenção ou apenas um *sinal*?

### 🔭 Missão 3 — A cidade vista do mapa (Nmap isolado)

```bash
make scan                                # Docker
python -m labtk nmap-parse               # converte output/raw/nmap.xml em eventos
```
**Observe:** o gateway legado expõe FTP, Telnet e finger — protocolos em texto claro.
**Pergunte-se:** ter o mapa da cidade autoriza entrar nas casas? (Spoiler: não. Alvos próprios, rede interna, `-sT`.)

### 📡 Missão 4 — Pacotes contam histórias (Scapy + PyShark)

```bash
python -m labtk pcap-gen                 # constrói output/raw/scenario.pcap (nada vai à rede)
python -m labtk pcap-analyze             # PyShark; usa Scapy se não houver tshark
```
Três detectores explicáveis: **varredura SYN**, **DNS periódico** (coeficiente de variação) e **domínio parecido com a marca**. Abra o PCAP no Wireshark e confira.
**Observe:** dois hosts fazem DNS periódico. Um a cada 300 s (documentado na wiki interna), outro a cada ~60 s (sem documentação).
**Pergunte-se:** o que distingue os dois? *(Dica: periodicidade nunca foi o critério.)*

### 📍 Missão 5 — Precisão não é certeza (RSSI + trilateração)

```bash
python -m labtk spatial --offline        # ou, com Docker: make lab
```
Três sensores estimam a posição de um emissor fictício. O laboratório roda um **Monte Carlo** e mostra como o erro cresce com o ruído (σ). A estimativa pode cair a menos de 1 m da verdade e, ainda assim, **não bastar** para ligar o emissor à foto do evento.
**Pergunte-se:** a foto é de 13 dias antes e a distância excede a margem p95. Você usaria isso como evidência?

### 🧵 Missão 6 — Do mosaico à conclusão (correlação)

```bash
python -m labtk correlate
python -m labtk correlate --as-of 2026-08-01T00:00:00Z   # envelhece os indicadores
less output/report.md
```
**Observe:** cada achado traz *observações*, *inferências*, *limites/alternativas* e *próximos passos*; a confiança **cai** quando há explicação alternativa em aberto; o post do fórum fica em **quarentena**; e três hipóteses populares ("credenciais roubadas", "grupo X", "exfiltração") aparecem como **sem sustentação**.
**Pergunte-se:** qual seria seu próximo passo para *tentar derrubar* a hipótese F2?

## 📊 Kibana: explorando o mosaico

Abra **http://127.0.0.1:5601 → Discover**. O data view `takedown-events` e o período padrão (08–11/06/2026) já vêm configurados. Buscas salvas são importadas em *melhor esforço*; se faltarem, use KQL:

| Pergunta | KQL |
|---|---|
| Só o que é interpretação | `lab.evidence_type : "inference"` |
| Alertas de rede (sem ruído) | `event.dataset : "net.pcap" and not lab.alert : "flow_summary"` |
| Tudo sobre o domínio parecido | `lab.domain : *orionlab-secure-login* or dns.question.name : *orionlab-secure-login*` |
| Exposições (dork + Nmap) | `event.dataset : "osint.dork" or event.dataset : "net.nmap"` |
| O que o scanner viu em texto claro | `lab.exposure : "cleartext_protocol"` |
| Eventos mapeados no ATT&CK | `threat.technique.id : *` |
| Baixa confiança | `lab.confidence : "low"` |

Desafio: crie um *Lens* de **contagem por `event.dataset`**, colorido por `lab.evidence_type`. Quanto do seu acervo é observação e quanto é palpite?

## 🔓 Gabarito do cenário (spoiler)

<details>
<summary>Clique só depois de tentar sozinho</summary>

Cenário em **10/06/2026 (UTC)** — o arquivo `output/raw/pcap_manifest.json` registra o que foi embutido.

| Quando | O que acontece | Pista |
|---|---|---|
| 08/06 | Domínio `orionlab-secure-login.test` registrado sob privacidade; certificados emitidos | RDAP · CT |
| 09/06 | Página de login clonada indexada; post anônimo sem provas; foto do evento publicada | dork |
| 13:00 | Host `.12` inicia heartbeat DNS **legítimo** a cada 300 s | PCAP · wiki |
| 13:02 | Host `.66` envia SYN a 39 portas do gateway `.30` em ~2 s | PCAP · Nmap |
| 13:05–13:07 | Hosts `.101`, `.102` e `.103` resolvem o domínio parecido | PCAP |
| 13:10–13:40 | Host `.45` consulta TXT em `update-check.<domínio parecido>` a cada ~60 s (31x) | PCAP |
| 14:30 | Trilateração estima o emissor perto de (21, 14) m | espacial |

**A "resposta certa" não é um culpado.** É um conjunto de achados com confiança proporcional à evidência: F1 alta; F2 e F3 médias (F3 depende de checar se `.66` é um scanner autorizado); F4 uma exposição observada; F5 baixa, **não usar como prova**.
</details>

## 🧾 Formato dos eventos

Todos os módulos gravam JSON Lines em `output/events/<dataset>.jsonl`:

```json
{
  "@timestamp": "2026-06-10T13:10:00.000Z",
  "message": "10.77.10.45 consultou update-check.orionlab-secure-login.test (TXT) 31x a cada ~60.5s ...",
  "event": {"dataset": "net.pcap", "kind": "event", "id": "19f9e8bf…"},
  "source": {"ip": "10.77.10.45"},
  "dns": {"question": {"name": "update-check.orionlab-secure-login.test"}},
  "threat": {"technique": {"id": ["T1071.004"]}},
  "lab": {"evidence_type": "inference", "confidence": "medium", "synthetic": true,
          "alert": "periodic_dns", "stats": {"queries": 31, "cv": 0.0305}, "fact_time": "2026-06-10T13:10:00Z"}
}
```

- `lab.evidence_type`: `observation` · `inference` · `hypothesis`
- `lab.fact_time`: quando o **fato** aconteceu (≠ quando você consultou a fonte)
- `event.id`: hash determinístico, então reingerir **não duplica** documentos no Elasticsearch

## 🗃️ Estrutura do repositório

```
osint-lab-takedown/
├── lab-takedown.md            ← você está aqui
├── README.md
├── artigo/                    ← o artigo completo em Markdown
├── docker-compose.yml  Makefile  .env.example
├── docker/                    ← Dockerfiles (lab, nmap) e config do nginx
├── elk/                       ← pipeline do Logstash, setup do Kibana, buscas salvas
├── data/                      ← corpus/registry sintéticos, site-alvo, cenário espacial
├── src/labtk/                 ← dorking · recon · nmapparse · pcapgen · pcapanalyze · spatial · correlate · cli
├── tests/                     ← suíte pytest
├── docs/                      ← ética e escopo, exemplo de relatório
└── output/                    ← eventos, PCAP e relatório (gerados, fora do git)
```

## ✅ Reprodutibilidade e testes

```bash
make test        # 32 testes: dorking, lookalike, trilateração, detectores, paridade PyShark×Scapy, pipeline
```

- Relógio sintético fixo, sementes fixas e IDs determinísticos: duas execuções geram **os mesmos** eventos e o **mesmo** relatório (há teste para isso).
- Um teste garante que **PyShark e Scapy produzem resultados idênticos** sobre o mesmo PCAP.
- O CI roda os testes em Python 3.10/3.12, o fluxo offline e a construção das imagens Docker.

## 🛡️ Segurança do próprio laboratório

- `lab_net` é `internal: true`: **sem rota para a internet**. Só o Kibana é publicado, em `127.0.0.1`.
- Containers de ferramentas rodam **sem root**, com `cap_drop: ALL` e `no-new-privileges`; sensores e banner com filesystem `read_only`.
- Nmap usa **connect scan** (`-sT`) e scripts `http-title,banner`: nada de raw sockets nem scripts intrusivos.
- O tráfego do cenário é **arquivo**: Scapy só *constrói* pacotes (`wrpcap`), nunca envia.
- `xpack.security.enabled=false` no Elasticsearch é aceitável **apenas** aqui, em rede interna. **Nunca** replique isso em produção.

## 🧰 Solução de problemas

| Sintoma | Causa provável | Solução |
|---|---|---|
| Elasticsearch reinicia sozinho | `vm.max_map_count` baixo (Linux) | `sudo sysctl -w vm.max_map_count=262144` |
| Containers morrem por falta de memória | Stack precisa de ~4 GB | Aumente a RAM do Docker ou use a Opção A |
| `permission denied` em `output/` | UID do container ≠ seu usuário | Use `make` (exporta `LAB_UID`/`LAB_GID`) e crie `output/` antes |
| Kibana "não está pronto" | Primeira subida lenta | Aguarde 1–2 min; veja `make ps` |
| Nada aparece no Discover | Período errado ou ingestão pendente | Período 08–11/06/2026; `make logs` |
| PyShark falha | `tshark` ausente | Instale o tshark; o laboratório cai para Scapy automaticamente |
| `nmap.xml não existe` | Scanner não rodou | `make scan` |

## 🧭 Roadmap e contribuição

- [ ] Painel pronto no Kibana (Lens) com timeline por família de fonte
- [ ] Regras Sigma/Suricata geradas a partir dos detectores
- [ ] Módulo de *desinformação*: documentos forjados para treinar verificação de procedência
- [ ] Exportação STIX 2.1 dos indicadores com TTL
- [ ] Cenário 2: análise de imagem/GEOINT com metadados EXIF reais sintetizados

Contribuições são bem-vindas: leia o [`CONTRIBUTING.md`](CONTRIBUTING.md). Licença **MIT**.

---

<div align="center">

*"Conhecimento ofensivo só tem valor quando serve para fortalecer a defesa."* ⚔️

**Feito por [Rafael Dias (Apolo)](https://www.linkedin.com/in/)** · Blue Team · SOC · Detecção

</div>
