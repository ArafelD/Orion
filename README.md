<div align="center">

# 🧩 osint-lab-orion

**Laboratório prático do artigo _"O Rastro Que Ninguém Apagou"_ — OSINT, correlação e a arte de descobrir o que os dados realmente significam.**

[![CI](https://github.com/SEU-USUARIO/osint-lab-takedown/actions/workflows/ci.yml/badge.svg)](https://github.com/SEU-USUARIO/osint-lab-takedown/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-2ea44f.svg)](LICENSE)
![Python](https://img.shields.io/badge/python-3.10%20%7C%203.12-3776AB?logo=python&logoColor=white)
![Docker Compose](https://img.shields.io/badge/docker-compose-2496ED?logo=docker&logoColor=white)
![Elastic Stack](https://img.shields.io/badge/Elastic%20Stack-8.15-005571?logo=elastic&logoColor=white)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK%20mapped-B22222)
![Focus](https://img.shields.io/badge/focus-OSINT%20%C2%B7%20CTI%20%C2%B7%20Blue%20Team-8A2BE2)
![Data](https://img.shields.io/badge/data-100%25%20synthetic-2ea44f)
![Use](https://img.shields.io/badge/use-lab%20only%20%C2%B7%20defensive-orange)

</div>

Cinco rastros (buscador, registros públicos, serviços, tráfego e sinal), uma organização fictícia e uma pergunta: **o que as evidências permitem afirmar?** O laboratório gera um relatório que separa *observação*, *inferência* e *hipótese*, registra contra-evidências, dá prazo de validade aos indicadores e coloca fontes duvidosas em quarentena.

| | |
|---|---|
| 📘 **Guia completo do laboratório** | [`lab-takedown.md`](lab-takedown.md) |
| 📰 **Artigo** | [`artigo/O_Rastro_Que_Ninguem_Apagou.md`](artigo/O_Rastro_Que_Ninguem_Apagou.md) |
| 📄 **Exemplo de relatório gerado** | [`docs/exemplo-relatorio.md`](docs/exemplo-relatorio.md) |
| ⚖️ **Ética e escopo** | [`docs/etica-e-escopo.md`](docs/etica-e-escopo.md) |

## Início rápido (sem Docker)

```bash
git clone https://github.com/SEU-USUARIO/osint-lab-takedown.git && cd osint-lab-takedown
make setup && source .venv/bin/activate
make offline && make report
```

Com Docker (alvos isolados, Nmap, sensores e Elastic Stack): `make up && make lab` → Kibana em `http://127.0.0.1:5601`.

## Stack

Python · Docker Compose · Elasticsearch/Logstash/Kibana · Nmap · Scapy · PyShark · NumPy

## Estado do projeto

Suíte `pytest` cobrindo dorking, heurística de domínios parecidos, trilateração, detectores de rede (com paridade PyShark × Scapy) e o pipeline completo reproduzível. A camada Docker/ELK segue as imagens oficiais e é validada no CI por `docker compose config` e pela construção das imagens; a primeira subida local pode exigir ajustes de recursos (veja *Solução de problemas* no `lab-takedown.md`).

> ⚖️ Uso **exclusivamente educacional e defensivo**. Dados fictícios. Lei nº 12.737/2012 e LGPD (Lei nº 13.709/2018) aplicáveis. Veja [`docs/etica-e-escopo.md`](docs/etica-e-escopo.md).

Licença [MIT](LICENSE).
