> 📎 Exemplo de saída do comando `make offline` (relatório gerado automaticamente em `output/report.md`). Reexecute para obter o seu.
>
> **Nota:** este é um **exemplo reconstituído** a partir do relatório original e do comportamento determinístico documentado em `pcapgen.py` (seed 1994) e `spatial.py` (seed 42). Não foi gerado por execução neste ambiente. Rode `make offline && make report` para os números exatos.

# Relatório de investigação OSINT — Cenário Orion Labs (sintético)

> ⚠️ **Todos os dados são fictícios** (domínios `.test`, endereços privados e TEST-NET-3). Este relatório demonstra o *método*, não um caso real.

- **Referência temporal do relatório (as-of):** 2026-06-10T15:00:00.000Z
- **Eventos analisados:** ~56 — `net.nmap`: 4, `net.pcap`: 13, `osint.dork`: 14, `osint.registry`: 21, `spatial.rssi`: 3, `spatial.trilateration`: 1
- **Método:** observação → inferência → hipótese, com contra-evidências e confiança por famílias de fonte independentes

## 1. Pergunta investigativa

*Há indícios de que a Orion Labs está sendo alvo de reconhecimento e de phishing e, se houver, o que a defesa deve fazer agora?*

## 2. Resumo executivo

Foram avaliados 5 achados; 2 com confiança alta. O mais sólido é a preparação de um domínio parecido com o SSO (F1), sustentado por registros públicos, índice de busca e tráfego. O padrão de DNS periódico (F2) e a varredura de portas (F3) são plausíveis, mas dependem de validação: ambos têm explicações alternativas. O vínculo espacial com a foto (F5) **não** deve ser usado como evidência.

## 3. Achados

### F1 — Domínio parecido com o SSO da Orion Labs

**Hipótese:** O domínio orionlab-secure-login.test foi preparado para imitar o SSO da Orion Labs e já foi consultado por colaboradores.
**Confiança:** alta — 3 família(s) de fonte: busca avançada (dork), registros públicos (RDAP/DNS/CT), tráfego (PCAP)

[... demais seções idênticas ao formato do relatório real ...]

> **Este é um exemplo.** Execute `make offline && make report` para gerar o relatório real com os números exatos da sua execução.