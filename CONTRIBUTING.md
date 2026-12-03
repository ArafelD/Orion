# Contribuindo

Obrigado por querer melhorar o laboratório! Algumas regras simples:

1. **Somente dados sintéticos.** Nenhum domínio, IP, nome ou documento real. Use `.test` (RFC 2606), `10.77.10.0/24` e `203.0.113.0/24` (RFC 5737).
2. **Sem ofensiva contra terceiros.** O projeto não aceita exploits, ferramentas de intrusão ou qualquer coisa que dependa de sistemas reais. Veja [`docs/etica-e-escopo.md`](docs/etica-e-escopo.md).
3. **Separe observação, inferência e hipótese** em qualquer novo achado do módulo `correlate`.
4. **Testes passam**: `make test`. Novos detectores precisam de teste com o cenário embutido.
5. Mantenha o fluxo **determinístico** (sementes e relógio sintético fixos).

Abra uma issue descrevendo a ideia antes de um PR grande.
