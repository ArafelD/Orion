# Ética, escopo e legalidade

## Princípios do projeto ORION

1. **Somente dados sintéticos.** Organização, pessoas, domínios, documentos e tráfego são inventados. Domínios usam `.test` (RFC 2606); endereços, `10.77.10.0/24` (privado) e `203.0.113.0/24` (RFC 5737, documentação).
2. **Nada é enviado a terceiros.** O Nmap roda numa rede Docker `internal: true`, apenas contra alvos que o próprio usuário sobe. O Scapy **constrói** pacotes e os grava em PCAP; não há envio.
3. **Sem técnicas ofensivas.** O projeto não contém exploits, ataques, engenharia social real nem reprodução do caso histórico que inspira o artigo. O caso Mitnick × Shimomura é referência *conceitual* do raciocínio investigativo.
4. **Defesa em primeiro lugar.** Todo achado termina em recomendação para o SOC.
5. **Honestidade epistêmica.** Observação, inferência e hipótese são sempre separadas; contra-evidências e explicações alternativas são parte do relatório.

## Contexto legal (Brasil)

- **Lei nº 12.737/2012**: tipifica a invasão de dispositivo informático. Acessar ou testar sistemas sem autorização pode configurar crime, mesmo "só para ver".
- **Lei nº 13.709/2018 (LGPD)**: dados pessoais publicamente acessíveis continuam sendo dados pessoais; finalidade, necessidade e proporcionalidade importam.

> Este documento é informativo e **não é aconselhamento jurídico**. Em dúvida, consulte um profissional habilitado.

## Se você adaptar o laboratório para uso real

- Obtenha **autorização escrita** e delimite escopo, janelas e alvos.
- Documente finalidade e base legal do tratamento de dados pessoais; minimize e proteja o que coletar.
- Separe o ambiente de investigação (segurança operacional): o pesquisador também deixa rastros.
- Trate toda fonte como *potencialmente contaminada* e valide proveniência.
- Nunca reutilize a configuração do Elasticsearch deste projeto (`xpack.security.enabled=false`) fora de um laboratório isolado.