# f5flow — Mapa interativo do fluxo de tráfego F5 BIG-IP

O `f5flow.py` lê a configuração de um BIG-IP (qkview, `bigip.conf` ou diretório extraído) e gera um **fluxograma HTML interativo** mostrando, para cada aplicação, o caminho completo do tráfego:

```
FQDN → [NAT/firewall | Internet direto] → Virtual Server → LTM Policy / iRule
     → condição → Pool / Node / Redirect / WAF → Membros
```

Opcionalmente, cruza a configuração do F5 com o **NAT de entrada do firewall** (FortiGate, Palo Alto, Cisco ASA ou CSV genérico) e com o **DNS** (CSV ou arquivo de zona BIND), para mostrar de onde vem o tráfego de cada VS. Também exporta um **CSV** com uma linha por caminho, útil para inventário e documentação.

---

## Sumário

1. [Requisitos](#1-requisitos)
2. [Início rápido](#2-início-rápido)
3. [Entradas](#3-entradas)
4. [Opções da linha de comando](#4-opções-da-linha-de-comando)
5. [Usando o HTML gerado](#5-usando-o-html-gerado)
6. [O CSV de caminhos](#6-o-csv-de-caminhos)
7. [Alertas](#7-alertas)
8. [Como a análise funciona](#8-como-a-análise-funciona)
9. [Limitações conhecidas](#9-limitações-conhecidas)
10. [Adicionando outro fabricante de firewall](#10-adicionando-outro-fabricante-de-firewall)
11. [Solução de problemas](#11-solução-de-problemas)
12. [Cuidados com dados de clientes](#12-cuidados-com-dados-de-clientes)

---

## 1. Requisitos

- **Python 3.7+** (Windows, Linux ou macOS).
- **Nenhuma dependência externa** — só a biblioteca padrão.
- Para **abrir** o HTML: um navegador moderno. O HTML já traz as bibliotecas embutidas e funciona sem internet.
- A pasta `libs/` do repositório precisa ficar **ao lado do `f5flow.py`**: é dela que saem as bibliotecas embutidas.

## 2. Início rápido

```bash
git clone https://github.com/mateuscampinho/f5flow.git
cd f5flow

# Só com o qkview (mínimo obrigatório)
python f5flow.py cliente.qkview -o fluxo.html --csv fluxos.csv
```

Abra `fluxo.html` no navegador.

Testando com os arquivos fictícios da pasta `exemplos/`:

```bash
python f5flow.py exemplos/bigip.conf \
    --nat-csv exemplos/nat.csv \
    --fqdns exemplos/fqdns.csv \
    -o fluxo.html --csv fluxos.csv
```

Saída esperada no terminal:

```
exemplos/nat.csv: 2 regra(s) de NAT de entrada (csv)
Fontes: exemplos/bigip.conf
2 virtual servers, 3 pools, 1 iRules, 1 LTM policies, 1 data-groups
2 regras de NAT de entrada no total
2 FQDNs lidos
1 alertas
HTML: fluxo.html
CSV:  fluxos.csv
```

### Cenários comuns

| Cenário | Comando |
|---|---|
| Só o F5 | `python f5flow.py cliente.qkview -o fluxo.html` |
| F5 + firewall na frente + DNS | `python f5flow.py cliente.qkview --nat backup_fw.conf --fqdns fqdns.csv -o fluxo.html --csv fluxos.csv` |
| VS com IP público, sem firewall (só DNS) | `python f5flow.py cliente.qkview --zone zona.txt --origin cliente.com.br -o fluxo.html` |
| Dois firewalls de fabricantes diferentes | `python f5flow.py cliente.qkview --nat fortigate:fw1.conf --nat asa:fw2.txt -o fluxo.html` |
| Comparar dois BIG-IPs | `python f5flow.py bigip01.qkview bigip02.qkview -o comparacao.html` |
| Enviar o mapa para fora da equipe | `python f5flow.py cliente.qkview --anonimizar --sem-config -o fluxo.html` |

---

## 3. Entradas

Só a configuração do F5 é obrigatória. NAT e DNS são opcionais e independentes entre si.

### 3.1 Configuração do F5 (obrigatória)

Pode-se passar vários arquivos **do mesmo equipamento** na mesma execução; tudo é combinado. A exceção são dois qkviews: eles são [comparados](#35-comparar-dois-equipamentos), não misturados.

| Tipo | O que é lido |
|---|---|
| **qkview** (`.qkview`, `.tar.gz`) | `bigip.conf` e `bigip_base.conf` de `config/` e `config/partitions/*/`, e as políticas ASM do `asm_module.xml` |
| **Diretório** | todos os arquivos `bigip.conf` e `bigip_base.conf` encontrados recursivamente |
| **Arquivo `.conf`** | lido diretamente |

Objetos interpretados: `ltm virtual`, `pool`, `node`, `policy`, `rule` (iRules), `data-group`, `profile`, `monitor`, `persistence` e `snatpool`; para a proteção, políticas AFM (com rule-lists, address-lists e port-lists), políticas ASM, perfis DoS e de bots, IP Intelligence e route domains. Partições são respeitadas (`/Particao/objeto`); referências sem caminho são resolvidas na partição do VS e, se não existirem, em `/Common`.

> **Como obter:** gere o qkview pela GUI (*System › Support › New Support Snapshot*) ou via `tmsh`/`qkview`. Alternativamente, copie `/config/bigip.conf`, `/config/bigip_base.conf` (route domains e módulos provisionados) e `/config/partitions/*/bigip.conf` do equipamento.

**Modo de bloqueio do WAF.** Com um qkview, o script lê o modo de cada política ASM no `asm_module.xml` do próprio pacote (campo `flg_disable_rejects` da tabela `PL_POLICIES`; conferido no TMOS 17.1.3.6). Se o dado não existir, por exemplo ao usar só o `bigip.conf`, o VS aparece como "WAF verificar". Nesse caso, consulte a API local do BIG-IP, no bash como root:

```bash
curl -sku admin: 'http://localhost:8100/mgmt/tm/asm/policies?$select=fullPath,enforcementMode,active' > /var/tmp/waf.json
```

E passe o arquivo junto com a configuração do mesmo equipamento:

```bash
python f5flow.py bigip.conf waf.json -o fluxo.html
```

A saída de texto de `tmsh list asm policy all-properties` também é aceita, mas pode trazer só a partição atual.

**Estado real dos membros.** O `bigip.conf` só guarda a configuração do membro (habilitado, desabilitado, forced offline), não a saúde. Para o mapa mostrar up/down com a data, gere no BIG-IP e passe junto:

```bash
tmsh show ltm pool members field-fmt > /var/tmp/membros.txt
python f5flow.py cliente.qkview membros.txt -o fluxo.html
```

A data exibida é a do arquivo `membros.txt`. O script ainda não lê esse estado do próprio qkview.

### 3.2 NAT de entrada — `--nat` (opcional)

Informe a configuração do firewall que fica na frente do F5. O tipo é **detectado automaticamente** pelo conteúdo, ou pode ser forçado no formato `tipo:arquivo`. A opção pode ser repetida (vários equipamentos). Aliases aceitos: `--firewall`, `--fortigate`.

| Tipo | Como exportar | O que é lido |
|---|---|---|
| `fortigate` | Backup de configuração do FortiGate | bloco `config firewall vip` (inclusive port forward e realservers) |
| `paloalto` | No CLI: `set cli config-output-format set` e depois `show` | regras de NAT com *destination translation* e NAT estático bidirecional |
| `asa` | `show running-config` do Cisco ASA / FTD (LINA) | object NAT, twice NAT e `static` legado (pré-8.3) |
| `csv` | Planilha montada manualmente | ver abaixo |

**CSV genérico** (`--nat-csv arquivo.csv` ou `--nat csv:arquivo.csv`) — para qualquer outro equipamento:

```csv
nome,ip_publico,porta_publica,ip_interno,porta_interna,dispositivo
vip_portal_https,200.100.50.10,443,10.10.10.50,443,FW-Borda
```

- Separador `,`, `;` ou tab (detectado automaticamente).
- Cabeçalhos aceitos (sem distinção de maiúsculas): `nome/name/vip/regra/rule`, `ip_publico/extip/public_ip/ip_externo`, `porta_publica/extport/public_port/porta_externa`, `ip_interno/mappedip/internal_ip/ip_destino`, `porta_interna/mappedport/internal_port/porta_destino`, `dispositivo/device/firewall/equipamento`.
- Porta vazia, `0`, `*` ou `any` = todas as portas (NAT estático 1:1).

**Como o NAT é ligado ao VS:** a regra casa com um VS quando o IP interno (ou um *realserver*) é igual ao IP do VS — ou o contém, se for range/sub-rede — e, em caso de port forward, a porta interna bate com a porta do VS.

### 3.3 DNS (opcional)

| Opção | Formato |
|---|---|
| `--fqdns arquivo.csv` | CSV `fqdn,ip`. O segundo campo pode ser um nome (tratado como CNAME). |
| `--zone zona.txt` | Arquivo de zona BIND (registros `A`, `AAAA`, `CNAME`). Use `--origin dominio.com.br` se o arquivo não tiver `$ORIGIN`. |

Exemplo de `fqdns.csv`:

```csv
fqdn,ip
portal.exemplo.com.br,200.100.50.10
www.exemplo.com.br,portal.exemplo.com.br
```

Os CNAMEs são resolvidos em cadeia (até 8 níveis). O FQDN é ligado:
- à **regra de NAT** cujo IP externo é o IP resolvido; ou
- **diretamente ao VS** cujo IP é o IP resolvido.

### 3.4 Exposição de cada VS

Com base no NAT e no IP do VS, cada virtual server é classificado:

| Exposição | Critério |
|---|---|
| **via NAT (dispositivo)** | uma regra de NAT aponta para o IP/porta do VS |
| **IP público direto** | VS com IP roteável na internet e sem NAT → aparece um nó "Internet" antes do VS |
| **interno** | IP privado sem NAT (só classificado assim quando há dados de NAT informados) |
| **IP privado (NAT não informado)** | IP privado e nenhum arquivo de NAT foi passado |

### 3.5 Comparar dois equipamentos

Com dois qkviews na entrada, ou com `--comparar ARQ` para qualquer tipo de entrada, o HTML traz os dois equipamentos (A e B) sem misturar objetos de mesmo nome. Os botões no topo escolhem a visão:

| Visão | O que mostra |
|---|---|
| **Resumo** | situação de cada VS e dos objetos: iguais, diferentes, só em A ou só em B |
| **Lado a lado** | o fluxo do VS escolhido nos dois equipamentos, com os passos alinhados e zoom sincronizado. Laranja: diferente. Roxo: só existe daquele lado. À direita, as linhas de configuração que não batem, as camadas de proteção, os pontos desprotegidos e os alertas de cada um |
| **Só o A** / **Só o B** | o mapa completo de um equipamento |

**IPs diferentes são esperados:** o que muda só no IP conta como igual e fica recolhido nos detalhes. A situação de um VS conta também os objetos que ele usa: se a configuração do VS é igual, mas uma iRule ou o monitor do pool mudou, ele aparece como diferente. A lista da esquerda pode ser filtrada por situação. Os VSs são ligados pelo nome completo; se o nome só existe em um lado, o mapa avisa quando há outro com o mesmo IP e porta. O PNG sai com os dois fluxos. `--csv` e `--json` trazem só o equipamento A.

**Standalone ou cluster.** O topo do resumo diz a relação entre os dois F5. O script a deduz dos *device groups* do `bigip_base.conf`; `--modo standalone` ou `--modo cluster` informa à mão, e o relatório avisa se a escolha não combina com a configuração.

| Relação | Como é reconhecida | IP igual nos dois F5 |
|---|---|---|
| **standalone** | nenhum grupo `sync-failover` com os dois. Grupo `sync-only` (por exemplo, só para sincronizar o WAF) não faz failover | **problema**, em vermelho: cada F5 precisa do seu próprio IP |
| **cluster** | os dois no mesmo grupo `sync-failover` | esperado para VS, SNAT, NAT e self IP flutuante; problema para self IP fixo e IP de gerência |
| não identificada | sem `cm device` e `cm device-group` na entrada | "verificar"; informe com `--modo` |

A busca cruza os endereços do próprio F5 (VS, self IP, SNAT, NAT e gerência), mesmo com nomes ou tipos diferentes. Ficam de fora os membros de pool, os VSs curinga (`0.0.0.0`) e os VSs de rede. Se os route domains forem diferentes, a gravidade é menor.

São comparados virtual servers, pools, iRules, policies (LTM, WAF e AFM), perfis, monitores, persistência, SNAT e data-groups. Datas de criação e alteração são ignoradas, assim como a ordem dos campos. A ordem das iRules no VS e das regras do AFM conta, porque muda o resultado. Senhas e chaves não são comparadas: aparecem mascaradas.

---

## 4. Opções da linha de comando

```
python f5flow.py ENTRADA [ENTRADA ...] [opções]
```

| Opção | Descrição | Padrão |
|---|---|---|
| `ENTRADA` | qkview, `bigip.conf` ou diretório (um ou mais) | — |
| `-o`, `--output` | arquivo HTML de saída | `f5_fluxo_<hostname>_<data>.html` |
| `--comparar` | segundo equipamento, para [comparação](#35-comparar-dois-equipamentos) | — |
| `--modo` | relação entre os F5 comparados: `standalone` ou `cluster` | deduz |
| `--anonimizar` | troca nomes, IPs, hosts e certificados por [valores fictícios](#anonimizar-e-mascarar) | — |
| `--sem-config` | omite a configuração bruta e o código das iRules | — |
| `--title` | título exibido no HTML | `Fluxo das aplicacoes F5` |
| `--nat` | config do firewall: `arquivo` ou `tipo:arquivo` (repetível) | — |
| `--nat-csv` | CSV genérico de NAT (repetível) | — |
| `--fqdns` | CSV `fqdn,ip` (repetível) | — |
| `--zone` | arquivo de zona BIND (repetível) | — |
| `--origin` | origem da zona, se o arquivo não tiver `$ORIGIN` | — |
| `--csv` | exporta os caminhos em CSV (separador `;`) | — |
| `--json` | exporta o grafo bruto (nós e arestas) em JSON | — |
| `--libs` | outra pasta com as bibliotecas JS embutidas no HTML | `libs/` |

### Bibliotecas embutidas

O HTML não acessa a internet. As bibliotecas saem da pasta `libs/`: `cytoscape.min.js` 3.28.1, `dagre.min.js` 0.8.5 e `cytoscape-dagre.js` 2.5.0, todas com licença MIT.

### Anonimizar e mascarar

- **Senhas, chaves, tokens e passphrases** são sempre trocados por `***`, no HTML, no CSV e no JSON, inclusive dentro das iRules. A detecção usa o nome do campo ou da variável e formatos conhecidos (`$M$`, `Authorization`, JWT, chave PEM, sequências longas). Um segredo escrito sem nenhum desses sinais pode passar: use `--sem-config` ao compartilhar.
- **`--anonimizar`** troca nomes, IPs, hosts e certificados em rótulos, código, comentários, configuração bruta, CSV e JSON. O mesmo nome vira sempre o mesmo valor dentro de uma execução. Só ficam as palavras de uma lista de termos técnicos; o resto é trocado. IPs públicos viram `198.18.x.x`, privados continuam em faixa privada e hosts terminam em `.example`. O último octeto do IP é mantido, assim como datas, portas e a versão do BIG-IP. O `--title` e o nome dado em `-o` não são alterados.
- **`--sem-config`** retira a configuração bruta e o código das iRules. Nomes, IPs, condições e valores mostrados no fluxo continuam; combine com `--anonimizar` se precisar.

---

## 5. Usando o HTML gerado

A tela tem três colunas:

**Esquerda — lista de virtual servers**
- No topo: hostname, versão do BIG-IP, data do qkview e arquivo de origem. A data é a do arquivo mais novo do pacote, no fuso do computador que rodou o script.
- Clique em um VS para abrir o fluxo dele.
- **Filtro**: busca por nome, IP, FQDN, NAT ou exposição.
- **Membros**: mostra/oculta os membros dos pools.
- **Entrada (DNS/NAT)**: mostra/oculta FQDNs, regras de NAT e o nó Internet.
- **Direção**: layout da esquerda para a direita ou de cima para baixo.
- Abaixo da lista, o quadro de **Alertas** (ver seção 7).
- VSs desabilitados aparecem riscados.

**Centro — fluxograma**
- Cada VS mostra os passos numerados **na ordem de execução**, com as condições e os destinos de cada um ao lado.
- **Clique** em um nó: destaca o que roda antes dele e os seus próprios destinos (o resto fica esmaecido) e mostra os detalhes à direita.
- **Duplo clique** em um VS: abre o fluxo daquele VS (útil em encadeamentos `virtual → virtual`).
- **Clique no fundo**: remove o destaque.
- Roda do mouse para zoom; arraste para mover.
- **Ver todos**: desenha todos os VSs de uma vez (pede confirmação acima de 1.500 elementos).
- **Ajustar**: enquadra o desenho na tela.
- **Exportar PNG**: salva a imagem do fluxo atual em alta resolução, com hostname, versão, data do qkview e arquivo de origem no topo e no nome do arquivo.
- **FIM** marca os ramos que encerram a requisição (reject, drop, respond, redirect); a linha azul avisa que só segue quem não caiu neles.

**Direita — detalhes**
- Em cada VS, no topo: **Ordem de execução**, **Alertas deste VS**, **Pontos desprotegidos** (com gravidade), **Camadas de proteção** e as **regras do AFM** na ordem de avaliação. Ver [Proteção de cada VS](#proteção-de-cada-vs).
- Campos do objeto selecionado (perfis, certificados, persistência, SNAT, VLANs, monitor, balanceamento etc.).
- Para iRules e condições: o **código com as linhas relevantes destacadas**.
- "Configuração (bigip.conf)": o trecho bruto do objeto.
- Para pools, policies e iRules: lista de **quais VSs usam** aquele objeto, com link.

### Proteção de cada VS

| Camada | O que é verificado |
|---|---|
| **WAF (ASM)** | política ligada por LTM policy ou `ASM::enable`; modo bloqueio ou transparente; política inativa; regras e iRules que deixam tráfego sem WAF; perfil `websecurity` |
| **Firewall (AFM)** | políticas dos contextos global, route domain e virtual server; aplicada ou staged; regra que libera tudo; falta de regra final de bloqueio; bloqueios sem log |
| **Reputação de IP, DoS e bots** | política IP Intelligence e perfis associados ao VS |
| **Bloqueio por iRule** | iRules que descartam tráfego por IP de origem |
| **TLS** | TLS 1.0/1.1 não desabilitado no perfil client-ssl, HTTP em claro, HTTPS sem inspeção e tráfego sem TLS até os servidores |
| **Log de segurança** | security log profile no VS |

A gravidade considera a exposição: a mesma falha pesa mais em um VS com NAT ou IP público. A análise usa **somente a configuração**: não avalia assinaturas, exceções dentro da política ASM nem tráfego real. O que não pôde ser verificado (por exemplo, sem `bigip_base.conf`) é informado na tela.

### Legenda

| Cor / forma | Significado |
|---|---|
| Roxo claro | FQDN |
| Cinza (elipse) | Internet (VS com IP público direto) |
| Laranja (hexágono) | NAT / firewall |
| Azul (negrito) | Virtual server |
| Verde-água | LTM policy |
| Lilás | iRule |
| Amarelo (losango) | Condição (regra da policy ou `if`/`switch` da iRule) |
| Verde (barril) | Pool |
| Verde claro | Membro do pool |
| Ciano (hexágono) | Política AFM (linha tracejada = staged) |
| Vermelho (pentágono) | Inspeção do WAF (ASM/AWAF) |
| Vermelho claro | Habilita ou desabilita o WAF; a inspeção vem no passo indicado |
| Laranja claro | Altera a mensagem (path, URI, cabeçalho, stream) |
| Verde escuro | Balanceamento (persistência, fallback, método e pool) |
| Azul acinzentado | TLS com o cliente ou com o servidor |
| Verde-petróleo (hexágono) | Reputação de IP (IP Intelligence) |
| Rosa | Redirect / HTTP::respond |
| Vermelho escuro (octógono) | Reject / drop |
| Cinza tracejado | Destino dinâmico ou objeto não encontrado |
| Linha azul grossa | Ordem de execução (passos numerados) |
| Linha verde tracejada | Default pool (em "Ver todos") |
| Linha laranja | Entrada (DNS/NAT) |
| Linha lilás | Encaminhamento para outro virtual server |

---

## 6. O CSV de caminhos

Com `--csv`, é gerada **uma linha por caminho possível** (VS × mecanismo × condição × destino). Separador `;` e codificação UTF-8 com BOM (abre direto no Excel).

| Coluna | Conteúdo |
|---|---|
| `fqdns` | FQDNs que apontam para o VS |
| `nat_entrada` | regras de NAT que chegam ao VS |
| `exposicao` | via NAT / IP público direto / interno |
| `virtual_server` | nome completo do VS |
| `destino_vs` | IP:porta do VS |
| `estado` | habilitado / desabilitado |
| `mecanismo` | `1. LTM policy`, `2. iRule`, `default pool`… (número = passo na ordem de execução) |
| `objeto` | nome da policy ou iRule |
| `evento` | evento da iRule (`HTTP_REQUEST`, `CLIENT_ACCEPTED`…) |
| `condicao` | condição que leva ao destino |
| `acao` | `pool`, `node`, `virtual`, `redirect`, `respond`, `reject`, `waf`, `altera`… |
| `destino` | pool, node, VS ou URL de destino |
| `membros` | membros do pool (`ip:porta; ip:porta`) |
| `linha` | linha da iRule onde o destino aparece |

Exemplo (gerado a partir de `exemplos/`):

| virtual_server | mecanismo | condicao | acao | destino |
|---|---|---|---|---|
| vs_portal_https | 3. LTM policy | `api: http-uri path starts-with {/api}` | pool | pool_api |
| vs_portal_https | 4. iRule | `uri comeca com /manutencao` | pool | pool_manutencao |
| vs_portal_https | 4. iRule | `senao, se host = antigo...` | redirect | `https://portal...` |
| vs_portal_https | default pool | nenhuma regra selecionou outro destino | pool | pool_portal_https |

---

## 7. Alertas

O painel de alertas (e o total no terminal) aponta possíveis problemas de configuração:

| Alerta | O que verificar |
|---|---|
| Pool / iRule / LTM policy referenciada mas não encontrada | objeto em outra partição não incluída, ou referência quebrada |
| Pool sem membros | pool vazio associado a um VS ou regra |
| Pool sem monitor | o F5 continua enviando tráfego para um servidor parado |
| Redirect para `http://` em VS HTTPS | a navegação sai do TLS por um instante, ou fica fora dele |
| Stream não cobre o host do VS, ou só cobre URL com `:80` | links que passam sem troca. O host do VS vem de `--fqdns`/`--zone` e das condições de host; sem eles, o alerta diz que não deu para conferir |
| iRule transforma 403/404 em redirect | o erro real fica escondido do usuário e dos monitores |
| `event disable` sem fechar a conexão | o efeito vale para as próximas requisições do mesmo keep-alive |
| Default pool não é usado | todos os caminhos de uma iRule ou policy já escolhem destino ou encerram |
| VS sem default pool, policy ou iRule | VS que não encaminha para lugar nenhum |
| VS desabilitado | VS presente na config, mas desativado |
| iRule com pool dinâmico | destino calculado em tempo de execução (`pool $var`); confira a lógica |
| NAT *dispositivo* sem VS correspondente | regra de NAT que aponta para IP/porta que não é VS no F5 (sobra ou outro equipamento) |
| VS com IP privado sem NAT de entrada mapeado | VS possivelmente interno — ou NAT faltando no arquivo do firewall |
| N FQDN(s) não apontam para nenhum NAT/VS mapeado | registros DNS que não chegam a este F5 |

---

## 8. Como a análise funciona

**Ordem de execução no VS.** O mapa de cada VS mostra passos numerados, ligados pela linha azul, na ordem em que o BIG-IP os executa. Uma iRule com vários eventos aparece uma vez em cada evento:

1. `FLOW_INIT` (iRules), antes do AFM;
2. global, route domain e VS, nesta ordem; em cada um, IP Intelligence e depois as regras do AFM;
3. `CLIENT_ACCEPTED`, TLS com o cliente (perfil client-ssl) e eventos `CLIENTSSL_*`;
4. `HTTP_REQUEST`: LTM policies e depois iRules. Aqui o WAF é só habilitado;
5. inspeção do WAF (ASM), uma vez. Várias políticas aparecem como alternativas, cada uma com sua condição;
6. balanceamento: persistência, método e pool. Vale a última seleção feita acima e, se não houve nenhuma, o default pool;
7. `LB_SELECTED`, `SERVER_CONNECTED`, TLS com o servidor (perfil server-ssl) e eventos `SERVERSSL_*`;
8. `HTTP_RESPONSE`: LTM policies e depois iRules.

`event disable` desliga um evento e `event disable all` desliga todos, nos dois casos pelo resto da conexão. As fontes da F5 divergem sobre a forma simples impedir ou não as iRules seguintes do mesmo evento.

No mesmo evento, a LTM policy roda antes das iRules. Entre iRules, roda primeiro a de menor `priority` (padrão 500) e, no empate, a que vem antes no VS. Um redirect não impede as iRules seguintes de rodar, a menos que haja `event disable`. Eventos cuja posição não é conhecida aparecem no fim, com esse aviso.

Referências: [priority](https://clouddocs.f5.com/api/irules/priority.html), [FLOW_INIT](https://clouddocs.f5.com/api/irules/FLOW_INIT.html), [LTM policy e iRules](https://community.f5.com/kb/technicalarticles/verifying-local-traffic-policy-and-irule-precedence/278886), [iRules e ASM](https://community.f5.com/t/big-ip-ltm-asm-order-of-operations/39865).

**LTM policies:** cada regra vira um nó de condição (com o ordinal), e as ações são traduzidas: `forward select pool/node/virtual`, `http-reply redirect location`, `asm enable policy` (WAF), `asm disable`, `reset`/`shutdown` (reject). Ações sem destino de tráfego (ex.: inserir header) aparecem como alteração no mapa e como "outras" no CSV.

**iRules:** o código TCL é separado em comandos, acompanhando `if`/`elseif`/`else`, `switch` e laços, para reconstruir o contexto (`when EVENTO` → `if`/`elseif`/`else` → `switch` → caso). São detectados:
`pool` (inclusive `pool X member IP porta`), `node`, `virtual`, `HTTP::redirect`, `HTTP::respond` (com `Location`, se houver) e `reject`/`drop`/`discard`. Também aparecem as alterações com o valor novo (`HTTP::path`, `HTTP::uri`, `HTTP::header`, `STREAM::expression`). Um evento sem nada disso ganha uma descrição do que faz.

**Data-groups:** se uma iRule com `pool $variavel` referencia um data-group cujos registros (chave ou valor) são nomes de pools, esses pools são ligados ao nó dinâmico com o rótulo "via data-group".

---

## 9. Limitações conhecidas

- A análise de iRules é **heurística**: o TCL não é executado. Lógica muito dinâmica (procs, `eval`, variáveis montadas por concatenação) pode não ser reconhecida — o painel de detalhes sempre mostra o código para conferência.
- "Habilitado" em um membro é configuração, não saúde (ver seção 3.1).
- A ordem entre IP Intelligence e as regras do AFM segue a lista do packet tracer da F5; a documentação não a descreve como ordem de avaliação.
- Destinos dinâmicos (`pool $var`, `pool [class ...]`) aparecem como "dinâmico", exceto quando ligados via data-group (seção 8).
- iRules de sistema (`_sys_*`, ex.: `_sys_https_redirect`) não estão no `bigip.conf`; aparecem marcadas como "(sistema)", sem análise do conteúdo.
- São interpretados o **LTM** e o **AFM**. Do ASM, lê-se a associação ao VS, o estado e o modo de bloqueio, não o conteúdo da política. GTM/DNS e APM não são interpretados.
- No Palo Alto, objetos de endereço do tipo FQDN e grupos de serviço não são expandidos; no ASA, `object-group` não é expandido.

---

## 10. Adicionando outro fabricante de firewall

Toda regra de NAT, de qualquer fabricante, é normalizada pela função `nat_rule()`. Para suportar um novo equipamento:

1. Escreva uma função que recebe o texto do arquivo e devolve uma lista de `nat_rule(...)`:

   ```python
   def parse_meufw(text):
       out = []
       for linha in text.splitlines():
           # ... extrair os campos ...
           out.append(nat_rule("MeuFW", nome, extip=ip_pub, extport=porta_pub,
                               mappedip=ip_int, mappedport=porta_int))
       return out
   ```

2. Registre em `NAT_PARSERS`:

   ```python
   NAT_PARSERS = {..., "meufw": parse_meufw}
   ```

3. (Opcional) Para detecção automática, acrescente um teste em `NAT_DETECT`:

   ```python
   ("meufw", lambda t: re.search(r"^algo-tipico-do-arquivo", t, re.M)),
   ```

Enquanto isso não existir, o caminho mais rápido é exportar as regras para o [CSV genérico](#32-nat-de-entrada----nat-opcional).

---

## 11. Solução de problemas

| Sintoma | Causa provável / solução |
|---|---|
| `nenhum bigip.conf encontrado nas entradas informadas` | O qkview não contém `config/bigip.conf` no caminho esperado, ou o diretório está errado. Extraia o qkview e aponte para o diretório. |
| `nao reconheci o formato de ARQUIVO` | Formato de NAT não detectado. Use `tipo:arquivo` (ex.: `--nat paloalto:export.txt`) ou o CSV genérico. |
| `biblioteca ... nao encontrada` | A pasta `libs/` precisa ficar ao lado do `f5flow.py`, ou ser indicada com `--libs`. |
| `aviso: falha ao interpretar '...'` | Um objeto específico não pôde ser lido; o restante da análise continua normalmente. |
| Palo Alto: 0 regras de NAT | O export precisa estar em formato `set` (`set cli config-output-format set` antes do `show`). |
| FQDN não aparece ligado | O IP do DNS precisa ser igual ao IP externo do NAT ou ao IP do VS. Confira o alerta de FQDNs não mapeados. |
| "Ver todos" fica lento | Ambientes grandes geram milhares de nós; use o filtro e navegue por VS, ou desmarque "Membros". |

---

## 12. Cuidados com dados de clientes

qkviews, backups de firewall e zonas DNS contêm informações sensíveis do cliente. **Não versione esses arquivos neste repositório.** O `.gitignore` já ignora `*.qkview`, `*.tar.gz`, `*.ucs`, as pastas `clientes/` e `dados/`, e as saídas geradas (`*.html`, CSV de fluxos, JSON).

O HTML gerado embute a configuração do cliente (incluindo o código das iRules) — trate-o com o mesmo cuidado ao compartilhar. Para enviar a terceiros, use `--anonimizar` e `--sem-config` e **confira o resultado antes**.

---

## Estrutura do repositório

```
f5flow/
├── f5flow.py          # o script (precisa da pasta libs/ ao lado)
├── libs/              # bibliotecas JS embutidas no HTML
├── README.md          # este manual
├── tests/             # python -m unittest discover tests
├── .gitignore
└── exemplos/          # dados fictícios para teste
    ├── bigip.conf
    ├── nat.csv
    └── fqdns.csv
```
