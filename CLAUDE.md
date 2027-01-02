# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## REGRA Nº 1: responder sempre em português

**Toda mensagem para o Thiago é em português do Brasil. Sem exceção.**

- Isso vale para respostas curtas ("já subiu?"), passo a passo, resumos e explicações técnicas.
- Vale também depois de avisos do sistema, logs ou ferramentas em inglês: o idioma da resposta não muda.
- Antes de enviar, confira se o texto inteiro está em português.
- Ele já teve que pedir "manda em português" várias vezes em 22/10/2026.

## Sincronização entre máquinas (LEIA ANTES DE MEXER)

O projeto roda em **dois Macs** e o GitHub é a fonte de verdade:
`https://github.com/marinhothg18/scalelab-app`

**Regras, nesta ordem:**

1. **Sempre `git pull` antes de começar qualquer trabalho.** Não pergunte, apenas
   faça. A outra máquina pode ter avançado. Se houver conflito, resolva antes de
   escrever qualquer código novo.
2. **Todo commit sobe sozinho.** Existe um hook em `.githooks/post-commit` que dá
   push automático. Não é preciso lembrar de empurrar.
3. **Commit com JavaScript quebrado é recusado.** O hook `.githooks/pre-commit`
   roda `node .githooks/checar-js.js`, que valida `server.js` e o JS embutido em
   todo `public/*.html`. Foi criado depois de duas versões quebradas irem ao ar em
   14/08 (um `<style>` dentro do `<script>` e uma variável que apagou a função
   `atras`). Pra rodar à mão a qualquer momento: `node .githooks/checar-js.js`.
4. **Numa máquina nova**, rodar uma vez: `git config core.hooksPath .githooks`
   (sem isso o push automático não acontece ali).
5. `git push` sincroniza as máquinas; **`railway up` é o que publica no ar.** São
   coisas separadas — commitar não coloca em produção.

Nunca mova ou copie a pasta do projeto pelo Finder com trabalho em andamento: foi
assim que o `.git` quebrou em 14/08 e nasceu uma pasta `scalelab 2` pela metade.

## Running locally

```bash
npm install
npm run dev     # = node server.js (PORT defaults to 3001)
```

Open `http://localhost:3001/` to load the app. There's no build step and no linter. The only tests cover the AD range rules in `public/arq-faixa.js` (`npm test`); that file is shared by the SPA and `server.js`.

Production runs on Railway. Code/comments/UI are in pt-BR; keep new work in pt-BR unless asked otherwise.

### Environment variables

- `PORT` — HTTP port (default 3001)
- `CLOUDFLARE_API_TOKEN`, `CLOUDFLARE_ACCOUNT_ID`, `CLOUDFLARE_ZONE_ID` — optional, enables hosted pages (see "Hospedagem própria"). Without all three, the client only sees FTP. `HOSPEDAGEM_ALVO` defaults to `paginas.paginasnoar.com`.
- `META_APP_ID`, `META_APP_SECRET`, `META_LOGIN_CONFIG_ID` — optional, turn on the "Continuar com Facebook" button in Configurações › Conexões and in Projetos › Integrações (Facebook Login for Business, TMX only for now; `/api/meta/login` trades the code for the token)
- `ASSEMBLYAI_API_KEY` — optional, transcription with time for the Spy videos (see "Spy de anúncios"). The Thiago puts it on Railway; never in code or chat.
- `GITHUB_BACKUP_TOKEN`, `GITHUB_BACKUP_REPO` — optional, enables daily off-site backup of `db.json` to a GitHub repo (`owner/repo`, PAT with `repo` scope)
- When `/data` exists (Railway volume), `DATA_DIR = /data` and that's where `db.json` + `backups/` live. Locally they live next to `server.js`.

## Architecture

Only two source files matter:

- **`server.js`** (~2,250 lines) — single Express app. Everything is here: auth, sync endpoints, public API v1, cron jobs, WhatsApp bot, backups.
- **`public/ScaleLab.html`** (~15,000 lines) — single-file SPA (HTML + inline CSS + inline JS). Uses `localStorage` as its primary store and Chart.js from CDN. No framework, no bundler.

### Multiempresa: portaria e um motor por empresa (ramo claude/multiempresa, 07/11/2026)

`server.js` roda de dois jeitos:

- **Sem `TMX_EMPRESA`**: é a TMX (empresa nº 1, dados em `/data`, código `tmx`) e também a
  **portaria**. Ela liga um processo filho (motor) por empresa e entrega a cada um os pedidos dele.
- **Com `TMX_EMPRESA=<código>`**: é o **motor** daquela empresa, com banco, SQLite, rotinas e
  memória próprios em `TMX_DATA_DIR` (`/data/empresas/<código>/`). Ouve só em 127.0.0.1.

Como a portaria (`_portaria`, registrada antes de tudo) decide de quem é o pedido: prefixo
`/e/<código>/...` (pixel, webhook, WhatsApp, quiz, links, páginas públicas) → sessão
`ses_<código>.…` → e-mail no login/esqueci (índice `contas` em `/data/plataforma.sqlite`) → senão
TMX, como antes. Sem nenhuma empresa cadastrada a portaria não faz nada. Código de empresa
inexistente é recusado, nunca cai na TMX.

Regras:
- **Nunca** ler `db.json` na portaria a cada pedido; a lista de empresas fica em memória.
- Rotina, migração ou importação que é só da TMX leva `if (!SOU_TMX) return;`.
- Link público montado no servidor usa `BASE_PUBLICA` (`''` na TMX, `/e/<código>` num motor);
  no app, `urlPublica(caminho)`.
- O motor nasce sem as chaves da TMX no Railway (`_envMotor` é uma lista branca).
- Empresa de teste: `POST /api/plataforma/empresas` (só Diretoria da TMX). Cadastro público
  continua fechado.
- O app (`_empresaDoLogin`) apaga a cópia local quando o aparelho troca de empresa.
- Fora da TMX, Meu Protocolo e os 5 módulos de `MODULOS_ARQUIVAVEIS` (IA, Educacional, Infra,
  Ajuda, Tour) não existem: `_modulosArquivados()` devolve todos, e em Configurações as seções com
  `soTmx` (Módulos arquivados) somem.
- **Criar páginas nas empresas** (09/11): a Diretoria de cada empresa cria páginas (em branco, por cópia de um link ou
  pelo HTML que anexa no chat). Os modelos da TMX não aparecem (`_modelos()` devolve vazio com `_basePublica`) e a
  instrução do chat não cita a TMX (`_sistemaChat`, `_ferramentasChat`). Hospedagem (FTP) é de cada empresa.
- **Chave do Claude de cada empresa** (09/11): é o primeiro passo dos Primeiros passos e não dá pra pular. `POST /api/ia/chave`
  (Diretoria, nunca a sessão de suporte) confere na Anthropic, guarda em `sl_whatsapp_config.ai_key` e não devolve a chave.
  `_getAIKey()` no motor só enxerga essa chave, porque a da TMX não está na lista branca do `_envMotor`: relatórios, Auditoria IA,
  chat das páginas e agente do WhatsApp gastam da conta do cliente. Sem chave, `_semChaveIA` manda cadastrar.
  `test/paginas-clientes.test.js`.
- **MCP e API v1 por empresa** (07/11): `/e/<código>/mcp?token=…` e `/e/<código>/api/v1/...` chegam ao
  motor da empresa. A Diretoria dela gera, lista e revoga os tokens (`authTokensApi`: na TMX continua
  `authDiretoriaInterna`); o token fica no `db.api_tokens` do motor, só o sha256, e não abre outra empresa
  nem a TMX. A sessão de suporte da TMX não gera nem revoga token. Ferramenta do MCP com `soTmx` fica só na
  TMX (hoje nenhuma); `MCP_TEXTOS_EMPRESA` troca os exemplos com nome de projeto da TMX. Na API v1 da
  empresa, `/dados/:chave` não devolve `CHAVES_SO_TMX` nem `KEYS_SERVIDOR`; senha não sai em lugar nenhum.
  Empresa bloqueada perde MCP e API junto com o app (`_RE_API_EMPRESA` na portaria). Configurações ›
  Conexões › Acesso por API mostra o endereço com `urlPublica('/mcp')` e o passo a passo do Claude.
  `test/mcp-empresa.test.js`.
- **Chave só do tráfego de um projeto** (06/12/2026): no mesmo Acesso por API, "Só o tráfego de um projeto" grava
  `escopo:'trafego'` e `projeto` no token (projetos de `_mcpProjetosTrafego`: Integrações com conta da Meta + dashboards
  da Utmify). O MCP dela lista só `MCP_SO_TRAFEGO` (resumo, campanhas, `analise_da_campanha`, anúncios, vendas recentes e, desde 29/12/2026,
  ao vivo e VSL por anúncio),
  sem o campo `projeto`; `_mcpExecutar` força o projeto da chave e `_mcpCampanhaDaChave` (o `_limCampanha` do Sócio
  por projeto) recusa campanha de outro projeto. Nasce só lendo; na TMX a Diretoria pode ligar a permissão da Meta, sempre só no
  projeto dela (ver "Travas do Claude na Meta"); nas empresas `/api/tokens/permissao` recusa. A API v1 recusa com `CHAVE_SO_TRAFEGO`. Sem a Meta, o projeto vira o dashboard da Utmify só se estiver entre os ativos
  (`_filtrarProjeto` devolve todos quando não acha). `test/mcp-trafego.test.js`.
- **Vários projetos na mesma chave só do tráfego** (29/12/2026, pedido do Thiago): botão Projetos na linha da chave, com "Não vê", "Só vê"
  ou "Vê, pausa e muda orçamento" em cada projeto (`POST /api/tokens/projetos/:id`, manda a lista inteira; nas empresas só dá pra ver). No
  token, `projetos` e `metaProjetos`; `projeto` e `metaProjeto` ficam com o primeiro, e chave antiga só com eles continua valendo. Ler sempre
  por `_mcpProjetosDaChave` e `_mcpMetaDaChave`, nunca `tk.projeto` direto, a não ser depois de `_mcpSoDoProjeto`. Com vários, a ferramenta
  aceita `projeto` (só entre os da chave) e sem ele responde um bloco por projeto (`_mcpPorProjeto`): os números de um não somam no outro.
  Com um projeto só, a lista e os textos são os de antes. `test/mcp-chave-varios-projetos.test.js`.
- `test/multiempresa.test.js` sobe TMX + 2 empresas numa pasta temporária e prova o isolamento.
- **Cadastro do cliente por convite** (`/cadastro?c=cv_…`, `public/cadastro.html`): a Diretoria da TMX gera o
  link em `POST /api/plataforma/convites` (vale uma vez, vence em 7 dias, só o hash fica em `convites` no
  `plataforma.sqlite`). `POST /api/cadastro` cria a empresa e manda o motor fazer `_cadastroInicial`: conta
  Diretoria com WhatsApp, `cfg.projeto` = nome da empresa, nichos em `sl_nichos` e projetos em `sl_ofertas_v2`,
  e já devolve a sessão. Meta, checkout e pixel ficam pra aba Integrações de cada projeto. `test/cadastro.test.js`.
- **Teste grátis de 7 dias** (02/12/2026): a página de planos manda o formulário pra `POST /api/teste-gratis` (sem cartão),
  que só cria uma linha `pedido` em `assinaturas`. A Diretoria libera em Central › Pedidos (`/api/plataforma/assinaturas/:id/
  liberar-teste`, `recusar-teste`, `mais-dias`) e aí nasce o convite. Os 7 dias (`coberto_ate`) contam da criação da conta;
  `_testesRodar` avisa faltando 2 dias e fecha o app no fim (403 `TESTE_FIM`; pixel, vendas e links seguem). O prazo mora na
  linha da assinatura, **nunca no plano**: empresa sem essa linha (SCALROI Review, as de teste) não vence. Pagamento com o
  e-mail de uma conta que já existe liga nela (`_pagoNaContaQueJaExiste`), sem convite novo. `test/teste-gratis.test.js`.
- **Central TMX Admin** (`/admin`, `public/admin.html`): sistema à parte, só pra Diretoria da TMX, com o mesmo
  login do TMX. Primeira parte: Clientes (registro da plataforma) e Convites (gerar, copiar, mandar no WhatsApp,
  cancelar), Suporte (chamados), bloquear/desbloquear e entrar como suporte.
- **Bloquear** (`empresas.status='bloqueada'`): a portaria recusa sessão da equipe e login com 403 +
  `X-TMX-Bloqueada` (o app mostra "conta suspensa"), mas o endereço `/e/<código>` sem sessão (pixel, webhook,
  quiz, links) continua, pra nada se perder. A sessão de suporte (`ses_<código>.sup…`) entra mesmo bloqueada.
- **Entrar como suporte**: `POST /api/plataforma/empresas/:id/suporte` (motivo obrigatório, 15/30/60 min, modo
  `olhar` ou `mexer`, avisa a Diretoria do cliente). O motor cria a sessão com a pessoa dentro dela
  (`_usuarioDaSessao`: não entra ninguém na equipe do cliente). No "só olhar" a trava em memória do motor
  recusa toda escrita (403 + `X-TMX-So-Olhar`); suporte nunca mexe em `/api/me`. A Central guarda a conta da
  TMX do aparelho (`sl_tmx_token_guardado`) e "Sair do suporte" devolve. Uma aba que vê a empresa do
  aparelho mudar (outra aba) recarrega antes de mandar qualquer coisa (`_empresaDaAba`).
- **Painel da Central (v3, 07/11)**: `GET /api/plataforma/painel` (só Diretoria da TMX) junta tudo num pedido: cada motor
  manda `_resumoDaEmpresa()` pelo comando `resumo` (só contagens: uso do plano, itens mexidos em 30 dias por módulo, vendas
  por semana, nomes dos projetos, memória, tamanho do banco, última cópia), mais receita (tabela `assinaturas`), chamados e
  saúde (memória, disco, quedas por motor em `m.quedasEm`, erros de `console.error` agrupados em `_errosRecentes`, só na
  memória e só desde que o servidor subiu). Guarda 60 s (`?novo=1` refaz). `public/admin.html` tem Painel, Clientes (com
  ficha), Uso e oportunidades, Receita, Cobrança e checkout, Pedidos, Convites, Suporte, Saúde e Auditoria.
  `test/central-painel.test.js`.
- **Chamados**: moram no `plataforma.sqlite` (`chamados`, `chamado_msgs`). O cliente abre pelo item Suporte do
  TMX dele (`/api/suporte/chamados*` no motor, que repassa com `_pedirAPortaria`; a empresa é sempre a do
  motor). A TMX responde em `/api/plataforma/chamados/:id/responder` (nota interna não vai pro cliente) e o
  cliente recebe no sininho. `test/admin-suporte.test.js`.
- **Spy nas empresas** (02/12, pedido do Thiago): a Ad Library de toda empresa é o Spy (`spy.js`), vazio e com banco
  próprio (`spy.sqlite` no motor); as abas antigas ficam escondidas, com os dados guardados. O motor não tem R2 nem
  navegador: pede à portaria (`spy-info`, `spy-midia-*`, `spy-buscar`, em `criarAtendente`), um navegador por vez no
  servidor e até 100 vídeos por empresa por dia. O arquivo do vídeo é comum, pelo hash, e toca em `/api/spy/midia` da TMX.
  A transcrição usa a chave da AssemblyAI da empresa (⚙ Configurações › Transcrição, cifrada, nunca volta); a da TMX não
  chega ao motor. ⚙ Configurações é da Diretoria da empresa; o roteiro da coleta é `spy-roteiro.txt`. `test/spy-empresa.test.js`.
- **Cópia do Spy** (02/12): `copiarHoje` (spy.js) tira uma cópia por dia do `spy.sqlite` (TMX e cada empresa), depois das
  13h, pela pasta temporária (nunca no volume), confere se abre e guarda no R2 em `spy-midia/copia/<empresa>/`: `d0` a `d6`
  (dia da semana, domingo = 0), `m01` a `m12` (primeira do mês) e `antes`. Nenhuma rota pública entrega. Restaurar:
  `POST /api/spy/copia/restaurar` `{vaga}` só mostra o que tem; com `confirmar:'SIM_SUBSTITUIR_SPY'` troca o banco e guarda o
  de agora em `antes` (na TMX só o Thiago; na empresa a Diretoria). A Central mostra em Saúde › Cópias do banco.
- **Primeiros passos** (07/11): tela `primeiros` do app, só pra Diretoria de empresa cliente. Abre sozinha só no
  primeiro login (`ppIniciar`, depois do login e do `restoreSession`) e fica no topo do menu com quantos passos faltam
  até tudo estar ligado: Meta, Utmify (opcional), checkout, produtos, contas e pixel de cada projeto, primeira venda.
  Cada passo chama as rotas que já existiam (`/api/meta/conexao`, `/api/integracoes/utmify-mcp/config`,
  `/api/integracoes/vendas/gerar-token`, `/api/produtos`). `GET/POST /api/primeiros-passos` só lê o que existe e guarda
  `vistoEm` e os passos pulados (`sl_primeiros_passos`, em `KEYS_SERVIDOR`); a sessão de suporte não marca como visto.
  Na aba Integrações do projeto, "Conectar a Meta", "Usar a Utmify" e "Ligar o checkout" abrem o passo (`ppIrPasso`;
  na TMX, a conexão em Configurações). `test/primeiros-passos.test.js`.
- **Meu plano** (Configurações › Meu plano, só Diretoria): `GET /api/meu-plano` mostra o plano da empresa (do
  registro, via `_pedirAPortaria('meu-plano')`; a TMX é `interno`) e o uso de cada limite (`_usoDoPlano`, com os
  dados da própria empresa). Os planos e limites ficam só em `PLANOS_TMX` no server.js, a lista única (preços
  da Malva, decididos em 07/11; anual = 10× o mensal). Nada trava por limite ainda. Trocar de plano: a Central muda em Clientes
  (`POST /api/plataforma/empresas/:id/plano`); o cliente pede pelo Suporte. `test/meu-plano.test.js`.

### Hospedagem própria (Cloudflare, 09/11/2026)

Cada domínio é de um de dois jeitos, escolhido ao cadastrar em Projetos › Criar páginas › Domínios (`pg_dominios.modo`): `tmx` (hospedado aqui) ou `ftp` (a hospedagem do cliente, como já era).

- **Caminho da visita:** o cliente aponta um CNAME pra `paginas.paginasnoar.com` (Cloudflare for SaaS, zona `paginasnoar.com`). O `cloudflare/worker.mjs` responde na rota `*/*` e lê as páginas do R2 (bucket `tmx-paginas`, uma pasta por domínio, `_tmx.json` com testes e scripts). **O servidor não fica no caminho:** se o TMX cair, a página continua no ar.
- **Quem fala com a Cloudflare é só a portaria** (`hospedagem.js`). O motor pede com `ctx.hosp('hosp-…')`, a empresa vem do canal e cada comando confere o dono do domínio em `dominios_hospedados` (`plataforma.sqlite`). Um domínio é de uma empresa só.
- **Instalação:** a portaria instala bucket, programa e duas rotas ao subir (`*/*` não pega o endereço do sistema, que tem a rota `<HOSPEDAGEM_ALVO>/*`), se as chaves existirem; o programa só é reenviado se mudar. **Editou `worker.mjs`? Subir o servidor já atualiza a Cloudflare.** A escrita no R2 passa pelo próprio programa (`/_tmx-admin/`, só no `HOSPEDAGEM_ALVO`, com segredo derivado da chave de API).
- **Teste A/B no domínio** (`r.hospedado = {dominio, host, caminho}` em `sl_redirecionadores`): o programa sorteia no próprio endereço, sem redirecionar, guarda em cookie e injeta `window.TMX_AB` (t, v, p, n). O pixel usa `TMX_AB` no lugar de `tmx_t`/`tmx_v` e `p` como página; `abn:1` conta o sorteio. Mudou o teste: `_paginasApi.sincronizarTestes()` regrava o `_tmx.json` (vale em até 30 s). Domínio FTP segue com o link `/r/`.
- `/r/`, `/l/`, `/q/`, `/qi/`, `/px.js` e os eventos do pixel e do quiz, no domínio do cliente, são repassados ao servidor (`/e/<código>` da empresa). O `/quiz-motor.js` também, mas sem o prefixo da empresa (é um arquivo só); antes de 16/12/2026 ele faltava e o quiz no domínio do cliente abria em branco.
- **Domínio esperando DNS também é cobrado:** depois de 7 dias sai da Cloudflare (`est='parado'`, "Conferir de novo" cadastra outra vez).
- O Workers grátis aguenta só 100 mil pedidos/dia; passou disso, a página dá erro. Antes de anúncio de verdade, assinar o plano pago (US$ 5/mês).
- `test/hospedagem.test.js` (Cloudflare falsa rodando o programa de verdade) e `test/worker-paginas.test.js`.

### Spy de anúncios (18/11/2026)

Especificação: `SPEC-spy-central-tmx.md` (fora do repo, Downloads do Thiago), com as decisões dele no mesmo dia. Mora em `spy.js`; a leitura do link da Biblioteca de Anúncios e as listas fechadas de ângulo e formato ficam em `public/spy-link.js` (o mesmo arquivo no app e no servidor, como o `arq-faixa.js`).

- **Quem coleta é o Claude**, numa tarefa agendada com o Chrome do Thiago: abre a Biblioteca de Anúncios e manda pelo MCP (`spy_registrar_coleta`). **Sem ScrapeCreators** (decisão do Thiago). O servidor nunca abre o Facebook: só baixa o vídeo pelo link que veio na coleta (fbcdn, expira), tira a impressão digital, junta os iguais, guarda e transcreve (AssemblyAI, plano grátis: uma vez por vídeo único; sem chave ou sem cota fica `aguardando` e nada trava). O julgamento (etiquetas, cortes, família, não modelar, sugestões, leitura do funil, resumo da rodada) é do Claude, pelas 12 ferramentas `spy_*`. Nenhuma chamada a modelo de IA parte do servidor.
- **Quem busca o vídeo é o servidor, pelo id do anúncio** (18/11, depois da primeira coleta real): o Claude no Chrome não repassa o link assinado do fbcdn (a extensão esconde de propósito, e não se contorna isso), então a coleta chega sem link e cada anúncio nasce no seu criativo (`a:<id>`, `midia_status='sem_link'`; juntar pela copy erraria, a mesma copy roda com vídeos diferentes). Logo depois de cada `spy_registrar_coleta` (e no botão **Baixar vídeos** da biblioteca), `spy-navegador.js` abre `https://www.facebook.com/ads/library/?id=<id>` num Chromium headless sem login, espera o card "Identificação da biblioteca: <id>" (a página traz outros anúncios junto) e lê o `<video>` (src e poster). Um navegador por vez, um anúncio por vez com pausa, no máximo 150 por rodada, e o navegador fecha sempre (trava de 20 min). Achou: grava o link no anúncio e o vídeo entra na fila de download. Se o Facebook pedir login duas vezes seguidas, para e grava `busca_bloqueada_em` (a tela avisa e oferece "Abrir no Facebook"). No Railway o Chromium vem do `@sparticuz/chromium` (descompacta no /tmp, nunca no /data; `SPY_CHROMIUM_PATH` troca o binário, `SPY_BUSCADOR=desligado` desliga); no Mac, o Chrome instalado. A verificação anti-robô do Facebook (403 + recarga) barra fetch simples; navegador de verdade passa. A coleta de antes disso (0a8c6b7) juntou pela copy: `dividirPorCopy` separa uma vez (`dividido_por_copy_v2`: qualquer criativo `sem_midia` cujos anúncios não têm link), copiando etiquetas e família.
- **Regra dos vídeos** (Thiago, 19/11: "só vai baixar para o nosso sistema só os vídeos que estão rodando há mais tempo e os vídeos que estão com mais cópias repetidas"): depois de cada coleta e no botão Baixar vídeos, `selecaoDeVideos` só escolhe o criativo no ar há `video_min_dias` (7; era 14, ele baixou no mesmo dia) dias ou mais **ou** com `video_min_copias` (5) anúncios ou mais (`anuncios_ativos`, a soma das `quantidade`), os mais antigos no ar primeiro e depois os com mais cópias, no máximo `video_teto` (10; no ar está em 5) por biblioteca a cada vez, ou `video_teto_ouro` (10) nas com estrela (22/12/2026, `tetoDaBib`). Vale pra busca no Facebook e pro download. Os outros ficam com copy, datas e link, sem o vídeo (`regra_video: ''` no cartão, "abaixo da regra" na tela) e entram sozinhos numa coleta seguinte quando cumprirem. **Baixar este** (tela) e `spy_processar_midia` (pedido explícito) passam por cima: `pedirVideo` grava `baixar_pedido_em` e busca só aquele anúncio. Os três números ficam em `spy_regras` (⚙ Configurações › Rotina diária, só o Thiago; `spy_ler_regras`/`spy_salvar_regras`); 0 em dias ou cópias deixa passar todos. O que o Facebook disse que saiu do ar não volta nem pelo botão.
- **Tudo em `spy.sqlite`** no DATA_DIR (nada no db.json). Anúncio, criativo, vídeo e transcrição são guardados uma vez e servem a qualquer empresa no futuro; bibliotecas, nichos, regras, etiquetas, funis e rodadas levam a coluna `empresa` (hoje só `tmx`). **Nada é apagado:** anúncio que sai do ar ganha `fim_veiculacao`, criativo repetido ganha `mesclado_em`, versão de funil e foto do dia ficam.
- **"Saiu do ar" só com a lista inteira:** `completa:true`, ou a soma das `quantidade` ("N anúncios usam esse criativo") chega no `total_ativos`. Foto do dia por biblioteca (`spy_snapshot`, uma por dia, refeita se coletar de novo no mesmo dia): é dela que saem a variação diária da lista e o gráfico. Status do criativo: parou, escalando (mais que na foto anterior), novo (entrou no ar há 7 dias ou menos), estável.
- **Vídeos:** Cloudflare R2 da hospedagem, pasta `spy-midia/`, guardados pelo sha256 (o mesmo arquivo nunca sobe duas vezes). **Nunca no volume do Railway:** em produção sem o R2 o vídeo fica `aguardando`; só rodando local, sem `/data`, vai pra pasta `spy_midia/`. Os temporários ficam no tmp do sistema. O worker lê só `spy-midia/`, com o segredo e em pedaços (Range); `/api/spy/midia/<v|i>/<sha256>.<ext>` é aberto (endereço impossível de adivinhar) pro `<video>` funcionar. Mesmo vídeo noutra página (recodificado): duração, 10 quadros em dHash e o desenho do volume do áudio (`mesmoVideo`, com `ffmpeg-static`).
- **Quem vê:** só na TMX (rotas 404 e ferramentas `soTmx` nas empresas). Na TMX a Ad Library é só o Spy (as abas AdLib e Spy Automático somem dali, mas `adlib`, `sl_spy_auto` e `sl_spy_auto_nichos` ficam como estão; nas empresas a Ad Library antiga continua). Toda a equipe vê, cadastra biblioteca e corrige etiqueta (a correção fica protegida da rotina, com o nome de quem corrigiu em `por`). **⚙ Configurações (rotina, nichos, regras) é só da conta do Thiago** (`ehDono`, a mesma regra do Meu Protocolo), com 403 no servidor; o MCP continua podendo, o token é dele.
- Telas (`spy*` no `ScaleLab.html`, CSS `#spy-css`): Bibliotecas (filtro por nicho, variação de 3 a 30 dias), Biblioteca (gráfico diário, Criativos/Anúncios/Famílias/Saíram do ar, botão Baixar vídeos), Criativo (player, transcrição em gancho/corpo/CTA), Funis vigiados, Busca na fala (por palavra), Mercado × Eu (só o lado do mercado; o "Eu" precisa etiquetar os anúncios da TMX) e Configurações. Radar da semana e Modelar saíram (decisão do Thiago). Clicar num cartão de criativo abre a prévia (`spyPrevia`, 16/12/2026): vídeo tocando, fala do vídeo (gancho/corpo/CTA quando houver cortes) e copy, cada uma com Copiar, ‹ › pelos vizinhos da mesma grade e "Ver criativo completo" pra tela do Criativo. Fica no `body` (`#spy-previa`, com os tokens repetidos); a fala vem de `/api/spy/criativos/:id` (`_spyPvFala`, guardada depois de transcrita), o resto do que o cartão já trouxe.
- **Puxar UM anúncio pelo link** (02/01/2027, pedido do Thiago): campo "Puxar um anúncio pelo link" dentro da biblioteca, e o mesmo campo da lista aceita o
  link de um anúncio (`?id=`; `SpyLink.lerAnuncio`). O servidor abre o anúncio no mesmo navegador dos vídeos (`completo: true` traz o anúncio inteiro,
  `montarAnuncio` no `spy-navegador.js`), grava texto, página, data, link e cópias e baixa o vídeo passando por cima da regra (`puxarAnuncio`). Não é
  coleta: não mexe na foto do dia nem na "última coleta". Anúncio de outra página espera a pessoa confirmar; pela lista vai pra biblioteca da página ou do
  domínio dele e, se não existir, cadastra a da página. Enquanto nenhuma coleta viu (`so_puxado=1` em `spy_anuncio_bib`), a coleta não tira ele do ar: quem
  confere é `conferirPuxados`, pelo id, depois de cada coleta. O andamento fica só na memória. Anúncio que já saiu do ar não dá pra puxar: o Facebook não
  mostra. `test/spy-puxar.test.js`.
- Base inicial uma vez (`semente_v2`): os nichos e as 9 bibliotecas da especificação (Navarro em Investimentos, ABRAhub "A definir"); as 110 do Spy Automático antigo não entram.
- `test/spy.test.js` (núcleo, dois dias de coleta com vídeos gerados pelo ffmpeg), `test/spy-servidor.test.js` (rotas, permissões e MCP) e `test/spy-worker.test.js`.

### Planos e cobrança (09/11/2026)

A venda é por tamanho da operação: **Pro R$ 97, Elite R$ 247 e Premium R$ 397**, anual = 10× o mensal, 7 dias grátis com cartão na Payt. `PLANOS_TMX` é a lista única; plano sem `venda: true` (Iniciante, Starter, Escala, Agência) saiu da venda e continua valendo para quem já está nele. Limite só avisa em Meu plano: nada trava e vendas nunca param de contar. `public/planos.html` lê preços e links de `/api/planos-tmx`; plano sem link da Payt colado na Central mostra Falar no WhatsApp em vez de prometer o teste. Pagamento recusado (`_marcarAtrasada`) avisa o cliente e `_suspenderInadimplentes`, de hora em hora só na portaria, suspende depois de 3 dias; cancelado vale até `coberto_ate` e mais 3 dias. Pagou de novo, `_voltarAoAr` tira só o bloqueio com `bloqueado_por = BLOQUEIO_COBRANCA`: bloqueio feito à mão na Central só sai pela Central. Reembolso e chargeback não suspendem sozinhos. O aviso da Payt no início do teste ainda não foi visto de verdade: `_tratarVendaPaytTmx` aceita status `trial` e venda de valor zero.

### Meta: vários perfis (09/11/2026)

`sl_integracoes_meta.perfis` guarda cada perfil conectado (token, contas, pixels). Os campos de cima (`accessToken`, `contas`, `pixels`, `quem`, `permissoes`) são espelho, feito por `_metaEspelhar`: token do primeiro perfil que funciona e a lista de todos, sem repetir conta. Conexão antiga vira um perfil na leitura (`_metaCfg`), sem migração. Para falar com a Meta sobre uma conta, `_metaPerfisDaConta`; para mexer em campanha, `_metaTentar(_metaParaMudar(camp), fn)`, que passa para o próximo perfil quando o acesso é recusado. Erro 190 marca `caiuEm`, e a puxada reabilita sozinha se o perfil voltar a responder. Conectar o mesmo perfil só renova; `conectadoEm` (semana de comparação) não muda com perfil novo, `ultimaConexaoEm` muda. `test/meta-perfis.test.js`.

### Data model

`db.json` is the database. Schema:

```
{
  "store":      { <key>: <array-of-objects-with-id> | <object> },
  "timestamps": { <key>: <unix-seconds> },    // bumped on every write
  "api_tokens": [...],  "api_logs": [...],  "sessions": [...]
}
```

Keys in `store` are e.g. `tasks`, `criativos`, `sl_usuarios`, `sl_notifs`, `sl_lixeira`, `sl_auditlog`, `roi_ofertas`, etc. The full canonical list of synced keys is `SYNC_KEYS` in ScaleLab.html (~line 3420) — add new keys there if they must sync, otherwise the frontend won't pull them.

### Sync protocol (frontend ↔ server)

The SPA writes to `localStorage` first, then pushes to the server. Sync endpoints:

- `GET /api/store` — full pull (used on boot / `forceSyncAll`)
- `GET /api/updates/:since` — incremental pull, returns keys whose `timestamps[key] > since`
- `PUT /api/store/:key` — push an array or object for one key

`PUT /api/store/:key` does **conservative merge-by-id** via `_mergeArrayById`:

- Items in the server but not in incoming are **always preserved** (no delete-inference)
- Concurrent creates are union-added
- Per-item last-write-wins on `_updatedAt`

**Deletes do not go through `/api/store`.** They go through `POST /api/lixeira/soft-delete` which removes the item and puts a copy into `sl_lixeira` (the trash, 30-day TTL, cleaned by a cron). `/api/lixeira/restore/:id` and `DELETE /api/lixeira/:id` complete the cycle. When adding a delete flow, always use this path — editing `_mergeArrayById` to infer deletes will silently corrupt data for any offline/slow client.

The trash belongs to the server (07/11/2026): `PUT /api/store/sl_lixeira` is refused with 403. Restore writes the item straight back into its key and skips the `/api/store` guards, so soft-delete, restore and purge of items from `sl_usuarios`, `sl_permissoes_roles`, `KEYS_DIRETORIA`, `KEYS_SERVIDOR` or `KEYS_PLATAFORMA` are Diretoria-only; other items follow the caller's role via `_podeChave` (`_podeLixeira`). Before this, anyone on the team could plant a Diretoria account in the trash and restore it. `sl_lixeira` reaches each client through `_lixeiraParaQuemPede`: secret keys never, other items by the caller's role, and a trashed account never with its password.

### Auth

Two layers with different audiences:

1. **User sessions** (for the SPA) — `POST /api/auth/login` with email+password returns a Bearer token. Sessions are stored as `sha256(token)` in `db.sessions`, TTL = 30 days of inactivity (`lastActivity` bumped on every `authDiretoria` / `/api/auth/me` hit). `authDiretoria` middleware protects Diretoria-only endpoints (backup, audit log, forcing lembretes/relatórios). The legacy `x-user-email`/`x-user-senha` headers were removed on 05/11/2026: only sessions authenticate. A session only works on the tenant of its own user: `validarSessao(db, token, req.tenantId)` and `authUsuario`/`authDiretoria` check it (a global middleware that re-read db.json per request made production crawl; never add one). Public signup (`/api/saas/signup`) is closed unless `CADASTRO_PUBLICO=1`. API tokens (`/api/tokens/*`) use `authTokensApi`: on the TMX it is `authDiretoriaInterna`; in a company motor it is that company's Diretoria, and the token only reads that company's MCP and `/api/v1` (see "MCP e API v1 por empresa"). Outside Diretoria, `PUT /api/store/sl_usuarios` only changes the caller's own record and never `cargo`/`senha`/`email`/`ativo`/`tenant_id`.

2. **External API tokens** (for agents / integrations) — issued via `POST /api/tokens/generate` (returned **once**, then only the `sha256` hash is kept). Used by `/api/v1/*` routes via `authAPI` middleware. Rate-limited at 60 req/min. MCP tokens only read, except a token with `podeMeta` (Diretoria turns it on in Configurações › Conexões › Acesso por API, `POST /api/tokens/permissao/:id`, since 10/11/2026): then the MCP also lists `estrutura_da_campanha`, `pausar_ou_ativar`, `mudar_orcamento` and (TMX only) `mudar_lance`, which go through the same `_metaMudarStatus`/`_metaMudarOrcamento` as the screen, audited as "Claude · token <nome>" (`test/mcp-meta.test.js`). See "Travas do Claude na Meta". `/api/v1/dados/:chave` never returns `KEYS_SERVIDOR`, `CHAVES_CREDENCIAL` (Z-API/IA key, Utmify token) or any password field (`CAMPOS_SENHA`), on the TMX too since 07/11/2026. The Central's `cd_*` keys are in `KEYS_DIRETORIA`.

Passwords: bcrypt at rest. Legacy `senha` (plaintext) is migrated on first login or on server boot via `_migrarSenhasParaHash`. `_stripSenhas` strips both `senha` and `senhaHash` from every user response. Keep this — never send either field to clients.

### Roles

Stored on `sl_usuarios[].cargo`. Known values: `Diretoria`, `Gestor de Tráfego`, `Copy`, `Editor`, `Infra`, `Spy`. Only `Diretoria` passes `authDiretoria`.

**O que cada cargo vê (decisão do Thiago, 07/11/2026)** — regra única em `_podeVerPagina` (ScaleLab.html), usada pelo menu e pelo `goTo`; o servidor confere as chaves restritas em `_podeChave` (server.js):
- `Diretoria` aparece como **Dono** na tela (`_nomeCargo`; por dentro continua `Diretoria`): vê tudo.
- `Sócio`: tudo menos Financeiro e Configurações; vê Gestão e RH (lê e grava as chaves `sl_rh_*` e `sl_candidatos`).
- `Gestor de Tráfego`: Demandas, Criativos, Rituais, Arquivos por projeto, Tráfego, Análise de tráfego e Projetos.
- `Gestor de Projeto` (18/12/2026): as mesmas páginas do Gestor de Tráfego, de todos os projetos, e conta como gestor (`_ehGestor` no
  app, `CARGOS_NEGOCIO` no servidor, junto com Dono e Sócio): vê, cria e aprova todas as demandas e rituais, vê valores e contato de
  cliente em Projetos. Não vê Gestão, RH, Financeiro nem Configurações, não mexe na Meta (`authMeta`) e não recebe aviso de venda.
- `Expert` (29/12/2026): a dona do produto, só olha. Análise de tráfego › Resumo e, no projeto dela, Resultado, Mapa, Análise de VSL,
  Vendas e Reembolsos. Precisa de projeto marcado em `sl_usuarios[].projetos` (sem nenhum, não vê nada) e usa o corte do "Sócio por
  projeto" com uma lista própria e mais curta: `_ROTAS_DO_EXPERT` e `_EXPERT_CHAVES` (server.js), `PAGINAS_EXPERT` e `FN_ABAS_DO_EXPERT`
  (app). Não recebe nome, e-mail nem telefone de cliente, nem nome de campanha ou de conjunto; tudo que grava é recusado (a própria conta,
  sim). Não entra no RH nem recebe relatório. O aviso de venda no celular, só do projeto dela, ela liga em Notificações, que para esse cargo
  só tem esse quadro (29/12/2026). Tela nova nasce fechada. `test/expert.test.js`.
- `Copy`: Demandas, Criativos, Rituais, Arquivos por projeto e Projetos.
- `Editor`: Demandas, Criativos, Arquivos por projeto, e Rituais só se estiver em algum ritual.
- Todos: Dashboard, Chat, Ad Library e Notificações. Rituais de quem não é gestor mostram só aqueles em que a pessoa participa.
- Meu Protocolo: só a conta do Thiago (`PROTOCOLO_DONO_EMAIL`), só na TMX.
- Ainda não travado no servidor: as rotas de Tráfego/Análise (`/api/metricas/*` etc.) respondem a qualquer pessoa logada; o menu e a navegação é que escondem.
- **Meta (decisão do Thiago, 09/11/2026)**: Dono e `Gestor de Tráfego` conectam pelo Facebook, atualizam, puxam, desconectam, pausam/ativam, mudam orçamento e escolhem as contas de cada projeto (`authMeta` no servidor, `_podeMexerNaMeta` na tela; o gestor faz isso em Projetos › abre o projeto › Integrações, no quadro `pcMetaCard`). Só o Dono: token colado, destinos e envio de compras (`POST /api/projeto/config` ignora `destinos` e `modo` de quem não é Dono). O gestor não recebe `tokenFim`. Quem mexeu fica em `GET /api/meta/historico`. A conexão é uma só por empresa. Depois de desconectar, `GET /api/projeto/config` devolve `contas: []` e `contasOcultas: true`: as contas somem de Projetos › Integrações, e o `sel` de cada projeto fica guardado para quando conectar de novo. Quem nunca conectou continua vendo as contas da Utmify. `test/gestor-meta.test.js`. **Link para multilogin** (Dolphin, AdsPower): `POST /api/meta/login/link` (`authMeta`) gera `/conectar-meta/<token>`, que abre sem login no TMX (`public/conectar-meta.html`), vale 30 minutos e uma conexão; só o hash fica em `linksLogin` dentro de `sl_integracoes_meta`, e a conexão sai em nome de quem gerou. Quem usa proxy no multilogin costuma não alcançar o Railway: com `META_LINK_BASE=https://paginas.paginasnoar.com`, o link sai pela Cloudflare (`ROTAS_LINK_META` em `cloudflare/worker.mjs`). Só ligar depois de pôr o domínio em Allowed Domains do app da Meta, senão o botão do Facebook falha nesse endereço. `test/meta-link.test.js`.

**Sócio por projeto (decisão do Thiago, 09/11/2026)**: `Sócio` com `sl_usuarios[].projetos` preenchido só recebe e só grava o que é desses projetos; sem nenhum marcado continua como acima. O projeto é a chave da tela Projetos (`CONCURSO`), que bate com o dashboard da Utmify, com `f.projeto` e com o nicho ou a oferta (`_escopoDe`).
- O corte é no servidor, dentro de `authUsuario` (`_limitadoPassa`): **rota nova nasce fechada** para essa pessoa. Para abrir, some em `_ROTAS_DO_LIMITADO` com a checagem do projeto; rota que aceita "sem projeto" ou id desconhecido devolve tudo, então a checagem vem antes.
- Chave nova do store também nasce fechada: entre em `_LIMITE_POR_ITEM` (tem dono) ou `_LIMITE_GERAIS` (sem projeto). `projetos` é campo protegido em `PUT /api/store/sl_usuarios`.
- Financeiro: só `GET /api/fin/resultado`, cortado no fim da rota, e a tela mostra só o DRE. Gestão: Programação, Riscos e Planejamento (`GESTAO_SOCIO_POR_PROJETO`).
- Fora para essa pessoa: agente do WhatsApp e relatórios, porque falam da empresa toda. `test/socio-projeto.test.js`.
- Aviso de venda no celular (14/12/2026; vale também para o Expert): só das vendas dos projetos dela (`_projetosDaVenda`: funil, senão o produto). Venda sem projeto ou de produto que está em dois projetos não avisa. `test/aviso-venda-projeto.test.js`.

### Auditoria IA (botão na Análise de tráfego, 08/11/2026)

Entrega o relatório de fechamento do dia no padrão da skill `trafego` (metas, decisões cópia por cópia, funil, contas, anúncio por anúncio em hoje/3/7 dias, histórico, BIDCAP, testes, duplicação, prioridades). É sempre de um projeto só.

- `_audJuntarDados` (server.js) soma tudo antes: Utmify um dia por chamada nos níveis `ad` e `campaign` (vários dias costumam dar erro), vendas TMX por anúncio (`_anunciosComTmx`, dia a dia), VSLs com tráfego do projeto (ligadas pelos anúncios no `utm_content`), metas. O Claude recebe tabelas prontas, decide pelas regras em `AUD_SISTEMA` e devolve `{manchete, markdown, acoes}`. Mudou a regra de decisão da skill, muda em `AUD_SISTEMA`.
- `POST /api/ia/auditoria` devolve um id; a tela pergunta `GET /api/ia/auditoria/:id` até `pronta`. Fica em `ia_auditorias` (SQLite do motor). A próxima rodada recebe as `acoes` da anterior pra cobrar.
- Metas por projeto em `sl_auditoria_metas` (`/api/ia/auditoria-metas`). Valores em R$ das regras escalam por CPA meta ÷ 350. Sem meta, a régua é o CPA de equilíbrio de 7 dias.
- Modelo `claude-opus-5-5`, chave `_getAIKey()`. `fallbacks: 'default'` deixa a API tentar outro modelo se um filtro recusar. `test/auditoria.test.js` usa Utmify e Anthropic falsas (`TMX_UTMIFY_URL`, `ANTHROPIC_BASE_URL`).

### Bloco de checkout do funil por produto e checkout (09/11/2026)

No bloco `checkout`, a configuração tem três passos: integração, produto e checkout (`fnCkCampos`). A lista vem de `vendidos` em `GET /api/produtos` (`_produtosVendidos`): só o que teve venda paga naquela plataforma.

- Cada venda guarda `ck_nome` e `ck_link` em `pedidos` (`checkoutNome`/`checkoutLink` em `_normalizarVenda`). Na Payt vêm de `link.title` e `link.url`; nas outras, do `plan_name`. Só vale daqui para a frente: venda antiga separa por checkout apenas quando o clique no link foi visto (`ckPath`). Assinatura paga da Payt chega com o título "Assinatura", então o nome sai de outro aviso do mesmo link.
- O bloco grava `produto`, `prodExato: true` (nome inteiro: "Apostilai Elite" não leva "Apostilai Elite 10") e `checkouts: [{nome, link}]` (vazio = todos). Abriram conta os cliques nos links do bloco (`linksDoBloco`).
- Bloco novo nasce com `exigeProduto`: sem produto não conta nada (`pedeProduto`). Bloco antigo sem produto continua contando tudo, com o aviso "Contando tudo", até alguém escolher: decisão do Thiago para não zerar funis em uso. `test/funil-checkout-produto.test.js`.

### Mexer nas campanhas pelo TMX (09/11/2026)

Decisão do Thiago: o TMX faz tudo como a Utmify, então a conexão fica com `ads_management` (nada de "só leitura"). Hoje: orçamento de campanha e conjunto, e pausar/ativar campanha, conjunto e anúncio, em Análise de tráfego › Por Campanha (lápis na coluna Orçamento e quadro "Conjuntos e anúncios" dentro de Análise ›). Duplicar ainda não existe.

- Rotas (Dono e Gestor de Tráfego, `authMeta`): `GET /api/meta/campanha/:id/estrutura` (lê da Meta na hora), `POST /api/meta/status` (`/api/meta/campanha/status` fica pra aba antiga) e `POST /api/meta/orcamento`.
- O orçamento vai em centavos na moeda da conta; só BRL e USD (`META_MOEDAS_ORCAMENTO`). A tela manda o valor que estava vendo em `de`: se mudou na Meta, volta 409.
- `camp_mudancas` anota em real, com `campo` `status_conjunto`, `status_anuncio` ou `orc_conjunto` para o que é de conjunto e anúncio (ficam fora do selo da tabela e das marcas do gráfico por hora). Cada ação vai para a auditoria (`meta_<nivel>_*`). `test/meta-controle.test.js` usa Meta falsa.

### Checkouts que mandam venda (09/11/2026)

Payt, Hubla, AppMax, Kiwify, Hotmart, Kirvano, Cakto, Perfect Pay e Cartpanda. Cada um tem URL própria (`/api/webhook/vendas/<token>/<plataforma>`) e uma função `_venda<Plataforma>` que traduz o aviso para o formato comum; para somar outro, entre em `_PLATAFORMAS_VENDA`, `_adaptarVenda`, `_plataformaDoPayload` e `PLATAFORMAS_VENDA` (tela). Cada aviso vira uma linha em `sl_vendas`, e o cru fica em `sl_vendas_raw` (`ultimosBrutos`) para conferir campo a campo. A Kirvano não devolve `sck` nos exemplos: o pixel põe o id da pessoa também no `src`. A Cartpanda não publica o corpo do aviso: `_vendaCartpanda` foi feita pelo formato do pedido e precisa ser conferida com a primeira venda real. `test/checkouts-novos.test.js`.

**Venda que o checkout não avisou** (28/12/2026): `sementes/vendas-a-mao.json`, lida por `_vendasAMao` 30 s depois de subir. Entra pelo caminho do webhook, com a hora do pagamento, uma vez só (pedido já pago é pulado). Nunca pôr nome, e-mail, telefone ou documento no arquivo. Na Payt o postback é por produto: produto novo não avisa sozinho. `test/vendas-a-mao.test.js`.

### Celular (08/11/2026)

Barra de baixo: Dashboard, Demandas, Análise, Projetos e Menu (decisão do Thiago). Quem não pode ver Análise ou Projetos fica com Chat e Criativos no lugar (`_barraDeBaixoPorCargo`). O botão "Tela branca" fica na parte fixa do menu, só no celular. A barra de cima continua escura na tela branca porque o relógio do iPhone instalado é branco. Os ajustes de tela ficam no bloco `CELULAR · alinhamento geral` do CSS, tudo em ≤768px.

### In-process cron jobs (all `setInterval` in `server.js`)

Everything runs inside the single Node process — no external scheduler. If you add a long-running task, respect this model:

- `_metaSincronizar` — every 15min light (today's spend only, `leve`), every hour full via `_metaRodar` (placements and change history).
- `_pitchRecalcular` — 1 min depois de ligar e a cada 15 min: refaz a marca de quem passou do pitch (últimos 3 dias; tudo só da página cujo
  minuto mudou, guardado em `cfg.pitch_paginas` no `pessoas.sqlite`). Vai pelo índice `(pg, dia)`, 100 visitas por vez, soltando o servidor
  entre um lote e outro: antes lia a tabela inteira com o disco frio e cada publicação parava o servidor uns 20 s (02/01/2027). Na primeira
  rodada depois de ligar, o log diz quanto levou e a maior parada. `test/pitch-recalculo.test.js`.
- `_lembretesRodar` — every 15min. Generates notifications for demandas (24h/6h/2h/30min/vencendo, atrasadas, rituais do dia, backlog 3d/7d). Dedup-keyed per day per rule per target. Also fires WhatsApp when `_notificarViaWhatsApp` is wired.
- `_gerarRelatorioSemanal` — hourly check, fires only on configured weekday+hour (default Fri 18h). Writes to `sl_relatorios_semanais`, notifies destinatários, sends WhatsApp summary.
- `_gerarRelatorioDiario` — hourly check, fires at configured hour (default 18h). Sends daily summary via WhatsApp + internal notif.
- `criarSnapshotBackup('auto')` — every 1h, local snapshot into `backups/`.
- `_aplicarRetencaoBackup` — Time Machine retention: hourly for 48h, daily for 90d, weekly for 52w, monthly forever. `pre-restore` and `manual` snapshots are always kept.
- `_tickBackupRemoto` — hourly check, pushes gzipped `db.json` to GitHub every ~24h if configured.
- `_limparAuditoriaAntiga` — 2x/day, drops audit entries older than 90 days.
- `_pruneSessoesExpiradas` — hourly, drops expired sessions.
- `_limparLixeiraAntiga` — every 6h, purges trash items older than 30 days.
- `regras-trafego.js` `rodar` — every 60s, runs the active Regras de tráfego that are due (each has its own 15/30/60 min and time window). See below.

### Testar o pixel da Meta (14/12/2026)

`POST /api/projeto/capi/testar` (só o Dono), em Integrações › Compras pra Meta: `tipo:'visita'` manda um PageView montado no servidor pros pixels marcados na tela, sem página, sem venda e antes de salvar; sem `tipo`, reenvia a última venda do projeto. Evento com código de teste **também entra no pixel e a Meta usa nos anúncios** (documentação dela): nunca inventar uma compra como teste, e tirar o código antes de ligar os anúncios. `test/capi-teste.test.js`.

### Quiz com fotos (14/12/2026)

Estilo escuro com foto em cada opção, pela referência que o Thiago mandou. O desenho é do `public/quiz-motor.js` (o mesmo arquivo na página `/q/` e na prévia do editor) e nada disso muda um quiz antigo: tudo é campo novo e opcional.

- Pergunta com opções: `layout:'fotos'`, com `ops[].img`, `foto` (`quadrada`|`pe`) e `semTexto` (o texto já está na foto). Sem foto, no ar a opção sai só com o texto.
- Tema: `avatar` (foto no topo), `progressoEstilo:'partes'` (um traço por tela) e `brilho`. Blocos `selo` e `comentarios` (`coms[]`); botão com `estilo:'link'`.
- O modelo "Começar pelo escuro com fotos" (`modeloFotos`) nasce sem foto e sem comentário de propósito: comentário é só de cliente de verdade, e sem nenhum preenchido o bloco não sai no ar.
- `enviarFoto` reduz sozinha (640 px na opção, 240 no topo, 120 no comentário) e sobe pela mesma `/api/quiz/imagem`. Cor de bloco novo: mexer no `CORES_BLOCO` do motor e no do `ScaleLab.html`. `test/quiz-fotos.test.js`.

### VSL no MCP (16/12/2026)

- `retencao_da_vsl` e a tela Análise de VSL usam a mesma conta da curva (`vsCurvaDe` no app, `_vslCurvaDe` no servidor, que a Auditoria IA também usa). A VTurb manda quantos saíram em cada ponto; com pouca gente isso quase não sobe e passava por "quem ainda assiste". As duas recebem o total de plays: primeiro ponto abaixo da metade dos plays = histograma. Trocar o período na tela descarta o que chega do período anterior (`vsGer`). `test/vsl-curva.test.js`.
- `vsl_por_anuncio`: a VSL separada por anúncio (ou campanha, conjunto, posicionamento, fonte), com os números da parte Origem do tráfego da tela (`_vtOrigemStats`, `_vtOrigemCurvas`): plays, play rate, retenção aos 1, 3 e 5 min, pitch, cliques, vendas e conversão do play. Uma VSL por chamada. `TMX_VTURB_URL` troca a VTurb nos testes. `test/mcp-vsl-anuncio.test.js`.
- `quem_esta_ao_vivo` e `caminho_do_anuncio` (29/12/2026, pedido do Thiago): quem está nas páginas agora por campanha (página, ponto do vídeo, anúncio; nunca quem é a pessoa) e o quadro Métricas da VSL de um anúncio (`_anuncioPixel` + `_anuncioVsls`, as contas da tela). Na chave só do tráfego, a VSL é do projeto pela regra de `_vslsPorProjeto` (sem projeto escolhido em VSLs rodando, não aparece) e as visitas são cortadas pela campanha (`_mcpCorteDoAnuncio`), porque o mesmo nome de anúncio pode existir em dois projetos. `test/mcp-ao-vivo.test.js`.

### Teste rápido no quiz (16/12/2026)

Pela página de referência que o Thiago mandou (teste rápido antes da aula). Tudo é campo novo e opcional no `public/quiz-motor.js`: quiz antigo não muda.

- Pergunta de várias com `revelar`: a pessoa marca, toca em "Revelar a resposta" e cada opção mostra o selo (`seloCerta`/`seloErrada`) e a frase (`txtAcertou`, `txtPassou`, `txtErrou`; vazio some), mais o `resumo` com `{acertos}` e `{certas}`. Depois de revelar a resposta trava e o botão vira Continuar; a resposta vai uma vez só, na revelação. `ops[].certa` marca as certas e `contador` mostra "N escolhidos".
- Bloco com `quando:'antes'` ou `'depois'` aparece só antes ou só depois de revelar (só em tela que tem pergunta com revelar).
- `layout:'cartoes'`: emoji grande em cima e texto embaixo, `colunas` 2 ou 3.
- Blocos `aviso` (quadro com ícone, `alerta` ou `info`) e `lista` (checks, até 10 itens; sem item não sai no ar). `**negrito**` vale em qualquer texto.
- Tema: `destaqueEstilo:'cor'` (o *destaque* vira letra colorida) e `avisoTodas` (rodapé em todas as telas).
- Modelo "Começar pelo teste rápido" (`modeloTeste`), com textos de exemplo e sem data falsa de prazo. `test/quiz-revelar.test.js`.
- Bloco `resultado` (Cartão de resultado, 16/12/2026, quiz da barriga da Eloísa): número grande, legenda, selo colorido e texto. `{marcadas}` e `{opcoes}` valem em qualquer texto: quanto a pessoa marcou na última pergunta de várias até aquela tela e quantas opções ela tinha ("5 de 8"). Entraram junto a fonte Plus Jakarta Sans e o fundo Vinho escuro (`#160C0D`); o brilho no fundo branco vira o rosado suave do HTML claro.

### Saída do quiz (17/12/2026)

Pedido do Thiago: "se ela demorar muito a responder, já vai para aula… ou se ela pedir para sair". Em Configurar ›
"Se ela parar ou tentar sair", o quiz guarda `saida: { tempo, voltar }` (tempo em segundos, 10 a 600; 0 desliga).
No ar (`modo:'vivo'`), o `quiz-motor.js` manda pro link do primeiro botão que abre link, com as UTMs, quando a pessoa
fica `tempo` segundos sem tocar nem rolar, ou quando aperta voltar. A trava do voltar (`pushState`) só nasce num toque que
conta como interação (`navigator.userActivation`), senão o Chrome pula a entrada; não segura quem fecha a aba ou o app.
Vai com `location.replace` e conta em Resultados como clique (`s:'tempo'|'voltar'` no evento). A página pública só
leva o campo porque `/q/:slug` inclui `saida` no `publico`. `test/quiz-saida.test.js`.

Junto, o bloco `comentarios` ganhou `estilo:'whats'` (Aparência › Mensagem de WhatsApp): balão verde com "nome · tempo",
o texto e `hora` com ✓✓, com a frase do `titulo` em cima e sem a contagem; no fundo claro vira o balão verde-claro
(`qz-claro`). Foi como o HTML do quiz 3 da Eloísa mostrava a mensagem da aluna.

### Pessoas únicas nos Resultados do quiz (17/12/2026)

Pedido do Thiago: "tem que mostrar quantos que são únicos". Uma pessoa é um visitante (cookie `tmx_id` do navegador);
o registro em `sl_quiz_resp` é por visitante por dia, então no mesmo dia ela já contava uma vez, mas em vários dias
contava de novo. `_quizStats` agora junta os registros do mesmo visitante (`emPessoas`, quando o período cabe nos
`QUIZ_RESP_DIAS` dias guardados): Abriram, as telas, Concluíram, Foram pra oferta, a escada, Compraram e a tabela
por criativo contam pessoas; `aberturas` soma `r.nv` (cada evento `ver` é a página abrindo; registro de antes disso
vale 1). Período mais velho volta pras contagens por dia ("contadas por dia"). A mesma pessoa em outro navegador
(app do Instagram × Chrome) ou aba anônima tem outro cookie e conta como outra. `test/quiz-pessoas.test.js`.

### Acesso que não é clique de ninguém (18/12/2026)

Pedido do Thiago: "vê certinho onde é que tá marcando errado". Em 17/12 o `/r/teste-eloisa` teve 609 acessos e a Meta contou
162 cliques; tirando o que não é gente, sobram 164. `_acessoFalso(req)` (server.js) separa três casos:

- `robo`: robô que se apresenta (`_RE_ROBO`). `meta`: a revisão de anúncio da Meta, que abre com navegador de celular comum,
  mas sai de endereço da própria Meta (`_REDES_META`). Os dois são ignorados no pixel, no quiz, no `/r/` e na visita do `/l/`.
- `pre`: o Instagram carregando a página sozinho, sem clique. O sinal é a marca ` NW/7` ou ` NV/7` no fim do navegador
  (`_RE_PRECARGA`). **É leitura nossa dos registros, a Meta não documenta:** só 4 de 47 desses mexeram na página.
- Na pré-carga, o `px.js` e o `quiz-motor.js` seguram os avisos em `filaPre` e soltam tudo, na ordem, no primeiro toque
  (rolagem não vale, porque a página rola sozinha). O relógio da saída do quiz também só arma depois do toque. Por isso o
  servidor não recusa aviso de `pre`: se chegou, a pessoa tocou. A mesma expressão está nos três lugares: mudou uma, mude as três.
- O `/r/` leva todo mundo pro destino do mesmo jeito; só não conta o clique. `test/acesso-falso.test.js`.
- **Quiz de 16 e 17/12 recontado** (18/12, pedido do Thiago): `_qzRecontar` roda uma vez (marca `.quiz-recontagem-17-12`) e acha cada
  registro pela hora do primeiro e do último aviso, com a lista tirada dos registros HTTP do Railway (`sementes/quiz-recontagem-17-12.json`,
  só hora e "gente ou não", sem IP nem navegador). Nada é apagado: quem nunca foi gente ganha `r.fora` e sai das contas. Link `/r/`,
  visitas das campanhas e Landing dos funis de antes de 18/12 não foram recontados.
- **Foram pra oferta** (18/12): `r.sa` (`tempo` ou `voltar`) marca quem a saída automática levou; a tela mostra botão × saída. A perda da
  última tela usa `vieram` (quem passou por ela e foi pra oferta), senão passava de 100%. O maior abandono inclui a primeira tela e
  ignora perda de 1 ou 2 pessoas, na tela e no MCP. `test/quiz-recontagem.test.js`.
- **A VSL nos Resultados do quiz** (18/12, ele mandou a VTurb ao lado: 25 pessoas com +1 min lá e 9 aqui, 4 cliques lá e 0 aqui):
  o tempo assistido sai de `paginas.video` no `pessoas.sqlite` (`_quizVslDoPixel`), o ponto do vídeo que o pixel manda a cada minuto
  tocando. **Não usar `atencao` da jornada pra isso:** ela só vem no aviso de saída, e o navegador de dentro do Instagram quase
  nunca manda. "Abriu o checkout" é o evento `checkout`, o clique no botão de compra na página da VSL. Só vale o que veio depois
  de a pessoa abrir o quiz. A aba Jornada do Funil (`tempo-1m`, `tempo-5m`) ainda usa `atencao`. `test/quiz-vsl.test.js`.

### Travas do Claude na Meta (25/12/2026)

Pedido do Thiago. Só para quem mexe pelo MCP **da TMX**: a tela e as Regras de tráfego não têm limite, e o MCP das empresas segue com "até o dobro ou a metade" (`SOU_TMX`, `MCP_TEXTOS_EMPRESA`). `test/mcp-travas-ia.test.js`.

- **Chave só do tráfego** (`escopo:'trafego'`): também pode ligar, desde 25/12/2026 (o Thiago liberou para o gestor; antes era sempre só leitura). O projeto é sempre um dos dela, `estrutura_da_campanha` recusa campanha de fora sem dizer o nome, e o limite do dia é da campanha, somando todos os tokens. Nas empresas continua só lendo.
- **Um projeto por token completo:** ligar a permissão exige `projeto` (`metaProjeto` no token). A chave só do tráfego pode mexer em mais de um (`metaProjetos`, 29/12/2026), cada um marcado na mão; no projeto que ela só vê, a mudança é recusada. Antes de cada mudança, `_mcpAlvoDoProjeto` lê na Meta a campanha de verdade do item e confere pela conta e pela regra de Projetos › Integrações; o id de campanha que o Claude manda não vale como prova. Token com `podeMeta` e sem `metaProjeto` só lê.
- **Orçamento:** sobe no máximo 25% por dia (dia de Brasília) sobre o valor do começo do dia, somando tudo que já subiu por qualquer caminho; baixar não devolve. Desce até a metade por vez. No ABO, o limite é de cada conjunto. `_metaConferirAltaDoDia` junta o histórico da Meta (`/activities`) com a auditoria daqui. Não conseguiu conferir, não sobe.
- **Lance** (`mudar_lance`): limite de lance ou meta de custo, até R$ 10 por vez (em dólar, o equivalente) e 24 horas entre mudanças. O valor mora no conjunto; na campanha, muda todos se estiverem iguais.
- **Nunca conferir limite pelo `camp_mudancas`:** ele é em real e anota a variação do dólar como mudança de orçamento. As contas do Thiago são em dólar.
- Valor antigo no histórico da Meta vem em `{ type:'payment_amount', currency, old_value }`: ler com `_metaMudCru`.

### Regras de tráfego (10/11/2026)

`regras-trafego.js` (servidor) + Análise de tráfego › aba ⚡ Regras, Projetos › Regras (só as do projeto; as regras antigas da Utmify ficam recolhidas embaixo) e o botão ⚡ na tabela Por Campanha. Só Dono e Gestor de Tráfego (`authMeta`). "Nestes itens, se estas condições baterem, faça isto, neste horário": pausar, ativar, mudar orçamento (% com teto/piso, só BRL e diário) ou só avisar.
- Guarda em `sl_regras_trafego` (`KEYS_SERVIDOR`): `{ lista, auto }`. A **execução automática nasce desligada** e só o Dono liga (`POST /api/regras-trafego/auto`); desligada, a regra só registra "seria" no histórico (`regras_log`). "Só avisar" funciona sempre.
- Números: Meta por campanha (`meta_camp_dia`) e por anúncio (`meta_ad_dia`, puxado junto no `_metaSincronizar`; conjunto = soma dos anúncios). `meta_puxado` diz quais dias vieram: sem a linha, é "sem dado", nunca zero. TMX: pedidos e sessões ligados pelo id no utm (ou pelo nome do anúncio).
- Mexe na Meta pelo mesmo `_metaMudarStatus`/`_metaMudarOrcamento` da tela, com "Regra · nome" em Quem mexeu. Campanha fixada no topo fica de fora (padrão). `test/regras-trafego.test.js`.
- `toastFn` do app mostra o balão `#tmx-toast` (antes só ia pro console).

### WhatsApp + IA agent

Configured via `sl_whatsapp_config` in `db.store`: `zapi_instance`, `zapi_token`, `zapi_client_token`, `ai_provider` (`claude` | `openai`), `ai_key`, `ativo`.

Inbound: `POST /api/whatsapp/webhook` (Z-API pushes here). Looks up user by `whatsapp` field on `sl_usuarios`, then either runs Claude (tool use) or OpenAI (plain completion) or falls back to simple keyword matching (`tarefas`, `relatorio`).

The Claude agent has 4 tools defined in `_agentTools()`: `listar_tarefas`, `criar_demanda`, `resumo_roi`, `itens_em_risco`. Model is currently pinned to `claude-sonnet-4-20250514` in `_chamarClaude`. If updating model IDs, update that string. See [Anthropic messages API](https://docs.anthropic.com/en/api/messages) — the handler already implements multi-round tool_use.

Outbound: `sendWhatsAppMessage(phone, msg)` + `_notificarViaWhatsApp(destId, titulo, texto)`. Fire-and-forget; errors are logged, never thrown back into the request that triggered them.

### Backups

Two independent layers, both triggered automatically:

1. **Local** — `backups/*.json`, Time Machine retention (see above). Filename stamp format: `db-YYYYMMDD-HHMMSS-<motivo>.json`. Diretoria can list/download/restore via `/api/backup/*`.
2. **Remote GitHub** — daily push of gzipped db to configured repo under `backups/YYYY/MM/db-<stamp>.json.gz`. Uses GitHub contents API; reuses SHA when updating same-day file.

Restore is destructive but always snapshots `pre-restore` first. Require body `confirmar: "SIM_SUBSTITUIR_BANCO"`.

## Conventions to respect

- **Portuguese everywhere.** Route paths, log messages, UI strings, audit `action` keys, dedup keys, commit messages — all pt-BR. Match existing style; don't anglicize.
- **Never touch `db.json` directly from code.** Always go through `readDB()` / `writeDB(db)`. These read the *whole* file, mutate in memory, then write the whole file. There's no partial update. Hold writes to one batch per handler when possible to avoid races.
- **Só vai ler? Use `lerDB()`** (31/12/2026, "aqui tá demorando muito"). `readDB()` lê e interpreta o arquivo inteiro a cada chamada, e o
  servidor é um processo só: abrir Projetos › Resultado no celular fazia umas 150 leituras, travava tudo por até 28 s ("Load failed") e o
  pixel e o `/r/` dos anúncios esperavam junto. `lerDB()` devolve a mesma cópia pra todo mundo e só refaz quando o arquivo muda (gravou, já
  vale no pedido seguinte, inclusive perda de acesso). **Nunca mudar o que vem dela** nem passar pra `writeDB` (que recusa): rota que grava
  usa `readDB()`. `authUsuario`, `authDiretoria`, `/api/store`, `/api/updates`, `/r/`, `/l/`, as telas de Projetos e da Análise e o MCP já
  usam. `TMX_CONFERIR_LEITURA=1` acusa no log quem mexeu na cópia. No app, `fnPedir` junta pedidos iguais no caminho, e a lista de Testes
  A/B e "Qual página vende" só buscam com a aba aberta. `test/leitura-compartilhada.test.js`.
- **Never delete via `/api/store/:key` PUT.** Use the lixeira flow. See "Sync protocol" above.
- **Audit sensitive actions** via `audit(db, action, target, meta, userInfo)` — `authDiretoria` routes, deletes, restores, logins, token ops all do this. Follow the pattern when adding new admin actions. Retention is 90 days; hard cap 10k entries.
- **Rate limits are already wired** globally (`/api/` 200/min, `/api/v1/` 60/min, `/api/auth/login` 5 per 10min per IP). Don't bypass — if a legitimate use case needs more, adjust the limiter, don't work around it.
- **No native `alert()`/`confirm()`/`prompt()` in the SPA.** They show up stuck at the top with "app.centraltmx.com diz". Use `await tmxConfirmar(msg)` / `await tmxPerguntar(msg, padrao)` (the function must be `async`) and `tmxAviso(msg)`; `window.alert` is routed to `tmxAviso` but doesn't block, so if something must wait for the OK (e.g. warn then log out), use `tmxAviso(msg).then(...)`. The first paragraph of the message becomes the title. Pop-ups open in the middle of the screen: an overlay that scrolls keeps `align-items:flex-start` and gives the card `margin:auto` (07/11/2026).
- **`cur` global** in the SPA tracks current page. `goTo(id)` handles navigation + calls the right `render<Name>()`. When adding a new page, wire it into `goTo` and add a render function; also hook the real-time path in `syncFromServer` if the page should live-update.

## Nomenclatura & identidade

Muitos nomes aparecem na conversa com o usuário — todos apontam para **este mesmo projeto**:

- **Axcend** — nome da marca/produto atual (o que aparece na UI)
- **ScaleLab** — nome antigo. Ainda presente em `public/ScaleLab.html` e em todas as chaves `sl_*` do storage. **Não renomear** — quebraria dados em produção. Migração é apenas visual.
- **Centralaxcend** — nome que aparece em conversas antigas. **Não é um domínio que responde.**

**Domínios que o serviço realmente atende** (confira com `railway domain` antes de usar em
integração, link de anúncio ou conector MCP — este documento já esteve errado nesse ponto e
custou uma tentativa de conexão falhada):

```
app.centraltmx.com
ir.kalebeaprovado.online
scalelab-web-production.up.railway.app
```
- **scalelab** / **scalelab-app** / **scalelab-web** — nome do repositório GitHub e do service Railway. Mesmo código.

Resumo: se o usuário mencionar qualquer um desses nomes, ele está falando deste repositório. Não é preciso clonar outro projeto nem procurar em outro lugar.

Paleta de cores (identidade visual definida — não alterar sem permissão):
- Roxo `#3E1493` · Azul `#1B9CFA` · Rosa `#C52C58` · Laranja `#FF5926` · Azul profundo `#2509E4`

## Deployment ops

Railway **não está conectado ao GitHub** para auto-deploy. `git push` NÃO dispara build. Deploys acontecem via CLI:

```bash
railway up --detach        # sobe a pasta atual como nova versão
railway status             # confirma projeto/env/service linkados (joyful-celebration / production / scalelab-web)
railway logs               # logs em tempo real
```

**Subindo de um worktree (`.claude/worktrees/...`): passe o caminho.** O `railway up` procura o projeto ligado
subindo as pastas e envia a pasta principal (`~/Projetos/scalelab`), não o worktree. Em 07/11/2026 isso pôs no ar
uma versão 25 commits atrás (sem a correção da lixeira, os cargos e o resto) achando que era a nova. No worktree:

```bash
railway up "$PWD" --path-as-root --detach
```

Depois de subir, confira no ar que o arquivo novo chegou (ex.: o `/ScaleLab.html` tem o código que você mudou);
"SUCCESS" no `railway deployment list` só diz que a versão subiu, não qual pasta foi.

O `.railwayignore` define o que sobe. O `public/ScaleLab.html` é o arquivo servido — edite-o, não duplicatas em outros lugares.

## Workflow multi-máquina

O usuário opera este projeto em 2 Macs (Mac mini + MacBook M4). Ambos têm o repo clonado em `~/Desktop/scalelab`. Regra obrigatória:

**Antes de começar a editar em qualquer sessão, rode `git pull`.** Se não fizer, o `git push` no final vai falhar com "fetch first" ou dar conflito de merge. Se você receber esse erro, é sinal de que a outra máquina commitou algo novo — faça `git pull --rebase` e repita o push.

Se houver conflito de merge em arquivos textuais (ex: `CLAUDE.md`), resolva preservando o que for mais informativo/recente. Não reverta trabalho da outra máquina sem confirmar com o usuário.

## Perguntar ao usuário antes de

- Deletar/restaurar dados em produção
- Mudar regras de cron (lembretes, relatórios, backup) — risco de spam/perda
- Alterar autenticação/permissões
- Renomear chaves do storage (`sl_*`, `roi_ofertas`, etc.)
- Mexer na paleta de cores ou no logo
- Fazer qualquer coisa que afete usuários que não sejam o Thiago

