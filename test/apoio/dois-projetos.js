// Dois projetos de mentira, com campanha, venda, reembolso, funil e VSL, para os testes de quem só pode ver um deles.
// Os nomes são marcas: se "OUTRO" ou um dado do cliente aparece numa resposta, vazou.
const http = require('http');
const path = require('path');

const DIA = 86400000;
const diaBR = ms => new Date(ms - 3 * 3600000).toISOString().slice(0, 10);
const item = (id, resto) => Object.assign({ id, _updatedAt: Date.now() }, resto);
const DELA = { projeto: 'DEBORA', funil: 'fDela', conta: '111', camp: '1000000000111', campNome: 'CAMPANHA-DELA', vsl: 'aaaaaaaaaaaaaaaaaaaaaaa1', produto: 'Método Ampulheta' };
const OUTRO = { projeto: 'OUTROPROJETO', funil: 'fOutro', conta: '222', camp: '1000000000222', campNome: 'CAMPANHA-OUTRO', vsl: 'bbbbbbbbbbbbbbbbbbbbbbb2', produto: 'Produto Outro' };
const CLIENTE = { nome: 'Fulana Segredo', email: 'segredo@cliente.test', telefone: '11987654321' };

const bloco = (id, tipo, nome, x, resto) => Object.assign({ id, nome, tipo, x, y: 160 }, resto);
function funil(p, site) {
  return item(p.funil, { nome: 'Funil ' + p.projeto, projeto: p.projeto, fontes: [{ id: 'f1', nome: 'Tráfego pago', tipo: 'fonte', x: 30, y: 180, utmCampanha: p.campNome }],
    etapas: [bloco('vsl', 'vsl', 'Página da VSL', 260, { url: 'https://' + site + '/vsl' }), bloco('ck', 'checkout', 'Checkout', 470, { integracao: 'Payt', produto: p.produto, prodExato: true, exigeProduto: true }),
      bloco('ob', 'obrigado', 'Obrigado', 690, {})], ligacoes: [['f1', 'vsl'], ['vsl', 'ck'], ['ck', 'ob']] });
}
function dbInicial() {
  const store = {
    sl_nichos: [item('n1', { nome: 'SAUDE', obs: 'anotação da equipe' }), item('n2', { nome: 'NICHO OUTRO' })],
    sl_ofertas_v2: [item('o1', { nome: 'PROJETO DEBORA', nichoId: 'n1', projetoFunil: DELA.projeto, observacoes: 'anotação da equipe' }), item('o2', { nome: 'PROJETO OUTRO', nichoId: 'n2', projetoFunil: OUTRO.projeto })],
    sl_funis: [funil(DELA, 'debora.test'), funil(OUTRO, 'outro.test')],
    sl_redirecionadores: [item('t1', { slug: 'teste-dela', projeto: DELA.projeto }), item('t2', { slug: 'teste-outro', projeto: OUTRO.projeto })],
    sl_quizzes: [item('q1', { nome: 'Quiz', projeto: DELA.projeto })],
    sl_produtos: { lista: [{ id: 'p1', nome: DELA.produto, projeto: DELA.projeto }, { id: 'p2', nome: OUTRO.produto, projeto: OUTRO.projeto }] },
    sl_projetos_meta: { [DELA.projeto]: { contas: [DELA.conta] }, [OUTRO.projeto]: { contas: [OUTRO.conta] } },
    tasks: [item(1, { titulo: 'tarefa da equipe', ofertaId: 'o1' })],
    criativos: [item(11, { nome: 'criativo', ofertaId: 'o1' })],
    cfg: { projeto: 'SCALROI', cotacaoUSD: 5.1, whatsapp: '11900000000' },
    sl_vsl_projetos: { [OUTRO.vsl]: OUTRO.projeto },
    sl_custos: { impostos: 3 },
    // a Meta está conectada (o gasto sai dela), mas ninguém responde no endereço dela (META_API_BASE_TESTE): vale o que já foi puxado
    sl_integracoes_meta: { accessToken: 'token-da-meta-de-teste', tipo: 'sistema', quem: 'Pessoa Exemplo', permissoes: ['ads_read', 'ads_management'], conectadoEm: new Date().toISOString(),
      contas: [DELA, OUTRO].map(p => ({ id: p.conta, nome: 'Conta ' + p.projeto, moeda: 'BRL', status: 1 })) },
    // a Utmify existe mas não responde (TMX_UTMIFY_URL): daqui só sai a lista de projetos
    sl_integracoes_utmify_mcp: { token: 'token-de-teste', dashboards: [{ id: 'd1', nome: DELA.projeto, ativo: true }, { id: 'd2', nome: OUTRO.projeto, ativo: true }] }
  };
  const agora = Math.floor(Date.now() / 1000);
  return { store, timestamps: Object.fromEntries(Object.keys(store).map(k => [k, agora])), api_tokens: [], api_logs: [], sessions: [] };
}
// gasto da Meta e vendas direto no banco do servidor, hoje e nos dois dias antes
function semearBanco(dir) {
  const { DatabaseSync } = require('node:sqlite');
  const b = new DatabaseSync(path.join(dir, 'pessoas.sqlite')), agora = Date.now();
  b.exec('PRAGMA busy_timeout=5000');
  const camp = b.prepare('INSERT INTO meta_camp_dia(dia, conta, id, nome, status, gasto, imp, cliques, link_cliques, lpv, ic, compras, em) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)');
  const hora = b.prepare('INSERT INTO meta_camp_hora(dia, hora, id, conta, gasto, imp, cliques) VALUES(?,?,?,?,?,?,?)');
  const ped = b.prepare('INSERT INTO pedidos(id, pedido, status, pago, estorno, valor, liquido, produto, metodo, em, dia, fonte, camp, cont, cred_fonte, cred_camp, cred_cont, cred_canal, plataforma) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)');
  const conta = b.prepare('INSERT OR REPLACE INTO meta_contas_nome(conta, nome, em) VALUES(?,?,?)');
  [[DELA, 'AD01.1 | dela', 100, 297], [OUTRO, 'AD77.1 | OUTRO', 900, 997]].forEach(([p, ad, gasto, valor]) => {
    conta.run(p.conta, 'Conta ' + p.projeto, agora);
    for (let i = 0; i < 3; i++) {
      const dia = diaBR(agora - i * DIA), em = Math.min(agora - 60000, Date.parse(dia + 'T12:00:00-03:00'));
      camp.run(dia, p.conta, p.camp, p.campNome, 'ACTIVE', gasto, 4000, 90, 80, 60, 9, 2, agora);
      [9, 10, 11].forEach(h => hora.run(dia, h, p.camp, p.conta, gasto / 3, 1300, 27));
      for (let n = 1; n <= 2; n++) {
        const id = p.projeto + i + n;
        ped.run(id + '|paid', id, 'paid', 1, 0, valor, valor * 0.9, p.produto, 'pix', em - n * 1000, dia, 'FB', p.campNome + '|' + p.camp, ad, 'FB', p.campNome + '|' + p.camp, ad, 'pago', 'payt');
      }
    }
    const id = p.projeto + '01';
    ped.run(id + '|refunded', id, 'refunded', 0, 1, valor, 0, p.produto, 'pix', agora - 30000, diaBR(agora), 'FB', p.campNome, ad, 'FB', p.campNome, ad, 'pago', 'payt');
  });
  b.close();
}
// uma venda que entra pelo checkout, com o contato do cliente
const avisoPayt = (id, p, status) => ({ id, status: status || 'paid', product: { name: p.produto, code: 'P1' }, customer: { name: CLIENTE.nome, email: CLIENTE.email, phone: CLIENTE.telefone },
  transaction: { total_price: 29700, payment_method: 'pix', payment_status: status || 'paid' } });

const CURVA = [[0, 4], [30, 6], [70, 8], [200, 9], [600, 5], [1500, 8]];
function vturbFalsa() {
  const pedidos = [];
  const srv = http.createServer((req, res) => {
    let corpo = ''; req.on('data', b => { corpo += b; });
    req.on('end', () => {
      const c = corpo ? JSON.parse(corpo) : {}; pedidos.push({ caminho: req.url, corpo: c });
      const ok = o => { res.setHeader('Content-Type', 'application/json'); res.end(JSON.stringify(o)); };
      if (req.url === '/players/list') return ok([{ id: DELA.vsl, name: 'VSL debora ampulheta.mp4', duration: 1760, pitch_time: 1410, created_at: '2026-12-15T10:00:00Z' },
        { id: OUTRO.vsl, name: 'VSL do OUTRO.mp4', duration: 1760, pitch_time: 1410, created_at: '2026-12-14T10:00:00Z' }]);
      const st = { total_viewed: 60, total_viewed_device_uniq: 55, total_started: 42, total_started_device_uniq: 40, engagement_rate: 20, total_over_pitch: 8, total_clicked_device_uniq: 5, total_conversions: 2, total_amount_brl: 59400 };
      if (req.url === '/sessions/stats') return ok(st);
      if (req.url === '/times/user_engagement') return ok({ grouped_timed: CURVA.map(([timed, n]) => ({ timed, total_users: n })), average_watched_time: 300, engagement_rate: 20 });
      if (req.url === '/traffic_origin/stats') return ok([Object.assign({ grouped_field: c.player_id === DELA.vsl ? 'AD01.1' : 'AD77.1 OUTRO' }, st)]);
      if (req.url === '/times/user_engagement_by_traffic_origin') return ok((c.values || []).map(v => ({ group_key: v, group_values: CURVA.map(([timed, n]) => ({ timed, totalUsers: n })) })));
      ok({ data: [] });
    });
  });
  return new Promise(r => srv.listen(0, '127.0.0.1', () => r({ srv, pedidos, url: 'http://127.0.0.1:' + srv.address().port })));
}
module.exports = { DELA, OUTRO, CLIENTE, diaBR, item, dbInicial, semearBanco, avisoPayt, vturbFalsa };
