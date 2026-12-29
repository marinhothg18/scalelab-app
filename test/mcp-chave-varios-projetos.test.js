// Vários projetos na mesma chave "Só tráfego" (29/12/2026, pedido do Thiago): a chave do gestor vê os projetos marcados e
// mexe na Meta só nos marcados pra mexer. Três projetos na mesma conta, com anúncio de MESMO nome nos três: a chave abre
// CONCURSO e RENDA, e nada da ELOISA pode aparecer em nenhuma resposta. Quem comprou e quem visita também não.
const { test, before, after } = require('node:test');
const assert = require('node:assert');
const { spawn } = require('child_process');
const http = require('http');
const fs = require('fs');
const os = require('os');
const path = require('path');

const RAIZ = path.join(__dirname, '..');
const TOKEN_META = 'EAAtokenDaChaveAoVivoDeTeste1234567890abcdefghijklmnopqrstuvwxyz';
const espera = ms => new Promise(r => setTimeout(r, ms));
const hoje = () => new Date(Date.now() - 3 * 3600000).toISOString().slice(0, 10);
let falso, srv, dir, base, log = '', dono, tudo, chave, idChave;
const mudancas = [];
const ate = async (cond, ms, oQue) => { const fim = Date.now() + ms; for (;;) { try { if (await cond()) return; } catch (e) {} if (Date.now() > fim) throw new Error('demorou demais: ' + oQue + '\n' + log.slice(-2000)); await espera(150); } };

const CONC = '1000000000100', RENDA = '1000000000200', ELO = '1000000000300', VK = 'aaaaaaaaaaaaaaaaaaaaaaa1', VR = 'aaaaaaaaaaaaaaaaaaaaaaa2', VS = 'aaaaaaaaaaaaaaaaaaaaaaa3';
const itens = {
  [CONC]: { id: CONC, name: 'CBO 1 | CONCURSO', status: 'ACTIVE', effective_status: 'ACTIVE', daily_budget: '50000', account_id: '111' },
  [RENDA]: { id: RENDA, name: 'ABO 2 | RENDA', status: 'ACTIVE', effective_status: 'ACTIVE', daily_budget: '3000', account_id: '111' },
  [ELO]: { id: ELO, name: 'CBO 3 | ELOISA', status: 'ACTIVE', effective_status: 'ACTIVE', daily_budget: '9000', account_id: '111' },
  '301': { id: '301', name: 'Aberto E', campaign_id: ELO, status: 'ACTIVE', effective_status: 'ACTIVE', account_id: '111' },
  '120000000301': { id: '120000000301', name: 'AD10.HK1', campaign_id: ELO, adset_id: '301', status: 'ACTIVE', effective_status: 'ACTIVE', account_id: '111' },
  '101': { id: '101', name: 'Aberto', campaign_id: CONC, status: 'ACTIVE', effective_status: 'ACTIVE', account_id: '111' },
  '201': { id: '201', name: 'Aberto R', campaign_id: RENDA, status: 'ACTIVE', effective_status: 'ACTIVE', account_id: '111' },
  '120000000101': { id: '120000000101', name: 'AD10.HK1', campaign_id: CONC, adset_id: '101', status: 'ACTIVE', effective_status: 'ACTIVE', account_id: '111' },
  '120000000102': { id: '120000000102', name: 'AD10.HK2', campaign_id: CONC, adset_id: '101', status: 'ACTIVE', effective_status: 'ACTIVE', account_id: '111' },
  '120000000201': { id: '120000000201', name: 'AD10.HK1', campaign_id: RENDA, adset_id: '201', status: 'ACTIVE', effective_status: 'ACTIVE', account_id: '111' },
  '120000000202': { id: '120000000202', name: 'AD77.HK1', campaign_id: RENDA, adset_id: '201', status: 'ACTIVE', effective_status: 'ACTIVE', account_id: '111' }
};
const linha = (nome, vis, play, pitch, cl) => ({ grouped_field: nome, total_viewed: vis, total_viewed_device_uniq: vis, total_started: play, total_started_device_uniq: play, engagement_rate: 20,
  total_over_pitch: pitch, total_clicked_device_uniq: cl, total_conversions: 0, total_amount_brl: 0 });
const ORIGEM = { [VK]: [linha('AD10.HK1|120000000101', 50, 40, 10, 3), linha('AD10.HK2', 9, 5, 0, 0)], [VR]: [linha('AD10.HK1|120000000201', 700, 600, 300, 90), linha('AD77.HK1', 8, 7, 1, 0)], [VS]: [linha('AD10.HK1', 800, 750, 400, 80)] };
function falsa(req, res) {
  let corpo = '';
  req.on('data', b => { corpo += b; });
  req.on('end', () => {
    const u = new URL(req.url, 'http://x'), p = u.pathname.replace(/^\/v[\d.]+\//, ''), q = u.searchParams;
    const ok = o => { res.setHeader('Content-Type', 'application/json'); res.end(JSON.stringify(o)); };
    // VTurb
    if (p === '/players/list') return ok([[VK, 'VSL KALEBE FOCO.mp4'], [VR, 'VSL RENDA EM CASA.mp4'], [VS, 'VSL DA ELOISA.mp4']].map(([id, name]) => ({ id, name, duration: 1800, pitch_time: 1200, created_at: '2026-12-01T10:00:00Z' })));
    if (p === '/sessions/stats') return ok({ total_started_device_uniq: 100, play_rate: 60, engagement_rate: 25, over_pitch_rate: 15 });
    if (p === '/traffic_origin/stats') { const c = JSON.parse(corpo || '{}'); return ok(c.query_key === 'utm_content' ? ORIGEM[c.player_id] || [] : []); }
    if (p === '/times/user_engagement_by_traffic_origin') return ok([]);
    // Meta
    if (req.method === 'POST') { mudancas.push(p); return ok({ success: true }); }
    if (p === 'me/permissions') return ok({ data: ['ads_read', 'ads_management'].map(permission => ({ permission, status: 'granted' })) });
    if (p === 'me/adaccounts') return ok({ data: [{ id: 'act_111', account_id: '111', name: 'ca 2', account_status: 1, currency: 'BRL', timezone_name: 'America/Sao_Paulo' }] });
    if (p === 'me') return ok({ id: '77', name: 'Pessoa Exemplo' });
    const l = f => Object.values(itens).filter(f);
    if (p === 'act_111/campaigns') return ok({ data: l(o => !o.campaign_id) });
    if (p === 'act_111/adsets') return ok({ data: l(o => o.campaign_id && !o.adset_id) });
    if (p === 'act_111/ads') return ok({ data: l(o => o.adset_id).map(a => Object.assign({ created_time: '2026-10-01T10:00:00-0300' }, a)) });
    if (p === 'act_111/insights' && q.get('level') === 'ad') return ok({ data: l(o => o.adset_id).map(o => ({ ad_id: o.id, ad_name: o.name, adset_id: o.adset_id, campaign_id: o.campaign_id, date_start: hoje(), spend: '10.00', impressions: '1000', inline_link_clicks: '20' })) });
    if (p === 'act_111/insights' && q.get('time_increment') && !q.get('breakdowns')) return ok({ data: [CONC, RENDA, ELO].map(id => ({ campaign_id: id, campaign_name: itens[id].name, date_start: hoje(), spend: '20.00', impressions: '2000', inline_link_clicks: '40' })) });
    if (itens[p]) return ok(itens[p]);
    ok({ data: [] });
  });
}
async function chamar(metodo, c, { token, corpo } = {}) {
  const headers = {}; if (token) headers.Authorization = 'Bearer ' + token; if (corpo !== undefined) headers['Content-Type'] = 'application/json';
  const r = await fetch(base + c, { method: metodo, headers, body: corpo !== undefined ? JSON.stringify(corpo) : undefined });
  let dados = null; try { dados = await r.json(); } catch (e) {}
  return { status: r.status, dados };
}
async function usar(k, name, args) {
  const d = (await chamar('POST', '/mcp?token=' + encodeURIComponent(k), { corpo: { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args || {} } } })).dados;
  return d.error ? 'ERRO: ' + d.error.message : (d.result.content || []).map(c => c.text).join('\n');
}
const PG = 'https://kalebe.test/vsl', PR = 'https://renda.test/vsl';
const ev = (id, tipo, extra) => chamar('POST', '/api/funil/evento', { corpo: Object.assign({ id: 'pessoa' + id, sid: 'sess' + id, funil: 'f1', etapa: 'e1', tipo, pg: PG }, extra) });
const anuncio = (camp, cont) => ({ aqui: { utm_source: 'FB', utm_campaign: camp, utm_content: cont } });

before(async () => {
  falso = await new Promise(r => { const s = http.createServer(falsa).listen(0, '127.0.0.1', () => r(s)); });
  dir = fs.mkdtempSync(path.join(process.env.TMPDIR || os.tmpdir(), 'tmx-mcp-varios-'));
  const funil = (id, nome, projeto, url) => ({ id, nome, projeto, fontes: [], ligacoes: [], etapas: [{ id: id === 'f1' ? 'e1' : 'e2', nome: 'VSL', tipo: 'vsl', url, pitch: 1200 }], _updatedAt: Date.now() });
  fs.writeFileSync(path.join(dir, 'db.json'), JSON.stringify({ store: { sl_projetos_meta: { CONCURSO: { contas: ['111'], regra: 'CONCURSO' }, RENDA: { contas: ['111'], regra: 'RENDA' }, ELOISA: { contas: ['111'], regra: 'ELOISA' } },
    sl_produtos: { lista: [{ id: 'p1', nome: 'Curso C', projeto: 'CONCURSO' }, { id: 'p2', nome: 'Curso R', projeto: 'RENDA' }, { id: 'p3', nome: 'Curso E', projeto: 'ELOISA' }] },
    sl_vsl_projetos: { [VK]: 'CONCURSO', [VR]: 'RENDA', [VS]: 'ELOISA' }, sl_vsl_ativas: [VK],
    sl_funis: [funil('f1', 'KALEBE', 'CONCURSO', PG), funil('f2', 'MILHAO', 'RENDA', PR)] }, timestamps: {}, api_tokens: [], api_logs: [], sessions: [] }));
  const porta = 47000 + Math.floor(Math.random() * 1500), alvo = 'http://127.0.0.1:' + falso.address().port;
  base = 'http://127.0.0.1:' + porta;
  srv = spawn(process.execPath, [path.join(RAIZ, 'server.js')], { cwd: RAIZ, env: { PATH: process.env.PATH, HOME: process.env.HOME, PORT: String(porta), TMX_DATA_DIR: dir, SPY_BUSCADOR: 'desligado',
    META_API_BASE_TESTE: alvo + '/v25.0', VTURB_API_TOKEN: 'token-da-vturb-de-teste', TMX_VTURB_URL: alvo }, stdio: ['ignore', 'pipe', 'pipe'] });
  srv.stdout.on('data', b => { log += b; }); srv.stderr.on('data', b => { log += b; });
  await ate(async () => (await fetch(base + '/api/ping')).ok, 20000, 'servidor subir');
  await ate(() => /sessões derrubadas/.test(log), 40000, 'a rotina das sessões rodar');
  dono = (await chamar('POST', '/api/auth/login', { corpo: { email: 'thiago@axcend.com', senha: 'axcend2026' } })).dados.token;
  assert.strictEqual((await chamar('POST', '/api/meta/conexao', { token: dono, corpo: { token: TOKEN_META } })).status, 200);
  await ate(async () => (await chamar('POST', '/api/meta/puxar', { token: dono, corpo: { dias: 2 } })).status === 200, 20000, 'puxada');
  tudo = (await chamar('POST', '/api/tokens/generate', { token: dono, corpo: { nome: 'Completa' } })).dados.token;
  chave = (await chamar('POST', '/api/tokens/generate', { token: dono, corpo: { nome: 'Gestor', escopo: 'trafego', projeto: 'CONCURSO' } })).dados.token;
  // CONCURSO: ana passou do pitch e clicou em comprar; bia está no meio do vídeo; caio só abriu
  const conc = anuncio('CBO 1 | CONCURSO | ' + CONC, 'AD10.HK1|120000000101'), renda = { ...anuncio('ABO 2 | RENDA | ' + RENDA, 'AD10.HK1|120000000201'), funil: 'f2', etapa: 'e2', pg: PR };
  await ev('ana', 'entrou', conc); await ev('ana', 'video', { ...conc, seg: 1300, max: 1300 }); await ev('ana', 'checkout', { ...conc, destino: 'payt.com.br', dest: 'payt.com.br/x' });
  await ev('bia', 'entrou', conc); await ev('bia', 'video', { ...conc, seg: 400, max: 400 });
  await ev('caio', 'entrou', anuncio('CBO 1 | CONCURSO', 'AD10.HK2'));        // sem o id na UTM: vale o nome da campanha
  await ev('time', 'entrou', { ...conc, interno: 1 });                        // a equipe não conta
  // RENDA: o mesmo nome de anúncio, e mais um só dela
  for (const p of ['davi', 'edu']) { await ev(p, 'entrou', renda); await ev(p, 'video', { ...renda, seg: 1500, max: 1500 }); }
  await ev('fabi', 'entrou', { ...renda, ...anuncio('ABO 2 | RENDA | ' + RENDA, 'AD77.HK1|120000000202') });
  // sem campanha: um com o nome do anúncio que existe nos dois projetos, outro direto
  await ev('gil', 'entrou', { aqui: { utm_source: 'FB', utm_content: 'AD10.HK1' } });
  await ev('hugo', 'entrou', {});
  const aviso = new URL((await chamar('POST', '/api/integracoes/vendas/gerar-token', { token: dono })).dados.urlWebhook, base).pathname;
  const venda = (id, camp, cont) => chamar('POST', aviso, { corpo: { id, status: 'paid', product: { name: 'Curso ' + (/CONCURSO/.test(camp) ? 'C' : /RENDA/.test(camp) ? 'R' : 'E'), code: 'P' }, customer: { name: 'Fulana Compradora', email: id + '@exemplo.com', phone: '11988887777' },
    transaction: { total_price: 50000, payment_method: 'pix', payment_status: 'paid' }, utm_source: 'FB', utm_campaign: camp, utm_content: cont } });
  await venda('V1', 'CBO 1 | CONCURSO | ' + CONC, 'AD10.HK1|120000000101');
  await venda('V2', 'ABO 2 | RENDA | ' + RENDA, 'AD10.HK1|120000000201'); await venda('V3', 'ABO 2 | RENDA | ' + RENDA, 'AD10.HK1|120000000201');
  await venda('V4', 'CBO 3 | ELOISA | ' + ELO, 'AD10.HK1|120000000301');
  await ev('iris', 'entrou', { ...anuncio('CBO 3 | ELOISA | ' + ELO, 'AD10.HK1|120000000301'), pg: 'https://eloisa.test/vsl' });
  idChave = (await chamar('GET', '/api/tokens/list', { token: dono })).dados.find(x => x.nome === 'Gestor').id;
  await espera(400);
});
after(async () => {
  if (srv && srv.exitCode === null) { srv.kill('SIGTERM'); await Promise.race([new Promise(r => srv.once('exit', r)), espera(10000)]); }
  if (dir) fs.rmSync(dir, { recursive: true, force: true });
  if (falso) falso.close();
});
const projetos = (l, extra) => chamar('POST', '/api/tokens/projetos/' + idChave, Object.assign({ token: dono, corpo: { projetos: l } }, extra));
const naLista = async () => { const k = (await chamar('GET', '/api/tokens/list', { token: dono })).dados.find(x => x.id === idChave); return [k.projeto, k.projetos, k.podeMeta, k.metaProjetos]; };
const ferramentas = async () => (await chamar('POST', '/mcp?token=' + encodeURIComponent(chave), { corpo: { jsonrpc: '2.0', id: 1, method: 'tools/list' } })).dados.result.tools;
const apresenta = async () => (await chamar('POST', '/mcp?token=' + encodeURIComponent(chave), { corpo: { jsonrpc: '2.0', id: 1, method: 'initialize', params: {} } })).dados.result.instructions;
const FECHADO = t => { assert.doesNotMatch(t, /ELOISA|eloisa|Curso E|1000000000300/, 'nada do projeto que não está na chave'); assert.doesNotMatch(t, /Fulana|exemplo\.com|98888|pessoa(ana|bia|caio|davi|edu|fabi|iris)/, 'nem quem é a pessoa'); return t; };
const blocos = t => Object.fromEntries(t.split(/━━ PROJETO /).slice(1).map(b => { const i = b.indexOf(' ━━\n'); return [b.slice(0, i), b.slice(i + 4)]; }));

test('antes de somar projetos, a chave segue só do CONCURSO', async () => {
  assert.deepStrictEqual(await naLista(), ['CONCURSO', ['CONCURSO'], false, []]);
  const t = FECHADO(await usar(chave, 'como_esta_hoje', { projeto: 'RENDA' }));
  assert.doesNotMatch(t, /RENDA|Curso R|━━/);
  assert.ok((await ferramentas()).every(f => !(f.inputSchema.properties || {}).projeto));
});

test('quem escolhe os projetos é a Diretoria, e só entre os que têm tráfego', async () => {
  assert.strictEqual((await projetos([{ projeto: 'RENDA' }], { token: undefined })).status, 401);
  const nao = async (l, re) => { const r = await projetos(l); assert.strictEqual(r.status, 400); assert.match(r.dados.error, re); };
  await nao([], /pelo menos um projeto/); await nao(undefined, /pelo menos um projeto/);
  await nao([{ projeto: 'CONCURSO' }, { projeto: 'NAO EXISTE' }], /"NAO EXISTE" não tem tráfego ligado/);
  await nao([{ projeto: '' }], /Escolha os projetos/);
  const completa = (await chamar('GET', '/api/tokens/list', { token: dono })).dados.find(x => x.nome === 'Completa');
  assert.deepStrictEqual([completa.projetos, completa.metaProjetos], [null, null]);
  assert.match((await chamar('POST', '/api/tokens/projetos/' + completa.id, { token: dono, corpo: { projetos: [{ projeto: 'RENDA' }] } })).dados.error, /já vê todos os projetos/);
  assert.strictEqual((await chamar('POST', '/api/tokens/projetos/1', { token: dono, corpo: { projetos: [{ projeto: 'RENDA' }] } })).status, 404);
  assert.deepStrictEqual(await naLista(), ['CONCURSO', ['CONCURSO'], false, []], 'nada mudou');
});

test('soma o RENDA só vendo e o CONCURSO mexendo: vale na chamada seguinte, com a mesma chave', async () => {
  assert.deepStrictEqual((await projetos([{ projeto: 'concurso', meta: true }, { projeto: 'RENDA', meta: false }, { projeto: 'RENDA' }])).dados,
    { ok: true, projetos: ['CONCURSO', 'RENDA'], metaProjetos: ['CONCURSO'], podeMeta: true });
  assert.deepStrictEqual(await naLista(), ['CONCURSO', ['CONCURSO', 'RENDA'], true, ['CONCURSO']]);
  const fs_ = await ferramentas(), de = n => fs_.find(f => f.name === n);
  assert.strictEqual(fs_.length, 12);
  for (const n of ['como_esta_hoje', 'criativos_que_vendem', 'campanhas_da_meta', 'vendas_recentes', 'quem_esta_ao_vivo', 'vsl_por_anuncio', 'caminho_do_anuncio']) {
    assert.deepStrictEqual(de(n).inputSchema.properties.projeto.enum, ['CONCURSO', 'RENDA'], n); assert.match(de(n).description, /Só dos projetos CONCURSO e RENDA\.$/);
  }
  assert.match(de('estrutura_da_campanha').description, /Só dos projetos CONCURSO e RENDA\.$/);
  for (const n of ['pausar_ou_ativar', 'mudar_orcamento', 'mudar_lance']) assert.match(de(n).description, /Só do projeto CONCURSO\.$/);
  const i = FECHADO(await apresenta());
  assert.match(i, /^Tráfego dos projetos CONCURSO e RENDA /); assert.match(i, /só no projeto CONCURSO \(no resto, só lê\)/);
  const log_ = JSON.parse(fs.readFileSync(path.join(dir, 'db.json'), 'utf8')).store.sl_auditlog.find(a => a.action === 'api_token_projetos');
  assert.ok(log_ && JSON.stringify(log_).includes('"RENDA"'), 'fica na auditoria');
});

test('resumo, campanhas, anúncios e vendas: separados por projeto, ou só do projeto pedido', async () => {
  for (const n of ['como_esta_hoje', 'criativos_que_vendem', 'campanhas_da_meta', 'vendas_recentes']) {
    const b = blocos(FECHADO(await usar(chave, n)));
    assert.deepStrictEqual(Object.keys(b), ['CONCURSO', 'RENDA'], n);
    assert.doesNotMatch(b.CONCURSO, /RENDA|Curso R|AD77/, n); assert.doesNotMatch(b.RENDA, /CONCURSO|Curso C|AD10\.HK2/, n);
    const um = FECHADO(await usar(chave, n, { projeto: 'renda' }));
    assert.doesNotMatch(um, /━━|CONCURSO/, n);
    assert.match(await usar(chave, n, { projeto: 'ELOISA' }), /Não consegui responder: esta chave só abre os projetos CONCURSO e RENDA$/, n);
  }
  const b = blocos(await usar(chave, 'como_esta_hoje'));
  assert.match(b.CONCURSO, /Vendas: +1 aprovada/); assert.match(b.RENDA, /Vendas: +2 aprovada/);
  const c = blocos(await usar(chave, 'campanhas_da_meta'));
  assert.match(c.CONCURSO, /Para mudar orçamento ou lance/); assert.match(c.RENDA, /Esta chave só lê\./);
});

test('ao vivo e caminho do anúncio: o mesmo nome em cada projeto, sem somar um no outro', async () => {
  const v = blocos(FECHADO(await usar(chave, 'quem_esta_ao_vivo')));
  assert.match(v.CONCURSO, /3 pessoas nas páginas agora, de 1 campanha/); assert.match(v.RENDA, /3 pessoas nas páginas agora, de 1 campanha/);
  const a = blocos(FECHADO(await usar(chave, 'caminho_do_anuncio', { anuncio: 'AD10.HK1' })));
  assert.match(a.CONCURSO, /Visitas: +2\n/); assert.match(a.CONCURSO, /Vendas: +1/); assert.match(a.CONCURSO, /VSL KALEBE FOCO/);
  assert.match(a.RENDA, /Visitas: +2\n/); assert.match(a.RENDA, /Vendas: +2/); assert.match(a.RENDA, /VSL RENDA EM CASA/);
  // só existe no RENDA: o outro não aparece dizendo que não achou
  assert.deepStrictEqual(Object.keys(blocos(FECHADO(await usar(chave, 'caminho_do_anuncio', { anuncio: 'AD77' })))), ['RENDA']);
  assert.match(await usar(chave, 'caminho_do_anuncio', { anuncio: 'AD999' }), /Nenhum anúncio com "AD999"/);
  assert.match(await usar(chave, 'caminho_do_anuncio', {}), /^Não consegui responder: diga o anúncio/);
});

test('VSL e análise da campanha: abrem as dos dois projetos e recusam a do terceiro', async () => {
  const l = blocos(FECHADO(await usar(chave, 'vsl_por_anuncio')));
  assert.match(l.CONCURSO, /KALEBE FOCO/); assert.match(l.RENDA, /RENDA EM CASA/);
  assert.match(await usar(chave, 'vsl_por_anuncio', { player: 'renda em casa' }), /600 plays únicos/);
  assert.match(await usar(chave, 'vsl_por_anuncio', { player: VK }), /40 plays únicos/);
  assert.match(await usar(chave, 'vsl_por_anuncio', { player: 'renda em casa', projeto: 'CONCURSO' }), /Não achei VSL com "renda em casa" no projeto CONCURSO/);
  for (const p of [VS, 'da eloisa']) assert.match(await usar(chave, 'vsl_por_anuncio', { player: p }), /Não achei VSL com "[^"]+" nos projetos CONCURSO e RENDA/);
  for (const c of [CONC, RENDA, 'ABO 2']) assert.match(FECHADO(await usar(chave, 'analise_da_campanha', { campanha: c })), /^CAMPANHA /);
  assert.match(FECHADO(await usar(chave, 'analise_da_campanha', { campanha: ELO })), /esta chave só abre as campanhas dos projetos CONCURSO e RENDA$/);
  assert.match(await usar(chave, 'analise_da_campanha', { campanha: 'CBO 3' }), /nenhuma campanha com "CBO 3" no nome nos projetos CONCURSO e RENDA$/);
});

test('na Meta: lê a estrutura dos dois, mexe só no marcado, e o terceiro nem o nome', async () => {
  const pausar = id => usar(chave, 'pausar_ou_ativar', { nivel: 'campanha', id, ativo: false });
  assert.match(FECHADO(await usar(chave, 'estrutura_da_campanha', { campanha: RENDA })), /ABO 2 \| RENDA/);
  mudancas.length = 0;
  assert.match(await pausar(RENDA), /Nesta campanha esta chave só lê: ela só mexe nas campanhas do projeto CONCURSO\. Nada foi alterado/);
  assert.match(await usar(chave, 'mudar_orcamento', { nivel: 'campanha', id: RENDA, valor: 32, valor_atual: 30 }), /só lê/);
  for (const r of [await pausar(ELO), await usar(chave, 'estrutura_da_campanha', { campanha: ELO })]) assert.match(FECHADO(r), /só abre as campanhas dos projetos CONCURSO e RENDA, e essa não é deles\. Nada foi alterado/);
  // dizer que o anúncio do RENDA é de uma campanha do CONCURSO não engana
  assert.match(await usar(chave, 'pausar_ou_ativar', { nivel: 'anuncio', id: '120000000201', campanha: CONC, ativo: false }), /só lê/);
  assert.deepStrictEqual(mudancas, [], 'nada foi pra Meta');
  assert.match(await pausar(CONC), /^Pausado: /);
  assert.deepStrictEqual(mudancas, [CONC]);
});

test('marcar o RENDA pra mexer libera, com o mesmo limite de 25% por dia', async () => {
  assert.deepStrictEqual((await projetos([{ projeto: 'CONCURSO', meta: true }, { projeto: 'RENDA', meta: true }])).dados.metaProjetos, ['CONCURSO', 'RENDA']);
  assert.match(await apresenta(), /só nos projetos CONCURSO e RENDA: antes/);
  mudancas.length = 0;
  assert.match(await usar(chave, 'mudar_orcamento', { nivel: 'campanha', id: RENDA, valor: 45, valor_atual: 30 }), /no máximo 25% por dia/);
  assert.deepStrictEqual(mudancas, []);
  assert.match(await usar(chave, 'mudar_orcamento', { nivel: 'campanha', id: RENDA, valor: 36, valor_atual: 30 }), /^Orçamento de /);
  assert.deepStrictEqual(mudancas, [RENDA]);
});

test('uma aba velha do app: com vários projetos, ligar a Meta pela rota antiga não passa; desligar vale', async () => {
  const antiga = meta => chamar('POST', '/api/tokens/permissao/' + idChave, { token: dono, corpo: { meta } });
  const r = await antiga(true); assert.strictEqual(r.status, 400); assert.match(r.dados.error, /mais de um projeto/);
  assert.strictEqual((await antiga(false)).status, 200);
  assert.deepStrictEqual(await naLista(), ['CONCURSO', ['CONCURSO', 'RENDA'], false, []]);
  assert.strictEqual((await ferramentas()).length, 8);
  assert.match(await apresenta(), /só lê e só abre esses projetos/);
});

test('tirar um projeto fecha na hora, e a API continua fechada pra essa chave', async () => {
  await projetos([{ projeto: 'RENDA', meta: true }]);
  assert.deepStrictEqual(await naLista(), ['RENDA', ['RENDA'], true, ['RENDA']]);
  const t = FECHADO(await usar(chave, 'como_esta_hoje'));
  assert.doesNotMatch(t, /CONCURSO|Curso C|━━/); assert.match(t, /Vendas: +2 aprovada/);
  assert.match(await usar(chave, 'analise_da_campanha', { campanha: CONC }), /só abre as campanhas do projeto RENDA$/);
  assert.match(await usar(chave, 'pausar_ou_ativar', { nivel: 'campanha', id: CONC, ativo: true }), /do projeto RENDA, e essa não é dele/);
  await projetos([{ projeto: 'CONCURSO' }, { projeto: 'RENDA' }]);
  const r = await chamar('GET', '/api/v1/dados/sl_funis', { token: chave });
  assert.strictEqual(r.status, 403); assert.match(r.dados.error, /dos projetos CONCURSO e RENDA pelo Claude/);
});
