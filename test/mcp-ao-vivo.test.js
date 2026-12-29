// Ao vivo e VSL por anúncio no MCP (29/12/2026, pedido do Thiago): a chave "Só o tráfego de um projeto" passa a ver quem
// está nas páginas agora, por campanha, a VSL por anúncio e o caminho do anúncio (o quadro Métricas da VSL da tela).
// Sobe o servidor com uma Meta e uma VTurb falsas e dois projetos na mesma conta, com um anúncio de MESMO nome nos dois
// (AD10.HK1): a chave do CONCURSO só conta as visitas, as vendas e as VSLs do CONCURSO, e nunca diz quem é a pessoa.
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
let falso, srv, dir, base, log = '', dono, tudo, chave;
const ate = async (cond, ms, oQue) => { const fim = Date.now() + ms; for (;;) { try { if (await cond()) return; } catch (e) {} if (Date.now() > fim) throw new Error('demorou demais: ' + oQue + '\n' + log.slice(-2000)); await espera(150); } };

const CONC = '1000000000100', RENDA = '1000000000200', VK = 'aaaaaaaaaaaaaaaaaaaaaaa1', VR = 'aaaaaaaaaaaaaaaaaaaaaaa2', VS = 'aaaaaaaaaaaaaaaaaaaaaaa3';
const itens = {
  [CONC]: { id: CONC, name: 'CBO 1 | CONCURSO', status: 'ACTIVE', effective_status: 'ACTIVE', daily_budget: '50000', account_id: '111' },
  [RENDA]: { id: RENDA, name: 'ABO 2 | RENDA', status: 'ACTIVE', effective_status: 'ACTIVE', daily_budget: '3000', account_id: '111' },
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
    if (p === '/players/list') return ok([[VK, 'VSL KALEBE FOCO.mp4'], [VR, 'VSL RENDA EM CASA.mp4'], [VS, 'VSL SEM DONO.mp4']].map(([id, name]) => ({ id, name, duration: 1800, pitch_time: 1200, created_at: '2026-12-01T10:00:00Z' })));
    if (p === '/sessions/stats') return ok({ total_started_device_uniq: 100, play_rate: 60, engagement_rate: 25, over_pitch_rate: 15 });
    if (p === '/traffic_origin/stats') { const c = JSON.parse(corpo || '{}'); return ok(c.query_key === 'utm_content' ? ORIGEM[c.player_id] || [] : []); }
    if (p === '/times/user_engagement_by_traffic_origin') return ok([]);
    // Meta
    if (req.method === 'POST') return ok({ success: true });
    if (p === 'me/permissions') return ok({ data: ['ads_read', 'ads_management'].map(permission => ({ permission, status: 'granted' })) });
    if (p === 'me/adaccounts') return ok({ data: [{ id: 'act_111', account_id: '111', name: 'ca 2', account_status: 1, currency: 'BRL', timezone_name: 'America/Sao_Paulo' }] });
    if (p === 'me') return ok({ id: '77', name: 'Pessoa Exemplo' });
    const l = f => Object.values(itens).filter(f);
    if (p === 'act_111/campaigns') return ok({ data: l(o => !o.campaign_id) });
    if (p === 'act_111/adsets') return ok({ data: l(o => o.campaign_id && !o.adset_id) });
    if (p === 'act_111/ads') return ok({ data: l(o => o.adset_id).map(a => Object.assign({ created_time: '2026-10-01T10:00:00-0300' }, a)) });
    if (p === 'act_111/insights' && q.get('level') === 'ad') return ok({ data: l(o => o.adset_id).map(o => ({ ad_id: o.id, ad_name: o.name, adset_id: o.adset_id, campaign_id: o.campaign_id, date_start: hoje(), spend: '10.00', impressions: '1000', inline_link_clicks: '20' })) });
    if (p === 'act_111/insights' && q.get('time_increment') && !q.get('breakdowns')) return ok({ data: [CONC, RENDA].map(id => ({ campaign_id: id, campaign_name: itens[id].name, date_start: hoje(), spend: '20.00', impressions: '2000', inline_link_clicks: '40' })) });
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
  dir = fs.mkdtempSync(path.join(process.env.TMPDIR || os.tmpdir(), 'tmx-mcp-aovivo-'));
  const funil = (id, nome, projeto, url) => ({ id, nome, projeto, fontes: [], ligacoes: [], etapas: [{ id: id === 'f1' ? 'e1' : 'e2', nome: 'VSL', tipo: 'vsl', url, pitch: 1200 }], _updatedAt: Date.now() });
  fs.writeFileSync(path.join(dir, 'db.json'), JSON.stringify({ store: { sl_projetos_meta: { CONCURSO: { contas: ['111'], regra: 'CONCURSO' }, RENDA: { contas: ['111'], regra: 'RENDA' } },
    sl_vsl_projetos: { [VK]: 'CONCURSO', [VR]: 'RENDA', [VS]: '' }, sl_vsl_ativas: [VK],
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
  const venda = (id, camp, cont) => chamar('POST', aviso, { corpo: { id, status: 'paid', product: { name: 'Curso', code: 'P' }, customer: { name: 'Fulana Compradora', email: id + '@exemplo.com', phone: '11988887777' },
    transaction: { total_price: 50000, payment_method: 'pix', payment_status: 'paid' }, utm_source: 'FB', utm_campaign: camp, utm_content: cont } });
  await venda('V1', 'CBO 1 | CONCURSO | ' + CONC, 'AD10.HK1|120000000101');
  await venda('V2', 'ABO 2 | RENDA | ' + RENDA, 'AD10.HK1|120000000201'); await venda('V3', 'ABO 2 | RENDA | ' + RENDA, 'AD10.HK1|120000000201');
  await espera(400);
});
after(async () => {
  if (srv && srv.exitCode === null) { srv.kill('SIGTERM'); await Promise.race([new Promise(r => srv.once('exit', r)), espera(10000)]); }
  if (dir) fs.rmSync(dir, { recursive: true, force: true });
  if (falso) falso.close();
});
const SEM_OUTRO = t => { assert.doesNotMatch(t, /RENDA|renda\.test|AD77|1000000000200/, 'não pode aparecer nada do outro projeto'); assert.doesNotMatch(t, /Fulana|exemplo\.com|98888|pessoa(ana|bia|caio)/, 'nem quem é a pessoa'); };

test('ao vivo na chave do projeto: por campanha, com a página e o ponto do vídeo', async () => {
  const t = await usar(chave, 'quem_esta_ao_vivo');
  assert.match(t, /^AO VIVO · projeto CONCURSO · /);
  assert.match(t, /\n3 pessoas nas páginas agora, de 1 campanha · 2 com o vídeo tocando · 1 depois do pitch\n/);
  assert.match(t, /\nCBO 1 \| CONCURSO \(id 1000000000100\) · 3 pessoas\n/);
  assert.match(t, /· kalebe\.test\/vsl · vídeo em 21:40, passou do pitch · na página há menos de 1 min · AD10\.HK1 · já clicou em comprar\n/);
  assert.match(t, /· kalebe\.test\/vsl · vídeo em 6:40, o pitch é em 20:00 · na página há menos de 1 min · AD10\.HK1\n/);
  assert.match(t, /· kalebe\.test\/vsl · sem vídeo tocando · na página há menos de 1 min · AD10\.HK2\n/);
  assert.doesNotMatch(t, /sem campanha identificada/);
  SEM_OUTRO(t);
  // pedir outro projeto ou outra campanha não abre nada
  SEM_OUTRO((await usar(chave, 'quem_esta_ao_vivo', { projeto: 'RENDA' })));
  assert.match(await usar(chave, 'quem_esta_ao_vivo', { campanha: RENDA }), /Ninguém nas páginas agora/);
  assert.match(await usar(chave, 'quem_esta_ao_vivo', { campanha: 'cbo 1' }), /3 pessoas nas páginas agora/);
});

test('ao vivo na chave completa: todos os projetos, um projeto, e quem veio sem campanha', async () => {
  const t = await usar(tudo, 'quem_esta_ao_vivo');
  assert.match(t, /6 pessoas nas páginas agora, de 2 campanhas/);
  assert.match(t, /2 pessoas nas páginas sem campanha identificada/);
  assert.match(await usar(tudo, 'quem_esta_ao_vivo', { projeto: 'renda' }), /projeto RENDA[\s\S]*3 pessoas nas páginas agora, de 1 campanha/);
  assert.match(await usar(tudo, 'quem_esta_ao_vivo', { projeto: 'nada' }), /Não achei o projeto "nada"[^\n]*CONCURSO, RENDA/);
});

test('tela de Páginas: "passou do pitch" só em quem já chegou nele', async () => {
  const d = (await chamar('GET', '/api/paginas/agora?url=' + encodeURIComponent(PG), { token: dono })).dados;
  const v = Object.fromEntries(d.pessoas.map(p => [p.vis, p.video]));
  assert.deepStrictEqual([v.pessoaana, v.pessoabia, v.pessoacaio], [{ seg: 1300, pitch: true }, { seg: 400, pitch: false }, null]);
});

test('quem fecha a página sai do ao vivo', async () => {
  await ev('caio', 'saiu', { segundos: 5 });
  assert.match(await usar(chave, 'quem_esta_ao_vivo'), /\n2 pessoas nas páginas agora/);
});

test('caminho do anúncio: o mesmo nome nos dois projetos, e cada um com o seu', async () => {
  const t = await usar(chave, 'caminho_do_anuncio', { anuncio: 'ad10.hk1' });
  assert.match(t, /^ANÚNCIO AD10\.HK1 no projeto CONCURSO · últimos 7 dias\n/);
  assert.match(t, /Visitas: +2\nDeram play: +2 · 100,0% das visitas\nPassaram do pitch: +1 · 50,0% de quem deu play\nForam pro checkout: +1 · 100,0% do pitch\nVendas: +1 · 100,0% do checkout\n/);
  assert.match(t, /Entraram por: kalebe\.test\/vsl \(2\)/);
  assert.match(t, /Ficaram de fora 1 visitantes sem campanha na UTM/);
  assert.match(t, /· VSL KALEBE FOCO\n  40 plays · play rate 80,0% \(média 60,0%\) · engajamento 20,0% \(média 25,0%\) · chegam no pitch 25,0% \(média 15,0%\) · 3 cliques\n/);
  assert.doesNotMatch(t, /SEM DONO|600 plays|750/);
  SEM_OUTRO(t);
  // a chave completa soma os dois, como a tela
  const c = await usar(tudo, 'caminho_do_anuncio', { anuncio: 'AD10.HK1', periodo: 'hoje' });
  assert.match(c, /Visitas: +5\n/); assert.match(c, /Vendas: +3/);
  ['KALEBE FOCO', 'RENDA EM CASA', 'SEM DONO'].forEach(n => assert.ok(c.includes(n), n));
});

test('caminho do anúncio bate com o quadro da tela', async () => {
  const d = (await chamar('GET', '/api/metricas/meta/anuncio?nome=AD10.HK1', { token: dono })).dados;
  assert.deepStrictEqual([d.pixel.d7.visitas, d.pixel.d7.play, d.pixel.d7.pitch, d.pixel.d7.checkout, d.pixel.d7.vendas], [5, 4, 3, 1, 3]);
  const v = (await chamar('GET', '/api/metricas/utmify/anuncio-vsl?nome=AD10.HK1&ids=' + d.ids.join(','), { token: dono })).dados;
  assert.strictEqual(v.ok, true); assert.strictEqual(v.consultadas, 3);
  assert.deepStrictEqual(v.vsls.map(x => [x.nome, x.d3.plays, x.d7.plays]), [['VSL SEM DONO.mp4', 750, 750], ['VSL RENDA EM CASA.mp4', 600, 600], ['VSL KALEBE FOCO.mp4', 40, 40]]);
});

test('caminho do anúncio: parte do nome pergunta qual, e o de outro projeto não existe pra chave', async () => {
  const t = await usar(chave, 'caminho_do_anuncio', { anuncio: 'AD10' });
  assert.match(t, /Achei 2 anúncios com "AD10" no nome no projeto CONCURSO\. Qual deles\?\n• AD10\.HK1\n• AD10\.HK2/);
  for (const n of ['AD77', '120000000202']) assert.match(await usar(chave, 'caminho_do_anuncio', { anuncio: n }), /Nenhum anúncio com "[^"]+" no nome teve visita ou gasto no projeto CONCURSO/);
  assert.match(await usar(chave, 'caminho_do_anuncio', { anuncio: '120000000102' }), /^ANÚNCIO AD10\.HK2/);
  assert.match(await usar(chave, 'caminho_do_anuncio', {}), /diga o anúncio/);
});

test('VSL por anúncio na chave do projeto: só as VSLs dele, e sem player lista', async () => {
  const l = await usar(chave, 'vsl_por_anuncio');
  assert.match(l, /^VSLs DO PROJETO CONCURSO/); assert.match(l, /VSL KALEBE FOCO\.mp4 \[rodando\]/);
  assert.doesNotMatch(l, /SEM DONO/); SEM_OUTRO(l);
  const t = await usar(chave, 'vsl_por_anuncio', { player: 'kalebe' });
  assert.match(t, /\nAD10\.HK1\n  40 plays únicos de 50 views únicas/);
  assert.doesNotMatch(t, /retencao_da_vsl/);
  // a de outro projeto e a sem projeto não abrem, nem pelo id
  for (const p of [VR, VS, 'renda']) assert.match(await usar(chave, 'vsl_por_anuncio', { player: p }), /Não achei VSL com "[^"]+" no projeto CONCURSO/);
  // a completa abre qualquer uma e diz de que projeto é cada VSL
  assert.match(await usar(tudo, 'vsl_por_anuncio', { player: VR }), /600 plays únicos/);
  assert.match(await usar(tudo, 'retencao_da_vsl', {}), /VSL KALEBE FOCO\.mp4 \[rodando\] · projeto CONCURSO — id: /);
});
