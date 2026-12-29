// Chave do MCP só com o tráfego de um projeto (06/12/2026, pedido do Thiago).
// Sobe o servidor com uma Meta falsa e dois projetos na mesma conta (CONCURSO e RENDA, separados pela palavra no nome
// da campanha), uma venda em cada, e confere: a chave do CONCURSO só lista as ferramentas de tráfego, só vê as
// campanhas, os números, a análise e as vendas do CONCURSO, não escolhe outro projeto e não abre a API v1. Mexer na Meta
// (25/12/2026) só com a permissão ligada, e só no projeto dela; as travas estão em mcp-travas-ia.test.js. A análise da campanha (ferramenta nova) também vale na chave completa.
const { test, before, after } = require('node:test');
const assert = require('node:assert');
const { spawn } = require('child_process');
const http = require('http');
const fs = require('fs');
const os = require('os');
const path = require('path');

const RAIZ = path.join(__dirname, '..');
const TOKEN_META = 'EAAtokenDaChaveSoDoTrafegoDeTeste1234567890abcdefghijklmnopqrstuv';
const espera = ms => new Promise(r => setTimeout(r, ms));
const hoje = () => new Date(Date.now() - 3 * 3600000).toISOString().slice(0, 10);
let meta, srv, dir, base, log = '', dono, chaveTudo, chaveConcurso, idConcurso;
const ate = async (cond, ms, oQue) => { const fim = Date.now() + ms; for (;;) { try { if (await cond()) return; } catch (e) {} if (Date.now() > fim) throw new Error('demorou demais: ' + oQue + '\n' + log.slice(-2000)); await espera(150); } };

const C = { cbo: '1000000000100', abo: '1000000000200' };
const objetos = {
  [C.cbo]: { id: C.cbo, name: 'CBO 1-1-3 | CONCURSO | ' + C.cbo, status: 'ACTIVE', effective_status: 'ACTIVE', daily_budget: '50000', created_time: '2026-11-01T10:00:00-0300', account_id: '111' },
  [C.abo]: { id: C.abo, name: 'ABO | RENDA | ' + C.abo, status: 'ACTIVE', effective_status: 'ACTIVE', created_time: '2026-11-01T10:00:00-0300', account_id: '111' },
  '101': { id: '101', name: 'Aberto 25-55', campaign_id: C.cbo, status: 'ACTIVE', effective_status: 'ACTIVE', account_id: '111' },
  '201': { id: '201', name: 'Conjunto ABO', campaign_id: C.abo, status: 'ACTIVE', effective_status: 'ACTIVE', daily_budget: '3000', account_id: '111' },
  '102': { id: '102', name: 'AD226.1 | TESTE', campaign_id: C.cbo, adset_id: '101', status: 'ACTIVE', effective_status: 'ACTIVE', account_id: '111' },
  '202': { id: '202', name: 'AD88.1', campaign_id: C.abo, adset_id: '201', status: 'ACTIVE', effective_status: 'ACTIVE', account_id: '111' }
};
const GASTO_AD = { '102': '72.10', '202': '40.00' };
function falsa(req, res) {
  const u = new URL(req.url, 'http://x'), p = u.pathname.replace(/^\/v[\d.]+\//, ''), q = u.searchParams;
  const ok = o => { res.setHeader('Content-Type', 'application/json'); res.end(JSON.stringify(o)); };
  if (req.method === 'POST') { req.resume(); req.on('end', () => ok({ success: true })); return; }
  if (p === 'me/permissions') return ok({ data: ['ads_read', 'ads_management'].map(permission => ({ permission, status: 'granted' })) });
  if (p === 'me/adaccounts') return ok({ data: [{ id: 'act_111', account_id: '111', name: 'ca 2', account_status: 1, currency: 'BRL', timezone_name: 'America/Sao_Paulo' }] });
  if (p === 'me') return ok({ id: '77', name: 'Pessoa Exemplo' });
  const lista = f => Object.values(objetos).filter(f);
  if (p === 'act_111/campaigns') return ok({ data: lista(o => !o.campaign_id) });
  if (p === 'act_111/adsets') return ok({ data: lista(o => o.campaign_id && !o.adset_id) });
  if (p === 'act_111/ads') return ok({ data: lista(o => o.adset_id).map(a => Object.assign({ created_time: '2026-10-01T10:00:00-0300' }, a)) });
  if (p === 'act_111/insights' && q.get('level') === 'ad') return ok({ data: Object.keys(GASTO_AD).map(id => ({ ad_id: id, ad_name: objetos[id].name, adset_id: objetos[id].adset_id,
    campaign_id: objetos[id].campaign_id, date_start: hoje(), spend: GASTO_AD[id], impressions: '1000', inline_link_clicks: '20' })) });
  if (p === 'act_111/insights' && /^hourly/.test(q.get('breakdowns') || '')) return ok({ data: [
    { campaign_id: C.cbo, spend: '30.00', impressions: '800', inline_link_clicks: '15', hourly_stats_aggregated_by_advertiser_time_zone: '00:00:00 - 00:59:59' },   // meia-noite já passou em qualquer hora que o teste rode
    { campaign_id: C.cbo, spend: '42.10', impressions: '1200', inline_link_clicks: '25', hourly_stats_aggregated_by_advertiser_time_zone: '10:00:00 - 10:59:59' },
    { campaign_id: C.abo, spend: '40.00', impressions: '1000', inline_link_clicks: '10', hourly_stats_aggregated_by_advertiser_time_zone: '11:00:00 - 11:59:59' }] });
  if (p === 'act_111/insights' && q.get('time_increment') && !q.get('breakdowns')) return ok({ data: [
    { campaign_id: C.cbo, campaign_name: objetos[C.cbo].name, date_start: hoje(), spend: '72.10', impressions: '2000', inline_link_clicks: '40', frequency: '1.5' },
    { campaign_id: C.abo, campaign_name: objetos[C.abo].name, date_start: hoje(), spend: '40.00', impressions: '1000', inline_link_clicks: '10' }] });
  if (objetos[p]) return ok(objetos[p]);
  ok({ data: [] });
}
async function chamar(metodo, c, { token, corpo } = {}) {
  const headers = {}; if (token) headers.Authorization = 'Bearer ' + token; if (corpo !== undefined) headers['Content-Type'] = 'application/json';
  const r = await fetch(base + c, { method: metodo, headers, body: corpo !== undefined ? JSON.stringify(corpo) : undefined });
  let dados = null; try { dados = await r.json(); } catch (e) {}
  return { status: r.status, dados };
}
async function mcp(chave, method, params) {
  const r = await chamar('POST', '/mcp?token=' + encodeURIComponent(chave), { corpo: { jsonrpc: '2.0', id: 1, method, params: params || {} } });
  return r.dados;
}
async function ferramenta(chave, name, args) {
  const d = await mcp(chave, 'tools/call', { name, arguments: args || {} });
  if (d.error) return { erro: d.error.message, texto: '' };
  return { texto: (d.result.content || []).map(c => c.text).join('\n'), falhou: !!d.result.isError };
}

before(async () => {
  meta = await new Promise(r => { const s = http.createServer(falsa).listen(0, '127.0.0.1', () => r(s)); });
  dir = fs.mkdtempSync(path.join(process.env.TMPDIR || os.tmpdir(), 'tmx-mcp-trafego-'));
  fs.writeFileSync(path.join(dir, 'db.json'), JSON.stringify({ store: { sl_projetos_meta: { CONCURSO: { contas: ['111'], regra: 'CONCURSO' }, RENDA: { contas: ['111'], regra: 'RENDA' } },
    // a venda entra no projeto pelo produto, como na tela
    sl_produtos: { lista: [{ id: 'p1', nome: 'Curso V1', projeto: 'CONCURSO' }, { id: 'p2', nome: 'Curso V2', projeto: 'RENDA' }] } },
    timestamps: {}, api_tokens: [], api_logs: [], sessions: [] }));
  const porta = 47000 + Math.floor(Math.random() * 1500);
  base = 'http://127.0.0.1:' + porta;
  srv = spawn(process.execPath, [path.join(RAIZ, 'server.js')], { cwd: RAIZ, env: { PATH: process.env.PATH, HOME: process.env.HOME, PORT: String(porta), TMX_DATA_DIR: dir,
    META_API_BASE_TESTE: 'http://127.0.0.1:' + meta.address().port + '/v25.0' }, stdio: ['ignore', 'pipe', 'pipe'] });
  srv.stdout.on('data', b => { log += b; }); srv.stderr.on('data', b => { log += b; });
  await ate(async () => (await fetch(base + '/api/ping')).ok, 20000, 'servidor subir');
  await ate(() => /sessões derrubadas/.test(log), 40000, 'a rotina das sessões rodar');
  dono = (await chamar('POST', '/api/auth/login', { corpo: { email: 'thiago@axcend.com', senha: 'axcend2026' } })).dados.token;
  assert.strictEqual((await chamar('POST', '/api/meta/conexao', { token: dono, corpo: { token: TOKEN_META } })).status, 200);
  await ate(async () => (await chamar('POST', '/api/meta/puxar', { token: dono, corpo: { dias: 2 } })).status === 200, 20000, 'puxada');
  // uma venda paga hoje em cada projeto
  const aviso = new URL((await chamar('POST', '/api/integracoes/vendas/gerar-token', { token: dono })).dados.urlWebhook, base).pathname;
  const venda = (id, valor, extra) => Object.assign({ id, status: 'paid', product: { name: 'Curso ' + id, code: 'P' + id }, customer: { name: 'Fulana Compradora', email: id + '@exemplo.com', phone: '11988887777' },
    transaction: { total_price: valor, payment_method: 'pix', payment_status: 'paid' } }, extra);
  assert.strictEqual((await chamar('POST', aviso, { corpo: venda('V1', 83976, { utm_source: 'FB', utm_campaign: 'CBO 1-1-3 | CONCURSO | ' + C.cbo, utm_content: 'AD226.1 | TESTE' }) })).status, 200);
  assert.strictEqual((await chamar('POST', aviso, { corpo: venda('V2', 29700, { utm_source: 'FB', utm_campaign: 'ABO | RENDA | ' + C.abo, utm_content: 'AD88.1' }) })).status, 200);
  await espera(300);
  chaveTudo = (await chamar('POST', '/api/tokens/generate', { token: dono, corpo: { nome: 'Claude do Thiago' } })).dados.token;
  const g = await chamar('POST', '/api/tokens/generate', { token: dono, corpo: { nome: 'Gestor do CONCURSO', escopo: 'trafego', projeto: 'concurso' } });
  assert.strictEqual(g.status, 200, JSON.stringify(g.dados));
  chaveConcurso = g.dados.token;
});
after(async () => {
  if (srv && srv.exitCode === null) { srv.kill('SIGTERM'); await Promise.race([new Promise(r => srv.once('exit', r)), espera(10000)]); }
  if (dir) fs.rmSync(dir, { recursive: true, force: true });
  if (meta) meta.close();
});

test('gerar a chave do projeto', async (t) => {
  await t.test('a lista de projetos tem os que têm tráfego', async () => {
    const r = await chamar('GET', '/api/tokens/projetos', { token: dono });
    assert.deepStrictEqual(r.dados.projetos, ['CONCURSO', 'RENDA']);
    assert.strictEqual((await chamar('GET', '/api/tokens/projetos')).status, 401);
  });
  await t.test('sem projeto ou com projeto sem tráfego, não gera', async () => {
    assert.strictEqual((await chamar('POST', '/api/tokens/generate', { token: dono, corpo: { nome: 'x', escopo: 'trafego' } })).status, 400);
    assert.strictEqual((await chamar('POST', '/api/tokens/generate', { token: dono, corpo: { nome: 'x', escopo: 'trafego', projeto: 'NAO EXISTE' } })).status, 400);
    assert.strictEqual((await chamar('POST', '/api/tokens/generate', { token: dono, corpo: { nome: 'x', escopo: 'qualquer' } })).status, 400);
  });
  await t.test('a lista diz o projeto da chave, com o nome como está em Integrações', async () => {
    const l = (await chamar('GET', '/api/tokens/list', { token: dono })).dados;
    const k = l.find(x => x.nome === 'Gestor do CONCURSO');
    idConcurso = k.id;
    assert.deepStrictEqual([k.escopo, k.projeto, k.podeMeta], ['trafego', 'CONCURSO', false]);
    assert.strictEqual(l.find(x => x.nome === 'Claude do Thiago').escopo, 'tudo');
  });
  await t.test('a permissão da Meta na chave do projeto é sempre do projeto dela, e desliga', async () => {
    const ligar = corpo => chamar('POST', '/api/tokens/permissao/' + idConcurso, { token: dono, corpo });
    const k = async () => (await chamar('GET', '/api/tokens/list', { token: dono })).dados.find(x => x.id === idConcurso);
    // mandar outro projeto não muda nada: vale o da chave
    assert.deepStrictEqual((await ligar({ meta: true, projeto: 'RENDA' })).dados, { ok: true, podeMeta: true, projeto: 'CONCURSO' });
    assert.deepStrictEqual([(await k()).podeMeta, (await k()).metaProjeto], [true, 'CONCURSO']);
    assert.strictEqual((await ligar({ meta: false })).status, 200);
    assert.strictEqual((await k()).podeMeta, false);
  });
});

test('a chave do projeto só lista as ferramentas de tráfego, sem escolher projeto', async () => {
  const ini = await mcp(chaveConcurso, 'initialize');
  assert.match(ini.result.instructions, /Tráfego do projeto CONCURSO/);
  const fs_ = (await mcp(chaveConcurso, 'tools/list')).result.tools;
  assert.deepStrictEqual(fs_.map(f => f.name).sort(), ['analise_da_campanha', 'caminho_do_anuncio', 'campanhas_da_meta', 'como_esta_hoje', 'criativos_que_vendem', 'quem_esta_ao_vivo', 'vendas_recentes', 'vsl_por_anuncio']);
  fs_.forEach(f => { assert.ok(!(f.inputSchema.properties || {}).projeto, f.name + ' não pode pedir projeto'); assert.match(f.description, /Só do projeto CONCURSO\./); });
  // o resto não roda nem chamando direto
  for (const n of ['listar_projetos', 'listar_arquivos', 'buscar_copy_por_ad', 'onde_perco_gente', 'respostas_que_compram', 'retencao_da_vsl', 'pausar_ou_ativar', 'mudar_orcamento', 'estrutura_da_campanha', 'spy_listar_bibliotecas']) {
    const r = await ferramenta(chaveConcurso, n, { nivel: 'campanha', id: C.cbo, ativo: false, numero: '216' });
    assert.match(r.erro || '', /Ferramenta desconhecida/, n);
  }
  // a chave completa continua com tudo, e ganhou a análise da campanha
  const todas = (await mcp(chaveTudo, 'tools/list')).result.tools.map(f => f.name);
  ['listar_projetos', 'listar_arquivos', 'campanhas_da_meta', 'analise_da_campanha'].forEach(n => assert.ok(todas.includes(n), n));
});

// 24/12: o Claude só recebia "este token só lê" e ninguém tinha como saber qual
// dos tokens a conexão usava. A frase agora diz o nome e os 16 primeiros caracteres,
// que é o que a tela de Acesso por API mostra, pra bater linha com linha.
test('a chave que só lê se identifica: nome e começo do token', async () => {
  const r = await ferramenta(chaveTudo, 'campanhas_da_meta', {});
  assert.ok(!r.falhou, r.texto);
  assert.match(r.texto, /Este token só lê/);
  assert.match(r.texto, /na linha "Claude do Thiago" \(/);
  assert.ok(r.texto.includes(chaveTudo.substring(0, 16) + '...'), 'tem que mostrar o mesmo preview da tela');
  // o token inteiro nunca sai na resposta
  assert.ok(!r.texto.includes(chaveTudo), 'não pode vazar o token inteiro');
  // e as instruções da conexão dizem a mesma coisa, pra aparecer já ao conectar
  const ini = await mcp(chaveTudo, 'initialize', {});
  assert.match(ini.result.instructions, /a chave em uso é "Claude do Thiago"/);
  assert.ok(!ini.result.instructions.includes(chaveTudo), 'não pode vazar o token inteiro');
});

test('campanhas: só as do projeto da chave, com as vendas da SCALROI', async () => {
  const r = await ferramenta(chaveConcurso, 'campanhas_da_meta', {});
  assert.ok(!r.falhou, r.texto);
  assert.match(r.texto, /1 campanha\(s\) do projeto CONCURSO/);
  assert.match(r.texto, /CBO 1-1-3 \| CONCURSO/);
  assert.match(r.texto, /gasto hoje R\$\s?72,10, 1 vendas, R\$\s?839,76, ROAS 11,65x/);
  assert.doesNotMatch(r.texto, /RENDA/);
  assert.doesNotMatch(r.texto, /Pode mexer na Meta|clica em "Só lê"/);
  // procurar pelo nome do outro projeto não traz nada
  assert.match((await ferramenta(chaveConcurso, 'campanhas_da_meta', { busca: 'renda' })).texto, /Nenhuma campanha do projeto CONCURSO/);
  // na chave completa aparecem as duas
  const t = (await ferramenta(chaveTudo, 'campanhas_da_meta', {})).texto;
  assert.match(t, /CONCURSO/); assert.match(t, /RENDA/);
});

test('resumo e anúncios: o projeto é sempre o da chave', async () => {
  const r = await ferramenta(chaveConcurso, 'como_esta_hoje', { projeto: 'RENDA' });
  assert.ok(!r.falhou, r.texto);
  assert.match(r.texto, /Investido:\s+R\$\s?72,10/);
  assert.match(r.texto, /Faturamento:\s+R\$\s?839,76/);
  assert.doesNotMatch(r.texto, /297,00|Curso V2|RENDA/);
  const a = await ferramenta(chaveConcurso, 'criativos_que_vendem', { projeto: 'RENDA' });
  assert.ok(!a.falhou, a.texto);
  assert.match(a.texto, /AD226\.1/);
  assert.doesNotMatch(a.texto, /AD88\.1/);
  // a chave completa soma os dois projetos
  const tudo = (await ferramenta(chaveTudo, 'como_esta_hoje', {})).texto;
  assert.match(tudo, /Investido:\s+R\$\s?112,10/);
  assert.match(tudo, /Faturamento:\s+R\$\s?1\.136,76/);
});

test('análise da campanha', async (t) => {
  await t.test('a do projeto: números, hora a hora, conjuntos e anúncios', async () => {
    const r = await ferramenta(chaveConcurso, 'analise_da_campanha', { campanha: C.cbo, periodo: 'hoje' });
    assert.ok(!r.falhou, r.texto);
    assert.match(r.texto, /CAMPANHA CBO 1-1-3 \| CONCURSO/);
    assert.match(r.texto, /orçamento R\$\s?500,00 por dia/);
    assert.match(r.texto, /Gasto:\s+R\$\s?72,10/);
    assert.match(r.texto, /Vendas:\s+1 /);
    assert.match(r.texto, /Faturamento:\s+R\$\s?839,76/);
    assert.match(r.texto, /ROAS:\s+11,65x/);
    assert.match(r.texto, /HORA A HORA/);
    assert.match(r.texto, /00h\s+gasto R\$\s?30,00/);
    assert.match(r.texto, /CONJUNTOS\n· Aberto 25-55 \(id 101\)/);
    assert.match(r.texto, /ANÚNCIOS[^\n]*\n· AD226\.1 \| TESTE[^\n]*1 vendas · R\$\s?839,76/);
  });
  await t.test('pelo nome também acha', async () => {
    const r = await ferramenta(chaveConcurso, 'analise_da_campanha', { campanha: 'cbo 1-1-3', periodo: 'hoje' });
    assert.match(r.texto, /CAMPANHA CBO 1-1-3 \| CONCURSO/);
  });
  await t.test('a de outro projeto é recusada, pelo id ou pelo nome', async () => {
    const r = await ferramenta(chaveConcurso, 'analise_da_campanha', { campanha: C.abo });
    assert.ok(r.falhou); assert.match(r.texto, /só abre as campanhas do projeto CONCURSO/);
    assert.doesNotMatch(r.texto, /40,00|AD88/);
    const n = await ferramenta(chaveConcurso, 'analise_da_campanha', { campanha: 'ABO | RENDA' });
    assert.ok(n.falhou); assert.match(n.texto, /nenhuma campanha/);
  });
  await t.test('a chave completa abre qualquer uma', async () => {
    const r = await ferramenta(chaveTudo, 'analise_da_campanha', { campanha: C.abo, periodo: 'hoje' });
    assert.ok(!r.falhou, r.texto);
    assert.match(r.texto, /CAMPANHA ABO \| RENDA/);
    assert.match(r.texto, /Faturamento:\s+R\$\s?297,00/);
  });
});

test('vendas recentes: só as do projeto, sem quem comprou', async () => {
  const r = await ferramenta(chaveConcurso, 'vendas_recentes', { projeto: 'RENDA' });
  assert.ok(!r.falhou, r.texto);
  assert.match(r.texto, /Venda aprovada · R\$\s?839,76 · Curso V1/);
  assert.doesNotMatch(r.texto, /297|Curso V2/);
  assert.doesNotMatch(r.texto, /Fulana|exemplo\.com|98888/);
});

test('a chave do projeto não abre a API v1, e revogar corta na hora', async () => {
  const v1 = await chamar('GET', '/api/v1/dados/tasks', { token: chaveConcurso });
  assert.strictEqual(v1.status, 403);
  assert.strictEqual(v1.dados.codigo, 'CHAVE_SO_TRAFEGO');
  assert.strictEqual((await chamar('GET', '/api/v1/demandas', { token: chaveConcurso })).status, 403);
  assert.strictEqual((await chamar('GET', '/api/v1/demandas', { token: chaveTudo })).status, 200);
  await chamar('POST', '/api/tokens/revoke/' + idConcurso, { token: dono });
  const r = await chamar('POST', '/mcp?token=' + encodeURIComponent(chaveConcurso), { corpo: { jsonrpc: '2.0', id: 1, method: 'tools/list' } });
  assert.strictEqual(r.status, 401);
});
