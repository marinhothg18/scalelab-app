// Travas do Claude na Meta (25/12/2026, pedido do Thiago): o token só mexe nas campanhas de um projeto, o orçamento sobe no
// máximo 25% por dia somando tudo, e o lance muda no máximo R$ 10, uma vez a cada 24 horas. A tela continua sem limite.
// A Meta aqui é falsa. O histórico dela vem no formato visto na conta de verdade, e as contas são em dólar como as dele.
const { test, before, after, beforeEach } = require('node:test');
const assert = require('node:assert');
const { spawn } = require('child_process');
const http = require('http');
const fs = require('fs');
const os = require('os');
const path = require('path');

const RAIZ = path.join(__dirname, '..');
const TOKEN = 'EAAtokenDasTravasDoClaude1234567890abcdefghijklmnopqrstuvwxyz';
const espera = ms => new Promise(r => setTimeout(r, ms));
const ate = async (cond, ms, oQue) => { const fim = Date.now() + ms; for (;;) { try { if (await cond()) return; } catch (e) {} if (Date.now() > fim) throw new Error('demorou demais: ' + oQue + '\n' + log.slice(-1500)); await espera(150); } };
const H = 3600000;
const inicioDoDia = () => Date.parse(new Date(Date.now() - 3 * H).toISOString().slice(0, 10) + 'T00:00:00-03:00');
const hojeCedo = () => Math.max(inicioDoDia(), Date.now() - 60000);

let meta, srv, dir, base, log = '', dono, api, apiId, gravacoes = [], atividades = [], erroAtividades = false, recusarId = '';
const objetos = {};
function resetar() {
  Object.keys(objetos).forEach(k => delete objetos[k]);
  const on = { status: 'ACTIVE', effective_status: 'ACTIVE' };
  Object.assign(objetos, {
    // conta 222 (dólar) é dividida por dois projetos: quem separa é o nome da campanha
    '100': { id: '100', name: 'CBO 1.1.3 | CONCURSO | AD437', ...on, daily_budget: '10000', bid_strategy: 'LOWEST_COST_WITH_BID_CAP', account_id: '222' },
    '101': { id: '101', name: '01', campaign_id: '100', ...on, bid_amount: '3000', account_id: '222' },
    '102': { id: '102', name: 'AD437.HK1', campaign_id: '100', adset_id: '101', ...on, account_id: '222' },
    '200': { id: '200', name: 'CBO 1.1.3 | EMG | AD36', ...on, daily_budget: '3000', bid_strategy: 'LOWEST_COST_WITH_BID_CAP', account_id: '222' },
    '201': { id: '201', name: '01 EMG', campaign_id: '200', ...on, bid_amount: '3000', account_id: '222' },
    '202': { id: '202', name: 'AD36', campaign_id: '200', adset_id: '201', ...on, account_id: '222' },
    // conta 111 (real), só do CONCURSO: meta de custo com dois conjuntos, e um ABO
    '300': { id: '300', name: 'Meta de custo', ...on, daily_budget: '20000', bid_strategy: 'COST_CAP', account_id: '111' },
    '301': { id: '301', name: 'Frio', campaign_id: '300', ...on, bid_amount: '4000', account_id: '111' },
    '302': { id: '302', name: 'Quente', campaign_id: '300', ...on, bid_amount: '4000', account_id: '111' },
    '400': { id: '400', name: 'ABO', ...on, account_id: '111' },
    '401': { id: '401', name: 'Conjunto ABO', campaign_id: '400', ...on, daily_budget: '8000', bid_strategy: 'LOWEST_COST_WITHOUT_CAP', account_id: '111' },
    // conta 333 não está em projeto nenhum
    '500': { id: '500', name: 'CONCURSO em conta solta', ...on, daily_budget: '5000', account_id: '333' }
  });
}
const CONTAS = [['111', 'BRL'], ['222', 'USD'], ['333', 'BRL']].map(([c, currency]) => ({ id: 'act_' + c, account_id: c, name: 'Conta ' + c, account_status: 1, currency, timezone_name: 'America/Sao_Paulo' }));
const pago = (k, v) => ({ type: 'payment_amount', currency: 'USD', [k]: v, additional_value: 'Per day' });
const evOrc = (conta, id, de, para, em) => ({ conta, event_type: objetos[id].campaign_id ? 'update_ad_set_budget' : 'update_campaign_budget', event_time: new Date(em).toISOString(), object_id: id, extra_data: JSON.stringify({ old_value: pago('old_value', de), new_value: pago('new_value', para) }) });
const evLance = (conta, id, em) => ({ conta, event_type: 'update_ad_set_bidding', event_time: new Date(em).toISOString(), object_id: id, extra_data: JSON.stringify({ old_value: 'BID_CAP', new_value: 'BID_CAP' }) });

function falsa(req, res) {
  const u = new URL(req.url, 'http://x'), p = u.pathname.replace(/^\/v[\d.]+\//, '');
  const ok = o => { res.setHeader('Content-Type', 'application/json'); res.end(JSON.stringify(o)); };
  if (req.method === 'POST') {
    let corpo = ''; req.on('data', b => { corpo += b; });
    req.on('end', () => {
      const { access_token, ...campos } = Object.fromEntries(new URLSearchParams(corpo));
      if (recusarId === p) { res.statusCode = 400; return ok({ error: { code: 1487, error_user_msg: 'Lance recusado pela Meta.' } }); }
      gravacoes.push({ id: p, campos }); if (objetos[p]) Object.assign(objetos[p], campos, campos.status ? { effective_status: campos.status } : {});
      ok({ success: true });
    });
    return;
  }
  if (p === 'me/permissions') return ok({ data: ['ads_read', 'ads_management'].map(permission => ({ permission, status: 'granted' })) });
  if (p === 'me/adaccounts') return ok({ data: CONTAS });
  if (p === 'me') return ok({ id: '77', name: 'Pessoa Exemplo' });
  let m = p.match(/^act_(\d+)\/activities$/);
  if (m) { if (erroAtividades) { res.statusCode = 500; return ok({ error: { code: 2, message: 'instável' } }); } return ok({ data: atividades.filter(a => a.conta === m[1]) }); }
  m = p.match(/^act_(\d+)\/campaigns$/); if (m) return ok({ data: Object.values(objetos).filter(o => !o.campaign_id && o.account_id === m[1]) });
  m = p.match(/^act_(\d+)\/adsets$/); if (m) return ok({ data: Object.values(objetos).filter(o => o.campaign_id && !o.adset_id && o.account_id === m[1]) });
  m = p.match(/^(\d+)\/adsets$/); if (m) return ok({ data: Object.values(objetos).filter(o => o.campaign_id === m[1] && !o.adset_id) });
  m = p.match(/^(\d+)\/ads$/); if (m) return ok({ data: Object.values(objetos).filter(o => o.campaign_id === m[1] && o.adset_id) });
  if (objetos[p]) return ok(objetos[p]);
  ok({ data: [] });
}
async function chamar(metodo, c, { token, corpo } = {}) {
  const headers = {}; if (token) headers.Authorization = 'Bearer ' + token; if (corpo !== undefined) headers['Content-Type'] = 'application/json';
  const r = await fetch(base + c, { method: metodo, headers, body: corpo !== undefined ? JSON.stringify(corpo) : undefined });
  let dados = null; try { dados = await r.json(); } catch (e) {}
  return { status: r.status, dados };
}
const mcp = async (method, params) => (await chamar('POST', '/mcp?token=' + api, { corpo: { jsonrpc: '2.0', id: 1, method, params } })).dados;
const usar = async (name, args) => { const r = await mcp('tools/call', { name, arguments: args }); return r.result ? { erro: !!r.result.isError, texto: r.result.content[0].text } : { erro: true, texto: r.error.message }; };
const ARQ = () => path.join(dir, 'db.json');
const mexerNoBanco = fn => { const d = JSON.parse(fs.readFileSync(ARQ(), 'utf8')); fn(d); fs.writeFileSync(ARQ(), JSON.stringify(d)); };
const recusou = async (r, re) => { r = await r; assert.ok(r.erro, 'era pra recusar: ' + r.texto); assert.match(r.texto, re); assert.strictEqual(gravacoes.length, 0, 'nada pode ir pra Meta'); };
const mudou = async (r, ...esperado) => { r = await r; assert.ok(!r.erro, r.texto); assert.deepStrictEqual(gravacoes, esperado); gravacoes = []; return r.texto; };
const orc = (id, valor, valor_atual, mais) => usar('mudar_orcamento', { nivel: 'campanha', id, valor, valor_atual, ...mais });
const lance = (id, valor, lance_atual, mais) => usar('mudar_lance', { nivel: 'conjunto', id, valor, lance_atual, ...mais });

before(async () => {
  resetar();
  meta = await new Promise(r => { const s = http.createServer(falsa).listen(0, '127.0.0.1', () => r(s)); });
  dir = fs.mkdtempSync(path.join(process.env.TMPDIR || os.tmpdir(), 'tmx-travas-'));
  const porta = 59000 + Math.floor(Math.random() * 2000);
  base = 'http://127.0.0.1:' + porta;
  srv = spawn(process.execPath, [path.join(RAIZ, 'server.js')], { cwd: RAIZ, env: { PATH: process.env.PATH, HOME: process.env.HOME, PORT: String(porta), TMX_DATA_DIR: dir, META_API_BASE_TESTE: 'http://127.0.0.1:' + meta.address().port + '/v25.0' } });
  srv.stdout.on('data', b => { log += b; }); srv.stderr.on('data', b => { log += b; });
  await ate(async () => (await fetch(base + '/api/ping')).ok, 20000, 'servidor subir');
  await ate(() => /sessões derrubadas/.test(log), 40000, 'a rotina das sessões rodar');
  dono = (await chamar('POST', '/api/auth/login', { corpo: { email: 'thiago@axcend.com', senha: 'axcend2026' } })).dados.token;
  // cotação guardada, pro teste não depender da internet (com internet, vale a do Banco Central)
  await ate(() => fs.existsSync(path.join(dir, 'pessoas.sqlite')), 20000, 'a base de pessoas abrir');
  const { DatabaseSync } = require('node:sqlite');
  const pes = new DatabaseSync(path.join(dir, 'pessoas.sqlite')); pes.exec('PRAGMA busy_timeout=5000');
  pes.prepare('INSERT OR REPLACE INTO cambio(moeda, dia, valor, fechamento, em) VALUES(?,?,?,1,?)').run('USD', new Date(Date.now() - 5 * 24 * H).toISOString().slice(0, 10), 5, Date.now()); pes.close();
  assert.strictEqual((await chamar('POST', '/api/meta/conexao', { token: dono, corpo: { token: TOKEN } })).status, 200);
  for (const corpo of [{ projeto: 'CONCURSO', contas: ['111', '222'], regra: 'concurso' }, { projeto: 'ELOISA', contas: ['222'], regra: 'emg' }])
    assert.strictEqual((await chamar('POST', '/api/projeto/config', { token: dono, corpo })).status, 200);
  api = (await chamar('POST', '/api/tokens/generate', { token: dono, corpo: { nome: 'Tráfego' } })).dados.token;
  apiId = (await chamar('GET', '/api/tokens/list', { token: dono })).dados.find(t => t.nome === 'Tráfego').id;
});
after(async () => {
  if (srv && srv.exitCode === null) { srv.kill('SIGTERM'); await Promise.race([new Promise(r => srv.once('exit', r)), espera(10000)]); }
  if (dir) fs.rmSync(dir, { recursive: true, force: true });
  if (meta) meta.close();
});
// cada teste começa com a Meta do zero e sem mudança registrada hoje
beforeEach(() => { resetar(); gravacoes = []; atividades = []; erroAtividades = false; recusarId = ''; if (dir) mexerNoBanco(d => { d.store.sl_auditlog = []; }); });

test('ligar a permissão pede o projeto', async () => {
  const ligar = corpo => chamar('POST', '/api/tokens/permissao/' + apiId, { token: dono, corpo });
  assert.deepStrictEqual((await chamar('GET', '/api/tokens/projetos', { token: dono })).dados.projetosMeta, ['CONCURSO', 'ELOISA']);
  assert.match((await ligar({ meta: true })).dados.error, /Escolha o projeto/);
  assert.match((await ligar({ meta: true, projeto: 'Outro' })).dados.error, /não tem conta da Meta/);
  const lista = async () => (await chamar('GET', '/api/tokens/list', { token: dono })).dados.find(t => t.id === apiId);
  assert.strictEqual((await lista()).podeMeta, false);
  assert.deepStrictEqual((await ligar({ meta: true, projeto: 'concurso' })).dados, { ok: true, podeMeta: true, projeto: 'CONCURSO' });
  assert.strictEqual((await lista()).metaProjeto, 'CONCURSO');
  const nomes = (await mcp('tools/list')).result.tools.map(t => t.name);
  for (const x of ['estrutura_da_campanha', 'pausar_ou_ativar', 'mudar_orcamento', 'mudar_lance']) assert.ok(nomes.includes(x), x);
  assert.match((await mcp('initialize', {})).result.instructions, /só mexe nas campanhas do projeto CONCURSO/);
});

test('token com a permissão de antes, sem projeto, não mexe até escolher um', async () => {
  mexerNoBanco(d => { delete d.api_tokens.find(t => t.id === apiId).metaProjeto; });
  await recusou(usar('pausar_ou_ativar', { nivel: 'campanha', id: '100', ativo: false }), /Falta escolher o projeto.*"Tráfego"/);
  assert.ok(!(await usar('estrutura_da_campanha', { campanha: '100' })).erro, 'ler continua');
  mexerNoBanco(d => { d.api_tokens.find(t => t.id === apiId).metaProjeto = 'CONCURSO'; });
});

test('só mexe em campanha do projeto do token', async (t) => {
  const NAO = /só mexe nas campanhas do projeto CONCURSO/;
  await t.test('campanha de outro projeto na mesma conta', async () => {
    await recusou(usar('pausar_ou_ativar', { nivel: 'campanha', id: '200', ativo: false }), NAO);
    await recusou(orc('200', 32, 30), NAO);
    await recusou(lance('201', 30.5, 30, { campanha: '200' }), NAO);
    await recusou(usar('pausar_ou_ativar', { nivel: 'anuncio', id: '202', ativo: false, campanha: '200' }), NAO);
  });
  await t.test('dizer que o conjunto é de uma campanha do projeto não engana', async () => {
    await recusou(usar('pausar_ou_ativar', { nivel: 'conjunto', id: '201', ativo: false, campanha: '100' }), NAO);
    await recusou(lance('201', 30.5, 30, { campanha: '100' }), NAO);
  });
  await t.test('conta fora de Projetos › Integrações', async () => { await recusou(usar('pausar_ou_ativar', { nivel: 'campanha', id: '500', ativo: false }), NAO); });
  await t.test('do projeto, pausa', async () => {
    await mudou(usar('pausar_ou_ativar', { nivel: 'anuncio', id: '102', ativo: false, campanha: '100' }), { id: '102', campos: { status: 'PAUSED' } });
  });
});

test('orçamento sobe no máximo 25% por dia, na moeda da conta', async (t) => {
  await t.test('passou de 25%: não vai, e diz até onde dá', async () => { await recusou(orc('100', 126, 100), /no máximo 25% por dia.*Começou hoje em US\$\s?100,00.*até US\$\s?125,00/); });
  await t.test('soma as mudanças do dia e baixar não devolve', async () => {
    assert.match(await mudou(orc('100', 110, 100), { id: '100', campos: { daily_budget: '11000' } }), /de US\$\s?100,00 para US\$\s?110,00 por dia/);
    await recusou(orc('100', 126, 110), /já subiu US\$\s?10,00.*até US\$\s?125,00/);
    await mudou(orc('100', 125, 110), { id: '100', campos: { daily_budget: '12500' } });
    await recusou(orc('100', 125.5, 125), /Hoje não sobe mais/);
    await mudou(orc('100', 70, 125), { id: '100', campos: { daily_budget: '7000' } });
    await recusou(orc('100', 71, 70), /Hoje não sobe mais/);
  });
  await t.test('o que mudaram no Gerenciador hoje conta', async () => {
    objetos['100'].daily_budget = '11000'; atividades = [evOrc('222', '100', 10000, 11000, hojeCedo())];
    await recusou(orc('100', 126, 110), /Começou hoje em US\$\s?100,00 e já subiu US\$\s?10,00/);
    await mudou(orc('100', 125, 110), { id: '100', campos: { daily_budget: '12500' } });
  });
  await t.test('a mesma mudança vista aqui e na Meta conta uma vez', async () => {
    await mudou(orc('100', 110, 100), { id: '100', campos: { daily_budget: '11000' } });
    atividades = [evOrc('222', '100', 10000, 11000, Date.now())];
    await mudou(orc('100', 125, 110), { id: '100', campos: { daily_budget: '12500' } });
  });
  await t.test('mudança de ontem e de outra campanha não contam', async () => {
    atividades = [evOrc('222', '100', 5000, 10000, inicioDoDia() - H), evOrc('222', '200', 1000, 3000, hojeCedo())];
    await mudou(orc('100', 125, 100), { id: '100', campos: { daily_budget: '12500' } });
  });
  await t.test('sem conseguir conferir o dia, não sobe; baixar continua', async () => {
    erroAtividades = true;
    await recusou(orc('100', 110, 100), /instável/);
    erroAtividades = false; atividades = [{ ...evOrc('222', '100', 1, 2, hojeCedo()), extra_data: '{"old_value":"x"}' }];
    await recusou(orc('100', 110, 100), /não consegui ler de quanto para quanto/);
    await recusou(orc('100', 49, 100), /até a metade/);
    await mudou(orc('100', 50, 100), { id: '100', campos: { daily_budget: '5000' } });
  });
  await t.test('duas ao mesmo tempo: só uma passa', async () => {
    const rs = await Promise.all([orc('100', 120, 100), orc('100', 121, 100)]);
    assert.strictEqual(rs.filter(r => !r.erro).length, 1); assert.strictEqual(gravacoes.length, 1);
  });
  await t.test('conjunto ABO tem o mesmo limite', async () => {
    const abo = (v, de) => usar('mudar_orcamento', { nivel: 'conjunto', id: '401', valor: v, valor_atual: de, campanha: '400' });
    await recusou(abo(101, 80), /até R\$\s?100,00/);
    await mudou(abo(100, 80), { id: '401', campos: { daily_budget: '10000' } });
  });
  await t.test('a tela continua sem limite', async () => {
    const r = await chamar('POST', '/api/meta/orcamento', { token: dono, corpo: { nivel: 'campanha', id: '100', valor: 300, de: 100 } });
    assert.strictEqual(r.status, 200, JSON.stringify(r.dados)); assert.deepStrictEqual(gravacoes, [{ id: '100', campos: { daily_budget: '30000' } }]);
  });
});

test('lance: até R$ 10 por vez, uma vez a cada 24 horas', async (t) => {
  await t.test('a estrutura mostra o lance e quando mudou, na moeda da conta', async () => {
    atividades = [evLance('222', '101', Date.now() - 30 * H)];
    const r = await usar('estrutura_da_campanha', { campanha: '100' });
    assert.ok(!r.erro, r.texto);
    assert.match(r.texto, /ativa · US\$\s?100,00 \(R\$\s?\d{3},\d\d\) por dia · conta em USD/);
    assert.match(r.texto, /Conjunto 01 \(id 101\).*limite de lance US\$\s?30,00 \(R\$\s?\d{3},\d\d\), última mudança em \d\d\/\d\d, \d\d:\d\d/);
    assert.match((await usar('estrutura_da_campanha', { campanha: '300' })).texto, /meta de custo R\$\s?40,00, sem mudança nos últimos 7 dias/);
    erroAtividades = true;
    assert.match((await usar('estrutura_da_campanha', { campanha: '300' })).texto, /meta de custo R\$\s?40,00, não consegui ler quando mudou/);
  });
  await t.test('muda, registra com o nome do token e trava por 24 horas', async () => {
    assert.match(await mudou(lance('101', 31, 30, { campanha: '100' }), { id: '101', campos: { bid_amount: '3100' } }), /Limite de lance de 01 mudou de US\$\s?30,00 para US\$\s?31,00/);
    const h = (await chamar('GET', '/api/meta/historico', { token: dono })).dados.itens;
    assert.ok(h.some(i => i.quem === 'Claude · token Tráfego' && /mudou o lance do conjunto 01 de US\$\s?30,00 para US\$\s?31,00/.test(i.texto)), JSON.stringify(h));
    await recusou(lance('101', 30, 31, { campanha: '100' }), /há menos de 24 horas/);
  });
  await t.test('mais de R$ 10 não vai: em dólar vale o equivalente', async () => {
    await recusou(lance('101', 35, 30, { campanha: '100' }), /no máximo R\$\s?10,00 por vez/);
    await recusou(lance('301', 50.01, 40, { campanha: '300' }), /no máximo R\$\s?10,00 por vez/);
    await mudou(lance('301', 50, 40, { campanha: '300' }), { id: '301', campos: { bid_amount: '5000' } });
  });
  await t.test('mudaram no Gerenciador há 3 horas: não vai; há 25, vai', async () => {
    atividades = [evLance('222', '101', Date.now() - 3 * H)];
    await recusou(lance('101', 31, 30, { campanha: '100' }), /há menos de 24 horas/);
    atividades = [evLance('222', '101', Date.now() - 25 * H), evLance('222', '201', Date.now() - H)];
    await mudou(lance('101', 31, 30, { campanha: '100' }), { id: '101', campos: { bid_amount: '3100' } });
  });
  await t.test('valor mudou depois da leitura, sem o valor lido, ou sem lance', async () => {
    await recusou(lance('101', 31, 29, { campanha: '100' }), /mudou na Meta depois da leitura.*US\$\s?30,00/);
    await recusou(lance('101', 31, undefined, { campanha: '100' }), /lance_atual/);
    await recusou(lance('401', 31, 30, { campanha: '400' }), /não usa limite de lance/);
    erroAtividades = true; await recusou(lance('101', 31, 30, { campanha: '100' }), /instável/);
  });
  await t.test('na campanha, muda os conjuntos juntos, e só se estiverem no mesmo lance', async () => {
    assert.match(await mudou(usar('mudar_lance', { nivel: 'campanha', id: '300', valor: 45, lance_atual: 40 }), { id: '301', campos: { bid_amount: '4500' } }, { id: '302', campos: { bid_amount: '4500' } }), /nos 2 conjuntos/);
    resetar(); mexerNoBanco(d => { d.store.sl_auditlog = []; }); objetos['302'].bid_amount = '4200';
    await recusou(usar('mudar_lance', { nivel: 'campanha', id: '300', valor: 45, lance_atual: 40 }), /lances diferentes/);
  });
  await t.test('a Meta recusou no meio: diz o que mudou e registra só isso', async () => {
    recusarId = '302';
    const r = await usar('mudar_lance', { nivel: 'campanha', id: '300', valor: 45, lance_atual: 40 });
    assert.ok(r.erro); assert.match(r.texto, /Mudei o lance de 1 dos 2 conjuntos \(Frio\).*Lance recusado/);
    assert.strictEqual(JSON.parse(fs.readFileSync(ARQ(), 'utf8')).store.sl_auditlog.filter(a => a.action === 'meta_conjunto_lance').length, 1);
  });
});

// 25/12/2026: o Thiago liberou a chave "Só o tráfego de um projeto" para o gestor mexer na Meta, só no projeto dela
test('chave só do tráfego com a permissão ligada', async (t) => {
  const completa = api, QUATRO = ['estrutura_da_campanha', 'mudar_lance', 'mudar_orcamento', 'pausar_ou_ativar'];
  const gestor = (await chamar('POST', '/api/tokens/generate', { token: dono, corpo: { nome: 'Gestor', escopo: 'trafego', projeto: 'CONCURSO' } })).dados.token;
  const id = (await chamar('GET', '/api/tokens/list', { token: dono })).dados.find(x => x.nome === 'Gestor').id;
  const ligar = corpo => chamar('POST', '/api/tokens/permissao/' + id, { token: dono, corpo });
  const nomes = async () => (await mcp('tools/list')).result.tools.map(x => x.name).sort();
  const NAO = /só abre as campanhas do projeto CONCURSO, e essa não é dele/;
  const semNome = async (r, re) => { r = await r; await recusou(r, re); assert.doesNotMatch(r.texto, /EMG|AD36|conta solta/, 'não pode dizer o nome da campanha dos outros'); };
  api = gestor;
  try {
    await t.test('nasce só lendo: 8 ferramentas, e as que mexem não rodam', async () => {
      assert.strictEqual((await nomes()).length, 8);
      await recusou(usar('pausar_ou_ativar', { nivel: 'campanha', id: '100', ativo: false }), /Ferramenta desconhecida/);
      await recusou(usar('estrutura_da_campanha', { campanha: '100' }), /Ferramenta desconhecida/);
    });
    await t.test('ligada, ganha só as 4 da Meta e diz de que projeto é', async () => {
      assert.deepStrictEqual((await ligar({ meta: true, projeto: 'ELOISA' })).dados, { ok: true, podeMeta: true, projeto: 'CONCURSO' });
      assert.deepStrictEqual(await nomes(), ['analise_da_campanha', 'caminho_do_anuncio', 'campanhas_da_meta', 'como_esta_hoje', 'criativos_que_vendem', 'quem_esta_ao_vivo', 'vendas_recentes', 'vsl_por_anuncio'].concat(QUATRO).sort());
      const i = (await mcp('initialize', {})).result.instructions;
      assert.match(i, /só nesse projeto/); assert.doesNotMatch(i, /Esta chave só lê/);
      // o resto da empresa continua fechado
      for (const n of ['listar_projetos', 'listar_arquivos', 'retencao_da_vsl', 'spy_listar_bibliotecas']) await recusou(usar(n, {}), /Ferramenta desconhecida/);
    });
    await t.test('campanha de outro projeto: não lê a estrutura, não mexe e não fica sabendo o nome', async () => {
      await semNome(usar('estrutura_da_campanha', { campanha: '200' }), NAO);
      await semNome(usar('estrutura_da_campanha', { campanha: '500' }), NAO);
      await semNome(usar('pausar_ou_ativar', { nivel: 'campanha', id: '200', ativo: false }), NAO);
      await semNome(orc('200', 32, 30), NAO);
      await semNome(lance('201', 30.5, 30, { campanha: '100' }), NAO);
      await semNome(usar('pausar_ou_ativar', { nivel: 'anuncio', id: '202', ativo: false, campanha: '100' }), NAO);
    });
    await t.test('no projeto dela: lê, pausa e muda, com o nome do token no registro', async () => {
      assert.match((await usar('estrutura_da_campanha', { campanha: '100' })).texto, /CBO 1\.1\.3 \| CONCURSO/);
      assert.match(await mudou(usar('pausar_ou_ativar', { nivel: 'anuncio', id: '102', ativo: false, campanha: '100' }), { id: '102', campos: { status: 'PAUSED' } }), /token Gestor/);
      await mudou(lance('101', 31, 30, { campanha: '100' }), { id: '101', campos: { bid_amount: '3100' } });
      await recusou(lance('101', 32, 31, { campanha: '100' }), /24 horas/);
    });
    await t.test('os 25% do dia são da campanha: somam com os do outro token', async () => {
      await recusou(orc('100', 126, 100), /no máximo 25% por dia/);
      api = completa; await mudou(orc('100', 115, 100), { id: '100', campos: { daily_budget: '11500' } });
      api = gestor; await recusou(orc('100', 126, 115), /até US\$\s?125,00/);
      await mudou(orc('100', 125, 115), { id: '100', campos: { daily_budget: '12500' } });
    });
    await t.test('desligou, volta a só ler na chamada seguinte', async () => {
      assert.strictEqual((await ligar({ meta: false })).status, 200);
      assert.strictEqual((await nomes()).length, 8);
      await recusou(usar('pausar_ou_ativar', { nivel: 'campanha', id: '100', ativo: false }), /Ferramenta desconhecida/);
    });
  } finally { api = completa; }
});
