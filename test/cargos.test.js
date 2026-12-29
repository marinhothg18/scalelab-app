// Acessos por cargo (decisão do Thiago em 07/11/2026).
// 1. A regra do menu e da navegação (_podeVerPagina, no ScaleLab.html), cargo por cargo.
// 2. O servidor: o Sócio lê e grava o RH mas não o Financeiro; Meu Protocolo só a conta do Thiago.
const { test, before, after } = require('node:test');
const assert = require('node:assert');
const { spawn } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
const vm = require('vm');

const RAIZ = path.join(__dirname, '..');

// ── 1. regra da tela ──
function regraDaTela(rituais) {
  const html = fs.readFileSync(path.join(RAIZ, 'public', 'ScaleLab.html'), 'utf8');
  const ini = html.indexOf('var PROTOCOLO_DONO_ID');
  const fim = html.indexOf('function goTo(', ini);
  assert.ok(ini > 0 && fim > ini, 'achei a regra no ScaleLab.html');
  const ctx = { g: (k, d) => (k === 'rituais' ? rituais : d), tmxEhTmx: () => true, currentUser: null };
  vm.createContext(ctx);
  vm.runInContext(html.slice(ini, fim), ctx);
  return ctx;
}
const PAGINAS = ['dashboard', 'task', 'criativos', 'rituais', 'arquivos', 'metricas', 'adsmetrics', 'funis', 'adlibrary', 'chat',
  'gestao', 'financeiro', 'configuracoes', 'protocolo'];
const ve = (r, u) => PAGINAS.filter(p => r._podeVerPagina(p, u));

test('menu e navegação seguem o cargo', () => {
  const r = regraDaTela([{ id: 'r1', participantes: ['Ana Editora'] }]);
  const todos = ['dashboard', 'task', 'criativos', 'rituais', 'arquivos', 'adlibrary', 'chat'];
  assert.deepStrictEqual(ve(r, { cargo: 'Diretoria', email: 'thiago@axcend.com' }), PAGINAS, 'o Thiago vê tudo');
  assert.deepStrictEqual(ve(r, { cargo: 'Diretoria', email: 'outro@tmx.com' }), PAGINAS.filter(p => p !== 'protocolo'), 'outro Dono não vê o Meu Protocolo');
  assert.deepStrictEqual(ve(r, { id: 'u1', cargo: 'Diretoria', email: 'thiago@outro-dominio.com' }), PAGINAS, 'a conta u1 é a do Thiago, com qualquer e-mail');
  assert.deepStrictEqual(ve(r, { cargo: 'Sócio' }), PAGINAS.filter(p => !['financeiro', 'configuracoes', 'protocolo'].includes(p)), 'Sócio: tudo menos Financeiro, Configurações e Protocolo');
  assert.deepStrictEqual(ve(r, { cargo: 'Gestor de Tráfego' }), [...todos, 'metricas', 'adsmetrics', 'funis'].sort((a, b) => PAGINAS.indexOf(a) - PAGINAS.indexOf(b)));
  assert.deepStrictEqual(ve(r, { cargo: 'Gestor de Projeto' }), PAGINAS.filter(p => !['gestao', 'financeiro', 'configuracoes', 'protocolo'].includes(p)), 'Gestor de Projeto: tudo da operação, sem Gestão, Financeiro e Configurações');
  assert.strictEqual(r._podeMexerNaMeta({ cargo: 'Gestor de Projeto' }), false, 'não pausa campanha nem muda orçamento');
  assert.deepStrictEqual(ve(r, { cargo: 'Expert', projetos: ['DEBORA'] }).sort(), ['adsmetrics', 'funis'], 'Expert: só o Resumo da Análise de tráfego e o projeto dela');
  assert.strictEqual(r._podeMexerNaMeta({ cargo: 'Expert' }), false);
  assert.deepStrictEqual(ve(r, { cargo: 'Copy' }), [...todos, 'funis'].sort((a, b) => PAGINAS.indexOf(a) - PAGINAS.indexOf(b)), 'Copy: sem Tráfego e Análise, com Projetos');
  assert.deepStrictEqual(ve(r, { cargo: 'Editor', nome: 'Ana Editora' }), todos, 'Editor num ritual: vê Rituais, sem Projetos');
  assert.deepStrictEqual(ve(r, { cargo: 'Editor', nome: 'Beto' }), todos.filter(p => p !== 'rituais'), 'Editor em nenhum ritual: sem Rituais');
  assert.strictEqual(r._nomeCargo('Diretoria'), 'Dono');
  assert.strictEqual(r._nomeCargo('Copy'), 'Copy');
  // fora da TMX o Meu Protocolo não existe, nem pro Thiago
  const cliente = regraDaTela([]);
  cliente.tmxEhTmx = () => false;
  assert.strictEqual(cliente._podeVerPagina('protocolo', { cargo: 'Diretoria', email: 'thiago@axcend.com' }), false);
});

// ── 2. servidor ──
let dir, srv, base, log = '';
const espera = ms => new Promise(r => setTimeout(r, ms));
async function ate(cond, ms, oQue) {
  const fim = Date.now() + ms;
  for (;;) {
    try { if (await cond()) return; } catch (e) {}
    if (Date.now() > fim) throw new Error('demorou demais: ' + oQue + '\n' + log.slice(-3000));
    await espera(150);
  }
}
async function chamar(metodo, caminho, { token, corpo } = {}) {
  const headers = {};
  if (token) headers.Authorization = 'Bearer ' + token;
  if (corpo !== undefined) headers['Content-Type'] = 'application/json';
  const r = await fetch(base + caminho, { method: metodo, headers, body: corpo !== undefined ? JSON.stringify(corpo) : undefined });
  let dados = null;
  try { dados = await r.json(); } catch (e) {}
  return { status: r.status, dados };
}
before(async () => {
  dir = fs.mkdtempSync(path.join(process.env.TMPDIR || os.tmpdir(), 'tmx-cargos-'));
  const porta = 45000 + Math.floor(Math.random() * 2000);
  base = 'http://127.0.0.1:' + porta;
  srv = spawn(process.execPath, [path.join(RAIZ, 'server.js')], {
    cwd: RAIZ, env: { PATH: process.env.PATH, HOME: process.env.HOME, PORT: String(porta), TMX_DATA_DIR: dir }, stdio: ['ignore', 'pipe', 'pipe']
  });
  srv.stdout.on('data', b => { log += b; });
  srv.stderr.on('data', b => { log += b; });
  await ate(async () => (await fetch(base + '/api/ping')).ok, 20000, 'servidor subir');
});
after(async () => {
  if (srv && srv.exitCode === null) { srv.kill('SIGTERM'); await Promise.race([new Promise(r => srv.once('exit', r)), espera(10000)]); }
  if (dir) fs.rmSync(dir, { recursive: true, force: true });
});

test('o servidor guarda RH, Financeiro e Meu Protocolo pelo cargo', async () => {
  const tmx = (await chamar('POST', '/api/auth/login', { corpo: { email: 'thiago@axcend.com', senha: 'axcend2026' } })).dados.token;
  assert.ok(tmx, log.slice(-1500));
  const agora = Date.now();
  const novos = [
    { id: 'u-socio', nome: 'Sócio Teste', email: 'socio@tmx.test', senha: 'senha-socio-1', cargo: 'Sócio', ativo: true, _updatedAt: agora },
    { id: 'u-copy', nome: 'Copy Teste', email: 'copy@tmx.test', senha: 'senha-copy-1', cargo: 'Copy', ativo: true, _updatedAt: agora },
    { id: 'u-dono2', nome: 'Outro Dono', email: 'dono2@tmx.test', senha: 'senha-dono-1', cargo: 'Diretoria', ativo: true, _updatedAt: agora }
  ];
  assert.strictEqual((await chamar('PUT', '/api/store/sl_usuarios', { token: tmx, corpo: novos })).status, 200);
  assert.strictEqual((await chamar('PUT', '/api/store/sl_rh_colaboradores', { token: tmx, corpo: [{ id: 'c1', nome: 'Fulano', salario: 5000, _updatedAt: agora }] })).status, 200);
  assert.strictEqual((await chamar('PUT', '/api/store/sl_fin_contas', { token: tmx, corpo: [{ id: 'f1', nome: 'Conta', _updatedAt: agora }] })).status, 200);
  assert.strictEqual((await chamar('PUT', '/api/store/sl_protocolo', { token: tmx, corpo: { dia: 'teste' } })).status, 200);
  const entrar = async (email, senha) => (await chamar('POST', '/api/auth/login', { corpo: { email, senha } })).dados.token;
  const socio = await entrar('socio@tmx.test', 'senha-socio-1');
  const copy = await entrar('copy@tmx.test', 'senha-copy-1');
  const dono2 = await entrar('dono2@tmx.test', 'senha-dono-1');
  assert.ok(socio && copy && dono2, 'os três entram');

  const s = (await chamar('GET', '/api/store', { token: socio })).dados;
  assert.ok(Array.isArray(s.sl_rh_colaboradores), 'Sócio vê o RH');
  assert.ok(!('sl_fin_contas' in s), 'Sócio não vê o Financeiro');
  assert.ok(!('sl_protocolo' in s), 'Sócio não vê o Meu Protocolo');
  assert.strictEqual((await chamar('PUT', '/api/store/sl_rh_feedbacks', { token: socio, corpo: [{ id: 'fb1', _updatedAt: agora }] })).status, 200, 'Sócio grava no RH');
  assert.strictEqual((await chamar('PUT', '/api/store/sl_fin_contas', { token: socio, corpo: [{ id: 'f2', _updatedAt: agora }] })).status, 403, 'Sócio não grava no Financeiro');

  const c = (await chamar('GET', '/api/store', { token: copy })).dados;
  assert.ok(!('sl_rh_colaboradores' in c) && !('sl_fin_contas' in c) && !('sl_protocolo' in c), 'Copy não vê RH, Financeiro nem Protocolo');
  assert.strictEqual((await chamar('PUT', '/api/store/sl_rh_feedbacks', { token: copy, corpo: [{ id: 'fb2', _updatedAt: agora }] })).status, 403);

  const d2 = (await chamar('GET', '/api/store', { token: dono2 })).dados;
  assert.ok(Array.isArray(d2.sl_fin_contas) && Array.isArray(d2.sl_rh_colaboradores), 'outro Dono vê Financeiro e RH');
  assert.ok(!('sl_protocolo' in d2), 'outro Dono não vê o Meu Protocolo');
  assert.strictEqual((await chamar('PUT', '/api/store/sl_protocolo', { token: dono2, corpo: { dia: 'x' } })).status, 403);

  const t = (await chamar('GET', '/api/store', { token: tmx })).dados;
  assert.ok(t.sl_protocolo && Array.isArray(t.sl_fin_contas), 'o Thiago vê tudo, inclusive o Meu Protocolo');
  // a Auditoria IA só pergunta se a chave da IA existe; a chave nunca vai pro navegador
  assert.strictEqual((await chamar('GET', '/api/ia/chave-status')).status, 401);
  const st = await chamar('GET', '/api/ia/chave-status', { token: copy });
  assert.strictEqual(st.status, 200);
  assert.deepStrictEqual(Object.keys(st.dados), ['ligada']);
  const up = (await chamar('GET', '/api/updates/0', { token: socio })).dados;
  assert.ok(up.data && !('sl_fin_contas' in up.data) && 'sl_rh_colaboradores' in up.data, 'a sincronização segue a mesma regra');
});

test('gestor de projeto: opera todos os projetos, sem Financeiro, RH, equipe nem Meta', async () => {
  const html = fs.readFileSync(path.join(RAIZ, 'public', 'ScaleLab.html'), 'utf8');
  const ctx = { currentUser: null, STATUS_PIPELINE: { A: 1, B: 2 } }; vm.createContext(ctx);
  const ini = html.indexOf('function _ehGestor('), per = html.indexOf('function getCargoPermissions('), fim = html.indexOf('\n}\n', per);
  vm.runInContext(html.slice(ini, html.indexOf('\n', ini)) + '\n' + html.slice(per, fim + 2), ctx);
  const p = ctx.getCargoPermissions('Gestor de Projeto');
  assert.deepStrictEqual([p.canSeeAllDemandas, p.canCreate, p.canDelete, p.canSeeApenasDir, p.canAccessConfig, p.allowedStatuses.length], [true, true, false, false, false, 2]);
  assert.strictEqual(ctx.getCargoPermissions('Copy').canSeeAllDemandas, false);
  assert.match(html, /<option value="Gestor de Projeto">/, 'dá pra escolher o cargo no cadastro');
  assert.match(html, /<option value="Expert">/, 'e o de Expert também');

  const dono = (await chamar('POST', '/api/auth/login', { corpo: { email: 'thiago@axcend.com', senha: 'axcend2026' } })).dados.token;
  const agora = Date.now();
  assert.strictEqual((await chamar('PUT', '/api/store/sl_usuarios', { token: dono, corpo: [
    { id: 'u-gp', nome: 'Gestora de Projeto', email: 'gp@tmx.test', senha: 'senha-gp-12', cargo: 'Gestor de Projeto', ativo: true, _updatedAt: agora },
    { id: 'u-gt', nome: 'Gestor Trafego', email: 'gt@tmx.test', senha: 'senha-gt-12', cargo: 'Gestor de Tráfego', ativo: true, _updatedAt: agora }] })).status, 200);
  const gp = (await chamar('POST', '/api/auth/login', { corpo: { email: 'gp@tmx.test', senha: 'senha-gp-12' } })).dados.token;
  const gt = (await chamar('POST', '/api/auth/login', { corpo: { email: 'gt@tmx.test', senha: 'senha-gt-12' } })).dados.token;
  assert.ok(gp && gt);
  const st = async (token, metodo, rota, corpo) => (await chamar(metodo, rota, { token, corpo })).status;
  // os números e a operação dos projetos abrem pra ele; pro Gestor de Tráfego continuam fechados
  for (const rota of ['/api/regras', '/api/recuperacao', '/api/projeto/reembolsos?projeto=X&de=2026-12-01&ate=2026-12-02']) {
    assert.notStrictEqual(await st(gp, 'GET', rota), 403, rota);
    assert.strictEqual(await st(gt, 'GET', rota), 403, rota);
  }
  // o que não é dele
  const s = (await chamar('GET', '/api/store', { token: gp })).dados;
  assert.ok(!('sl_fin_contas' in s) && !('sl_rh_colaboradores' in s) && !('sl_protocolo' in s));
  assert.strictEqual(await st(gp, 'GET', '/api/fin/resultado?de=2026-12-01&ate=2026-12-02'), 403, 'Financeiro');
  assert.strictEqual(await st(gp, 'PUT', '/api/store/sl_rh_feedbacks', [{ id: 'x1', _updatedAt: agora }]), 403, 'RH');
  assert.strictEqual(await st(gp, 'POST', '/api/meta/status', { nivel: 'campanha', id: '1', status: 'PAUSED' }), 403, 'pausar campanha');
  assert.strictEqual(await st(gp, 'POST', '/api/meta/orcamento', { nivel: 'campanha', id: '1', valor: 10 }), 403, 'orçamento');
  // não muda o próprio cargo nem mexe na conta dos outros
  await chamar('PUT', '/api/store/sl_usuarios', { token: gp, corpo: [{ id: 'u-gp', cargo: 'Diretoria', _updatedAt: Date.now() + 5000 }, { id: 'u-gt', ativo: false, _updatedAt: Date.now() + 5000 }] });
  const us = (await chamar('GET', '/api/store', { token: dono })).dados.sl_usuarios;
  assert.strictEqual(us.find(u => u.id === 'u-gp').cargo, 'Gestor de Projeto');
  assert.strictEqual(us.find(u => u.id === 'u-gt').ativo, true);
});
