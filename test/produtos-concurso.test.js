// Produtos do Kalebe que vendiam sem projeto (29/12/2026, pedido do Thiago): entram no cadastro do CONCURSO uma vez só, sem
// mexer no que já estava lá. A venda antiga passa a contar no projeto, e a dos outros projetos fica onde estava.
const { test, before, after } = require('node:test');
const assert = require('node:assert');
const { spawn } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const RAIZ = path.join(__dirname, '..');
const espera = ms => new Promise(r => setTimeout(r, ms));
let srv, dir, base, log = '', dono, antes;
const ate = async (c, ms, o) => { const f = Date.now() + ms; for (;;) { try { if (await c()) return; } catch (e) {} if (Date.now() > f) throw new Error('demorou: ' + o + '\n' + log.slice(-1500)); await espera(100); } };
const api = async (m, r, corpo) => (await fetch(base + r, { method: m, headers: Object.assign({ 'Content-Type': 'application/json' }, dono ? { Authorization: 'Bearer ' + dono } : {}), body: corpo ? JSON.stringify(corpo) : undefined })).json();
const subir = async () => {
  log = '';
  const porta = 57100 + Math.floor(Math.random() * 1500); base = 'http://127.0.0.1:' + porta;
  srv = spawn(process.execPath, [path.join(RAIZ, 'server.js')], { cwd: RAIZ, env: { PATH: process.env.PATH, HOME: process.env.HOME, PORT: String(porta), TMX_DATA_DIR: dir, SPY_BUSCADOR: 'desligado' }, stdio: ['ignore', 'pipe', 'pipe'] });
  srv.stdout.on('data', b => { log += b; }); srv.stderr.on('data', b => { log += b; });
  await ate(async () => (await fetch(base + '/api/ping')).ok, 20000, 'servidor subir');
};
const descer = async () => { srv.kill('SIGTERM'); await Promise.race([new Promise(r => srv.once('exit', r)), espera(8000)]); };
const entrar = async () => { dono = ''; dono = (await api('POST', '/api/auth/login', { email: 'thiago@axcend.com', senha: 'axcend2026' })).token; assert.ok(dono); };
const hoje = () => new Date(Date.now() - 3 * 3600000).toISOString().slice(0, 10);
const vendas = async p => (await api('GET', '/api/projeto/vendas?projeto=' + encodeURIComponent(p) + '&de=' + hoje() + '&ate=' + hoje())).vendas.map(v => v.produto).sort();
const cadastro = async () => (await api('GET', '/api/produtos')).lista;

before(async () => {
  dir = fs.mkdtempSync(path.join(process.env.TMPDIR || os.tmpdir(), 'tmx-prodconc-'));
  const funil = (id, nome, projeto) => ({ id, nome, projeto, fontes: [], ligacoes: [], etapas: [], _updatedAt: Date.now() });
  fs.writeFileSync(path.join(dir, 'db.json'), JSON.stringify({ store: {
    sl_produtos: { lista: [{ id: 'p1', nome: 'Método Ampulheta', apelidos: [], projeto: 'PROJETO DEBORA', papel: 'principal', ofertas: [] },
      { id: 'p2', nome: 'lives semanais', apelidos: [], projeto: 'PROJETO DEBORA', papel: 'bump', ofertas: [] }] },
    sl_funis: [funil('f1', 'Prosperidade', 'PROJETO DEBORA'), funil('f2', 'KALEBE', 'CONCURSO')] },
    timestamps: {}, api_tokens: [], api_logs: [], sessions: [] }));
  await subir();
  await entrar();
  const url = new URL((await api('POST', '/api/integracoes/vendas/gerar-token')).urlWebhook, base).pathname;
  for (const [id, nome] of [['V1', 'Dossiê do seu Concurso'], ['V2', 'Método Ampulheta'], ['V3', 'Curso Desconhecido']])
    await api('POST', url, { id, status: 'paid', product: { name: nome }, customer: { name: 'Fulana', email: id + '@exemplo.com' }, transaction: { total_price: 49700, payment_method: 'pix', payment_status: 'paid' } });
  antes = [await vendas('CONCURSO'), await vendas('PROJETO DEBORA')];
  await ate(() => /\[PRODUTOS\] cadastrados/.test(log), 45000, 'o cadastro dos produtos');
  await ate(() => /sessões derrubadas/.test(log), 40000, 'a rotina das sessões');
  await entrar();
});
after(() => { if (srv && srv.exitCode === null) srv.kill('SIGKILL'); try { fs.rmSync(dir, { recursive: true, force: true }); } catch (e) {} });

test('a venda sem projeto passa a contar no CONCURSO, e as outras ficam onde estavam', async () => {
  assert.deepStrictEqual(antes, [[], ['Método Ampulheta']], 'antes, o Dossiê não era de projeto nenhum');
  assert.deepStrictEqual(await vendas('CONCURSO'), ['Dossiê do seu Concurso']);
  assert.deepStrictEqual(await vendas('PROJETO DEBORA'), ['Método Ampulheta']);
});

test('o que já estava no cadastro não muda', async () => {
  const l = await cadastro();
  assert.deepStrictEqual(l.slice(0, 2).map(p => [p.id, p.nome, p.projeto, p.papel]), [['p1', 'Método Ampulheta', 'PROJETO DEBORA', 'principal'], ['p2', 'lives semanais', 'PROJETO DEBORA', 'bump']]);
  assert.deepStrictEqual(l.slice(2).map(p => [p.nome, p.projeto, p.papel]), ['Dossiê do seu Concurso', 'Apostilai - mensal', 'Apostilai PRF', 'Zap Concursos'].map(n => [n, 'CONCURSO', 'upsell']));
});

test('roda uma vez só: produto tirado depois não volta', async () => {
  const l = (await cadastro()).filter(p => p.nome !== 'Zap Concursos');
  assert.strictEqual((await api('POST', '/api/produtos', { lista: l })).ok, true);
  await descer(); await subir();
  await espera(28000);
  assert.ok(!/\[PRODUTOS\]/.test(log), log.slice(-800));
  await entrar();
  assert.deepStrictEqual((await cadastro()).map(p => p.nome), l.map(p => p.nome));
});
