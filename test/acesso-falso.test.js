// Acesso que não é clique de ninguém (18/12/2026, o Thiago: "não faz sentido... vê certinho onde tá marcando errado").
// Em 17/12 a Meta contou 162 cliques e o link que divide o tráfego contou 609: robô do Facebook, revisão de anúncio
// saindo de endereço da Meta e o Instagram carregando a página sozinho. Aqui o servidor sobe de verdade e um Chrome
// abre o quiz e uma página com o pixel, com e sem a marca da pré-carga.
const { test, before, after } = require('node:test');
const assert = require('node:assert');
const { spawn } = require('child_process');
const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');
const vm = require('vm');

const RAIZ = path.join(__dirname, '..');
const espera = ms => new Promise(r => setTimeout(r, ms));
const ate = async (cond, ms, oQue) => { const fim = Date.now() + ms; for (;;) { try { if (await cond()) return; } catch (e) {} if (Date.now() > fim) throw new Error('demorou demais: ' + oQue + '\n' + log.slice(-1500)); await espera(100); } };
const IG = 'Mozilla/5.0 (iPhone; CPU iPhone OS 27_2_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/24B156 Instagram 459.0.0.32.64 (iPhone18,2; iOS 27_2_1; pt_BR; pt; scale=3.00; 1320x2868; IABMV/1; 1137873095)';
const UA = {
  real: IG + ' Safari/604.1', pre: IG + ' NW/7 Safari/604.1',
  preAndroid: 'Mozilla/5.0 (Linux; Android 10; K; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/159.0.0.0 Mobile Safari/537.36 Instagram 459.1.0.56.68 Android (37/17; 450dpi; 1080x2340; samsung; SM-A576B; a57x; s5e8865; pt_BR; 1141578544; IABMV/1) NV/501',
  robo: 'facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)',
  celular: 'Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Mobile Safari/537.36',
  cubot: 'Mozilla/5.0 (Linux; Android 14; CUBOT P80) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Mobile Safari/537.36'
};
const sem = JSON.parse(fs.readFileSync(path.join(RAIZ, 'sementes', 'quizzes-eloisa-3.json'), 'utf8')).quizzes[0];
const HOJE = new Date(Date.now() - 3 * 3600000).toISOString().slice(0, 10);
let srv, dir, base, log = '', dono, pagina, paginaUrl, chrome, semChrome = '';

before(async () => {
  dir = fs.mkdtempSync(path.join(process.env.TMPDIR || os.tmpdir(), 'tmx-acessofalso-'));
  fs.writeFileSync(path.join(dir, 'db.json'), JSON.stringify({ store: { sl_redirecionadores: [
    { id: 'r1', slug: 'teste', nome: 'TESTE', ativo: true, destinos: [{ id: 'a', nome: 'A', url: 'https://a.exemplo/', peso: 1 }] }
  ] }, timestamps: {}, api_tokens: [], api_logs: [], sessions: [] }));
  const porta = 57000 + Math.floor(Math.random() * 1900); base = 'http://127.0.0.1:' + porta;
  srv = spawn(process.execPath, [path.join(RAIZ, 'server.js')], { cwd: RAIZ, env: { PATH: process.env.PATH, HOME: process.env.HOME, PORT: String(porta), TMX_DATA_DIR: dir, SPY_BUSCADOR: 'desligado' } });
  srv.stdout.on('data', b => { log += b; }); srv.stderr.on('data', b => { log += b; });
  await ate(() => /saída \(quizzes-eloisa-3/.test(log), 40000, 'as sementes do quiz');
  await ate(async () => (await fetch(base + '/q/' + sem.slug)).ok, 20000, 'o quiz abrir');
  dono = (await (await fetch(base + '/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ email: 'thiago@axcend.com', senha: 'axcend2026' }) })).json()).token;
  assert.ok(dono, log.slice(-1500));
  pagina = http.createServer((q, r) => { r.setHeader('Content-Type', 'text/html'); r.end('<!doctype html><body style="height:3000px"><button id="b">Assistir</button><script src="' + base + '/px.js" data-f="fnX" data-e="lp"></script></body>'); });
  await new Promise(ok => pagina.listen(0, '127.0.0.1', ok));
  paginaUrl = 'http://127.0.0.1:' + pagina.address().port + '/aula';
  try { chrome = await require('playwright-core').chromium.launch({ channel: 'chrome', headless: true }); } catch (e) { semChrome = 'sem Chrome neste computador'; }
});
after(async () => {
  if (chrome) await chrome.close();
  if (pagina) pagina.close();
  if (srv && srv.exitCode === null) { srv.kill('SIGTERM'); await Promise.race([new Promise(r => srv.once('exit', r)), espera(8000)]); }
  if (dir) fs.rmSync(dir, { recursive: true, force: true });
});
const pessoas = async () => (await (await fetch(base + '/api/quiz/stats?quiz=' + sem.id + '&de=' + HOJE + '&ate=' + HOJE, { headers: { Authorization: 'Bearer ' + dono } })).json()).abriram;
const aviso = (v, ua, ip) => fetch(base + '/api/quiz/evento', { method: 'POST', headers: Object.assign({ 'Content-Type': 'text/plain', 'User-Agent': ua }, ip ? { 'X-Forwarded-For': ip } : {}), body: JSON.stringify({ q: sem.id, v, e: 'ver', u: {} }) });
// abre num navegador e junta os avisos que a página mandou
async function abrir(url, ua, rota) {
  const ctx = await chrome.newContext({ userAgent: ua, viewport: { width: 390, height: 800 } }), p = await ctx.newPage(), avisos = [];
  p.on('request', r => { if (r.method() === 'POST' && r.url().endsWith(rota)) { try { const c = JSON.parse(r.postData()); avisos.push(c.e || c.tipo); } catch (e) {} } });
  await p.route(u => !/^http:\/\/127\.0\.0\.1/.test(String(u)), r => r.abort());
  await p.goto(url, { waitUntil: 'load' });
  return { ctx, p, avisos };
}

test('quiz: robô e revisão da Meta não viram pessoa; celular de verdade vira', async () => {
  const antes = await pessoas();
  await aviso('robo1', UA.robo, '187.10.0.1');
  await aviso('meta1', UA.celular, '173.252.83.4');
  await aviso('meta2', UA.celular, '2a03:2880:f2ff:1::1');
  await aviso('gente1', UA.celular, '187.10.0.1');
  await aviso('gente2', UA.cubot, '2804:29b8:50a8:ca1a::1');
  assert.strictEqual(await pessoas(), antes + 2);
});

test('quiz: pré-carga do Instagram só conta depois do toque', async t => {
  if (semChrome) return t.skip(semChrome);
  const antes = await pessoas(), url = base + '/q/' + sem.slug;
  const real = await abrir(url, UA.real, '/api/quiz/evento');
  await ate(() => real.avisos.length >= 2, 5000, 'os avisos do clique de verdade');
  assert.deepStrictEqual(real.avisos, ['ver', 'tela']);
  const pre = await abrir(url, UA.pre, '/api/quiz/evento'), preA = await abrir(url, UA.preAndroid, '/api/quiz/evento');
  await pre.p.waitForSelector('.qz-corpo *'); await preA.p.waitForSelector('.qz-corpo *'); await espera(600);
  assert.deepStrictEqual([pre.avisos, preA.avisos], [[], []], 'página carregada sozinha fica quieta');
  assert.strictEqual(await pessoas(), antes + 1);
  await pre.p.locator('[data-op], .qz-op').first().click();
  await ate(() => pre.avisos.includes('resp'), 5000, 'a resposta de quem tocou');
  assert.deepStrictEqual(pre.avisos.slice(0, 3), ['ver', 'tela', 'resp'], 'tocou: sai tudo, na ordem');
  await ate(async () => (await pessoas()) === antes + 2, 5000, 'a pessoa entrar na conta');
  for (const x of [real, pre, preA]) await x.ctx.close();
});

test('pixel: pré-carga não é visita; com o toque a visita entra', async t => {
  if (semChrome) return t.skip(semChrome);
  const real = await abrir(paginaUrl, UA.real, '/api/funil/evento');
  await ate(() => real.avisos.includes('entrou'), 5000, 'a visita de verdade');
  const pre = await abrir(paginaUrl, UA.pre, '/api/funil/evento');
  await pre.p.evaluate(() => scrollTo(0, 800)); await espera(600);
  assert.deepStrictEqual(pre.avisos, []);
  await pre.p.evaluate(() => scrollTo(0, 0)); await pre.p.click('#b');
  await ate(() => pre.avisos.includes('clique'), 5000, 'o clique');
  assert.deepStrictEqual(pre.avisos.slice(0, 2), ['entrou', 'clique']);
  // fechar sem tocar também não manda a saída
  const so = await abrir(paginaUrl, UA.pre, '/api/funil/evento');
  await so.p.goto('about:blank'); await espera(200);
  assert.deepStrictEqual(so.avisos, []);
  for (const x of [real, pre, so]) await x.ctx.close();
});

test('link que divide: todo mundo é levado, só clique de verdade entra na conta', async () => {
  const ir = (ua, ip) => fetch(base + '/r/teste?utm_source=fb', { redirect: 'manual', headers: { 'User-Agent': ua, 'X-Forwarded-For': ip || '187.10.0.9' } });
  for (const r of [await ir(UA.robo), await ir(UA.pre), await ir(UA.celular, '69.171.230.5'), await ir(UA.real), await ir(UA.celular)]) {
    assert.strictEqual(r.status, 302); assert.match(r.headers.get('location'), /^https:\/\/a\.exemplo\/\?utm_source=fb&tmx_t=teste&tmx_v=a/);
  }
  if (chrome) { await chrome.close(); chrome = null; }
  const saiu = new Promise(r => srv.once('exit', r)); srv.kill('SIGTERM'); await Promise.race([saiu, espera(10000)]);   // na parada ele grava o que está na fila
  const db = JSON.parse(fs.readFileSync(path.join(dir, 'db.json'), 'utf8'));
  assert.strictEqual(db.store.sl_ab_stats.filter(l => l.teste === 'teste').reduce((a, l) => a + l.sorteios, 0), 2);
});

test('motor: na pré-carga o tempo parado não leva pra oferta; depois do toque, leva', () => {
  const classe = () => ({ add() {}, remove() {}, toggle() {}, contains: () => false });
  const parte = () => ({ innerHTML: '', classList: classe(), querySelectorAll: () => [], querySelector: () => null });
  const ouv = {}, foi = [], env = [], rel = []; let n = 0;
  const topo = parte(), corpo = parte();
  const win = { navigator: { userAgent: UA.pre }, history: { pushState() {} }, location: { href: 'https://q.ex/q/x', replace: u => foi.push(u) },
    addEventListener(e, fn) { (ouv[e] = ouv[e] || []).push(fn); }, removeEventListener(e, fn) { ouv[e] = (ouv[e] || []).filter(f => f !== fn); } };
  const doc = { getElementById: () => ({}), createElement: () => ({}), head: { appendChild() {} }, defaultView: win, visibilityState: 'visible', addEventListener() {}, removeEventListener() {} };
  const raiz = { ownerDocument: doc, classList: classe(), style: { setProperty() {} }, querySelector: s => (s === '.qz-topo' ? topo : s === '.qz-corpo' ? corpo : null), querySelectorAll: () => [], contains: () => true, addEventListener() {}, removeEventListener() {}, innerHTML: '' };
  const window = {};
  vm.runInNewContext(fs.readFileSync(path.join(RAIZ, 'public', 'quiz-motor.js'), 'utf8'), { window, document: doc, setInterval: () => 0, clearInterval() {}, URL, URLSearchParams, Image: function () {},
    setTimeout: (fn, ms) => { rel.push({ id: ++n, fn, ms, vivo: true }); return n; }, clearTimeout: id => rel.forEach(r => { if (r.id === id) r.vivo = false; }) });
  const q = { id: 'q', slug: 'x', tema: {}, perfis: [], saida: { tempo: 30 }, telas: [{ id: 't0', blocos: [{ id: 'bt', tipo: 'botao', txt: 'Ir', acao: 'link', url: 'https://ex.com/aula' }] }] };
  window.QuizMotor.montar(raiz, q, { modo: 'vivo', vid: 'v1', parametros: '', enviar: tipo => env.push(tipo) });
  const armados = () => rel.filter(r => r.vivo && r.ms === 30000).length;
  (ouv.scroll || []).forEach(f => f());
  assert.deepStrictEqual([armados(), env.length], [0, 0], 'nem relógio nem aviso');
  ouv.pointerdown.slice().forEach(f => f());
  assert.strictEqual(armados(), 1); assert.strictEqual(env[0], 'ver');
  rel.filter(r => r.vivo && r.ms === 30000).forEach(r => r.fn()); rel.filter(r => r.ms === 80).forEach(r => r.fn());
  assert.strictEqual(foi.length, 1);
});
