// Números dos Resultados do quiz (18/12/2026, o Thiago mandou o print de 17/12: "está errado os números ainda").
// 1) A recontagem dos dias 16 e 17 tira quem nunca foi gente, pela hora dos avisos, sem apagar ninguém.
// 2) "Foram pra oferta" separa quem tocou no botão de quem a saída automática levou, e a perda da última tela é
//    medida com quem passou por ela (antes: 52 foram, 39 concluíram, "133% de quem concluiu").
const { test, before, after } = require('node:test');
const assert = require('node:assert');
const { spawn } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
const vm = require('vm');

const RAIZ = path.join(__dirname, '..');
const fonte = fs.readFileSync(path.join(RAIZ, 'server.js'), 'utf8');

test('recontagem: acha cada registro pela hora e só tira quem nunca foi gente', () => {
  const ini = fonte.indexOf('function _qzRecontar('), fim = fonte.indexOf('\n}\n', ini);
  const ctx = {}; vm.runInNewContext(fonte.slice(ini, fim + 2) + '\nthis.f = _qzRecontar;', ctx);
  const T = 1790000000000, d = '2026-12-17';
  const sem = { dias: [d], aparelhos: [[1, 1, 't'], [0, 0, 'b'], [0, 2, 'v'], [1, 1, ''], [0, 0, '']],
    ev: [[T, 0], [T + 30000, 0], [T + 60000, 1], [T + 90000, 1], [T + 120000, 2], [T + 150000, 2], [T + 200000, 3], [T + 260000, 4]] };
  const reg = (v, em, at, extra) => Object.assign({ q: 'q', v, d, em: T + em, at: T + at, tel: ['t0'], r: {}, fim: 0, cl: 0 }, extra);
  const l = [
    reg('sozinha', 40, 30050, { cl: 1 }),                                  // página aberta sozinha, levada pelo tempo
    reg('botao', 60030, 90020, { cl: 1, fim: 1, r: { b: ['a'] } }),
    reg('voltou', 120010, 150030, { cl: 1, fim: 1, nv: 5 }),               // 2 das 5 aberturas foram sozinhas
    reg('mexeu', 200010, 200040, { r: { b: ['a'] } }),                     // a lista diz que não, mas respondeu: fica
    reg('trocou', 200020, 260010),                                         // mesmo visitante, outro aparelho de gente: fica
    reg('longe', 500000, 500000),                                          // sem par: não mexe
    Object.assign(reg('outro', 40, 40), { d: '2026-12-18' })
  ];
  const res = ctx.f(l, sem);
  assert.deepStrictEqual([res.vistos, res.fora, res.semPar], [6, 1, 1]);
  assert.deepStrictEqual(l.map(r => r.fora || ''), ['pre', '', '', '', '', '', '']);
  assert.deepStrictEqual(l.map(r => r.sa || ''), ['', '', 'voltar', '', '', '', '']);
  assert.strictEqual(l[2].nv, 3);
  assert.strictEqual(ctx.f(l, sem).vistos, 1, 'rodar de novo só olha quem ficou sem par');
});

test('a lista dos dias 16 e 17 não tem IP, navegador nem endereço', () => {
  const t = fs.readFileSync(path.join(RAIZ, 'sementes', 'quiz-recontagem-17-12.json'), 'utf8'), s = JSON.parse(t);
  assert.ok(s.ev.length > 600 && s.aparelhos.length > 100);
  assert.ok(s.ev.every(e => e.length === 2 && Number.isInteger(e[0]) && s.aparelhos[e[1]]));
  assert.doesNotMatch(t, /Mozilla|\d+\.\d+\.\d+\.\d+|[0-9a-f]{4}:[0-9a-f]{4}/i);
});

const sem = JSON.parse(fs.readFileSync(path.join(RAIZ, 'sementes', 'quizzes-eloisa-3.json'), 'utf8')).quizzes[0];
const Q = sem.id, [T0, T1, T2] = sem.telas.map(t => t.id);
const HOJE = new Date(Date.now() - 3 * 3600000).toISOString().slice(0, 10);
const espera = ms => new Promise(r => setTimeout(r, ms));
let srv, dir, base, log = '', dono;
const ate = async (c, ms, o) => { const f = Date.now() + ms; for (;;) { try { if (await c()) return; } catch (e) {} if (Date.now() > f) throw new Error('demorou: ' + o + '\n' + log.slice(-1200)); await espera(120); } };
const ev = (v, e, x) => fetch(base + '/api/quiz/evento', { method: 'POST', headers: { 'Content-Type': 'text/plain' }, body: JSON.stringify(Object.assign({ q: Q, v, e, u: {} }, x)) });
const stats = async () => (await fetch(base + '/api/quiz/stats?quiz=' + Q + '&de=' + HOJE + '&ate=' + HOJE, { headers: { Authorization: 'Bearer ' + dono } })).json();

before(async () => {
  dir = fs.mkdtempSync(path.join(process.env.TMPDIR || os.tmpdir(), 'tmx-quizrec-'));
  const porta = 59100 + Math.floor(Math.random() * 900); base = 'http://127.0.0.1:' + porta;
  srv = spawn(process.execPath, [path.join(RAIZ, 'server.js')], { cwd: RAIZ, env: { PATH: process.env.PATH, HOME: process.env.HOME, PORT: String(porta), TMX_DATA_DIR: dir, SPY_BUSCADOR: 'desligado' } });
  srv.stdout.on('data', b => { log += b; }); srv.stderr.on('data', b => { log += b; });
  await ate(() => /saída \(quizzes-eloisa-3/.test(log), 40000, 'as sementes');
  await ate(async () => (await fetch(base + '/api/ping')).ok, 20000, 'subir');
  dono = (await (await fetch(base + '/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ email: 'thiago@axcend.com', senha: 'axcend2026' }) })).json()).token;
  for (const v of ['vA', 'vB', 'vC', 'vD']) { await ev(v, 'ver'); await ev(v, 'tela', { t: T0 }); }
  for (const v of ['vA', 'vC']) { await ev(v, 'tela', { t: T1 }); await ev(v, 'tela', { t: T2 }); await ev(v, 'fim'); }
  await ev('vA', 'clique', { b: 'x' });                  // tocou no botão
  await ev('vB', 'clique', { b: 'x', s: 'tempo' });      // parada na 1ª tela: o quiz levou
  await ev('vC', 'clique', { b: 'x', s: 'voltar' });     // concluiu e apertou voltar
});
after(() => { if (srv) srv.kill('SIGKILL'); try { fs.rmSync(dir, { recursive: true, force: true }); } catch (e) {} });

test('foram pra oferta: botão de um lado, saída automática do outro', async () => {
  assert.match(log, /recontagem de 16 e 17\/12: \{"vistos":0/);
  const d = await stats(), of = d.escada.find(x => x.id === '_clique');
  assert.deepStrictEqual([d.abriram, d.concluiram, d.clicaram, d.tocaram, d.levadas], [4, 2, 3, 1, 2]);
  assert.deepStrictEqual([of.n, of.vieram], [3, 2], 'da última tela vieram 2: ela não perdeu ninguém');
  assert.strictEqual(of.dica, '1 tocou no botão · 2 levadas pela saída automática');
  await ev('vC', 'clique', { b: 'x' });                  // voltou pro quiz e tocou: vale o toque
  const e = await stats();
  assert.deepStrictEqual([e.clicaram, e.tocaram, e.levadas], [3, 2, 1]);
});
