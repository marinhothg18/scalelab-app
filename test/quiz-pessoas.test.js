// Pessoas únicas nos Resultados do quiz (17/12/2026, pedido do Thiago: "tem que mostrar quantos que são únicos").
// Uma pessoa é um visitante (cookie tmx_id): quem abre de novo, no mesmo dia ou noutro, conta uma vez, e as vezes
// que a página abriu viram "aberturas". Sobe o servidor de verdade, com um dia de ontem já gravado no banco.
const { test, before, after } = require('node:test');
const assert = require('node:assert');
const { spawn } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const RAIZ = path.join(__dirname, '..');
const espera = ms => new Promise(r => setTimeout(r, ms));
const ate = async (cond, ms, oQue, log) => { const fim = Date.now() + ms; for (;;) { try { if (await cond()) return; } catch (e) {} if (Date.now() > fim) throw new Error('demorou demais: ' + oQue + '\n' + log().slice(-1500)); await espera(150); } };
const sem = JSON.parse(fs.readFileSync(path.join(RAIZ, 'sementes', 'quizzes-eloisa-3.json'), 'utf8')).quizzes[0];
const Q = sem.id, [T0, T1, T2] = sem.telas.map(t => t.id);
const diaBR = mais => new Date(Date.now() - 3 * 3600000 + mais * 86400000).toISOString().slice(0, 10);
const HOJE = diaBR(0), ONTEM = diaBR(-1);
let srv, dir, base, log = '', dono;

async function subir() {
  const porta = 55000 + Math.floor(Math.random() * 1900); base = 'http://127.0.0.1:' + porta; log = '';
  srv = spawn(process.execPath, [path.join(RAIZ, 'server.js')], { cwd: RAIZ, env: { PATH: process.env.PATH, HOME: process.env.HOME, PORT: String(porta), TMX_DATA_DIR: dir, SPY_BUSCADOR: 'desligado' } });
  srv.stdout.on('data', b => { log += b; }); srv.stderr.on('data', b => { log += b; });
  await ate(async () => (await fetch(base + '/api/ping')).ok, 20000, 'servidor subir', () => log);
}
const evento = (v, e, extra) => fetch(base + '/api/quiz/evento', { method: 'POST', headers: { 'Content-Type': 'text/plain' }, body: JSON.stringify(Object.assign({ q: Q, v, e, u: { utm_content: 'AD1' } }, extra)) });
async function stats(de, ate) {
  const r = await fetch(base + '/api/quiz/stats?quiz=' + Q + '&de=' + de + '&ate=' + ate, { headers: { Authorization: 'Bearer ' + dono } });
  return r.json();
}

before(async () => {
  dir = fs.mkdtempSync(path.join(process.env.TMPDIR || os.tmpdir(), 'tmx-quizpessoas-'));
  await subir();
  await ate(() => /saída \(quizzes-eloisa-3/.test(log), 40000, 'as sementes do quiz', () => log);
  srv.kill('SIGKILL'); await espera(300);
  // ontem: a pessoa A já tinha aberto e ido até a 2ª tela; a D só veio ontem
  const arq = path.join(dir, 'db.json'), db = JSON.parse(fs.readFileSync(arq, 'utf8'));
  const linha = (v, tel, extra) => Object.assign({ q: Q, v, d: ONTEM, em: Date.now() - 86400000, at: Date.now() - 86400000, tel, r: {}, p: '', fim: 0, cl: 0, vd: '', u: { s: '', c: '', ct: 'AD0' } }, extra);
  db.store.sl_quiz_resp = [linha('vA', [T0, T1]), linha('vD', [T0])];
  db.store.sl_quiz_dia = [{ q: Q, d: ONTEM, ab: 2, tel: { [T0]: 2, [T1]: 1 }, resp: {}, num: {}, perf: {}, fim: 0, cl: 0 }];
  fs.writeFileSync(arq, JSON.stringify(db));
  await subir();
  dono = (await (await fetch(base + '/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ email: 'thiago@axcend.com', senha: 'axcend2026' }) })).json()).token;
  assert.ok(dono, log.slice(-1500));
  // hoje: A abre 3 vezes e vai até a oferta; B abre 1 e para; C abre 2 e para
  for (const [v, n] of [['vA', 3], ['vB', 1], ['vC', 2]]) for (let i = 0; i < n; i++) await evento(v, 'ver');
  for (const v of ['vA', 'vB', 'vC']) await evento(v, 'tela', { t: T0 });
  await evento('vA', 'tela', { t: T1 }); await evento('vA', 'tela', { t: T2 });
  await evento('vA', 'fim'); await evento('vA', 'clique', { b: 'x' });
});
after(() => { if (srv) srv.kill('SIGKILL'); try { fs.rmSync(dir, { recursive: true, force: true }); } catch (e) {} });

test('hoje: 3 pessoas únicas e 6 aberturas; o funil conta pessoas', async () => {
  const d = await stats(HOJE, HOJE);
  assert.deepStrictEqual([d.emPessoas, d.abriram, d.aberturas], [true, 3, 6], JSON.stringify(d).slice(0, 400));
  assert.deepStrictEqual(d.telas.map(t => t.chegaram), [3, 1, 1]);
  assert.deepStrictEqual([d.concluiram, d.clicaram], [1, 1]);
  assert.deepStrictEqual(d.escada.slice(0, 4).map(x => x.n), [3, 1, 1, 1]);
});

test('ontem e hoje juntos: quem voltou noutro dia segue sendo uma pessoa só', async () => {
  const d = await stats(ONTEM, HOJE);
  // pessoas: A (ontem e hoje), B, C e D = 4; aberturas: ontem 1 + 1, hoje 6
  assert.deepStrictEqual([d.emPessoas, d.abriram, d.aberturas], [true, 4, 8]);
  assert.deepStrictEqual(d.telas.map(t => t.chegaram), [4, 1, 1], 'A chegou na 2ª tela nos dois dias: conta uma vez');
  const ad = Object.fromEntries(d.criativos.map(c => [c.criativo, c.abriram]));
  assert.deepStrictEqual(ad, { AD0: 2, AD1: 2 }, 'cada pessoa fica no criativo de quando chegou');
});

test('período mais velho que o detalhe guardado volta pras contagens por dia', async () => {
  const d = await stats(diaBR(-60), HOJE);
  assert.strictEqual(d.emPessoas, false);
  assert.strictEqual(d.abriram, 2 + 3, 'soma por dia: 2 ontem + 3 hoje');
});
