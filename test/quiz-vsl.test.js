// A parte da VSL nos Resultados do quiz (18/12/2026, o Thiago mandou a VTurb ao lado da nossa tela: 25 pessoas com mais
// de 1 minuto lá e 9 aqui; 4 cliques no botão lá e 0 aqui).
// 1) O tempo assistido sai do ponto do vídeo, não do aviso de saída: o navegador de dentro do Instagram não manda a saída.
// 2) "Abriu o checkout" é o clique no botão de compra, que acontece na própria página da VSL.
const { test, before, after } = require('node:test');
const assert = require('node:assert');
const { spawn } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const RAIZ = path.join(__dirname, '..');
const sem = JSON.parse(fs.readFileSync(path.join(RAIZ, 'sementes', 'quizzes-eloisa-3.json'), 'utf8')).quizzes[0];
const Q = sem.id, [T0, T1, T2] = sem.telas.map(t => t.id);
const HOJE = new Date(Date.now() - 3 * 3600000).toISOString().slice(0, 10);
const espera = ms => new Promise(r => setTimeout(r, ms));
let srv, dir, base, log = '', dono;
const ate = async (c, ms, o) => { const f = Date.now() + ms; for (;;) { try { if (await c()) return; } catch (e) {} if (Date.now() > f) throw new Error('demorou: ' + o + '\n' + log.slice(-1200)); await espera(150); } };
const manda = (rota, corpo) => fetch(base + rota, { method: 'POST', headers: { 'Content-Type': 'text/plain' }, body: JSON.stringify(corpo) });
const quiz = async v => {
  await manda('/api/quiz/evento', { q: Q, v, e: 'ver', u: {} });
  for (const t of [T0, T1, T2]) await manda('/api/quiz/evento', { q: Q, v, e: 'tela', t, u: {} });
  await manda('/api/quiz/evento', { q: Q, v, e: 'fim', u: {} });
  await manda('/api/quiz/evento', { q: Q, v, e: 'clique', b: 'x', u: {} });
};
const PG = 'eloisaruiz.com/protocolo2';
const px = (v, tipo, x) => manda('/api/funil/evento', Object.assign({ funil: 'fnteste', etapa: 'e0', id: 'p' + v, sid: 's' + v, qid: v, pg: PG, tipo }, x));
const stats = async () => (await fetch(base + '/api/quiz/stats?quiz=' + Q + '&de=' + HOJE + '&ate=' + HOJE, { headers: { Authorization: 'Bearer ' + dono } })).json();

before(async () => {
  dir = fs.mkdtempSync(path.join(process.env.TMPDIR || os.tmpdir(), 'tmx-quizvsl-'));
  const porta = 57100 + Math.floor(Math.random() * 1900); base = 'http://127.0.0.1:' + porta;
  srv = spawn(process.execPath, [path.join(RAIZ, 'server.js')], { cwd: RAIZ, env: { PATH: process.env.PATH, HOME: process.env.HOME, PORT: String(porta), TMX_DATA_DIR: dir, SPY_BUSCADOR: 'desligado' } });
  srv.stdout.on('data', b => { log += b; }); srv.stderr.on('data', b => { log += b; });
  await ate(async () => (await fetch(base + '/api/ping')).ok, 20000, 'servidor subir');
  await ate(() => /saída \(quizzes-eloisa-3/.test(log), 40000, 'as sementes do quiz');
  dono = (await (await fetch(base + '/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ email: 'thiago@axcend.com', senha: 'axcend2026' }) })).json()).token;
  assert.ok(dono, log.slice(-1500));
});
after(() => { if (srv) srv.kill('SIGKILL'); try { fs.rmSync(dir, { recursive: true, force: true }); } catch (e) {} });

test('sem vídeo nenhum que o pixel enxergue, segue o tempo de tela do aviso de saída', async () => {
  await quiz('tela'); await px('tela', 'entrou'); await px('tela', 'saiu', { segundos: 90, atencao: 80 });
  const n = Object.fromEntries((await stats()).escada.map(x => [x.id, x.n]));
  assert.deepStrictEqual([n._vsl, n._1min, n._5min, n._checkout], [1, 1, 0, 0]);
});

test('quem fecha o Instagram sem avisar a saída conta pelo ponto do vídeo, e o clique de compra conta', async () => {
  // ana: 11 min de vídeo e tocou em comprar, sem aviso de saída
  await quiz('ana'); await px('ana', 'entrou'); await px('ana', 'video', { seg: 3, max: 3, marco: 'play' });
  await px('ana', 'video', { seg: 64, max: 64 }); await px('ana', 'video', { seg: 660, max: 660 });
  await px('ana', 'checkout', { rotulo: 'QUERO COMEÇAR', destino: 'checkout.payt.com.br', dest: 'checkout.payt.com.br/abc' });
  // bia: 1 minuto e pouco. caio: deu play e saiu. duda: abriu a página e ficou com ela na tela sem dar play
  await quiz('bia'); await px('bia', 'entrou'); await px('bia', 'video', { seg: 2, max: 2, marco: 'play' }); await px('bia', 'video', { seg: 70, max: 70 });
  await quiz('caio'); await px('caio', 'entrou'); await px('caio', 'video', { seg: 4, max: 4, marco: 'play' });
  await quiz('duda'); await px('duda', 'entrou'); await px('duda', 'saiu', { segundos: 400, atencao: 390 });
  const d = await stats(), n = Object.fromEntries(d.escada.map(x => [x.id, x.n]));
  assert.strictEqual(n._vsl, 5);
  assert.strictEqual(n._1min, 2, 'ana e bia: a página aberta sem play não é aula assistida');
  assert.strictEqual(n._5min, 1);
  assert.strictEqual(n._checkout, 1);
  assert.strictEqual(d.vslSemDetalhe, 0);
  const ana = d.pessoas.find(x => x.visitante === 'ana');
  assert.deepStrictEqual([ana.atencao, ana.checkout], [660, true]);
});

test('o que ela assistiu antes de abrir o quiz não conta', async () => {
  const { DatabaseSync } = require('node:sqlite');
  await quiz('eva'); await px('eva', 'entrou'); await px('eva', 'video', { seg: 5, max: 5, marco: 'play' });
  await ate(async () => (await stats()).escada.find(x => x.id === '_vsl').n === 6, 5000, 'a eva chegar na VSL');
  const db = new DatabaseSync(path.join(dir, 'pessoas.sqlite')), antes = Date.now() - 2 * 3600000;
  db.exec('PRAGMA busy_timeout=3000');
  db.prepare("INSERT INTO sessoes(id, visitante, inicio, fim) VALUES('velha','peva',?,?)").run(antes, antes + 1500000);
  db.prepare("INSERT INTO paginas(sessao, pg, visitante, em, dia, video) VALUES('velha','eloisaruiz.com/aula','peva',?,?,1400)").run(antes, HOJE);
  db.prepare("INSERT INTO eventos(sessao, visitante, tipo, em) VALUES('velha','peva','checkout',?)").run(antes);
  db.close();
  const n = Object.fromEntries((await stats()).escada.map(x => [x.id, x.n]));
  assert.deepStrictEqual([n._vsl, n._1min, n._5min, n._checkout], [6, 2, 1, 1]);
});
