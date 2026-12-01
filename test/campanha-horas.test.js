// Resultado por hora da campanha (01/12/2026): um dia da campanha hora a hora, com o gasto da Meta (meta_camp_hora)
// e as vendas da SCALROI pela mesma regra da análise (o id da campanha no fim da UTM, a de crédito primeiro).
// Confere que só entram as vendas pagas da campanha naquele dia, que o gasto sai de cada hora e que hoje para na
// hora de agora.
const { test, before, after } = require('node:test');
const assert = require('node:assert');
const { spawn } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const RAIZ = path.join(__dirname, '..');
const espera = ms => new Promise(r => setTimeout(r, ms));
const DIA = 86400000, agora = Date.now();
const diaBR = ms => new Date(ms - 3 * 3600000).toISOString().slice(0, 10);
const ONTEM = diaBR(agora - DIA), CAMP = '120000000000001', OUTRA = '120000000000002';
// um horário de ontem, no horário de Brasília
const as = (h, m) => Date.parse(ONTEM + 'T' + String(h).padStart(2, '0') + ':' + String(m).padStart(2, '0') + ':00-03:00');
let dir, srv, base, log = '', dono;
const ate = async (cond, ms, oQue) => { const fim = Date.now() + ms; for (;;) { try { if (await cond()) return; } catch (e) {} if (Date.now() > fim) throw new Error('demorou demais: ' + oQue + '\n' + log.slice(-2000)); await espera(150); } };
async function chamar(metodo, c, { token } = {}) {
  const headers = {}; if (token) headers.Authorization = 'Bearer ' + token;
  const r = await fetch(base + c, { method: metodo, headers });
  let dados = null; try { dados = await r.json(); } catch (e) {}
  return { status: r.status, dados };
}

before(async () => {
  dir = fs.mkdtempSync(path.join(process.env.TMPDIR || os.tmpdir(), 'tmx-camp-horas-'));
  const porta = 47000 + Math.floor(Math.random() * 1500);
  base = 'http://127.0.0.1:' + porta;
  srv = spawn(process.execPath, [path.join(RAIZ, 'server.js')], { cwd: RAIZ, env: { PATH: process.env.PATH, HOME: process.env.HOME, PORT: String(porta), TMX_DATA_DIR: dir }, stdio: ['ignore', 'pipe', 'pipe'] });
  srv.stdout.on('data', b => { log += b; }); srv.stderr.on('data', b => { log += b; });
  await ate(async () => (await fetch(base + '/api/ping')).ok, 20000, 'servidor subir');
  await ate(() => /sessões derrubadas/.test(log), 40000, 'a rotina das sessões rodar');
  const r = await fetch(base + '/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ email: 'thiago@axcend.com', senha: 'axcend2026' }) });
  dono = (await r.json()).token;
  const { DatabaseSync } = require('node:sqlite');
  const b = new DatabaseSync(path.join(dir, 'pessoas.sqlite'));
  const ped = b.prepare('INSERT INTO pedidos(id, pedido, status, pago, estorno, valor, produto, renovacao, em, dia, camp, cred_camp, plataforma) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)');
  const venda = (id, em, valor, camp, credCamp, extra) => {
    const x = Object.assign({ pago: 1, estorno: 0, renovacao: 0 }, extra || {});
    ped.run(id + '|paid', id, 'paid', x.pago, x.estorno, valor, 'Curso', x.renovacao, em, diaBR(em), camp, credCamp, 'payt');
  };
  venda('V1', as(9, 10), 297, 'CONCURSO | 29/11|' + CAMP, '');
  venda('V2', as(9, 50), 397, 'CONCURSO | 29/11|' + CAMP, '');
  venda('V3', as(14, 5), 478.32, 'OUTRA|' + OUTRA, 'CONCURSO | 29/11|' + CAMP);   // o crédito é desta campanha
  venda('V4', as(14, 30), 397, 'CONCURSO | 29/11|' + CAMP, 'OUTRA|' + OUTRA);     // o crédito é da outra: fora
  venda('V5', as(15, 0), 397, 'CONCURSO|' + CAMP, '', { pago: 0 });               // não pagou: fora
  venda('V6', as(16, 0), 397, 'CONCURSO|' + CAMP, '', { renovacao: 1 });          // renovação: fora
  venda('V7', as(9, 0) - DIA, 397, 'CONCURSO|' + CAMP, '');                       // anteontem: fora
  const hora = b.prepare('INSERT INTO meta_camp_hora(dia, hora, id, conta, gasto, imp, cliques) VALUES(?,?,?,?,?,?,?)');
  [[8, 150], [9, 200.5], [14, 300], [20, 49.5]].forEach(([h, g]) => hora.run(ONTEM, h, CAMP, '111', g, 1000, 10));
  hora.run(ONTEM, 9, OUTRA, '111', 999, 1000, 10);   // outra campanha na mesma hora
  b.prepare("INSERT INTO meta_camp_dia(dia, conta, id, nome, gasto, imp, em) VALUES(?, '111', ?, 'CONCURSO', 700, 4000, ?)").run(ONTEM, CAMP, agora);
  b.close();
});
after(async () => {
  if (srv && srv.exitCode === null) { srv.kill('SIGTERM'); await Promise.race([new Promise(r => srv.once('exit', r)), espera(10000)]); }
  if (dir) fs.rmSync(dir, { recursive: true, force: true });
});

test('um dia da campanha hora a hora', async () => {
  const r = await chamar('GET', '/api/metricas/meta/campanha?so=horas&id=' + CAMP + '&dia=' + ONTEM, { token: dono });
  assert.strictEqual(r.status, 200, JSON.stringify(r.dados));
  const d = r.dados;
  assert.strictEqual(d.dia, ONTEM);
  assert.strictEqual(d.ateHora, 23);          // dia que já acabou: as 24 horas
  assert.strictEqual(d.temHoras, true);
  assert.strictEqual(d.gastoDia, 700);
  assert.strictEqual(d.gasto[8], 150); assert.strictEqual(d.gasto[9], 200.5); assert.strictEqual(d.gasto[14], 300); assert.strictEqual(d.gasto[20], 49.5);
  assert.strictEqual(d.gasto.reduce((a, v) => a + v, 0), 700);
  // às 9h duas vendas da campanha; às 14h só a que tem o crédito dela
  assert.strictEqual(d.vendas[9], 2); assert.strictEqual(d.fat[9], 694);
  assert.strictEqual(d.vendas[14], 1); assert.strictEqual(d.fat[14], 478.32);
  assert.strictEqual(d.vendas.reduce((a, v) => a + v, 0), 3);
});

test('sem dia (ou dia no futuro) é hoje, até a hora de agora', async () => {
  const r = await chamar('GET', '/api/metricas/meta/campanha?so=horas&id=' + CAMP + '&dia=2099-01-01', { token: dono });
  assert.strictEqual(r.status, 200);
  assert.strictEqual(r.dados.dia, diaBR(Date.now()));
  assert.strictEqual(r.dados.ateHora, new Date(Date.now() - 3 * 3600000).getUTCHours());
  assert.strictEqual(r.dados.temHoras, false);
});

test('sem o id da campanha não responde', async () => {
  const r = await chamar('GET', '/api/metricas/campanha?so=horas&nome=CONCURSO&dia=' + ONTEM, { token: dono });
  assert.strictEqual(r.status, 400);
});
