// Orçamento e mudanças só com o que alguém fez (15/12/2026, pedido do Thiago: "só o que o gestor foi lá e mudou").
// Cada mudança de orçamento pela SCALROI virava 3 linhas (a Meta põe a campanha em "processo pendente" e volta) e a
// sincronização da Utmify repetia a mesma mudança com o "antes" em dólar ("R$ 80,00 → R$ 459,83"). Confere a regra
// no servidor (selo da tabela) e no app (cpMudancaVale), e que a rota das horas manda o `desde` pro app separar.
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
const ONTEM = diaBR(agora - DIA), CAMP = '120000000000071', SO_META = '120000000000072';
const as = (h, m) => Date.parse(ONTEM + 'T' + String(h).padStart(2, '0') + ':' + String(m).padStart(2, '0') + ':00-03:00');
let dir, srv, base, log = '', dono;
const ate = async (cond, ms, oQue) => { const fim = Date.now() + ms; for (;;) { try { if (await cond()) return; } catch (e) {} if (Date.now() > fim) throw new Error('demorou demais: ' + oQue + '\n' + log.slice(-2000)); await espera(150); } };
async function chamar(c) {
  const r = await fetch(base + c, { headers: { Authorization: 'Bearer ' + dono } });
  let dados = null; try { dados = await r.json(); } catch (e) {}
  return { status: r.status, dados };
}

// a regra do app, tirada do próprio ScaleLab.html
const html = fs.readFileSync(path.join(RAIZ, 'public', 'ScaleLab.html'), 'utf8');
const fonteApp = html.match(/function cpMudancaVale\(x, temMeta\)\{[\s\S]*?\n\}\n/);
const cpMudancaVale = new Function(fonteApp[0] + '; return cpMudancaVale;')();

// o que o print do Thiago tinha, em ordem
const LINHAS = [
  { campo: 'status', de: 'Ativa', para: 'Processo pendente', em: as(15, 24), desde: null, fonte: 'meta' },
  { campo: 'orc', de: '542.13', para: '461.49', em: as(15, 24) + 1000, desde: null, fonte: 'tmx' },        // o botão da SCALROI
  { campo: 'status', de: 'Processo pendente', para: 'Ativa', em: as(15, 24) + 2000, desde: null, fonte: 'meta' },
  { campo: 'orc', de: '80', para: '459.83', em: as(15, 27), desde: as(15, 24), fonte: 'tmx' },             // a leitura em dólar
  { campo: 'status', de: 'ACTIVE', para: 'IN_PROCESS', em: as(15, 27) + 1000, desde: as(15, 24), fonte: 'tmx' },
];

before(async () => {
  dir = fs.mkdtempSync(path.join(process.env.TMPDIR || os.tmpdir(), 'tmx-mudancas-'));
  const porta = 48600 + Math.floor(Math.random() * 1200);
  base = 'http://127.0.0.1:' + porta;
  srv = spawn(process.execPath, [path.join(RAIZ, 'server.js')], { cwd: RAIZ, env: { PATH: process.env.PATH, HOME: process.env.HOME, PORT: String(porta), TMX_DATA_DIR: dir }, stdio: ['ignore', 'pipe', 'pipe'] });
  srv.stdout.on('data', b => { log += b; }); srv.stderr.on('data', b => { log += b; });
  await ate(async () => (await fetch(base + '/api/ping')).ok, 20000, 'servidor subir');
  await ate(() => /sessões derrubadas/.test(log), 40000, 'a rotina das sessões rodar');
  const r = await fetch(base + '/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ email: 'thiago@axcend.com', senha: 'axcend2026' }) });
  dono = (await r.json()).token;
  const { DatabaseSync } = require('node:sqlite');
  const b = new DatabaseSync(path.join(dir, 'pessoas.sqlite'));
  const dia = b.prepare("INSERT INTO meta_camp_dia(dia, conta, id, nome, gasto, imp, em) VALUES(?, '111', ?, ?, 300, 4000, ?)");
  dia.run(ONTEM, CAMP, 'CONCURSO', agora); dia.run(ONTEM, SO_META, 'CONCURSO 2', agora);
  const mud = b.prepare('INSERT INTO camp_mudancas(camp, nome, dashboard, campo, de, para, em, desde, fonte) VALUES(?,?,?,?,?,?,?,?,?)');
  LINHAS.forEach(x => mud.run(CAMP, 'CONCURSO', '', x.campo, x.de, x.para, x.em, x.desde, x.fonte));
  // a outra campanha só teve a ida e volta da Meta: nenhum selo
  mud.run(SO_META, 'CONCURSO 2', '', 'status', 'Ativa', 'Processo pendente', as(10, 0), null, 'meta');
  mud.run(SO_META, 'CONCURSO 2', '', 'status', 'Processo pendente', 'Ativa', as(10, 0) + 1000, null, 'meta');
  b.close();
});
after(async () => {
  if (srv && srv.exitCode === null) { srv.kill('SIGTERM'); await Promise.race([new Promise(r => srv.once('exit', r)), espera(10000)]); }
  if (dir) fs.rmSync(dir, { recursive: true, force: true });
});

test('no app, das 5 linhas fica só o botão da SCALROI', () => {
  const ficam = LINHAS.filter(x => cpMudancaVale(x, true));
  assert.deepStrictEqual(ficam.map(x => x.para), ['461.49']);
});

test('sem a Meta, a leitura da sincronização fica, menos o câmbio mexendo', () => {
  const leitura = (de, para) => ({ campo: 'orc', de, para, em: 1, desde: 0.5, fonte: 'tmx' });
  assert.strictEqual(cpMudancaVale(leitura('300', '450'), false), true);     // alguém subiu 50% direto na Meta
  assert.strictEqual(cpMudancaVale(leitura('276.89', '275.90'), false), false);   // só o dólar
  assert.strictEqual(cpMudancaVale({ campo: 'status', de: 'ACTIVE', para: 'PAUSED', em: 1, desde: 0.5, fonte: 'tmx' }, false), true);
  assert.strictEqual(cpMudancaVale({ campo: 'status', de: 'ACTIVE', para: 'IN_PROCESS', em: 1, desde: 0.5, fonte: 'tmx' }, false), false);
  // pausar na Meta continua aparecendo
  assert.strictEqual(cpMudancaVale({ campo: 'status', de: 'Ativa', para: 'Pausada', em: 1, desde: null, fonte: 'meta' }, true), true);
});

test('o selo da tabela mostra a mudança de verdade, não a última leitura', async () => {
  const r = await chamar('/api/metricas/meta/painel?de=' + ONTEM + '&ate=' + ONTEM);
  assert.strictEqual(r.status, 200, JSON.stringify(r.dados));
  const c = r.dados.porCampanha.find(x => x.campanhaId === CAMP), c2 = r.dados.porCampanha.find(x => x.campanhaId === SO_META);
  assert.ok(c && c.mudanca, JSON.stringify(c));
  assert.strictEqual(c.mudanca.campo, 'orc');
  assert.strictEqual(c.mudanca.para, '461.49');
  assert.ok(c2, 'a outra campanha está na lista');
  assert.strictEqual(c2.mudanca, undefined);
});

test('a rota das horas manda o desde, pro app separar a leitura do botão', async () => {
  const r = await chamar('/api/metricas/meta/campanha?so=horas&id=' + CAMP + '&dia=' + ONTEM);
  assert.strictEqual(r.status, 200, JSON.stringify(r.dados));
  assert.strictEqual(r.dados.mudancas.length, 5);
  const leitura = r.dados.mudancas.find(x => x.para === '459.83');
  assert.strictEqual(leitura.desde, as(15, 24));
  assert.deepStrictEqual(r.dados.mudancas.filter(x => cpMudancaVale(x, true)).map(x => x.para), ['461.49']);
});
