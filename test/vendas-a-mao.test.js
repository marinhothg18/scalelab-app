// Venda que o checkout não avisou (28/12/2026): a primeira da Débora saiu com o postback desligado na Payt. Ela entra pelo
// arquivo, com a hora em que foi paga, no anúncio certo, uma vez só, mesmo que o aviso de verdade chegue depois.
const { test, before, after } = require('node:test');
const assert = require('node:assert');
const { spawn } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const RAIZ = path.join(__dirname, '..');
const espera = ms => new Promise(r => setTimeout(r, ms));
let srv, dir, base, arq, log = '', dono, pagoEm;
const ate = async (c, ms, o) => { const f = Date.now() + ms; for (;;) { try { if (await c()) return; } catch (e) {} if (Date.now() > f) throw new Error('demorou: ' + o + '\n' + log.slice(-1500)); await espera(150); } };
const api = async (m, r, corpo) => (await fetch(base + r, { method: m, headers: Object.assign({ 'Content-Type': 'application/json' }, dono ? { Authorization: 'Bearer ' + dono } : {}), body: corpo ? JSON.stringify(corpo) : undefined })).json();
const px = (tipo, x) => fetch(base + '/api/funil/evento', { method: 'POST', headers: { 'Content-Type': 'text/plain' }, body: JSON.stringify(Object.assign({ funil: 'fnd', etapa: 'e0', id: 'vpessoa12345', sid: 's1', pg: 'exemplo.com/297', tipo }, x)) });
const subir = async () => {
  log = '';
  const porta = 55100 + Math.floor(Math.random() * 1900); base = 'http://127.0.0.1:' + porta;
  srv = spawn(process.execPath, [path.join(RAIZ, 'server.js')], { cwd: RAIZ, env: { PATH: process.env.PATH, HOME: process.env.HOME, PORT: String(porta), TMX_DATA_DIR: dir, SPY_BUSCADOR: 'desligado', TMX_VENDAS_A_MAO: arq } });
  srv.stdout.on('data', b => { log += b; }); srv.stderr.on('data', b => { log += b; });
  await ate(async () => (await fetch(base + '/api/ping')).ok, 20000, 'servidor subir');
};
const descer = async () => { srv.kill('SIGTERM'); await Promise.race([new Promise(r => srv.once('exit', r)), espera(8000)]); };
const pedidos = () => { const { DatabaseSync } = require('node:sqlite'); const d = new DatabaseSync(path.join(dir, 'pessoas.sqlite'), { readOnly: true }); const l = d.prepare('SELECT * FROM pedidos ORDER BY pedido').all(); d.close(); return l; };

before(async () => {
  dir = fs.mkdtempSync(path.join(process.env.TMPDIR || os.tmpdir(), 'tmx-vmao-'));
  arq = path.join(dir, 'vendas.json');
  await subir();
  await px('entrou', { utm: { source: 'FB', campaign: 'CBO | AD10|111', content: 'AD10.HK1 V2|222', medium: '01|333' } });
  await espera(1200);
  pagoEm = new Date().toISOString();
  const boa = { pedidoId: 'PMAO1', produto: 'Método Teste', valor: 358.6, liquido: 320.1, pagoEm, metodo: 'credit_card', plataforma: 'payt',
    rastreio: { sck: 'tmx_vpessoa12345', utm_source: 'FB', utm_campaign: 'CBO | AD10|111', utm_content: 'AD10.HK1 V2|222' } };
  fs.writeFileSync(arq, JSON.stringify({ vendas: [boa, Object.assign({}, boa, { pedidoId: '' }), Object.assign({}, boa, { pedidoId: 'SEMVALOR', valor: null }),
    Object.assign({}, boa, { pedidoId: 'SEMHORA', pagoEm: '' }), Object.assign({}, boa, { pedidoId: 'VELHA', pagoEm: new Date(Date.now() - 40 * 86400000).toISOString() })] }));
  await ate(() => /venda à mão PMAO1/.test(log), 45000, 'a venda entrar');
  await ate(() => /sessões derrubadas/.test(log), 40000, 'a rotina das sessões');
  dono = (await api('POST', '/api/auth/login', { email: 'thiago@axcend.com', senha: 'axcend2026' })).token;
  assert.ok(dono);
});
after(() => { if (srv && srv.exitCode === null) srv.kill('SIGKILL'); try { fs.rmSync(dir, { recursive: true, force: true }); } catch (e) {} });

test('entra com a hora do pagamento, o valor e o anúncio certos, e a incompleta fica de fora', async () => {
  const l = pedidos();
  assert.deepStrictEqual(l.map(x => x.pedido), ['PMAO1']);
  const p = l[0];
  assert.deepStrictEqual([p.pago, p.valor, p.em, p.visitante, p.casou, p.cred_cont, p.metodo, p.liquido], [1, 358.6, Date.parse(pagoEm), 'vpessoa12345', 'sck', 'AD10.HK1 V2|222', 'credit_card', 320.1]);
  assert.strictEqual(p.funil, 'fnd');
  const me = await api('GET', '/api/integracoes/vendas/me');
  assert.strictEqual(me.totalVendas, 1);
  assert.deepStrictEqual([me.avisos[0].pedido, me.avisos[0].resultado], ['PMAO1', 'registrado']);
});

test('o aviso de verdade chegando depois é repetido, e subir de novo não duplica', async () => {
  const url = new URL((await api('POST', '/api/integracoes/vendas/gerar-token')).urlWebhook, base).pathname;
  const r = await api('POST', url, { transaction_id: 'PMAO1', status: 'paid', product: { name: 'Método Teste' }, transaction: { payment_status: 'paid', total_price: 35860 } });
  assert.strictEqual(r.duplicada, true);
  await descer(); await subir();
  await ate(() => /sessões|PESSOAS|VENDAS/.test(log), 5000, 'o registro').catch(() => {});
  await espera(32000);
  assert.ok(!/venda à mão/.test(log), log.slice(-800));
  assert.strictEqual(pedidos().length, 1);
  assert.strictEqual((await api('GET', '/api/integracoes/vendas/me')).totalVendas, 1);
});

test('o arquivo que sobe não leva dado de cliente', () => {
  const cru = fs.readFileSync(path.join(RAIZ, 'sementes', 'vendas-a-mao.json'), 'utf8'), l = JSON.parse(cru).vendas;
  assert.ok(!/@|cpf|telefone|nome|cliente/i.test(cru));
  l.forEach(x => {
    assert.deepStrictEqual(Object.keys(x).filter(k => !['pedidoId', 'produto', 'valor', 'liquido', 'pagoEm', 'metodo', 'plataforma', 'rastreio'].includes(k)), []);
    assert.ok(x.pedidoId && x.valor > 0 && Date.parse(x.pagoEm) > 0);
  });
});
