// Líquido da Payt (30/11/2026): a Payt manda a divisão do dinheiro em 'commission' (Payt, produtor, coprodutor,
// em centavos). O líquido do pedido é o total menos a parte da Payt; sem a divisão, continua vazio e a tela usa a
// taxa estimada de Custos.
const { test, before, after } = require('node:test');
const assert = require('node:assert');
const { spawn } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const RAIZ = path.join(__dirname, '..');
const espera = ms => new Promise(r => setTimeout(r, ms));
const ate = async (cond, ms, oQue, log) => { const fim = Date.now() + ms; for (;;) { try { if (await cond()) return; } catch (e) {} if (Date.now() > fim) throw new Error('demorou demais: ' + oQue + '\n' + (log ? log().slice(-1500) : '')); await espera(150); } };

let srv, dir, base, log = '', tmx, aviso;
async function chamar(metodo, c, { token, corpo } = {}) {
  const headers = {}; if (token) headers.Authorization = 'Bearer ' + token; if (corpo !== undefined) headers['Content-Type'] = 'application/json';
  const r = await fetch(base + c, { method: metodo, headers, body: corpo !== undefined ? JSON.stringify(corpo) : undefined });
  let dados = null; try { dados = await r.json(); } catch (e) {}
  return { status: r.status, dados };
}
before(async () => {
  dir = fs.mkdtempSync(path.join(process.env.TMPDIR || os.tmpdir(), 'tmx-liqpayt-'));
  const porta = 59000 + Math.floor(Math.random() * 2000);
  base = 'http://127.0.0.1:' + porta;
  srv = spawn(process.execPath, [path.join(RAIZ, 'server.js')], { cwd: RAIZ, env: { PATH: process.env.PATH, HOME: process.env.HOME, PORT: String(porta), TMX_DATA_DIR: dir }, stdio: ['ignore', 'pipe', 'pipe'] });
  srv.stdout.on('data', b => { log += b; }); srv.stderr.on('data', b => { log += b; });
  await ate(async () => (await fetch(base + '/api/ping')).ok, 20000, 'servidor subir', () => log);
  await ate(() => /sessões derrubadas/.test(log), 40000, 'a rotina das sessões rodar', () => log);
  tmx = (await chamar('POST', '/api/auth/login', { corpo: { email: 'thiago@axcend.com', senha: 'axcend2026' } })).dados.token;
  aviso = new URL((await chamar('POST', '/api/integracoes/vendas/gerar-token', { token: tmx })).dados.urlWebhook, base).pathname;
});
after(async () => {
  if (srv && srv.exitCode === null) { srv.kill('SIGTERM'); await Promise.race([new Promise(r => srv.once('exit', r)), espera(10000)]); }
  if (dir) fs.rmSync(dir, { recursive: true, force: true });
});

// o formato do aviso de verdade: sem 'id', o pedido vem em transaction_id
const payt = (tid, transaction, commission) => Object.assign({
  transaction_id: tid, status: 'paid', product: { name: 'Curso Foco', code: 'P1', price: 39700 },
  customer: { name: 'Pessoa ' + tid, email: tid + '@exemplo.com', phone: '11988887777' },
  link: { title: 'FOCO - R$ 397', url: 'https://payt.com.br/link397?sck=x' },
  transaction: Object.assign({ payment_status: 'paid' }, transaction)
}, commission ? { commission } : {});
const divisao = (payt, prod, coprod) => [
  { type: 'platform', name: 'Payt', amount: payt }, { type: 'producer', name: 'Produtor', amount: prod }, { type: 'coproducer', name: 'Coprodutor', amount: coprod }];
const venda = async tid => (await chamar('GET', '/api/venda/' + encodeURIComponent(tid + '|paid'), { token: tmx })).dados.venda;

test('o líquido da Payt sai da divisão do dinheiro', async (t) => {
  await t.test('cartão em 12x: total com juros menos a parte da Payt', async () => {
    const r = await chamar('POST', aviso, { corpo: payt('PCARTAO', { payment_method: 'credit_card', total_price: 47832, installments: 12, installment_price: 3986, price_without_installments: 39700 }, divisao(7748, 20042, 20042)) });
    assert.strictEqual(r.status, 200);
    const v = await venda('PCARTAO');
    assert.strictEqual(v.valor, 478.32);
    assert.strictEqual(v.liquido, 400.84);
  });
  await t.test('pix com os valores em texto', async () => {
    await chamar('POST', aviso, { corpo: payt('PPIX', { payment_method: 'pix', total_price: '29700' }, divisao('1285', '14208', '14207')) });
    assert.strictEqual((await venda('PPIX')).liquido, 284.15);
  });
  await t.test('sem a divisão o líquido fica vazio, como antes', async () => {
    await chamar('POST', aviso, { corpo: payt('PSEM', { payment_method: 'pix', total_price: 39700 }) });
    const v = await venda('PSEM');
    assert.strictEqual(v.valor, 397);
    assert.strictEqual(v.liquido, null);
  });
  await t.test('parte da Payt maior que o total não vira líquido', async () => {
    await chamar('POST', aviso, { corpo: payt('PERRO', { payment_method: 'pix', total_price: 39700 }, divisao(50000, 0, 0)) });
    assert.strictEqual((await venda('PERRO')).liquido, null);
  });
});

// Resultado do funil (30/11/2026): em cima o bruto, como na Análise; embaixo o que foi descontado e o ROI final.
// A conta tem que fechar: bruto − descontado − investimento = margem.
test('o Resultado do funil mostra o bruto, o descontado e o ROI final', async () => {
  const hoje = new Date(Date.now() - 3 * 3600000).toISOString().slice(0, 10);
  const funil = [{ id: 'f1', nome: 'Funil', projeto: 'P1', fontes: [], ligacoes: [], _updatedAt: Date.now(),
    etapas: [{ id: 'pag', nome: 'Página', tipo: 'vsl', url: 'https://site.test/vsl', x: 0, y: 0 },
             { id: 'ck', nome: 'Checkout', tipo: 'checkout', produto: 'Curso Foco', url: '', x: 10, y: 10 }] }];
  assert.strictEqual((await chamar('PUT', '/api/store/sl_funis', { token: tmx, corpo: funil })).status, 200);
  const r = await chamar('GET', '/api/funil/resultado?funil=f1&de=' + hoje + '&ate=' + hoje + '&buscar=0', { token: tmx });
  assert.strictEqual(r.status, 200, JSON.stringify(r.dados));
  const c = r.dados.cards, perto = (a, b) => assert.ok(Math.abs(a - b) < 0.01, a + ' ≠ ' + b);
  // as 4 vendas pagas do teste de cima: 478,32 + 297 + 397 + 397, e só as duas com a divisão têm o líquido real
  assert.strictEqual(c.vendas, 4);
  perto(c.bruto, 1569.32);
  perto(c.faturamento, 400.84 + 284.15 + 397 + 397);
  perto(c.descontos.gateway, 1569.32 - (400.84 + 284.15 + 397 + 397));
  perto(c.bruto - c.descontos.total - c.investimento, c.margem);
  perto(c.lucro, c.bruto - c.investimento);
  assert.deepStrictEqual(c.plataformas, ['payt']);
  // sem investimento não tem ROI
  assert.strictEqual(c.investimento, 0);
  assert.strictEqual(c.roiFinal, null);
});
