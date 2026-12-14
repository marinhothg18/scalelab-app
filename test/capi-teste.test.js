// Testar o pixel sem página e sem venda (14/12/2026): projeto novo, pixel novo, e o Thiago queria só ver se chegava
// na Meta. A visita de teste é um PageView montado no servidor, com o código de teste, e nunca uma compra inventada:
// a Meta usa evento de teste nos anúncios.
const { test, before, after } = require('node:test');
const assert = require('node:assert');
const { spawn } = require('child_process');
const http = require('http');
const fs = require('fs');
const os = require('os');
const path = require('path');

const RAIZ = path.join(__dirname, '..');
const espera = ms => new Promise(r => setTimeout(r, ms));
const ate = async (cond, ms, oQue, log) => { const fim = Date.now() + ms; for (;;) { try { if (await cond()) return; } catch (e) {} if (Date.now() > fim) throw new Error('demorou demais: ' + oQue + '\n' + log().slice(-1500)); await espera(150); } };
const TOKEN = 'EAA' + 'tokenDoPixelDeTeste'.repeat(4), PIXEL = '1441331737760000', PROJ = 'PROJETO NOVO';
let meta, srv, dir, base, log = '', dono, gestor, chegou = [], recusa = '';

function falsa(req, res) {
  const ok = (o, st) => { res.statusCode = st || 200; res.setHeader('Content-Type', 'application/json'); res.end(JSON.stringify(o)); };
  if (req.method !== 'POST') return ok({ id: PIXEL, name: 'Pixel novo' });
  let c = ''; req.on('data', b => { c += b; }); req.on('end', () => {
    if (recusa) return ok({ error: { message: recusa } }, 400);
    chegou.push({ url: req.url, corpo: JSON.parse(c) }); ok({ events_received: 1 });
  });
}
async function chamar(metodo, caminho, token, corpo) {
  const r = await fetch(base + caminho, { method: metodo, headers: Object.assign({ 'Content-Type': 'application/json', 'User-Agent': 'Navegador do Dono' }, token ? { Authorization: 'Bearer ' + token } : {}), body: corpo ? JSON.stringify(corpo) : undefined });
  let dados = null; try { dados = await r.json(); } catch (e) {}
  return { status: r.status, dados };
}
const entrar = async (email, senha) => (await chamar('POST', '/api/auth/login', '', { email, senha })).dados.token;
const testar = (corpo, t) => chamar('POST', '/api/projeto/capi/testar', t || dono, Object.assign({ projeto: PROJ }, corpo));
const destino = async extra => (await chamar('POST', '/api/destinos', dono, Object.assign({ nome: 'Pixel novo', pixel: PIXEL, token: TOKEN, naPagina: true }, extra))).dados.destino;

before(async () => {
  meta = await new Promise(r => { const s = http.createServer(falsa).listen(0, '127.0.0.1', () => r(s)); });
  dir = fs.mkdtempSync(path.join(process.env.TMPDIR || os.tmpdir(), 'tmx-capiteste-'));
  const porta = 55000 + Math.floor(Math.random() * 1900); base = 'http://127.0.0.1:' + porta;
  srv = spawn(process.execPath, [path.join(RAIZ, 'server.js')], { cwd: RAIZ, env: { PATH: process.env.PATH, HOME: process.env.HOME, PORT: String(porta), TMX_DATA_DIR: dir, META_API_BASE_TESTE: 'http://127.0.0.1:' + meta.address().port } });
  srv.stdout.on('data', b => { log += b; }); srv.stderr.on('data', b => { log += b; });
  await ate(async () => (await fetch(base + '/api/ping')).ok, 20000, 'servidor subir', () => log);
  await ate(() => /sessões derrubadas/.test(log), 40000, 'a rotina das sessões rodar', () => log);
  dono = await entrar('thiago@axcend.com', 'axcend2026'); assert.ok(dono, log.slice(-1500));
  await chamar('PUT', '/api/store/sl_usuarios', dono, [{ id: 'u-g', nome: 'Gestor', email: 'g@tmx.test', senha: 'senha-gestor-1', cargo: 'Gestor de Tráfego', ativo: true, _updatedAt: Date.now() }]);
  gestor = await entrar('g@tmx.test', 'senha-gestor-1');
});
after(() => { if (srv) srv.kill('SIGKILL'); if (meta) meta.close(); try { fs.rmSync(dir, { recursive: true, force: true }); } catch (e) {} });

test('a visita de teste sai sem página, sem venda e antes de salvar o projeto, e nunca é uma compra', async () => {
  const d = await destino({ testCode: 'TEST70000' });
  const r = await testar({ tipo: 'visita', destinos: [d.id] });
  assert.strictEqual(r.status, 200, JSON.stringify(r.dados));
  assert.deepStrictEqual([r.dados.resultados[0].ok, r.dados.evento, r.dados.faltaSalvar], [true, 'PageView', true]);
  assert.strictEqual(chegou.length, 1);
  const c = chegou[0].corpo, ev = c.data[0];
  assert.ok(chegou[0].url.endsWith('/' + PIXEL + '/events'));
  assert.strictEqual(c.test_event_code, 'TEST70000');
  assert.deepStrictEqual([c.data.length, ev.event_name, ev.action_source, ev.user_data.client_user_agent], [1, 'PageView', 'website', 'Navegador do Dono']);
  assert.ok(!ev.custom_data && !ev.event_source_url);
  assert.ok(!JSON.stringify(r.dados).includes(TOKEN));
});
test('projeto salvo e com página no Mapa: não pede mais pra salvar e leva o endereço da página', async () => {
  const id = (await chamar('GET', '/api/destinos', dono)).dados.destinos[0].id;
  assert.strictEqual((await chamar('POST', '/api/projeto/config', dono, { projeto: PROJ, contas: [], destinos: [id] })).status, 200);
  await chamar('PUT', '/api/store/sl_funis', dono, [{ id: 'fnx', nome: 'VSL', projeto: PROJ, etapas: [{ id: 'e0', nome: 'VSL', tipo: 'vsl', url: 'https://pagina.teste/vsl/' }], _updatedAt: Date.now() }]);
  const r = await testar({ tipo: 'visita', destinos: [id] });
  assert.strictEqual(r.dados.faltaSalvar, false);
  assert.strictEqual(chegou.at(-1).corpo.data[0].event_source_url, 'https://pagina.teste/vsl');
});
test('sem venda, o botão da última venda diz pra usar a visita e não manda nada', async () => {
  const antes = chegou.length, r = await testar({ tipo: 'venda' });
  assert.strictEqual(r.status, 400); assert.match(r.dados.error, /visita de teste/); assert.strictEqual(chegou.length, antes);
});
test('a Meta recusou: o motivo aparece na tela', async () => {
  const id = (await chamar('GET', '/api/destinos', dono)).dados.destinos[0].id;
  recusa = 'Token de outro pixel'; const r = await testar({ tipo: 'visita', destinos: [id] }); recusa = '';
  assert.ok(!r.dados.resultados[0].ok); assert.match(r.dados.resultados[0].erro, /Token de outro pixel/);
});
test('sem código de teste, sem pixel marcado ou sem ser o Dono, não sai nada', async () => {
  const id = (await chamar('GET', '/api/destinos', dono)).dados.destinos[0].id, antes = chegou.length;
  assert.strictEqual((await testar({ tipo: 'visita', destinos: [] })).status, 400);
  assert.ok([401, 403].includes((await testar({ tipo: 'visita', destinos: [id] }, gestor)).status));
  await destino({ id, testCode: '' });
  const r = await testar({ tipo: 'visita', destinos: [id] });
  assert.strictEqual(r.status, 400); assert.match(r.dados.error, /código de teste/); assert.strictEqual(chegou.length, antes);
});
