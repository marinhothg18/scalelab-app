// Aviso de venda no celular para o sócio por projeto (14/12/2026, pedido do Thiago): quem tem projetos marcados recebe só
// as vendas deles, e o Expert também (29/12/2026). Venda de outro projeto, sem projeto ou de produto que está em dois projetos não chega; o Dono e o sócio
// sem projeto marcado seguem recebendo todas; conta desativada não recebe nada. O envio é de mentira: um arquivo carregado
// antes do servidor troca o sendNotification do web-push e anota quem receberia.
const { test, before, after } = require('node:test');
const assert = require('node:assert');
const { spawn } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const RAIZ = path.join(__dirname, '..');
const espera = ms => new Promise(r => setTimeout(r, ms));
let srv, dir, base, log = '', dono, aviso, enviados;
const ate = async (cond, ms, oQue) => { const fim = Date.now() + ms; for (;;) { try { if (await cond()) return; } catch (e) {} if (Date.now() > fim) throw new Error('demorou demais: ' + oQue + '\n' + log.slice(-2000)); await espera(100); } };
async function chamar(metodo, c, { token, corpo, texto } = {}) {
  const headers = { 'User-Agent': 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) Safari/604.1' };
  if (token) headers.Authorization = 'Bearer ' + token;
  if (corpo !== undefined) headers['Content-Type'] = 'application/json';
  if (texto !== undefined) headers['Content-Type'] = 'text/plain';
  const r = await fetch(base + c, { method: metodo, headers, body: corpo !== undefined ? JSON.stringify(corpo) : texto });
  let dados = null; try { dados = await r.json(); } catch (e) {}
  return { status: r.status, dados };
}
const entrarComo = async q => (await chamar('POST', '/api/auth/login', { corpo: { email: q + '@tmx.test', senha: 'senha-de-teste-1' } })).dados.token;
const item = (id, resto) => Object.assign({ id, _updatedAt: Date.now() }, resto);
const lidos = () => fs.existsSync(enviados) ? fs.readFileSync(enviados, 'utf8').trim().split('\n').filter(Boolean).map(l => JSON.parse(l)) : [];
// manda a venda e devolve quem foi avisado (o Dono sempre é: serve de sinal de que o envio terminou)
async function vender(pedido, produto, extra) {
  const antes = lidos().length;
  const r = await chamar('POST', aviso, { corpo: Object.assign({ id: pedido, status: 'paid', product: { name: produto, code: 'P1' },
    customer: { name: 'Fulana Compradora', email: pedido.toLowerCase() + '@exemplo.com' }, transaction: { total_price: 69700, payment_method: 'pix', payment_status: 'paid' } }, extra) });
  assert.strictEqual(r.status, 200, JSON.stringify(r.dados));
  await ate(() => lidos().slice(antes).some(x => x.quem === 'dono'), 8000, 'o aviso do Dono em ' + pedido);
  await espera(250);
  return lidos().slice(antes).map(x => x.quem).sort();
}

before(async () => {
  dir = fs.mkdtempSync(path.join(process.env.TMPDIR || os.tmpdir(), 'tmx-avisoprojeto-'));
  enviados = path.join(dir, 'enviados.jsonl');
  const falso = path.join(dir, 'push-falso.js');
  fs.writeFileSync(falso, 'const w = require(' + JSON.stringify(path.join(RAIZ, 'node_modules', 'web-push')) + ');\n' +
    'w.sendNotification = async (s, corpo) => { require("fs").appendFileSync(' + JSON.stringify(enviados) + ', JSON.stringify({ quem: s.endpoint.split("/").pop(), corpo: JSON.parse(corpo) }) + "\\n"); return { statusCode: 201 }; };\n');
  const bloco = (id, produto) => ({ id, nome: 'Checkout', tipo: 'checkout', produto, x: 0, y: 0 });
  fs.writeFileSync(path.join(dir, 'db.json'), JSON.stringify({ store: {
    sl_produtos: { lista: [{ id: 'p1', nome: 'Apostilai', projeto: 'CONCURSO' }, { id: 'p2', nome: 'Barriga Chapada', projeto: 'ELOISA 21 DIAS' }] },
    sl_funis: [
      item('f1', { nome: 'KALEBE', projeto: 'CONCURSO', fontes: [], ligacoes: [], etapas: [bloco('c1', 'Mapa do Aprovado'), bloco('c3', 'Mentoria Conjunta')] }),
      item('f2', { nome: 'MILHAO', projeto: 'RENDA EXTRA', fontes: [], ligacoes: [], etapas: [bloco('c2', 'Renda em Casa'), bloco('c4', 'Mentoria Conjunta')] })] },
    timestamps: {}, api_tokens: [], api_logs: [], sessions: [] }));
  const porta = 52000 + Math.floor(Math.random() * 1500);
  base = 'http://127.0.0.1:' + porta;
  srv = spawn(process.execPath, ['--require', falso, path.join(RAIZ, 'server.js')], { cwd: RAIZ, env: { PATH: process.env.PATH, HOME: process.env.HOME, PORT: String(porta), TMX_DATA_DIR: dir }, stdio: ['ignore', 'pipe', 'pipe'] });
  srv.stdout.on('data', b => { log += b; }); srv.stderr.on('data', b => { log += b; });
  await ate(async () => (await fetch(base + '/api/ping')).ok, 20000, 'servidor subir');
  await ate(() => /sessões derrubadas/.test(log), 40000, 'a rotina das sessões rodar');
  const entrar = async (email, senha) => (await chamar('POST', '/api/auth/login', { corpo: { email, senha } })).dados.token;
  dono = await entrar('thiago@axcend.com', 'axcend2026');
  const socio = (id, resto) => item(id, Object.assign({ nome: id, email: id + '@tmx.test', senha: 'senha-de-teste-1', cargo: 'Sócio', ativo: true }, resto));
  await chamar('PUT', '/api/store/sl_usuarios', { token: dono, corpo: [socio('concurso', { projetos: ['CONCURSO'] }), socio('renda', { projetos: ['RENDA EXTRA'] }),
    socio('doisprojetos', { projetos: ['CONCURSO', 'RENDA EXTRA'] }), socio('livre', {}), socio('desligado', {}),
    socio('expert', { cargo: 'Expert', projetos: ['CONCURSO'] }), socio('expertsem', { cargo: 'Expert', projetos: [] }), socio('expertsaiu', { cargo: 'Expert', projetos: ['CONCURSO'] })] });
  const ligar = async (quem, token) => assert.strictEqual((await chamar('POST', '/api/push/inscrever', { token, corpo: { endpoint: 'https://web.push.apple.com/' + quem, keys: { p256dh: 'x', auth: 'y' } } })).status, 200, quem);
  await ligar('dono', dono);
  for (const q of ['concurso', 'renda', 'doisprojetos', 'livre', 'desligado', 'expert', 'expertsaiu']) await ligar(q, await entrar(q + '@tmx.test', 'senha-de-teste-1'));
  const us = (await chamar('GET', '/api/store', { token: dono })).dados.sl_usuarios.find(u => u.id === 'desligado');
  assert.strictEqual((await chamar('PUT', '/api/store/sl_usuarios', { token: dono, corpo: [Object.assign({}, us, { ativo: false, _updatedAt: Date.now() + 1000 })] })).status, 200);
  // o projeto foi tirado da Expert depois que ela ligou o aviso: não recebe mais nada
  const saiu = (await chamar('GET', '/api/store', { token: dono })).dados.sl_usuarios.find(u => u.id === 'expertsaiu');
  assert.strictEqual((await chamar('PUT', '/api/store/sl_usuarios', { token: dono, corpo: [Object.assign({}, saiu, { projetos: [], _updatedAt: Date.now() + 1000 })] })).status, 200);
  aviso = new URL((await chamar('POST', '/api/integracoes/vendas/gerar-token', { token: dono })).dados.urlWebhook, base).pathname;
});
after(async () => {
  if (srv && srv.exitCode === null) { srv.kill('SIGTERM'); await Promise.race([new Promise(r => srv.once('exit', r)), espera(10000)]); }
  if (dir) fs.rmSync(dir, { recursive: true, force: true });
});

test('cada sócio por projeto só é avisado das vendas dos projetos dele', async (t) => {
  await t.test('produto do CONCURSO', async () => {
    assert.deepStrictEqual(await vender('V1', 'Apostilai'), ['concurso', 'doisprojetos', 'dono', 'expert', 'livre']);
    assert.match(lidos()[0].corpo.corpo, /697,00/);
    assert.ok(!/Fulana|exemplo\.com/.test(JSON.stringify(lidos())), 'o aviso não leva o nome nem o e-mail de quem comprou');
  });
  await t.test('produto de outro projeto não chega', async () => {
    assert.deepStrictEqual(await vender('V2', 'Barriga Chapada'), ['dono', 'livre']);
  });
  await t.test('sem produto cadastrado, vale o projeto do funil que vende', async () => {
    assert.deepStrictEqual(await vender('V3', 'Mapa do Aprovado'), ['concurso', 'doisprojetos', 'dono', 'expert', 'livre']);
    assert.deepStrictEqual(await vender('V4', 'Renda em Casa'), ['doisprojetos', 'dono', 'livre', 'renda']);
  });
  await t.test('produto que ninguém conhece não chega', async () => {
    assert.deepStrictEqual(await vender('V5', 'Curso Desconhecido'), ['dono', 'livre']);
  });
  await t.test('produto vendido em dois projetos: só quem tem os dois', async () => {
    assert.deepStrictEqual(await vender('V6', 'Mentoria Conjunta'), ['doisprojetos', 'dono', 'livre']);
  });
  await t.test('a pessoa passou por um funil: vale o projeto dele, como na aba Vendas', async () => {
    const ev = tipo => chamar('POST', '/api/funil/evento', { texto: JSON.stringify({ funil: 'f2', etapa: '', tipo, id: 'vabc123def456', sid: 'sabc123def456', pg: 'https://site.test/vsl' }) });
    assert.ok((await ev('chegou')).status < 300);
    await espera(300);
    assert.deepStrictEqual(await vender('V7', 'Apostilai', { link: { title: 'x', url: 'https://payt.com.br/l?sck=tmx_vabc123def456' } }), ['doisprojetos', 'dono', 'livre', 'renda']);
  });
});

test('a Expert liga, testa e desliga o próprio aparelho; sem projeto marcado, não liga', async () => {
  const t = await entrarComo('expert'), sem = await entrarComo('expertsem'), meu = 'https://web.push.apple.com/expert';
  const e = await chamar('GET', '/api/push/estado', { token: t });
  assert.strictEqual(e.status, 200);
  assert.deepStrictEqual(e.dados.meus, [meu], 'só vê o próprio aparelho');
  assert.strictEqual((await chamar('POST', '/api/push/testar', { token: t, corpo: { endpoint: meu } })).status, 200);
  assert.strictEqual((await chamar('POST', '/api/push/testar', { token: t, corpo: { endpoint: 'https://web.push.apple.com/dono' } })).status, 404, 'o aparelho de outra pessoa não');
  assert.strictEqual((await chamar('POST', '/api/push/sair', { token: t, corpo: { endpoint: meu } })).status, 200);
  assert.deepStrictEqual(await vender('V8', 'Apostilai'), ['concurso', 'doisprojetos', 'dono', 'livre'], 'desligou, não recebe mais');
  assert.strictEqual((await chamar('GET', '/api/push/estado', { token: sem })).status, 403);
  assert.strictEqual((await chamar('POST', '/api/push/inscrever', { token: sem, corpo: { endpoint: 'https://web.push.apple.com/sem', keys: { p256dh: 'x', auth: 'y' } } })).status, 403);
});
