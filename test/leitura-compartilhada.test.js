// Abrir uma tela não pode reler o banco inteiro a cada pedido (31/12/2026): o Resultado de um projeto fazia umas 150
// leituras, o servidor parava por até 28 s e o pixel dos anúncios esperava junto. Aqui: a leitura é uma só, qualquer
// gravação aparece na hora (inclusive perder o acesso) e ninguém mexe na cópia que todos usam.
const test = require('node:test'); const assert = require('node:assert');
const { spawn } = require('child_process'); const fs = require('fs'), os = require('os'), path = require('path'), net = require('net');
const a = require('./apoio/dois-projetos');
const RAIZ = path.join(__dirname, '..'); const espera = ms => new Promise(r => setTimeout(r, ms));
const livre = () => new Promise(r => { const s = net.createServer(); s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => r(p)); }); });
let srv, base, dir, dono, log = '';
const pede = async (m, c, t, corpo) => { const r = await fetch(base + c, { method: m, headers: Object.assign({ 'Content-Type': 'application/json' }, t ? { Authorization: 'Bearer ' + t } : {}), body: corpo ? JSON.stringify(corpo) : undefined }); const x = await r.text(); let j = null; try { j = JSON.parse(x); } catch (e) {} return { st: r.status, j, x }; };
const leituras = () => Number(fs.readFileSync(path.join(dir, 'leituras.txt'), 'utf8') || 0);

test.before(async () => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'leitura-'));
  fs.writeFileSync(path.join(dir, 'db.json'), JSON.stringify(a.dbInicial()));
  fs.writeFileSync(path.join(dir, 'leituras.txt'), '0');
  // conta quantas vezes o servidor lê o db.json
  fs.writeFileSync(path.join(dir, 'conta.js'), "const fs=require('fs'),ler=fs.readFileSync;let n=0;fs.readFileSync=function(p,...r){if(typeof p==='string'&&p.endsWith('/db.json'))fs.writeFileSync(" + JSON.stringify(path.join(dir, 'leituras.txt')) + ",String(++n));return ler.call(this,p,...r);};");
  const porta = await livre(); base = 'http://127.0.0.1:' + porta;
  srv = spawn(process.execPath, ['--require', path.join(dir, 'conta.js'), path.join(RAIZ, 'server.js')], { cwd: RAIZ, stdio: ['ignore', 'pipe', 'pipe'],
    env: { PATH: process.env.PATH, HOME: process.env.HOME, PORT: String(porta), TMX_DATA_DIR: dir, TMX_CONFERIR_LEITURA: '1', SPY_BUSCADOR: 'desligado', TMX_UTMIFY_URL: 'http://127.0.0.1:1/mcp', TMX_VTURB_URL: 'http://127.0.0.1:1', META_API_BASE_TESTE: 'http://127.0.0.1:1/v25.0' } });
  srv.stdout.on('data', b => { log += b; }); srv.stderr.on('data', b => { log += b; });
  for (let i = 0; i < 150 && !/sessões derrubadas/.test(log); i++) await espera(200);
  dono = (await pede('POST', '/api/auth/login', '', { email: 'thiago@axcend.com', senha: 'axcend2026' })).j.token;
  a.semearBanco(dir);
});
test.after(() => { if (srv) srv.kill('SIGKILL'); });

const hoje = a.diaBR(Date.now()), P = 'de=' + hoje + '&ate=' + hoje, F = 'funil=' + a.DELA.funil;
const TELA = ['/api/funil/stats?' + F + '&' + P, '/api/funil/blocos?' + F + '&' + P, '/api/funil/mapa-numeros?' + F + '&' + P, '/api/funil/cliques?' + P, '/api/funil/resultado?' + F + '&' + P, '/api/funil/vendas-por-pagina?' + P,
  '/api/ab/stats?teste=teste-dela&' + P, '/api/ab/v2?teste=teste-dela&' + P, '/api/metricas/meta/panorama?' + P, '/api/metricas/meta/painel?' + P, '/api/store', '/api/updates/0', '/api/tenant/branding'];

test('abrir a tela inteira não relê o banco a cada pedido', async () => {
  assert.ok(dono, 'entrou');
  await pede('GET', '/api/store', dono);
  const antes = leituras(), r = await Promise.all(TELA.concat(TELA).map(c => pede('GET', c, dono)));
  r.forEach((x, i) => assert.equal(x.st, 200, TELA[i % TELA.length] + ' ' + x.x.slice(0, 120)));
  const n = leituras() - antes;
  assert.ok(n <= 4, 'leu o banco ' + n + ' vezes em ' + r.length + ' pedidos');
});
test('o que foi gravado aparece no pedido seguinte', async () => {
  for (let i = 1; i <= 5; i++) {
    await pede('PUT', '/api/store/tasks', dono, [a.item(1, { titulo: 'versão ' + i, _updatedAt: Date.now() + i })]);
    const t = (await pede('GET', '/api/store', dono)).j.tasks.find(x => x.id === 1);
    assert.equal(t.titulo, 'versão ' + i);
  }
});
test('quem perde o acesso para de entrar na hora', async () => {
  await pede('PUT', '/api/store/sl_usuarios', dono, [a.item('copy1', { nome: 'Copy Teste', email: 'copy1@tmx.test', senha: 'senha-de-teste-1', cargo: 'Copy', ativo: true })]);
  const t = (await pede('POST', '/api/auth/login', '', { email: 'copy1@tmx.test', senha: 'senha-de-teste-1' })).j.token;
  assert.equal((await pede('GET', '/api/updates/0', t)).st, 200);
  assert.equal((await pede('GET', '/api/funil/resultado?' + F + '&' + P, t)).st, 403, 'Copy não vê o Resultado');
  await pede('PUT', '/api/store/sl_usuarios', dono, [a.item('copy1', { nome: 'Copy Teste', email: 'copy1@tmx.test', cargo: 'Copy', ativo: false, _updatedAt: Date.now() + 5 })]);
  assert.equal((await pede('GET', '/api/updates/0', t)).st, 401, 'desativado não lê mais nada');
  const d2 = (await pede('POST', '/api/auth/login', '', { email: 'thiago@axcend.com', senha: 'axcend2026' })).j.token;
  assert.equal((await pede('GET', '/api/updates/0', d2)).st, 200);
  await pede('POST', '/api/auth/logout', d2);
  assert.equal((await pede('GET', '/api/updates/0', d2)).st, 401, 'saiu da conta');
});
test('nenhuma tela mexe na cópia compartilhada, e ela nunca é gravada', async () => {
  for (const c of TELA) await pede('GET', c, dono);
  await pede('PUT', '/api/store/tasks', dono, [a.item(2, { titulo: 'fecha a leitura' })]);
  await pede('GET', '/api/store', dono);
  assert.ok(!/MEXIDA/.test(log), (log.match(/.*MEXIDA.*/) || [''])[0]);
  const fonte = fs.readFileSync(path.join(RAIZ, 'server.js'), 'utf8');
  assert.match(fonte, /function writeDB\(db\) \{\s+if \(_dbsSoLer\.has\(db\)\) throw/);
});
test('a tela não pede de novo o que já está vindo nem os testes que ninguém está vendo', () => {
  const h = fs.readFileSync(path.join(RAIZ, 'public', 'ScaleLab.html'), 'utf8');
  assert.match(h, /if\(fnAbaAtual !== 'redir'\) return;\s+l\.forEach\(function\(r\)\{ if\(!abDados/);
  const cod = h.slice(h.indexOf('var _fnNoAr = {};'), h.indexOf('// ── números vindos do pixel ──'));
  let n = 0; const solta = []; const fetchFalso = () => { n++; return new Promise(r => solta.push(() => r({ ok: true, status: 200, json: async () => ({ ok: true }) }))); };
  const pedir = new Function('fetch', cod + '; return fnPedir;')(fetchFalso);
  const p1 = pedir('/x'), p2 = pedir('/x'); pedir('/y');
  assert.equal(p1, p2); assert.equal(n, 2);
  solta.forEach(f => f());
  return p1.then(async x => { assert.deepEqual(x, { ok: true, st: 200, d: { ok: true } }); await espera(5); pedir('/x'); assert.equal(n, 3, 'depois de responder, pede de novo'); });
});
