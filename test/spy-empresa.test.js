// O Spy nas empresas clientes (02/12/2026, pedido do Thiago: quem compra já entra no sistema novo).
// Sobe a TMX + as empresas A e B numa pasta temporária, com serviços de mentira, e confere: cada empresa começa vazia e só
// vê o que é dela; a TMX também não vê o delas; ⚙ Configurações é da Diretoria da empresa; a chave da transcrição é da
// empresa, fica cifrada e nunca volta; o vídeo passa pela portaria e toca no endereço comum; e as ferramentas do MCP não
// citam o Thiago nem a TMX. No fim, o que a portaria aceita do motor (pasta, conteúdo, limite do dia e fila do navegador).
const { test, before, after } = require('node:test');
const assert = require('node:assert');
const { spawn, execFileSync } = require('child_process');
const crypto = require('crypto');
const http = require('http');
const fs = require('fs');
const os = require('os');
const path = require('path');
const Spy = require('../spy.js');

const RAIZ = path.join(__dirname, '..');
const espera = ms => new Promise(r => setTimeout(r, ms));
const CHAVE = 'chave-de-mentira-da-empresa-a';
let falso, srv, dir, base, baseFalso, log = '', usadas = [];
const ate = async (cond, ms, oQue) => { const fim = Date.now() + ms; for (;;) { try { if (await cond()) return; } catch (e) {} if (Date.now() > fim) throw new Error('demorou demais: ' + oQue + '\n' + log.slice(-3000)); await espera(150); } };
function servicoFalso(req, res) {
  const u = new URL(req.url, baseFalso);
  const ok = o => { res.writeHead(200, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(o)); };
  if (u.pathname.startsWith('/cdn/')) { res.writeHead(200); return res.end(fs.readFileSync(path.join(dir, 'cdn', path.basename(u.pathname)))); }
  if (u.pathname.startsWith('/v2/')) {
    usadas.push(req.headers.authorization);
    if (req.headers.authorization !== CHAVE) { req.resume(); res.writeHead(401, { 'Content-Type': 'application/json' }); return res.end('{"error":"chave"}'); }
  }
  if (u.pathname === '/v2/upload') { req.resume(); req.on('end', () => ok({ upload_url: baseFalso + '/up' })); return; }
  if (u.pathname === '/v2/transcript' && req.method === 'GET') return ok({ transcripts: [] });
  if (u.pathname === '/v2/transcript') { req.resume(); req.on('end', () => ok({ id: 'tt', status: 'queued' })); return; }
  if (u.pathname === '/v2/transcript/tt') return ok({ id: 'tt', status: 'completed', text: 'Oi. Tchau.', language_code: 'pt' });
  if (u.pathname === '/v2/transcript/tt/sentences') return ok({ sentences: [{ text: 'Oi.', start: 0, end: 900 }, { text: 'Tchau.', start: 900, end: 2000 }] });
  res.writeHead(404); res.end();
}
async function chamar(metodo, c, { token, corpo } = {}) {
  const headers = {}; if (token) headers.Authorization = 'Bearer ' + token; if (corpo !== undefined) headers['Content-Type'] = 'application/json';
  const r = await fetch(base + c, { method: metodo, headers, body: corpo !== undefined ? JSON.stringify(corpo) : undefined });
  let dados = null; const txt = await r.text(); try { dados = JSON.parse(txt); } catch (e) { dados = txt; }
  return { status: r.status, dados };
}
const mcp = async (emp, api, method, params) => (await chamar('POST', '/e/' + emp + '/mcp?token=' + api, { corpo: { jsonrpc: '2.0', id: 1, method, params } })).dados;
const ferramenta = async (emp, api, name, args) => { const r = await mcp(emp, api, 'tools/call', { name, arguments: args }); return r.result.isError ? { erro: r.result.content[0].text } : JSON.parse(r.result.content[0].text); };
const ctx = {};

before(async () => {
  dir = fs.mkdtempSync(path.join(process.env.TMPDIR || os.tmpdir(), 'tmx-spyemp-'));
  fs.mkdirSync(path.join(dir, 'cdn'));
  execFileSync(Spy.FFMPEG, ['-hide_banner', '-loglevel', 'error', '-y', '-f', 'lavfi', '-i', 'mandelbrot=size=240x426:rate=25', '-f', 'lavfi', '-i', 'sine=frequency=300:duration=3', '-t', '3', '-c:v', 'libx264', '-pix_fmt', 'yuv420p', '-c:a', 'aac', path.join(dir, 'cdn', 'a.mp4')]);
  falso = await new Promise(r => { const s = http.createServer(servicoFalso).listen(0, '127.0.0.1', () => r(s)); });
  baseFalso = 'http://127.0.0.1:' + falso.address().port;
  const porta = 57000 + Math.floor(Math.random() * 900);
  base = 'http://127.0.0.1:' + porta;
  srv = spawn(process.execPath, [path.join(RAIZ, 'server.js')], { cwd: RAIZ, env: { PATH: process.env.PATH, HOME: process.env.HOME, TMPDIR: dir, PORT: String(porta), TMX_DATA_DIR: path.join(dir, 'tmx'),
    ASSEMBLYAI_API_KEY: 'chave-da-tmx-nao-pode-ser-usada', ASSEMBLYAI_BASE_TESTE: baseFalso, SPY_MIDIA_LIVRE_TESTE: '1', SPY_COPIA_MS_TESTE: '400', SPY_BUSCADOR: 'desligado' } });
  srv.stdout.on('data', b => { log += b; }); srv.stderr.on('data', b => { log += b; });
  await ate(async () => (await fetch(base + '/api/ping')).ok, 20000, 'servidor subir');
  await ate(() => /sessões derrubadas/.test(log), 40000, 'a rotina das sessões rodar');
  ctx.tmx = (await chamar('POST', '/api/auth/login', { corpo: { email: 'thiago@axcend.com', senha: 'axcend2026' } })).dados.token;
  for (const k of ['A', 'B']) {
    const c = await chamar('POST', '/api/plataforma/empresas', { token: ctx.tmx, corpo: { nome: 'Empresa ' + k, usuario: { nome: 'Dona ' + k, email: 'dona@empresa-' + k.toLowerCase() + '.com', senha: 'senha-da-' + k + '-123' } } });
    assert.strictEqual(c.status, 200, JSON.stringify(c.dados));
    ctx['id' + k] = c.dados.empresa.id;
    ctx['tok' + k] = (await chamar('POST', '/api/auth/login', { corpo: { email: 'dona@empresa-' + k.toLowerCase() + '.com', senha: 'senha-da-' + k + '-123' } })).dados.token;
    ctx['api' + k] = (await chamar('POST', '/api/tokens/generate', { token: ctx['tok' + k], corpo: { nome: 'Coleta ' + k } })).dados.token;
  }
});
after(async () => {
  if (srv && srv.exitCode === null) { srv.kill('SIGTERM'); await Promise.race([new Promise(r => srv.once('exit', r)), espera(10000)]); }
  if (falso) falso.close();
  if (dir) fs.rmSync(dir, { recursive: true, force: true });
});

test('a empresa abre o Spy vazio, e o da TMX continua com o dela', async () => {
  assert.strictEqual((await chamar('GET', '/e/' + ctx.idA + '/api/spy/painel')).status, 401, 'sem login não abre');
  const a = (await chamar('GET', '/api/spy/painel', { token: ctx.tokA }));
  assert.strictEqual(a.status, 200, JSON.stringify(a.dados) + log.slice(-2000));
  assert.deepStrictEqual([a.dados.bibliotecas.length, a.dados.nichos.length, a.dados.dono], [0, 0, true]);
  assert.strictEqual(a.dados.config.assemblyai, false, 'a chave da TMX não chega na empresa');
  assert.strictEqual(a.dados.config.midia, 'disco', 'o armazenamento é o da plataforma');
  assert.strictEqual((await chamar('GET', '/api/spy/painel', { token: ctx.tmx })).dados.bibliotecas.length, 9);
});

test('as ferramentas spy_* existem no MCP da empresa e não citam o Thiago nem a TMX', async () => {
  const l = (await mcp(ctx.idA, ctx.apiA, 'tools/list')).result.tools.filter(f => f.name.startsWith('spy_'));
  assert.strictEqual(l.length, 13);
  assert.doesNotMatch(JSON.stringify(l), /Thiago|TMX|Kalebe|Fortaleza|soTmx/i);
  assert.doesNotMatch(Spy.ROTEIRO_EMPRESA, /Thiago|TMX|Kalebe|Murilo|Enfermagem|—/i);
  const init = (await mcp(ctx.idA, ctx.apiA, 'initialize')).result;
  assert.match(init.instructions, /spy_/);
  // o token de A não abre o MCP de B
  assert.strictEqual((await chamar('POST', '/e/' + ctx.idB + '/mcp?token=' + ctx.apiA, { corpo: { jsonrpc: '2.0', id: 1, method: 'tools/list' } })).status, 401);
});

test('⚙ Configurações é da Diretoria da empresa; a equipe cadastra e vê', async () => {
  const st = (await chamar('GET', '/api/store', { token: ctx.tokA })).dados, us = (st.store || st).sl_usuarios;
  const p = await chamar('PUT', '/api/store/sl_usuarios', { token: ctx.tokA, corpo: us.concat([{ id: 'ed1', nome: 'Edi', email: 'edi@empresa-a.com', senha: 'senha-do-edi-123', cargo: 'Editor', ativo: true, _updatedAt: Date.now() }]) });
  assert.strictEqual(p.status, 200, JSON.stringify(p.dados));
  await ate(async () => { const r = await chamar('POST', '/api/auth/login', { corpo: { email: 'edi@empresa-a.com', senha: 'senha-do-edi-123' } }); ctx.edi = r.dados && r.dados.token; return !!ctx.edi; }, 10000, 'o editor entrar');
  assert.strictEqual((await chamar('GET', '/api/spy/painel', { token: ctx.edi })).dados.dono, false);
  assert.strictEqual((await chamar('GET', '/api/spy/config', { token: ctx.edi })).status, 403);
  assert.strictEqual((await chamar('POST', '/api/spy/transcricao', { token: ctx.edi, corpo: { chave: CHAVE } })).status, 403);
  const b = await chamar('POST', '/api/spy/bibliotecas', { token: ctx.edi, corpo: { link: 'https://www.facebook.com/ads/library/?view_all_page_id=555444333222&country=BR', nome: 'Concorrente da A' } });
  assert.strictEqual(b.status, 200, JSON.stringify(b.dados));
  ctx.bib = b.dados.biblioteca.id;
  const n = await chamar('POST', '/api/spy/nichos', { token: ctx.tokA, corpo: { nome: 'Nicho da A', pais: 'BR', ativo: true, palavras: ['teste'] } });
  assert.strictEqual(n.status, 200, JSON.stringify(n.dados));
  const c = (await chamar('GET', '/api/spy/config', { token: ctx.tokA })).dados;
  assert.deepStrictEqual(c.nichos.map(x => x.nome), ['Nicho da A']);
  assert.match(c.roteiro, /spy_registrar_coleta/);
});

test('a coleta entra pelo MCP da empresa; o vídeo passa pela plataforma e espera a chave da transcrição', async () => {
  const r = await ferramenta(ctx.idA, ctx.apiA, 'spy_registrar_coleta', { biblioteca_id: ctx.bib, completa: true, total_ativos: 1, ativos_ids: ['9001'],
    anuncios: [{ ad_archive_id: '9001', page_id: '555', page_name: 'Concorrente da A', copy: 'Compre já', cta: 'Saiba mais', link_destino: 'https://exemplo.com/oferta', inicio_veiculacao: '2026-01-10', quantidade: 3, midia: { tipo: 'video', url_video: baseFalso + '/cdn/a.mp4?oe=FFFFFFFF' } }] });
  assert.ok(!r.erro, r.erro);
  let det;
  await ate(async () => { det = (await chamar('GET', '/api/spy/bibliotecas/' + ctx.bib, { token: ctx.tokA })).dados; return det.criativos[0] && det.criativos[0].midia_status === 'ok' && det.criativos[0].transcricao_status; }, 40000, 'o vídeo ficar guardado');
  ctx.cri = det.criativos[0].id;
  assert.strictEqual(det.criativos[0].transcricao_status, 'aguardando');
  const c = (await chamar('GET', '/api/spy/criativos/' + ctx.cri, { token: ctx.tokA })).dados.criativo;
  assert.match(c.transcricao_erro, /Configurações › Transcrição/);
  assert.ok(!usadas.includes('chave-da-tmx-nao-pode-ser-usada'), 'a transcrição da empresa nunca usa a chave da TMX');
  // o <video> da tela pede sem sessão, no endereço comum
  const v = await fetch(base + '/api/spy/midia/' + c.arquivo, { headers: { Range: 'bytes=0-99' } });
  assert.deepStrictEqual([v.status, (await v.arrayBuffer()).byteLength], [206, 100]);
  // nada do vídeo no disco da empresa, e a pasta de passagem fica vazia
  assert.ok(!fs.existsSync(path.join(dir, 'tmx', 'empresas', ctx.idA, 'spy_midia')));
  const passagem = path.join(dir, 'spy-emp-' + ctx.idA);
  assert.deepStrictEqual(fs.existsSync(passagem) ? fs.readdirSync(passagem) : [], []);
  // a folha de quadros também funciona
  const f = await mcp(ctx.idA, ctx.apiA, 'tools/call', { name: 'spy_ver_criativo', arguments: { criativo_id: ctx.cri } });
  assert.strictEqual(f.result.content[0].type, 'image');
});

test('a chave da transcrição: conferida, cifrada, nunca volta, e solta os vídeos que esperavam', async () => {
  assert.strictEqual((await chamar('POST', '/api/spy/transcricao', { token: ctx.tokA, corpo: { chave: 'curta' } })).status, 400);
  const errada = await chamar('POST', '/api/spy/transcricao', { token: ctx.tokA, corpo: { chave: 'chave-errada-de-mentira' } });
  assert.deepStrictEqual([errada.status, /não aceitou/.test(errada.dados.error)], [400, true]);
  assert.strictEqual((await chamar('POST', '/api/spy/transcricao', { token: ctx.tokA, corpo: { chave: CHAVE } })).status, 200);
  await ate(async () => { const c = (await chamar('GET', '/api/spy/criativos/' + ctx.cri, { token: ctx.tokA })).dados.criativo; return c.transcricao && c.transcricao.segmentos.length === 2; }, 20000, 'a fala sair');
  const cfg = await chamar('GET', '/api/spy/config', { token: ctx.tokA }), painel = await chamar('GET', '/api/spy/painel', { token: ctx.tokA });
  assert.strictEqual(cfg.dados.assemblyai, true);
  assert.ok(!JSON.stringify([cfg.dados, painel.dados]).includes(CHAVE));
  for (const f of fs.readdirSync(path.join(dir, 'tmx', 'empresas', ctx.idA)).filter(x => /^(spy\.sqlite|db\.json)/.test(x))) {
    assert.ok(!fs.readFileSync(path.join(dir, 'tmx', 'empresas', ctx.idA, f)).includes(CHAVE), f + ' não pode ter a chave aberta');
  }
  assert.strictEqual((await chamar('GET', '/api/spy/painel', { token: ctx.tokB })).dados.config.assemblyai, false, 'a chave de A não vale em B');
  assert.strictEqual((await chamar('POST', '/api/spy/transcricao', { token: ctx.tokA, corpo: { tirar: true } })).status, 200);
  assert.strictEqual((await chamar('GET', '/api/spy/config', { token: ctx.tokA })).dados.assemblyai, false);
  assert.strictEqual((await chamar('POST', '/api/spy/transcricao', { token: ctx.tmx, corpo: { chave: CHAVE } })).status, 404, 'na TMX a chave é do servidor');
});

test('o alerta da rodada chega na Diretoria da empresa, e só lá', async () => {
  await ferramenta(ctx.idA, ctx.apiA, 'spy_registrar_rodada', { resumo_texto: 'ok', alertas: [{ titulo: 'Concorrente da A escalando', texto: 'x' }] });
  const notifs = async tok => { const st = (await chamar('GET', '/api/store', { token: tok })).dados; return ((st.store || st).sl_notifs || []).filter(n => /Concorrente da A/.test(n.titulo || '')); };
  assert.ok((await notifs(ctx.tokA)).length >= 1);
  assert.strictEqual((await notifs(ctx.tokB)).length, 0);
  assert.strictEqual((await notifs(ctx.tmx)).length, 0);
});

test('ninguém vê o que é da outra: B e a TMX não acham a biblioteca nem o criativo de A', async () => {
  for (const tok of [ctx.tokB, ctx.tmx]) {
    assert.strictEqual((await chamar('GET', '/api/spy/bibliotecas/' + ctx.bib, { token: tok })).status, 404);
    assert.strictEqual((await chamar('GET', '/api/spy/criativos/' + ctx.cri, { token: tok })).status, 404);
    assert.ok(!(await chamar('GET', '/api/spy/painel', { token: tok })).dados.bibliotecas.some(b => /da A/.test(b.nome)));
  }
  assert.strictEqual((await chamar('GET', '/api/spy/busca?q=oi', { token: ctx.tokB })).dados.resultados ? (await chamar('GET', '/api/spy/busca?q=oi', { token: ctx.tokB })).dados.resultados.length : 0, 0);
});

test('a cópia de segurança sai sozinha, fora do banco, uma por empresa, e restaura', async () => {
  const pastaCopias = path.join(dir, 'tmx', 'spy_midia'), diaBR = new Date(Date.now() - 3 * 3600000).toISOString().slice(0, 10);
  const vaga = 'd' + new Date(diaBR + 'T12:00:00Z').getUTCDay(), mes = 'm' + diaBR.slice(5, 7);
  const arq = (emp, v) => path.join(pastaCopias, 'copia_' + emp + '_' + v + '.sqlite.gz');
  await ate(() => fs.existsSync(arq('tmx', vaga)) && fs.existsSync(arq('tmx', mes)) && fs.existsSync(arq(ctx.idA, vaga)) && fs.existsSync(arq(ctx.idA, mes)), 15000, 'as cópias');
  // cada uma abre e só tem o que é da empresa
  const abrir = emp => { const { DatabaseSync } = require('node:sqlite'); const f = path.join(dir, 'conf-' + emp + '.sqlite'); fs.writeFileSync(f, require('zlib').gunzipSync(fs.readFileSync(arq(emp, vaga)))); const b = new DatabaseSync(f); const r = { ok: b.prepare('PRAGMA integrity_check').get().integrity_check, n: b.prepare('SELECT COUNT(*) n FROM spy_biblioteca').get().n, emps: b.prepare('SELECT DISTINCT empresa e FROM spy_biblioteca UNION SELECT DISTINCT empresa FROM spy_nicho').all().map(x => x.e) }; b.close(); return r; };
  assert.deepStrictEqual(abrir('tmx'), { ok: 'ok', n: 9, emps: ['tmx'] });
  const a = abrir(ctx.idA); assert.strictEqual(a.ok, 'ok'); assert.deepStrictEqual(a.emps, [ctx.idA]);
  // ninguém baixa a cópia pela internet
  for (const c of ['/api/spy/midia/copia/' + ctx.idA + '_' + vaga + '.sqlite.gz', '/api/spy/midia/v/..%2Fcopia%2F' + ctx.idA + '%2F' + vaga + '.sqlite.gz', '/api/spy/midia/copia/x'])
    assert.strictEqual((await chamar('GET', c)).status, 404, c);
  // sem login não restaura; sem confirmar só mostra
  const rest = (token, corpo) => chamar('POST', '/api/spy/copia/restaurar', { token, corpo });
  assert.strictEqual((await rest(undefined, { vaga })).status, 401);
  assert.strictEqual((await rest(ctx.tokA, { vaga: '../tmx/d1' })).status, 400);
  const ver = await rest(ctx.tokA, { vaga });
  assert.strictEqual(ver.status, 200, JSON.stringify(ver.dados)); assert.strictEqual(ver.dados.restaurado, false);
  // apareceu um nicho depois da cópia: restaurar tira, e a vaga "antes" devolve
  const nichos = async () => (await chamar('GET', '/api/spy/painel', { token: ctx.tokA })).dados;
  assert.strictEqual((await chamar('POST', '/api/spy/nichos', { token: ctx.tokA, corpo: { nome: 'Depois da cópia', palavras: ['x'] } })).status, 200);
  const cheio = await nichos(); assert.ok(cheio.nichos.some(n => n.nome === 'Depois da cópia'));
  const r = await rest(ctx.tokA, { vaga, confirmar: 'SIM_SUBSTITUIR_SPY' });
  assert.strictEqual(r.status, 200, JSON.stringify(r.dados)); assert.strictEqual(r.dados.restaurado, true);
  const voltou = await nichos(); assert.ok(!voltou.nichos.some(n => n.nome === 'Depois da cópia'));
  assert.strictEqual(voltou.config.assemblyai, cheio.config.assemblyai, 'a chave da transcrição fica como estava');
  assert.strictEqual((await rest(ctx.tokA, { vaga: 'antes', confirmar: 'SIM_SUBSTITUIR_SPY' })).dados.restaurado, true);
  const desfeito = await nichos();
  assert.ok(desfeito.nichos.some(n => n.nome === 'Depois da cópia')); assert.strictEqual(desfeito.bibliotecas.length, cheio.bibliotecas.length);
  assert.strictEqual((await chamar('GET', '/api/spy/painel', { token: ctx.tmx })).dados.bibliotecas.length, 9, 'a TMX não muda');
  // a Central mostra a cópia de cada uma
  const p = (await chamar('GET', '/api/plataforma/painel?novo=1', { token: ctx.tmx })).dados;
  assert.ok(p.tmx.spyCopia.em > 0); assert.ok(p.empresas.find(e => e.id === ctx.idA).resumo.spyCopia.em > 0);
  const b = p.empresas.find(e => e.id === ctx.idB).resumo.spyCopia;
  if (!b.tem_dados) { assert.strictEqual(b.em, null, 'empresa vazia não gera cópia'); assert.ok(!fs.existsSync(arq(ctx.idB, vaga))); }
  assert.doesNotMatch(log, /cópia de segurança falhou/);
});

test('a hora da cópia e o que a portaria aceita como cópia', async () => {
  const t = s => Date.parse(s + '-03:00');
  assert.strictEqual(Spy.horaDeCopiar(t('2026-12-02T08:00:00'), 0), true, 'a primeira sai logo');
  assert.strictEqual(Spy.horaDeCopiar(t('2026-12-03T10:00:00'), t('2026-12-02T18:00:00')), false, 'espera a coleta da manhã');
  assert.strictEqual(Spy.horaDeCopiar(t('2026-12-03T13:05:00'), t('2026-12-02T18:00:00')), true);
  assert.strictEqual(Spy.horaDeCopiar(t('2026-12-03T20:00:00'), t('2026-12-03T13:05:00')), false, 'uma por dia');
  const guardados = {};
  const midia = { nome: 'teste', existe: async k => !!guardados[k], guardar: async (k, b) => { guardados[k] = b; }, buffer: async k => guardados[k] || null };
  const at = Spy.criarAtendente({ midia, buscador: null, agora: () => Date.now() });
  const emp = 'empresacopia', pasta = path.join(os.tmpdir(), 'spy-emp-' + emp);
  fs.mkdirSync(pasta, { recursive: true });
  try {
    const arq = path.join(pasta, 'x.bin'), g = (vaga, a) => at(emp, 'spy-copia-guardar', { vaga, arq: a });
    fs.writeFileSync(arq, 'não é gzip'); assert.strictEqual((await g('d1', arq)).ok, false);
    fs.writeFileSync(arq, require('zlib').gzipSync('oi'));
    assert.strictEqual((await g('d1', arq)).ok, true); assert.deepStrictEqual(Object.keys(guardados), ['copia/' + emp + '/d1.sqlite.gz']);
    for (const v of ['d7', 'm13', 'm00', '../d1', '']) assert.strictEqual((await g(v, arq)).ok, false, v);
    assert.strictEqual((await g('d2', path.join(RAIZ, 'server.js'))).ok, false);
    assert.strictEqual((await at('outraempresa', 'spy-copia-ler', { vaga: 'd1' })).arq, '', 'outra empresa não lê');
    const l = await at(emp, 'spy-copia-ler', { vaga: 'd1' });
    assert.strictEqual(require('zlib').gunzipSync(fs.readFileSync(l.arq)).toString(), 'oi');
    // o armazenamento devolveu outra coisa: avisa
    const ruim = Spy.criarAtendente({ midia: Object.assign({}, midia, { buffer: async () => Buffer.from('zz') }), buscador: null, agora: () => 0 });
    assert.strictEqual((await ruim(emp, 'spy-copia-guardar', { vaga: 'd1', arq })).ok, false);
  } finally { fs.rmSync(pasta, { recursive: true, force: true }); }
});

test('a portaria só aceita do motor o arquivo da pasta dele, com o conteúdo certo', async () => {
  const guardados = {};
  const midia = { nome: 'teste', existe: async k => !!guardados[k], guardar: async (k, b) => { guardados[k] = b; }, buffer: async k => guardados[k] || null };
  const at = Spy.criarAtendente({ midia, buscador: null, agora: () => Date.now() });
  const emp = 'empresateste', pasta = path.join(os.tmpdir(), 'spy-emp-' + emp);
  fs.mkdirSync(pasta, { recursive: true });
  try {
    const arq = path.join(pasta, 'x.bin'), hash = crypto.createHash('sha256').update('oi').digest('hex');
    fs.writeFileSync(arq, 'oi');
    const g = (chave, a) => at(emp, 'spy-midia-guardar', { chave, arq: a });
    assert.strictEqual((await g('v/' + hash + '.mp4', arq)).ok, true);
    assert.strictEqual((await g('v/' + '0'.repeat(64) + '.mp4', arq)).ok, false, 'conteúdo que não bate com o nome');
    assert.strictEqual((await g('../db.json', arq)).ok, false, 'endereço inventado');
    assert.strictEqual((await g('v/' + hash + '.mp4', path.join(RAIZ, 'server.js'))).ok, false, 'arquivo de fora da pasta');
    assert.strictEqual((await g('v/' + hash + '.mp4', path.join(pasta, '..', 'spy-emp-outraemp', 'x.bin'))).ok, false);
    assert.strictEqual((await at('../x', 'spy-info', {})).ok, false);
    const l = await at(emp, 'spy-midia-ler', { chave: 'v/' + hash + '.mp4' });
    assert.strictEqual(path.dirname(l.arq), pasta); assert.strictEqual(fs.readFileSync(l.arq, 'utf8'), 'oi');
    assert.strictEqual((await at(emp, 'spy-midia-ler', { chave: 'q/' + hash + '-8.jpg' })).arq, '');
  } finally { fs.rmSync(pasta, { recursive: true, force: true }); }
});

test('o navegador atende um por vez, com limite de vídeos por empresa no dia', async () => {
  let abertos = 0, max = 0;
  const nav = Spy.umPorVez({ disponivel: () => true, buscar: async (ids, cb) => { abertos++; max = Math.max(max, abertos); await espera(5); for (const id of ids) await cb(id, { video: 'https://video.fbcdn.net/' + id }); abertos--; return { achados: ids.length, erro: '' }; } });
  let agora = Date.parse('2026-12-02T15:00:00Z');
  const at = Spy.criarAtendente({ midia: null, buscador: nav, agora: () => agora });
  const ids = n => Array.from({ length: n }, (_, i) => String(1000 + i));
  const rs = await Promise.all(['empresaaa', 'empresabb', 'empresacc'].map(e => at(e, 'spy-buscar', { ids: ids(3), pais: 'BR' })));
  assert.ok(rs.every(r => r.ok && r.achados.length === 3)); assert.strictEqual(max, 1);
  let r; for (let i = 0; i < 20; i++) { r = await at('empresaaa', 'spy-buscar', { ids: ids(8) }); if (r.limite) break; }
  assert.ok(r.limite && /por dia/.test(r.erro));
  assert.strictEqual((await at('empresabb', 'spy-buscar', { ids: ids(2) })).limite, undefined, 'o limite é de cada uma');
  agora += 86400000;
  assert.strictEqual((await at('empresaaa', 'spy-buscar', { ids: ids(2) })).limite, undefined, 'no outro dia volta');
  // o motor manda em lotes e para quando a plataforma avisa
  const pedidos = [];
  const v = Spy.viaPortaria(async (cmd, d) => { pedidos.push(d.ids.length); return pedidos.length === 2 ? { ok: true, limite: true, achados: [], erro: 'Limite' } : { ok: true, achados: d.ids.map(id => ({ id, r: { video: 'x' } })) }; });
  const achados = []; const fim = await v.buscador.buscar(ids(20), id => { achados.push(id); }, { pais: 'BR' });
  assert.deepStrictEqual([pedidos, achados.length, fim.erro], [[8, 8], 8, 'Limite']);
});
