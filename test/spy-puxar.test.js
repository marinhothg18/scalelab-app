// Spy: puxar UM anúncio pelo link (02/01/2027, pedido do Thiago: "colocar um link de um dos ads e puxar ele para dentro da
// ferramenta"). Confere: o link lido, o anúncio montado a partir da página do Facebook, a entrada na biblioteca certa com o vídeo
// (mesmo abaixo da regra), a confirmação quando é de outra página, pela lista (acha ou cadastra a biblioteca) e a coleta seguinte,
// que não pode tirar do ar quem ela não enxerga.
const { test, before, after } = require('node:test');
const assert = require('node:assert');
const { execFileSync } = require('child_process');
const http = require('http');
const fs = require('fs');
const os = require('os');
const path = require('path');
const Spy = require('../spy.js');
const SpyLink = require('../public/spy-link.js');
const { montarAnuncio } = require('../spy-navegador.js');

const DIA = 86400000, D1 = Date.parse('2027-01-02T15:00:00Z');
const espera = ms => new Promise(r => setTimeout(r, ms));
let dir, srv, base, relogio = D1, N, respostas = {}, pedidos = [];
const buscador = { disponivel: () => true, async buscar(ids, cb, extra) {
  pedidos.push({ ids: ids.slice(), extra }); await espera(5);
  for (const id of ids) { const r = respostas[id]; if (r === 'login') { await cb(id, { login: true, erro: 'o Facebook pediu login' }); return { bloqueado: false, erro: '' }; } if (r) await cb(id, r); }
  return { erro: '' };
} };
const vid = n => base + '/cdn/' + n + '?oe=FFFFFFFF';
const lido = (id, extra, midia) => Object.assign({ anuncio: Object.assign({ ad_archive_id: id, page_id: '211280776068425', page_name: 'Zanon Macedo', copy: 'Depois dos 40 ' + id, titulo: 'Aula', cta: 'Ver detalhes',
  link_destino: 'http://pg.zanon40mais.com.br/vsl02/', inicio_veiculacao: Math.floor((D1 - 2 * DIA) / 1000), plataformas: ['facebook'], quantidade: 1, collation_id: '', tem_midia: true }, extra) }, midia || { video: vid('v1.mp4') });
const pronto = async p => { for (let i = 0; i < 300; i++) { const x = N.andamentoPuxar(p.id); if (x.estado !== 'buscando') return x; await espera(10); } throw new Error('não terminou'); };
const filaVazia = async () => { for (let i = 0; i < 400 && (N.fila().fila || N.fila().rodando || N.estadoBusca().rodando); i++) await espera(25); };
const puxar = async (bib, link, d) => pronto(N.puxarAnuncio(bib, Object.assign({ link: /^\d+$/.test(link) ? 'https://www.facebook.com/ads/library/?id=' + link : link }, d), 'Lucas'));

before(async () => {
  dir = fs.mkdtempSync(path.join(process.env.TMPDIR || os.tmpdir(), 'tmx-puxar-'));
  fs.mkdirSync(path.join(dir, 'cdn'));
  ['v1', 'v2'].forEach((v, i) => execFileSync(Spy.FFMPEG, ['-hide_banner', '-loglevel', 'error', '-y', '-f', 'lavfi', '-i', (i ? 'testsrc2' : 'mandelbrot') + '=size=240x426:rate=25', '-f', 'lavfi', '-i', 'sine=frequency=' + (300 + i * 400) + ':duration=3', '-t', '3',
    '-c:v', 'libx264', '-pix_fmt', 'yuv420p', '-c:a', 'aac', path.join(dir, 'cdn', v + '.mp4')]));
  srv = await new Promise(r => { const s = http.createServer((q, res) => { const f = path.join(dir, 'cdn', path.basename(new URL(q.url, 'http://x').pathname)); if (!fs.existsSync(f)) { res.writeHead(404); return res.end(); } res.writeHead(200); res.end(fs.readFileSync(f)); }).listen(0, '127.0.0.1', () => r(s)); });
  base = 'http://127.0.0.1:' + srv.address().port;
  N = Spy.criarNucleo({ dir, agora: () => relogio, midia: Spy.midiaDisco(path.join(dir, 'm')), tmpDir: path.join(dir, 'tmp'), baixarQualquer: true, buscador });
});
after(() => { try { N.db.close(); } catch (e) {} srv.close(); fs.rmSync(dir, { recursive: true, force: true }); });

test('o link de um anúncio: o que o Facebook copia, o endereço inteiro, só o número e a linha do cartão', () => {
  const id = '1875744340100486';
  assert.deepStrictEqual(SpyLink.lerAnuncio('https://www.facebook.com/ads/library/?id=' + id), { id, pais: '', pagina: '' });
  assert.deepStrictEqual(SpyLink.lerAnuncio('facebook.com/ads/library/?active_status=active&country=PT&id=' + id + '&view_all_page_id=211280776068425'), { id, pais: 'PT', pagina: '211280776068425' });
  assert.strictEqual(SpyLink.lerAnuncio(' ' + id + ' ').id, id);
  assert.strictEqual(SpyLink.lerAnuncio('Identificação da biblioteca: ' + id).id, id);
  for (const x of ['', 'zanon40mais.com.br', 'https://www.facebook.com/ads/library/?view_all_page_id=211280776068425', 'https://outro.com/?id=' + id, 'https://www.facebook.com/ads/library/?id=abc']) assert.strictEqual(SpyLink.lerAnuncio(x), null, x);
  assert.strictEqual(SpyLink.ler('211280776068425').tipo, 'pagina', 'no cadastro, só o número continua sendo a página');
});

test('o anúncio montado da página: dados prontos, catálogo e, sem eles, o que dá pra ler do cartão', () => {
  const a = montarAnuncio('1875744340100486', { obj: { ad_archive_id: '1875744340100486', page_id: '211280776068425', start_date: 1797321600, collation_count: 3, collation_id: '1203', publisher_platform: ['FACEBOOK', 'INSTAGRAM'],
    snapshot: { page_name: 'Zanon Macedo', body: { text: 'Depois dos 40' }, title: null, caption: 'pg.zanon40mais.com.br', cta_text: 'Ver detalhes', cta_type: 'SEE_DETAILS', link_url: 'http://pg.zanon40mais.com.br/vsl02/', videos: [{}], images: [], cards: [] } }, cartao: {} });
  assert.deepStrictEqual([a.page_id, a.page_name, a.copy, a.titulo, a.link_destino, a.inicio_veiculacao, a.quantidade, a.plataformas, a.tem_midia],
    ['211280776068425', 'Zanon Macedo', 'Depois dos 40', '', 'http://pg.zanon40mais.com.br/vsl02/', 1797321600, 3, ['facebook', 'instagram'], true]);
  const cat = montarAnuncio('1', { obj: { snapshot: { body: { text: '{{product.brand}}' }, cards: [{ body: 'Copy do cartão', title: 'T1', link_url: 'https://a.com' }] } }, cartao: {} });
  assert.deepStrictEqual([cat.copy, cat.titulo, cat.link_destino, cat.tem_midia], ['Copy do cartão', 'T1', 'https://a.com', true]);
  const so = montarAnuncio('1', { obj: null, cartao: { page_id: '77', page_name: 'Fulana', link: 'https://b.com/x', texto: 'Ativo\nVeiculação iniciada em 5 de dez de 2026 · Tempo total ativo: 19h\n4 anúncios usam esse criativo' } });
  assert.deepStrictEqual([so.page_id, so.page_name, so.link_destino, so.inicio_veiculacao, so.quantidade, so.tem_midia], ['77', 'Fulana', 'https://b.com/x', '2026-12-05', 4, null]);
  assert.strictEqual(montarAnuncio('1', null).page_id, '', 'página vazia não quebra');
});

let bib;
test('dentro da biblioteca: entra com texto, página, data e vídeo, mesmo com 2 dias no ar (abaixo da regra)', async () => {
  bib = N.criarBiblioteca({ tipo: 'dominio', referencia: 'zanon40mais.com.br', nome: 'Zanon' }).biblioteca;
  respostas['50000001'] = lido('50000001');
  const p = await puxar(bib.id, '50000001');
  assert.deepStrictEqual([p.estado, p.ja, p.pagina, p.biblioteca_id, p.aviso], ['pronto', false, 'Zanon Macedo', bib.id, '']);
  assert.deepStrictEqual(pedidos.pop(), { ids: ['50000001'], extra: { pais: 'BR', completo: true } });
  await filaVazia();
  const d = N.detalheBiblioteca(bib.id), c = d.criativos.find(x => x.id === p.criativo_id);
  assert.deepStrictEqual([c.midia_status, c.copy, c.titulo, c.dias_no_ar, c.anuncios_ativos, c.dominio], ['ok', 'Depois dos 40 50000001', 'Aula', 2, 1, 'pg.zanon40mais.com.br']);
  assert.deepStrictEqual([d.biblioteca.ultima_coleta_em, d.biblioteca.status, d.serie.length], [null, 'na_fila', 0], 'não é coleta: nem foto do dia, nem data de coleta');
  assert.strictEqual(N.q('SELECT puxado_por FROM spy_anuncio_bib WHERE ad_archive_id=?').get('50000001').puxado_por, 'Lucas');
});

test('já estava na biblioteca com o vídeo: responde na hora, sem abrir o Facebook', () => {
  const n = pedidos.length, p = N.puxarAnuncio(bib.id, { link: '50000001' }, 'Lucas');
  assert.deepStrictEqual([p.estado, p.ja, pedidos.length], ['pronto', true, n]);
});

test('vídeo igual ao de outro anúncio junta no mesmo criativo; sem vídeo entra com o aviso', async () => {
  respostas['50000002'] = lido('50000002');
  const a = await puxar(bib.id, '50000002'); await filaVazia();
  assert.strictEqual(a.criativo_id, N.resolver(N.q('SELECT criativo_id FROM spy_anuncio WHERE ad_archive_id=?').get('50000001').criativo_id));
  respostas['50000003'] = lido('50000003', {}, { temVideo: true, erro: 'o vídeo deste anúncio não tem link direto' });
  const s = await puxar(bib.id, '50000003');
  assert.strictEqual(s.estado, 'pronto'); assert.match(s.aviso, /sem o vídeo: o vídeo deste anúncio/);
  assert.strictEqual(N.detalheCriativo(s.criativo_id).midia_status, 'sem_link');
  respostas['50000004'] = lido('50000004', { tem_midia: false }, { erro: 'o anúncio não tem vídeo nem imagem' });
  const t = await puxar(bib.id, '50000004');
  assert.deepStrictEqual([t.estado, t.aviso, N.detalheCriativo(t.criativo_id).tipo], ['pronto', '', 'texto']);
});

test('anúncio de outra página espera confirmar; confirmou, entra aqui', async () => {
  respostas['50000005'] = lido('50000005', { page_id: '999', page_name: 'Outra Página', link_destino: 'https://outra.com' }, { video: vid('v2.mp4') });
  const p = await puxar(bib.id, '50000005');
  assert.deepStrictEqual([p.estado, p.pagina, p.dominio], ['confirmar', 'Outra Página', 'outra.com']);
  assert.strictEqual(N.q('SELECT COUNT(*) n FROM spy_anuncio WHERE ad_archive_id=?').get('50000005').n, 0, 'nada gravado antes do sim');
  const c = N.confirmarPuxar(p.id);
  assert.deepStrictEqual([c.estado, c.biblioteca_id], ['pronto', bib.id]);
  assert.throws(() => N.confirmarPuxar(p.id), /não está mais esperando/);
  await filaVazia();
  // mesma página com outro domínio (o Zanon usa dois): não pergunta
  respostas['50000006'] = lido('50000006', { link_destino: 'http://pg.zanon40.com.br/vsl02/' }, { video: vid('v2.mp4') });
  assert.strictEqual((await puxar(bib.id, '50000006')).estado, 'pronto');
  await filaVazia();
});

test('o que dá errado fica escrito: saiu do ar, login, navegador mudo, link que não é de anúncio', async () => {
  respostas['50000007'] = { saiu: true, erro: 'saiu' };
  assert.match((await puxar(bib.id, '50000007')).erro, /não está na Biblioteca: ele saiu do ar, ou não roda no Brasil/);
  respostas['50000008'] = 'login';
  assert.match((await puxar(bib.id, '50000008')).erro, /pediu login/);
  assert.match((await puxar(bib.id, '50000009')).erro, /não mostrou esse anúncio/);
  assert.throws(() => N.puxarAnuncio(bib.id, { link: 'https://www.facebook.com/ads/library/?view_all_page_id=211280776068425' }), /Não reconheci/);
  assert.throws(() => N.puxarAnuncio('bib-nao-existe', { link: '50000001' }), /Biblioteca não encontrada/);
  assert.ok(!N.andamentoPuxar('px_nada'));
});

test('a coleta do dia seguinte não tira do ar o puxado que ela não viu; o Facebook é que diz', async () => {
  relogio = D1 + DIA;
  const r = N.registrarColeta(bib.id, { completa: true, anuncios: [{ ad_archive_id: '50000001', page_id: '211280776068425', page_name: 'Zanon Macedo', copy: 'x', inicio_veiculacao: '2026-12-31' }] });
  assert.strictEqual(r.anuncios_parados, 0);
  const ativo = id => N.q('SELECT a.ativo, ab.ativo ab, ab.so_puxado so FROM spy_anuncio a JOIN spy_anuncio_bib ab ON ab.ad_archive_id=a.ad_archive_id WHERE a.ad_archive_id=?').get(id);
  assert.deepStrictEqual(Object.assign({}, ativo('50000001')), { ativo: 1, ab: 1, so: 0 }, 'a coleta viu: vira anúncio comum');
  assert.deepStrictEqual(Object.assign({}, ativo('50000005')), { ativo: 1, ab: 1, so: 1 });
  // o servidor confere os que a coleta não viu: o 5 saiu, o 6 continua
  respostas['50000005'] = { saiu: true }; pedidos = [];
  assert.strictEqual(await N.conferirPuxados(bib.id), 1);
  assert.deepStrictEqual(pedidos[0].ids.slice().sort(), ['50000002', '50000003', '50000004', '50000005', '50000006']);
  assert.deepStrictEqual([ativo('50000005').ativo, ativo('50000006').ativo, ativo('50000003').ativo], [0, 1, 1]);
  assert.ok(N.q('SELECT fim_veiculacao f FROM spy_anuncio WHERE ad_archive_id=?').get('50000005').f);
  // o que virou comum e some da lista inteira sai do ar pela coleta, como sempre
  relogio = D1 + 2 * DIA;
  const r2 = N.registrarColeta(bib.id, { completa: true, anuncios: [{ ad_archive_id: '50000006', page_id: '211280776068425', page_name: 'Zanon Macedo', copy: 'x' }] });
  assert.deepStrictEqual([r2.anuncios_parados, ativo('50000001').ativo], [1, 0]);
  // saiu do ar e voltou: o link traz de novo
  respostas['50000005'] = lido('50000005', { page_id: '999', page_name: 'Outra Página', link_destino: 'https://outra.com' }, { video: vid('v2.mp4') });
  await filaVazia();
  const v = N.puxarAnuncio(bib.id, { link: '50000005' }, 'Lucas');
  assert.strictEqual(v.estado, 'buscando', 'fora do ar aqui: abre o Facebook de novo');
  assert.strictEqual((await pronto(v)).estado, 'pronto');
  assert.deepStrictEqual([ativo('50000005').ativo, N.q('SELECT fim_veiculacao f FROM spy_anuncio WHERE ad_archive_id=?').get('50000005').f], [1, null]);
});

test('pela lista: acha a biblioteca do domínio; página nova cadastra a biblioteca com o nome e o nicho escolhidos', async () => {
  respostas['50000010'] = lido('50000010', {}, { video: vid('v2.mp4') });
  const a = await puxar('', '50000010');
  assert.deepStrictEqual([a.estado, a.biblioteca_id, a.nova_biblioteca], ['pronto', bib.id, false]);
  const nic = N.salvarNicho({ nome: 'Emagrecimento' });
  respostas['50000011'] = lido('50000011', { page_id: '4242', page_name: 'Nutri Nova', link_destino: 'https://nutrinova.com.br/vsl' }, { video: vid('v1.mp4') });
  const b = await puxar('', '50000011', { nicho_id: nic.id, ouro: false });
  const nova = N.bibRow(b.biblioteca_id);
  assert.deepStrictEqual([b.estado, b.nova_biblioteca, nova.tipo, nova.referencia, nova.nome, nova.nicho_id, nova.ouro], ['pronto', true, 'pagina', '4242', 'Nutri Nova', nic.id, 0]);
  respostas['50000012'] = lido('50000012', { page_id: '4242', page_name: 'Nutri Nova', link_destino: 'https://nutrinova.com.br/vsl' }, { video: vid('v1.mp4') });
  const c = await puxar('', '50000012');
  assert.deepStrictEqual([c.biblioteca_id, c.nova_biblioteca], [b.biblioteca_id, false], 'o segundo anúncio dela não cadastra de novo');
  await filaVazia();
});

test('numa empresa cliente, o pedido passa pela plataforma com o anúncio inteiro', async () => {
  const vistos = [];
  const at = Spy.criarAtendente({ midia: null, agora: () => relogio, buscador: { disponivel: () => true, async buscar(ids, cb, extra) { vistos.push(extra); for (const id of ids) await cb(id, lido(id)); return { erro: '' }; } } });
  const v = Spy.viaPortaria((cmd, d) => at('empresaaa', cmd, d));
  let r = null;
  await v.buscador.buscar(['50000020'], (id, x) => { r = x; }, { pais: 'BR', completo: true });
  assert.strictEqual(r.anuncio.page_name, 'Zanon Macedo');
  await v.buscador.buscar(['50000021'], () => {}, { pais: 'BR' });
  assert.deepStrictEqual(vistos, [{ pais: 'BR', completo: true }, { pais: 'BR', completo: false }]);
});

test('pelas rotas: exige login, a equipe puxa, e sem navegador o servidor diz o porquê', async () => {
  const express = require('express'), app = express(); app.use(express.json());
  const d2 = fs.mkdtempSync(path.join(dir, 'rotas-'));
  let nav = buscador;
  const montado = Spy({ app, SOU_TMX: true, DATA_DIR: d2, empresa: 'tmx', buscador: { disponivel: () => nav.disponivel(), buscar: (...a) => nav.buscar(...a) },
    authUsuario: (req, res, next) => { if (req.headers.authorization !== 'Bearer ok') return res.status(401).json({ error: 'Entre de novo.' }); req.user = { nome: 'Lucas' }; next(); } });
  const s = await new Promise(r => { const x = app.listen(0, '127.0.0.1', () => r(x)); });
  const chamar = async (m, c, corpo, token) => { const r = await fetch('http://127.0.0.1:' + s.address().port + c, { method: m, headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + (token || 'ok') }, body: corpo ? JSON.stringify(corpo) : undefined }); return { status: r.status, d: await r.json() }; };
  try {
    assert.strictEqual((await chamar('POST', '/api/spy/puxar', { link: '50000030' }, 'nao')).status, 401);
    respostas['50000030'] = lido('50000030', { page_id: '5151', page_name: 'Pelas Rotas' }, { temVideo: true, erro: 'sem link direto' });
    let r = await chamar('POST', '/api/spy/puxar', { link: 'https://www.facebook.com/ads/library/?id=50000030', nome: 'Rotas', ouro: true });
    assert.deepStrictEqual([r.status, r.d.pedido.estado], [200, 'buscando']);
    for (let i = 0; i < 200 && r.d.pedido.estado === 'buscando'; i++) { await espera(10); r = await chamar('GET', '/api/spy/puxar/' + r.d.pedido.id); }
    assert.deepStrictEqual([r.d.pedido.estado, r.d.pedido.nova_biblioteca], ['pronto', true]);
    const det = (await chamar('GET', '/api/spy/bibliotecas/' + r.d.pedido.biblioteca_id)).d;
    assert.deepStrictEqual([det.biblioteca.nome, det.biblioteca.ouro, det.criativos.length], ['Rotas', true, 1]);
    respostas['50000031'] = lido('50000031', { page_id: '7', page_name: 'Alheia', link_destino: 'https://alheia.com' });
    let c = await chamar('POST', '/api/spy/bibliotecas/' + det.biblioteca.id + '/puxar', { link: '50000031' });
    for (let i = 0; i < 200 && c.d.pedido.estado === 'buscando'; i++) { await espera(10); c = await chamar('GET', '/api/spy/puxar/' + c.d.pedido.id); }
    assert.strictEqual(c.d.pedido.estado, 'confirmar');
    assert.strictEqual((await chamar('POST', '/api/spy/puxar/' + c.d.pedido.id + '/confirmar', {})).d.pedido.estado, 'pronto');
    assert.strictEqual((await chamar('GET', '/api/spy/puxar/px_nada')).status, 404);
    nav = { disponivel: () => false };
    const sem = await chamar('POST', '/api/spy/puxar', { link: '50000099' });
    assert.deepStrictEqual([sem.status, /navegador do servidor não está instalado/.test(sem.d.error)], [400, true]);
  } finally { s.close(); void montado; }
});
