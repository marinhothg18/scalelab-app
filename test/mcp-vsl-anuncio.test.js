// VSL por anúncio no MCP (16/12/2026, pedido do Thiago): os números da parte Origem do tráfego
// da Análise de VSL, anúncio por anúncio, pro Claude cruzar anúncio × lead sem abrir a tela.
// Sobe o servidor com uma VTurb falsa e confere: junta as veiculações do mesmo anúncio, a retenção
// aos 1, 3 e 5 min sai da curva de cada anúncio (histograma somado com os plays únicos dele),
// pitch, cliques, vendas e conversão do play, a soma, e o que acontece sem UTM ou com nome ambíguo.
const { test, before, after } = require('node:test');
const assert = require('node:assert');
const { spawn } = require('child_process');
const http = require('http');
const fs = require('fs');
const os = require('os');
const path = require('path');

const RAIZ = path.join(__dirname, '..');
const espera = ms => new Promise(r => setTimeout(r, ms));
let vturb, srv, dir, base, log = '', chave;
const pedidos = [];
const ate = async (cond, ms, oQue) => { const fim = Date.now() + ms; for (;;) { try { if (await cond()) return; } catch (e) {} if (Date.now() > fim) throw new Error('demorou demais: ' + oQue + '\n' + log.slice(-2000)); await espera(150); } };

const LD2 = 'aaaaaaaaaaaaaaaaaaaaaaa2', LD1 = 'aaaaaaaaaaaaaaaaaaaaaaa1';
const ESTATS = [
  { grouped_field: 'AD15|52569631627810', total_viewed: 34, total_viewed_device_uniq: 30, total_started: 22, total_started_device_uniq: 20, engagement_rate: 20,
    total_over_pitch: 4, total_clicked_device_uniq: 2, total_conversions: 1, total_amount_brl: 29700 },
  { grouped_field: 'AD15|52569631627999', total_viewed: 11, total_viewed_device_uniq: 10, total_started: 5, total_started_device_uniq: 5, engagement_rate: 10,
    total_over_pitch: 1, total_clicked_device_uniq: 0, total_conversions: 0, total_amount_brl: 0 },
  { grouped_field: 'AD07', total_viewed: 9, total_viewed_device_uniq: 8, total_started: 4, total_started_device_uniq: 4, engagement_rate: 5,
    total_over_pitch: 0, total_clicked_device_uniq: 0, total_conversions: 0, total_amount_brl: 0 },
  { grouped_field: 'AD99', total_viewed: 3, total_viewed_device_uniq: 3, total_started: 0, total_started_device_uniq: 0, engagement_rate: 0,
    total_over_pitch: 0, total_clicked_device_uniq: 0, total_conversions: 0, total_amount_brl: 0 }
];
// quantos saíram em cada ponto (histograma), por veiculação
const CURVAS = {
  'AD15|52569631627810': [[0, 3], [30, 2], [70, 5], [200, 4], [1500, 6]],
  'AD15|52569631627999': [[0, 1], [50, 1], [400, 3]],
  'AD07': [[0, 1], [100, 1], [1600, 2]]
};
function falsa(req, res) {
  let corpo = '';
  req.on('data', b => { corpo += b; });
  req.on('end', () => {
    const c = corpo ? JSON.parse(corpo) : {};
    pedidos.push({ caminho: req.url, corpo: c });
    const ok = o => { res.setHeader('Content-Type', 'application/json'); res.end(JSON.stringify(o)); };
    if (req.url === '/players/list') return ok([
      { id: LD2, name: 'LD2 [R$ 297] VSL ELOISA RUIZ COMPLETA.mp4', duration: 1760, pitch_time: 1410, created_at: '2026-12-15T10:00:00Z' },
      { id: LD1, name: 'LD1 [R$ 297]VSL ELOISA RUIZ COMPLETA.mp4', duration: 1760, pitch_time: 1410, created_at: '2026-12-14T10:00:00Z' }]);
    if (req.url === '/traffic_origin/stats') return ok(c.query_key === 'utm_content' && c.player_id === LD2 ? ESTATS : []);
    if (req.url === '/times/user_engagement_by_traffic_origin') {
      return ok((c.values || []).filter(v => CURVAS[v]).map(v => ({ group_key: v, group_values: CURVAS[v].map(([timed, n]) => ({ timed, totalUsers: n })) })));
    }
    ok({ data: [] });
  });
}
async function chamar(metodo, c, { token, corpo } = {}) {
  const headers = {}; if (token) headers.Authorization = 'Bearer ' + token; if (corpo !== undefined) headers['Content-Type'] = 'application/json';
  const r = await fetch(base + c, { method: metodo, headers, body: corpo !== undefined ? JSON.stringify(corpo) : undefined });
  let dados = null; try { dados = await r.json(); } catch (e) {}
  return { status: r.status, dados };
}
async function ferramenta(name, args) {
  const r = await chamar('POST', '/mcp?token=' + encodeURIComponent(chave), { corpo: { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args || {} } } });
  if (r.dados.error) return r.dados.error.message;
  return (r.dados.result.content || []).map(c => c.text).join('\n');
}

before(async () => {
  vturb = await new Promise(r => { const s = http.createServer(falsa).listen(0, '127.0.0.1', () => r(s)); });
  dir = fs.mkdtempSync(path.join(process.env.TMPDIR || os.tmpdir(), 'tmx-mcp-vsl-anuncio-'));
  fs.writeFileSync(path.join(dir, 'db.json'), JSON.stringify({ store: {}, timestamps: {}, api_tokens: [], api_logs: [], sessions: [] }));
  const porta = 47000 + Math.floor(Math.random() * 1500);
  base = 'http://127.0.0.1:' + porta;
  srv = spawn(process.execPath, [path.join(RAIZ, 'server.js')], { cwd: RAIZ, env: { PATH: process.env.PATH, HOME: process.env.HOME, PORT: String(porta), TMX_DATA_DIR: dir,
    VTURB_API_TOKEN: 'token-da-vturb-de-teste', TMX_VTURB_URL: 'http://127.0.0.1:' + vturb.address().port }, stdio: ['ignore', 'pipe', 'pipe'] });
  srv.stdout.on('data', b => { log += b; }); srv.stderr.on('data', b => { log += b; });
  await ate(async () => (await fetch(base + '/api/ping')).ok, 20000, 'servidor subir');
  await ate(() => /sessões derrubadas/.test(log), 40000, 'a rotina das sessões rodar');
  const dono = (await chamar('POST', '/api/auth/login', { corpo: { email: 'thiago@axcend.com', senha: 'axcend2026' } })).dados.token;
  chave = (await chamar('POST', '/api/tokens/generate', { token: dono, corpo: { nome: 'Claude do Thiago' } })).dados.token;
});
after(async () => {
  if (srv && srv.exitCode === null) { srv.kill('SIGTERM'); await Promise.race([new Promise(r => srv.once('exit', r)), espera(10000)]); }
  if (dir) fs.rmSync(dir, { recursive: true, force: true });
  if (vturb) vturb.close();
});

test('a ferramenta aparece na lista do MCP', async () => {
  const r = await chamar('POST', '/mcp?token=' + encodeURIComponent(chave), { corpo: { jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} } });
  const f = r.dados.result.tools.find(x => x.name === 'vsl_por_anuncio');
  assert.ok(f, 'vsl_por_anuncio não está na lista');
  assert.deepStrictEqual(f.inputSchema.required, ['player']);
});

test('anúncio por anúncio: veiculações juntas, retenção da curva de cada um, pitch, cliques e vendas', async () => {
  const t = await ferramenta('vsl_por_anuncio', { player: 'LD2' });
  assert.match(t, /^VSL LD2 \[R\$ 297\] VSL ELOISA RUIZ COMPLETA\.mp4 · hoje · por anúncio \(utm_content\)/);
  assert.match(t, /3 anúncios com visita\./);
  // AD15 = as duas veiculações somadas: 25 plays únicos; curva somada 4,2,1,5,4,3,6 → 25, 21, 19, 18, 13, 9, 6
  assert.match(t, /\nAD15 \(2 veiculações\)\n  25 plays únicos de 40 views únicas · play rate 62,5%\n  retenção: 1 min 76% · 3 min 72% · 5 min 52% · chegam no pitch 20,0% \(5 pessoas\)\n  2 cliques · 1 venda · conversão do play 4,00% · R\$\s297,00\n/);
  // AD07: 4 plays, curva 4, 3, 2
  assert.match(t, /\nAD07\n  4 plays únicos de 8 views únicas · play rate 50,0%\n  retenção: 1 min 100% · 3 min 75% · 5 min 75% · chegam no pitch 0,0% \(0 pessoas\) · poucos plays: a % muda muito com uma pessoa\n  0 cliques · 0 vendas · conversão do play 0,00%\n/);
  // sem play não tem curva nem retenção
  assert.match(t, /\nAD99\n  0 plays únicos de 3 views únicas · play rate 0,0%\n\n/);
  assert.ok(t.indexOf('AD15') < t.indexOf('AD07') && t.indexOf('AD07') < t.indexOf('AD99'), 'ordem pelos plays');
  assert.match(t, /SOMA DE TODOS OS ANÚNCIOS: 51 views únicas · 29 plays únicos · 5 no pitch · 2 cliques · 1 venda · R\$\s297,00/);
  assert.match(t, /Pitch marcado em 23min30\./);
  // a curva foi pedida com as veiculações cruas de cada anúncio
  const pedido = pedidos.filter(p => p.caminho === '/times/user_engagement_by_traffic_origin').pop();
  assert.deepStrictEqual(pedido.corpo.values.slice().sort(), ['AD07', 'AD15|52569631627810', 'AD15|52569631627999']);
  assert.strictEqual(pedido.corpo.player_id, LD2);
});

test('limite mostra só os que mais deram play, e a soma continua sendo de todos', async () => {
  const t = await ferramenta('vsl_por_anuncio', { player: LD2, limite: 1 });
  assert.match(t, /3 anúncios com visita; mostrando os 1 com mais plays\./);
  assert.ok(t.includes('\nAD15 (2 veiculações)') && !t.includes('\nAD07\n'));
  assert.match(t, /SOMA DE TODOS OS ANÚNCIOS: 51 views únicas/);
});

test('nome que bate em mais de uma VSL pergunta qual; sem UTM avisa; sem player pede', async () => {
  assert.match(await ferramenta('vsl_por_anuncio', { player: 'eloisa' }), /Mais de uma VSL tem "eloisa" no nome\. Qual delas\?/);
  assert.match(await ferramenta('vsl_por_anuncio', { player: 'LD1' }), /A VTurb não separou esta VSL por utm_content no período/);
  assert.match(await ferramenta('vsl_por_anuncio', { player: 'LD2', separar_por: 'campanha' }), /por campanha \(utm_campaign\)[\s\S]*não separou esta VSL por utm_campaign/);
  assert.match(await ferramenta('vsl_por_anuncio', { player: 'nada disso' }), /Não achei VSL com "nada disso"/);
  assert.match(await ferramenta('vsl_por_anuncio', {}), /Diga qual VSL em player:/);
});
