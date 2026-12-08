// O gasto do Resultado do funil igual ao da Análise de tráfego (08/12/2026). O Resultado guarda uma cópia do gasto de
// cada dia; a cópia tirada no meio do dia ficava pra sempre se ninguém abrisse a tela depois que o dia fechou, e em 04 e
// 05/12 o funil do CONCURSO ficou R$ 5.157 abaixo da Análise. Sobe o servidor com uma Meta falsa, abre o Resultado de
// um dia de 3 dias atrás, a Meta passa a dizer um gasto maior pra esse dia e o Resultado tem que acompanhar.
const { test, before, after } = require('node:test');
const assert = require('node:assert');
const { spawn } = require('child_process');
const http = require('http');
const fs = require('fs');
const os = require('os');
const path = require('path');

const RAIZ = path.join(__dirname, '..');
const TOKEN_META = 'EAAtokenDoGastoDoFunilIgualAoDaAnaliseDeTeste1234567890abcdefghij';
const espera = ms => new Promise(r => setTimeout(r, ms));
const diaBR = atras => new Date(Date.now() - 3 * 3600000 - atras * 86400000).toISOString().slice(0, 10);
const DIA = diaBR(3);   // um dia já fechado: nem hoje nem ontem
let meta, srv, dir, base, log = '', dono;
const ate = async (cond, ms, oQue) => { const fim = Date.now() + ms; for (;;) { try { if (await cond()) return; } catch (e) {} if (Date.now() > fim) throw new Error('demorou demais: ' + oQue + '\n' + log.slice(-2000)); await espera(150); } };

const C = { concurso: '1000000000100', renda: '1000000000200' };
const campanhas = [
  { id: C.concurso, name: 'CBO 1-1-3 | CONCURSO | ' + C.concurso, status: 'ACTIVE', effective_status: 'ACTIVE', daily_budget: '50000', created_time: '2026-11-01T10:00:00-0300', account_id: '111' },
  { id: C.renda, name: 'ABO | RENDA | ' + C.renda, status: 'ACTIVE', effective_status: 'ACTIVE', daily_budget: '20000', created_time: '2026-11-01T10:00:00-0300', account_id: '111' }
];
let gastoConcurso = '1200.00';   // o que a Meta diz do dia; muda no meio do teste (o dia "fecha" depois)
function falsa(req, res) {
  const u = new URL(req.url, 'http://x'), p = u.pathname.replace(/^\/v[\d.]+\//, ''), q = u.searchParams;
  const ok = o => { res.setHeader('Content-Type', 'application/json'); res.end(JSON.stringify(o)); };
  if (req.method === 'POST') { req.resume(); req.on('end', () => ok({ success: true })); return; }
  if (p === 'me/permissions') return ok({ data: ['ads_read', 'ads_management'].map(permission => ({ permission, status: 'granted' })) });
  if (p === 'me/adaccounts') return ok({ data: [{ id: 'act_111', account_id: '111', name: 'ca 2', account_status: 1, currency: 'BRL', timezone_name: 'America/Sao_Paulo' }] });
  if (p === 'me') return ok({ id: '77', name: 'Pessoa Exemplo' });
  if (p === 'act_111/campaigns') return ok({ data: campanhas });
  if (p === 'act_111/insights' && q.get('time_increment') && !q.get('breakdowns') && (q.get('level') || 'campaign') === 'campaign') return ok({ data: [
    { campaign_id: C.concurso, campaign_name: campanhas[0].name, date_start: DIA, spend: gastoConcurso, impressions: '20000', inline_link_clicks: '400' },
    { campaign_id: C.renda, campaign_name: campanhas[1].name, date_start: DIA, spend: '300.00', impressions: '5000', inline_link_clicks: '90' }] });
  ok({ data: [] });
}
async function chamar(metodo, c, { token, corpo } = {}) {
  const headers = {}; if (token) headers.Authorization = 'Bearer ' + token; if (corpo !== undefined) headers['Content-Type'] = 'application/json';
  const r = await fetch(base + c, { method: metodo, headers, body: corpo !== undefined ? JSON.stringify(corpo) : undefined });
  let dados = null; try { dados = await r.json(); } catch (e) {}
  return { status: r.status, dados };
}
const puxar = () => ate(async () => (await chamar('POST', '/api/meta/puxar', { token: dono, corpo: { dias: 5 } })).status === 200, 30000, 'puxada da Meta');
const investido = async () => {
  const r = await chamar('GET', '/api/funil/resultado?funil=f1&de=' + DIA + '&ate=' + DIA + '&buscar=0', { token: dono });
  assert.strictEqual(r.status, 200, JSON.stringify(r.dados));
  return r.dados.cards.investimento;
};

before(async () => {
  meta = await new Promise(r => { const s = http.createServer(falsa).listen(0, '127.0.0.1', () => r(s)); });
  dir = fs.mkdtempSync(path.join(process.env.TMPDIR || os.tmpdir(), 'tmx-funil-gasto-'));
  fs.writeFileSync(path.join(dir, 'db.json'), JSON.stringify({ store: {
    sl_projetos_meta: { CONCURSO: { contas: ['111'], regra: 'CONCURSO' }, RENDA: { contas: ['111'], regra: 'RENDA' } },
    sl_funis: [{ id: 'f1', nome: 'KALEBE', projeto: 'CONCURSO', fontes: [], ligacoes: [], _updatedAt: Date.now(),
      etapas: [{ id: 'pag', nome: 'Página', tipo: 'vsl', url: 'https://site.test/vsl', x: 0, y: 0 }] }] },
    timestamps: {}, api_tokens: [], api_logs: [], sessions: [] }));
  const porta = 49000 + Math.floor(Math.random() * 1500);
  base = 'http://127.0.0.1:' + porta;
  srv = spawn(process.execPath, [path.join(RAIZ, 'server.js')], { cwd: RAIZ, env: { PATH: process.env.PATH, HOME: process.env.HOME, PORT: String(porta), TMX_DATA_DIR: dir,
    META_API_BASE_TESTE: 'http://127.0.0.1:' + meta.address().port + '/v25.0' }, stdio: ['ignore', 'pipe', 'pipe'] });
  srv.stdout.on('data', b => { log += b; }); srv.stderr.on('data', b => { log += b; });
  await ate(async () => (await fetch(base + '/api/ping')).ok, 20000, 'servidor subir');
  await ate(() => /sessões derrubadas/.test(log), 40000, 'a rotina das sessões rodar');
  dono = (await chamar('POST', '/api/auth/login', { corpo: { email: 'thiago@axcend.com', senha: 'axcend2026' } })).dados.token;
  assert.strictEqual((await chamar('POST', '/api/meta/conexao', { token: dono, corpo: { token: TOKEN_META } })).status, 200);
  await puxar();
});
after(async () => {
  if (srv && srv.exitCode === null) { srv.kill('SIGTERM'); await Promise.race([new Promise(r => srv.once('exit', r)), espera(10000)]); }
  if (dir) fs.rmSync(dir, { recursive: true, force: true });
  if (meta) meta.close();
});

test('o Resultado do funil acompanha o gasto que a Meta fechou depois', async () => {
  // a primeira vez guarda a cópia do dia: só a campanha do CONCURSO entra
  assert.strictEqual(await investido(), 1200);
  // a Meta fecha o dia com mais gasto; a cópia não pode ficar no número antigo
  gastoConcurso = '1834.55';
  await puxar();
  assert.strictEqual(await investido(), 1834.55);
  // sem número novo da Meta a cópia continua valendo
  assert.strictEqual(await investido(), 1834.55);
});
