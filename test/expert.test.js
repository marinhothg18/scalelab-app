// Acesso de Expert (29/12/2026, pedido do Thiago): a dona do produto acompanha só o projeto dela. Vê Análise de tráfego ›
// Resumo e, no projeto, Resultado, Mapa, Análise de VSL, Vendas e Reembolsos; não vê cliente, não baixa lista, não vê campanha
// por campanha, não vê outro projeto e não muda nada. O corte que vale é o do servidor: aqui a Expert pede tudo pela rota.
const { test, before, after } = require('node:test');
const assert = require('node:assert');
const { spawn } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { DELA, OUTRO, CLIENTE, diaBR, item, dbInicial, semearBanco, avisoPayt, vturbFalsa } = require('./apoio/dois-projetos');

const RAIZ = path.join(__dirname, '..');
const espera = ms => new Promise(r => setTimeout(r, ms));
let srv, dir, base, vturb, log = '', dono, expert, vazia, socio;
const ate = async (cond, ms, oQue) => { const fim = Date.now() + ms; for (;;) { try { if (await cond()) return; } catch (e) {} if (Date.now() > fim) throw new Error('demorou demais: ' + oQue + '\n' + log.slice(-2500)); await espera(120); } };
let pedido = 0;
async function chamar(metodo, c, { token, corpo } = {}) {
  // o limite geral é de 200 pedidos por minuto por endereço, e aqui são mais: a cada 150, outro endereço
  const headers = { 'X-Forwarded-For': '10.0.0.' + (1 + Math.floor(pedido++ / 150)) }; if (token) headers.Authorization = 'Bearer ' + token; if (corpo !== undefined) headers['Content-Type'] = 'application/json';
  const r = await fetch(base + c, { method: metodo, headers, body: corpo !== undefined ? JSON.stringify(corpo) : undefined });
  const texto = await r.text(); let dados = null; try { dados = JSON.parse(texto); } catch (e) {}
  return { status: r.status, dados, texto };
}
const entrar = async (email, senha) => (await chamar('POST', '/api/auth/login', { corpo: { email, senha } })).dados.token;
const HOJE = diaBR(Date.now()), DE = diaBR(Date.now() - 2 * 86400000), PER = 'de=' + DE + '&ate=' + HOJE;
// nada do outro projeto, do cliente nem das campanhas pode aparecer no que ela recebe
const limpo = (r, onde) => ['OUTRO', OUTRO.camp, OUTRO.conta + '"', OUTRO.vsl, 'Fulana', CLIENTE.email, CLIENTE.telefone, DELA.campNome].forEach(x =>
  assert.ok(!r.texto.includes(x), onde + ' entregou "' + x + '": …' + r.texto.slice(Math.max(0, r.texto.indexOf(x) - 160), r.texto.indexOf(x) + 60)));
const DELA_ROTAS = {
  painel: '/api/metricas/meta/painel?' + PER, panorama: '/api/metricas/meta/panorama?' + PER, filtros: '/api/metricas/meta/filtros?x=1',
  projetosMeta: '/api/metricas/meta/projetos', projetosUtmify: '/api/metricas/utmify/projetos', fonte: '/api/metricas/fonte',
  canal: '/api/vendas/por-canal?projeto=' + DELA.projeto + '&' + PER,
  resultado: '/api/funil/resultado?funil=' + DELA.funil + '&' + PER, stats: '/api/funil/stats?funil=' + DELA.funil + '&' + PER,
  numeros: '/api/funil/mapa-numeros?funil=' + DELA.funil + '&' + PER, blocos: '/api/funil/blocos?funil=' + DELA.funil + '&' + PER, agora: '/api/funil/agora?funil=' + DELA.funil,
  vendas: '/api/projeto/vendas?projeto=' + DELA.projeto + '&' + PER, reembolsos: '/api/projeto/reembolsos?projeto=' + DELA.projeto + '&' + PER,
  safra: '/api/projeto/reembolsos?por=compra&projeto=' + DELA.projeto + '&' + PER,
  vsls: '/api/vturb/painel?' + PER, retencao: '/api/vturb/retencao?player=' + DELA.vsl + '&' + PER, origem: '/api/vturb/origem?campo=utm_content&player=' + DELA.vsl + '&' + PER
};

before(async () => {
  vturb = await vturbFalsa();
  dir = fs.mkdtempSync(path.join(process.env.TMPDIR || os.tmpdir(), 'tmx-expert-'));
  fs.writeFileSync(path.join(dir, 'db.json'), JSON.stringify(dbInicial()));
  const porta = 59000 + Math.floor(Math.random() * 1500);
  base = 'http://127.0.0.1:' + porta;
  srv = spawn(process.execPath, [path.join(RAIZ, 'server.js')], { cwd: RAIZ, env: { PATH: process.env.PATH, HOME: process.env.HOME, PORT: String(porta), TMX_DATA_DIR: dir,
    VTURB_API_TOKEN: 'token-da-vturb-de-teste', TMX_VTURB_URL: vturb.url, TMX_UTMIFY_URL: 'http://127.0.0.1:1/mcp', META_API_BASE_TESTE: 'http://127.0.0.1:1/v25.0' }, stdio: ['ignore', 'pipe', 'pipe'] });
  srv.stdout.on('data', b => { log += b; }); srv.stderr.on('data', b => { log += b; });
  await ate(async () => (await fetch(base + '/api/ping')).ok, 20000, 'servidor subir');
  await ate(() => /sessões derrubadas/.test(log), 40000, 'a rotina das sessões rodar');
  dono = await entrar('thiago@axcend.com', 'axcend2026');
  semearBanco(dir);
  const pessoa = (id, resto) => item(id, Object.assign({ nome: id, email: id + '@tmx.test', senha: 'senha-de-teste-1', ativo: true }, resto));
  assert.strictEqual((await chamar('PUT', '/api/store/sl_usuarios', { token: dono, corpo: [pessoa('expert', { cargo: 'Expert', projetos: [DELA.projeto] }), pessoa('vazia', { cargo: 'Expert', projetos: [] }),
    pessoa('socio', { cargo: 'Sócio', projetos: [DELA.projeto] })] })).status, 200);
  const aviso = new URL((await chamar('POST', '/api/integracoes/vendas/gerar-token', { token: dono })).dados.urlWebhook, base).pathname;
  for (const [id, p, st] of [['REAL1', DELA, 'paid'], ['REAL2', DELA, 'paid'], ['REAL2', DELA, 'refunded'], ['REAL3', OUTRO, 'paid']])
    assert.strictEqual((await chamar('POST', aviso, { corpo: avisoPayt(id, p, st) })).status, 200);
  await chamar('GET', '/api/vturb/painel?' + PER, { token: dono });   // guarda a lista de vídeos, como em uso normal
  [expert, vazia, socio] = [await entrar('expert@tmx.test', 'senha-de-teste-1'), await entrar('vazia@tmx.test', 'senha-de-teste-1'), await entrar('socio@tmx.test', 'senha-de-teste-1')];
  assert.ok(expert && vazia && socio, log.slice(-1500));
});
after(async () => {
  if (srv && srv.exitCode === null) { srv.kill('SIGTERM'); await Promise.race([new Promise(r => srv.once('exit', r)), espera(10000)]); }
  if (vturb) vturb.srv.close();
  if (dir) fs.rmSync(dir, { recursive: true, force: true });
});

test('a carga do app leva só o que as telas dela usam', async () => {
  const cheia = await chamar('GET', '/api/store', { token: expert }), novas = await chamar('GET', '/api/updates/0', { token: expert });
  for (const [onde, r, s] of [['carga completa', cheia, cheia.dados], ['atualização', novas, novas.dados.data]]) {
    assert.strictEqual(r.status, 200, onde);
    limpo(r, onde);
    assert.deepStrictEqual(s.sl_funis.map(f => f.id), [DELA.funil], onde);
    assert.deepStrictEqual(s.sl_usuarios.map(u => u.id), ['expert'], onde + ': da equipe, só ela mesma');
    ['tasks', 'criativos', 'sl_quizzes', 'sl_custos', 'sl_produtos', 'sl_projetos_meta', 'sl_vendas', 'sl_notifs', 'sl_lixeira', 'sl_auditlog', 'msgs'].forEach(k => assert.ok(!(k in s) || !JSON.stringify(s[k]).includes('id'), onde + ' levou ' + k));
    assert.ok(!r.texto.includes('anotação da equipe') && !r.texto.includes('11900000000') && !/senhaHash|"senha"/.test(r.texto), onde);
  }
  assert.strictEqual(cheia.dados.sl_vsl_projetos[DELA.vsl], DELA.projeto, 'a VSL dela sai ligada ao projeto pelo nome, sem ninguém ter escolhido');
});

test('as telas dela abrem, com os números do projeto e mais nada', async (t) => {
  const r = {};
  for (const k of Object.keys(DELA_ROTAS)) await t.test(k, async () => {
    r[k] = await chamar('GET', DELA_ROTAS[k], { token: expert });
    assert.strictEqual(r[k].status, 200, r[k].texto.slice(0, 300));
    limpo(r[k], k);
  });
  await t.test('Resumo: 3 dias de gasto e as vendas do projeto', () => {
    const k = r.panorama.dados.kpis;
    assert.strictEqual(k.investimento, 300);
    assert.strictEqual(k.pedidos.aprovadas, 8, 'seis do banco, a REAL1 e a REAL2 (a devolução dela aparece à parte)');
    assert.deepStrictEqual(r.painel.dados.porCampanha, []);
    assert.deepStrictEqual(r.projetosMeta.dados.projetos.map(p => p.nome), [DELA.projeto]);
  });
  await t.test('Resultado e Vendas trazem os valores', () => {
    assert.ok(r.resultado.dados.cards.bruto > 0 && r.resultado.dados.cards.investimento === 300, JSON.stringify(r.resultado.dados.cards));
    assert.ok(r.vendas.dados.total.valor > 0 && r.vendas.dados.vendas.length >= 7);
    assert.ok(r.reembolsos.dados.reembolsos.length >= 1);
    r.reembolsos.dados.reembolsos.concat(r.safra.dados.reembolsos).forEach(x => assert.ok(!x.nome && !x.email && !x.telefone));
  });
  await t.test('VSL: só a dela', () => {
    assert.deepStrictEqual(r.vsls.dados.vsls.map(v => v.id), [DELA.vsl]);
    assert.deepStrictEqual(r.vsls.dados.todos.map(v => v.id), [DELA.vsl]);
  });
});

test('o Dono continua vendo o cliente no reembolso, e os totais dela são os mesmos dele', async () => {
  const d = {}, e = {};
  for (const k of ['reembolsos', 'vendas', 'resultado', 'canal']) { d[k] = await chamar('GET', DELA_ROTAS[k], { token: dono }); e[k] = await chamar('GET', DELA_ROTAS[k], { token: expert }); }
  assert.ok(d.reembolsos.texto.includes(CLIENTE.email));
  assert.deepStrictEqual(e.vendas.dados.total, d.vendas.dados.total);
  assert.deepStrictEqual(e.resultado.dados.cards, d.resultado.dados.cards);
  assert.deepStrictEqual([e.canal.dados.fontes, e.canal.dados.gasto], [d.canal.dados.fontes, d.canal.dados.gasto]);
  assert.strictEqual(e.reembolsos.dados.reembolsos.length, d.reembolsos.dados.reembolsos.length);
  const p = await chamar('GET', DELA_ROTAS.panorama + '&projeto=' + DELA.projeto, { token: dono }), x = await chamar('GET', DELA_ROTAS.panorama, { token: expert });
  assert.deepStrictEqual(x.dados.kpis, p.dados.kpis);
});

test('pedir outro projeto não funciona', async () => {
  for (const c of ['/api/metricas/meta/painel?projeto=' + OUTRO.projeto + '&' + PER, '/api/metricas/meta/panorama?projeto=' + OUTRO.projeto + '&' + PER, '/api/metricas/meta/filtros?projeto=' + OUTRO.projeto,
    '/api/vendas/por-canal?projeto=' + OUTRO.projeto + '&' + PER, '/api/vendas/por-canal?dash=d2&' + PER, '/api/funil/resultado?funil=' + OUTRO.funil + '&' + PER, '/api/funil/resultado?' + PER,
    '/api/funil/blocos?funil=' + OUTRO.funil, '/api/funil/agora?funil=' + OUTRO.funil, '/api/projeto/vendas?projeto=' + OUTRO.projeto + '&' + PER,
    '/api/projeto/reembolsos?projeto=' + OUTRO.projeto + '&' + PER, '/api/vturb/retencao?player=' + OUTRO.vsl + '&' + PER, '/api/vturb/origem?campo=utm_content&player=' + OUTRO.vsl + '&' + PER,
    // da VSL dela, por campanha e por conjunto também não
    '/api/vturb/origem?campo=utm_campaign&player=' + DELA.vsl + '&' + PER, '/api/vturb/origem?campo=utm_medium&player=' + DELA.vsl + '&' + PER, '/api/vturb/por-campo?campo=utm_campain&player=' + DELA.vsl + '&' + PER,
    '/api/vturb/retencao-por-origem?chave=utm_campaign&player=' + DELA.vsl + '&' + PER, '/api/vturb/origem-curvas?campo=utm_campaign&nomes=[]&player=' + DELA.vsl + '&' + PER]) {
    const r = await chamar('GET', c, { token: expert });
    assert.strictEqual(r.status, 403, c + ' → ' + r.status);
  }
  // sem dizer o projeto, a conta é a do projeto dela, nunca a da empresa
  const semProjeto = await chamar('GET', '/api/vendas/por-canal?' + PER, { token: expert }), comProjeto = await chamar('GET', DELA_ROTAS.canal, { token: expert });
  assert.deepStrictEqual(semProjeto.dados.fontes, comProjeto.dados.fontes);
  for (const x of ['vendas', 'reembolsos']) {
    const sem = await chamar('GET', '/api/projeto/' + x + '?' + PER, { token: expert });
    limpo(sem, x + ' sem projeto');
    assert.deepStrictEqual(sem.dados[x], (await chamar('GET', DELA_ROTAS[x], { token: expert })).dados[x], x);
  }
  const v = await chamar('GET', '/api/vturb/painel?players=' + OUTRO.vsl + '&' + PER, { token: expert });
  limpo(v, 'painel da VTurb pedindo a VSL de outro projeto');
});

test('todas as outras rotas de leitura são recusadas', async () => {
  const codigo = fs.readFileSync(path.join(RAIZ, 'server.js'), 'utf8');
  const rotas = [...new Set([...codigo.matchAll(/^app\.get\((\[[^\]]+\]|'[^']+')/gm)].flatMap(m => [...m[1].matchAll(/'([^']+)'/g)].map(x => x[1])))].filter(r => r.startsWith('/api/'));
  assert.ok(rotas.length > 120, 'achei as rotas no código: ' + rotas.length);
  // as que abrem sem login (página pública, cadastro, pixel) e as da própria conta: a mesma resposta para qualquer pessoa
  const semLogin = new Set(), abertas = new Set(Object.values(DELA_ROTAS).map(c => c.split('?')[0]).concat(['/api/store', '/api/updates/:since', '/api/vturb/retencao-por-origem', '/api/vturb/por-campo', '/api/vturb/origem-curvas']));
  const propria = ['/api/me/sessoes', '/api/auth/me', '/api/sync/stream', '/api/tenant/branding'];
  const passou = [];
  for (const rota of rotas) {
    if (abertas.has(rota) || propria.includes(rota)) continue;
    const c = rota.replace(/:[a-zA-Z]+\*?/g, '1').replace(/\*/g, 'x');
    if ((await chamar('GET', c)).status !== 401) { semLogin.add(rota); continue; }
    const r = await chamar('GET', c, { token: expert });
    if (r.status !== 403 && r.status !== 401) passou.push(rota + ' → ' + r.status);
  }
  assert.deepStrictEqual(passou, []);
  // nenhuma rota de dados pode cair no grupo das públicas sem ninguém perceber
  ['/api/pessoas', '/api/leads', '/api/venda/:id', '/api/metricas/meta/niveis', '/api/metricas/meta/campanha', '/api/funil/diagnostico', '/api/produtos', '/api/custos', '/api/recuperacao'].filter(x => rotas.includes(x)).forEach(x => assert.ok(!semLogin.has(x), x));
});

test('ela não grava nada', async () => {
  for (const [m, c, corpo] of [['PUT', '/api/store/sl_funis', [item(DELA.funil, { nome: 'mudado', projeto: DELA.projeto, _updatedAt: Date.now() + 9000 })]], ['PUT', '/api/store/cfg', { cotacaoUSD: 1 }], ['PUT', '/api/store/tasks', [item(9, { titulo: 'x' })]],
    ['PUT', '/api/store/sl_usuarios', [item('expert', { cargo: 'Diretoria', projetos: [OUTRO.projeto], _updatedAt: Date.now() + 9000 })]], ['POST', '/api/lixeira/soft-delete', { key: 'sl_funis', itemId: DELA.funil }],
    ['POST', '/api/meta/status', { nivel: 'campanha', id: DELA.camp, status: 'PAUSED' }], ['POST', '/api/meta/orcamento', { nivel: 'campanha', id: DELA.camp, valor: 10 }], ['POST', '/api/projeto/config', { projeto: DELA.projeto }],
    ['POST', '/api/ia/auditoria', { projeto: DELA.projeto }], ['POST', '/api/push/inscrever', { endpoint: 'https://web.push.apple.com/x', keys: { p256dh: 'x', auth: 'y' } }], ['POST', '/api/tokens/generate', { nome: 'x' }], ['POST', '/api/regras-trafego/auto', { ligada: true }]]) {
    const r = await chamar(m, c, { token: expert, corpo });
    assert.strictEqual(r.status, 403, m + ' ' + c + ' → ' + r.status + ' ' + r.texto.slice(0, 120));
  }
  const s = (await chamar('GET', '/api/store', { token: dono })).dados, eu = s.sl_usuarios.find(u => u.id === 'expert');
  assert.deepStrictEqual([eu.cargo, eu.projetos, s.sl_funis.find(f => f.id === DELA.funil).nome], ['Expert', [DELA.projeto], 'Funil DEBORA']);
});

test('a própria conta funciona: ver quem é e trocar a senha', async () => {
  const eu = await chamar('GET', '/api/auth/me', { token: expert });
  assert.strictEqual(eu.status, 200);
  assert.ok(!/senha(Hash)?"/.test(eu.texto));
  const r = await chamar('POST', '/api/me/trocar-senha', { token: vazia, corpo: { senhaAtual: 'senha-de-teste-1', novaSenha: 'Outra-senha-de-teste-2' } });
  assert.strictEqual(r.status, 200, r.texto);
  vazia = await entrar('vazia@tmx.test', 'Outra-senha-de-teste-2');
  assert.ok(vazia, 'entra com a senha nova');
});

test('Expert sem projeto marcado não vê nada', async () => {
  const s = await chamar('GET', '/api/store', { token: vazia });
  assert.strictEqual(s.status, 200);
  limpo(s, 'carga sem projeto');
  assert.ok(!s.texto.includes(DELA.projeto), s.texto.slice(0, 500));
  for (const k of Object.keys(DELA_ROTAS)) assert.strictEqual((await chamar('GET', DELA_ROTAS[k], { token: vazia })).status, 403, k);
});

test('Sócio por projeto: o Resumo na fonte Meta abre, só com o projeto dele', async () => {
  for (const k of ['painel', 'panorama', 'filtros', 'canal', 'resultado', 'vsls']) {
    const r = await chamar('GET', DELA_ROTAS[k], { token: socio });
    assert.strictEqual(r.status, 200, k + ' ' + r.texto.slice(0, 200));
    ['OUTRO', OUTRO.camp, OUTRO.vsl].forEach(x => assert.ok(!r.texto.includes(x), k + ' entregou ' + x));
  }
  const p = await chamar('GET', DELA_ROTAS.painel, { token: socio });
  assert.deepStrictEqual(p.dados.porCampanha.map(c => c.campanhaId), [DELA.camp], 'ele continua vendo a campanha');
  assert.strictEqual((await chamar('GET', '/api/metricas/meta/panorama?projeto=' + OUTRO.projeto + '&' + PER, { token: socio })).status, 403);
});
