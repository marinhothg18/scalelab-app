// Teste grátis de 7 dias (02/12/2026): a pessoa pede pelo formulário da página de planos, a Diretoria da TMX libera na
// Central e o link cria a conta. Confere que nada abre sem a liberação, que os dias contam da criação da conta, que no fim
// só a equipe para de entrar, que "mais 7 dias" e o pagamento abrem de novo, e que empresa sem pedido de teste (as de
// teste internas, a SCALROI Review) não tem prazo. Os 7 dias aqui duram 4 segundos (TESTE_GRATIS_MS_TESTE).
const { test, before, after } = require('node:test');
const assert = require('node:assert');
const { spawn } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const RAIZ = path.join(__dirname, '..');
let dir, srv, base, log = '';
const espera = ms => new Promise(r => setTimeout(r, ms));
async function ate(cond, ms, oQue) {
  const fim = Date.now() + ms;
  for (;;) {
    try { if (await cond()) return; } catch (e) {}
    if (Date.now() > fim) throw new Error('demorou demais: ' + oQue + '\n' + log.slice(-3000));
    await espera(350);
  }
}
async function chamar(metodo, caminho, { token, corpo } = {}) {
  const headers = {};
  if (token) headers.Authorization = 'Bearer ' + token;
  if (corpo !== undefined) headers['Content-Type'] = 'application/json';
  const r = await fetch(base + caminho, { method: metodo, headers, body: corpo !== undefined ? JSON.stringify(corpo) : undefined, redirect: 'manual' });
  let dados = null;
  try { dados = await r.json(); } catch (e) {}
  return { status: r.status, dados };
}
before(async () => {
  dir = fs.mkdtempSync(path.join(process.env.TMPDIR || os.tmpdir(), 'tmx-teste-gratis-'));
  const porta = 51000 + Math.floor(Math.random() * 2000);
  base = 'http://127.0.0.1:' + porta;
  srv = spawn(process.execPath, [path.join(RAIZ, 'server.js')], {
    cwd: RAIZ, env: { PATH: process.env.PATH, HOME: process.env.HOME, PORT: String(porta), TMX_DATA_DIR: dir, URL_TMX: base,
      TESTE_GRATIS_MS_TESTE: '4000', COBRANCA_TICK_MS_TESTE: '250' }, stdio: ['ignore', 'pipe', 'pipe']
  });
  srv.stdout.on('data', b => { log += b; });
  srv.stderr.on('data', b => { log += b; });
  await ate(async () => (await fetch(base + '/api/ping')).ok, 20000, 'servidor subir');
  await ate(() => /sessões derrubadas/.test(log), 40000, 'a rotina das sessões rodar');   // roda uma vez em banco novo
});
after(async () => {
  if (srv && srv.exitCode === null) { srv.kill('SIGTERM'); await Promise.race([new Promise(r => srv.once('exit', r)), espera(10000)]); }
  if (dir) fs.rmSync(dir, { recursive: true, force: true });
});

test('teste grátis de 7 dias', async (t) => {
  const ctx = {};
  ctx.tmx = (await chamar('POST', '/api/auth/login', { corpo: { email: 'thiago@axcend.com', senha: 'axcend2026' } })).dados.token;
  const pedir = corpo => chamar('POST', '/api/teste-gratis', { corpo });
  const lista = async () => (await chamar('GET', '/api/plataforma/assinaturas', { token: ctx.tmx })).dados.assinaturas;
  const pedidoDe = async email => (await lista()).find(x => x.email === email);
  const naCentral = (id, oQue, corpo) => chamar('POST', '/api/plataforma/assinaturas/' + id + '/' + oQue, { token: ctx.tmx, corpo: corpo || {} });
  const cadastrar = (link, email, empresa) => chamar('POST', '/api/cadastro', { corpo: { c: new URL(link).searchParams.get('c'), nome: 'Dono', email, senha: 'senha-do-dono-1', empresa, projetos: [{ nicho: 'Fitness', nome: 'PROJETO' }] } });
  const eu = token => chamar('GET', '/api/auth/me', { token });
  const empresaDe = async nome => (await chamar('GET', '/api/plataforma/empresas', { token: ctx.tmx })).dados.empresas.find(x => x.nome === nome);

  await t.test('o formulário confere os dados e o pedido cai na Central, sem abrir nada', async () => {
    assert.strictEqual((await pedir({ email: 'ana@loja.com', whatsapp: '11999990000' })).dados.campo, 'nome');
    assert.strictEqual((await pedir({ nome: 'Ana', email: 'ana', whatsapp: '11999990000' })).dados.campo, 'email');
    assert.strictEqual((await pedir({ nome: 'Ana', email: 'ana@loja.com', whatsapp: '99' })).dados.campo, 'whatsapp');
    assert.strictEqual((await pedir({ nome: 'T', email: 'thiago@axcend.com', whatsapp: '11999990000' })).status, 409, 'quem já tem conta entra pelo login');
    assert.strictEqual((await pedir({ nome: 'Robô', email: 'robo@x.com', whatsapp: '11999990000', site: 'http://x' })).status, 200);
    assert.strictEqual((await pedir({ nome: 'Ana Souza', email: 'Ana@Loja.com', whatsapp: '(11) 99999-0000', plano: 'premium', investimento: 'Até R$ 10 mil por mês' })).status, 200);
    assert.strictEqual((await pedir({ nome: 'Ana Souza', email: 'ana@loja.com', whatsapp: '11999990000' })).dados.repetido, true, 'pedir de novo não abre outro');
    const l = await lista();
    assert.strictEqual(l.length, 1, 'o robô e o repetido não viram pedido');
    assert.strictEqual(l[0].status, 'pedido');
    assert.strictEqual(l[0].plano, 'premium');
    assert.strictEqual(l[0].whatsapp, '5511999990000');
    assert.strictEqual(l[0].obs, 'Até R$ 10 mil por mês');
    assert.ok(!l[0].convite, 'sem liberar, não existe link');
    ctx.ana = l[0].id;
    const notifs = (await chamar('GET', '/api/store', { token: ctx.tmx })).dados;
    assert.ok(JSON.stringify(notifs).includes('Pedido de teste grátis · Ana Souza'), 'a Diretoria da TMX é avisada');
  });

  await t.test('só a Diretoria da TMX libera, uma vez só', async () => {
    assert.strictEqual((await chamar('POST', '/api/plataforma/assinaturas/' + ctx.ana + '/liberar-teste', { corpo: {} })).status, 401);
    assert.strictEqual((await naCentral('nada12', 'liberar-teste')).status, 404);
    const dois = await Promise.all([naCentral(ctx.ana, 'liberar-teste'), naCentral(ctx.ana, 'liberar-teste')]);
    assert.deepStrictEqual(dois.map(x => x.status).sort(), [200, 409], 'dois cliques, um link');
    const r = dois.find(x => x.status === 200).dados;
    assert.match(r.link, /\/cadastro\?c=cv_/);
    assert.deepStrictEqual(r.enviado, { whatsapp: false, email: false }, 'sem WhatsApp e e-mail ligados, a Central sabe que não foi');
    const c = (await chamar('GET', '/api/cadastro/convite?c=' + new URL(r.link).searchParams.get('c'))).dados;
    assert.strictEqual(c.testeDias, 7);
    assert.strictEqual(c.plano, 'premium');
    assert.strictEqual(c.email, 'ana@loja.com');
    assert.strictEqual((await pedir({ nome: 'Ana', email: 'ana@loja.com', whatsapp: '11999990000' })).status, 409, 'já liberado');
    // link novo: o antigo deixa de valer
    const n = await naCentral(ctx.ana, 'liberar-teste', { novoLink: true });
    assert.strictEqual(n.status, 200);
    assert.strictEqual((await cadastrar(r.link, 'ana@loja.com', 'Loja Ana')).status, 404, 'o link antigo saiu do ar');
    ctx.linkAna = n.dados.link;
  });

  await t.test('os dias contam da criação da conta', async () => {
    await espera(4500);   // passou do prazo do teste sem criar a conta: o link ainda vale
    const r = await cadastrar(ctx.linkAna, 'ana@loja.com', 'Loja Ana');
    assert.strictEqual(r.status, 200, JSON.stringify(r.dados) + log.slice(-1500));
    ctx.tkAna = r.dados.token;
    const e = await empresaDe('Loja Ana');
    assert.strictEqual(e.origem, 'teste-gratis');
    assert.strictEqual(e.plano, 'premium');
    const mp = (await chamar('GET', '/api/meu-plano', { token: ctx.tkAna })).dados;
    assert.ok(mp.testeAte > Date.now(), 'o Meu plano mostra até quando vai');
    const p = await pedidoDe('ana@loja.com');
    assert.strictEqual(p.status, 'teste');
    assert.ok(!p.convite, 'depois do cadastro o link some');
  });

  await t.test('no fim a equipe para de entrar, e o resto continua', async () => {
    await ate(async () => (await eu(ctx.tkAna)).status === 403, 10000, 'fechar no fim do teste');
    const r = await eu(ctx.tkAna);
    assert.strictEqual(r.dados.codigo, 'TESTE_FIM');
    assert.match(r.dados.error, /teste grátis/);
    const lg = await chamar('POST', '/api/auth/login', { corpo: { email: 'ana@loja.com', senha: 'senha-do-dono-1' } });
    assert.strictEqual(lg.status, 403);
    assert.strictEqual(lg.dados.codigo, 'TESTE_FIM');
    const e = await empresaDe('Loja Ana');
    assert.strictEqual((await chamar('GET', '/e/' + e.id + '/api/ping')).status, 200, 'o endereço da empresa (pixel, vendas, links) segue no ar');
    assert.strictEqual((await pedidoDe('ana@loja.com')).status, 'teste_fim');
  });

  await t.test('avisou antes de acabar', async () => {
    const tudo = JSON.stringify((await chamar('GET', '/api/store', { token: ctx.tmx })).dados);
    assert.ok(tudo.includes('Teste acabando · Loja Ana'));
    assert.ok(tudo.includes('Teste terminou · Loja Ana'));
  });

  await t.test('mais 7 dias abre de novo', async () => {
    const r = await naCentral(ctx.ana, 'mais-dias');
    assert.strictEqual(r.status, 200, JSON.stringify(r.dados));
    assert.ok(r.dados.ate > Date.now() + 6.9 * 86400000);
    assert.strictEqual((await eu(ctx.tkAna)).status, 200);
    await espera(700);
    assert.strictEqual((await eu(ctx.tkAna)).status, 200);
    const mp = (await chamar('GET', '/api/meu-plano', { token: ctx.tkAna })).dados;
    assert.strictEqual(mp.testeAte, r.dados.ate, 'o aviso chegou na conta');
    const painel = (await chamar('GET', '/api/plataforma/painel?novo=1', { token: ctx.tmx })).dados;
    const e = painel.empresas.find(x => x.nome === 'Loja Ana');
    assert.strictEqual(e.assinatura.status, 'teste');
    assert.strictEqual(e.assinatura.testeAte, r.dados.ate);
    assert.strictEqual(painel.receita.mensal, 0, 'teste não é receita');
    assert.strictEqual(painel.receita.pagantes, 0);
  });

  const aviso = new URL((await chamar('GET', '/api/plataforma/venda-tmx', { token: ctx.tmx })).dados.webhook).pathname;
  const venda = (code, email, titulo, extra) => Object.assign({ id: code + '-1', status: 'paid', product: { name: 'SCALROI', code: 'P1' }, customer: { name: 'Ana Souza', email, phone: '11999990000' },
    transaction: { total_price: 9700, payment_method: 'credit_card', payment_status: 'paid' }, link: { title: titulo }, subscription: { code, charges: 1, status: 'active' } }, extra || {});

  await t.test('testou, terminou e assinou: o pagamento abre a mesma conta, sem link novo', async () => {
    await pedir({ nome: 'Bia', email: 'bia@x.com', whatsapp: '21988887777', plano: 'elite' });
    const l = (await naCentral((await pedidoDe('bia@x.com')).id, 'liberar-teste')).dados.link;
    const tk = (await cadastrar(l, 'bia-outro@x.com', 'Empresa Bia')).dados.token;   // trocou o e-mail no cadastro e paga com o do pedido
    await ate(async () => (await eu(tk)).status === 403, 10000, 'teste da Bia terminar');
    await chamar('POST', aviso, { corpo: venda('sub-bia', 'Bia@X.com', 'SCALROI Pro mensal') });
    await ate(async () => (await eu(tk)).status === 200, 4000, 'voltar com o pagamento');
    assert.strictEqual((await empresaDe('Empresa Bia')).plano, 'pro');
    const dela = (await lista()).filter(x => x.email === 'bia@x.com');
    assert.deepStrictEqual(dela.map(x => x.status).sort(), ['assinou', 'paga']);
    assert.ok(dela.every(x => !x.convite), 'nenhum link de cadastro novo');
    const mp = (await chamar('GET', '/api/meu-plano', { token: tk })).dados;
    assert.strictEqual(mp.testeAte, null);
    assert.strictEqual(mp.cobranca.status, 'paga');
  });

  await t.test('assinou durante o teste: o fim do teste não fecha quem paga', async () => {
    await chamar('POST', aviso, { corpo: venda('sub-ana', 'ana@loja.com', 'SCALROI Elite mensal') });
    await ate(async () => (await pedidoDe('ana@loja.com')) && (await lista()).some(x => x.email === 'ana@loja.com' && x.status === 'paga'), 4000, 'pagar');
    assert.strictEqual((await empresaDe('Loja Ana')).plano, 'elite');
    await espera(800);
    assert.strictEqual((await eu(ctx.tkAna)).status, 200);
    // outra compra com o mesmo e-mail não troca sozinha o plano de quem já paga
    await chamar('POST', aviso, { corpo: venda('sub-ana-2', 'ana@loja.com', 'SCALROI Pro mensal') });
    await espera(500);
    assert.strictEqual((await empresaDe('Loja Ana')).plano, 'elite');
  });

  await t.test('pagou antes de usar o link do teste: fica só o link da compra', async () => {
    await pedir({ nome: 'Caio', email: 'caio@x.com', whatsapp: '31977776666' });
    const l = (await naCentral((await pedidoDe('caio@x.com')).id, 'liberar-teste')).dados.link;
    await chamar('POST', aviso, { corpo: venda('sub-caio', 'caio@x.com', 'SCALROI Premium mensal') });
    let paga; await ate(async () => { paga = (await lista()).find(x => x.email === 'caio@x.com' && x.status === 'paga'); return paga && paga.convite; }, 4000, 'compra do Caio');
    assert.strictEqual((await cadastrar(l, 'caio@x.com', 'Empresa Caio')).status, 404);
    const r = await cadastrar(paga.convite, 'caio@x.com', 'Empresa Caio');
    assert.strictEqual(r.status, 200, JSON.stringify(r.dados));
    await espera(4800);
    assert.strictEqual((await eu(r.dados.token)).status, 200, 'quem comprou não tem prazo de teste');
  });

  await t.test('recusar tira da fila e não manda nada', async () => {
    await pedir({ nome: 'Duda', email: 'duda@x.com', whatsapp: '31977776661' });
    const id = (await pedidoDe('duda@x.com')).id;
    assert.strictEqual((await naCentral(id, 'recusar-teste')).status, 200);
    assert.strictEqual((await pedidoDe('duda@x.com')).status, 'recusada');
    assert.strictEqual((await naCentral(id, 'liberar-teste')).status, 409);
    assert.strictEqual((await pedir({ nome: 'Duda', email: 'duda@x.com', whatsapp: '31977776661' })).status, 200);
    assert.strictEqual((await lista()).filter(x => x.email === 'duda@x.com').length, 1, 'no mesmo dia não volta pra fila');
  });

  await t.test('empresa no plano Teste sem pedido (a SCALROI Review) não tem prazo', async () => {
    const c = await chamar('POST', '/api/plataforma/convites', { token: ctx.tmx, corpo: { email: 'review@x.com', plano: 'teste' } });
    const r = await cadastrar(c.dados.link, 'review@x.com', 'Empresa Review');
    assert.strictEqual(r.status, 200);
    await espera(4800);
    assert.strictEqual((await eu(r.dados.token)).status, 200);
    assert.strictEqual((await chamar('GET', '/api/meu-plano', { token: r.dados.token })).dados.testeAte, null);
    // o motor de um cliente não tem o formulário da plataforma
    const e = await empresaDe('Empresa Review');
    assert.strictEqual((await chamar('POST', '/e/' + e.id + '/api/teste-gratis', { corpo: { nome: 'X', email: 'x@y.com', whatsapp: '11999990000' } })).status, 404);
  });
});
