// Saída do quiz (17/12/2026, pedido do Thiago): no ar, quem fica parada tempo demais ou aperta voltar vai direto
// pro link do botão final. O motor roda aqui com um DOM, uma janela e relógios de mentira.
const { test } = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const classe = () => ({ add() {}, remove() {}, toggle() {}, contains: () => false });
function montar(quiz, modo) {
  const parte = () => ({ innerHTML: '', classList: classe(), querySelectorAll: () => [], querySelector: () => null, offsetWidth: 0, scrollTop: 0 });
  const topo = parte(), corpo = parte(), ouvintes = {}, enviados = [], janela = {}, foiPara = [], empilhou = [];
  const relogios = []; let nRel = 0;
  const win = {
    addEventListener(t, fn) { janela[t] = fn; }, removeEventListener(t) { delete janela[t]; },
    history: { pushState(s) { empilhou.push(s); } },
    location: { href: 'https://quiz.exemplo.com/q/q?utm_source=fb', replace(u) { foiPara.push(u); } }
  };
  const doc = { getElementById: () => ({}), createElement: () => ({}), head: { appendChild() {} }, defaultView: win };
  const raiz = { ownerDocument: doc, classList: classe(), style: { setProperty() {} }, querySelector: s => (s === '.qz-topo' ? topo : s === '.qz-corpo' ? corpo : null),
    querySelectorAll: () => [], contains: () => true, addEventListener(t, fn) { ouvintes[t] = fn; }, removeEventListener() {}, set innerHTML(v) {}, get innerHTML() { return ''; } };
  const window = {};
  const setTimeout = (fn, ms) => { const id = ++nRel; relogios.push({ id, fn, ms, vivo: true }); return id; };
  const clearTimeout = id => { relogios.forEach(r => { if (r.id === id) r.vivo = false; }); };
  vm.runInNewContext(fs.readFileSync(path.join(__dirname, '..', 'public', 'quiz-motor.js'), 'utf8'), {
    window, document: doc, setInterval: () => 0, clearInterval() {}, setTimeout, clearTimeout, URL, URLSearchParams, Image: function () {} });
  const m = window.QuizMotor.montar(raiz, quiz, { modo: modo || 'vivo', vid: 'v1', parametros: 'utm_source=fb', enviar: (tipo, dados) => enviados.push({ tipo, dados }) });
  // roda os relógios vivos com o tempo pedido (o do aviso de saída é o mais longo)
  const passar = ms => { relogios.filter(r => r.vivo && r.ms === ms).forEach(r => { r.vivo = false; r.fn(); }); relogios.filter(r => r.vivo && r.ms <= 100).forEach(r => { r.vivo = false; r.fn(); }); };
  const tocarBotao = () => ouvintes.click({ target: { closest: () => ({ getAttribute: k => ({ 'data-qz': 'botao', 'data-bloco': 'bt' })[k] }) } });
  return { m, win, enviados, janela, foiPara, empilhou, relogios, passar, tocarBotao };
}
const quiz = saida => ({ id: 'q', slug: 'tipo-de-barriga', tema: {}, perfis: [], saida,
  telas: [{ id: 't0', nome: 'Idade', blocos: [{ id: 'o', tipo: 'opcoes', modo: 'unica', ops: [{ id: 'a', t: 'A' }] }] },
          { id: 't1', nome: 'Fim', blocos: [{ id: 'bt', tipo: 'botao', txt: 'Eu me comprometo', acao: 'link', url: 'https://eloisaruiz.com/aula' }] }] });
const cliques = q => JSON.parse(JSON.stringify(q.enviados.filter(e => e.tipo === 'clique').map(e => e.dados)));

test('parada 30 segundos: vai pro link do botão final, com as UTMs, e conta como clique', () => {
  const q = montar(quiz({ tempo: 30 }));
  assert.ok(q.janela.pointerdown && q.janela.scroll, 'ouve toque e rolagem na página');
  q.passar(30000);
  assert.strictEqual(q.foiPara.length, 1);
  const u = new URL(q.foiPara[0]);
  assert.strictEqual(u.origin + u.pathname, 'https://eloisaruiz.com/aula');
  assert.strictEqual(u.searchParams.get('utm_source'), 'fb');
  assert.strictEqual(u.searchParams.get('tmx_quiz'), 'tipo-de-barriga');
  assert.deepStrictEqual(cliques(q), [{ t: 't0', b: 'bt', p: '', s: 'tempo' }]);
});

test('mexer zera o tempo; tempo fora da faixa vira entre 10 e 600 segundos', () => {
  const q = montar(quiz({ tempo: 30 }));
  q.janela.scroll();
  assert.strictEqual(q.relogios.filter(r => r.vivo && r.ms === 30000).length, 1, 'só um relógio armado depois de mexer');
  assert.ok(montar(quiz({ tempo: 3 })).relogios.some(r => r.vivo && r.ms === 10000));
  assert.ok(montar(quiz({ tempo: 5000 })).relogios.some(r => r.vivo && r.ms === 600000));
});

test('voltar: só prende depois do primeiro toque, e aí vai pro link', () => {
  const q = montar(quiz({ voltar: true }));
  q.janela.popstate();
  assert.strictEqual(q.foiPara.length, 0, 'antes de tocar, o voltar sai normal');
  q.janela.pointerdown();
  q.janela.pointerdown();
  assert.strictEqual(q.empilhou.length, 1, 'uma entrada no histórico só');
  q.janela.popstate();
  q.passar(80);
  assert.strictEqual(q.foiPara.length, 1);
  assert.deepStrictEqual(cliques(q).map(c => c.s), ['voltar']);
  assert.strictEqual(q.relogios.filter(r => r.vivo && r.ms > 100).length, 0, 'sem tempo ligado, nenhum relógio de saída');
});

test('voltar: toque que ainda não conta como interação não prende; o seguinte prende', () => {
  const q = montar(quiz({ voltar: true }));
  const win = q.win; win.navigator = { userActivation: { isActive: false } };
  q.janela.pointerdown();
  assert.strictEqual(q.empilhou.length, 0);
  win.navigator.userActivation.isActive = true;
  q.janela.pointerup();
  assert.strictEqual(q.empilhou.length, 1);
});

test('tocou no botão do link: o tempo parado não manda de novo', () => {
  const q = montar(quiz({ tempo: 30, voltar: true }));
  q.tocarBotao();
  q.passar(30000);
  assert.deepStrictEqual(cliques(q).map(c => c.s), [undefined], 'um clique só, o do botão');
});

test('desligado, sem botão de link ou na prévia: não ouve nada', () => {
  assert.deepStrictEqual(Object.keys(montar(quiz()).janela), []);
  assert.deepStrictEqual(Object.keys(montar(quiz({ tempo: 0, voltar: false })).janela), []);
  const semLink = quiz({ tempo: 30, voltar: true }); semLink.telas[1].blocos[0].acao = 'proxima';
  assert.deepStrictEqual(Object.keys(montar(semLink).janela), []);
  assert.deepStrictEqual(Object.keys(montar(quiz({ tempo: 30, voltar: true }), 'previa').janela), []);
});
