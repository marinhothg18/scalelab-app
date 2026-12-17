// Quiz com foto nas opções (14/12/2026, referência que o Thiago mandou): o motor roda aqui com um DOM de mentira, só o
// bastante pra ler o HTML que ele desenha. Prova o que é novo e que um quiz antigo não ganha nada disso.
const { test } = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const classe = () => ({ add() {}, remove() {}, toggle(c, on) { if (on) this.tem.add(c); else this.tem.delete(c); }, tem: new Set() });
function desenhar(quiz, op = {}) {
  const baixadas = [];
  const parte = () => ({ innerHTML: '', classList: classe(), querySelectorAll: () => [], querySelector: () => null, offsetWidth: 0, scrollTop: 0 });
  const topo = parte(), corpo = parte();
  const doc = { getElementById: () => ({}), createElement: () => ({}), head: { appendChild() {} }, defaultView: null };
  const raiz = { ownerDocument: doc, classList: classe(), style: { setProperty() {} }, querySelector: s => (s === '.qz-topo' ? topo : s === '.qz-corpo' ? corpo : null),
    querySelectorAll: () => [], addEventListener() {}, removeEventListener() {}, set innerHTML(v) {}, get innerHTML() { return ''; } };
  const window = {};
  vm.runInNewContext(fs.readFileSync(path.join(__dirname, '..', 'public', 'quiz-motor.js'), 'utf8'), {
    window, document: doc, setInterval: () => 0, clearInterval() {}, setTimeout: () => 0, clearTimeout() {}, URL, URLSearchParams,
    Image: function () { Object.defineProperty(this, 'src', { set(v) { baixadas.push(v); } }); } });
  const m = window.QuizMotor.montar(raiz, quiz, Object.assign({ modo: 'vivo' }, op));
  if (op.tela) m.ir(op.tela);
  return { topo: topo.innerHTML, corpo: corpo.innerHTML, brilho: raiz.classList.tem.has('qz-brilho'), baixadas };
}
const fotos = extra => Object.assign({ id: 'b1', tipo: 'opcoes', modo: 'unica', layout: 'fotos', marcador: 'nenhum',
  ops: [{ id: 'o1', t: '18 a 29', img: '/qi/a.webp' }, { id: 'o2', t: '30 a 39', img: '' }] }, extra);
const quiz = (telas, tema) => ({ id: 'q', slug: 'q', tema: tema || {}, perfis: [], telas: telas.map((blocos, i) => ({ id: 't' + i, nome: 'T' + i, blocos })) });
const texto = { id: 'x', tipo: 'texto', txt: 'oi' };
const quantos = (s, re) => (s.match(re) || []).length;

test('a opção mostra a foto e o texto; sem foto, no ar sai só o texto', () => {
  const r = desenhar(quiz([[fotos()]])).corpo;
  assert.match(r, /qz-fotos/);
  assert.strictEqual(quantos(r, /<img class="qz-foto"/g), 1);
  assert.strictEqual(quantos(r, /class="qz-foto-rot"/g), 2);
  assert.doesNotMatch(r, /qz-foto-vazia/);
  assert.match(desenhar(quiz([[fotos()]]), { modo: 'previa' }).corpo, /qz-foto-vazia/);
});
test('texto já escrito na foto: a faixa some só de quem tem foto, e o leitor de tela continua com o texto', () => {
  const r = desenhar(quiz([[fotos({ semTexto: true })]])).corpo;
  assert.match(r, /aria-label="18 a 29"/);
  assert.strictEqual(quantos(r, /class="qz-foto-rot"/g), 1);
  assert.match(r, /qz-foto-rot">30 a 39/);
});
test('barra em partes: um traço por tela, sem contar o carregando', () => {
  const r = desenhar(quiz([[fotos()], [texto], [{ id: 'd', tipo: 'carregando', itens: [] }], [texto]], { progressoEstilo: 'partes', avatar: '/qi/z.webp', brilho: true }), { tela: 1 });
  assert.strictEqual(quantos(r.topo, /<i/g) - quantos(r.topo, /<img/g), 3);
  assert.strictEqual(quantos(r.topo, /qz-on/g), 2);
  assert.match(r.topo, /class="qz-avatar" src="\/qi\/z\.webp"/);
  assert.ok(r.brilho);
});
test('as fotos da próxima tela já vêm baixadas', () => {
  assert.deepStrictEqual(desenhar(quiz([[texto], [fotos()]])).baixadas, ['/qi/a.webp']);
});
test('comentário: só sai no ar com nome e texto, e o que foi digitado não vira HTML', () => {
  const bloco = coms => [{ id: 'k', tipo: 'comentarios', titulo: 'veja', coms }];
  assert.doesNotMatch(desenhar(quiz([bloco([{ nome: 'Ana', txt: '' }, { nome: '', txt: 'oi' }])])).corpo, /qz-coms/);
  const r = desenhar(quiz([bloco([{ nome: 'Ana', txt: '<b>oi</b>', curtidas: '1', tempo: '2 sem' }])])).corpo;
  assert.match(r, /1 comentário</); assert.match(r, /&lt;b&gt;oi/); assert.match(r, /2 sem · 1 curtida</);
});
test('comentário como mensagem de WhatsApp: balão com nome · tempo, texto e hora com ✓✓, sem a contagem', () => {
  const b = { id: 'k', tipo: 'comentarios', estilo: 'whats', titulo: 'mensagem real de aluna',
    coms: [{ nome: 'Natalia', tempo: 'aluna há 3 semanas', hora: '14:32', txt: '<i>kkk</i>' }] };
  const r = desenhar(quiz([[b]])).corpo;
  assert.match(r, /class="qz-wa-tit">mensagem real de aluna</);
  assert.match(r, /<b>Natalia · aluna há 3 semanas<\/b><p>&lt;i&gt;kkk/);
  assert.match(r, /qz-wa-hora">14:32<i aria-hidden="true">✓✓/);
  assert.doesNotMatch(r, /comentário</);
  assert.doesNotMatch(desenhar(quiz([[Object.assign({}, b, { coms: [{ nome: 'Ana', txt: '' }] })]])).corpo, /qz-wa/, 'sem texto não sai no ar');
});
test('quiz antigo continua igual: barra inteira, sem foto no topo, sem brilho e com o marcador dele', () => {
  const r = desenhar(quiz([[fotos({ layout: 'grade', marcador: 'letra' }), { id: 'p', tipo: 'botao', txt: 'Ir', acao: 'proxima' }], [texto]]));
  assert.match(r.topo, /qz-progresso/); assert.doesNotMatch(r.topo, /qz-partes|qz-avatar/);
  assert.match(r.corpo, /qz-mk-letra">A/); assert.match(r.corpo, /class="qz-botao"/); assert.doesNotMatch(r.corpo, /qz-foto/);
  assert.ok(!r.brilho);
});
