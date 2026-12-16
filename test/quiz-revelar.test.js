// Revelar a resposta no quiz (16/12/2026, "teste rápido" que o Thiago mandou): a pessoa marca várias opções,
// toca em revelar e cada uma mostra se era certa. O motor roda aqui com um DOM de mentira e cliques de mentira.
const { test } = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const classe = () => ({ add() {}, remove() {}, toggle(c, on) { if (on) this.tem.add(c); else this.tem.delete(c); }, contains: () => false, tem: new Set() });
function montar(quiz) {
  const parte = () => ({ innerHTML: '', classList: classe(), querySelectorAll: () => [], querySelector: () => null, offsetWidth: 0, scrollTop: 0 });
  const topo = parte(), corpo = parte(), ouvintes = {}, enviados = [];
  const doc = { getElementById: () => ({}), createElement: () => ({}), head: { appendChild() {} }, defaultView: null };
  const raiz = { ownerDocument: doc, classList: classe(), style: { setProperty() {} }, querySelector: s => (s === '.qz-topo' ? topo : s === '.qz-corpo' ? corpo : null),
    querySelectorAll: () => [], contains: () => true, addEventListener(t, fn) { ouvintes[t] = fn; }, removeEventListener() {}, set innerHTML(v) {}, get innerHTML() { return ''; } };
  const window = {};
  vm.runInNewContext(fs.readFileSync(path.join(__dirname, '..', 'public', 'quiz-motor.js'), 'utf8'), {
    window, document: doc, setInterval: () => 0, clearInterval() {}, setTimeout: () => 0, clearTimeout() {}, URL, URLSearchParams, Image: function () {} });
  const m = window.QuizMotor.montar(raiz, quiz, { modo: 'vivo', enviar: (tipo, dados) => enviados.push({ tipo, dados }) });
  // toque de mentira: o motor só lê os data-* do elemento tocado
  const tocar = attrs => {
    const el = { getAttribute: k => attrs[k], setAttribute() {}, classList: classe(), querySelector: () => null, parentElement: { querySelectorAll: () => [] } };
    ouvintes.click({ target: { closest: () => el } });
  };
  return {
    m, enviados, corpo: () => corpo.innerHTML, classes: raiz.classList.tem,
    marcar: op => tocar({ 'data-qz': 'op', 'data-bloco': 'b1', 'data-op': op }),
    botao: () => tocar({ 'data-qz': 'seguir', 'data-bloco': 'b1' })
  };
}
const pergunta = extra => Object.assign({ id: 'b1', tipo: 'opcoes', modo: 'varias', layout: 'grade', marcador: 'emoji', revelar: true, contador: true,
  ops: [{ id: 'o1', t: 'Pão integral', emoji: '🍞', certa: true }, { id: 'o2', t: 'Alho', emoji: '🧄', certa: true }, { id: 'o3', t: 'Água', emoji: '💧' }] }, extra);
const antes = { id: 'x1', tipo: 'texto', txt: 'Toque em todos que inflamam.', quando: 'antes' };
const depois = { id: 'x2', tipo: 'texto', txt: 'Olha a resposta:', quando: 'depois' };
const quiz = (blocos, tema) => ({ id: 'q', slug: 'q', tema: tema || {}, perfis: [], telas: [{ id: 't0', nome: 'Teste', blocos }, { id: 't1', nome: 'Depois', blocos: [{ id: 'y', tipo: 'titulo', txt: 'Próxima' }] }] });
const quantos = (s, re) => (s.match(re) || []).length;
const puro = x => JSON.parse(JSON.stringify(x));   // o que vem de dentro do vm tem outro Array

test('antes de revelar: botão "Revelar a resposta" travado, contador vazio e o texto do "antes"', () => {
  const q = montar(quiz([antes, depois, pergunta()]));
  const c = q.corpo();
  assert.match(c, /data-qz="seguir"[^>]* disabled>Revelar a resposta</);
  assert.match(c, /Nenhum escolhido ainda/);
  assert.match(c, /Toque em todos que inflamam/);
  assert.doesNotMatch(c, /Olha a resposta/);
  assert.doesNotMatch(c, /qz-rev/);
});

test('marcar conta, revelar mostra o resultado de cada opção e a resposta vai uma vez só', () => {
  const q = montar(quiz([antes, depois, pergunta()]));
  q.botao();                                   // sem nada marcado, o botão não faz nada
  assert.strictEqual(q.m.estado.revelado.b1, undefined);
  q.marcar('o1'); q.marcar('o3');
  assert.deepStrictEqual(puro(q.m.estado.resp.b1), ['o1', 'o3']);
  q.botao();
  const c = q.corpo();
  assert.ok(q.m.estado.revelado.b1);
  assert.strictEqual(q.m.estado.i, 0, 'revelar não troca de tela');
  assert.deepStrictEqual(puro(q.enviados.filter(e => e.tipo === 'resp').map(e => e.dados.ops)), [['o1', 'o3']]);
  assert.strictEqual(quantos(c, /qz-rev-certa/g), 2);
  assert.strictEqual(quantos(c, /qz-rev-errada/g), 1);
  assert.match(c, /class="qz-rev-ok">Você acertou</);           // marcou a certa
  assert.match(c, /Passou batido/);                              // certa que não marcou
  assert.match(c, /Essa não/);                                   // marcou a errada
  assert.match(c, /qz-rev-resumo">Você acertou 1 de 2\.</);
  assert.match(c, /data-qz="seguir"[^>]*>Continuar</);
  assert.doesNotMatch(c, /Toque em todos que inflamam|Nenhum escolhido/);
  assert.match(c, /Olha a resposta/);

  q.marcar('o2');                              // depois de revelar não muda mais
  assert.deepStrictEqual(puro(q.m.estado.resp.b1), ['o1', 'o3']);
  q.botao();                                   // Continuar: próxima tela, sem mandar a resposta de novo
  assert.strictEqual(q.m.estado.i, 1);
  assert.strictEqual(q.enviados.filter(e => e.tipo === 'resp').length, 1);
});

test('textos dele no lugar dos padrões, vazio some e nada vira HTML', () => {
  const q = montar(quiz([pergunta({ seloCerta: 'Inflama', seloErrada: '', txtPassou: '', txtErrou: '<b>não</b>', resumo: 'Todos os *{certas}* inflamam.', botaoRevelar: 'Ver a resposta' })]));
  assert.match(q.corpo(), />Ver a resposta</);
  q.marcar('o3'); q.botao();
  const c = q.corpo();
  assert.strictEqual(quantos(c, /class="qz-rev-selo">Inflama</g), 2);
  assert.doesNotMatch(c, /Passou batido/);
  assert.match(c, /&lt;b&gt;não/);
  assert.match(c, /Todos os <mark>2<\/mark> inflamam\./);
});

test('quiz antigo de várias continua igual: Continuar direto, resposta no botão e "aparece depois" não some', () => {
  const q = montar(quiz([depois, pergunta({ revelar: false, contador: false })]));
  const c = q.corpo();
  assert.match(c, /Olha a resposta/);
  assert.match(c, /disabled>Continuar</);
  assert.doesNotMatch(c, /qz-conta|Revelar/);
  q.marcar('o2'); q.botao();
  assert.strictEqual(q.m.estado.i, 1);
  assert.deepStrictEqual(puro(q.enviados.filter(e => e.tipo === 'resp').map(e => e.dados.ops)), [['o2']]);
});

test('revelar só vale pra várias: na de toque único é ignorado', () => {
  const q = montar(quiz([pergunta({ modo: 'unica' })]));
  assert.doesNotMatch(q.corpo(), /Revelar|qz-conta|data-qz="seguir"/);
});

// ── o resto do "teste rápido": cartões, quadro de aviso, lista com checks, negrito, letra colorida e rodapé ──
test('cartões: emoji grande em cima, 3 por linha (ou 2), bolinha de marcar só na de várias', () => {
  const c = montar(quiz([pergunta({ layout: 'cartoes', revelar: false })])).corpo();
  assert.match(c, /class="qz-ops qz-cartoes"/);
  assert.strictEqual(quantos(c, /class="qz-cartao-emoji" aria-hidden="true">/g), 3);
  assert.match(c, /qz-cartao-txt">Pão integral</);
  assert.strictEqual(quantos(c, /qz-mk-circulo/g), 3);
  assert.match(montar(quiz([pergunta({ layout: 'cartoes', colunas: 2 })])).corpo(), /qz-cartoes qz-cols-2/);
  assert.doesNotMatch(montar(quiz([pergunta({ layout: 'cartoes', modo: 'unica' })])).corpo(), /qz-mk-circulo/);
});

test('cartões também revelam a resposta', () => {
  const q = montar(quiz([pergunta({ layout: 'cartoes' })]));
  q.marcar('o2'); q.botao();
  const c = q.corpo();
  assert.match(c, /qz-cartoes/);
  assert.strictEqual(quantos(c, /qz-rev-certa/g), 2);
  assert.match(c, /qz-cartao-txt">Alho<\/span><span class="qz-rev-info"><b class="qz-rev-selo">Certa<\/b><small class="qz-rev-ok">Você acertou/);
});

test('quadro de aviso e lista com checks; vazios não saem no ar; **negrito** e *destaque* funcionam', () => {
  const c = montar(quiz([
    { id: 'a1', tipo: 'aviso', txt: 'Assista **até o fim**.', estilo: 'alerta' },
    { id: 'a2', tipo: 'aviso', txt: 'Dica', estilo: 'info' },
    { id: 'a3', tipo: 'aviso', txt: '  ' },
    { id: 'l1', tipo: 'lista', titulo: 'Nesta aula:', itens: ['**A bactéria** e o *porquê*', '', '<i>x</i>'] },
    { id: 'l2', tipo: 'lista', titulo: 'Vazia', itens: [] }
  ])).corpo();
  assert.strictEqual(quantos(c, /class="qz-aviso/g), 2);
  assert.match(c, /qz-aviso qz-aviso-info/);
  assert.match(c, /Assista <b>até o fim<\/b>\./);
  assert.match(c, /qz-lista-tit">Nesta aula:</);
  assert.strictEqual(quantos(c, /<li>/g), 2);
  assert.match(c, /<b>A bactéria<\/b> e o <mark>porquê<\/mark>/);
  assert.match(c, /&lt;i&gt;x/);
  assert.doesNotMatch(c, /Vazia|qz-lista-vazia/);
});

test('letra colorida no destaque e rodapé em todas as telas só quando ele escolhe', () => {
  const comTema = tema => montar(quiz([texto1], Object.assign({ aviso: 'Aviso legal' }, tema)));
  const texto1 = { id: 't', tipo: 'texto', txt: 'oi' };
  assert.ok(comTema({ destaqueEstilo: 'cor' }).classes.has('qz-destaque-cor'));
  assert.ok(!comTema({}).classes.has('qz-destaque-cor'));
  const ir2 = tema => { const q = comTema(tema); q.m.ir(1); return q.corpo(); };
  assert.doesNotMatch(ir2({}), /Aviso legal/);
  assert.match(ir2({ avisoTodas: true }), /qz-rodape"><span>Aviso legal/);
});

// ── cartão de resultado (16/12/2026, quiz da barriga da Eloísa): "5 de 8 sinais" na tela depois da pergunta ──
test('cartão de resultado conta o que a pessoa marcou na pergunta de várias da tela anterior', () => {
  const res = { id: 'r1', tipo: 'resultado', valor: '{marcadas} de {opcoes}', legenda: 'sinais de *barriga*', selo: 'Detectada', txt: 'Você marcou **{marcadas}**.' };
  const q = montar({ id: 'q', slug: 'q', tema: {}, perfis: [], telas: [
    { id: 't0', nome: 'Sinais', blocos: [pergunta({ revelar: false })] },
    { id: 't1', nome: 'Resultado', blocos: [res, { id: 'tt', tipo: 'titulo', txt: 'Foram {marcadas}' }] }] });
  q.marcar('o1'); q.marcar('o3'); q.botao();
  assert.strictEqual(q.m.estado.i, 1);
  const c = q.corpo();
  assert.match(c, /qz-res-valor">2 de 3</);
  assert.match(c, /qz-res-leg">sinais de <mark>barriga<\/mark></);
  assert.match(c, /qz-res-selo">Detectada</);
  assert.match(c, /qz-res-txt">Você marcou <b>2<\/b>\.</);
  assert.match(c, /Foram 2</, 'a variável vale em qualquer texto');
});

test('cartão de resultado: vazio some, sem pergunta de várias vira 0 e nada vira HTML', () => {
  const c = montar(quiz([{ id: 'r', tipo: 'resultado', valor: '{marcadas} de {opcoes}', legenda: '', selo: '<b>x</b>', txt: '  ' }])).corpo();
  assert.match(c, /qz-res-valor">0 de 0</);
  assert.doesNotMatch(c, /qz-res-leg|qz-res-txt/);
  assert.match(c, /qz-res-selo">&lt;b&gt;x/);
});
