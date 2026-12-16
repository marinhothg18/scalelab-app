// Curva de retenção da VTurb (16/12/2026): com pouca gente, o histograma de saída
// (quantos saíram em cada ponto) quase não sobe e passava por curva de "quem ainda
// assiste". A VSL da Eloísa ficava em 17% do 1º minuto ao fim e com 1 pessoa no pitch.
// A tela (vsCurvaDe) e o servidor (_vslCurvaDe: conector e Auditoria IA) têm de dar o mesmo.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const vm = require('vm');

function pegarFuncao(arquivo, nome) {
  const txt = fs.readFileSync(path.join(__dirname, '..', arquivo), 'utf8');
  const ini = txt.indexOf('function ' + nome + '(');
  assert.ok(ini >= 0, nome + ' não achada em ' + arquivo);
  let i = txt.indexOf('{', ini), nivel = 0;
  for (; i < txt.length; i++) {
    if (txt[i] === '{') nivel++;
    else if (txt[i] === '}' && --nivel === 0) break;
  }
  const ctx = {};
  vm.runInNewContext(txt.slice(ini, i + 1) + '\nthis.f = ' + nome + ';', ctx);
  return ctx.f;
}
const tela = pegarFuncao('public/ScaleLab.html', 'vsCurvaDe');
const servidor = pegarFuncao('server.js', '_vslCurvaDe');
const puro = x => JSON.parse(JSON.stringify(x));
const noSeg = (c, s) => c.filter(p => p.t <= s).pop();

// 40 pessoas: 6 saem logo, depois 1 ou 2 por vez. Nunca sobe mais de 1.
const POUCA_GENTE = [[0, 6], [10, 1], [18, 2], [25, 1], [32, 2], [40, 1], [50, 2], [58, 1], [70, 2], [90, 1], [120, 2],
  [180, 1], [240, 2], [300, 1], [420, 1], [600, 2], [800, 1], [1000, 1], [1200, 2], [1300, 1], [1400, 1], [1500, 2], [1700, 2], [1760, 2]]
  .map(([timed, total_users]) => ({ timed, total_users }));

test('pouca gente: com o total de plays vira histograma e a curva desce de verdade', () => {
  const soma = POUCA_GENTE.reduce((a, p) => a + p.total_users, 0);
  assert.strictEqual(soma, 40);
  for (const f of [tela, servidor]) {
    const c = puro(f(POUCA_GENTE, 40));
    assert.strictEqual(c[0].y, 100);
    assert.strictEqual(c[0].n, 40);
    // aos 60 s (ponto dos 58 s) ainda assistem 40 − (6+1+2+1+2+1+2) = 25
    assert.strictEqual(noSeg(c, 60).n, 25);
    for (let i = 1; i < c.length; i++) assert.ok(c[i].y <= c[i - 1].y, 'curva de quem assiste nunca sobe');
    // no pitch (1410 s, ponto dos 1400 s) ainda estão os 7 que saem dali em diante
    assert.strictEqual(noSeg(c, 1410).n, 7);
  }
});

test('sem o total de plays o comportamento antigo continua (só pelo formato)', () => {
  const c = puro(servidor(POUCA_GENTE));
  assert.strictEqual(c[0].n, 6);                 // lida como "quem ainda assiste": o erro de antes
  assert.deepStrictEqual(puro(tela(POUCA_GENTE)), c);
});

test('curva de quem ainda assiste (muita gente) continua igual com o total', () => {
  const sobre = [[0, 203], [30, 150], [60, 97], [120, 79], [300, 67], [600, 53], [1200, 42], [1707, 28], [1990, 12]]
    .map(([timed, total_users]) => ({ timed, total_users }));
  for (const f of [tela, servidor]) {
    const c = puro(f(sobre, 203));
    assert.strictEqual(c[0].n, 203);
    assert.strictEqual(noSeg(c, 60).n, 97);
    assert.strictEqual(noSeg(c, 1707).n, 28);
    assert.ok(Math.abs(noSeg(c, 60).y - 47.78) < 0.01);
    assert.deepStrictEqual(c, puro(f(sobre)));   // com ou sem total, igual
  }
});

test('histograma com muita gente (que sobe) já era somado de trás pra frente; tela e servidor iguais', () => {
  const hist = [[0, 30], [5, 10], [10, 40], [30, 25], [60, 20], [200, 50], [900, 20], [1700, 8]]
    .map(([timed, total_users]) => ({ timed, total_users }));
  const a = puro(tela(hist, 203)), b = puro(servidor(hist, 203));
  assert.deepStrictEqual(a, b);
  assert.strictEqual(a[0].n, 203);
  assert.strictEqual(noSeg(a, 60).n, 98);
});
