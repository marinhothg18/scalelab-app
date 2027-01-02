// Refazer o pitch das visitas não pode parar o sistema a cada publicação (31/12/2026): o minuto já calculado de cada
// página fica guardado na base, só a linha que muda é gravada e, entre uma página e outra, os outros pedidos passam.
const test = require('node:test'); const assert = require('node:assert'); const fs = require('fs'), path = require('path');
const { DatabaseSync } = require('node:sqlite');
const fonte = (() => { const t = fs.readFileSync(path.join(__dirname, '..', 'server.js'), 'utf8'); const i = t.indexOf('const PITCH_LOTE'); return t.slice(i, t.indexOf('setTimeout(_pitchRecalcular, 60 * 1000);', i)); })();
const diaBR = ms => new Date(ms - 3 * 3600000).toISOString().slice(0, 10);
const DIA = 86400000, agora = Date.now(), VELHO = agora - 20 * DIA, NOVO = agora - DIA;
function base() {
  const d = new DatabaseSync(':memory:'), pq = {}, urls = { 'a.com/vsl': { pitch: 1000 }, 'a.com/oferta': { pitch: 600 }, 'a.com/sem': { pitch: 0 } }, log = [], tempos = [];
  d.exec(`CREATE TABLE cfg (k TEXT PRIMARY KEY, v TEXT); CREATE TABLE visitantes (id TEXT PRIMARY KEY, pitch_em INTEGER);
    CREATE TABLE sessoes (id TEXT PRIMARY KEY, visitante TEXT, fim INTEGER, entrada TEXT, pitch INTEGER DEFAULT 0, video INTEGER DEFAULT 0);
    CREATE TABLE paginas (sessao TEXT, pg TEXT, visitante TEXT, em INTEGER, video INTEGER DEFAULT 0, pitch INTEGER DEFAULT 0, dia TEXT, PRIMARY KEY (sessao, pg));
    CREATE INDEX ses_vis ON sessoes(visitante); CREATE INDEX pag_pg ON paginas(pg, dia);`);
  const poe = (n, pg, em, vPag, vSes, pitch) => { d.prepare('INSERT INTO visitantes VALUES(?,?)').run('v' + n, pitch ? em : null); d.prepare('INSERT INTO sessoes VALUES(?,?,?,?,?,?)').run('s' + n, 'v' + n, em, pg, pitch || 0, vSes); d.prepare('INSERT INTO paginas VALUES(?,?,?,?,?,?,?)').run('s' + n, pg, 'v' + n, em, vPag, pitch || 0, diaBR(em)); };
  const q = s => pq[s] || (pq[s] = d.prepare(s));
  // cada chamada é uma partida nova do servidor: a memória começa vazia
  const liga = () => new Function('_pessoas', '_q', '_funisCache', '_fcCache', '_pCfg', 'console', '_diaBR', fonte + '; return _pitchRecalcular;')(() => d, q, () => ({ urlEtapa: urls }), {},
    (k, v) => { if (v === undefined) { const r = q('SELECT v FROM cfg WHERE k=?').get(k); return r ? r.v : null; } q('INSERT INTO cfg(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v').run(k, String(v)); return v; },
    { log: m => { if (/conferido em/.test(m)) tempos.push(m); else log.push(m); }, error: m => log.push('ERRO ' + m) }, diaBR);
  const ve = n => [d.prepare('SELECT pitch p FROM paginas WHERE sessao=?').get('s' + n).p, d.prepare('SELECT pitch p FROM sessoes WHERE id=?').get('s' + n).p, d.prepare('SELECT pitch_em p FROM visitantes WHERE id=?').get('v' + n).p];
  return { d, urls, log, tempos, poe, liga, ve, pq };
}

test('marca e desmarca o pitch na página, na visita e na pessoa', async () => {
  const b = base();
  b.poe(1, 'a.com/vsl', VELHO, 1200, 1200, 0);   // passou
  b.poe(2, 'a.com/vsl', VELHO, 300, 300, 1);     // estava marcada sem ter passado
  b.poe(3, 'a.com/oferta', VELHO, 0, 700, 0);    // antiga, sem vídeo por página: vale o vídeo da visita
  b.poe(4, 'a.com/sem', VELHO, 5000, 5000, 0);   // página sem pitch marcado
  await b.liga()();
  assert.deepEqual([b.ve(1), b.ve(2), b.ve(3), b.ve(4)], [[1, 1, VELHO], [0, 0, null], [1, 1, VELHO], [0, 0, null]]);
  assert.deepEqual(b.log, ['[PESSOAS] pitch refeito em 3 visita(s).']);
});
test('ligar de novo não refaz as visitas antigas, só confere os últimos 3 dias', async () => {
  const b = base(); b.poe(1, 'a.com/vsl', VELHO, 1200, 1200, 0); await b.liga()();
  b.poe(5, 'a.com/vsl', VELHO, 1500, 1500, 0); b.poe(6, 'a.com/vsl', NOVO, 1500, 1500, 0);
  b.log.length = 0; await b.liga()();
  assert.deepEqual(b.ve(5), [0, 0, null], 'antiga não é relida'); assert.deepEqual(b.ve(6), [1, 1, NOVO]);
  assert.deepEqual(b.log, ['[PESSOAS] pitch refeito em 1 visita(s).']);
  b.log.length = 0; await b.liga()(); assert.deepEqual(b.log, [], 'nada mudou, nada gravado');
});
test('mudou o minuto do pitch com o servidor desligado: refaz tudo daquela página', async () => {
  const b = base(); b.poe(1, 'a.com/vsl', VELHO, 700, 700, 0); await b.liga()(); assert.deepEqual(b.ve(1), [0, 0, null]);
  b.urls['a.com/vsl'].pitch = 500; await b.liga()(); assert.deepEqual(b.ve(1), [1, 1, VELHO]);
  b.urls['a.com/vsl'].pitch = 900; await b.liga()(); assert.deepEqual(b.ve(1), [0, 0, null]);
});
test('os outros pedidos passam entre uma página e outra, e uma rodada não atropela a outra', async () => {
  const b = base(); b.poe(1, 'a.com/vsl', VELHO, 1200, 1200, 0); b.poe(3, 'a.com/oferta', VELHO, 700, 700, 0);
  let passou = 0; const f = b.liga(), p = f(); f(); setImmediate(() => { passou++; b.d.exec('BEGIN'); b.d.exec('COMMIT'); });
  await p; assert.equal(passou, 1); assert.ok(!b.log.some(x => /ERRO/.test(x)), b.log.join('|'));
  await new Promise(r => setTimeout(r, 1100)); assert.deepEqual(b.ve(3), [1, 1, VELHO]);
});

test('página com muitas visitas vai em lotes: ninguém fica de fora e os outros pedidos passam no meio', async () => {
  const b = base(); for (let n = 1; n <= 350; n++) b.poe(n, 'a.com/vsl', n % 2 ? VELHO : NOVO, n % 3 ? 1200 : 200, 1200, 0);
  let passou = 0, fim = false; const gira = () => { if (fim) return; passou++; setImmediate(gira); }; setImmediate(gira);
  await b.liga()(); fim = true;
  for (let n = 1; n <= 350; n++) assert.equal(b.ve(n)[0], n % 3 ? 1 : 0, 'visita ' + n);
  assert.ok(passou >= 3, 'passou ' + passou); assert.match(b.tempos[0], /350 visita/);
  await b.liga()(); assert.match(b.tempos[1], /175 visita/, 'ligou de novo: só as dos últimos 3 dias'); assert.deepEqual(b.log.slice(1), []);
});
test('o vídeo da visita só vale pra página de entrada dela', async () => {
  const b = base(); b.poe(1, 'a.com/oferta', NOVO, 0, 900, 0); b.d.exec("UPDATE sessoes SET entrada='a.com/outra' WHERE id='s1'");
  b.poe(2, 'a.com/oferta', NOVO, 0, 900, 0); await b.liga()(); assert.deepEqual([b.ve(1)[0], b.ve(2)[0]], [0, 1]);
});
test('nenhuma consulta lê a tabela inteira (o que travava logo depois de publicar)', async () => {
  const b = base(); b.poe(1, 'a.com/vsl', NOVO, 1200, 1200, 0); await b.liga()();
  const sqls = Object.keys(b.pq).filter(s => /paginas/.test(s)); assert.equal(sqls.length, 6);
  for (const s of sqls) { const plano = b.d.prepare('EXPLAIN QUERY PLAN ' + s).all(...Array((s.match(/\?/g) || []).length).fill(1)).map(x => x.detail);
    assert.ok(!plano.some(x => /^SCAN (?!CONSTANT|\(|SUBQUERY)/.test(x)), plano.join(' | ')); assert.ok(plano.some(x => /pag_pg \(pg=\? AND (dia|rowid)/.test(x)), plano.join(' | ')); }
});
