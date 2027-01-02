// Spy de anúncios: o servidor busca o vídeo de cada anúncio na Biblioteca de Anúncios pública (18/11/2026).
// Por quê: o Claude no Chrome não repassa o link assinado do vídeo (a extensão esconde de propósito) e o Facebook
// bloqueia envio da página pra fora. Então o servidor abre https://www.facebook.com/ads/library/?id=<id> num Chromium
// headless, sem login, acha o card "Identificação da biblioteca: <id>" e lê o <video> (src e poster) dele. Quem baixa
// o arquivo e guarda no R2 é o spy.js.
// Regras: um navegador por vez, um anúncio por vez, pausa entre eles, e o navegador fecha sempre no fim.
// No Railway (Linux) o Chromium vem do @sparticuz/chromium (descompacta no /tmp, nunca no /data); no Mac, o Chrome instalado.
'use strict';
const fs = require('fs');
const os = require('os');
const path = require('path');

let chromium = null;
try { chromium = require('playwright-core').chromium; } catch (e) { chromium = null; }
const espera = ms => new Promise(r => setTimeout(r, ms));
const RE_LOGIN = /Entre no Facebook|Faça login para continuar|Faça login no Facebook|Log in to Facebook|You must log in|log in to continue/i;

async function abrirNavegador() {
  if (!chromium) throw new Error('playwright-core não está instalado');
  if (process.env.SPY_CHROMIUM_PATH) return chromium.launch({ executablePath: process.env.SPY_CHROMIUM_PATH, headless: true, args: ['--no-sandbox', '--disable-dev-shm-usage'] });
  if (process.platform === 'linux') {
    // Chromium do sistema, se a imagem tiver (apt)
    if (fs.existsSync('/usr/bin/chromium')) return chromium.launch({ executablePath: '/usr/bin/chromium', headless: true, args: ['--no-sandbox', '--disable-dev-shm-usage'] });
    const sp = require('@sparticuz/chromium');
    const exe = await sp.executablePath();
    // Fora da AWS o pacote não descompacta as bibliotecas de sistema que o Chromium usa (libnss3, libnspr4, libexpat):
    // sem elas o navegador nem abre no Railway. Descompacta aqui (no /tmp) e aponta o LD_LIBRARY_PATH só pro navegador.
    const lambdafs = require('@sparticuz/chromium/build/lambdafs').default;
    const libs = await lambdafs.inflate(path.join(path.dirname(require.resolve('@sparticuz/chromium/package.json')), 'bin', 'al2023.tar.br'));
    const env = Object.assign({}, process.env, { LD_LIBRARY_PATH: [path.join(libs, 'lib'), process.env.LD_LIBRARY_PATH].filter(Boolean).join(':'),
      FONTCONFIG_PATH: process.env.FONTCONFIG_PATH || path.join(os.tmpdir(), 'fonts') });
    // --single-process é pro Lambda; o Playwright não funciona com ele
    const args = (sp.args || []).filter(a => a !== '--single-process' && a !== '--no-zygote').concat(['--disable-dev-shm-usage']);
    return chromium.launch({ executablePath: exe, args, headless: true, env });
  }
  return chromium.launch({ channel: 'chrome', headless: true });
}

// ── Puxar UM anúncio pelo link (02/01/2027): além do vídeo, o anúncio inteiro ──
// A página traz o anúncio em dados prontos (um <script type="application/json"> com o ad_archive_id). Se o Facebook mudar isso,
// sobra o que dá pra ler do próprio cartão: página, link e data de início.
async function lerDados(pg, id) {
  return pg.evaluate(id => {
    let obj = null;
    const achar = o => { if (obj || !o || typeof o !== 'object') return; if (String(o.ad_archive_id || '') === id && o.snapshot) { obj = o; return; } for (const k in o) achar(o[k]); };
    for (const s of document.querySelectorAll('script[type="application/json"]')) { if (obj) break; if ((s.textContent || '').includes(id)) { try { achar(JSON.parse(s.textContent)); } catch (e) {} } }
    const RE = new RegExp(':\\s*' + id + '(?!\\d)'), RE_G = /(?:Identifica[çc][ãa]o da biblioteca|ID da biblioteca|Library ID)\s*:?\s*\d{6,}/gi;
    const conta = el => ((el.textContent || '').match(RE_G) || []).length;
    let card = null;
    for (const el of document.querySelectorAll('body *')) { if (RE.test(el.textContent || '') && ![...el.children].some(f => RE.test(f.textContent || ''))) { card = el; break; } }
    while (card && card.parentElement && card.parentElement !== document.body && conta(card.parentElement) <= 1) card = card.parentElement;
    const as = card ? [...card.querySelectorAll('a[href]')] : [], fora = as.find(a => /\/l\.php\?/.test(a.href)), pag = as.find(a => !/\/l\.php\?/.test(a.href) && (a.innerText || '').trim());
    let pagina = ''; try { pagina = new URL(location.href).searchParams.get('view_all_page_id') || ''; } catch (e) {}
    return { obj, cartao: { page_id: pagina, page_name: pag ? pag.innerText.trim() : '', link: fora ? (new URL(fora.href).searchParams.get('u') || '') : '', texto: card ? (card.innerText || '').slice(0, 4000) : '' } };
  }, String(id));
}
const MESES = { jan: 1, fev: 2, feb: 2, mar: 3, abr: 4, apr: 4, mai: 5, may: 5, jun: 6, jul: 7, ago: 8, aug: 8, set: 9, sep: 9, out: 10, oct: 10, nov: 11, dez: 12, dec: 12 };
// o que veio da página → o anúncio no formato da coleta (lerAnuncioMcp, no spy.js)
function montarAnuncio(id, d) {
  const o = (d && d.obj) || {}, s = o.snapshot || {}, c = (d && d.cartao) || {}, c1 = (Array.isArray(s.cards) && s.cards[0]) || {};
  const t = x => typeof x === 'string' ? x : (x && typeof x.text === 'string' ? x.text : '');
  const real = x => /\{\{.+?\}\}/.test(x) ? '' : x;   // anúncio de catálogo guarda "{{product.name}}" no lugar do texto
  const dt = /(\d{1,2})(?:\s+de)?\s+([a-zç]{3})[a-zç]*\.?(?:\s+de)?\s+(\d{4})/i.exec((/(?:iniciada em|started running on)([^\n]+)/i.exec(c.texto || '') || [])[1] || '');
  const inicio = Number(o.start_date) || (dt && MESES[dt[2].toLowerCase()] ? dt[3] + '-' + String(MESES[dt[2].toLowerCase()]).padStart(2, '0') + '-' + dt[1].padStart(2, '0') : '');
  const copias = Number(o.collation_count) || Number((/(\d+)\s+an[úu]ncios?\s+usam/i.exec(c.texto || '') || [])[1]) || 1;
  return { ad_archive_id: String(id), page_id: String(o.page_id || s.page_id || c.page_id || ''), page_name: t(s.page_name) || t(o.page_name) || c.page_name || '',
    copy: real(t(s.body)) || real(t(c1.body)), titulo: real(t(s.title)) || real(t(c1.title)), cta_tipo: t(s.cta_type) || t(c1.cta_type), cta: t(s.cta_text) || t(c1.cta_text),
    link_destino: t(s.link_url) || t(c1.link_url) || c.link || '', legenda: t(s.caption) || t(c1.caption), inicio_veiculacao: inicio,
    plataformas: (Array.isArray(o.publisher_platform) ? o.publisher_platform : []).map(x => String(x).toLowerCase()), quantidade: copias, collation_id: String(o.collation_id || ''),
    // só dá pra afirmar que é anúncio de texto quando os dados prontos vieram
    tem_midia: o.snapshot ? ['videos', 'images', 'cards'].some(k => Array.isArray(s[k]) && s[k].length) : null };
}

// lê o card do anúncio na página aberta
// completo: traz também o anúncio inteiro em "anuncio" (página, copy, link, data), pra quem puxa um pelo link
async function lerCard(pg, id, ms, base, pais, completo) {
  // o país vai explícito: a Biblioteca filtra pelo país de quem acessa (o servidor do Railway fica fora do Brasil),
  // e um anúncio que só roda no BR não aparece com o filtro de outro país
  // o mesmo formato pro qual o próprio Facebook redireciona o ?id= (com "all" ou media_type a lista não abre o anúncio)
  const q = 'active_status=active&ad_type=all&country=' + encodeURIComponent(pais || 'BR') + '&id=' + encodeURIComponent(id);
  await pg.goto(base + '/ads/library/?' + q, { waitUntil: 'domcontentloaded', timeout: ms }).catch(() => {});
  // a verificação anti-robô do Facebook recarrega a página uma vez: espera o id e um vídeo aparecerem
  const fim = Date.now() + ms;
  let ultimo = null;
  while (Date.now() < fim) {
    try {
      ultimo = await pg.evaluate(id => {
        const txt = (document.body && document.body.innerText) || '';
        if (/\/login/.test(location.pathname)) return { login: true };
        // o próprio Facebook avisa quando o anúncio saiu: não adianta esperar
        if ([...document.querySelectorAll('[role=dialog]')].some(d => /não está na Biblioteca de Anúncios|isn.t in the Ad Library|not in the Ad Library/i.test(d.innerText || ''))) return { saiu: true };
        const RE = new RegExp('(?:Identifica[çc][ãa]o da biblioteca|ID da biblioteca|Library ID)\\s*:?\\s*' + id + '(?!\\d)');
        const RE_G = /(?:Identifica[çc][ãa]o da biblioteca|ID da biblioteca|Library ID)\s*:?\s*\d{6,}/gi;
        const conta = el => ((el.textContent || '').match(RE_G) || []).length;
        let rot = null;
        for (const el of document.querySelectorAll('body *')) { if (RE.test(el.textContent || '') && ![...el.children].some(f => RE.test(f.textContent || ''))) { rot = el; break; } }
        if (!rot) return { achou: false, txt: txt.slice(0, 2000), titulo: document.title, onde: location.pathname + location.search };
        let card = rot;
        while (card.parentElement && card.parentElement !== document.body && conta(card.parentElement) <= 1) card = card.parentElement;
        const v = card.querySelector('video');
        const imgs = [...card.querySelectorAll('img')].filter(i => (i.naturalWidth || i.width) >= 160)
          .sort((a, b) => (b.naturalWidth || b.width) * (b.naturalHeight || b.height) - (a.naturalWidth || a.width) * (a.naturalHeight || a.height));
        const video = v ? (v.currentSrc || v.src || '') : '';
        return { achou: true, video: /^https?:/.test(video) ? video : '', capa: v && v.poster ? v.poster : '', imagem: !video && imgs.length ? (imgs[0].currentSrc || imgs[0].src) : '', temVideo: !!v };
      }, String(id));
    } catch (e) { ultimo = null; }   // a página recarregou no meio
    if (ultimo && (ultimo.login || ultimo.saiu || (ultimo.achou && (ultimo.video || ultimo.imagem)))) break;
    if (ultimo && !ultimo.achou && RE_LOGIN.test(ultimo.txt || '')) { ultimo = { login: true }; break; }
    await espera(700);
  }
  if (!ultimo) return { erro: 'a página não carregou' };
  if (ultimo.login) return { login: true, erro: 'o Facebook pediu login' };
  if (ultimo.saiu) return { saiu: true, erro: 'o Facebook diz que este anúncio não está mais na Biblioteca (saiu do ar)' };
  // o que o Facebook mostrou, pra dar pra entender pelo log
  if (!ultimo.achou) return { naoApareceu: true, erro: 'o anúncio não apareceu na página (pode ter saído do ar)',
    diag: 'título "' + String(ultimo.titulo || '').slice(0, 80) + '" · ' + String(ultimo.onde || '').slice(0, 160) + ' · "' + String(ultimo.txt || '').replace(/\s+/g, ' ').slice(0, 220) + '"' };
  const anuncio = completo ? montarAnuncio(id, await lerDados(pg, id).catch(() => null)) : undefined;
  if (!ultimo.video && !ultimo.imagem) return { anuncio, temVideo: !!ultimo.temVideo, erro: ultimo.temVideo ? 'o vídeo deste anúncio não tem link direto' : 'o anúncio não tem vídeo nem imagem' };
  return { anuncio, video: ultimo.video, capa: ultimo.capa, imagem: ultimo.imagem };
}

module.exports = function criarBuscador(opc) {
  opc = opc || {};
  const pausa = opc.pausaMs != null ? opc.pausaMs : 4000;
  const porPagina = opc.esperaMs || 30000;
  const base = opc.base || 'https://www.facebook.com';   // nos testes, uma página de mentira local
  let abertoEm = 0;
  return {
    disponivel: () => !!chromium,
    // busca uma lista de ids; aoAchar(id, resultado) é chamado a cada um. Para se o Facebook pedir login duas vezes seguidas.
    async buscar(ids, aoAchar, extra) {
      extra = extra || {};
      const res = { tentados: 0, achados: 0, erros: 0, bloqueado: false, erro: '' };
      if (!ids.length) return res;
      let nav = null, logins = 0, seguidos = 0;
      // trava de segurança: se algo travar, o navegador morre em no máximo 20 min
      const trava = setTimeout(() => { try { nav && nav.close(); } catch (e) {} }, opc.limiteMs || 20 * 60000);
      try {
        nav = await abrirNavegador();
        abertoEm = Date.now();
        const ctx = await nav.newContext({ locale: 'pt-BR', viewport: { width: 1280, height: 900 } });
        const pg = await ctx.newPage();
        // aquecimento: a verificação anti-robô do Facebook recarrega a primeira página aberta e o anúncio pedido se perde;
        // passa por ela antes, na página inicial da Biblioteca
        try { await pg.goto(base + '/ads/library/', { waitUntil: 'domcontentloaded', timeout: porPagina }); await espera(4000); } catch (e) {}
        for (let i = 0; i < ids.length; i++) {
          const id = ids[i];
          res.tentados++;
          let r;
          try { r = await lerCard(pg, id, porPagina, base, extra.pais, extra.completo); } catch (e) { r = { erro: e.message }; }
          // não apareceu (sem o aviso de que saiu): tenta de novo uma vez, a página às vezes recarrega no meio
          if (r.naoApareceu) { await espera(2000); try { const r2 = await lerCard(pg, id, porPagina, base, extra.pais, extra.completo); if (!r2.naoApareceu) r = r2; } catch (e) {} }
          if (r.login) { logins++; if (logins >= 2) { res.bloqueado = true; res.erro = 'O Facebook pediu login ao servidor.'; try { aoAchar(id, r); } catch (e) {} break; } }
          else logins = 0;
          if (r.video || r.imagem) res.achados++; else res.erros++;
          // 3 seguidos sem aparecer e sem o aviso de que saíram: o Facebook não está mostrando os anúncios pro servidor; para
          seguidos = r.naoApareceu ? seguidos + 1 : 0;
          if (!res.achados && seguidos >= 3) { res.erro = 'O Facebook não mostrou os anúncios pro servidor (3 seguidos). ' + (r.diag || ''); try { await aoAchar(id, r); } catch (e) {} break; }
          try { await aoAchar(id, r); } catch (e) {}
          if (i < ids.length - 1) await espera(pausa + Math.floor(Math.random() * pausa / 2));
        }
      } catch (e) {
        res.erro = 'Não consegui abrir o navegador: ' + e.message;
      } finally {
        clearTimeout(trava);
        try { if (nav) await nav.close(); } catch (e) {}
        abertoEm = 0;
      }
      return res;
    },
    aberto: () => !!abertoEm
  };
};
module.exports.montarAnuncio = montarAnuncio;
