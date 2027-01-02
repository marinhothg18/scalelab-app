// Spy de anúncios (18/11/2026). Especificação: SPEC-spy-central-tmx.md (Downloads do Thiago), com as decisões dele no mesmo dia.
//
// Quem coleta é o Claude, numa tarefa agendada no Chrome do Thiago: ele abre a Biblioteca de Anúncios, lê os anúncios e
// manda tudo pra cá pelo MCP (spy_registrar_coleta). O servidor nunca abre o Facebook: só baixa o vídeo pelo link que veio
// na coleta (o link expira), tira a impressão digital, junta os iguais num criativo só, guarda no R2 e transcreve
// (AssemblyAI). O julgamento (etiquetas, cortes, família, "não modelar", sugestões, leitura do funil) é do Claude, também pelo
// MCP. Nenhuma chamada a modelo de IA parte daqui.
//
// Tudo mora em spy.sqlite no DATA_DIR (nada no db.json). Nada é apagado: anúncio que sai do ar ganha fim_veiculacao,
// criativo repetido ganha mesclado_em, versão de funil e foto do dia ficam pra sempre.
// Desde 02/12/2026 (decisão do Thiago) toda empresa cliente também tem o Spy. Cada uma tem o próprio spy.sqlite, no motor
// dela, e começa vazia: nada da TMX aparece lá e nada de lá aparece na TMX. O motor não tem a chave do R2 nem abre o
// navegador: guarda o vídeo e busca o anúncio pela portaria (comandos spy-*). A transcrição usa a chave da AssemblyAI da
// própria empresa (a da TMX nunca chega ao motor). Só o arquivo do vídeo é comum: fica num lugar só, pelo hash dele.
// Vídeos: Cloudflare R2 da hospedagem, pasta spy-midia/. Nunca no volume do Railway (encheu e derrubou vendas); só rodando
// local, sem /data, vão pra pasta spy_midia.
'use strict';
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { spawn } = require('child_process');
const SpyLink = require('./public/spy-link.js');

const DIA = 86400000;
const so_teste = v => (process.env[v] && !fs.existsSync('/data')) ? process.env[v] : '';
const diaBR = ms => new Date(ms - 3 * 3600000).toISOString().slice(0, 10);
const novoId = p => p + Date.now().toString(36) + crypto.randomBytes(4).toString('hex');
const sha256 = b => crypto.createHash('sha256').update(b).digest('hex');
const json = v => { try { return v ? JSON.parse(v) : null; } catch (e) { return null; } };
const nrm = s => String(s || '').normalize('NFD').replace(/[̀-ͯ]/g, '').toLowerCase().trim();

let FFMPEG = '';
try { FFMPEG = require('ffmpeg-static') || ''; if (FFMPEG && !fs.existsSync(FFMPEG)) FFMPEG = ''; } catch (e) { FFMPEG = ''; }

// ══════════════════════════════════════════════
// Impressão digital do vídeo: sha256 do arquivo junta cópias idênticas; quadros (dHash de 10 pontos do
// vídeo) e o desenho do volume do áudio juntam o mesmo vídeo subido de novo noutra página, que a Meta
// recodifica. Gancho diferente com o mesmo corpo NÃO é o mesmo criativo: isso é família (o Claude decide).
// ══════════════════════════════════════════════
function ff(args, opc) {
  opc = opc || {};
  return new Promise((ok, falha) => {
    if (!FFMPEG) return falha(new Error('ffmpeg não está instalado neste servidor'));
    const p = spawn(FFMPEG, ['-hide_banner', '-nostdin'].concat(args), { stdio: ['ignore', 'pipe', 'pipe'] });
    const out = [], max = opc.max || 64 * 1024 * 1024;
    let tam = 0, err = '';
    const t = setTimeout(() => { try { p.kill('SIGKILL'); } catch (e) {} }, opc.ms || 60000);
    p.stdout.on('data', b => { tam += b.length; if (tam <= max) out.push(b); });
    p.stderr.on('data', b => { if (err.length < 20000) err += b; });
    p.on('error', e => { clearTimeout(t); falha(e); });
    p.on('close', code => { clearTimeout(t); ok({ code, out: Buffer.concat(out), err }); });
  });
}
function dhash(px) {   // 9x8 em cinza → 64 bits em 16 letras hex
  if (!px || px.length < 72) return null;
  let h = '';
  for (let lin = 0; lin < 8; lin++) {
    let n = 0;
    for (let col = 0; col < 8; col++) n = (n << 1) | (px[lin * 9 + col] < px[lin * 9 + col + 1] ? 1 : 0);
    h += (n >>> 0).toString(16).padStart(2, '0');
  }
  return h;
}
function distancia(a, b) {
  if (!a || !b || a.length !== b.length) return 64;
  let d = 0;
  for (let i = 0; i < a.length; i++) { let x = parseInt(a[i], 16) ^ parseInt(b[i], 16); while (x) { d += x & 1; x >>= 1; } }
  return d;
}
async function infoMidia(arq) {
  const r = await ff(['-i', arq], { ms: 20000 });
  const m = r.err.match(/Duration:\s*(\d+):(\d+):(\d+(?:\.\d+)?)/);
  const v = r.err.match(/Stream #[^\n]*Video:[^\n]*?\b(\d{2,5})x(\d{2,5})\b/);
  return { duracao: m ? (+m[1]) * 3600 + (+m[2]) * 60 + parseFloat(m[3]) : 0, largura: v ? +v[1] : 0, altura: v ? +v[2] : 0, temAudio: /Stream #[^\n]*Audio:/.test(r.err), temVideo: !!v };
}
async function quadro(arq, seg) {
  const r = await ff(['-ss', String(Math.max(0, seg).toFixed(2)), '-i', arq, '-frames:v', '1', '-vf', 'scale=9:8:flags=area,format=gray', '-f', 'rawvideo', 'pipe:1'], { ms: 20000, max: 1000 });
  return dhash(r.out);
}
// volume a cada 100 ms, de 0 a 255 (log), em base64
async function desenhoAudio(arq) {
  const TAXA = 4000, JANELA = 400;
  const r = await ff(['-i', arq, '-vn', '-ac', '1', '-ar', String(TAXA), '-f', 's16le', 'pipe:1'], { ms: 60000, max: TAXA * 2 * 900 });
  if (r.out.length < JANELA * 2 * 5) return null;
  const n = Math.floor(r.out.length / 2), v = [];
  for (let i = 0; i + JANELA <= n; i += JANELA) {
    let s = 0;
    for (let j = 0; j < JANELA; j++) { const x = r.out.readInt16LE((i + j) * 2); s += x * x; }
    v.push(Math.min(255, Math.round(Math.log10(Math.sqrt(s / JANELA) + 1) * 55)));
  }
  return Buffer.from(v).toString('base64');
}
function correlacao(a64, b64) {
  const a = Buffer.from(a64 || '', 'base64'), b = Buffer.from(b64 || '', 'base64');
  const n = Math.min(a.length, b.length);
  if (n < 5 || Math.max(a.length, b.length) > n * 1.08 + 3) return null;
  let ma = 0, mb = 0;
  for (let i = 0; i < n; i++) { ma += a[i]; mb += b[i]; }
  ma /= n; mb /= n;
  let num = 0, da = 0, db = 0;
  for (let i = 0; i < n; i++) { const x = a[i] - ma, y = b[i] - mb; num += x * y; da += x * x; db += y * y; }
  if (da < 1 || db < 1) return null;   // silêncio: não serve pra comparar
  return num / Math.sqrt(da * db);
}
async function analisarVideo(arq) {
  const info = await infoMidia(arq);
  if (!info.temVideo) throw new Error('o arquivo não tem vídeo');
  const d = info.duracao || 1;
  const pontos = [Math.min(0.5, d / 4)].concat([0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9].map(f => f * d)).map(t => Math.min(t, Math.max(0, d - 0.08)));
  const quadros = [];
  for (const t of pontos) quadros.push(await quadro(arq, t));
  return { duracao: Math.round(d * 100) / 100, largura: info.largura, altura: info.altura, quadros, audio: info.temAudio ? await desenhoAudio(arq) : null };
}
async function analisarImagem(arq) {
  const info = await infoMidia(arq);
  return { duracao: 0, largura: info.largura, altura: info.altura, quadros: [await quadro(arq, 0)], audio: null };
}
// mesmo vídeo? duração igual, todos os quadros parecidos e o áudio com o mesmo desenho
function mesmoVideo(a, b) {
  if (!a || !b || !a.quadros || !b.quadros || a.quadros.length !== b.quadros.length) return false;
  const da = a.duracao || 0, db = b.duracao || 0;
  if (Math.abs(da - db) > Math.max(0.6, 0.02 * Math.max(da, db))) return false;
  const ds = a.quadros.map((q, i) => distancia(q, b.quadros[i]));
  if (Math.max.apply(null, ds) > 12 || ds.reduce((s, x) => s + x, 0) / ds.length > 6) return false;
  if (!!a.audio !== !!b.audio) return false;
  if (a.audio) { const c = correlacao(a.audio, b.audio); if (c !== null && c < 0.85) return false; }
  return true;
}

// ══════════════════════════════════════════════
// Endereços do Facebook: o domínio de destino do anúncio e o nome do arquivo de mídia no fbcdn
// ══════════════════════════════════════════════
function hostDe(u) {
  try {
    let x = new URL(String(u));
    if (/(^|\.)facebook\.com$/.test(x.hostname) && x.searchParams.get('u')) x = new URL(x.searchParams.get('u'));
    return x.hostname.toLowerCase().replace(/^www\./, '');
  } catch (e) { return ''; }
}
const nomeArquivo = u => { try { return path.basename(new URL(String(u)).pathname); } catch (e) { return ''; } };
// o link do fbcdn traz a validade em oe= (hexa, segundos)
function linkVenceu(u, agoraMs) {
  try { const oe = new URL(u).searchParams.get('oe'); if (!oe) return false; return parseInt(oe, 16) * 1000 < agoraMs; } catch (e) { return false; }
}

// ══════════════════════════════════════════════
// Armazenamento dos vídeos: R2 pela hospedagem, ou disco
// ══════════════════════════════════════════════
const TIPOS = { mp4: 'video/mp4', jpg: 'image/jpeg', png: 'image/png', webp: 'image/webp' };
function midiaDisco(dir) {
  try { fs.mkdirSync(dir, { recursive: true }); } catch (e) {}
  const arq = c => path.join(dir, c.replace(/\//g, '_'));
  return {
    nome: 'disco',
    async guardar(chave, origem) { if (Buffer.isBuffer(origem)) fs.writeFileSync(arq(chave), origem); else fs.copyFileSync(origem, arq(chave)); },
    async existe(chave) { return fs.existsSync(arq(chave)); },
    async ler(chave, faixa) {
      const f = arq(chave);
      if (!fs.existsSync(f)) return null;
      const tam = fs.statSync(f).size;
      let ini = 0, fim = tam - 1;
      if (faixa) { ini = faixa.ini != null ? faixa.ini : Math.max(0, tam - faixa.ult); fim = faixa.fim != null ? Math.min(faixa.fim, tam - 1) : tam - 1; }
      if (ini > fim || ini >= tam) return { tam, invalida: true };
      return { tam, ini, fim, parcial: !!faixa, corpo: fs.createReadStream(f, { start: ini, end: fim }) };
    },
    async buffer(chave) { const f = arq(chave); return fs.existsSync(f) ? fs.readFileSync(f) : null; }
  };
}
function midiaR2(hosp) {
  const k = c => 'spy-midia/' + c;
  return {
    nome: 'r2',
    async guardar(chave, origem) { await hosp.midiaGuardar(k(chave), Buffer.isBuffer(origem) ? origem : fs.readFileSync(origem), TIPOS[chave.split('.').pop()] || 'application/octet-stream'); },
    async existe(chave) { const r = await hosp.midiaLer(k(chave), null, 'HEAD'); return r.ok; },
    async ler(chave, faixa) {
      const cab = faixa ? 'bytes=' + (faixa.ini != null ? faixa.ini + '-' + (faixa.fim != null ? faixa.fim : '') : '-' + faixa.ult) : null;
      const r = await hosp.midiaLer(k(chave), cab);
      if (r.status === 404) return null;
      if (r.status === 416) return { tam: Number(r.headers.get('x-tmx-tamanho')) || 0, invalida: true };
      if (!r.ok) throw new Error('o armazenamento respondeu ' + r.status);
      const tam = Number(r.headers.get('x-tmx-tamanho')) || 0;
      const cr = String(r.headers.get('content-range') || '').match(/bytes (\d+)-(\d+)\//);
      const { Readable } = require('stream');
      return { tam, ini: cr ? +cr[1] : 0, fim: cr ? +cr[2] : tam - 1, parcial: r.status === 206, corpo: Readable.fromWeb(r.body) };
    },
    async buffer(chave) { const r = await hosp.midiaLer(k(chave), null); return r.ok ? Buffer.from(await r.arrayBuffer()) : null; }
  };
}

// ══════════════════════════════════════════════
// Transcrição plugável. Hoje: AssemblyAI (decisão do Thiago em 18/11): devolve cada fala com o tempo.
// ══════════════════════════════════════════════
function transcritorAssembly(chave, base) {
  const cab = { authorization: chave };
  async function pedir(metodo, caminho, corpo, tipo) {
    const r = await fetch(base + caminho, { method: metodo, headers: Object.assign({}, cab, corpo !== undefined ? { 'Content-Type': tipo || 'application/json' } : {}),
      body: corpo === undefined ? undefined : (tipo ? corpo : JSON.stringify(corpo)), signal: AbortSignal.timeout(120000) });
    const txt = await r.text();
    let j = null; try { j = JSON.parse(txt); } catch (e) {}
    if (!r.ok) {
      const e = new Error('AssemblyAI respondeu ' + r.status + (j && j.error ? ': ' + j.error : txt ? ': ' + txt.slice(0, 160) : ''));
      // chave errada, sem saldo ou acima da cota do plano grátis: espera, não é erro do vídeo
      e.aguardar = [401, 402, 403, 429].includes(r.status) || /balance|quota|limit|credit|saldo|cota/i.test(e.message);
      throw e;
    }
    return j;
  }
  return {
    nome: 'assemblyai',
    async transcrever(buf, idioma, esperarMs) {
      const up = await pedir('POST', '/v2/upload', buf, 'application/octet-stream');
      const pedido = { audio_url: up.upload_url, speech_models: ['assemblyai-stt-3-7', 'universal-2'], punctuate: true, format_text: true };
      if (idioma) pedido.language_code = idioma; else pedido.language_detection = true;
      const t = await pedir('POST', '/v2/transcript', pedido);
      const fim = Date.now() + (esperarMs || 6 * 60000);
      let st = t;
      while (st.status !== 'completed') {
        if (st.status === 'error') throw new Error('AssemblyAI não transcreveu: ' + (st.error || 'erro'));
        if (Date.now() > fim) throw new Error('a AssemblyAI demorou demais');
        await new Promise(r => setTimeout(r, so_teste('ASSEMBLYAI_BASE_TESTE') ? 50 : 2500));
        st = await pedir('GET', '/v2/transcript/' + encodeURIComponent(t.id));
      }
      const fr = await pedir('GET', '/v2/transcript/' + encodeURIComponent(t.id) + '/sentences');
      const segmentos = (fr.sentences || []).map(s => ({ inicio_s: Math.round(s.start / 10) / 100, fim_s: Math.round(s.end / 10) / 100, texto: String(s.text || '') }));
      return { texto: String(st.text || segmentos.map(s => s.texto).join(' ')), segmentos, idioma: String(st.language_code || idioma || '') };
    }
  };
}
const IDIOMA_DO_PAIS = { BR: 'pt', PT: 'pt', US: 'en', GB: 'en', CA: 'en', AU: 'en', ES: 'es', MX: 'es', AR: 'es', CO: 'es', FR: 'fr', DE: 'de', IT: 'it' };

// ══════════════════════════════════════════════
// O anúncio como o Claude manda pelo MCP (lido no Chrome, na Biblioteca de Anúncios)
// ══════════════════════════════════════════════
function lerData(v) {
  if (v == null || v === '') return null;
  if (typeof v === 'number' || /^\d+$/.test(String(v))) { const n = Number(v); return n > 1e12 ? Math.floor(n / 1000) : n > 1e9 ? n : null; }
  const s = String(v).trim();
  const t = /^\d{4}-\d{2}-\d{2}$/.test(s) ? Date.parse(s + 'T12:00:00Z') : Date.parse(s);
  return isFinite(t) ? Math.floor(t / 1000) : null;
}
function lerAnuncioMcp(a) {
  a = a || {};
  const m = a.midia || {};
  const urlVideo = String(m.url_video || a.url_video || ''), urlImg = String(m.url_imagem || a.url_imagem || ''), urlCapa = String(m.url_capa || a.url_capa || '');
  let tipo = String(m.tipo || '').toLowerCase();
  // sem o link (o Claude no Chrome não consegue repassar o do fbcdn) o vídeo chega depois, pela página de envio
  if (!['video', 'imagem', 'carrossel', 'texto'].includes(tipo)) tipo = urlVideo ? 'video' : urlImg ? 'imagem' : 'video';
  if (tipo === 'video' && !urlVideo && urlImg) tipo = 'imagem';
  const midia = tipo === 'video' ? urlVideo : (urlImg || urlVideo);
  const copy = String(a.copy || a.texto || '').slice(0, 8000), titulo = String(a.titulo || '').slice(0, 500);
  const link = String(a.link_destino || a.link || '').slice(0, 2000), legenda = String(a.legenda || '').slice(0, 300);
  const pageId = String(a.page_id || '').replace(/\D/g, '');
  // sem o arquivo, cada anúncio é um criativo até o vídeo chegar: a mesma copy roda com vídeos diferentes, então juntar
  // pela copy erraria. Quando o vídeo chega, a impressão digital junta os iguais.
  const chaveMidia = midia ? (tipo === 'video' ? 'v:' : tipo === 'carrossel' ? 'c:' : 'i:') + (nomeArquivo(midia) || sha256(midia).slice(0, 24))
    : tipo === 'texto' ? 't:' + sha256(copy + '|' + titulo + '|' + pageId).slice(0, 24) : 'a:' + String(a.ad_archive_id || a.id || '').replace(/\D/g, '');
  return { ad_archive_id: String(a.ad_archive_id || a.id || '').replace(/\D/g, ''), page_id: pageId, page_name: String(a.page_name || '').slice(0, 200),
    copy, titulo, cta_tipo: String(a.cta_tipo || '').slice(0, 60), cta_texto: String(a.cta || a.cta_texto || '').slice(0, 120), link_destino: link,
    dominio: hostDe(link) || (SpyLink.ehDominio(legenda) ? SpyLink.limparDominio(legenda) : ''), legenda, inicio: lerData(a.inicio_veiculacao),
    plataformas: (Array.isArray(a.plataformas) ? a.plataformas : String(a.plataformas || '').split(',')).map(x => String(x).trim().toLowerCase()).filter(Boolean),
    quantidade: Math.max(1, Math.min(10000, parseInt(a.quantidade, 10) || 1)), collation_id: String(a.collation_id || ''),
    tipo, midia, thumb: urlCapa || (tipo !== 'video' ? urlImg : ''), chaveMidia };
}

// ══════════════════════════════════════════════
// Núcleo: banco, coleta, mídia, etiquetas, funis e rodadas. Testável sem o servidor (test/spy.test.js).
// ══════════════════════════════════════════════
const CAMPOS_FUNIL = ['preco', 'ancoragem', 'parcelamento', 'lote', 'promessa', 'formato_oferta', 'video', 'checkout', 'bonus', 'rastreio'];
// video_*: regra do Thiago (19/11) pra o que entra no acervo: só baixa o vídeo do criativo no ar há video_min_dias ou mais OU com
// video_min_copias anúncios ou mais (o "N anúncios usam esse criativo" do Facebook, somado), no máximo video_teto por biblioteca a cada coleta
// (video_teto_ouro nas com estrela, pedido dele em 22/12)
const REGRAS_PADRAO = { avisar_criativo_novo_em_ouro: true, biblioteca_nova_min_anuncios: 30, multiplicador_escala: 3, horario_rotina: '08:40',
  video_min_dias: 7, video_min_copias: 5, video_teto: 10 };   // 7 dias: ajuste do Thiago em 19/11 ("rodando há 7 dias ou mais")
function criarNucleo(o) {
  const agora = o.agora || (() => Date.now());
  const EMP = o.empresa || 'tmx';
  const { DatabaseSync } = require('node:sqlite');
  const db = new DatabaseSync(path.join(o.dir, 'spy.sqlite'));
  db.exec(`
    PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA busy_timeout=3000;
    CREATE TABLE IF NOT EXISTS spy_nicho (id TEXT PRIMARY KEY, empresa TEXT NOT NULL, nome TEXT NOT NULL, icone TEXT, pais TEXT NOT NULL DEFAULT 'BR',
      ativo INTEGER NOT NULL DEFAULT 1, min_anuncios INTEGER NOT NULL DEFAULT 10, palavras TEXT, ordem INTEGER, criado_em INTEGER, atualizado_em INTEGER);
    CREATE TABLE IF NOT EXISTS spy_regras (empresa TEXT PRIMARY KEY, dados TEXT);
    CREATE TABLE IF NOT EXISTS spy_biblioteca (id TEXT PRIMARY KEY, empresa TEXT NOT NULL, nome TEXT, nicho_id TEXT, tipo TEXT NOT NULL, referencia TEXT NOT NULL,
      pais TEXT NOT NULL DEFAULT 'BR', search_type TEXT, url_original TEXT, ouro INTEGER NOT NULL DEFAULT 0, origem TEXT, status TEXT, motivo TEXT,
      ads_ativos INTEGER NOT NULL DEFAULT 0, ultima_coleta_em INTEGER, erro TEXT, criado_em INTEGER, criado_por TEXT, atualizado_em INTEGER,
      UNIQUE (empresa, tipo, referencia, pais));
    CREATE TABLE IF NOT EXISTS spy_anuncio (ad_archive_id TEXT PRIMARY KEY, page_id TEXT, page_name TEXT, copy TEXT, titulo TEXT,
      cta_tipo TEXT, cta_texto TEXT, link_destino TEXT, dominio TEXT, legenda TEXT, inicio_veiculacao INTEGER, fim_veiculacao INTEGER,
      ativo INTEGER NOT NULL DEFAULT 1, quantidade INTEGER NOT NULL DEFAULT 1, visto_primeira_vez_em INTEGER, visto_ultima_vez_em INTEGER, criativo_id TEXT,
      plataformas TEXT, pais TEXT, collation_id TEXT, tipo TEXT, midia_url TEXT, thumb_url TEXT, bruto_json TEXT);
    CREATE INDEX IF NOT EXISTS spy_anuncio_criativo ON spy_anuncio(criativo_id);
    CREATE TABLE IF NOT EXISTS spy_anuncio_bib (ad_archive_id TEXT NOT NULL, biblioteca_id TEXT NOT NULL, ativo INTEGER NOT NULL DEFAULT 1,
      visto_primeira_vez_em INTEGER, visto_ultima_vez_em INTEGER, PRIMARY KEY (ad_archive_id, biblioteca_id));
    CREATE INDEX IF NOT EXISTS spy_anuncio_bib_bib ON spy_anuncio_bib(biblioteca_id);
    CREATE TABLE IF NOT EXISTS spy_criativo (id TEXT PRIMARY KEY, tipo TEXT, impressao_digital TEXT, quadros TEXT, audio TEXT, duracao_s REAL,
      largura INTEGER, altura INTEGER, arquivo TEXT, thumb TEXT, tamanho INTEGER, familia_id TEXT, primeiro_visto_em INTEGER, ultimo_visto_em INTEGER,
      inicio_mais_antigo INTEGER, fim_mais_recente INTEGER, anuncios_ativos INTEGER NOT NULL DEFAULT 0, anuncios_total INTEGER NOT NULL DEFAULT 0,
      tendencia TEXT, anuncios_antes INTEGER, status TEXT, nao_modelar INTEGER NOT NULL DEFAULT 0, nao_modelar_motivo TEXT, nao_modelar_origem TEXT,
      nao_modelar_por TEXT, partes TEXT, partes_origem TEXT, midia_status TEXT NOT NULL DEFAULT 'pendente', midia_erro TEXT,
      midia_tentativas INTEGER NOT NULL DEFAULT 0, transcricao_status TEXT, transcricao_erro TEXT, mesclado_em TEXT, criado_em INTEGER, atualizado_em INTEGER);
    CREATE INDEX IF NOT EXISTS spy_criativo_dig ON spy_criativo(impressao_digital);
    CREATE TABLE IF NOT EXISTS spy_chave (chave TEXT PRIMARY KEY, criativo_id TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS spy_familia (id TEXT PRIMARY KEY, nome TEXT NOT NULL, corpo_base TEXT, criado_em INTEGER);
    CREATE TABLE IF NOT EXISTS spy_snapshot (id INTEGER PRIMARY KEY AUTOINCREMENT, biblioteca_id TEXT NOT NULL, data TEXT NOT NULL,
      ads_ativos INTEGER, criativos_ativos INTEGER, novos INTEGER, parados INTEGER, anuncios_por_criativo TEXT, criado_em INTEGER,
      UNIQUE (biblioteca_id, data));
    CREATE TABLE IF NOT EXISTS spy_transcricao (id TEXT PRIMARY KEY, criativo_id TEXT NOT NULL, provedor TEXT, idioma TEXT, texto TEXT,
      segmentos TEXT, criado_em INTEGER);
    CREATE INDEX IF NOT EXISTS spy_transcricao_cr ON spy_transcricao(criativo_id);
    CREATE TABLE IF NOT EXISTS spy_etiqueta (id TEXT PRIMARY KEY, empresa TEXT NOT NULL, alvo_tipo TEXT NOT NULL, alvo_id TEXT NOT NULL, campo TEXT NOT NULL,
      valor TEXT, parte TEXT NOT NULL DEFAULT 'todo', origem TEXT NOT NULL, confianca REAL, por TEXT, atualizado_em INTEGER,
      UNIQUE (empresa, alvo_tipo, alvo_id, campo, parte));
    CREATE TABLE IF NOT EXISTS spy_coleta (id TEXT PRIMARY KEY, biblioteca_id TEXT, dia TEXT, recebida_em INTEGER, anuncios INTEGER, total_ativos INTEGER,
      novos INTEGER, parados INTEGER, completa INTEGER, por TEXT);
    CREATE TABLE IF NOT EXISTS spy_funil (id TEXT PRIMARY KEY, empresa TEXT NOT NULL, biblioteca_id TEXT, dominio TEXT NOT NULL, url_atual TEXT, tipo TEXT,
      criado_em INTEGER, atualizado_em INTEGER, UNIQUE (empresa, dominio));
    CREATE TABLE IF NOT EXISTS spy_funil_versao (id TEXT PRIMARY KEY, funil_id TEXT NOT NULL, dia TEXT NOT NULL, capturado_em INTEGER, url TEXT, campos TEXT,
      texto TEXT, leitura TEXT, fora_do_ar INTEGER NOT NULL DEFAULT 0, diff TEXT, por TEXT, UNIQUE (funil_id, dia));
    CREATE TABLE IF NOT EXISTS spy_rodada (id TEXT PRIMARY KEY, empresa TEXT NOT NULL, iniciada_em INTEGER, terminada_em INTEGER, numeros TEXT,
      resumo_texto TEXT, alertas TEXT, erros TEXT, criado_em INTEGER, por TEXT);
    CREATE TABLE IF NOT EXISTS spy_cfg (k TEXT PRIMARY KEY, v TEXT);
  `);
  // 19/11: "Baixar este" (pedido de alguém da equipe) passa por cima da regra dos vídeos
  if (!db.prepare('PRAGMA table_info(spy_criativo)').all().some(c => c.name === 'baixar_pedido_em')) db.exec('ALTER TABLE spy_criativo ADD COLUMN baixar_pedido_em INTEGER');
  // 02/01/2027: anúncio puxado pelo link, um por um. so_puxado=1 enquanto nenhuma coleta viu: a coleta não tira ele do ar
  // (ele pode nem aparecer na busca da biblioteca); quem confere é o servidor, pelo id (conferirPuxados)
  const colsBib = new Set(db.prepare('PRAGMA table_info(spy_anuncio_bib)').all().map(c => c.name));
  for (const [c, tipo] of [['puxado_em', 'INTEGER'], ['puxado_por', 'TEXT'], ['so_puxado', 'INTEGER NOT NULL DEFAULT 0']]) if (!colsBib.has(c)) db.exec('ALTER TABLE spy_anuncio_bib ADD COLUMN ' + c + ' ' + tipo);
  // o servidor caiu no meio de um download ou transcrição: volta pra fila na próxima vez
  db.exec("UPDATE spy_criativo SET midia_status='pendente' WHERE midia_status='baixando'; UPDATE spy_criativo SET transcricao_status=NULL WHERE transcricao_status='rodando'");
  const Q = {};
  const q = sql => Q[sql] || (Q[sql] = db.prepare(sql));
  let emTx = 0;
  const tx = fn => {
    if (emTx) return fn();
    emTx++; db.exec('BEGIN');
    try { const r = fn(); db.exec('COMMIT'); return r; } catch (e) { try { db.exec('ROLLBACK'); } catch (e2) {} throw e; } finally { emTx--; }
  };
  const cfgLer = k => { const r = q('SELECT v FROM spy_cfg WHERE k=?').get(k); return r ? r.v : ''; };
  const cfgGravar = (k, v) => q('INSERT INTO spy_cfg(k, v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v').run(k, String(v));
  // ── cópia de segurança do banco ──
  const copiarPara = arq => db.exec("VACUUM INTO '" + arq.replace(/'/g, "''") + "'");
  const temDados = () => !!q('SELECT 1 FROM spy_biblioteca LIMIT 1').get() || !!q('SELECT 1 FROM spy_nicho LIMIT 1').get();
  // troca o conteúdo pelo da cópia, tudo ou nada. A chave da transcrição e as marcas da cópia de hoje não voltam no tempo.
  const CFG_FICA = "('assemblyai','copia_em','copia_mes','busca_bloqueada_em')";
  function restaurarDe(arq) {
    db.exec("ATTACH DATABASE '" + arq.replace(/'/g, "''") + "' AS copia");
    try {
      const tabelas = t => db.prepare("SELECT name FROM " + t + ".sqlite_master WHERE type='table' AND name LIKE 'spy\\_%' ESCAPE '\\'").all().map(x => x.name);
      const naCopia = new Set(tabelas('copia'));
      tx(() => {
        for (const t of tabelas('main')) {
          if (!naCopia.has(t)) continue;
          const la = new Set(db.prepare('PRAGMA copia.table_info(' + t + ')').all().map(c => c.name));
          const cols = db.prepare('PRAGMA main.table_info(' + t + ')').all().map(c => c.name).filter(c => la.has(c)).map(c => '"' + c + '"').join(',');
          db.exec('DELETE FROM main.' + t + (t === 'spy_cfg' ? ' WHERE k NOT IN ' + CFG_FICA : ''));
          db.exec('INSERT OR IGNORE INTO main.' + t + '(' + cols + ') SELECT ' + cols + ' FROM copia.' + t);
        }
      });
    } finally { db.exec('DETACH DATABASE copia'); }
    db.exec("UPDATE spy_criativo SET midia_status='pendente' WHERE midia_status='baixando'; UPDATE spy_criativo SET transcricao_status=NULL WHERE transcricao_status='rodando'");
  }
  const erroHttp = (msg, http) => { const e = new Error(msg); e.http = http || 400; return e; };

  // ── Nichos e regras (Configurações) ──
  const nichoPub = n => n && ({ id: n.id, nome: n.nome, icone: n.icone || '', pais: n.pais, ativo: !!n.ativo, min_anuncios: n.min_anuncios, palavras: json(n.palavras) || [] });
  function nichos() { return q('SELECT * FROM spy_nicho WHERE empresa=? ORDER BY COALESCE(ordem, 999), criado_em').all(EMP).map(nichoPub); }
  function salvarNicho(d) {
    d = d || {};
    const t = agora();
    let n = d.id ? q('SELECT * FROM spy_nicho WHERE id=? AND empresa=?').get(String(d.id), EMP) : null;
    if (!n && d.nome) n = q('SELECT * FROM spy_nicho WHERE empresa=?').all(EMP).find(x => nrm(x.nome) === nrm(d.nome)) || null;
    const palavras = d.palavras !== undefined ? [...new Set((Array.isArray(d.palavras) ? d.palavras : String(d.palavras || '').split(','))
      .map(x => String(x).trim().replace(/\s+/g, ' ')).filter(Boolean).map(x => x.slice(0, 120)))].slice(0, 200) : null;
    const pais = d.pais !== undefined ? String(d.pais || 'BR').toUpperCase().slice(0, 3) : null;
    if (!n) {
      const nome = String(d.nome || '').trim().slice(0, 80);
      if (!nome) throw erroHttp('O nicho precisa de um nome.');
      const id = d.id && /^[\w-]{3,60}$/.test(d.id) ? String(d.id) : novoId('nic-');
      q('INSERT INTO spy_nicho (id, empresa, nome, icone, pais, ativo, min_anuncios, palavras, ordem, criado_em, atualizado_em) VALUES (?,?,?,?,?,?,?,?,?,?,?)')
        .run(id, EMP, nome, String(d.icone || ''), pais || 'BR', d.ativo === false ? 0 : 1, Math.max(1, Number(d.min_anuncios) || 10), JSON.stringify(palavras || []), d.ordem == null ? null : Number(d.ordem), t, t);
      return nichoPub(q('SELECT * FROM spy_nicho WHERE id=?').get(id));
    }
    q(`UPDATE spy_nicho SET nome=?, icone=?, pais=?, ativo=?, min_anuncios=?, palavras=?, atualizado_em=? WHERE id=?`).run(
      d.nome !== undefined && String(d.nome).trim() ? String(d.nome).trim().slice(0, 80) : n.nome, d.icone !== undefined ? String(d.icone || '') : n.icone,
      pais || n.pais, d.ativo === undefined ? n.ativo : (d.ativo ? 1 : 0), d.min_anuncios === undefined ? n.min_anuncios : Math.max(1, Number(d.min_anuncios) || 10),
      palavras ? JSON.stringify(palavras) : n.palavras, t, n.id);
    return nichoPub(q('SELECT * FROM spy_nicho WHERE id=?').get(n.id));
  }
  function regras() {
    const l = q('SELECT dados FROM spy_regras WHERE empresa=?').get(EMP), r = Object.assign({}, REGRAS_PADRAO, (l && json(l.dados)) || {});
    if (r.video_teto_ouro == null) r.video_teto_ouro = Math.max(10, r.video_teto);   // nunca escolhido: 10, sem ficar abaixo das outras
    return r;
  }
  // quantos vídeos novos esta biblioteca baixa por vez: as com estrela (ouro) têm o seu número
  const tetoDaBib = (rg, b) => b && b.ouro ? rg.video_teto_ouro : rg.video_teto;
  function salvarRegras(d) {
    const r = regras();
    if (d.avisar_criativo_novo_em_ouro !== undefined) r.avisar_criativo_novo_em_ouro = !!d.avisar_criativo_novo_em_ouro;
    if (d.biblioteca_nova_min_anuncios !== undefined) r.biblioteca_nova_min_anuncios = Math.max(1, Number(d.biblioteca_nova_min_anuncios) || 30);
    if (d.multiplicador_escala !== undefined) r.multiplicador_escala = Math.max(1, Number(d.multiplicador_escala) || 3);
    if (d.horario_rotina !== undefined && /^([01]\d|2[0-3]):[0-5]\d$/.test(String(d.horario_rotina))) r.horario_rotina = String(d.horario_rotina);
    // 0 em dias ou cópias = esse critério deixa passar todos
    const num = (v, min, max) => { const n = Math.round(Number(v)); return Number.isFinite(n) ? Math.min(max, Math.max(min, n)) : null; };
    if (d.video_min_dias !== undefined && num(d.video_min_dias, 0, 3650) !== null) r.video_min_dias = num(d.video_min_dias, 0, 3650);
    if (d.video_min_copias !== undefined && num(d.video_min_copias, 0, 10000) !== null) r.video_min_copias = num(d.video_min_copias, 0, 10000);
    if (d.video_teto !== undefined && num(d.video_teto, 1, 150) !== null) r.video_teto = num(d.video_teto, 1, 150);
    if (d.video_teto_ouro !== undefined && num(d.video_teto_ouro, 1, 150) !== null) r.video_teto_ouro = num(d.video_teto_ouro, 1, 150);
    q('INSERT INTO spy_regras (empresa, dados) VALUES (?,?) ON CONFLICT(empresa) DO UPDATE SET dados=excluded.dados').run(EMP, JSON.stringify(r));
    return r;
  }

  // ── Bibliotecas ──
  const bibRow = id => q('SELECT * FROM spy_biblioteca WHERE id=? AND empresa=?').get(String(id || ''), EMP);
  function bibIgual(d) { return q('SELECT * FROM spy_biblioteca WHERE empresa=? AND tipo=? AND referencia=? AND pais=?').get(EMP, d.tipo, d.referencia, (d.pais || 'BR').toUpperCase()); }
  function dadosDaBiblioteca(d) {
    let l = null;
    if (d.link) l = SpyLink.ler(d.link);
    else if (d.tipo && d.referencia) {
      const tipo = String(d.tipo);
      if (!['pagina', 'dominio', 'palavra'].includes(tipo)) throw erroHttp('tipo tem que ser pagina, dominio ou palavra');
      const ref = String(d.referencia).trim();
      l = { tipo, referencia: tipo === 'dominio' ? SpyLink.limparDominio(ref) : tipo === 'pagina' ? ref.replace(/\D/g, '') : ref.replace(/\s+/g, ' '), pais: String(d.pais || 'BR').toUpperCase(), searchType: String(d.search_type || '') };
    }
    if (!l || !l.referencia) throw erroHttp('Não reconheci esse link. Cole o endereço da Biblioteca de Anúncios com view_all_page_id= ou q=.');
    if (d.pais) l.pais = String(d.pais).toUpperCase();
    return l;
  }
  // cria ou devolve a que já existe (tipo + referência + país); devolve {biblioteca, existente}
  function criarBiblioteca(d, por) {
    const l = dadosDaBiblioteca(d);
    const ja = bibIgual(l);
    if (ja) return { biblioteca: ja, existente: true };
    const t = agora(), id = novoId('bib-');
    const nicho = d.nicho_id ? q('SELECT id FROM spy_nicho WHERE id=? AND empresa=?').get(String(d.nicho_id), EMP) : null;
    q(`INSERT INTO spy_biblioteca (id, empresa, nome, nicho_id, tipo, referencia, pais, search_type, url_original, ouro, origem, status, motivo, ads_ativos, criado_em,
      criado_por, atualizado_em) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(id, EMP, String(d.nome || '').trim().slice(0, 120) || l.referencia, nicho ? nicho.id : null,
      l.tipo, l.referencia, l.pais || 'BR', l.searchType || '', /^https?:\/\//i.test(String(d.link || '')) ? String(d.link).slice(0, 1000) : '', d.ouro === false ? 0 : (d.ouro ? 1 : 0),
      d.origem || 'manual', d.status || 'na_fila', String(d.motivo || '').slice(0, 300), Math.max(0, Number(d.ads_ativos) || 0), t, String(por || ''), t);
    return { biblioteca: bibRow(id), existente: false };
  }
  function mudarBiblioteca(id, d) {
    const b = bibRow(id);
    if (!b) throw erroHttp('Biblioteca não encontrada.', 404);
    const nicho = d.nicho_id === undefined ? b.nicho_id : (d.nicho_id ? (q('SELECT id FROM spy_nicho WHERE id=? AND empresa=?').get(String(d.nicho_id), EMP) || {}).id || null : null);
    const st = d.status !== undefined && ['na_fila', 'coletada', 'sugerida', 'ignorada', 'erro'].includes(d.status) ? d.status : b.status;
    q('UPDATE spy_biblioteca SET nome=?, nicho_id=?, ouro=?, status=?, motivo=?, atualizado_em=? WHERE id=?').run(
      d.nome !== undefined && String(d.nome).trim() ? String(d.nome).trim().slice(0, 120) : b.nome, nicho, d.ouro === undefined ? b.ouro : (d.ouro ? 1 : 0), st,
      d.motivo !== undefined ? String(d.motivo || '').slice(0, 300) : b.motivo, agora(), b.id);
    return bibRow(b.id);
  }
  function serieDe(bibId, n) {
    return q('SELECT data, ads_ativos, criativos_ativos FROM spy_snapshot WHERE biblioteca_id=? ORDER BY data DESC LIMIT ?').all(bibId, n || 31).reverse()
      .map(s => ({ dia: s.data, ads: s.ads_ativos, criativos: s.criativos_ativos }));
  }
  function bibPub(b, extra) {
    if (!b) return null;
    const x = Object.assign({ id: b.id, nome: b.nome, nicho_id: b.nicho_id || '', tipo: b.tipo, referencia: b.referencia, pais: b.pais, ouro: !!b.ouro,
      origem: b.origem || 'manual', status: b.status || 'na_fila', motivo: b.motivo || '', link: b.url_original || SpyLink.montar({ tipo: b.tipo, referencia: b.referencia, pais: b.pais, searchType: b.search_type }),
      ads_ativos: b.ads_ativos || 0, ultima_coleta_em: b.ultima_coleta_em || null, erro: b.erro || '' }, extra || {});
    return x;
  }
  function listarBibliotecas(f) {
    f = f || {};
    const st = {};
    for (const r of q(`SELECT ab.biblioteca_id bib, COUNT(DISTINCT a.criativo_id) cr, MIN(a.inicio_veiculacao) ini FROM spy_anuncio_bib ab
      JOIN spy_anuncio a ON a.ad_archive_id=ab.ad_archive_id WHERE ab.ativo=1 GROUP BY ab.biblioteca_id`).all()) st[r.bib] = r;
    const agoraMs = agora();
    let l = q('SELECT * FROM spy_biblioteca WHERE empresa=? ORDER BY ouro DESC, ads_ativos DESC, criado_em').all(EMP).map(b => bibPub(b, {
      criativos: (st[b.id] || {}).cr || 0, mais_antigo_dias: (st[b.id] || {}).ini ? Math.floor((agoraMs - st[b.id].ini * 1000) / DIA) : null,
      serie: serieDe(b.id, f.dias ? f.dias + 1 : 31) }));
    if (f.nicho_id !== undefined) l = l.filter(b => (b.nicho_id || '') === (f.nicho_id || ''));
    if (f.ouro !== undefined) l = l.filter(b => b.ouro === !!f.ouro);
    if (f.status) l = l.filter(b => b.status === f.status);
    return l;
  }
  // anúncios no ar desta biblioteca cujo criativo ainda não tem vídeo (o link nunca veio, ou venceu)
  function midiasFaltando(bibId) {
    return q(`SELECT a.ad_archive_id FROM spy_anuncio_bib ab JOIN spy_anuncio a ON a.ad_archive_id=ab.ad_archive_id JOIN spy_criativo c ON c.id=a.criativo_id
      WHERE ab.biblioteca_id=? AND ab.ativo=1 AND (c.midia_status='sem_link' OR (c.midia_status='erro' AND c.midia_erro LIKE '%venceu%'))`).all(bibId).map(r => r.ad_archive_id);
  }
  // ── Busca do vídeo pelo id do anúncio (spy-navegador.js): um anúncio por criativo sem vídeo, um de cada vez ──
  const busca = { rodando: false, bib: null, total: 0, feitos: 0, achados: 0, erro: '', bloqueado_em: Number(cfgLer('busca_bloqueada_em')) || 0, fim_em: 0 };
  // ── Regra dos vídeos (Thiago, 19/11): "só vai baixar para o nosso sistema só os vídeos que estão rodando há mais tempo e os
  // vídeos que estão com mais cópias repetidas". Os outros ficam no acervo com copy, datas e link, sem o vídeo, até cumprirem
  // a regra numa coleta seguinte ou alguém clicar em "Baixar este".
  // devolve por que o criativo pode ser baixado: 'pedido' (Baixar este), 'dias', 'copias'; '' = abaixo da regra
  function regraVideo(c, agoraMs, rg) {
    rg = rg || regras();
    if (c.baixar_pedido_em) return 'pedido';
    if ((diasDe(c, agoraMs) || 0) >= rg.video_min_dias) return 'dias';
    if ((c.anuncios_ativos || 0) >= rg.video_min_copias) return 'copias';
    return '';
  }
  const precisaLink = c => c.midia_status === 'sem_link' || (c.midia_status === 'erro' && /venceu/.test(c.midia_erro || ''));
  // o que baixar desta biblioteca agora: quem cumpre a regra, os mais antigos no ar primeiro e depois os com mais cópias, até o teto.
  // "Baixar este" entra sempre e não conta no teto. Quem já falhou 3 vezes só volta pelo botão (forcar); o que o Facebook disse que saiu do ar, nem assim.
  function selecaoDeVideos(bibId, forcar) {
    const rg = regras(), agoraMs = agora(), teto = tetoDaBib(rg, bibRow(bibId));
    const cs = q(`SELECT c.*, (SELECT a.ad_archive_id FROM spy_anuncio a JOIN spy_anuncio_bib ab ON ab.ad_archive_id=a.ad_archive_id
        WHERE a.criativo_id=c.id AND ab.biblioteca_id=? AND ab.ativo=1 ORDER BY a.visto_ultima_vez_em DESC, a.ad_archive_id LIMIT 1) ad_bib
      FROM spy_criativo c WHERE c.mesclado_em IS NULL AND c.tipo<>'texto' AND c.midia_status IN ('sem_link','pendente','aguardando','erro')
      AND c.id IN (SELECT a.criativo_id FROM spy_anuncio a JOIN spy_anuncio_bib ab ON ab.ad_archive_id=a.ad_archive_id WHERE ab.biblioteca_id=? AND ab.ativo=1)`).all(bibId, bibId);
    const tentavel = c => ['pendente', 'aguardando'].includes(c.midia_status) || c.midia_tentativas < 3 || (forcar && !/saiu do ar/.test(c.midia_erro || ''));
    const pedidos = [], cumprem = [];
    let abaixo = 0;
    for (const c of cs) {
      c.regra = regraVideo(c, agoraMs, rg);
      if (!c.regra) { abaixo++; continue; }
      if (!tentavel(c)) continue;
      c.dias = diasDe(c, agoraMs) || 0;
      (c.regra === 'pedido' ? pedidos : cumprem).push(c);
    }
    cumprem.sort((x, y) => y.dias - x.dias || (y.anuncios_ativos || 0) - (x.anuncios_ativos || 0) || String(x.ad_bib || '').localeCompare(String(y.ad_bib || '')));
    const escolhidos = pedidos.concat(cumprem.slice(0, teto));
    return { buscar: escolhidos.filter(precisaLink).map(c => ({ cid: c.id, ad: c.ad_bib })), baixar: escolhidos.filter(c => !precisaLink(c)).map(c => c.id),
      abaixo_da_regra: abaixo, esperando: Math.max(0, cumprem.length - teto) };
  }
  function paraBuscar(bibId, forcar) { return selecaoDeVideos(bibId, forcar).buscar; }
  // o link chegou: grava no anúncio, junta pelo mesmo arquivo e manda baixar
  function aplicarLink(adId, r) {
    const a = q('SELECT * FROM spy_anuncio WHERE ad_archive_id=?').get(String(adId));
    if (!a) return null;
    let cid = resolver(a.criativo_id);
    const url = r && r.video && hostPermitido(r.video) ? r.video : (r && r.imagem && hostPermitido(r.imagem) ? r.imagem : '');
    if (!url) {
      q("UPDATE spy_criativo SET midia_tentativas=midia_tentativas+1, midia_erro=? WHERE id=? AND midia_status IN ('sem_link','erro')").run(String((r && r.erro) || 'o vídeo não apareceu').slice(0, 200), cid);
      return null;
    }
    const tipo = url === r.video ? 'video' : 'imagem';
    return tx(() => {
      q("UPDATE spy_anuncio SET midia_url=?, thumb_url=COALESCE(NULLIF(?,''), thumb_url), tipo=? WHERE ad_archive_id=?").run(url, r.capa && hostPermitido(r.capa) ? r.capa : (tipo === 'imagem' ? url : ''), tipo, a.ad_archive_id);
      const chave = (tipo === 'video' ? 'v:' : 'i:') + (nomeArquivo(url) || sha256(url).slice(0, 24));
      const ja = q('SELECT criativo_id FROM spy_chave WHERE chave=?').get(chave);
      if (ja && resolver(ja.criativo_id) !== cid) { const outro = resolver(ja.criativo_id); mesclar(cid, outro, agora()); cid = outro; }
      else q('INSERT OR IGNORE INTO spy_chave (chave, criativo_id) VALUES (?,?)').run(chave, cid);
      const c = q('SELECT midia_status FROM spy_criativo WHERE id=?').get(cid);
      if (c && c.midia_status !== 'ok') q("UPDATE spy_criativo SET tipo=?, midia_status='pendente', midia_erro=NULL, midia_tentativas=0 WHERE id=?").run(tipo, cid);
      return c && c.midia_status === 'ok' ? null : cid;
    });
  }
  // dispara a busca em segundo plano (depois de cada coleta, pelo botão "Baixar vídeos" e pelo "Baixar este"); uma de cada vez.
  // lista: os {cid, ad} já escolhidos pela regra; sem ela, escolhe agora. chave: o que está na fila (a biblioteca, ou 'cr:<id>' no "Baixar este").
  const filaBusca = new Map();
  function buscarVideos(bibId, forcar, lista, chave) {
    if (!o.buscador || !o.buscador.disponivel()) return { ok: false, motivo: 'O navegador do servidor não está instalado.' };
    if (forcar && !lista) q(`UPDATE spy_criativo SET midia_tentativas=0 WHERE midia_status IN ('sem_link','erro') AND COALESCE(midia_erro,'') NOT LIKE '%saiu do ar%' AND id IN (SELECT a.criativo_id FROM spy_anuncio a
      JOIN spy_anuncio_bib ab ON ab.ad_archive_id=a.ad_archive_id WHERE ab.biblioteca_id=?)`).run(bibId);
    const l0 = lista || paraBuscar(bibId, forcar);
    if (l0.length) filaBusca.set(chave || bibId, { bib: bibId, lista: l0 });
    if (!busca.rodando && filaBusca.size) {
      busca.rodando = true;
      (async () => {
        try {
          while (filaBusca.size) {
            const k = filaBusca.keys().next().value, item = filaBusca.get(k);
            filaBusca.delete(k);
            const bib = item.bib;
            // pode ter chegado por outro caminho enquanto esperava na fila
            const l = item.lista.filter(x => { const c = q('SELECT midia_status, midia_erro, mesclado_em FROM spy_criativo WHERE id=?').get(x.cid); return c && !c.mesclado_em && precisaLink(c); })
              .slice(0, o.limiteBusca || 150);
            Object.assign(busca, { bib, total: l.length, feitos: 0, achados: 0, erro: '' });
            if (!l.length) continue;
            console.log('[SPY] busca de vídeos (' + bib + '): começou, ' + l.length + ' anúncio(s)');
            let primeiroErro = '';
            const bibR = bibRow(bib) || {};
            const r = await o.buscador.buscar(l.map(x => x.ad), async (adId, res) => {
              busca.feitos++;
              const cid = aplicarLink(adId, res);
              if (cid) { busca.achados++; enfileirar([cid]); }
              else if (!primeiroErro && res && res.erro) { primeiroErro = res.erro; console.log('[SPY] busca de vídeos: anúncio ' + adId + ' sem vídeo: ' + String(res.erro).slice(0, 200)); }
              if (busca.feitos % 10 === 0) console.log('[SPY] busca de vídeos: ' + busca.feitos + ' de ' + l.length + ' (' + busca.achados + ' achados)');
              if (res && res.diag && busca.feitos <= 3) console.log('[SPY] busca de vídeos: o Facebook mostrou ' + res.diag);
            }, { pais: bibR.pais || 'BR' });
            // no log, pra dar pra ver o que aconteceu no servidor
            console.log('[SPY] busca de vídeos (' + bib + '): ' + busca.achados + ' de ' + l.length + ' achados' + (r.erro ? ' · ' + String(r.erro).split('\n')[0].slice(0, 300) : ''));
            if (r.erro) console.error('[SPY] busca de vídeos, erro completo:', String(r.erro).slice(0, 2000));
            if (r.bloqueado) { busca.bloqueado_em = agora(); cfgGravar('busca_bloqueada_em', busca.bloqueado_em); busca.erro = r.erro; filaBusca.clear(); }
            else if (r.erro) busca.erro = String(r.erro).split('\n')[0].slice(0, 300);
            else if (r.achados) { busca.bloqueado_em = 0; cfgGravar('busca_bloqueada_em', 0); busca.erro = ''; }
          }
        } catch (e) { busca.erro = e.message; console.error('[SPY] busca de vídeos:', e.message); }
        finally { busca.rodando = false; busca.fim_em = agora(); }
      })();
    }
    return { ok: true, a_buscar: l0.length };
  }
  // depois de cada coleta (forcar=false) e no botão "Baixar vídeos" (forcar=true): uma escolha só pela regra, com o teto valendo pro total
  function baixarDaBiblioteca(bibId, forcar) {
    if (forcar) q(`UPDATE spy_criativo SET midia_tentativas=0 WHERE midia_status IN ('sem_link','erro') AND COALESCE(midia_erro,'') NOT LIKE '%saiu do ar%' AND id IN (SELECT a.criativo_id FROM spy_anuncio a
      JOIN spy_anuncio_bib ab ON ab.ad_archive_id=a.ad_archive_id WHERE ab.biblioteca_id=?)`).run(bibId);
    const sel = selecaoDeVideos(bibId, forcar);
    const fila = sel.baixar.concat(paraTranscrever(bibId));
    if (fila.length) enfileirar(fila);
    const b = sel.buscar.length ? buscarVideos(bibId, false, sel.buscar) : { ok: true, a_buscar: 0 };
    return { na_fila: sel.baixar.length, a_buscar: b.a_buscar || 0, motivo: b.ok ? '' : b.motivo, abaixo_da_regra: sel.abaixo_da_regra, esperando: sel.esperando, regra: regraTexto(bibId) };
  }
  const regraTexto = bibId => { const rg = regras(); return 'no ar há ' + rg.video_min_dias + ' dias ou mais, ou com ' + rg.video_min_copias + ' cópias ou mais; até ' + tetoDaBib(rg, bibRow(bibId)) + ' por biblioteca a cada coleta'; };
  // "Baixar este": passa por cima da regra e do teto
  function pedirVideo(cid0) {
    const cid = resolver(cid0);
    const c = q('SELECT * FROM spy_criativo WHERE id=?').get(cid);
    if (!c) return null;
    q("UPDATE spy_criativo SET baixar_pedido_em=?, midia_tentativas=CASE WHEN midia_status IN ('erro','sem_link') THEN 0 ELSE midia_tentativas END WHERE id=?").run(agora(), cid);
    if (precisaLink(c)) {
      const ad = q(`SELECT a.ad_archive_id, ab.biblioteca_id bib FROM spy_anuncio a JOIN spy_anuncio_bib ab ON ab.ad_archive_id=a.ad_archive_id JOIN spy_biblioteca b ON b.id=ab.biblioteca_id
        WHERE a.criativo_id=? AND b.empresa=? ORDER BY ab.ativo DESC, a.visto_ultima_vez_em DESC, a.ad_archive_id LIMIT 1`).get(cid, EMP);
      if (!ad) return { cid, a_buscar: 0 };
      const b = buscarVideos(ad.bib, true, [{ cid, ad: ad.ad_archive_id }], 'cr:' + cid);
      return { cid, a_buscar: b.a_buscar || 0, motivo: b.ok ? '' : b.motivo };
    }
    enfileirar([cid]);
    return { cid, na_fila: 1 };
  }
  // ── Puxar UM anúncio pelo link (02/01/2027, pedido do Thiago: "colocar um link de um dos ads e puxar ele para dentro da
  // ferramenta") ── O servidor abre o anúncio no Facebook (o mesmo navegador dos vídeos, um por vez), grava o anúncio inteiro e
  // manda baixar o vídeo, passando por cima da regra dos vídeos. Não é coleta: não mexe na foto do dia nem tira ninguém do ar.
  // Pedido de dentro de uma biblioteca entra nela; anúncio de outra página espera a pessoa confirmar. Sem biblioteca (bibId vazio),
  // vai pra da página ou do domínio dele, e cadastra a da página se não existir.
  const puxados = new Map();   // só na memória: reiniciou no meio, é só colar de novo
  const puxadoPub = p => p && ({ id: p.id, anuncio_id: p.ad, biblioteca_id: p.bib || '', estado: p.estado, erro: p.erro || '', aviso: p.aviso || '', ja: !!p.ja, nova_biblioteca: !!p.nova,
    criativo_id: p.cid ? resolver(p.cid) : '', pagina: p.pagina || '', dominio: p.dominio || '' });
  const doDominio = (dominio, ref) => !!dominio && (dominio === ref || dominio.endsWith('.' + ref));
  function ehDaBiblioteca(b, a) {
    if (b.tipo === 'palavra' || (b.tipo === 'pagina' && a.page_id && a.page_id === b.referencia) || (b.tipo === 'dominio' && doDominio(a.dominio, b.referencia))) return true;
    return !!q(`SELECT 1 FROM spy_anuncio_bib ab JOIN spy_anuncio x ON x.ad_archive_id=ab.ad_archive_id WHERE ab.biblioteca_id=?
      AND ((?<>'' AND x.page_id=?) OR (?<>'' AND x.page_name=?) OR (?<>'' AND x.dominio=?)) LIMIT 1`).get(b.id, a.page_id || '', a.page_id || '', a.page_name || '', a.page_name || '', a.dominio || '', a.dominio || '');
  }
  function bibliotecaDoAnuncio(a) {
    const bs = q("SELECT * FROM spy_biblioteca WHERE empresa=? AND COALESCE(status,'')<>'ignorada' AND tipo<>'palavra' ORDER BY ouro DESC, criado_em").all(EMP);
    return bs.find(b => b.tipo === 'pagina' && a.page_id && b.referencia === a.page_id) || bs.find(b => b.tipo === 'dominio' && doDominio(a.dominio, b.referencia)) || bs.find(b => ehDaBiblioteca(b, a)) || null;
  }
  // a: o anúncio (formato do lerAnuncioMcp, ou a linha do banco); res: o que o navegador leu (sem ele, o anúncio já era conhecido e só entra na biblioteca)
  function concluirPuxar(p, a, res) {
    Object.assign(p, { pagina: a.page_name || '', dominio: a.dominio || '' });
    let b = p.bib ? bibRow(p.bib) : bibliotecaDoAnuncio(a);
    if (p.bib && !p.confirmado && !ehDaBiblioteca(b, a)) { p.estado = 'confirmar'; p.lido = { a, res }; return p; }
    if (!b) {
      if (!a.page_id && !a.dominio) throw erroHttp('Não consegui ver de que página é esse anúncio. Cadastre a biblioteca primeiro e puxe ele de dentro dela.');
      const n = p.novaBib || {};
      const r = criarBiblioteca({ tipo: a.page_id ? 'pagina' : 'dominio', referencia: a.page_id || a.dominio, pais: p.pais || 'BR', nome: n.nome || a.page_name || a.dominio, nicho_id: n.nicho_id, ouro: n.ouro }, p.por);
      b = r.biblioteca; p.nova = !r.existente;
    }
    p.bib = b.id;
    const t = agora(), adId = a.ad_archive_id;
    p.ja = !!q('SELECT 1 FROM spy_anuncio_bib WHERE ad_archive_id=? AND biblioteca_id=?').get(adId, b.id);
    let cid = tx(() => {
      const ja = q('SELECT criativo_id FROM spy_anuncio WHERE ad_archive_id=?').get(adId);
      const c = ja && ja.criativo_id ? resolver(ja.criativo_id) : criativoDe(a, t);
      if (res) gravarAnuncio(a, c, b.pais, t, res.anuncio);
      q(`INSERT INTO spy_anuncio_bib (ad_archive_id, biblioteca_id, ativo, visto_primeira_vez_em, visto_ultima_vez_em, puxado_em, puxado_por, so_puxado) VALUES (?,?,1,?,?,?,?,1)
        ON CONFLICT(ad_archive_id, biblioteca_id) DO UPDATE SET ativo=1, visto_ultima_vez_em=excluded.visto_ultima_vez_em, puxado_em=excluded.puxado_em, puxado_por=excluded.puxado_por`).run(adId, b.id, t, t, t, p.por);
      recalcular(c, t);
      return c;
    });
    if (res && (res.video || res.imagem)) aplicarLink(adId, res);   // pode juntar com um vídeo igual que já estava guardado
    else if (res && a.tipo !== 'texto') p.aviso = 'Entrou sem o vídeo: ' + (res.erro || 'ele não apareceu na página') + '.';
    cid = resolver(q('SELECT criativo_id FROM spy_anuncio WHERE ad_archive_id=?').get(adId).criativo_id);
    q('UPDATE spy_criativo SET baixar_pedido_em=? WHERE id=?').run(t, cid);
    const c = q('SELECT midia_status FROM spy_criativo WHERE id=?').get(cid);
    if (['pendente', 'aguardando', 'erro'].includes(c.midia_status)) enfileirar([cid]);
    return Object.assign(p, { cid, estado: 'pronto', lido: null });
  }
  async function lerPuxado(p) {
    try {
      let res = null;
      const r = (await o.buscador.buscar([p.ad], (id, x) => { res = x; }, { pais: p.pais, completo: true })) || {};
      if (r.bloqueado || (res && res.login)) throw new Error('O Facebook pediu login ao servidor agora. Tente de novo daqui a pouco.');
      if (res && res.saiu) throw new Error('O Facebook diz que esse anúncio não está na Biblioteca: ele saiu do ar, ou não roda ' + (p.pais === 'BR' ? 'no Brasil' : 'no país do link (' + p.pais + ')') + '.');
      if (!res || !res.anuncio) throw new Error((res && res.erro) ? 'Não consegui ler o anúncio: ' + res.erro + '.' : (r.erro ? String(r.erro).split('\n')[0].slice(0, 300) : 'O Facebook não mostrou esse anúncio pro servidor. Tente de novo.'));
      const semMidia = res.anuncio.tem_midia === false && !res.video && !res.imagem && !res.temVideo;
      concluirPuxar(p, lerAnuncioMcp(Object.assign({}, res.anuncio, { ad_archive_id: p.ad, midia: { tipo: semMidia ? 'texto' : res.imagem && !res.video ? 'imagem' : 'video' } })), res);
    } catch (e) { p.estado = 'erro'; p.erro = e.message; }
    console.log('[SPY] anúncio pelo link (' + p.ad + '): ' + p.estado + (p.erro ? ' · ' + p.erro.slice(0, 200) : ''));
  }
  // devolve o andamento; a tela pergunta de novo até sair de "buscando"
  function puxarAnuncio(bibId, d, por) {
    d = d || {};
    const b = bibId ? bibRow(bibId) : null;
    if (bibId && !b) throw erroHttp('Biblioteca não encontrada.', 404);
    const l = SpyLink.lerAnuncio(d.link);
    if (!l) throw erroHttp('Não reconheci esse link. No Facebook, abra o menu do anúncio e clique em "Copiar link do anúncio".');
    const agoraMs = agora();
    for (const [k, p] of puxados) if (agoraMs - p.em > 3600000) puxados.delete(k);
    const mesmo = [...puxados.values()].find(p => p.ad === l.id && (p.pedidoBib || '') === (bibId || '') && p.estado === 'buscando');
    if (mesmo) return puxadoPub(mesmo);
    if ([...puxados.values()].filter(p => p.estado === 'buscando').length >= 20) throw erroHttp('Já tem 20 anúncios na fila. Espere alguns entrarem.', 429);
    const p = { id: novoId('px_'), ad: l.id, bib: b ? b.id : '', pedidoBib: bibId || '', pais: l.pais || (b && b.pais) || 'BR', por: String(por || ''), em: agoraMs, estado: 'buscando',
      novaBib: { nome: d.nome, nicho_id: d.nicho_id, ouro: d.ouro !== false } };
    puxados.set(p.id, p);
    // já está no acervo, no ar e com o vídeo guardado: não precisa abrir o Facebook
    const ja = q('SELECT * FROM spy_anuncio WHERE ad_archive_id=?').get(l.id);
    const c = ja && ja.ativo && ja.criativo_id ? q('SELECT midia_status FROM spy_criativo WHERE id=?').get(resolver(ja.criativo_id)) : null;
    if (c && ['ok', 'sem_midia'].includes(c.midia_status)) { concluirPuxar(p, ja, null); return puxadoPub(p); }
    if (!o.buscador || !o.buscador.disponivel()) { puxados.delete(p.id); throw erroHttp('O navegador do servidor não está instalado: não dá pra abrir o anúncio.'); }
    lerPuxado(p);
    return puxadoPub(p);
  }
  function confirmarPuxar(id) {
    const p = puxados.get(String(id));
    if (!p || p.estado !== 'confirmar' || !p.lido) throw erroHttp('Esse pedido não está mais esperando. Cole o link de novo.', 404);
    p.confirmado = true;
    return puxadoPub(concluirPuxar(p, p.lido.a, p.lido.res));
  }
  const andamentoPuxar = id => puxadoPub(puxados.get(String(id)));
  // depois de cada coleta: o anúncio puxado pelo link que nenhuma coleta viu. Se o Facebook diz que saiu, sai do ar aqui também.
  function conferirPuxados(bibId) {
    if (!o.buscador || !o.buscador.disponivel()) return Promise.resolve(0);
    const b = bibRow(bibId), ids = q('SELECT ad_archive_id FROM spy_anuncio_bib WHERE biblioteca_id=? AND ativo=1 AND so_puxado=1 AND visto_ultima_vez_em<? ORDER BY visto_ultima_vez_em LIMIT 20')
      .all(String(bibId), agora() - 12 * 3600000).map(r => r.ad_archive_id);
    if (!b || !ids.length) return Promise.resolve(0);
    let sairam = 0;
    return o.buscador.buscar(ids, (id, r) => {
      const t = agora();
      if (r && r.saiu) tx(() => {
        q('UPDATE spy_anuncio_bib SET ativo=0 WHERE ad_archive_id=?').run(id);
        q('UPDATE spy_anuncio SET ativo=0, fim_veiculacao=COALESCE(fim_veiculacao, ?) WHERE ad_archive_id=?').run(Math.floor(t / 1000), id);
        recalcular(resolver(q('SELECT criativo_id FROM spy_anuncio WHERE ad_archive_id=?').get(id).criativo_id), t);
        sairam++;
      });
      else if (r && (r.video || r.imagem)) { q('UPDATE spy_anuncio_bib SET visto_ultima_vez_em=? WHERE ad_archive_id=? AND biblioteca_id=?').run(t, id, b.id); q('UPDATE spy_anuncio SET visto_ultima_vez_em=? WHERE ad_archive_id=?').run(t, id); }
    }, { pais: b.pais || 'BR' }).then(() => sairam).catch(e => { console.error('[SPY] conferir anúncios puxados:', e.message); return sairam; });
  }
  const estadoBusca = () => Object.assign({ disponivel: !!(o.buscador && o.buscador.disponivel()) }, busca);
  // Coleta registrada antes de 18/11 sem o link juntava os anúncios pela copy (a mesma copy roda com vídeos diferentes).
  // Separa uma vez: o 1º anúncio fica no criativo, cada um dos outros ganha o seu, com as mesmas etiquetas e família.
  // v2: a v1 só olhava tipo 'texto', mas a coleta real mandou midia.tipo 'video' sem link (criativo 'video' + 'sem_midia').
  function dividirPorCopy() {
    if (cfgLer('dividido_por_copy_v2')) return 0;
    let n = 0;
    tx(() => {
      for (const c of q("SELECT * FROM spy_criativo WHERE mesclado_em IS NULL AND midia_status='sem_midia'").all()) {
        const ads = q('SELECT ad_archive_id, midia_url FROM spy_anuncio WHERE criativo_id=? ORDER BY inicio_veiculacao, ad_archive_id').all(c.id);
        if (!ads.length || ads.some(a => a.midia_url)) continue;
        const ets = q("SELECT * FROM spy_etiqueta WHERE alvo_tipo='spy_criativo' AND alvo_id=?").all(c.id);
        q("UPDATE spy_criativo SET tipo='video', midia_status='sem_link' WHERE id=?").run(c.id);
        q('INSERT OR IGNORE INTO spy_chave (chave, criativo_id) VALUES (?,?)').run('a:' + ads[0].ad_archive_id, c.id);
        for (const a of ads.slice(1)) {
          const id = novoId('cr_'), t = agora();
          q(`INSERT INTO spy_criativo (id, tipo, midia_status, familia_id, partes, partes_origem, nao_modelar, nao_modelar_motivo, nao_modelar_origem, nao_modelar_por,
            primeiro_visto_em, ultimo_visto_em, criado_em, atualizado_em) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(id, 'video', 'sem_link', c.familia_id, c.partes, c.partes_origem,
            c.nao_modelar, c.nao_modelar_motivo, c.nao_modelar_origem, c.nao_modelar_por, c.primeiro_visto_em, c.ultimo_visto_em, t, t);
          for (const e of ets) q('INSERT OR IGNORE INTO spy_etiqueta (id, empresa, alvo_tipo, alvo_id, campo, valor, parte, origem, confianca, por, atualizado_em) VALUES (?,?,?,?,?,?,?,?,?,?,?)')
            .run(novoId('et_'), e.empresa, e.alvo_tipo, id, e.campo, e.valor, e.parte, e.origem, e.confianca, e.por, e.atualizado_em);
          q('UPDATE spy_anuncio SET criativo_id=? WHERE ad_archive_id=?').run(id, a.ad_archive_id);
          q('INSERT OR IGNORE INTO spy_chave (chave, criativo_id) VALUES (?,?)').run('a:' + a.ad_archive_id, id);
          recalcular(id, agora());
          n++;
        }
        recalcular(c.id, agora());
      }
    });
    cfgGravar('dividido_por_copy_v2', new Date(agora()).toISOString());
    return n;
  }
  function adsConhecidos(bibId) { return q('SELECT ad_archive_id FROM spy_anuncio_bib WHERE biblioteca_id=? AND ativo=1').all(bibId).map(r => r.ad_archive_id); }

  // ── Criativos ──
  function resolver(id) { let x = id, n = 0; while (x && n++ < 20) { const r = q('SELECT mesclado_em FROM spy_criativo WHERE id=?').get(x); if (!r || !r.mesclado_em) return x; x = r.mesclado_em; } return x; }
  function criativoDe(ad, agoraMs) {
    const chaves = [ad.chaveMidia].concat(ad.collation_id ? ['col:' + ad.collation_id] : []);
    let id = null;
    for (const c of chaves) { const r = q('SELECT criativo_id FROM spy_chave WHERE chave=?').get(c); if (r) { id = resolver(r.criativo_id); break; } }
    if (!id) {
      id = novoId('cr_');
      q(`INSERT INTO spy_criativo (id, tipo, midia_status, primeiro_visto_em, ultimo_visto_em, criado_em, atualizado_em) VALUES (?,?,?,?,?,?,?)`)
        .run(id, ad.tipo, ad.midia ? 'pendente' : ad.tipo === 'texto' ? 'sem_midia' : 'sem_link', agoraMs, agoraMs, agoraMs, agoraMs);
    }
    for (const c of chaves) q('INSERT OR IGNORE INTO spy_chave (chave, criativo_id) VALUES (?,?)').run(c, id);
    return id;
  }
  // novo: entrou no ar nos últimos 7 dias (data de início do anúncio mais antigo dele; sem data, a 1ª vez que vimos)
  function statusDe(c, agoraMs) {
    if (!c.anuncios_ativos) return 'parou';
    if (c.tendencia === 'subiu') return 'escalando';
    const ini = c.inicio_mais_antigo ? c.inicio_mais_antigo * 1000 : c.primeiro_visto_em;
    if (ini && agoraMs - ini <= 7 * DIA) return 'novo';
    return 'estavel';
  }
  function recalcular(id, agoraMs) {
    const r = q(`SELECT COUNT(*) total, COALESCE(SUM(CASE WHEN ativo=1 THEN quantidade ELSE 0 END),0) ativos, MIN(inicio_veiculacao) ini, MIN(visto_primeira_vez_em) pv,
      MAX(visto_ultima_vez_em) uv, MAX(fim_veiculacao) fim FROM spy_anuncio WHERE criativo_id=?`).get(id);
    const c = q('SELECT tendencia FROM spy_criativo WHERE id=?').get(id) || {};
    const st = statusDe({ anuncios_ativos: r.ativos, tendencia: c.tendencia, inicio_mais_antigo: r.ini, primeiro_visto_em: r.pv }, agoraMs);
    q(`UPDATE spy_criativo SET anuncios_total=?, anuncios_ativos=?, inicio_mais_antigo=?, primeiro_visto_em=MIN(COALESCE(primeiro_visto_em, ?), ?),
      ultimo_visto_em=?, fim_mais_recente=?, status=?, atualizado_em=? WHERE id=?`).run(r.total, r.ativos, r.ini, r.pv || agoraMs, r.pv || agoraMs, r.uv, r.ativos ? null : r.fim, st, agoraMs, id);
  }
  function mesclar(de, para, agoraMs) {
    if (!de || !para || de === para) return;
    tx(() => {
      q('UPDATE spy_anuncio SET criativo_id=? WHERE criativo_id=?').run(para, de);
      q('UPDATE spy_chave SET criativo_id=? WHERE criativo_id=?').run(para, de);
      // etiquetas: a corrigida por gente sempre vale; a do Claude só entra onde não tem nada
      for (const e of q("SELECT * FROM spy_etiqueta WHERE alvo_tipo='spy_criativo' AND alvo_id=?").all(de)) {
        const ja = q("SELECT * FROM spy_etiqueta WHERE empresa=? AND alvo_tipo='spy_criativo' AND alvo_id=? AND campo=? AND parte=?").get(e.empresa, para, e.campo, e.parte);
        if (!ja) q('UPDATE spy_etiqueta SET alvo_id=? WHERE id=?').run(para, e.id);
        else if (e.origem === 'thiago' && ja.origem !== 'thiago') q('UPDATE spy_etiqueta SET valor=?, origem=?, confianca=?, por=?, atualizado_em=? WHERE id=?').run(e.valor, e.origem, e.confianca, e.por, e.atualizado_em, ja.id);
      }
      if (!q('SELECT 1 FROM spy_transcricao WHERE criativo_id=?').get(para)) q('UPDATE spy_transcricao SET criativo_id=? WHERE criativo_id=?').run(para, de);
      const a = q('SELECT * FROM spy_criativo WHERE id=?').get(de), b = q('SELECT * FROM spy_criativo WHERE id=?').get(para);
      if (a && b) {
        q(`UPDATE spy_criativo SET familia_id=COALESCE(familia_id, ?), partes=COALESCE(partes, ?), partes_origem=COALESCE(partes_origem, ?),
          primeiro_visto_em=MIN(COALESCE(primeiro_visto_em, ?), COALESCE(?, primeiro_visto_em)) WHERE id=?`).run(a.familia_id, a.partes, a.partes_origem, a.primeiro_visto_em, a.primeiro_visto_em, para);
        if (a.nao_modelar_origem === 'thiago' || (a.nao_modelar && !b.nao_modelar_origem)) q('UPDATE spy_criativo SET nao_modelar=?, nao_modelar_motivo=?, nao_modelar_origem=?, nao_modelar_por=? WHERE id=?').run(a.nao_modelar, a.nao_modelar_motivo, a.nao_modelar_origem, a.nao_modelar_por, para);
      }
      q("UPDATE spy_criativo SET mesclado_em=?, status='mesclado', atualizado_em=? WHERE id=?").run(para, agoraMs, de);
      // as fotos do dia passam a contar os dois como um só
      for (const s of q('SELECT id, anuncios_por_criativo FROM spy_snapshot WHERE anuncios_por_criativo LIKE ?').all('%"' + de + '"%')) {
        const m = json(s.anuncios_por_criativo) || {};
        if (m[de] == null) continue;
        m[para] = (m[para] || 0) + m[de]; delete m[de];
        q('UPDATE spy_snapshot SET anuncios_por_criativo=?, criativos_ativos=? WHERE id=?').run(JSON.stringify(m), Object.keys(m).length, s.id);
      }
      recalcular(para, agoraMs);
    });
  }

  // ── Coleta: chega do Claude pelo MCP ──
  // grava o anúncio (novo ou já conhecido) como no ar; o que veio vazio não apaga o que já se sabia
  function gravarAnuncio(a, cid, pais, t, bruto) {
    q(`INSERT INTO spy_anuncio (ad_archive_id, page_id, page_name, copy, titulo, cta_tipo, cta_texto, link_destino, dominio, legenda, inicio_veiculacao,
      fim_veiculacao, ativo, quantidade, visto_primeira_vez_em, visto_ultima_vez_em, criativo_id, plataformas, pais, collation_id, tipo, midia_url, thumb_url, bruto_json)
      VALUES (?,?,?,?,?,?,?,?,?,?,?,NULL,1,?,?,?,?,?,?,?,?,?,?,?)
    ON CONFLICT(ad_archive_id) DO UPDATE SET page_id=COALESCE(NULLIF(excluded.page_id,''), page_id), page_name=COALESCE(NULLIF(excluded.page_name,''), page_name),
      copy=COALESCE(NULLIF(excluded.copy,''), copy), titulo=COALESCE(NULLIF(excluded.titulo,''), titulo), cta_tipo=COALESCE(NULLIF(excluded.cta_tipo,''), cta_tipo),
      cta_texto=COALESCE(NULLIF(excluded.cta_texto,''), cta_texto), link_destino=COALESCE(NULLIF(excluded.link_destino,''), link_destino),
      dominio=COALESCE(NULLIF(excluded.dominio,''), dominio), legenda=COALESCE(NULLIF(excluded.legenda,''), legenda),
      inicio_veiculacao=COALESCE(excluded.inicio_veiculacao, inicio_veiculacao), fim_veiculacao=NULL, ativo=1, quantidade=excluded.quantidade,
      visto_ultima_vez_em=excluded.visto_ultima_vez_em, plataformas=excluded.plataformas, midia_url=COALESCE(NULLIF(excluded.midia_url,''), midia_url),
      thumb_url=COALESCE(NULLIF(excluded.thumb_url,''), thumb_url), bruto_json=excluded.bruto_json`)
    .run(a.ad_archive_id, a.page_id, a.page_name, a.copy, a.titulo, a.cta_tipo, a.cta_texto, a.link_destino, a.dominio, a.legenda, a.inicio, a.quantidade,
      t, t, cid, JSON.stringify(a.plataformas), pais, a.collation_id, a.tipo, a.midia, a.thumb, JSON.stringify(bruto || {}));
  }
  function fotoAnterior(bibId, dia) {
    const s = q('SELECT * FROM spy_snapshot WHERE biblioteca_id=? AND data<? ORDER BY data DESC LIMIT 1').get(bibId, dia);
    if (!s) return null;
    const m = {};
    for (const [cid, n] of Object.entries(json(s.anuncios_por_criativo) || {})) { const r = resolver(cid); m[r] = (m[r] || 0) + n; }
    return { data: s.data, ads: s.ads_ativos, mapa: m };
  }
  // d: { dia?, total_ativos?, completa?, ativos_ids?, anuncios: [...] }
  //   anuncios: o que o Claude leu (detalhe completo); ativos_ids: todos os ids que estavam no ar hoje, inclusive os já conhecidos
  //   "saiu do ar" só vale com a lista completa: completa:true, ou a soma de anúncios chegou no total_ativos
  function registrarColeta(bibId, d, por) {
    const b = bibRow(bibId);
    if (!b) throw erroHttp('Biblioteca não encontrada: ' + bibId, 404);
    d = d || {};
    const hojeReal = diaBR(agora());
    const dia = d.dia && /^\d{4}-\d{2}-\d{2}$/.test(String(d.dia)) ? String(d.dia) : hojeReal;
    if (dia > hojeReal) throw erroHttp('O dia da coleta está no futuro: ' + dia);
    const ultimaFoto = q('SELECT MAX(data) d FROM spy_snapshot WHERE biblioteca_id=?').get(b.id).d;
    if (ultimaFoto && dia < ultimaFoto) throw erroHttp('Já existe coleta de ' + ultimaFoto + ' nesta biblioteca: não dá pra registrar um dia anterior (' + dia + ').');
    // a hora da coleta: agora, ou meio-dia do dia informado quando é de um dia que já passou
    const t0 = dia === hojeReal ? agora() : Date.parse(dia + 'T15:00:00Z');
    const anuncios = (Array.isArray(d.anuncios) ? d.anuncios : []).map(lerAnuncioMcp).filter(a => a.ad_archive_id);
    const ativos = new Set(anuncios.map(a => a.ad_archive_id).concat((Array.isArray(d.ativos_ids) ? d.ativos_ids : []).map(x => String(x).replace(/\D/g, '')).filter(Boolean)));
    if (!ativos.size) throw erroHttp('A coleta veio vazia: mande os anúncios em anuncios (e, se quiser, todos os ids no ar em ativos_ids).');
    return tx(() => {
      const antes = new Set(q('SELECT ad_archive_id FROM spy_anuncio_bib WHERE biblioteca_id=? AND ativo=1 AND so_puxado=0').all(b.id).map(r => r.ad_archive_id));   // o puxado pelo link que nenhuma coleta viu fica de fora: conferirPuxados
      const tocados = new Set(), novosAds = [], semDados = [];
      const porId = new Map(anuncios.map(a => [a.ad_archive_id, a]));
      for (const id of ativos) {
        const a = porId.get(id);
        const ja = q('SELECT criativo_id FROM spy_anuncio WHERE ad_archive_id=?').get(id);
        if (!a && !ja) { semDados.push(id); continue; }
        let cid;
        if (a) {
          cid = ja && ja.criativo_id ? resolver(ja.criativo_id) : criativoDe(a, t0);
          if (!ja) novosAds.push(id);
          gravarAnuncio(a, cid, b.pais, t0, (d.anuncios || []).find(x => String(x && (x.ad_archive_id || x.id) || '').replace(/\D/g, '') === id));
        } else {
          cid = resolver(ja.criativo_id);
          q('UPDATE spy_anuncio SET ativo=1, fim_veiculacao=NULL, visto_ultima_vez_em=? WHERE ad_archive_id=?').run(t0, id);
        }
        q(`INSERT INTO spy_anuncio_bib (ad_archive_id, biblioteca_id, ativo, visto_primeira_vez_em, visto_ultima_vez_em) VALUES (?,?,1,?,?)
          ON CONFLICT(ad_archive_id, biblioteca_id) DO UPDATE SET ativo=1, visto_ultima_vez_em=excluded.visto_ultima_vez_em, so_puxado=0`).run(id, b.id, t0, t0);
        tocados.add(cid);
      }
      const somaAtivos = () => (q(`SELECT COALESCE(SUM(a.quantidade),0) n FROM spy_anuncio a WHERE a.ad_archive_id IN (SELECT value FROM json_each(?))`).get(JSON.stringify([...ativos])) || {}).n || 0;
      const total = d.total_ativos != null && isFinite(Number(d.total_ativos)) ? Math.max(0, Math.round(Number(d.total_ativos))) : null;
      const completa = d.completa === true || (d.completa !== false && total != null && somaAtivos() >= total);
      const parados = [];
      if (completa) {
        for (const adId of antes) {
          if (ativos.has(adId)) continue;
          q('UPDATE spy_anuncio_bib SET ativo=0 WHERE ad_archive_id=? AND biblioteca_id=?').run(adId, b.id);
          q('UPDATE spy_anuncio SET ativo=0, fim_veiculacao=COALESCE(fim_veiculacao, ?) WHERE ad_archive_id=?').run(Math.floor(t0 / 1000), adId);
          const r = q('SELECT criativo_id FROM spy_anuncio WHERE ad_archive_id=?').get(adId);
          if (r && r.criativo_id) tocados.add(resolver(r.criativo_id));
          parados.push(adId);
        }
      }
      // foto do dia e tendência de cada criativo contra a foto anterior
      const mapa = {};
      for (const r of q(`SELECT a.criativo_id cid, SUM(a.quantidade) n FROM spy_anuncio_bib ab JOIN spy_anuncio a ON a.ad_archive_id=ab.ad_archive_id
        WHERE ab.biblioteca_id=? AND ab.ativo=1 GROUP BY a.criativo_id`).all(b.id)) { const cid = resolver(r.cid); mapa[cid] = (mapa[cid] || 0) + r.n; }
      const ant = fotoAnterior(b.id, dia);
      const mudancas = [];
      for (const cid of tocados) {
        const agoraN = mapa[cid] || 0, antesN = ant ? (ant.mapa[cid] != null ? ant.mapa[cid] : null) : null;
        const tend = antesN == null ? null : agoraN > antesN ? 'subiu' : agoraN < antesN ? 'caiu' : 'igual';
        q('UPDATE spy_criativo SET tendencia=?, anuncios_antes=? WHERE id=?').run(tend, antesN, cid);
        if (antesN != null && antesN !== agoraN) mudancas.push({ criativo_id: cid, antes: antesN, agora: agoraN });
      }
      for (const cid of tocados) recalcular(cid, t0);
      const criativosNovos = ant ? Object.keys(mapa).filter(c => ant.mapa[c] == null) : Object.keys(mapa).filter(c => (q('SELECT status FROM spy_criativo WHERE id=?').get(c) || {}).status === 'novo');
      const criativosParados = ant ? Object.keys(ant.mapa).filter(c => ant.mapa[c] > 0 && !mapa[c]) : [];
      const adsAtivos = total != null ? total : Object.values(mapa).reduce((s, n) => s + n, 0);
      q(`INSERT INTO spy_snapshot (biblioteca_id, data, ads_ativos, criativos_ativos, novos, parados, anuncios_por_criativo, criado_em) VALUES (?,?,?,?,?,?,?,?)
        ON CONFLICT(biblioteca_id, data) DO UPDATE SET ads_ativos=excluded.ads_ativos, criativos_ativos=excluded.criativos_ativos, novos=excluded.novos,
        parados=excluded.parados, anuncios_por_criativo=excluded.anuncios_por_criativo, criado_em=excluded.criado_em`)
        .run(b.id, dia, adsAtivos, Object.keys(mapa).length, criativosNovos.length, criativosParados.length, JSON.stringify(mapa), t0);
      q('INSERT INTO spy_coleta (id, biblioteca_id, dia, recebida_em, anuncios, total_ativos, novos, parados, completa, por) VALUES (?,?,?,?,?,?,?,?,?,?)')
        .run(novoId('col_'), b.id, dia, agora(), ativos.size, total, novosAds.length, parados.length, completa ? 1 : 0, String(por || ''));
      const ehUltima = !ultimaFoto || dia >= ultimaFoto;
      if (ehUltima) q("UPDATE spy_biblioteca SET ads_ativos=?, ultima_coleta_em=?, status=CASE WHEN status IN ('sugerida','ignorada') THEN status ELSE 'coletada' END, erro=?, atualizado_em=? WHERE id=?")
        .run(adsAtivos, t0, completa ? '' : 'A última coleta não leu a lista inteira: ninguém foi marcado como fora do ar nela.', agora(), b.id);
      const paginas = {};
      anuncios.forEach(a => { const p = paginas[a.page_id] || (paginas[a.page_id] = { page_id: a.page_id, page_name: a.page_name, anuncios: 0 }); p.anuncios += a.quantidade; });
      return {
        biblioteca_id: b.id, dia, anuncios_ativos: adsAtivos, anuncios_recebidos: ativos.size, anuncios_novos: novosAds.length, anuncios_parados: parados.length,
        criativos_ativos: Object.keys(mapa).length, criativos_novos: criativosNovos, criativos_parados: criativosParados,
        escalando: mudancas.filter(m => m.agora > m.antes), mudancas, foto_anterior: ant ? ant.data : null, ads_antes: ant ? ant.ads : null,
        completa, aviso: completa ? '' : 'A lista não veio completa (mande completa:true quando ler até o fim, ou total_ativos): ninguém foi marcado como fora do ar desta vez.',
        sem_dados: semDados, aviso_sem_dados: semDados.length ? 'Estes ids não são conhecidos: mande o anúncio inteiro em anuncios.' : undefined,
        paginas_meta: Object.values(paginas).sort((x, y) => y.anuncios - x.anuncios)
      };
    });
  }

  // ── Mídia: baixar, tirar a impressão digital, juntar os iguais, guardar e transcrever ──
  const midia = o.midia;
  // temporários fora do volume: o disco do Railway encheu uma vez e parou as vendas
  const tmpDir = o.tmpDir || path.join(require('os').tmpdir(), 'spy_tmp-' + process.pid);
  try { fs.rmSync(tmpDir, { recursive: true, force: true }); fs.mkdirSync(tmpDir, { recursive: true }); } catch (e) {}
  function hostPermitido(u) {
    try {
      const x = new URL(u), h = x.hostname.toLowerCase();
      if (o.baixarQualquer && (h === '127.0.0.1' || h === 'localhost')) return true;
      return x.protocol === 'https:' && /(^|\.)(fbcdn\.net|facebook\.com|cdninstagram\.com|fbsbx\.com)$/.test(h);
    } catch (e) { return false; }
  }
  async function baixar(u, destino, max) {
    if (!hostPermitido(u)) throw new Error('endereço de mídia fora do Facebook: ' + (hostDe(u) || 'inválido'));
    const r = await fetch(u, { signal: AbortSignal.timeout(180000), redirect: 'follow' });
    if (!r.ok) throw new Error(r.status === 403 || r.status === 410 ? 'o link do Facebook venceu: a próxima coleta traz um novo' : 'o Facebook respondeu ' + r.status);
    if (!hostPermitido(r.url || u)) throw new Error('o link levou pra fora do Facebook');
    const lim = max || 150 * 1024 * 1024;   // o arquivo passa pela memória na hora de guardar
    if (Number(r.headers.get('content-length')) > lim) throw new Error('arquivo grande demais');
    const ws = fs.createWriteStream(destino);
    let tam = 0;
    const leitor = r.body.getReader();
    try {
      for (;;) {
        const { done, value } = await leitor.read();
        if (done) break;
        tam += value.length;
        if (tam > lim) throw new Error('arquivo grande demais');
        if (!ws.write(Buffer.from(value))) await new Promise(ok => ws.once('drain', ok));
      }
    } finally { await new Promise(ok => ws.end(ok)); }
    if (!tam) throw new Error('o Facebook mandou um arquivo vazio');
    return tam;
  }
  function hashArquivo(arq) {
    return new Promise((ok, falha) => { const h = crypto.createHash('sha256'); fs.createReadStream(arq).on('data', x => h.update(x)).on('end', () => ok(h.digest('hex'))).on('error', falha); });
  }
  // idioma pelo nicho da biblioteca (pt no BR, en no Nutra US); sem nicho, pelo país da biblioteca
  function idiomaDe(cid) {
    const r = q(`SELECT n.pais np, b.pais bp FROM spy_anuncio a JOIN spy_anuncio_bib ab ON ab.ad_archive_id=a.ad_archive_id JOIN spy_biblioteca b ON b.id=ab.biblioteca_id
      LEFT JOIN spy_nicho n ON n.id=b.nicho_id WHERE a.criativo_id=? ORDER BY a.visto_ultima_vez_em DESC LIMIT 1`).get(cid);
    const pais = (r && (r.np || r.bp)) || 'BR';
    return IDIOMA_DO_PAIS[pais] || '';
  }
  async function transcrever(cid, arqLocal) {
    const tr = o.transcritor && o.transcritor();
    if (!tr) { q("UPDATE spy_criativo SET transcricao_status='aguardando', transcricao_erro=? WHERE id=?").run(o.semChaveTexto || 'Falta a chave da AssemblyAI (ASSEMBLYAI_API_KEY no Railway).', cid); return; }
    const c = q('SELECT * FROM spy_criativo WHERE id=?').get(cid);
    if (!c || c.tipo !== 'video' || c.midia_status !== 'ok') return;
    // uma transcrição por vídeo (impressão digital): repetido não gasta a cota de novo
    if (q('SELECT 1 FROM spy_transcricao WHERE criativo_id=?').get(cid)) { q("UPDATE spy_criativo SET transcricao_status='ok' WHERE id=?").run(cid); return; }
    q("UPDATE spy_criativo SET transcricao_status='rodando', transcricao_erro=NULL WHERE id=?").run(cid);
    let tmpV = '';
    try {
      // só o áudio sobe (mono, 48 kbps), direto do arquivo, nunca por link público
      let origem = arqLocal;
      if (!origem) {
        const buf = await midia.buffer(c.arquivo);
        if (!buf) throw new Error('o vídeo guardado não foi encontrado');
        tmpV = path.join(tmpDir, cid + '-tr.mp4'); fs.writeFileSync(tmpV, buf); origem = tmpV;
      }
      const a = await ff(['-i', origem, '-vn', '-ac', '1', '-ar', '16000', '-c:a', 'aac', '-b:a', '48k', '-f', 'adts', 'pipe:1'], { ms: 120000, max: 60 * 1024 * 1024 });
      const buf = a.out.length > 1000 ? a.out : fs.readFileSync(origem);
      const t = await tr.transcrever(buf, idiomaDe(cid), o.esperaTranscricaoMs);
      q('INSERT INTO spy_transcricao (id, criativo_id, provedor, idioma, texto, segmentos, criado_em) VALUES (?,?,?,?,?,?,?)')
        .run(novoId('tr_'), cid, tr.nome, t.idioma, t.texto, JSON.stringify(t.segmentos), agora());
      q("UPDATE spy_criativo SET transcricao_status='ok', transcricao_erro=NULL WHERE id=?").run(cid);
    } catch (e) {
      q('UPDATE spy_criativo SET transcricao_status=?, transcricao_erro=? WHERE id=?').run(e.aguardar ? 'aguardando' : 'erro', String(e.message).slice(0, 300), cid);
    } finally { if (tmpV) { try { fs.unlinkSync(tmpV); } catch (e) {} } }
  }
  async function processar(cid0, opc) {
    opc = opc || {};
    const cid = resolver(cid0);
    const c = q('SELECT * FROM spy_criativo WHERE id=?').get(cid);
    if (!c) throw new Error('Criativo não encontrado: ' + cid0);
    const querTranscricao = opc.transcrever !== false && c.tipo === 'video';
    const temTranscricao = () => !!q('SELECT 1 FROM spy_transcricao WHERE criativo_id=?').get(cid);
    if (c.midia_status === 'ok') {
      if (querTranscricao && !temTranscricao() && c.transcricao_status !== 'rodando') await transcrever(cid);
      return cid;
    }
    if (c.midia_status === 'sem_midia' || c.midia_status === 'sem_link') return cid;   // sem link: quem busca é o navegador (buscarVideos)
    if (!midia) { q("UPDATE spy_criativo SET midia_status='aguardando', midia_erro=? WHERE id=?").run('O armazenamento dos vídeos (Cloudflare R2) não está ligado neste servidor.', cid); return cid; }
    if (!FFMPEG) { q("UPDATE spy_criativo SET midia_status='erro', midia_erro=? WHERE id=?").run('ffmpeg não está instalado neste servidor', cid); return cid; }
    const ad = q("SELECT * FROM spy_anuncio WHERE criativo_id=? AND midia_url<>'' ORDER BY visto_ultima_vez_em DESC LIMIT 1").get(cid);
    if (!ad) { q('UPDATE spy_criativo SET midia_status=? WHERE id=?').run(c.tipo === 'texto' ? 'sem_midia' : 'sem_link', cid); return cid; }
    const ext = c.tipo === 'video' ? 'mp4' : (/\.png(\?|$)/i.test(ad.midia_url) ? 'png' : /\.webp(\?|$)/i.test(ad.midia_url) ? 'webp' : 'jpg');
    const tmp = path.join(tmpDir, cid + '.' + ext), tmpThumb = path.join(tmpDir, cid + '-t.jpg');
    q("UPDATE spy_criativo SET midia_status='baixando', midia_tentativas=midia_tentativas+1 WHERE id=?").run(cid);
    try {
      if (linkVenceu(ad.midia_url, agora())) throw new Error('o link do Facebook venceu: a próxima coleta traz um novo');
      const tam = await baixar(ad.midia_url, tmp);
      const dig = await hashArquivo(tmp);
      // 1) arquivo idêntico a um que já temos: guardado uma vez só
      const igual = q("SELECT id FROM spy_criativo WHERE impressao_digital=? AND id<>? AND mesclado_em IS NULL AND midia_status='ok'").get(dig, cid);
      if (igual) { mesclar(cid, igual.id, agora()); q('INSERT OR IGNORE INTO spy_chave (chave, criativo_id) VALUES (?,?)').run('sha:' + dig, igual.id); return processar(igual.id, opc); }
      // 2) o mesmo vídeo recodificado (outra página subiu de novo)
      const an = c.tipo === 'video' ? await analisarVideo(tmp) : await analisarImagem(tmp);
      const faixa = Math.max(0.6, an.duracao * 0.02);
      const cands = q(`SELECT id, duracao_s, quadros, audio FROM spy_criativo WHERE tipo=? AND id<>? AND mesclado_em IS NULL AND midia_status='ok'
        AND duracao_s BETWEEN ? AND ?`).all(c.tipo, cid, an.duracao - faixa, an.duracao + faixa);
      for (const x of cands) {
        if (mesmoVideo(an, { duracao: x.duracao_s, quadros: json(x.quadros), audio: x.audio })) { mesclar(cid, x.id, agora()); return processar(x.id, opc); }
      }
      // 3) é novo: guarda o arquivo e a capa, pelo hash (o mesmo arquivo nunca sobe duas vezes)
      const chaveArq = (c.tipo === 'video' ? 'v/' : 'i/') + dig + '.' + ext;
      if (!(await midia.existe(chaveArq))) await midia.guardar(chaveArq, tmp);
      let chaveThumb = c.tipo === 'video' ? '' : chaveArq;
      if (c.tipo === 'video') {
        try {
          if (ad.thumb_url && !linkVenceu(ad.thumb_url, agora())) await baixar(ad.thumb_url, tmpThumb, 20 * 1024 * 1024);
          else throw new Error('sem capa');
        } catch (e) {
          await ff(['-y', '-ss', String(Math.min(1, an.duracao / 3).toFixed(2)), '-i', tmp, '-frames:v', '1', '-vf', 'scale=480:-2', '-q:v', '4', tmpThumb], { ms: 30000 });
        }
        if (fs.existsSync(tmpThumb) && fs.statSync(tmpThumb).size) {
          const tb = fs.readFileSync(tmpThumb);
          chaveThumb = 'i/' + sha256(tb) + '.jpg';
          if (!(await midia.existe(chaveThumb))) await midia.guardar(chaveThumb, tb);
        }
      }
      q(`UPDATE spy_criativo SET impressao_digital=?, quadros=?, audio=?, duracao_s=?, largura=?, altura=?, arquivo=?, thumb=?, tamanho=?,
        midia_status='ok', midia_erro=NULL, atualizado_em=? WHERE id=?`)
        .run(dig, JSON.stringify(an.quadros), an.audio, an.duracao, an.largura, an.altura, chaveArq, chaveThumb, tam, agora(), cid);
      q('INSERT OR IGNORE INTO spy_chave (chave, criativo_id) VALUES (?,?)').run('sha:' + dig, cid);
      if (querTranscricao && !temTranscricao()) await transcrever(cid, tmp);
      return cid;
    } catch (e) {
      q("UPDATE spy_criativo SET midia_status='erro', midia_erro=? WHERE id=?").run(String(e.message).slice(0, 300), cid);
      return cid;
    } finally {
      for (const f of [tmp, tmpThumb]) { try { fs.unlinkSync(f); } catch (e) {} }
    }
  }
  // fila: dois por vez, cada criativo uma vez; quem chama pode esperar o dele
  const fila = [], naFila = new Map();
  let rodando = 0;
  function enfileirar(ids, opc) {
    const promessas = [];
    for (const id of ids) {
      if (!naFila.has(id)) {
        let ok; const p = new Promise(r => { ok = r; });
        naFila.set(id, { p, ok, opc: opc || {} });
        fila.push(id);
      }
      promessas.push(naFila.get(id).p);
    }
    bombear();
    return Promise.all(promessas);
  }
  function bombear() {
    while (rodando < 2 && fila.length) {
      const id = fila.shift(), item = naFila.get(id);
      rodando++;
      processar(id, item.opc).catch(e => { console.error('[SPY] processar ' + id + ':', e.message); return id; })
        .then(r => { rodando--; naFila.delete(id); item.ok(r || id); bombear(); });
    }
  }
  // vídeos já guardados que ainda não têm transcrição (com a chave da AssemblyAI, tenta de novo os que esperavam ou deram erro)
  function paraTranscrever(bibId) {
    const comChave = !!(o.transcritor && o.transcritor());
    return q(`SELECT DISTINCT c.id FROM spy_criativo c JOIN spy_anuncio a ON a.criativo_id=c.id JOIN spy_anuncio_bib ab ON ab.ad_archive_id=a.ad_archive_id
      WHERE ab.biblioteca_id=? AND c.mesclado_em IS NULL AND c.midia_status='ok' AND c.tipo='video' AND (c.transcricao_status IS NULL OR (? AND c.transcricao_status IN ('aguardando','erro')))`)
      .all(bibId, comChave ? 1 : 0).map(r => r.id);
  }
  // o que tem link e cumpre a regra (baixar) + o que falta transcrever; tudo=true é o botão (tenta de novo quem falhou 3 vezes)
  function pendentesDaBiblioteca(bibId, tudo) { return selecaoDeVideos(bibId, !!tudo).baixar.concat(paraTranscrever(bibId)); }

  // ── Folha de quadros (19/11): 8 quadros do vídeo numa imagem só (4×2), pro Claude ver o formato (rosto, tela dividida,
  // caixinha de pergunta, inserts de IA…), que a copy não diz. Feita uma vez por vídeo e guardada junto do vídeo. ──
  const QUADROS_EM = [0, 0.12, 0.25, 0.38, 0.5, 0.62, 0.75, 0.9];
  function temposDosQuadros(d) {
    d = d || 0;
    return QUADROS_EM.map((f, i) => i === 0 ? Math.min(0.5, d * 0.04) : f * d).map(t => Math.round(Math.min(t, Math.max(0, d - 0.08)) * 10) / 10);
  }
  async function folhaDeQuadros(cid0) {
    const cid = resolver(cid0);
    const c = q('SELECT * FROM spy_criativo WHERE id=?').get(cid);
    if (!c) throw erroHttp('Criativo não encontrado: ' + cid0, 404);
    if (c.midia_status !== 'ok' || !c.arquivo || !midia) return null;
    if (c.tipo !== 'video') {
      // imagem: a própria imagem, no máximo 1200 px
      const chaveI = 'q/' + (c.impressao_digital || sha256(c.arquivo)) + '-img.jpg';
      let img = await midia.buffer(chaveI);
      if (!img) {
        const orig = await midia.buffer(c.arquivo);
        if (!orig) throw new Error('a imagem guardada não foi encontrada');
        const tmpI = path.join(tmpDir, cid + '-qi.' + c.arquivo.split('.').pop()), tmpO = path.join(tmpDir, cid + '-qo.jpg');
        try {
          fs.writeFileSync(tmpI, orig);
          await ff(['-y', '-i', tmpI, '-frames:v', '1', '-vf', 'scale=w=1200:h=1200:force_original_aspect_ratio=decrease', '-q:v', '4', tmpO], { ms: 30000 });
          img = fs.existsSync(tmpO) ? fs.readFileSync(tmpO) : null;
          if (!img || !img.length) throw new Error('não consegui ler a imagem');
          await midia.guardar(chaveI, img);
        } finally { for (const f of [tmpI, tmpO]) { try { fs.unlinkSync(f); } catch (e) {} } }
      }
      return { imagem: img, tempos: [] };
    }
    const tempos = temposDosQuadros(c.duracao_s);
    const chave = 'q/' + (c.impressao_digital || sha256(c.arquivo)) + '-8.jpg';
    const guardada = await midia.buffer(chave);
    if (guardada) return { imagem: guardada, tempos };
    if (!FFMPEG) throw new Error('ffmpeg não está instalado neste servidor');
    const buf = await midia.buffer(c.arquivo);
    if (!buf) throw new Error('o vídeo guardado não foi encontrado');
    const tmpV = path.join(tmpDir, cid + '-q.mp4'), tmpF = tempos.map((t, i) => path.join(tmpDir, cid + '-q' + i + '.jpg')), tmpG = path.join(tmpDir, cid + '-qg.jpg');
    try {
      fs.writeFileSync(tmpV, buf);
      // cada quadro cabe numa caixa de 400×400 (vertical fica 225×400), todos do mesmo tamanho
      for (let i = 0; i < tempos.length; i++) {
        await ff(['-y', '-ss', tempos[i].toFixed(2), '-i', tmpV, '-frames:v', '1', '-vf', 'scale=w=400:h=400:force_original_aspect_ratio=decrease,scale=trunc(iw/2)*2:trunc(ih/2)*2', '-q:v', '3', tmpF[i]], { ms: 30000 });
        if (!fs.existsSync(tmpF[i]) || !fs.statSync(tmpF[i]).size) throw new Error('não consegui tirar o quadro de ' + tempos[i] + 's');
      }
      const ent = []; tmpF.forEach(f => ent.push('-i', f));
      await ff(['-y'].concat(ent, ['-filter_complex', tmpF.map((f, i) => '[' + i + ']').join('') + 'xstack=inputs=8:layout=0_0|w0_0|w0+w1_0|w0+w1+w2_0|0_h0|w0_h0|w0+w1_h0|w0+w1+w2_h0',
        '-frames:v', '1', '-q:v', '4', tmpG]), { ms: 30000 });
      const img = fs.existsSync(tmpG) ? fs.readFileSync(tmpG) : null;
      if (!img || !img.length) throw new Error('não consegui montar a folha de quadros');
      await midia.guardar(chave, img);
      return { imagem: img, tempos };
    } finally { for (const f of [tmpV, tmpG].concat(tmpF)) { try { fs.unlinkSync(f); } catch (e) {} } }
  }

  // ── Etiquetas (por empresa; spy_criativo hoje, meu_modulo depois) ──
  const FECHADOS = { angulo: SpyLink.ANGULOS, formato: SpyLink.FORMATOS };
  function validarEtiqueta(e) {
    const campo = String(e.campo || '').trim(), parte = String(e.parte || 'todo').trim(), valor = e.valor == null ? '' : String(e.valor).trim().slice(0, 300);
    if (!SpyLink.CAMPOS.includes(campo)) return 'campo desconhecido: ' + campo + ' (use ' + SpyLink.CAMPOS.join(', ') + ')';
    if (!SpyLink.PARTES.includes(parte)) return 'parte desconhecida: ' + parte + ' (use ' + SpyLink.PARTES.join(', ') + ')';
    if (valor && FECHADOS[campo] && !FECHADOS[campo].includes(valor)) return campo + ' "' + valor + '" não é um dos valores fechados: ' + FECHADOS[campo].join(', ');
    return { campo, parte, valor, confianca: e.confianca == null ? null : Math.max(0, Math.min(1, Number(e.confianca) || 0)) };
  }
  // origem 'claude' nunca passa por cima da correção de uma pessoa (origem 'thiago', com o nome em "por")
  function gravarEtiqueta(alvoTipo, alvoId, e, origem, por) {
    const ja = q('SELECT * FROM spy_etiqueta WHERE empresa=? AND alvo_tipo=? AND alvo_id=? AND campo=? AND parte=?').get(EMP, alvoTipo, alvoId, e.campo, e.parte);
    if (origem === 'claude' && ja && ja.origem === 'thiago') return 'protegida';
    if (origem === 'claude' && !e.valor) return 'vazia';
    if (ja) q('UPDATE spy_etiqueta SET valor=?, origem=?, confianca=?, por=?, atualizado_em=? WHERE id=?').run(e.valor, origem, origem === 'thiago' ? null : e.confianca, por || '', agora(), ja.id);
    else q('INSERT INTO spy_etiqueta (id, empresa, alvo_tipo, alvo_id, campo, valor, parte, origem, confianca, por, atualizado_em) VALUES (?,?,?,?,?,?,?,?,?,?,?)')
      .run(novoId('et_'), EMP, alvoTipo, alvoId, e.campo, e.valor, e.parte, origem, origem === 'thiago' ? null : e.confianca, por || '', agora());
    return 'gravada';
  }
  function etiquetasDe(cid) {
    const r = {};
    for (const e of q("SELECT campo, valor, parte, origem, confianca, por, atualizado_em FROM spy_etiqueta WHERE empresa=? AND alvo_tipo='spy_criativo' AND alvo_id=?").all(EMP, cid)) {
      (r[e.campo] || (r[e.campo] = [])).push(e);
    }
    return r;
  }
  function familiaPorNome(nome, corpo) {
    const n = String(nome || '').trim().slice(0, 120);
    if (!n) return null;
    const ja = q('SELECT * FROM spy_familia').all().find(f => nrm(f.nome) === nrm(n));
    if (ja) { if (corpo && !ja.corpo_base) q('UPDATE spy_familia SET corpo_base=? WHERE id=?').run(String(corpo).slice(0, 20000), ja.id); return ja.id; }
    const id = novoId('fa_');
    q('INSERT INTO spy_familia (id, nome, corpo_base, criado_em) VALUES (?,?,?,?)').run(id, n, corpo ? String(corpo).slice(0, 20000) : null, agora());
    return id;
  }
  function validarPartes(p) {
    if (!Array.isArray(p)) return null;
    const l = p.map(x => ({ parte: String(x && x.parte || ''), inicio_s: Number(x && x.inicio_s), fim_s: Number(x && x.fim_s) }))
      .filter(x => ['gancho', 'corpo', 'cta'].includes(x.parte) && isFinite(x.inicio_s) && isFinite(x.fim_s) && x.fim_s > x.inicio_s && x.inicio_s >= 0);
    return l.length ? l.sort((a, b) => a.inicio_s - b.inicio_s) : null;
  }
  function salvarDoClaude(a) {
    const cid = resolver(String(a.criativo_id || ''));
    const c = q('SELECT * FROM spy_criativo WHERE id=?').get(cid);
    if (!c) throw new Error('Criativo não encontrado: ' + a.criativo_id);
    const out = { criativo_id: cid, gravadas: [], protegidas: [], erros: [] };
    if (cid !== a.criativo_id) out.aviso = a.criativo_id + ' foi juntado a ' + cid + ' (é o mesmo vídeo).';
    tx(() => {
      for (const e of (Array.isArray(a.etiquetas) ? a.etiquetas : [])) {
        const v = validarEtiqueta(e || {});
        if (typeof v === 'string') { out.erros.push(v); continue; }
        const r = gravarEtiqueta('spy_criativo', cid, v, 'claude', 'Claude');
        if (r === 'protegida') out.protegidas.push(v.campo + (v.parte !== 'todo' ? ' (' + v.parte + ')' : ''));
        else if (r === 'gravada') out.gravadas.push(v.campo + (v.parte !== 'todo' ? ' (' + v.parte + ')' : ''));
      }
      if (a.partes !== undefined) {
        const p = validarPartes(a.partes);
        if (!p) out.erros.push('partes: mande uma lista de {parte: gancho|corpo|cta, inicio_s, fim_s}');
        else if (c.partes_origem === 'thiago') out.protegidas.push('partes');
        else { q("UPDATE spy_criativo SET partes=?, partes_origem='claude' WHERE id=?").run(JSON.stringify(p), cid); out.gravadas.push('partes'); }
      }
      if (a.familia) {
        const nome = typeof a.familia === 'string' ? a.familia : a.familia.nome;
        const fid = familiaPorNome(nome, typeof a.familia === 'object' ? a.familia.corpo_base : '');
        if (fid) { q('UPDATE spy_criativo SET familia_id=? WHERE id=?').run(fid, cid); out.gravadas.push('familia'); }
      }
      if (a.nao_modelar !== undefined) {
        if (c.nao_modelar_origem === 'thiago') out.protegidas.push('nao_modelar');
        else { q("UPDATE spy_criativo SET nao_modelar=?, nao_modelar_motivo=?, nao_modelar_origem='claude', nao_modelar_por='Claude' WHERE id=?").run(a.nao_modelar ? 1 : 0, a.nao_modelar ? String(a.motivo || '').slice(0, 300) : null, cid); out.gravadas.push('nao_modelar'); }
      }
      q('UPDATE spy_criativo SET atualizado_em=? WHERE id=?').run(agora(), cid);
    });
    return out;
  }
  // a pessoa corrige na tela: só os campos que ela mudou ficam protegidos da rotina, com o nome dela
  function salvarDaTela(cid0, d, por) {
    const cid = resolver(cid0);
    if (!q('SELECT 1 FROM spy_criativo WHERE id=?').get(cid)) throw erroHttp('Criativo não encontrado.', 404);
    const erros = [];
    tx(() => {
      for (const [campo, valor] of Object.entries(d.campos || {})) {
        const v = validarEtiqueta({ campo, valor, parte: 'todo' });
        if (typeof v === 'string') { erros.push(v); continue; }
        gravarEtiqueta('spy_criativo', cid, v, 'thiago', por);
      }
      if (erros.length) throw erroHttp(erros.join(' · '));
      if (d.nao_modelar !== undefined) q("UPDATE spy_criativo SET nao_modelar=?, nao_modelar_motivo=?, nao_modelar_origem='thiago', nao_modelar_por=? WHERE id=?").run(d.nao_modelar ? 1 : 0, String(d.nao_modelar_motivo || '').slice(0, 300) || null, String(por || ''), cid);
    });
    return cid;
  }

  // ── Funis vigiados: o Claude abre a página no Chrome e manda os campos; aqui guarda a versão do dia e a diferença ──
  function registrarFunil(d, por) {
    d = d || {};
    const dominio = SpyLink.limparDominio(d.dominio || hostDe(d.url) || '');
    if (!SpyLink.ehDominio(dominio)) throw erroHttp('Mande o domínio do funil (ex.: concursa-paginas.vercel.app).');
    const dia = d.dia && /^\d{4}-\d{2}-\d{2}$/.test(String(d.dia)) ? String(d.dia) : diaBR(agora());
    const campos = {};
    for (const k of CAMPOS_FUNIL) if (d.campos && d.campos[k] != null && String(d.campos[k]).trim()) campos[k] = String(d.campos[k]).trim().slice(0, 1000);
    const bib = d.biblioteca_id ? bibRow(d.biblioteca_id) : null;
    const t = agora();
    return tx(() => {
      let f = q('SELECT * FROM spy_funil WHERE empresa=? AND dominio=?').get(EMP, dominio);
      if (!f) {
        const id = novoId('fu_');
        q('INSERT INTO spy_funil (id, empresa, biblioteca_id, dominio, url_atual, tipo, criado_em, atualizado_em) VALUES (?,?,?,?,?,?,?,?)')
          .run(id, EMP, bib ? bib.id : null, dominio, String(d.url || '').slice(0, 2000), String(d.tipo || '').slice(0, 40), t, t);
        f = q('SELECT * FROM spy_funil WHERE id=?').get(id);
      } else {
        q('UPDATE spy_funil SET biblioteca_id=COALESCE(?, biblioteca_id), url_atual=COALESCE(NULLIF(?,\'\'), url_atual), tipo=COALESCE(NULLIF(?,\'\'), tipo), atualizado_em=? WHERE id=?')
          .run(bib ? bib.id : null, String(d.url || '').slice(0, 2000), String(d.tipo || '').slice(0, 40), t, f.id);
      }
      const ant = q('SELECT * FROM spy_funil_versao WHERE funil_id=? AND dia<? ORDER BY dia DESC LIMIT 1').get(f.id, dia);
      const antC = ant ? (json(ant.campos) || {}) : null;
      const diff = [];
      if (antC) {
        const foraAntes = !!ant.fora_do_ar, foraAgora = !!d.fora_do_ar;
        if (foraAntes !== foraAgora) diff.push({ campo: 'fora_do_ar', antes: foraAntes ? 'fora do ar' : 'no ar', depois: foraAgora ? 'fora do ar' : 'no ar' });
        if (ant.url && d.url && ant.url !== String(d.url)) diff.push({ campo: 'url', antes: ant.url, depois: String(d.url) });
        for (const k of CAMPOS_FUNIL) if ((antC[k] || '') !== (campos[k] || '') && (campos[k] || antC[k])) diff.push({ campo: k, antes: antC[k] || '', depois: campos[k] || '' });
      }
      q(`INSERT INTO spy_funil_versao (id, funil_id, dia, capturado_em, url, campos, texto, leitura, fora_do_ar, diff, por) VALUES (?,?,?,?,?,?,?,?,?,?,?)
        ON CONFLICT(funil_id, dia) DO UPDATE SET capturado_em=excluded.capturado_em, url=excluded.url, campos=excluded.campos, texto=COALESCE(NULLIF(excluded.texto,''), texto),
        leitura=COALESCE(NULLIF(excluded.leitura,''), leitura), fora_do_ar=excluded.fora_do_ar, diff=excluded.diff, por=excluded.por`)
        .run(novoId('fv_'), f.id, dia, t, String(d.url || '').slice(0, 2000), JSON.stringify(campos), String(d.texto || '').slice(0, 200000), String(d.leitura || '').slice(0, 2000),
          d.fora_do_ar ? 1 : 0, JSON.stringify(diff), String(por || ''));
      return { funil_id: f.id, dominio, dia, primeira_versao: !ant, versao_anterior: ant ? ant.dia : null, mudou: diff.length > 0, diff };
    });
  }
  function funis() {
    return q('SELECT * FROM spy_funil WHERE empresa=? ORDER BY atualizado_em DESC').all(EMP).map(f => {
      const vs = q('SELECT dia, capturado_em, url, campos, leitura, fora_do_ar, diff, texto FROM spy_funil_versao WHERE funil_id=? ORDER BY dia').all(f.id)
        .map(v => ({ dia: v.dia, em: v.capturado_em, url: v.url, campos: json(v.campos) || {}, leitura: v.leitura || '', fora_do_ar: !!v.fora_do_ar, diff: json(v.diff) || [], tem_texto: !!v.texto }));
      const b = f.biblioteca_id ? bibRow(f.biblioteca_id) : null;
      return { id: f.id, dominio: f.dominio, url: f.url_atual, tipo: f.tipo || '', biblioteca: b ? { id: b.id, nome: b.nome } : null, versoes: vs };
    });
  }

  // ── Rodadas (log da rotina diária) ──
  function registrarRodada(d, por) {
    d = d || {};
    const id = novoId('ro_'), t = agora();
    const alertas = (Array.isArray(d.alertas) ? d.alertas : []).slice(0, 30).map(a => typeof a === 'string' ? { titulo: a } : { titulo: String(a.titulo || '').slice(0, 200), texto: String(a.texto || '').slice(0, 1000), tipo: String(a.tipo || '').slice(0, 40) }).filter(a => a.titulo);
    const erros = (Array.isArray(d.erros) ? d.erros : []).slice(0, 50).map(x => String(x).slice(0, 500));
    q('INSERT INTO spy_rodada (id, empresa, iniciada_em, terminada_em, numeros, resumo_texto, alertas, erros, criado_em, por) VALUES (?,?,?,?,?,?,?,?,?,?)')
      .run(id, EMP, lerData(d.iniciada_em) ? lerData(d.iniciada_em) * 1000 : t, lerData(d.terminada_em) ? lerData(d.terminada_em) * 1000 : t,
        JSON.stringify(d.numeros || {}), String(d.resumo_texto || '').slice(0, 5000), JSON.stringify(alertas), JSON.stringify(erros), t, String(por || ''));
    return { id, alertas, erros };
  }
  function rodadas(n) {
    return q('SELECT * FROM spy_rodada WHERE empresa=? ORDER BY criado_em DESC LIMIT ?').all(EMP, n || 30)
      .map(r => ({ id: r.id, iniciada_em: r.iniciada_em, terminada_em: r.terminada_em, numeros: json(r.numeros) || {}, resumo: r.resumo_texto || '', alertas: json(r.alertas) || [], erros: json(r.erros) || [], por: r.por || '' }));
  }

  // ── Leitura pra tela e pro MCP ──
  const diasDe = (c, agoraMs) => {
    const ini = c.inicio_mais_antigo ? c.inicio_mais_antigo * 1000 : c.primeiro_visto_em;
    if (!ini) return null;
    const fim = c.anuncios_ativos ? agoraMs : (c.fim_mais_recente ? c.fim_mais_recente * 1000 : c.ultimo_visto_em || agoraMs);
    return Math.max(0, Math.floor((fim - ini) / DIA));
  };
  function cartao(c, agoraMs, adsNaBib) {
    const ult = q('SELECT copy, page_name, link_destino, dominio, titulo FROM spy_anuncio WHERE criativo_id=? ORDER BY ativo DESC, visto_ultima_vez_em DESC LIMIT 1').get(c.id) || {};
    const fam = c.familia_id ? q('SELECT id, nome FROM spy_familia WHERE id=?').get(c.familia_id) : null;
    const paginas = q('SELECT DISTINCT page_name FROM spy_anuncio WHERE criativo_id=? AND ativo=1').all(c.id).map(r => r.page_name).filter(Boolean);
    const tr = q('SELECT segmentos FROM spy_transcricao WHERE criativo_id=? ORDER BY criado_em DESC LIMIT 1').get(c.id);
    const seg = tr ? (json(tr.segmentos) || [])[0] : null;
    return { id: c.id, tipo: c.tipo, status: statusDe(c, agoraMs), anuncios_ativos: adsNaBib != null ? adsNaBib : c.anuncios_ativos, anuncios_ativos_total: c.anuncios_ativos,
      anuncios_antes: c.anuncios_antes, anuncios_total: c.anuncios_total, dias_no_ar: diasDe(c, agoraMs),
      inicio: c.inicio_mais_antigo ? new Date(c.inicio_mais_antigo * 1000).toISOString().slice(0, 10) : null,
      copy: ult.copy || '', titulo: ult.titulo || '', fala: seg ? seg.texto : '', pagina: ult.page_name || '', paginas, destino: ult.link_destino || '', dominio: ult.dominio || '',
      familia: fam ? { id: fam.id, nome: fam.nome } : null, thumb: c.thumb || '', arquivo: c.arquivo || '', duracao_s: c.duracao_s,
      midia_status: c.midia_status, midia_erro: c.midia_erro, transcricao_status: c.transcricao_status, transcricao_erro: c.transcricao_erro,
      // regra dos vídeos: 'dias' | 'copias' | 'pedido' (Baixar este) | '' (abaixo da regra: fica sem o vídeo)
      regra_video: c.midia_status === 'ok' || c.tipo === 'texto' ? null : regraVideo(c, agoraMs),
      nao_modelar: !!c.nao_modelar, nao_modelar_motivo: c.nao_modelar_motivo || '', nao_modelar_origem: c.nao_modelar_origem || '', nao_modelar_por: c.nao_modelar_por || '',
      etiquetas: etiquetasDe(c.id) };
  }
  function detalheBiblioteca(bibId) {
    const b = bibRow(bibId);
    if (!b) return null;
    const agoraMs = agora();
    const porCr = {};
    for (const r of q(`SELECT a.criativo_id cid, SUM(CASE WHEN ab.ativo=1 THEN a.quantidade ELSE 0 END) n FROM spy_anuncio_bib ab JOIN spy_anuncio a ON a.ad_archive_id=ab.ad_archive_id
      WHERE ab.biblioteca_id=? GROUP BY a.criativo_id`).all(bibId)) { const c = resolver(r.cid); porCr[c] = (porCr[c] || 0) + (r.n || 0); }
    const criativos = Object.keys(porCr).map(id => q('SELECT * FROM spy_criativo WHERE id=?').get(id)).filter(Boolean).map(c => cartao(c, agoraMs, porCr[c.id]));
    const ativos = criativos.filter(c => c.anuncios_ativos > 0);
    const dom = {};
    for (const r of q(`SELECT a.dominio d, SUM(a.quantidade) n FROM spy_anuncio_bib ab JOIN spy_anuncio a ON a.ad_archive_id=ab.ad_archive_id
      WHERE ab.biblioteca_id=? AND ab.ativo=1 AND a.dominio<>'' GROUP BY a.dominio ORDER BY n DESC`).all(bibId)) dom[r.d] = r.n;
    // o endereço mais usado de cada domínio: o link que leva direto pra VSL (11/12/2026)
    const destinos = {};
    for (const r of q(`SELECT a.dominio d, a.link_destino u, SUM(a.quantidade) n FROM spy_anuncio_bib ab JOIN spy_anuncio a ON a.ad_archive_id=ab.ad_archive_id
      WHERE ab.biblioteca_id=? AND ab.ativo=1 AND a.dominio<>'' AND a.link_destino<>'' GROUP BY a.dominio, a.link_destino ORDER BY n DESC`).all(bibId)) if (!destinos[r.d]) destinos[r.d] = r.u;
    const paginas = q(`SELECT a.page_name nome, SUM(a.quantidade) n FROM spy_anuncio_bib ab JOIN spy_anuncio a ON a.ad_archive_id=ab.ad_archive_id
      WHERE ab.biblioteca_id=? AND ab.ativo=1 GROUP BY a.page_name ORDER BY n DESC`).all(bibId);
    const fam = new Set(ativos.map(c => c.familia && c.familia.id).filter(Boolean));
    const domTop = Object.keys(dom)[0];
    const funil = domTop ? q('SELECT id FROM spy_funil WHERE empresa=? AND dominio=?').get(EMP, domTop) : null;
    const proc = { total: criativos.filter(c => c.tipo !== 'texto').length, guardados: criativos.filter(c => c.midia_status === 'ok').length,
      transcritos: criativos.filter(c => c.transcricao_status === 'ok').length,
      aguardando_transcricao: criativos.filter(c => c.transcricao_status === 'aguardando').length,
      pendentes: criativos.filter(c => (c.midia_status === 'baixando' || (c.midia_status === 'pendente' && c.regra_video)) || c.transcricao_status === 'rodando' || (c.midia_status === 'ok' && c.tipo === 'video' && !c.transcricao_status)).length,
      erros: criativos.filter(c => c.midia_status === 'erro').length, aguardando_armazenamento: criativos.filter(c => c.midia_status === 'aguardando').length,
      aguardando_link: criativos.filter(c => c.midia_status === 'sem_link' && c.anuncios_ativos > 0 && c.regra_video).length,
      abaixo_da_regra: criativos.filter(c => c.anuncios_ativos > 0 && c.regra_video === '' && ['sem_link', 'pendente', 'aguardando', 'erro'].includes(c.midia_status)).length };
    // aba Anúncios: todos os anúncios da biblioteca, com o criativo de cada um
    const anuncios = q(`SELECT a.ad_archive_id id, a.page_name pagina, substr(a.copy,1,160) copy, a.inicio_veiculacao ini, a.fim_veiculacao fim, ab.ativo, a.quantidade, a.criativo_id cid
      FROM spy_anuncio_bib ab JOIN spy_anuncio a ON a.ad_archive_id=ab.ad_archive_id WHERE ab.biblioteca_id=? ORDER BY ab.ativo DESC, a.inicio_veiculacao DESC, a.ad_archive_id LIMIT 3000`).all(bibId)
      .map(x => ({ id: x.id, pagina: x.pagina, copy: x.copy, inicio: x.ini ? new Date(x.ini * 1000).toISOString().slice(0, 10) : null, fim: x.fim ? new Date(x.fim * 1000).toISOString().slice(0, 10) : null,
        ativo: !!x.ativo, quantidade: x.quantidade, criativo_id: resolver(x.cid) }));
    return { biblioteca: bibPub(b), kpis: { ads_ativos: b.ads_ativos || 0, criativos: ativos.length, familias: fam.size,
      mais_antigo_dias: ativos.length ? Math.max.apply(null, ativos.map(c => c.dias_no_ar || 0)) : null },
      serie: serieDe(bibId, 31), dominios: dom, destinos, paginas, funil_id: funil ? funil.id : null, processamento: proc, criativos, anuncios, raiox: raioxDe(criativos, diaBR(agoraMs)),
      busca: Object.assign(estadoBusca(), { desta: busca.bib === bibId }), regra_video: (rg => ({ video_min_dias: rg.video_min_dias, video_min_copias: rg.video_min_copias, video_teto: tetoDaBib(rg, b), texto: regraTexto(bibId) }))(regras()) };
  }
  function detalheCriativo(cid0) {
    const agoraMs = agora(), cid = resolver(cid0);
    const c = q('SELECT * FROM spy_criativo WHERE id=?').get(cid);
    if (!c) return null;
    const anuncios = q(`SELECT ad_archive_id, page_id, page_name, copy, titulo, cta_tipo, cta_texto, link_destino, dominio, inicio_veiculacao, fim_veiculacao, ativo, quantidade,
      visto_primeira_vez_em, visto_ultima_vez_em, plataformas FROM spy_anuncio WHERE criativo_id=? ORDER BY ativo DESC, inicio_veiculacao`).all(cid)
      .map(a => Object.assign(a, { plataformas: json(a.plataformas) || [] }));
    const tr = q('SELECT provedor, idioma, texto, segmentos, criado_em FROM spy_transcricao WHERE criativo_id=? ORDER BY criado_em DESC LIMIT 1').get(cid);
    const bibs = q(`SELECT DISTINCT b.id, b.nome FROM spy_anuncio_bib ab JOIN spy_anuncio a ON a.ad_archive_id=ab.ad_archive_id JOIN spy_biblioteca b ON b.id=ab.biblioteca_id
      WHERE a.criativo_id=? AND b.empresa=?`).all(cid, EMP);
    const irmaos = c.familia_id ? q('SELECT * FROM spy_criativo WHERE familia_id=? AND id<>? AND mesclado_em IS NULL').all(c.familia_id, cid).map(x => cartao(x, agoraMs)) : [];
    return Object.assign(cartao(c, agoraMs), { pedido: cid0, juntado: cid !== cid0, regra_texto: regraTexto(), largura: c.largura, altura: c.altura, tamanho: c.tamanho,
      partes: json(c.partes) || [], partes_origem: c.partes_origem || '',
      transcricao: tr ? { provedor: tr.provedor, idioma: tr.idioma, texto: tr.texto, segmentos: json(tr.segmentos) || [], em: tr.criado_em } : null,
      anuncios, bibliotecas: bibs, irmaos });
  }
  // Busca na fala: por palavra (ainda não por sentido) nas transcrições e na copy
  function buscar(f) {
    const termos = [...new Set(String(f.texto || '').toLowerCase().split(/\s+/).map(x => x.replace(/[^\p{L}\p{N}]/gu, '')).filter(x => x.length >= 3))].slice(0, 8);
    if (!termos.length) return { termos, resultados: [] };
    const agoraMs = agora(), out = [];
    const bate = t => { const s = nrm(t); return termos.some(x => s.includes(nrm(x))); };
    const meus = new Set(q('SELECT DISTINCT a.criativo_id cid FROM spy_anuncio a JOIN spy_anuncio_bib ab ON ab.ad_archive_id=a.ad_archive_id JOIN spy_biblioteca b ON b.id=ab.biblioteca_id WHERE b.empresa=?').all(EMP).map(r => resolver(r.cid)));
    for (const t of q('SELECT criativo_id, segmentos FROM spy_transcricao').all()) {
      const cid = resolver(t.criativo_id);
      if (!meus.has(cid)) continue;
      const c = q('SELECT * FROM spy_criativo WHERE id=?').get(cid);
      if (!c || (!f.incluir_parados && !c.anuncios_ativos)) continue;
      const partes = json(c.partes) || [];
      for (const s of (json(t.segmentos) || [])) {
        if (!bate(s.texto)) continue;
        const meio = (s.inicio_s + s.fim_s) / 2, p = partes.find(x => meio >= x.inicio_s && meio < x.fim_s);
        const parte = p ? p.parte : '';
        if (f.parte && f.parte !== 'todas' && parte !== f.parte) continue;
        out.push({ onde: 'fala', parte, inicio_s: s.inicio_s, trecho: s.texto, criativo: cartao(c, agoraMs) });
      }
    }
    if (!f.parte || f.parte === 'todas') {
      const vistos = new Set(out.map(x => x.criativo.id));
      for (const cid of meus) {
        if (vistos.has(cid)) continue;
        const c = q('SELECT * FROM spy_criativo WHERE id=? AND mesclado_em IS NULL').get(cid);
        if (!c || (!f.incluir_parados && !c.anuncios_ativos)) continue;
        const a = q('SELECT copy FROM spy_anuncio WHERE criativo_id=? AND copy<>\'\' ORDER BY ativo DESC LIMIT 1').get(cid);
        if (a && bate(a.copy)) out.push({ onde: 'copy', parte: '', inicio_s: null, trecho: a.copy.slice(0, 400), criativo: cartao(c, agoraMs) });
      }
    }
    return { termos, resultados: out.slice(0, 200) };
  }
  // Mercado: quantos criativos e concorrentes usam cada ângulo ou formato (o lado "Eu" entra quando os anúncios da TMX forem etiquetados)
  function mercado(f) {
    const dim = f.dim === 'formato' ? 'formato' : 'angulo';
    const agoraMs = agora(), linhas = {};
    const rows = q(`SELECT e.valor v, e.alvo_id cid FROM spy_etiqueta e WHERE e.empresa=? AND e.alvo_tipo='spy_criativo' AND e.campo=? AND e.valor<>''
      AND e.parte=(SELECT CASE WHEN EXISTS(SELECT 1 FROM spy_etiqueta x WHERE x.empresa=e.empresa AND x.alvo_tipo=e.alvo_tipo AND x.alvo_id=e.alvo_id AND x.campo=e.campo AND x.parte='todo') THEN 'todo' ELSE e.parte END)`).all(EMP, dim);
    for (const r of rows) {
      const cid = resolver(r.cid), c = q('SELECT * FROM spy_criativo WHERE id=?').get(cid);
      if (!c || !c.anuncios_total) continue;
      const bibs = q(`SELECT DISTINCT b.id, b.nicho_id FROM spy_anuncio_bib ab JOIN spy_anuncio a ON a.ad_archive_id=ab.ad_archive_id JOIN spy_biblioteca b ON b.id=ab.biblioteca_id
        WHERE a.criativo_id=? AND b.empresa=?`).all(cid, EMP);
      if (f.nicho_id && !bibs.some(b => b.nicho_id === f.nicho_id)) continue;
      const l = linhas[r.v] || (linhas[r.v] = { valor: r.v, criativos: new Set(), ativos: 0, concorrentes: new Set(), mais_antigo: 0, bibsDe: {} });
      if (l.criativos.has(cid)) continue;   // o mesmo criativo etiquetado em duas partes conta uma vez
      l.criativos.add(cid); if (c.anuncios_ativos) l.ativos++;
      bibs.forEach(b => l.concorrentes.add(b.id));
      l.bibsDe[cid] = bibs.map(b => b.id);
      l.mais_antigo = Math.max(l.mais_antigo, diasDe(c, agoraMs) || 0);
    }
    const lista = (dim === 'formato' ? SpyLink.FORMATOS : SpyLink.ANGULOS).map(v => linhas[v] || { valor: v, criativos: new Set(), ativos: 0, concorrentes: new Set(), mais_antigo: 0 });
    const out = { dim, linhas: lista.map(l => ({ valor: l.valor, criativos: l.criativos.size, ativos: l.ativos, concorrentes: l.concorrentes.size, mais_antigo_dias: l.mais_antigo })),
      etiquetados: new Set(rows.map(r => resolver(r.cid))).size };
    // clicou numa linha da tela: os criativos daquele ângulo/formato, com a biblioteca (concorrente) de cada um
    if (f.valor) {
      const l = linhas[f.valor], nomes = {};
      q('SELECT id, nome FROM spy_biblioteca WHERE empresa=?').all(EMP).forEach(b => { nomes[b.id] = b.nome; });
      out.valor = f.valor;
      out.criativos = l ? [...l.criativos].map(cid => Object.assign(cartao(q('SELECT * FROM spy_criativo WHERE id=?').get(cid), agoraMs),
        { bibliotecas: (l.bibsDe[cid] || []).map(id => ({ id, nome: nomes[id] || id })) })) : [];
    }
    return out;
  }
  function kpis() {
    const meus = `SELECT DISTINCT a.criativo_id FROM spy_anuncio a JOIN spy_anuncio_bib ab ON ab.ad_archive_id=a.ad_archive_id JOIN spy_biblioteca b ON b.id=ab.biblioteca_id WHERE b.empresa=?`;
    const c = q(`SELECT COUNT(*) n, SUM(transcricao_status='ok') tr, SUM(transcricao_status='aguardando') ag, SUM(midia_status='aguardando') arm FROM spy_criativo WHERE mesclado_em IS NULL AND id IN (${meus})`).get(EMP);
    const ult = q('SELECT MAX(ultima_coleta_em) u FROM spy_biblioteca WHERE empresa=?').get(EMP);
    return { criativos: c.n || 0, transcritos: c.tr || 0, aguardando_transcricao: c.ag || 0, aguardando_armazenamento: c.arm || 0, ultima_coleta_em: ult.u || null };
  }

  return { db, q, EMP, cfgLer, cfgGravar, nichos, salvarNicho, regras, salvarRegras, bibRow, bibPub, criarBiblioteca, mudarBiblioteca, listarBibliotecas, adsConhecidos,
    copiarPara, temDados, restaurarDe, registrarColeta, enfileirar, processar, paraTranscrever, pendentesDaBiblioteca, selecaoDeVideos, baixarDaBiblioteca, pedirVideo, puxarAnuncio, confirmarPuxar, andamentoPuxar, conferirPuxados, regraTexto, salvarDoClaude, salvarDaTela, detalheBiblioteca, detalheCriativo, registrarFunil, funis,
    registrarRodada, rodadas, buscar, mercado, kpis, resolver, statusDe, folhaDeQuadros, temposDosQuadros, midiasFaltando, buscarVideos, estadoBusca, dividirPorCopy, aplicarLink, fila: () => ({ fila: fila.length, rodando }), agora };
}

// ══════════════════════════════════════════════
// "O que mais estão fazendo" (20/11/2026, pedido do Thiago): o raio-x de uma biblioteca, abaixo do gráfico dela. Formatos e
// ângulos (em % dos criativos no ar que já têm a etiqueta), o que entrou no ar a cada dia e a cada semana, as combinações
// formato + ângulo, idade, cópias, famílias e frases de leitura. Só conta, sem IA: muda sozinho a cada coleta. Recebe os
// cartões do detalheBiblioteca (anuncios_ativos é o desta biblioteca).
// ══════════════════════════════════════════════
const _etqValor = (c, campo) => { const l = (c.etiquetas || {})[campo] || []; const e = l.find(x => x.parte === 'todo') || l[0]; return e && e.valor ? String(e.valor) : ''; };
const _dm = dia => dia.slice(8, 10) + '/' + dia.slice(5, 7);
const _somaDia = (dia, n) => new Date(Date.parse(dia + 'T12:00:00Z') + n * DIA).toISOString().slice(0, 10);
const _segunda = dia => { const d = new Date(dia + 'T12:00:00Z'); return _somaDia(dia, -((d.getUTCDay() + 6) % 7)); };
const _pct = (n, t) => t ? Math.round(n / t * 100) : 0;
function _tempoTxt(s) { s = Math.round(s); const m = Math.floor(s / 60), r = s % 60; return m ? m + 'min' + (r ? String(r).padStart(2, '0') : '') : r + 's'; }
function raioxDe(criativos, hoje) {
  const todos = (criativos || []).filter(c => c && c.tipo !== 'texto'), no_ar = todos.filter(c => c.anuncios_ativos > 0);
  const dim = (campo, lista) => {
    const m = {}; let marcados = 0;
    no_ar.forEach(c => { const v = _etqValor(c, campo); if (!v) return; marcados++; const x = m[v] || (m[v] = { valor: v, criativos: 0, _d: 0 }); x.criativos++; x._d += c.dias_no_ar || 0; });
    const ordem = v => { const i = lista.indexOf(v); return i < 0 ? 99 : i; };
    const linhas = lista.filter(v => !m[v]).map(v => ({ valor: v, criativos: 0 })).concat(Object.values(m))
      .map(x => ({ valor: x.valor, criativos: x.criativos, pct: _pct(x.criativos, marcados), dias_medio: x.criativos ? Math.round(x._d / x.criativos) : null }))
      .sort((a, b) => b.criativos - a.criativos || ordem(a.valor) - ordem(b.valor));
    return { marcados, linhas };
  };
  const formato = dim('formato', SpyLink.FORMATOS), angulo = dim('angulo', SpyLink.ANGULOS);
  const cmb = {};
  no_ar.forEach(c => { const f = _etqValor(c, 'formato'), a = _etqValor(c, 'angulo'); if (!f || !a) return; const k = f + '\u0000' + a; (cmb[k] = cmb[k] || { formato: f, angulo: a, criativos: 0 }).criativos++; });
  const combos = Object.values(cmb).sort((a, b) => b.criativos - a.criativos).slice(0, 8);
  // o que entrou no ar (os que já saíram também contam: é o histórico), pelo dia de início do anúncio mais antigo do criativo
  const porDia = {};
  todos.forEach(c => { if (c.inicio && c.inicio <= hoje) porDia[c.inicio] = (porDia[c.inicio] || 0) + 1; });
  const primeiro = Object.keys(porDia).sort()[0] || hoje, ini30 = _somaDia(hoje, -29);
  const dias = [];
  for (let d = primeiro > ini30 ? primeiro : ini30; d <= hoje; d = _somaDia(d, 1)) dias.push({ dia: d, novos: porDia[d] || 0 });
  // semanas de segunda a domingo: as 6 últimas; o que entrou antes fica em "antes"
  const semIni = _somaDia(_segunda(hoje), -35), sems = {};
  let antes = 0;
  todos.forEach(c => {
    if (!c.inicio || c.inicio > hoje) return;
    if (c.inicio < semIni) { antes++; return; }
    const s = _segunda(c.inicio), x = sems[s] || (sems[s] = { de: s, ate: _somaDia(s, 6) > hoje ? hoje : _somaDia(s, 6), novos: 0, formato: {}, angulo: {}, marcados_formato: 0, marcados_angulo: 0 });
    x.novos++;
    const f = _etqValor(c, 'formato'), a = _etqValor(c, 'angulo');
    if (f) { x.formato[f] = (x.formato[f] || 0) + 1; x.marcados_formato++; }
    if (a) { x.angulo[a] = (x.angulo[a] || 0) + 1; x.marcados_angulo++; }
  });
  const semanas = Object.values(sems).sort((a, b) => a.de.localeCompare(b.de));
  const faixas = (lim, rot, val) => lim.map((l, i) => ({ faixa: rot[i], n: no_ar.filter(c => { const v = val(c); return v >= l && (i === lim.length - 1 || v < lim[i + 1]); }).length }));
  const idade = faixas([0, 3, 7, 14, 21, 30], ['0–2 dias', '3–6', '7–13', '14–20', '21–29', '30+'], c => c.dias_no_ar || 0);
  const copias = faixas([1, 2, 5, 10], ['1', '2–4', '5–9', '10+'], c => c.anuncios_ativos);
  const durs = no_ar.filter(c => c.duracao_s > 0).map(c => c.duracao_s);
  const duracao = { n: durs.length, media_s: durs.length ? Math.round(durs.reduce((a, b) => a + b, 0) / durs.length) : null };
  const fam = {};
  no_ar.forEach(c => { if (c.familia && c.familia.id) (fam[c.familia.id] = fam[c.familia.id] || { id: c.familia.id, nome: c.familia.nome, criativos: 0 }).criativos++; });
  const familias = { total: Object.keys(fam).length, top: Object.values(fam).sort((a, b) => b.criativos - a.criativos).slice(0, 6) };

  // leitura rápida: cada frase só entra quando o número sustenta ({ b: o destaque, t: o resto })
  const leitura = [];
  const f1 = formato.linhas[0];
  if (formato.marcados >= 3 && f1 && f1.criativos) {
    const c1 = combos.find(x => x.formato === f1.valor);
    let t = ': ' + f1.pct + '% dos que têm formato marcado (' + f1.criativos + ' de ' + formato.marcados + ')';
    if (c1 && c1.criativos >= 3 && c1.criativos / f1.criativos >= 0.6) t += ', quase sempre com o ângulo ' + c1.angulo + ' (' + c1.criativos + ' vezes)';
    else if (c1 && c1.criativos >= 2) t += ', mais vezes com o ângulo ' + c1.angulo + ' (' + c1.criativos + ')';
    leitura.push({ b: f1.valor + ' é o formato que mais aparece', t: t + '.' });
  }
  const a1 = angulo.linhas[0], a2 = angulo.linhas[1];
  if (angulo.marcados >= 3 && a1 && a1.criativos) leitura.push({ b: a1.valor + ' é o ângulo mais usado', t: ': ' + a1.pct + '% (' + a1.criativos + ' de ' + angulo.marcados + ')' +
    (a2 && a2.criativos && a2.pct >= 20 ? ', seguido de ' + a2.valor + ' (' + a2.pct + '%)' : '') + '.' });
  // ondas: dias com muito lançamento seguidos viram uma onda só
  const pico = Math.max(10, 0.4 * Math.max(0, ...dias.map(x => x.novos))), ondas = [];
  dias.forEach((x, i) => {
    if (x.novos < pico) return;
    const u = ondas[ondas.length - 1];
    if (u && dias[i - 1] && dias[i - 1].dia === u.ate) { u.ate = x.dia; u.n += x.novos; } else ondas.push({ de: x.dia, ate: x.dia, n: x.novos });
  });
  if (ondas.length >= 2) {
    const ult = ondas.slice(-5), min = Math.min(...ondas.map(o => o.n)), max = Math.max(...ondas.map(o => o.n));
    const nome = o => o.de === o.ate ? _dm(o.de) : (o.de.slice(5, 7) === o.ate.slice(5, 7) ? o.de.slice(8, 10) : _dm(o.de)) + '–' + _dm(o.ate);
    const gap = Math.round((Date.parse(ondas[ondas.length - 1].de) - Date.parse(ondas[0].de)) / DIA / (ondas.length - 1));
    const fim = ondas[ondas.length - 1].ate, depois = dias.filter(x => x.dia > fim).reduce((a, x) => a + x.novos, 0);
    leitura.push({ b: 'Lançam em ondas', t: ' de ' + (min === max ? min : min + ' a ' + max) + ' criativos' + (gap >= 2 ? ', a cada ' + gap + ' dias em média' : '') + ' (' + ult.map(nome).join(', ') + ').' +
      (fim < hoje ? ' Desde ' + _dm(_somaDia(fim, 1)) + ' entraram ' + (depois < min / 2 ? 'só ' : '') + depois + '.' : '') });
  } else if (dias.length >= 14) {
    const n7 = dias.slice(-7).reduce((a, x) => a + x.novos, 0), p7 = dias.slice(-14, -7).reduce((a, x) => a + x.novos, 0);
    leitura.push({ b: n7 + ' criativo' + (n7 === 1 ? ' novo' : 's novos') + ' nos últimos 7 dias', t: ' (' + p7 + ' nos 7 dias antes).' });
  }
  if (no_ar.length >= 10) {
    const um = copias[0].n, cinco = copias[2].n + copias[3].n, p1 = _pct(um, no_ar.length);
    if (p1 >= 70) leitura.push({ b: p1 + '% rodam com 1 anúncio só', t: ': testam em massa.' + (cinco ? ' ' + (cinco / no_ar.length < 0.1 ? 'Só ' : '') + cinco + (cinco === 1 ? ' criativo tem' : ' criativos têm') + ' 5 cópias ou mais: são os que estão empurrando.' : '') });
    else leitura.push({ b: (100 - p1) + '% têm mais de um anúncio no ar', t: ': repetem o mesmo vídeo em várias cópias.' + (cinco ? ' ' + cinco + (cinco === 1 ? ' tem' : ' têm') + ' 5 ou mais.' : '') });
  }
  if (duracao.n >= 5) leitura.push({ b: 'Vídeos de ' + _tempoTxt(duracao.media_s) + ' em média', t: ' (dos ' + duracao.n + ' baixados).' });
  return { no_ar: no_ar.length, formato, angulo, combos, dias, semanas, antes, idade, copias, duracao, familias, leitura };
}

// ══════════════════════════════════════════════
// Base inicial (seção 11 da especificação, com as decisões do Thiago em 18/11): começa do zero, as 110 bibliotecas do Spy
// Automático antigo NÃO entram. Navarro vai pro nicho Investimentos; ABRAhub fica "A definir".
// ══════════════════════════════════════════════
const NICHOS_BASE = [
  { id: 'nic-concurso', nome: 'Concurso', icone: '📚', pais: 'BR', ativo: true, min_anuncios: 10, palavras: ['concurso público', 'edital concurso', 'aprovação em concurso', 'IA para concurseiros', 'como estudar para concurso', 'questões da banca', 'concurseiro', 'passar em concurso público', 'concurso polícia', 'concurso PRF', 'apostila concurso', 'mapa mental concurso'] },
  { id: 'nic-fitness-gluteo', nome: 'Fitness · glúteo', icone: '🍑', pais: 'BR', ativo: true, min_anuncios: 10, palavras: ['treino de glúteo', 'bumbum', 'glúteo em casa', 'desafio glúteo'] },
  { id: 'nic-saude', nome: 'Saúde', icone: '🩺', pais: 'BR', ativo: true, min_anuncios: 10, palavras: ['emagrecer depois dos 40', 'barriga', 'dor nas articulações', 'médico revela'] },
  { id: 'nic-renda-extra', nome: 'Renda Extra', icone: '💰', pais: 'BR', ativo: false, min_anuncios: 10, palavras: ['renda extra', 'ganhar dinheiro em casa', 'afiliado tiktok shop'] },
  { id: 'nic-nutra-memoria', nome: 'Nutra US · memória', icone: '🧠', pais: 'US', ativo: true, min_anuncios: 20, palavras: ['honey trick memory loss', 'tap for recipe memory', 'brain fog trick', 'biblical honey memory trick'] },
  { id: 'nic-investimentos', nome: 'Investimentos', icone: '📈', pais: 'BR', ativo: true, min_anuncios: 10, palavras: [] }
];
const BIBS_BASE = [
  { nome: 'Evandro Guedes · Concursa IA', tipo: 'dominio', referencia: 'concursa-paginas.vercel.app', nicho: 'nic-concurso', ouro: true },
  { nome: 'Gabriel Navarro', tipo: 'pagina', referencia: '1140174149181447', nicho: 'nic-investimentos', ouro: true },
  { nome: 'Gustavo Nogueira · Aprovação Ágil', tipo: 'pagina', referencia: '315151789216919', nicho: 'nic-concurso', ouro: true },
  { nome: 'Método Gafanhoto', tipo: 'dominio', referencia: 'metodogafanhoto.com', nicho: 'nic-concurso', ouro: true },
  { nome: 'Enfermagem Resumida', tipo: 'pagina', referencia: '101093207914538', nicho: 'nic-concurso', ouro: true },
  { nome: 'Murilo Herbst', tipo: 'pagina', referencia: '2252051948396731', nicho: 'nic-fitness-gluteo', ouro: true },
  { nome: 'Truque do Bumbum · Elisa', tipo: 'dominio', referencia: 'truquedobumbum.com.br', nicho: 'nic-fitness-gluteo', ouro: true },
  { nome: 'Dr. Marcelo Roxo', tipo: 'pagina', referencia: '101330309320410', nicho: 'nic-saude', ouro: true },
  { nome: 'ABRAhub', tipo: 'pagina', referencia: '925935230607764', nicho: '', ouro: false, motivo: 'nicho a definir' }
];
function semente(N) {
  if (N.cfgLer('semente_v2')) return 0;
  NICHOS_BASE.forEach((n, i) => { if (!N.q('SELECT 1 FROM spy_nicho WHERE id=?').get(n.id)) N.salvarNicho(Object.assign({}, n, { ordem: i })); });
  let n = 0;
  for (const b of BIBS_BASE) {
    const r = N.criarBiblioteca({ tipo: b.tipo, referencia: b.referencia, pais: 'BR', nome: b.nome, nicho_id: b.nicho, ouro: b.ouro, motivo: b.motivo || '' }, 'Base inicial');
    if (!r.existente) n++;
  }
  N.cfgGravar('semente_v2', new Date().toISOString());
  return n;
}

// ══════════════════════════════════════════════
// Ferramentas do MCP. A rotina diária e o chat do Claude usam o mesmo caminho. Cada empresa tem as dela, no MCP dela.
// ══════════════════════════════════════════════
const FERRAMENTAS = [
  { name: 'spy_ler_regras',
    description: 'Spy de anúncios: o que a rotina deve olhar. Nichos ativos com país, palavras-chave e mínimo de anúncios pra virar biblioteca, as regras de alerta, o horário da rotina, a regra dos vídeos (video_min_dias, video_min_copias, video_teto e, nas ouro, video_teto_ouro: o servidor só baixa o vídeo do criativo no ar há mais tempo ou com mais cópias, por isso mande sempre a quantidade) e as bibliotecas ouro (verificadas todo dia), com o link de cada uma na Biblioteca de Anúncios. Devolve JSON.',
    inputSchema: { type: 'object', properties: {} } },
  { name: 'spy_listar_bibliotecas',
    description: 'Spy: as bibliotecas cadastradas (página, domínio ou palavra) com status, ouro, nicho, anúncios ativos, última coleta, o link pra abrir no Chrome e os ad_archive_id já conhecidos (no ar). Use antes de coletar: mande o anúncio inteiro só dos ids novos. Devolve JSON.',
    inputSchema: { type: 'object', properties: {
      nicho_id: { type: 'string' }, ouro: { type: 'boolean', description: 'true: só as ouro' },
      status: { type: 'string', enum: ['na_fila', 'coletada', 'erro', 'sugerida', 'ignorada'] } } } },
  { name: 'spy_salvar_biblioteca',
    description: 'Spy: cadastra uma biblioteca (pelo link da Biblioteca de Anúncios, ou tipo + referencia + pais) ou muda uma existente (com id): nome, nicho, ouro, status. Se a mesma já existe (tipo + referência + país), devolve a existente. Devolve JSON.',
    inputSchema: { type: 'object', properties: {
      id: { type: 'string', description: 'Para mudar uma existente' },
      link: { type: 'string', description: 'Link da Biblioteca de Anúncios (view_all_page_id= ou q=)' },
      tipo: { type: 'string', enum: ['pagina', 'dominio', 'palavra'] }, referencia: { type: 'string', description: 'Id da página, domínio ou palavra' },
      pais: { type: 'string', description: 'Padrão BR' }, nome: { type: 'string' }, nicho_id: { type: 'string', description: 'Vazio = A definir' },
      ouro: { type: 'boolean', description: 'Ouro = coletada todo dia' }, status: { type: 'string', enum: ['na_fila', 'sugerida', 'ignorada'] } } } },
  { name: 'spy_salvar_nicho',
    description: 'Spy: cria ou muda um nicho (com id, ou pelo nome): nome, país, palavras-chave (substitui a lista), mínimo de anúncios pra virar biblioteca, ativo. Devolve JSON.',
    inputSchema: { type: 'object', properties: {
      id: { type: 'string' }, nome: { type: 'string' }, pais: { type: 'string' }, ativo: { type: 'boolean' },
      min_anuncios: { type: 'number' }, palavras: { type: 'array', items: { type: 'string' } } } } },
  { name: 'spy_salvar_regras',
    description: 'Spy: muda as regras de alerta, o horário da rotina e a regra dos vídeos (o que o servidor baixa pro acervo). Devolve JSON com as regras.',
    inputSchema: { type: 'object', properties: {
      video_min_dias: { type: 'number', description: 'Baixa o vídeo do criativo no ar há esse tanto de dias ou mais (0 = todos). Padrão 7' },
      video_min_copias: { type: 'number', description: 'Ou com esse tanto de anúncios usando o mesmo criativo ou mais (0 = todos). Padrão 5' },
      video_teto: { type: 'number', description: 'No máximo esse tanto de vídeos novos por biblioteca a cada coleta (os mais antigos no ar primeiro, depois os com mais cópias). Padrão 10. Vale pras que não são ouro' },
      video_teto_ouro: { type: 'number', description: 'O mesmo limite, só pras bibliotecas ouro (com estrela). Padrão 10' },
      avisar_criativo_novo_em_ouro: { type: 'boolean' }, biblioteca_nova_min_anuncios: { type: 'number' },
      multiplicador_escala: { type: 'number', description: 'Avisa quando os anúncios de um criativo multiplicam por isso em 7 dias' },
      horario_rotina: { type: 'string', description: 'HH:MM, horário de Fortaleza' } } } },
  { name: 'spy_registrar_coleta',
    description: 'Spy: grava o que você leu na Biblioteca de Anúncios de UMA biblioteca, num dia. O servidor grava ou atualiza os anúncios, marca como fora do ar os que sumiram (só se a lista estiver completa), tira a foto do dia e devolve o resumo (novos, parados, escalando). Mande em anuncios o anúncio inteiro dos ids novos (os já conhecidos podem ir só em ativos_ids). Não precisa do link do vídeo: o servidor busca sozinho, pelo id de cada anúncio, baixa, junta os vídeos iguais num criativo só e transcreve. Idempotente: repetir no mesmo dia refaz a foto do dia. Devolve JSON.',
    inputSchema: { type: 'object', properties: {
      biblioteca_id: { type: 'string' },
      dia: { type: 'string', description: 'AAAA-MM-DD, padrão hoje (Brasília)' },
      total_ativos: { type: 'number', description: 'O total de anúncios ativos que a Biblioteca mostra' },
      completa: { type: 'boolean', description: 'true quando você rolou a lista até o fim' },
      ativos_ids: { type: 'array', items: { type: 'string' }, description: 'Todos os ad_archive_id no ar hoje, inclusive os já conhecidos' },
      anuncios: { type: 'array', description: 'Anúncios lidos', items: { type: 'object', properties: {
        ad_archive_id: { type: 'string' }, page_id: { type: 'string' }, page_name: { type: 'string' }, copy: { type: 'string' }, titulo: { type: 'string' },
        cta: { type: 'string', description: 'Texto do botão' }, link_destino: { type: 'string' }, inicio_veiculacao: { type: 'string', description: 'AAAA-MM-DD' },
        plataformas: { type: 'array', items: { type: 'string' } }, quantidade: { type: 'number', description: '"N anúncios usam esse criativo e texto"; padrão 1' },
        midia: { type: 'object', properties: { tipo: { type: 'string', enum: ['video', 'imagem', 'carrossel', 'texto'] }, url_video: { type: 'string' }, url_imagem: { type: 'string' }, url_capa: { type: 'string' } } } },
        required: ['ad_archive_id'] } } }, required: ['biblioteca_id'] } },
  { name: 'spy_listar_criativos',
    description: 'Spy: os criativos de uma biblioteca (vídeos iguais contam uma vez), com status (novo, escalando, estavel, parou), anúncios ativos, dias no ar, família, etiquetas, se já tem vídeo e transcrição. Com transcricao:true traz as falas com o tempo, pra você etiquetar e cortar. Devolve JSON.',
    inputSchema: { type: 'object', properties: {
      biblioteca_id: { type: 'string' }, status: { type: 'string', enum: ['novo', 'escalando', 'estavel', 'parou'] },
      sem_etiqueta: { type: 'boolean', description: 'true: só os que ainda não têm ângulo' },
      sem_formato: { type: 'boolean', description: 'true: só os que já têm o vídeo (ou a imagem) guardado e ainda não têm formato. Veja cada um com spy_ver_criativo' },
      transcricao: { type: 'boolean' },
      limite: { type: 'number', description: 'Padrão 50' } }, required: ['biblioteca_id'] } },
  { name: 'spy_ver_criativo',
    description: 'Spy: mostra UM criativo pra você classificar o formato: uma imagem com 8 quadros do vídeo (da esquerda pra direita, de cima pra baixo, com os segundos de cada um no texto), a fala com o tempo, a copy e as etiquetas que ele já tem. Olhe os quadros e a fala e grave o formato com spy_salvar_criativo (campo formato). Formato aceita só: ' + SpyLink.FORMATOS.join(', ') + '. Criativo sem vídeo guardado volta sem imagem (peça com spy_processar_midia).',
    inputSchema: { type: 'object', properties: { criativo_id: { type: 'string' } }, required: ['criativo_id'] } },
  { name: 'spy_processar_midia',
    description: 'Spy: AÇÃO NO SERVIDOR. Baixa, junta e transcreve os criativos pedidos, mesmo os abaixo da regra dos vídeos (a coleta já baixa sozinha os que cumprem a regra; use pra quem ficou com erro, aguardando, ou um específico que o Thiago pediu). Espera até uns 100 segundos e devolve o status e a transcrição de cada um. Devolve JSON.',
    inputSchema: { type: 'object', properties: { criativo_ids: { type: 'array', items: { type: 'string' }, description: 'Até 20' } }, required: ['criativo_ids'] } },
  { name: 'spy_sugerir_biblioteca',
    description: 'Spy: cria uma biblioteca com status "sugerida" (aparece pro Thiago aceitar ou ignorar). Use pra anunciante achado por palavra-chave que passou do mínimo do nicho e ainda não está cadastrado. Não duplica. Devolve JSON.',
    inputSchema: { type: 'object', properties: {
      nicho_id: { type: 'string' }, tipo: { type: 'string', enum: ['pagina', 'dominio', 'palavra'] }, referencia: { type: 'string' }, nome: { type: 'string' },
      motivo: { type: 'string' }, ads_ativos: { type: 'number' }, pais: { type: 'string' } }, required: ['tipo', 'referencia', 'nome'] } },
  { name: 'spy_salvar_criativo',
    description: 'Spy: grava o que você estudou de um criativo: etiquetas, os cortes de gancho, corpo e CTA, a família e o "não modelar". Nunca passa por cima do que alguém da equipe corrigiu na tela (volta em protegidas). Ângulo aceita só: ' + SpyLink.ANGULOS.join(', ') + '. Formato aceita só: ' + SpyLink.FORMATOS.join(', ') + '. Devolve JSON.',
    inputSchema: { type: 'object', properties: {
      criativo_id: { type: 'string' },
      etiquetas: { type: 'array', description: 'Lista de {campo, valor, parte?, confianca?}. campo: ' + SpyLink.CAMPOS.join(', ') + '. parte: gancho, corpo, cta ou todo (padrão todo).',
        items: { type: 'object', properties: { campo: { type: 'string' }, valor: { type: 'string' }, parte: { type: 'string' }, confianca: { type: 'number' } }, required: ['campo', 'valor'] } },
      partes: { type: 'array', description: 'Cortes: lista de {parte: gancho|corpo|cta, inicio_s, fim_s}',
        items: { type: 'object', properties: { parte: { type: 'string' }, inicio_s: { type: 'number' }, fim_s: { type: 'number' } } } },
      familia: { type: 'string', description: 'Nome da família (mesmo corpo, ganchos diferentes); cria se não existir' },
      nao_modelar: { type: 'boolean' }, motivo: { type: 'string' } }, required: ['criativo_id'] } },
  { name: 'spy_registrar_funil',
    description: 'Spy: grava a foto do dia da página de destino de um concorrente (você abre no Chrome e lê). O servidor guarda a versão e devolve o que mudou desde a anterior. campos: ' + CAMPOS_FUNIL.join(', ') + '. Idempotente por domínio + dia. Devolve JSON.',
    inputSchema: { type: 'object', properties: {
      dominio: { type: 'string' }, url: { type: 'string', description: 'Endereço final, depois dos redirecionamentos' }, biblioteca_id: { type: 'string' },
      dia: { type: 'string', description: 'AAAA-MM-DD, padrão hoje' }, tipo: { type: 'string', description: 'vsl, live, imersao, quiz, advertorial, checkout_direto, outro' },
      campos: { type: 'object', properties: Object.fromEntries(CAMPOS_FUNIL.map(k => [k, { type: 'string' }])) },
      texto: { type: 'string', description: 'O texto da página' }, leitura: { type: 'string', description: 'Sua leitura curta da mudança' },
      fora_do_ar: { type: 'boolean' } }, required: ['dominio'] } },
  { name: 'spy_registrar_rodada',
    description: 'Spy: grava o resumo da rotina do dia (números, resumo e erros) e manda os alertas pro Thiago no app. Devolve JSON.',
    inputSchema: { type: 'object', properties: {
      iniciada_em: { type: 'string' }, terminada_em: { type: 'string' },
      numeros: { type: 'object', description: 'nichos, palavras_buscadas, bibliotecas_verificadas, anuncios_novos, criativos_novos, parados, sugestoes, funis_mudaram' },
      resumo_texto: { type: 'string', description: 'O resumo do dia e as 3 coisas mais importantes pro Thiago olhar' },
      alertas: { type: 'array', items: { type: 'object', properties: { titulo: { type: 'string' }, texto: { type: 'string' }, tipo: { type: 'string' } } } },
      erros: { type: 'array', items: { type: 'string' } } } } }
];

// ══════════════════════════════════════════════
// O Spy nas empresas clientes (02/12/2026, pedido do Thiago: quem compra já entra no sistema novo)
// ══════════════════════════════════════════════
// Nos textos das ferramentas, o que cita o Thiago vira a Diretoria da empresa.
function ferramentasDaEmpresa() {
  const limpo = s => s.replace(/pro Thiago aceitar/g, 'pra Diretoria aceitar').replace(/que o Thiago pediu/g, 'que alguém da equipe pediu')
    .replace(/manda os alertas pro Thiago/g, 'manda os alertas pra Diretoria').replace(/pro Thiago olhar/g, 'pra equipe olhar').replace(/horário de Fortaleza/g, 'horário de Brasília');
  const anda = x => typeof x === 'string' ? limpo(x) : Array.isArray(x) ? x.map(anda) : x && typeof x === 'object' ? Object.fromEntries(Object.entries(x).map(([k, v]) => [k, anda(v)])) : x;
  return FERRAMENTAS.map(anda);
}
// Um navegador por vez no servidor inteiro: quem pede espera a vez (TMX e empresas na mesma fila).
function umPorVez(nav) {
  if (!nav) return null;
  let vez = Promise.resolve();
  return { disponivel: () => nav.disponivel(), aberto: () => !!(nav.aberto && nav.aberto()),
    buscar(ids, aoAchar, extra) {
      const p = vez.then(() => nav.buscar(ids, aoAchar, extra));
      vez = p.catch(() => {});
      return p;
    } };
}
// v/ e i/ = vídeo, imagem e capa, pelo hash do arquivo; q/ = folha de quadros do vídeo que tem aquele hash
const RE_CHAVE_MIDIA = /^(?:[vi]\/([a-f0-9]{64})\.(?:mp4|jpg|png|webp)|q\/[a-f0-9]{64}-(?:8|img)\.jpg)$/;
const pastaDaEmpresa = emp => path.join(require('os').tmpdir(), 'spy-emp-' + emp);
const LOTE_BUSCA = 8, VIDEOS_POR_DIA = 100;
// ── Cópia de segurança do banco do Spy (02/12/2026, pedido do Thiago) ──
// Fora do servidor, no mesmo armazenamento dos vídeos, em copia/<empresa>/: uma por dia da semana (d0 a d6), a primeira
// de cada mês (m01 a m12) e a "antes" (tirada antes de restaurar). A rota pública dos vídeos só entrega v/ e i/.
const RE_VAGA = /^(?:d[0-6]|m(?:0[1-9]|1[0-2])|antes)$/;
const COPIA_MAX = 90 * 1024 * 1024;
const chaveCopia = (emp, vaga) => 'copia/' + emp + '/' + vaga + '.sqlite.gz';
const ehGzip = b => b.length > 2 && b[0] === 0x1f && b[1] === 0x8b;
// uma por dia, depois da coleta da manhã; a primeira de todas sai logo
const horaDeCopiar = (agora, em) => !em || (diaBR(agora) !== diaBR(em) && (new Date(agora - 3 * 3600000).getUTCHours() >= 13 || agora - em > 26 * 3600000));
async function guardarCopia(midia, emp, vaga, buf) {
  if (!ehGzip(buf) || buf.length > COPIA_MAX) throw new Error('o arquivo da cópia não serve (' + Math.round(buf.length / 1048576) + ' MB)');
  const chave = chaveCopia(emp, vaga);
  await midia.guardar(chave, buf);
  const volta = await midia.buffer(chave);
  if (!volta || sha256(volta) !== sha256(buf)) throw new Error('a cópia não voltou igual do armazenamento');
}
// ── Lado da portaria: o que o motor de uma empresa pode pedir. Quem é a empresa vem do canal, nunca do pedido. ──
function criarAtendente({ midia, buscador, agora }) {
  const usoDoDia = new Map();   // empresa → { dia, n }: uma empresa não pode ocupar o navegador o dia todo
  return async function atender(empresa, cmd, p) {
    if (!/^[a-z][a-z0-9]{5,15}$/.test(String(empresa))) return { ok: false, erro: 'Empresa inválida.' };
    if (cmd === 'spy-info') return { ok: true, midia: midia ? midia.nome : 'nenhum', buscador: !!(buscador && buscador.disponivel()) };
    if (cmd === 'spy-midia-existe' || cmd === 'spy-midia-guardar' || cmd === 'spy-midia-ler') {
      if (!midia) return { ok: false, erro: 'O armazenamento dos vídeos não está ligado.' };
      const chave = String(p.chave || ''), m = RE_CHAVE_MIDIA.exec(chave);
      if (!m) return { ok: false, erro: 'Endereço de mídia inválido.' };
      if (cmd === 'spy-midia-existe') return { ok: true, existe: await midia.existe(chave) };
      const pasta = pastaDaEmpresa(empresa);
      if (cmd === 'spy-midia-ler') {
        const buf = await midia.buffer(chave);
        if (!buf) return { ok: true, arq: '' };
        fs.mkdirSync(pasta, { recursive: true });
        const arq = path.join(pasta, novoId('l') + '.bin');
        fs.writeFileSync(arq, buf);
        return { ok: true, arq };
      }
      // só lê arquivo da pasta temporária daquela empresa, e o conteúdo tem de bater com o nome
      const arq = path.resolve(String(p.arq || ''));
      if (path.dirname(arq) !== path.resolve(pasta) || !fs.existsSync(arq) || !fs.lstatSync(arq).isFile()) return { ok: false, erro: 'Arquivo inválido.' };
      const buf = fs.readFileSync(arq);
      if (m[1] && sha256(buf) !== m[1]) return { ok: false, erro: 'O arquivo não bate com o endereço.' };
      // folha de quadros não é pelo hash dela: a que já existe nunca é trocada
      if (!(await midia.existe(chave))) await midia.guardar(chave, buf);
      return { ok: true };
    }
    if (cmd === 'spy-copia-guardar' || cmd === 'spy-copia-ler' || cmd === 'spy-copia-existe') {
      if (!midia) return { ok: false, erro: 'O armazenamento não está ligado.' };
      const vaga = String(p.vaga || '');
      if (!RE_VAGA.test(vaga)) return { ok: false, erro: 'Cópia inválida.' };
      const chave = chaveCopia(empresa, vaga), pasta = pastaDaEmpresa(empresa);   // a empresa vem do canal: só alcança as dela
      if (cmd === 'spy-copia-existe') return { ok: true, existe: await midia.existe(chave) };
      if (cmd === 'spy-copia-ler') {
        const buf = await midia.buffer(chave);
        if (!buf) return { ok: true, arq: '' };
        fs.mkdirSync(pasta, { recursive: true });
        const arq = path.join(pasta, novoId('c') + '.bin');
        fs.writeFileSync(arq, buf);
        return { ok: true, arq };
      }
      const arq = path.resolve(String(p.arq || ''));
      if (path.dirname(arq) !== path.resolve(pasta) || !fs.existsSync(arq) || !fs.lstatSync(arq).isFile() || fs.statSync(arq).size > COPIA_MAX) return { ok: false, erro: 'Arquivo inválido.' };
      try { await guardarCopia(midia, empresa, vaga, fs.readFileSync(arq)); } catch (e) { return { ok: false, erro: e.message }; }
      return { ok: true };
    }
    if (cmd === 'spy-buscar') {
      if (!buscador || !buscador.disponivel()) return { ok: false, erro: 'O navegador do servidor não está instalado.' };
      const ids = (Array.isArray(p.ids) ? p.ids : []).map(x => String(x).replace(/\D/g, '')).filter(Boolean).slice(0, LOTE_BUSCA);
      if (!ids.length) return { ok: false, erro: 'Nenhum anúncio.' };
      const hoje = diaBR(agora()), u = usoDoDia.get(empresa);
      const uso = u && u.dia === hoje ? u : { dia: hoje, n: 0 };
      if (uso.n + ids.length > VIDEOS_POR_DIA) return { ok: true, limite: true, achados: [], erro: 'Limite de ' + VIDEOS_POR_DIA + ' vídeos buscados por dia. O resto entra na próxima coleta, amanhã.' };
      uso.n += ids.length; usoDoDia.set(empresa, uso);
      const achados = [];
      const r = await buscador.buscar(ids, (id, res) => { achados.push({ id, r: res }); }, { pais: /^[A-Z]{2}$/.test(String(p.pais || '')) ? p.pais : 'BR', completo: p.completo === true });
      return { ok: true, achados, bloqueado: !!r.bloqueado, erro: r.erro || '' };
    }
    return { ok: false, erro: 'Pedido desconhecido.' };
  };
}
// ── Lado do motor: o armazenamento e o navegador da plataforma, pelo canal interno. O arquivo passa pela pasta temporária. ──
function viaPortaria(pedir) {
  const emp = process.env.TMX_EMPRESA || '';
  const pasta = pastaDaEmpresa(emp);
  try { fs.rmSync(pasta, { recursive: true, force: true }); } catch (e) {}
  let info = { midia: 'nenhum', buscador: true, em: 0 };
  async function conferir() {
    if (Date.now() - info.em < 60000) return info;
    const r = await pedir('spy-info', {}, 8000);
    if (r && r.ok) info = { midia: r.midia, buscador: r.buscador, em: Date.now() };
    return info;
  }
  const exigir = r => { if (!r || !r.ok) throw new Error((r && r.erro) || 'a plataforma não respondeu'); return r; };
  const midia = {
    nome: 'plataforma',
    async existe(chave) { return !!exigir(await pedir('spy-midia-existe', { chave }, 60000)).existe; },
    async guardar(chave, origem) {
      fs.mkdirSync(pasta, { recursive: true });
      const arq = path.join(pasta, novoId('g') + '.bin');
      try {
        if (Buffer.isBuffer(origem)) fs.writeFileSync(arq, origem); else fs.copyFileSync(origem, arq);
        exigir(await pedir('spy-midia-guardar', { chave, arq }, 180000));
      } finally { try { fs.unlinkSync(arq); } catch (e) {} }
    },
    async buffer(chave) {
      const r = exigir(await pedir('spy-midia-ler', { chave }, 180000));
      if (!r.arq || path.dirname(path.resolve(r.arq)) !== path.resolve(pasta)) return null;
      try { return fs.readFileSync(r.arq); } finally { try { fs.unlinkSync(r.arq); } catch (e) {} }
    }
  };
  const copia = {
    async existe(vaga) { return !!exigir(await pedir('spy-copia-existe', { vaga }, 60000)).existe; },
    async guardar(vaga, buf) {
      fs.mkdirSync(pasta, { recursive: true });
      const arq = path.join(pasta, novoId('k') + '.bin');
      try { fs.writeFileSync(arq, buf); exigir(await pedir('spy-copia-guardar', { vaga, arq }, 300000)); } finally { try { fs.unlinkSync(arq); } catch (e) {} }
    },
    async ler(vaga) {
      const r = exigir(await pedir('spy-copia-ler', { vaga }, 180000));
      if (!r.arq || path.dirname(path.resolve(r.arq)) !== path.resolve(pasta)) return null;
      try { return fs.readFileSync(r.arq); } finally { try { fs.unlinkSync(r.arq); } catch (e) {} }
    }
  };
  // a busca vai em lotes pequenos, pra várias empresas dividirem o navegador
  const buscador = {
    disponivel: () => info.buscador,
    async buscar(ids, aoAchar, extra) {
      const res = { tentados: 0, achados: 0, erros: 0, bloqueado: false, erro: '' };
      for (let i = 0; i < ids.length; i += LOTE_BUSCA) {
        const r = await pedir('spy-buscar', { ids: ids.slice(i, i + LOTE_BUSCA), pais: (extra && extra.pais) || 'BR', completo: !!(extra && extra.completo) }, 60 * 60000);
        if (!r || !r.ok) { res.erro = (r && r.erro) || 'a plataforma não respondeu'; break; }
        for (const x of r.achados || []) {
          res.tentados++;
          if (x.r && (x.r.video || x.r.imagem)) res.achados++; else res.erros++;
          try { await aoAchar(x.id, x.r || {}); } catch (e) {}
        }
        if (r.bloqueado) res.bloqueado = true;
        if (r.erro) res.erro = r.erro;
        if (r.bloqueado || r.limite || r.erro) break;
      }
      return res;
    }
  };
  return { midia, buscador, copia, conferir, estado: () => info };
}
// O roteiro que a empresa cola numa tarefa agendada do Claude (Claude in Chrome). É a rotina que o Thiago usa, sem o que é dele.
const ROTEIRO_EMPRESA = fs.readFileSync(path.join(__dirname, 'spy-roteiro.txt'), 'utf8');

module.exports = function montarSpy(d) {
  const { app, authUsuario, SOU_TMX, DATA_DIR, hosp } = d;
  const ferramentasMcp = FERRAMENTAS;
  const agora = d.agora || (() => Date.now());
  const ehDono = d.ehDono || (() => false);
  const ASSEMBLY = so_teste('ASSEMBLYAI_BASE_TESTE') || 'https://api.assemblyai.com';
  let midia, buscador, N, portaria = null, chaveTranscricao;
  if (SOU_TMX) {
    const usaR2 = !!(hosp && hosp.ligada && hosp.ligada() && hosp.midiaGuardar) && process.env.SPY_MIDIA !== 'disco';
    // nunca no volume do Railway: sem o R2 em produção, o vídeo espera o armazenamento ser ligado
    midia = usaR2 ? midiaR2(hosp) : (fs.existsSync('/data') ? null : midiaDisco(path.join(DATA_DIR, 'spy_midia')));
    // o navegador que busca o vídeo pelo id do anúncio (SPY_BUSCADOR=desligado tira; nos testes entra um de mentira)
    const nav = d.buscador !== undefined ? d.buscador : (process.env.SPY_BUSCADOR === 'desligado' ? null : require('./spy-navegador')());
    buscador = umPorVez(nav);   // um navegador por vez no servidor inteiro: a TMX e as empresas esperam a vez
    chaveTranscricao = () => process.env.ASSEMBLYAI_API_KEY || '';
    N = criarNucleo({ dir: DATA_DIR, agora, midia, empresa: 'tmx', buscador, baixarQualquer: !!so_teste('SPY_MIDIA_LIVRE_TESTE'),
      transcritor: () => chaveTranscricao() ? transcritorAssembly(chaveTranscricao(), ASSEMBLY) : null });
    console.log('[SPY] pronto · vídeos em ' + (midia ? midia.nome : 'NENHUM (R2 desligado)') + ' · ffmpeg ' + (FFMPEG ? 'ok' : 'FALTANDO') + ' · AssemblyAI ' + (chaveTranscricao() ? 'ok' : 'sem chave'));
    try { const n = semente(N); if (n) console.log('[SPY] base inicial: ' + n + ' bibliotecas e os nichos.'); } catch (e) { console.error('[SPY] base inicial falhou:', e.message); }
    try { const n = N.dividirPorCopy(); if (n) console.log('[SPY] ' + n + ' anúncios que estavam juntos só pela copy viraram criativos próprios.'); } catch (e) { console.error('[SPY] divisão por copy falhou:', e.message); }
  } else {
    portaria = viaPortaria(d.pedirAPortaria);
    midia = portaria.midia; buscador = portaria.buscador;
    // a chave fica cifrada no banco do Spy da empresa; ninguém lê de volta
    chaveTranscricao = () => { try { const x = json(N.cfgLer('assemblyai')); return x ? d.decifrar('spy-assemblyai', x).chave : ''; } catch (e) { return ''; } };
    N = criarNucleo({ dir: DATA_DIR, agora, midia, empresa: d.empresa, buscador, baixarQualquer: !!so_teste('SPY_MIDIA_LIVRE_TESTE'),
      semChaveTexto: 'Falta a chave da AssemblyAI. A Diretoria cadastra em ⚙ Configurações › Transcrição.',
      transcritor: () => { const ch = chaveTranscricao(); return ch ? transcritorAssembly(ch, ASSEMBLY) : null; } });
  }

  // ══ Cópia de segurança: uma por dia fora do servidor (na TMX direto no armazenamento; numa empresa, pela portaria) ══
  const armazem = portaria ? portaria.copia : (midia ? {
    existe: v => midia.existe(chaveCopia('tmx', v)), guardar: (v, buf) => guardarCopia(midia, 'tmx', v, buf), ler: v => midia.buffer(chaveCopia('tmx', v)) } : null);
  const zlib = require('zlib'), { promisify } = require('util');
  let copiando = false, copiaErro = '';
  const arqTmp = () => path.join(require('os').tmpdir(), novoId('spycopia') + '.sqlite');   // nunca no volume
  // tira a cópia do banco, confere se ela abre e devolve compactada
  async function tirarCopia() {
    const arq = arqTmp();
    try { N.copiarPara(arq); const r = lerCopia(arq); if (!r.ok) throw new Error('a cópia não abriu'); return await promisify(zlib.gzip)(fs.readFileSync(arq)); }
    finally { try { fs.unlinkSync(arq); } catch (e) {} }
  }
  function lerCopia(arq) {
    const { DatabaseSync } = require('node:sqlite');
    const b = new DatabaseSync(arq, { readOnly: true });
    try {
      const n = t => b.prepare('SELECT COUNT(*) n FROM ' + t).get().n;
      const fim = b.prepare('SELECT MAX(recebida_em) m FROM spy_coleta').get().m;
      return { ok: b.prepare('PRAGMA quick_check').get().quick_check === 'ok', bibliotecas: n('spy_biblioteca'), criativos: n('spy_criativo'), anuncios: n('spy_anuncio'), ultima_coleta_em: fim || null };
    } finally { b.close(); }
  }
  async function copiarHoje() {
    const t = agora();
    if (copiando || !horaDeCopiar(t, Number(N.cfgLer('copia_em')) || 0) || !N.temDados()) return;
    copiando = true;
    try {
      if (!armazem) throw new Error('o armazenamento fora do servidor não está ligado');
      const buf = await tirarCopia(), dia = diaBR(t), mes = dia.slice(0, 7), vagaMes = 'm' + mes.slice(5), marca = N.cfgLer('copia_mes');
      await armazem.guardar('d' + new Date(dia + 'T12:00:00Z').getUTCDay(), buf);
      // banco sem marca é banco novo (ou recomeçado): não passa por cima da cópia de mês que já existe
      if (marca !== mes) { if (marca || !(await armazem.existe(vagaMes))) await armazem.guardar(vagaMes, buf); N.cfgGravar('copia_mes', mes); }
      N.cfgGravar('copia_em', t); copiaErro = '';
      console.log('[SPY] cópia de segurança guardada · ' + (buf.length / 1048576).toFixed(1) + ' MB');
    } catch (e) { copiaErro = e.message; console.error('[SPY] cópia de segurança falhou:', e.message); }
    finally { copiando = false; }
  }
  const msTeste = Number(so_teste('SPY_COPIA_MS_TESTE')) || 0;
  setTimeout(copiarHoje, msTeste || (4 * 60000 + Math.random() * (SOU_TMX ? 0 : 20 * 60000))).unref();
  setInterval(copiarHoje, msTeste || 3600000).unref();
  const estadoCopia = () => ({ em: Number(N.cfgLer('copia_em')) || null, erro: copiaErro, tem_dados: N.temDados() });

  const config = () => ({ assemblyai: !!chaveTranscricao(), ffmpeg: !!FFMPEG, midia: portaria ? portaria.estado().midia : (midia ? midia.nome : 'nenhum'), fila: N.fila(), busca: N.estadoBusca() });
  // depois de cada coleta: só o que cumpre a regra dos vídeos (até o teto) é baixado ou buscado no Facebook
  function aposColeta(bibId) {
    N.conferirPuxados(bibId);   // em segundo plano, na fila do navegador
    if (!midia) { const t = N.pendentesDaBiblioteca(bibId); if (t.length) N.enfileirar(t); return { na_fila: t.length, a_buscar: 0, abaixo_da_regra: N.selecaoDeVideos(bibId).abaixo_da_regra, esperando: 0 }; }
    return N.baixarDaBiblioteca(bibId, false);
  }
  const quem = req => (req.user && req.user.nome) || '';
  const resp = (res, fn) => { try { res.json(Object.assign({ ok: true }, fn())); } catch (e) { res.status(e.http || 400).json({ error: e.message }); } };
  // ⚙ Configurações (nichos, regras e rotina): na TMX, só a conta do Thiago (decisão dele em 18/11); numa empresa, a
  // Diretoria dela. O MCP continua podendo: quem gera o token é a mesma pessoa.
  const soDono = (req, res, next) => authUsuario(req, res, () => ehDono(req) ? next()
    : res.status(403).json({ error: SOU_TMX ? 'As configurações do Spy são só da conta do Thiago.' : 'As configurações do Spy são só da Diretoria.' }));

  // ══ Rotas da tela (toda a equipe) ══
  app.get('/api/spy/painel', authUsuario, async (req, res) => {
    if (portaria) await portaria.conferir();
    resp(res, () => ({ config: config(), dono: !!ehDono(req), nichos: N.nichos(), bibliotecas: N.listarBibliotecas(), kpis: N.kpis() }));
  });
  app.post('/api/spy/bibliotecas', authUsuario, (req, res) => resp(res, () => {
    const c = req.body || {};
    const r = N.criarBiblioteca({ link: c.link, nome: c.nome, nicho_id: c.nicho_id, ouro: c.ouro !== false }, quem(req));
    return { existente: r.existente, biblioteca: N.bibPub(r.biblioteca) };
  }));
  app.post('/api/spy/bibliotecas/:id', authUsuario, (req, res) => resp(res, () => {
    const c = req.body || {}, m = {};
    ['nome', 'nicho_id', 'ouro', 'status'].forEach(k => { if (c[k] !== undefined) m[k] = c[k]; });
    return { biblioteca: N.bibPub(N.mudarBiblioteca(req.params.id, m)) };
  }));
  app.get('/api/spy/bibliotecas/:id', authUsuario, (req, res) => {
    const det = N.detalheBiblioteca(req.params.id);
    if (!det) return res.status(404).json({ error: 'Biblioteca não encontrada.' });
    res.json(Object.assign({ ok: true, config: config() }, det));
  });
  // botão "Baixar vídeos": o mesmo da coleta (só quem cumpre a regra, até o teto), tentando de novo quem tinha falhado
  app.post('/api/spy/bibliotecas/:id/processar', authUsuario, (req, res) => {
    if (!N.bibRow(req.params.id)) return res.status(404).json({ error: 'Biblioteca não encontrada.' });
    if (!midia) return res.json({ ok: true, na_fila: 0, a_buscar: 0, motivo: 'O armazenamento dos vídeos não está ligado.' });
    res.json(Object.assign({ ok: true }, N.baixarDaBiblioteca(req.params.id, true)));
  });
  // puxar UM anúncio pelo link: dentro de uma biblioteca, ou na lista (aí vai pra biblioteca da página dele)
  const puxar = async (req, res) => {
    if (portaria) await portaria.conferir();
    const c = req.body || {};
    resp(res, () => ({ pedido: N.puxarAnuncio(req.params.id || '', { link: c.link, nome: c.nome, nicho_id: c.nicho_id, ouro: c.ouro }, quem(req)) }));
  };
  app.post('/api/spy/bibliotecas/:id/puxar', authUsuario, puxar);
  app.post('/api/spy/puxar', authUsuario, puxar);
  app.get('/api/spy/puxar/:id', authUsuario, (req, res) => {
    const p = N.andamentoPuxar(req.params.id);
    if (!p) return res.status(404).json({ error: 'O servidor reiniciou no meio. Cole o link de novo.' });
    res.json({ ok: true, pedido: p });
  });
  app.post('/api/spy/puxar/:id/confirmar', authUsuario, (req, res) => resp(res, () => ({ pedido: N.confirmarPuxar(req.params.id) })));
  app.get('/api/spy/criativos/:id', authUsuario, (req, res) => {
    const c = N.detalheCriativo(req.params.id);
    if (!c) return res.status(404).json({ error: 'Criativo não encontrado.' });
    res.json({ ok: true, criativo: c });
  });
  app.post('/api/spy/criativos/:id/etiquetas', authUsuario, (req, res) => resp(res, () => ({ criativo: N.detalheCriativo(N.salvarDaTela(req.params.id, req.body || {}, quem(req))) })));
  app.post('/api/spy/criativos/:id/processar', authUsuario, (req, res) => {
    const cid = N.resolver(req.params.id), c = N.detalheCriativo(cid);
    if (!c) return res.status(404).json({ error: 'Criativo não encontrado.' });
    // "Baixar este": passa por cima da regra dos vídeos; sem link, o navegador busca só o anúncio dele
    if (!midia) return res.json({ ok: true, motivo: 'O armazenamento dos vídeos não está ligado.' });
    res.json(Object.assign({ ok: true }, N.pedirVideo(cid)));
  });
  app.get('/api/spy/funis', authUsuario, (req, res) => resp(res, () => ({ funis: N.funis(), vigiar: json(N.cfgLer('vigiar')) || null })));
  app.post('/api/spy/funis/vigiar', authUsuario, (req, res) => resp(res, () => {
    const v = {}; Object.entries((req.body || {}).vigiar || {}).forEach(([k, x]) => { if (CAMPOS_FUNIL.concat(['url', 'fora_do_ar']).includes(k)) v[k] = !!x; });
    N.cfgGravar('vigiar', JSON.stringify(v)); return { vigiar: v };
  }));
  app.get('/api/spy/busca', authUsuario, (req, res) => resp(res, () => N.buscar({ texto: req.query.q, parte: req.query.parte, incluir_parados: req.query.parados === '1' })));
  app.get('/api/spy/mercado', authUsuario, (req, res) => resp(res, () => N.mercado({ dim: req.query.dim, nicho_id: req.query.nicho || '', valor: String(req.query.valor || '') })));
  // ══ Configurações: na TMX só o Thiago; na empresa a Diretoria ══
  app.get('/api/spy/config', soDono, (req, res) => resp(res, () => Object.assign({ nichos: N.nichos(), regras: N.regras(), rodadas: N.rodadas(30),
    sugeridas: N.listarBibliotecas({ status: 'sugerida' }), ouro: N.listarBibliotecas({ ouro: true }).length },
    SOU_TMX ? {} : { assemblyai: !!chaveTranscricao(), roteiro: ROTEIRO_EMPRESA })));
  // a empresa cadastra a própria chave da AssemblyAI: confere lá antes de guardar, guarda cifrada e nunca devolve
  if (!SOU_TMX) app.post('/api/spy/transcricao', soDono, async (req, res) => {
    if (req.user && req.user.suporte) return res.status(403).json({ error: 'A chave é a Diretoria da empresa que cadastra. O suporte da SCALROI não mexe nisso.' });
    const chave = String((req.body || {}).chave || '').trim();
    if ((req.body || {}).tirar === true) {
      N.cfgGravar('assemblyai', ''); if (d.auditar) d.auditar('spy_chave_transcricao_tirada', req.user);
      return res.json({ ok: true, ligada: false });
    }
    if (!/^[A-Za-z0-9_-]{16,200}$/.test(chave)) return res.status(400).json({ error: 'Essa chave não parece da AssemblyAI. Copie de novo, inteira.' });
    try {
      const r = await fetch(ASSEMBLY + '/v2/transcript?limit=1', { headers: { authorization: chave }, signal: AbortSignal.timeout(20000) });
      if (r.status === 401 || r.status === 403) return res.status(400).json({ error: 'A AssemblyAI não aceitou essa chave. Confira se copiou inteira.' });
      if (!r.ok) throw new Error('respondeu ' + r.status);
    } catch (e) {
      console.error('[SPY] conferir a chave da AssemblyAI:', e.message);
      return res.status(502).json({ error: 'Não consegui falar com a AssemblyAI agora. Tente de novo em um minuto.' });
    }
    N.cfgGravar('assemblyai', JSON.stringify(d.cifrar('spy-assemblyai', { chave })));
    if (d.auditar) d.auditar('spy_chave_transcricao_cadastrada', req.user);
    // os vídeos que esperavam a chave entram na fila
    N.listarBibliotecas().forEach(b => { try { const l = N.paraTranscrever(b.id); if (l.length) N.enfileirar(l); } catch (e) {} });
    res.json({ ok: true, ligada: true });
  });
  app.post('/api/spy/nichos', soDono, (req, res) => resp(res, () => ({ nicho: N.salvarNicho(req.body || {}) })));
  app.post('/api/spy/regras', soDono, (req, res) => resp(res, () => ({ regras: N.salvarRegras(req.body || {}) })));
  // restaurar (sem tela): { vaga: 'd0'…'d6' | 'm01'…'m12' | 'antes' } só mostra o que tem na cópia; com confirmar, troca o
  // banco pelo da cópia, e guarda o de agora na vaga "antes" primeiro
  app.post('/api/spy/copia/restaurar', soDono, async (req, res) => {
    const c = req.body || {}, vaga = String(c.vaga || ''), arq = arqTmp();
    if (!RE_VAGA.test(vaga)) return res.status(400).json({ error: 'Diga qual cópia: d0 a d6 (dia da semana), m01 a m12 (mês) ou antes.' });
    if (req.user && req.user.suporte) return res.status(403).json({ error: 'Restaurar é com a Diretoria da empresa.' });
    if (!armazem) return res.status(400).json({ error: 'O armazenamento das cópias não está ligado.' });
    if (copiando) return res.status(409).json({ error: 'Uma cópia está sendo feita agora. Tente de novo em um minuto.' });
    copiando = true;
    try {
      const buf = await armazem.ler(vaga);
      if (!buf) return res.status(404).json({ error: 'Essa cópia ainda não existe.' });
      fs.writeFileSync(arq, await promisify(zlib.gunzip)(buf));
      const tem = lerCopia(arq);
      if (!tem.ok) return res.status(400).json({ error: 'Essa cópia está com defeito. Escolha outra.' });
      if (c.confirmar !== 'SIM_SUBSTITUIR_SPY') return res.json({ ok: true, restaurado: false, copia: tem });
      const antes = await tirarCopia();
      if (vaga !== 'antes') await armazem.guardar('antes', antes);
      N.restaurarDe(arq);
      if (d.auditar) d.auditar('spy_copia_restaurada', req.user);
      res.json({ ok: true, restaurado: true, copia: tem });
    } catch (e) { console.error('[SPY] restaurar:', e.message); res.status(500).json({ error: 'Não deu para restaurar: ' + e.message }); }
    finally { copiando = false; try { fs.unlinkSync(arq); } catch (e) {} }
  });
  // mídia guardada: endereço = sha256 do arquivo (não dá pra adivinhar) e aberto, pro <video> e o <img> funcionarem.
  // Numa empresa quem responde é a portaria, no mesmo endereço (o pedido do <video> não leva sessão).
  if (SOU_TMX) app.get('/api/spy/midia/:pasta/:arq', async (req, res) => {
    const { pasta, arq } = req.params;
    if (!midia || !/^[vi]$/.test(pasta) || !/^[a-f0-9]{64}\.(mp4|jpg|png|webp)$/.test(arq)) return res.status(404).end();
    let faixa = null;
    const m = String(req.headers.range || '').match(/^bytes=(\d*)-(\d*)$/);
    if (m && (m[1] || m[2])) faixa = m[1] ? { ini: +m[1], fim: m[2] ? +m[2] : null } : { ult: +m[2] };
    try {
      const r = await midia.ler(pasta + '/' + arq, faixa);
      if (!r) return res.status(404).end();
      if (r.invalida) { res.setHeader('Content-Range', 'bytes */' + r.tam); return res.status(416).end(); }
      res.setHeader('Content-Type', TIPOS[arq.split('.').pop()]);
      res.setHeader('Accept-Ranges', 'bytes');
      res.setHeader('Cache-Control', 'public, max-age=31536000, immutable');
      res.setHeader('Content-Length', String(r.fim - r.ini + 1));
      if (r.parcial) { res.status(206); res.setHeader('Content-Range', 'bytes ' + r.ini + '-' + r.fim + '/' + r.tam); }
      r.corpo.on('error', () => { try { res.destroy(); } catch (e) {} });
      r.corpo.pipe(res);
    } catch (e) { console.error('[SPY] mídia:', e.message); if (!res.headersSent) res.status(502).end(); }
  });

  // ══ MCP ══
  const J = o => JSON.stringify(o);
  async function mcp(nome, a, tk) {
    a = a || {};
    const por = 'Claude · token ' + ((tk && tk.nome) || '');
    const comConhecidos = b => Object.assign({}, b, { anuncios_conhecidos: N.adsConhecidos(b.id) });
    if (nome === 'spy_ler_regras') return J({ nichos: N.nichos().filter(n => n.ativo), nichos_pausados: N.nichos().filter(n => !n.ativo).map(n => ({ id: n.id, nome: n.nome })),
      regras: N.regras(), bibliotecas_ouro: N.listarBibliotecas({ ouro: true }).map(b => ({ id: b.id, nome: b.nome, tipo: b.tipo, referencia: b.referencia, pais: b.pais, nicho_id: b.nicho_id, link: b.link, ads_ativos: b.ads_ativos, ultima_coleta_em: b.ultima_coleta_em })) });
    if (nome === 'spy_listar_bibliotecas') {
      const f = {}; if (a.nicho_id !== undefined) f.nicho_id = a.nicho_id; if (a.ouro !== undefined) f.ouro = a.ouro; if (a.status) f.status = a.status;
      const l = N.listarBibliotecas(f).map(b => { delete b.serie; return comConhecidos(b); });
      return J({ total: l.length, bibliotecas: l });
    }
    if (nome === 'spy_salvar_biblioteca') {
      if (a.id) { const m = {}; ['nome', 'nicho_id', 'ouro', 'status'].forEach(k => { if (a[k] !== undefined) m[k] = a[k]; }); return J({ biblioteca: N.bibPub(N.mudarBiblioteca(a.id, m)) }); }
      const r = N.criarBiblioteca({ link: a.link, tipo: a.tipo, referencia: a.referencia, pais: a.pais, nome: a.nome, nicho_id: a.nicho_id, ouro: a.ouro === true, status: a.status }, por);
      return J({ criada: !r.existente, ja_existia: r.existente, biblioteca: N.bibPub(r.biblioteca) });
    }
    if (nome === 'spy_salvar_nicho') return J({ nicho: N.salvarNicho(a) });
    if (nome === 'spy_salvar_regras') return J({ regras: N.salvarRegras(a) });
    if (nome === 'spy_registrar_coleta') {
      const r = N.registrarColeta(String(a.biblioteca_id || ''), a, por);
      const ap = aposColeta(r.biblioteca_id);
      r.videos_na_fila = ap.na_fila; r.videos_a_buscar = ap.a_buscar; r.videos_abaixo_da_regra = ap.abaixo_da_regra || 0; r.videos_esperando_teto = ap.esperando || 0;
      r.regra_videos = N.regraTexto(r.biblioteca_id);
      if (ap.a_buscar) r.aviso_videos = 'O servidor vai buscar no Facebook, um por um, o vídeo de ' + ap.a_buscar + ' criativo(s) que cumprem a regra. Não precisa mandar link.';
      if (ap.abaixo_da_regra) r.aviso_regra = ap.abaixo_da_regra + ' criativo(s) ficaram sem o vídeo por estarem abaixo da regra (' + N.regraTexto(r.biblioteca_id) + '). Entram sozinhos quando cumprirem; mande sempre o "N anúncios usam esse criativo" em quantidade.';
      if (!midia) r.aviso_midia = 'O armazenamento dos vídeos (R2) não está ligado: os anúncios foram gravados, os vídeos esperam.';
      return J(r);
    }
    if (nome === 'spy_listar_criativos') {
      const det = N.detalheBiblioteca(String(a.biblioteca_id || ''));
      if (!det) throw new Error('biblioteca não encontrada');
      let l = det.criativos;
      if (a.status) l = l.filter(c => c.status === a.status);
      if (a.sem_etiqueta) l = l.filter(c => !c.etiquetas.angulo);
      if (a.sem_formato) l = l.filter(c => !c.etiquetas.formato && c.midia_status === 'ok' && c.tipo !== 'texto');
      l.sort((x, y) => y.anuncios_ativos - x.anuncios_ativos || (y.dias_no_ar || 0) - (x.dias_no_ar || 0));
      const lim = Math.min(Math.max(Number(a.limite) || 50, 1), 200);
      return J({ biblioteca: det.biblioteca.nome, total: l.length, criativos: l.slice(0, lim).map(c => {
        const x = { id: c.id, tipo: c.tipo, status: c.status, anuncios_ativos: c.anuncios_ativos, dias_no_ar: c.dias_no_ar, inicio: c.inicio, pagina: c.pagina, copy: c.copy.slice(0, 600),
          destino: c.dominio, familia: c.familia && c.familia.nome, tem_video: c.midia_status === 'ok', transcricao: c.transcricao_status || 'pendente', nao_modelar: c.nao_modelar,
          etiquetas: Object.fromEntries(Object.entries(c.etiquetas).map(([k, v]) => [k, v.map(e => ({ valor: e.valor, parte: e.parte, origem: e.origem === 'thiago' ? 'corrigido por ' + (e.por || 'alguém') : 'claude' }))])) };
        if (a.transcricao) { const dc = N.detalheCriativo(c.id); x.duracao_s = dc.duracao_s; x.falas = dc.transcricao ? dc.transcricao.segmentos : null; x.partes = dc.partes; }
        return x; }) });
    }
    if (nome === 'spy_processar_midia') {
      const ids = (Array.isArray(a.criativo_ids) ? a.criativo_ids : []).map(String).filter(Boolean).slice(0, 20);
      if (!ids.length) throw new Error('mande criativo_ids');
      // pedido explícito vale como "Baixar este": passa por cima da regra dos vídeos (sem link, o navegador busca)
      ids.forEach(id => { if (midia) N.pedirVideo(id); });
      await Promise.race([N.enfileirar(ids.map(N.resolver)), new Promise(r => setTimeout(r, d.esperaMcpMs || 100000))]);
      return J({ criativos: ids.map(id => {
        const c = N.detalheCriativo(id);
        if (!c) return { criativo_id: id, erro: 'não encontrado' };
        return { criativo_id: id, juntado_em: c.juntado ? c.id : undefined, midia_status: c.midia_status, midia_erro: c.midia_erro || undefined, duracao_s: c.duracao_s,
          transcricao_status: c.transcricao_status, transcricao_erro: c.transcricao_erro || undefined,
          transcricao: c.transcricao ? { provedor: c.transcricao.provedor, idioma: c.transcricao.idioma, segmentos: c.transcricao.segmentos } : null };
      }), ainda_na_fila: N.fila() });
    }
    if (nome === 'spy_ver_criativo') {
      const c = N.detalheCriativo(String(a.criativo_id || ''));
      if (!c) throw new Error('criativo não encontrado');
      let folha = null, erroFolha = '';
      try { folha = await N.folhaDeQuadros(c.id); } catch (e) { erroFolha = e.message; }
      const vertical = c.altura && c.largura ? (c.altura > c.largura ? 'vertical' : c.altura === c.largura ? 'quadrado' : 'horizontal') : '';
      const info = { criativo_id: c.id, juntado_em: c.juntado ? c.id : undefined, tipo: c.tipo, pagina: c.pagina, status: c.status, anuncios_ativos: c.anuncios_ativos, dias_no_ar: c.dias_no_ar,
        duracao_s: c.duracao_s, tela: vertical || undefined, copy: (c.copy || '').slice(0, 1500), titulo: c.titulo || undefined,
        quadros: folha && folha.tempos.length ? 'A imagem tem ' + folha.tempos.length + ' quadros, da esquerda pra direita e de cima pra baixo, nos segundos: ' + folha.tempos.join(', ') : undefined,
        sem_imagem: folha ? undefined : (erroFolha ? 'Não consegui montar a imagem: ' + erroFolha : c.midia_status === 'ok' ? 'O armazenamento dos vídeos não está ligado.'
          : 'O vídeo ainda não está guardado (' + (c.midia_status || 'pendente') + (c.midia_erro ? ': ' + c.midia_erro : '') + '). Peça com spy_processar_midia ou classifique só pela fala e pela copy, com confianca baixa.'),
        falas: c.transcricao ? c.transcricao.segmentos : null, transcricao: c.transcricao_status || 'pendente', partes: c.partes,
        etiquetas: Object.fromEntries(Object.entries(c.etiquetas).map(([k, v]) => [k, v.map(e => ({ valor: e.valor, parte: e.parte, origem: e.origem === 'thiago' ? 'corrigido por ' + (e.por || 'alguém') : 'claude' }))])),
        formatos_aceitos: SpyLink.FORMATOS };
      const content = [];
      if (folha) content.push({ type: 'image', data: folha.imagem.toString('base64'), mimeType: 'image/jpeg' });
      content.push({ type: 'text', text: J(info) });
      return { content };
    }
    if (nome === 'spy_sugerir_biblioteca') {
      const r = N.criarBiblioteca({ tipo: a.tipo, referencia: a.referencia, pais: a.pais, nome: a.nome, nicho_id: a.nicho_id, ouro: false, origem: 'sugerida_pela_rotina',
        status: 'sugerida', motivo: a.motivo, ads_ativos: a.ads_ativos }, por);
      return J({ criada: !r.existente, ja_existia: r.existente, biblioteca: N.bibPub(r.biblioteca) });
    }
    if (nome === 'spy_salvar_criativo') return J(N.salvarDoClaude(a));
    if (nome === 'spy_registrar_funil') return J(N.registrarFunil(a, por));
    if (nome === 'spy_registrar_rodada') {
      const r = N.registrarRodada(a, por);
      let enviados = 0;
      if (d.avisar) for (const al of r.alertas) { try { d.avisar('Spy: ' + al.titulo, al.texto || ''); enviados++; } catch (e) {} }
      return J({ rodada_id: r.id, alertas_enviados: enviados });
    }
    return null;
  }

  return { ferramentasMcp: SOU_TMX ? ferramentasMcp : ferramentasDaEmpresa(), mcp, nucleo: N, estadoCopia, atender: SOU_TMX ? criarAtendente({ midia, buscador, agora }) : null };
};
module.exports.criarNucleo = criarNucleo;
module.exports.ferramentasDaEmpresa = ferramentasDaEmpresa;
module.exports.criarAtendente = criarAtendente;
module.exports.viaPortaria = viaPortaria;
module.exports.umPorVez = umPorVez;
module.exports.horaDeCopiar = horaDeCopiar;
module.exports.ROTEIRO_EMPRESA = ROTEIRO_EMPRESA;
module.exports.lerAnuncioMcp = lerAnuncioMcp;
module.exports.mesmoVideo = mesmoVideo;
module.exports.analisarVideo = analisarVideo;
module.exports.midiaDisco = midiaDisco;
module.exports.transcritorAssembly = transcritorAssembly;
module.exports.semente = semente;
module.exports.FERRAMENTAS = FERRAMENTAS;
module.exports.FFMPEG = FFMPEG;
module.exports.raioxDe = raioxDe;
module.exports.criarBuscador = require('./spy-navegador');
