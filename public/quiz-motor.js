/* ════════════════════════════════════════════════════════════════════════════
   MOTOR DO QUIZ
   Desenha e conduz um quiz de funil. É o MESMO arquivo na página pública
   (/q/:slug) e na prévia do celular dentro do Central TMX: se fossem dois
   códigos, a prévia ia mostrar uma coisa e o anúncio outra, e ninguém ia
   perceber até a campanha estar rodando.

   Uma tela é uma pilha de blocos (título, imagem, opções, botão, cronômetro…).
   O CSS é todo prefixado com .qz pra não brigar com o do ScaleLab.html.

   QuizMotor.montar(raiz, quiz, opcoes) → { ir, atualizar, destruir, estado }
     opcoes.modo        'vivo' (página pública) | 'previa' (Central TMX)
     opcoes.enviar      fn(tipo, dados) — eventos pro servidor (só no vivo)
     opcoes.aoLink      fn(url, info)   — na prévia, em vez de redirecionar
     opcoes.aoTela      fn(indice)      — quando a pessoa muda de tela
     opcoes.avancarCarga fn() → bool    — na prévia, false repete o carregando
     opcoes.n           número real de quem concluiu (pra {n})
     opcoes.vid         id do visitante (vai no tmx_qid)
     opcoes.parametros  query string a repassar pro destino (as UTMs)
     opcoes.contido     true = rola dentro da caixa (prévia no celular)
   ════════════════════════════════════════════════════════════════════════════ */
(function(){
'use strict';

var CSS = [
'.qz{--q-cor:#2340B8;--q-destaque:#FFE066;--q-destaque-txt:#14172B;--q-fundo:#FFFFFF;--q-tinta:#0B1020;--q-apoio:#5B6178;--q-linha:#DCE1EC;--q-suave:#F2F4F9;--q-raio:14px;--q-alt:56px;--q-ft:"Public Sans";--q-fx:"Public Sans";',
'  --q-botao-txt:#FFFFFF;--q-alerta:#DC2626;--q-bom:#16A34A;--q-meio:#F59E0B;',
'  background:var(--q-fundo);color:var(--q-tinta);font-family:var(--q-fx),system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;display:flex;flex-direction:column;position:relative;',
'  box-sizing:border-box;-webkit-font-smoothing:antialiased;text-align:left;line-height:1.45;font-size:15px;min-height:100%}',
'.qz *,.qz *::before,.qz *::after{box-sizing:border-box}',
'.qz.qz-contido{height:100%;min-height:0;overflow:hidden}',
'.qz button{font:inherit;margin:0;text-transform:none;letter-spacing:normal}',
'.qz-topo{flex:0 0 auto;display:grid;grid-template-columns:30px minmax(0,1fr) 30px;align-items:center;gap:8px;padding:12px 14px 0;width:100%;max-width:520px;margin:0 auto}',
'.qz-voltar{width:30px;height:30px;border:none;background:none;border-radius:8px;color:var(--q-tinta);cursor:pointer;display:grid;place-items:center;padding:0}',
'.qz-voltar svg{width:18px;height:18px}',
'.qz-voltar.qz-oculto{visibility:hidden}',
'.qz-progresso{height:6px;border-radius:6px;background:var(--q-linha);overflow:hidden}',
'.qz-progresso i{display:block;height:100%;background:var(--q-tinta);border-radius:6px;transition:width .35s ease}',
'.qz-corpo{flex:1 1 auto;padding:18px 20px 28px;display:flex;flex-direction:column;gap:14px;width:100%;max-width:520px;margin:0 auto}',
'.qz-contido .qz-corpo{overflow-y:auto;scrollbar-width:none;min-height:0}',
'.qz-contido .qz-corpo::-webkit-scrollbar{display:none}',
'.qz-corpo.qz-centro{justify-content:center}',
'.qz-b{display:flex;flex-direction:column;gap:14px;min-width:0}',
'.qz-t{font-family:var(--q-ft),system-ui,sans-serif;font-weight:800;letter-spacing:-.02em;margin:0;padding:0;text-wrap:balance;color:var(--q-tinta);border:none;background:none}',
'.qz-t-g{font-size:25px;line-height:1.18}',
'.qz-t-m{font-size:21px;line-height:1.24}',
'.qz-t-p{font-size:17.5px;line-height:1.3;font-weight:700}',
'.qz-x{margin:0;padding:0;font-size:15px;line-height:1.5;color:var(--q-apoio);text-wrap:pretty}',
'.qz-x-italico{font-style:italic;font-size:14px}',
'.qz-x-pequeno{font-size:13px}',
'.qz mark{background:var(--q-destaque);color:var(--q-destaque-txt);padding:0 .16em;border-radius:4px;-webkit-box-decoration-break:clone;box-decoration-break:clone}',
'.qz-img{width:100%;height:auto;border-radius:var(--q-raio);display:block;margin:0}',
'.qz-ops{display:flex;flex-direction:column;gap:9px}',
'.qz-ops.qz-grade{display:grid;grid-template-columns:1fr 1fr}',
'.qz-op{min-height:var(--q-alt);display:flex;align-items:center;gap:11px;width:100%;text-align:left;cursor:pointer;background:var(--q-fundo);border:1.5px solid var(--q-linha);',
'  border-radius:var(--q-raio);padding:9px 13px;font-size:15px;font-weight:500;line-height:1.3;color:var(--q-tinta);transition:border-color .15s,background .15s;-webkit-tap-highlight-color:transparent}',
'.qz-op:hover{border-color:color-mix(in srgb,var(--q-cor) 40%,var(--q-linha))}',
'.qz-op.qz-marcada{border-color:var(--q-cor);background:color-mix(in srgb,var(--q-cor) 8%,var(--q-fundo))}',
'.qz-mk{flex:0 0 auto;display:grid;place-items:center;transition:background .15s,border-color .15s,color .15s}',
'.qz-mk-letra{width:28px;height:28px;border-radius:50%;border:1.5px solid color-mix(in srgb,var(--q-apoio) 55%,transparent);font-family:"IBM Plex Mono",ui-monospace,Menlo,monospace;font-size:12px;font-weight:600;color:var(--q-apoio)}',
'.qz-mk-bolinha{width:22px;height:22px;border-radius:50%;border:1.5px solid color-mix(in srgb,var(--q-apoio) 55%,transparent)}',
'.qz-mk-caixinha{width:22px;height:22px;border-radius:6px;border:1.5px solid color-mix(in srgb,var(--q-apoio) 55%,transparent);color:#fff;font-size:13px;font-weight:700}',
'.qz-mk-emoji{font-size:22px;line-height:1;width:28px}',
'.qz-marcada .qz-mk-letra{background:var(--q-cor);border-color:var(--q-cor);color:#fff}',
'.qz-marcada .qz-mk-bolinha{border-color:var(--q-cor);box-shadow:inset 0 0 0 4px var(--q-fundo);background:var(--q-cor)}',
'.qz-marcada .qz-mk-caixinha{background:var(--q-cor);border-color:var(--q-cor)}',
'.qz-botao{min-height:var(--q-alt);width:100%;border:none;border-radius:var(--q-raio);padding:12px 16px;font-size:16px;font-weight:700;letter-spacing:.01em;',
'  background:var(--q-cor);color:var(--q-botao-txt);cursor:pointer;font-family:var(--q-ft),system-ui,sans-serif;box-shadow:inset 0 -3px 0 rgba(0,0,0,.14);-webkit-tap-highlight-color:transparent}',
'.qz-botao:disabled{background:color-mix(in srgb,var(--q-apoio) 35%,var(--q-fundo));box-shadow:none;cursor:not-allowed}',
'.qz-prova{margin:0;text-align:center;font-size:14px;line-height:1.45;color:var(--q-apoio)}',
'.qz-num{display:flex;flex-direction:column;align-items:center;gap:16px;margin:4px 0}',
'.qz-num-valor{font-size:54px;font-weight:800;letter-spacing:-.04em;line-height:1;font-variant-numeric:tabular-nums;font-family:var(--q-ft),system-ui,sans-serif}',
'.qz-num-valor small{font-size:15px;font-weight:600;color:var(--q-apoio);letter-spacing:0;margin-left:6px}',
'.qz-passo{display:flex;align-items:center;gap:12px;width:100%}',
'.qz-passo button{width:44px;height:44px;border-radius:50%;border:1.5px solid var(--q-linha);background:var(--q-fundo);font-size:22px;font-weight:600;color:var(--q-tinta);cursor:pointer;flex:0 0 auto;padding:0}',
'.qz-passo input[type=range]{flex:1;accent-color:var(--q-cor);min-width:0;margin:0}',
'.qz-campo{width:100%;min-height:var(--q-alt);border:1.5px solid var(--q-linha);border-radius:var(--q-raio);padding:12px 14px;font-size:17px;font-family:inherit;outline:none;color:var(--q-tinta);background:var(--q-fundo);margin:0}',
'.qz-campo:focus{border-color:var(--q-cor)}',
'.qz-privado{font-size:12.5px;color:var(--q-apoio);margin:-6px 0 0}',
'.qz-crono{display:flex;flex-direction:column;align-items:center;gap:8px}',
'.qz-crono-rot{font-size:13px;color:var(--q-apoio);text-align:center}',
'.qz-crono-cx{display:flex;align-items:center;gap:6px}',
'.qz-crono-cx span{min-width:62px;padding:8px 6px 6px;border-radius:12px;background:color-mix(in srgb,var(--q-alerta) 9%,var(--q-fundo));border:1px solid color-mix(in srgb,var(--q-alerta) 22%,transparent);text-align:center}',
'.qz-crono-cx b{display:block;font-size:27px;font-weight:800;color:var(--q-alerta);font-variant-numeric:tabular-nums;line-height:1.05;font-family:var(--q-ft),system-ui,sans-serif}',
'.qz-crono-cx small{font-size:11px;color:color-mix(in srgb,var(--q-alerta) 62%,var(--q-apoio));font-weight:600}',
'.qz-crono-cx i{font-style:normal;font-weight:800;color:var(--q-alerta)}',
'.qz-graf svg{width:100%;height:auto;display:block;overflow:visible}',
'.qz-med{display:grid;grid-template-columns:1fr 1fr;gap:10px}',
'.qz-med>div{border:1px solid var(--q-linha);border-radius:var(--q-raio);padding:14px 10px 12px;display:flex;flex-direction:column;align-items:center;gap:10px;text-align:center}',
'.qz-tubo{width:40px;height:100px;border-radius:10px;background:var(--q-suave);position:relative;overflow:hidden}',
'.qz-tubo i{position:absolute;left:0;right:0;bottom:0;border-radius:10px}',
'.qz-tubo em{position:absolute;top:6px;left:0;right:0;font-style:normal;font-size:11px;font-weight:700}',
'.qz-med p{margin:0;font-size:13px;line-height:1.4;color:var(--q-apoio)}',
'.qz-carga{display:flex;flex-direction:column;gap:10px}',
'.qz-carga-topo{display:flex;justify-content:space-between;font-weight:700;font-size:15px;font-family:var(--q-ft),system-ui,sans-serif}',
'.qz-carga-topo span:last-child{font-variant-numeric:tabular-nums}',
'.qz-carga-barra{height:8px;border-radius:8px;background:var(--q-linha);overflow:hidden;margin-bottom:6px}',
'.qz-carga-barra i{display:block;height:100%;width:0;background:var(--q-tinta);border-radius:8px}',
'.qz-carga-item{position:relative;overflow:hidden;border-radius:var(--q-raio);background:var(--q-suave);padding:14px;font-weight:600;font-size:14.5px;color:var(--q-apoio)}',
'.qz-carga-item i{position:absolute;left:0;top:0;bottom:0;width:0;background:var(--q-cor)}',
'.qz-carga-item span{position:relative}',
'.qz-carga-item.qz-cheio span{color:#fff}',
'.qz-rodape{margin-top:6px;padding-top:12px;border-top:1px solid var(--q-linha);font-size:11px;line-height:1.5;color:var(--q-apoio);text-align:center;display:flex;flex-direction:column;gap:4px}',
'.qz-avatar{grid-column:1/-1;justify-self:center;width:64px;height:64px;border-radius:50%;object-fit:cover;display:block;border:2px solid var(--q-cor);box-shadow:0 0 0 3px color-mix(in srgb,var(--q-cor) 20%,transparent),0 6px 18px rgba(0,0,0,.28);margin:6px 0 4px}',
'.qz-partes{display:flex;gap:7px}',
'.qz-partes i{flex:1;height:4px;border-radius:4px;background:var(--q-linha);transition:background .35s ease}',
'.qz-partes i.qz-on{background:var(--q-cor);box-shadow:0 0 9px color-mix(in srgb,var(--q-cor) 55%,transparent)}',
'.qz.qz-brilho{background:radial-gradient(440px 420px at 38% 190px,color-mix(in srgb,var(--q-cor) 24%,transparent),transparent 72%),radial-gradient(360px 320px at 24% calc(100% - 60px),color-mix(in srgb,var(--q-cor) 15%,transparent),transparent 72%),var(--q-fundo)}',
'.qz-brilho button.qz-botao{font-weight:700}',
'.qz-brilho .qz-botao:not(:disabled){box-shadow:0 8px 26px color-mix(in srgb,var(--q-cor) 42%,transparent)}',
'.qz-ops.qz-fotos{display:grid;grid-template-columns:1fr 1fr;gap:11px}',
'.qz-fotos .qz-op{position:relative;flex-direction:column;align-items:stretch;gap:0;padding:0;min-height:0;overflow:hidden;text-align:center;border-color:color-mix(in srgb,var(--q-cor) 55%,var(--q-linha))}',
'.qz-fotos .qz-op.qz-marcada{border-color:var(--q-cor);box-shadow:0 0 0 2px color-mix(in srgb,var(--q-cor) 60%,transparent)}',
'.qz-foto{display:block;width:100%;aspect-ratio:1/1;object-fit:cover;object-position:center top;margin:0}',
'.qz-foto-pe .qz-foto{aspect-ratio:4/5}',
'.qz-foto-inteira .qz-foto:not(.qz-foto-vazia){aspect-ratio:auto;height:auto}',
'.qz-foto-vazia{display:grid;place-items:end center;background:var(--q-suave);color:color-mix(in srgb,var(--q-apoio) 45%,transparent)}',
'.qz-foto-vazia svg{width:72%;height:auto;display:block}',
'.qz-foto-rot{flex:1;display:flex;align-items:center;justify-content:center;min-height:46px;padding:8px 7px;font-size:14.5px;font-weight:700;line-height:1.2;text-wrap:balance;border-top:1.5px solid color-mix(in srgb,var(--q-cor) 55%,var(--q-linha))}',
'.qz-brilho .qz-foto-rot{box-shadow:inset 0 0 20px color-mix(in srgb,var(--q-cor) 48%,transparent)}',
'.qz-foto-ck{position:absolute;top:8px;right:8px;background:rgba(0,0,0,.45);border-color:rgba(255,255,255,.75)}',
'.qz-selo{align-self:center;margin:0;text-align:center;text-wrap:balance;text-transform:uppercase;font-size:11.5px;font-weight:700;letter-spacing:.2em;line-height:1.5;color:var(--q-tinta)}',
'.qz-selo svg{display:inline-block;width:13px;height:13px;vertical-align:-2px;margin-right:8px;color:var(--q-cor)}',
'.qz-selo-pilula{border:1px solid var(--q-linha);border-radius:999px;padding:7px 16px;background:var(--q-suave)}',
'.qz-selo-cor{color:var(--q-cor)}',
'.qz-selo-simples{font-size:11px;letter-spacing:.12em}',
'.qz-link{align-self:center;border:none;background:none;padding:8px 10px;font-size:14px;color:var(--q-apoio);text-decoration:underline;text-underline-offset:3px;cursor:pointer}',
'.qz-link:disabled{opacity:.5;cursor:not-allowed}',
'.qz-coms{border-top:1px solid var(--q-linha);padding-top:16px;margin-top:8px;display:flex;flex-direction:column;gap:16px}',
'.qz-coms-cab{display:flex;align-items:center;gap:8px;font-size:13px;color:var(--q-apoio)}',
'.qz-coms-cab svg{width:17px;height:17px;flex:0 0 auto;color:var(--q-tinta)}',
'.qz-coms-cab b{color:var(--q-tinta);font-weight:700}',
'.qz-com{display:grid;grid-template-columns:38px minmax(0,1fr);gap:11px;align-items:start}',
'.qz-com-foto{width:38px;height:38px;border-radius:50%;object-fit:cover;display:grid;place-items:center;background:color-mix(in srgb,var(--q-cor) 22%,var(--q-fundo));color:var(--q-tinta);font-weight:700;font-size:15px}',
'.qz-com p{margin:0;font-size:14px;line-height:1.45;color:var(--q-tinta);overflow-wrap:anywhere}',
'.qz-com small{display:block;margin-top:4px;font-size:12px;color:var(--q-apoio)}',
'.qz-coms-vazio{margin:0;font-size:13px;color:var(--q-apoio);text-align:center}',
// comentário com cara de mensagem de WhatsApp (17/12/2026, quiz 3 da Eloísa): balão verde, nome em azul, hora e ✓✓
'.qz-wa{width:100%;max-width:340px;align-self:center;margin:8px auto 0;display:flex;flex-direction:column;gap:10px}',
'.qz-wa-tit{margin:0;text-align:center;text-transform:uppercase;font-size:11px;font-weight:800;letter-spacing:.14em;color:var(--q-apoio)}',
'.qz-wa-bolha{background:#0f3d34;border:1px solid #1f5a4d;border-radius:12px;border-top-left-radius:4px;padding:10px 12px 8px;font-size:14px;line-height:1.45;color:#e9f3f0;box-shadow:0 6px 20px -8px #000;text-align:left}',
'.qz-wa-bolha b{display:block;color:#53bdeb;font-size:13px;font-weight:700;margin-bottom:4px}',
'.qz-wa-bolha p{margin:0;white-space:pre-line;overflow-wrap:anywhere}',
'.qz-wa-hora{display:block;text-align:right;font-size:11px;color:#8fb3aa;margin-top:4px}',
'.qz-wa-hora i{font-style:normal;color:#53bdeb;letter-spacing:-.12em;margin-left:4px}',
'.qz-claro .qz-wa-bolha{background:#d9fdd3;border-color:#c4ecbd;color:#111b21;box-shadow:0 4px 14px -8px rgba(0,0,0,.35)}',
'.qz-claro .qz-wa-bolha b{color:#027eb5}',
'.qz-claro .qz-wa-hora{color:#667781}',
'.qz-claro .qz-wa-hora i{color:#2a9fd8}',
/* Revelar a resposta: a pessoa marca, toca em revelar e cada opção mostra se era certa */
'.qz-conta{margin:-2px 0 0;text-align:center;font-size:13px;color:var(--q-apoio)}',
'.qz-conta b{color:var(--q-cor);font-weight:800}',
'.qz-op.qz-rev{cursor:default}',
'.qz-op.qz-rev-certa,.qz-op.qz-rev-certa:hover{border-color:color-mix(in srgb,var(--q-cor) 45%,var(--q-linha));background:color-mix(in srgb,var(--q-cor) 6%,var(--q-fundo))}',
'.qz-op.qz-rev-errada,.qz-op.qz-rev-errada:hover{border-color:var(--q-linha);background:var(--q-fundo)}',
'.qz-op.qz-rev-errada>span:not(.qz-rev-info):not(.qz-mk),.qz-rev-errada .qz-foto,.qz-rev-errada .qz-foto-rot{opacity:.6}',
'.qz-op.qz-rev-errada.qz-marcada{border-color:var(--q-alerta)}',
'.qz-rev-info{margin-left:auto;flex:0 0 auto;display:flex;flex-direction:column;align-items:flex-end;gap:4px;text-align:right}',
'.qz-grade .qz-op.qz-rev{flex-wrap:wrap}',
'.qz-grade .qz-rev-info{margin:0;width:100%;align-items:flex-start;text-align:left}',
'.qz-fotos .qz-rev-info{margin:0;width:100%;align-items:center;text-align:center;padding:2px 6px 10px}',
'.qz-rev .qz-foto-ck{display:none}',
'.qz-rev-selo{display:inline-block;padding:3px 9px;border-radius:999px;background:var(--q-cor);color:var(--q-botao-txt);font-size:10.5px;font-weight:800;letter-spacing:.08em;text-transform:uppercase;line-height:1.3}',
'.qz-rev-errada .qz-rev-selo{background:var(--q-suave);color:var(--q-apoio)}',
'.qz-rev-info small{font-size:12px;line-height:1.25;color:var(--q-apoio);font-weight:500}',
'.qz-rev-info small.qz-rev-ok{color:var(--q-tinta);font-weight:700}',
'.qz-rev-resumo{margin:0;text-align:center;font-size:14.5px;font-weight:800;color:var(--q-cor)}',
'.qz-rev-anim .qz-rev-info{animation:qz-pop .32s cubic-bezier(.2,.9,.3,1.25) both;animation-delay:calc(var(--qz-i,0) * 70ms)}',
'@keyframes qz-pop{from{opacity:.001;transform:scale(.7)}to{opacity:1;transform:none}}',
/* Cartões: emoji grande em cima e o texto embaixo, 2 ou 3 por linha */
'.qz-ops.qz-cartoes{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:9px}',
'.qz-cartoes.qz-cols-2{grid-template-columns:repeat(2,minmax(0,1fr))}',
'.qz-cartoes .qz-op{position:relative;flex-direction:column;justify-content:center;align-items:center;text-align:center;gap:7px;padding:22px 6px 14px;min-height:112px}',
'.qz-cartao-emoji{font-size:32px;line-height:1}',
'.qz-cartao-txt{font-size:13.5px;font-weight:700;line-height:1.2;text-wrap:balance;overflow-wrap:break-word}',
'.qz-mk-circulo{position:absolute;top:7px;right:7px;width:19px;height:19px;border-radius:50%;border:1.5px solid color-mix(in srgb,var(--q-apoio) 40%,transparent);color:#fff;font-size:11px;font-weight:800;line-height:1}',
'.qz-marcada .qz-mk-circulo{background:var(--q-cor);border-color:var(--q-cor)}',
'.qz-cartoes .qz-rev-info{margin:0;width:100%;align-items:center;text-align:center}',
'.qz-cartoes .qz-rev-selo{padding:3px 7px;letter-spacing:.04em}',
'.qz-rev .qz-mk-circulo{display:none}',
/* Quadro de aviso e lista com checks */
'.qz-aviso{display:flex;gap:10px;align-items:flex-start;border-radius:var(--q-raio);padding:11px 13px;font-size:13.5px;line-height:1.45;text-align:left;color:var(--q-tinta);',
'  --q-av:var(--q-av-esc,var(--q-alerta));background:color-mix(in srgb,var(--q-av) 8%,var(--q-fundo));border:1px solid color-mix(in srgb,var(--q-av) 30%,transparent)}',
'.qz-aviso-info{--q-av:var(--q-av-esc,var(--q-cor))}',
'.qz-aviso p{margin:0}',
'.qz-aviso svg{flex:0 0 auto;width:18px;height:18px;margin-top:1px;color:var(--q-av)}',
'.qz-lista-tit{margin:4px 0 0;text-align:center;text-transform:uppercase;letter-spacing:.14em;font-size:11.5px;font-weight:800;color:var(--q-cor)}',
'.qz-lista{list-style:none;margin:0;padding:0;display:flex;flex-direction:column;gap:12px}',
'.qz-lista li{display:grid;grid-template-columns:20px minmax(0,1fr);gap:10px;align-items:start;font-size:14.5px;line-height:1.45;color:var(--q-tinta);text-align:left}',
'.qz-lista li svg{width:20px;height:20px;color:var(--q-cor);margin-top:1px}',
'.qz-lista-vazia{margin:0;font-size:13px;color:var(--q-apoio);text-align:center}',
'.qz.qz-destaque-cor mark{background:none;color:var(--q-destaque);padding:0;border-radius:0}',
/* Cartão de resultado: o número grande conta o que a pessoa marcou ("5 de 8") */
'.qz-res{display:flex;flex-direction:column;align-items:center;gap:4px;text-align:center;padding:22px 18px 20px;border:1.5px solid var(--q-linha);border-radius:calc(var(--q-raio) + 4px);background:var(--q-fundo)}',
'.qz-res-valor{font-family:var(--q-ft),system-ui,sans-serif;font-size:50px;font-weight:800;line-height:1.05;letter-spacing:-.03em;color:var(--q-cor);font-variant-numeric:tabular-nums;text-wrap:balance}',
'.qz-res-leg{font-size:13.5px;line-height:1.4;color:var(--q-apoio)}',
'.qz-res-selo{margin-top:10px;display:inline-block;padding:5px 13px;border-radius:999px;background:var(--q-cor);color:var(--q-botao-txt);font-size:12px;font-weight:800;letter-spacing:.06em;text-transform:uppercase;line-height:1.35}',
'.qz-res-txt{margin:10px 0 0;font-size:14.5px;line-height:1.5;color:var(--q-apoio);text-wrap:pretty}',
'.qz-entra{animation:qz-entra .22s ease both}',
'@keyframes qz-entra{from{opacity:.001;transform:translateY(6px)}to{opacity:1;transform:none}}',
'@media (prefers-reduced-motion:reduce){.qz *,.qz *::before,.qz *::after{animation-duration:.001ms!important;transition-duration:.001ms!important}}'
].join('\n');

var FONTES = { 'Public Sans':1, 'Inter':1, 'Montserrat':1, 'Poppins':1, 'Plus Jakarta Sans':1 };

function esc(s){
  return String(s == null ? '' : s).replace(/[&<>"']/g, function(c){
    return { '&':'&amp;', '<':'&lt;', '>':'&gt;', '"':'&quot;', "'":'&#39;' }[c];
  });
}
function dec(n){ return (Math.round((Number(n) || 0) * 10) / 10).toLocaleString('pt-BR'); }
function num(n){ return Math.round(Number(n) || 0).toLocaleString('pt-BR'); }
function letra(i){ return String.fromCharCode(65 + i); }
function lum(hex){
  var c = String(hex || '#ffffff').replace('#', '');
  if (c.length === 3) c = c[0] + c[0] + c[1] + c[1] + c[2] + c[2];
  var v = [0, 2, 4].map(function(i){ return parseInt(c.substr(i, 2), 16) / 255; })
    .map(function(x){ return isNaN(x) ? 1 : (x <= .03928 ? x / 12.92 : Math.pow((x + .055) / 1.055, 2.4)); });
  return .2126 * v[0] + .7152 * v[1] + .0722 * v[2];
}
function corValida(c, padrao){ return /^#[0-9a-f]{3}([0-9a-f]{3})?$/i.test(String(c || '')) ? c : padrao; }

/* Cores de um bloco só. Cada nome vira uma variável dentro da caixa do bloco,
   então mudar a cor do cronômetro não mexe no resto da tela. O que ele não
   escolher continua vindo do tema (aba Aparência). */
var CORES_BLOCO = {
  titulo:     { texto:'--q-tinta', destaque:'--q-destaque' },
  texto:      { texto:'--q-apoio', destaque:'--q-destaque' },
  prova:      { texto:'--q-apoio', destaque:'--q-destaque' },
  imagem:     {},
  botao:      { fundo:'--q-cor', texto:'--q-botao-txt' },
  selo:       { texto:'--q-tinta', icone:'--q-cor' },
  comentarios:{ texto:'--q-tinta', apoio:'--q-apoio' },
  opcoes:     { fundo:'--q-fundo', borda:'--q-linha', texto:'--q-tinta', marcada:'--q-cor' },
  numero:     { numero:'--q-tinta', barra:'--q-cor' },
  campo:      { borda:'--q-linha', foco:'--q-cor' },
  cronometro: { numeros:'--q-alerta', rotulo:'--q-apoio' },
  grafico:    { linha:'--q-cor', inicio:'--q-alerta', meio:'--q-meio', fim:'--q-bom' },
  medidores:  { antes:'--q-alerta', depois:'--q-bom', linha:'--q-cor' },
  carregando: { titulo:'--q-tinta', barra:'--q-cor' },
  aviso:      { cor:'--q-av-esc', texto:'--q-tinta' },
  lista:      { icone:'--q-cor', texto:'--q-tinta' },
  resultado:  { cor:'--q-cor', texto:'--q-apoio' }
};
function estiloBloco(b){
  var mapa = CORES_BLOCO[b.tipo] || {}, c = b.cor || {}, fora = [];
  Object.keys(mapa).forEach(function(k){
    var v = corValida(c[k], ''); if (v) fora.push(mapa[k] + ':' + v);
  });
  // texto do botão e do marca-texto: se ele não escolher, o motor põe claro ou
  // escuro conforme o fundo — senão sai branco no amarelo
  if (b.tipo === 'botao' && corValida(c.fundo, '') && !corValida(c.texto, '')) fora.push('--q-botao-txt:' + (lum(c.fundo) > .55 ? '#14172B' : '#FFFFFF'));
  if (b.tipo === 'resultado' && corValida(c.cor, '')) fora.push('--q-botao-txt:' + (lum(c.cor) > .55 ? '#14172B' : '#FFFFFF'));
  if (corValida(c.destaque, '')) fora.push('--q-destaque-txt:' + (lum(c.destaque) > .45 ? '#14172B' : '#FFFFFF'));
  var raio = { reto:'6px', suave:'14px', redondo:'24px' }[b.raio];   // 'tema' e vazio seguem o tema
  if (raio) fora.push('--q-raio:' + raio);
  return fora.length ? ' style="' + fora.join(';') + '"' : '';
}

var SVG_CADEADO = '<svg viewBox="0 0 16 16" aria-hidden="true"><rect x="2.7" y="7" width="10.6" height="7.3" rx="1.8" fill="none" stroke="currentColor" stroke-width="1.5"/><path d="M5 7V5a3 3 0 0 1 6 0v2" fill="none" stroke="currentColor" stroke-width="1.5"/></svg>';
var SVG_ALERTA = '<svg viewBox="0 0 20 20" aria-hidden="true"><circle cx="10" cy="10" r="8.2" fill="none" stroke="currentColor" stroke-width="1.6"/><path d="M10 5.6v5.6" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/><circle cx="10" cy="14.2" r="1.1" fill="currentColor"/></svg>';
var SVG_INFO = '<svg viewBox="0 0 20 20" aria-hidden="true"><circle cx="10" cy="10" r="8.2" fill="none" stroke="currentColor" stroke-width="1.6"/><path d="M10 9v5.4" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/><circle cx="10" cy="5.9" r="1.1" fill="currentColor"/></svg>';
var SVG_CHECK = '<svg viewBox="0 0 20 20" aria-hidden="true"><circle cx="10" cy="10" r="9" fill="currentColor" opacity=".14"/><path d="m5.8 10.3 2.8 2.8 5.6-5.9" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>';
var SVG_BALAO = '<svg viewBox="0 0 20 20" aria-hidden="true"><path d="M3 3.5h14v10.2H9.2L5.4 17v-3.3H3z" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"/></svg>';
// lugar da foto que ainda não foi enviada: só na prévia, no ar a opção sai só com o texto
var SVG_PESSOA = '<svg viewBox="0 0 100 88" aria-hidden="true"><circle cx="50" cy="30" r="19" fill="currentColor"/><path d="M12 88c0-21 16-34 38-34s38 13 38 34z" fill="currentColor"/></svg>';

function injetarCss(doc){
  if (doc.getElementById('qz-css')) return;
  var s = doc.createElement('style'); s.id = 'qz-css'; s.textContent = CSS;
  (doc.head || doc.documentElement).appendChild(s);
}
function carregarFontes(doc, tema){
  var nomes = [tema.fonteTitulo, tema.fonteTexto, 'IBM Plex Mono'].filter(function(f, i, a){ return FONTES[f] || f === 'IBM Plex Mono' ? a.indexOf(f) === i : false; });
  var id = 'qz-fontes-' + nomes.join('-').replace(/\s/g, '');
  if (doc.getElementById(id)) return;
  var l = doc.createElement('link'); l.id = id; l.rel = 'stylesheet';
  l.href = 'https://fonts.googleapis.com/css2?' + nomes.map(function(f){
    return 'family=' + f.replace(/ /g, '+') + (f === 'IBM Plex Mono' ? ':wght@500;600' : ':wght@400;500;600;700;800');
  }).join('&') + '&display=swap';
  (doc.head || doc.documentElement).appendChild(l);
}

function montar(raiz, quiz, op){
  op = op || {};
  var doc = raiz.ownerDocument || document;
  var vivo = op.modo === 'vivo';
  var semMovimento = !!(doc.defaultView && doc.defaultView.matchMedia && doc.defaultView.matchMedia('(prefers-reduced-motion: reduce)').matches);
  var st = { i:0, hist:[], resp:{}, nums:{}, nome:'', timers:[], raf:0, cronoFim:0, vistas:{}, fimEnviado:false, revelado:{}, animarRev:'' };
  var tick = 0, destruido = false;

  injetarCss(doc);
  raiz.classList.add('qz');
  raiz.classList.toggle('qz-contido', !!op.contido);
  raiz.innerHTML = '<div class="qz-topo"></div><div class="qz-corpo"></div>';
  var topo = raiz.querySelector('.qz-topo'), corpo = raiz.querySelector('.qz-corpo');

  function telas(){ return (quiz && quiz.telas) || []; }
  function perfis(){ return (quiz && quiz.perfis) || []; }
  // Pré-carregamento (18/12/2026): o Instagram abre a página sozinho, sem clique (marca " NW/7" ou " NV/7" no fim do
  // navegador). Contava como pessoa e, parada, ainda ia pra oferta pelo tempo. Nada sai até o primeiro toque; se a
  // pessoa tocar, os avisos guardados saem na ordem e tudo segue normal.
  var janela = doc.defaultView, nav = (janela && janela.navigator) || {};
  var filaPre = (vivo && (doc.prerendering || /(?:Instagram|FBA[NV]|FB_IAB).* N[A-Z]\/\d+/.test(nav.userAgent || ''))) ? [] : null;
  var EV_PRE = ['pointerdown', 'touchstart', 'mousedown', 'keydown'];
  function largarPre(){
    EV_PRE.forEach(function(ev){ janela.removeEventListener(ev, soltarPre, true); });
    doc.removeEventListener('prerenderingchange', soltarPre); doc.removeEventListener('visibilitychange', aoAparecer);
  }
  function soltarPre(){
    if (!filaPre) return;
    var f = filaPre; filaPre = null; largarPre();
    f.forEach(function(x){ emitir(x[0], x[1]); });
    armarSaida();
  }
  function aoAparecer(){ if (doc.visibilityState === 'visible') soltarPre(); }
  if (filaPre){
    EV_PRE.forEach(function(ev){ janela.addEventListener(ev, soltarPre, true); });
    if (doc.prerendering) doc.addEventListener('prerenderingchange', soltarPre);
    else if (doc.visibilityState === 'hidden') doc.addEventListener('visibilitychange', aoAparecer);
  }
  function emitir(tipo, dados){
    if (!vivo || typeof op.enviar !== 'function') return;
    if (filaPre){ filaPre.push([tipo, dados]); return; }
    try { op.enviar(tipo, dados || {}); } catch (e) {}
  }
  function limparTimers(){ st.timers.forEach(clearTimeout); st.timers = []; if (st.raf) cancelAnimationFrame(st.raf); st.raf = 0; }
  function acharBloco(id){
    var ts = telas();
    for (var i = 0; i < ts.length; i++){ var b = (ts[i].blocos || []).filter(function(x){ return x.id === id; })[0]; if (b) return b; }
    return null;
  }
  function blocoDe(tipo){
    var ts = telas();
    for (var i = 0; i < ts.length; i++){ var b = (ts[i].blocos || []).filter(function(x){ return x.tipo === tipo; })[0]; if (b) return b; }
    return null;
  }
  function valorHoras(){ var b = blocoDe('numero'); return b ? (st.nums[b.id] != null ? st.nums[b.id] : b.valor) : 0; }
  function perfilCalculado(){
    var soma = {};
    telas().forEach(function(t){ (t.blocos || []).forEach(function(b){
      if (b.tipo !== 'opcoes') return;
      (st.resp[b.id] || []).forEach(function(id){
        var o = (b.ops || []).filter(function(x){ return x.id === id; })[0];
        if (o && o.perfil) soma[o.perfil] = (soma[o.perfil] || 0) + (Number(o.peso) || 1);
      });
    }); });
    var ps = perfis(), melhor = ps[0] || null, maior = 0;
    ps.forEach(function(p){ if ((soma[p.id] || 0) > maior){ maior = soma[p.id]; melhor = p; } });
    return melhor;
  }
  // A última pergunta de várias até esta tela: {marcadas} é quanto a pessoa marcou nela e {opcoes} quantas opções tinha
  function ultimaDeVarias(){
    var ts = telas(), achou = null;
    for (var i = 0; i <= st.i && i < ts.length; i++) (ts[i].blocos || []).forEach(function(b){ if (b.tipo === 'opcoes' && b.modo === 'varias') achou = b; });
    return achou;
  }
  function variaveis(){
    var g = blocoDe('grafico'), dias = g ? (Number(g.dias) || 90) : 90, horas = valorHoras(), p = perfilCalculado(), uv = ultimaDeVarias();
    return { nome: st.nome.trim() || 'Você', horas: dec(horas), dias: dias, total: num(horas * dias),
             perfil: p ? p.nome : '', n: op.n != null ? num(op.n) : '—',
             marcadas: uv ? (st.resp[uv.id] || []).length : 0, opcoes: uv ? (uv.ops || []).length : 0 };
  }
  function rico(s, extra){
    var v = variaveis();
    if (extra) for (var k0 in extra) v[k0] = extra[k0];
    return esc(s).replace(/\{(\w+)\}/g, function(m, k){ return v[k] != null ? esc(String(v[k])) : m; })
                 .replace(/\*\*([^*]+)\*\*/g, '<b>$1</b>')
                 .replace(/\*([^*]+)\*/g, '<mark>$1</mark>');
  }

  function aplicarTema(){
    var t = (quiz && quiz.tema) || {}, s = raiz.style;
    var fundo = corValida(t.fundo, '#FFFFFF'), destaque = corValida(t.destaque, '#FFE066');
    var escuro = lum(fundo) < .2;
    s.setProperty('--q-cor', corValida(t.cor, '#2340B8'));
    s.setProperty('--q-destaque', destaque);
    s.setProperty('--q-destaque-txt', lum(destaque) > .45 ? '#14172B' : '#FFFFFF');
    s.setProperty('--q-fundo', fundo);
    s.setProperty('--q-tinta', escuro ? '#F3F5FB' : '#0B1020');
    s.setProperty('--q-apoio', escuro ? (t.brilho ? '#C8C5C8' : '#A9B0C6') : '#5B6178');
    raiz.classList.toggle('qz-brilho', !!t.brilho);
    raiz.classList.toggle('qz-claro', !escuro);
    raiz.classList.toggle('qz-destaque-cor', t.destaqueEstilo === 'cor');
    s.setProperty('--q-linha', escuro ? 'rgba(255,255,255,.14)' : '#DCE1EC');
    s.setProperty('--q-suave', escuro ? 'rgba(255,255,255,.06)' : '#F2F4F9');
    s.setProperty('--q-raio', { reto:'6px', suave:'14px', redondo:'24px' }[t.raio] || '14px');
    s.setProperty('--q-alt', (Number(t.altura) || 56) + 'px');
    s.setProperty('--q-ft', '"' + (FONTES[t.fonteTitulo] ? t.fonteTitulo : 'Public Sans') + '"');
    s.setProperty('--q-fx', '"' + (FONTES[t.fonteTexto] ? t.fonteTexto : 'Public Sans') + '"');
    carregarFontes(doc, { fonteTitulo: FONTES[t.fonteTitulo] ? t.fonteTitulo : 'Public Sans', fonteTexto: FONTES[t.fonteTexto] ? t.fonteTexto : 'Public Sans' });
  }

  function ehCarga(t){ return (t.blocos || []).some(function(b){ return b.tipo === 'carregando'; }); }

  // ── revelar a resposta ──────────────────────────────────────────────────
  // Só na pergunta de várias: a pessoa marca, toca em revelar e cada opção mostra
  // se era certa. Antes de revelar o botão diz "Revelar a resposta"; depois, "Continuar".
  function revela(b){ return !!(b && b.tipo === 'opcoes' && b.modo === 'varias' && b.revelar); }
  // null = a tela não tem revelar; true/false = já revelou ou não
  function revelada(tela){
    var b = (tela.blocos || []).filter(revela)[0];
    return b ? !!st.revelado[b.id] : null;
  }
  function texto(v, padrao){ return v == null ? padrao : String(v); }
  function contaTxt(n){ return n ? '<b>' + n + '</b> ' + (n === 1 ? 'escolhido' : 'escolhidos') : 'Nenhum escolhido ainda'; }
  function revInfo(b, o, on){
    var selo = o.certa ? texto(b.seloCerta, 'Certa') : texto(b.seloErrada, '');
    var frase = o.certa ? (on ? texto(b.txtAcertou, 'Você acertou') : texto(b.txtPassou, 'Passou batido')) : (on ? texto(b.txtErrou, 'Essa não') : '');
    if (!selo.trim() && !frase.trim()) return '';
    return '<span class="qz-rev-info">' + (selo.trim() ? '<b class="qz-rev-selo">' + esc(selo) + '</b>' : '') +
      (frase.trim() ? '<small' + (o.certa && on ? ' class="qz-rev-ok"' : '') + '>' + esc(frase) + '</small>' : '') + '</span>';
  }
  function revResumo(b){
    var marc = st.resp[b.id] || [], ops = b.ops || [];
    var certas = ops.filter(function(o){ return o.certa; });
    var acertos = certas.filter(function(o){ return marc.indexOf(o.id) >= 0; }).length;
    var s = texto(b.resumo, 'Você acertou {acertos} de {certas}.');
    return s.trim() ? '<p class="qz-rev-resumo">' + rico(s, { acertos: acertos, certas: certas.length, marcadas: marc.length, total: ops.length, opcoes: ops.length }) + '</p>' : '';
  }
  // As fotos da próxima tela já vêm baixadas: no 4G a opção não aparece vazia depois do toque
  function adiantarFotos(i){
    var t = telas()[i]; if (!vivo || !t) return;
    (t.blocos || []).forEach(function(b){
      (b.tipo === 'opcoes' && b.layout === 'fotos' ? (b.ops || []).map(function(o){ return o.img; }) : b.tipo === 'imagem' ? [b.src] : [])
        .forEach(function(u){ if (u){ var im = new Image(); im.src = u; } });
    });
  }

  // ── desenho ─────────────────────────────────────────────────────────────
  function pintar(animar){
    if (destruido) return;
    limparTimers();
    aplicarTema();
    var ts = telas(), n = ts.length;
    if (!n){ topo.innerHTML = ''; corpo.innerHTML = '<p class="qz-x" style="text-align:center">Este quiz ainda não tem telas.</p>'; return; }
    if (st.i >= n) st.i = n - 1;
    var tela = ts[st.i], tema = quiz.tema || {};
    var prog = n > 1 ? st.i / (n - 1) : 1;
    // em partes: um traço por tela (o carregando não conta). Com mais de 10 vira a barra normal.
    var conta = ts.filter(function(x){ return !ehCarga(x); }).length, feitas = ts.slice(0, st.i + 1).filter(function(x){ return !ehCarga(x); }).length, partes = '';
    if (tema.progressoEstilo === 'partes' && conta <= 10) for (var k = 0; k < conta; k++) partes += '<i' + (k < feitas ? ' class="qz-on"' : '') + '></i>';
    topo.innerHTML = (tema.avatar ? '<img class="qz-avatar" src="' + esc(tema.avatar) + '" alt="">' : '') +
      '<button class="qz-voltar' + (tema.voltar !== false && st.hist.length ? '' : ' qz-oculto') + '" type="button" data-qz="voltar" aria-label="Voltar">' +
        '<svg viewBox="0 0 20 20" aria-hidden="true"><path d="M12.5 4.5 7 10l5.5 5.5" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg></button>' +
      (tema.progresso !== false ? partes ? '<div class="qz-partes" role="progressbar" aria-valuemin="0" aria-valuemax="' + conta + '" aria-valuenow="' + feitas + '">' + partes + '</div>' : '<div class="qz-progresso" role="progressbar" aria-valuemin="0" aria-valuemax="100" aria-valuenow="' + Math.round(prog * 100) + '"><i style="width:' + (prog * 100).toFixed(1) + '%"></i></div>' : '<div></div>') +
      '<div></div>';

    var blocos = tela.blocos || [], rv = revelada(tela);
    corpo.classList.toggle('qz-centro', blocos.some(function(b){ return b.tipo === 'carregando'; }));
    corpo.innerHTML = blocos.map(function(b){
      // "Aparece antes/depois de revelar" só vale numa tela que tem o revelar; sem ele, o bloco aparece sempre
      if (rv !== null && ((b.quando === 'antes' && rv) || (b.quando === 'depois' && !rv))) return '';
      var h = bloco(b, tela);
      return h ? '<div class="qz-b"' + estiloBloco(b) + '>' + h + '</div>' : '';
    }).join('') +
      ((st.i === 0 || tema.avisoTodas) && (tema.aviso || tema.empresa) ? '<div class="qz-rodape">' + (tema.aviso ? '<span>' + esc(tema.aviso) + '</span>' : '') + (tema.empresa ? '<span>' + esc(tema.empresa) + '</span>' : '') + '</div>' : '');
    if (animar && !semMovimento){ corpo.classList.remove('qz-entra'); void corpo.offsetWidth; corpo.classList.add('qz-entra'); }
    if (animar){ corpo.scrollTop = 0; if (vivo && doc.defaultView) doc.defaultView.scrollTo(0, 0); }

    var cr = blocos.filter(function(b){ return b.tipo === 'cronometro'; })[0];
    if (cr && !st.cronoFim) st.cronoFim = inicioCrono(cr);
    tickCrono();
    var cg = blocos.filter(function(b){ return b.tipo === 'carregando'; })[0];
    if (cg) rodarCarga(cg);

    adiantarFotos(st.i + 1);
    if (!st.vistas[st.i]){
      st.vistas[st.i] = 1;
      emitir('tela', { t: tela.id, i: st.i });
      if (st.i === n - 1 && !st.fimEnviado){ st.fimEnviado = true; var p = perfilCalculado(); emitir('fim', { p: p ? p.id : '' }); }
    }
  }

  function bloco(b, tela){
    var al = ' style="text-align:' + (b.alinhar === 'esquerda' ? 'left' : 'center') + '"';
    switch (b.tipo){
      case 'titulo': return '<h2 class="qz-t qz-t-' + (b.tam || 'm') + '"' + al + '>' + rico(b.txt) + '</h2>';
      case 'texto':  return '<p class="qz-x qz-x-' + (b.estilo || 'normal') + '"' + al + '>' + rico(b.txt) + '</p>';
      case 'imagem': return b.src ? '<img class="qz-img" src="' + esc(b.src) + '" alt="' + esc(b.alt || '') + '" loading="lazy" decoding="async">' : '';
      case 'espaco': return '<div style="height:' + Math.max(0, Math.min(200, Number(b.alt) || 16)) + 'px" aria-hidden="true"></div>';
      case 'prova':
        // Número real e baixo espanta mais do que convence: "0 pessoas fizeram"
        // é pior que nada. No ar, some até passar do mínimo; na prévia aparece.
        if (vivo && b.real && (op.n == null || op.n < (Number(b.minimo) || 20))) return '';
        return '<p class="qz-prova">' + esc(b.emoji || '') + ' ' + rico(b.txt) + '</p>';
      case 'botao': {
        var travado = (tela.blocos || []).some(function(x){ return x.tipo === 'campo'; }) && !st.nome.trim();
        return '<button class="' + (b.estilo === 'link' ? 'qz-link' : 'qz-botao') + '" type="button" data-qz="botao" data-bloco="' + esc(b.id) + '"' + (travado ? ' disabled' : '') + '>' + esc(b.txt) + '</button>';
      }
      case 'opcoes': {
        var marc = st.resp[b.id] || [], fotos = b.layout === 'fotos', cartoes = b.layout === 'cartoes';
        var comRevelar = revela(b), rev = comRevelar && !!st.revelado[b.id];
        var html = (b.ops || []).map(function(o, i){
          var on = marc.indexOf(o.id) >= 0, mk = '';
          var cls = 'qz-op' + (on ? ' qz-marcada' : '') + (rev ? ' qz-rev ' + (o.certa ? 'qz-rev-certa' : 'qz-rev-errada') : '');
          var info = rev ? revInfo(b, o, on) : '';
          // na hora de revelar, os cartões viram um depois do outro
          var atraso = rev && st.animarRev === b.id && !semMovimento ? ' style="--qz-i:' + i + '"' : '';
          var abre = '<button type="button" class="' + cls + '"' + atraso + ' data-qz="op" data-bloco="' + esc(b.id) + '" data-op="' + esc(o.id) + '" aria-pressed="' + on + '"' + (rev ? ' aria-disabled="true"' : '');
          if (fotos){
            // sem foto a faixa de texto aparece sempre: senão a opção ficaria sem nada escrito
            var semFaixa = b.semTexto && o.img;
            return abre + (semFaixa ? ' aria-label="' + esc(o.t) + '"' : '') + '>' +
              (o.img ? '<img class="qz-foto" src="' + esc(o.img) + '" alt="" decoding="async">' : vivo ? '' : '<span class="qz-foto qz-foto-vazia">' + SVG_PESSOA + '</span>') +
              (b.modo === 'varias' ? '<span class="qz-mk qz-mk-caixinha qz-foto-ck">' + (on ? '✓' : '') + '</span>' : '') +
              (semFaixa ? '' : '<span class="qz-foto-rot">' + esc(o.t) + '</span>') + info + '</button>';
          }
          if (cartoes){
            return abre + '>' + (b.modo === 'varias' ? '<span class="qz-mk qz-mk-circulo">' + (on ? '✓' : '') + '</span>' : '') +
              (o.emoji ? '<span class="qz-cartao-emoji" aria-hidden="true">' + esc(o.emoji) + '</span>' : '') +
              '<span class="qz-cartao-txt">' + esc(o.t) + '</span>' + info + '</button>';
          }
          if (b.marcador === 'letra') mk = '<span class="qz-mk qz-mk-letra">' + letra(i) + '</span>';
          if (b.marcador === 'bolinha') mk = '<span class="qz-mk qz-mk-bolinha"></span>';
          if (b.marcador === 'caixinha') mk = '<span class="qz-mk qz-mk-caixinha">' + (on ? '✓' : '') + '</span>';
          if (b.marcador === 'emoji') mk = '<span class="qz-mk qz-mk-emoji" aria-hidden="true">' + esc(o.emoji || '•') + '</span>';
          return abre + '>' + mk + '<span>' + esc(o.t) + '</span>' + info + '</button>';
        }).join('');
        var botaoTxt = comRevelar && !rev ? (b.botaoRevelar || 'Revelar a resposta') : (b.botao || 'Continuar');
        return '<div class="qz-ops' + (b.layout === 'grade' ? ' qz-grade' : '') + (cartoes ? ' qz-cartoes' + (Number(b.colunas) === 2 ? ' qz-cols-2' : '') : '') + (fotos ? ' qz-fotos' + (b.foto === 'pe' ? ' qz-foto-pe' : '') + (b.semTexto ? ' qz-foto-inteira' : '') : '') +
            (rev && st.animarRev === b.id && !semMovimento ? ' qz-rev-anim' : '') + '" role="group">' + html + '</div>' +
          (b.modo === 'varias' && b.contador && !rev ? '<p class="qz-conta" data-qz-conta="' + esc(b.id) + '" aria-live="polite">' + contaTxt(marc.length) + '</p>' : '') +
          (rev ? revResumo(b) : '') +
          (b.modo === 'varias' ? '<button class="qz-botao" type="button" data-qz="seguir" data-bloco="' + esc(b.id) + '"' + (marc.length ? '' : ' disabled') + '>' + esc(botaoTxt) + '</button>' : '');
      }
      case 'selo':
        return '<p class="qz-selo qz-selo-' + ({ pilula:1, cor:1, simples:1 }[b.estilo] ? b.estilo : 'pilula') + '">' + (b.icone === 'cadeado' ? SVG_CADEADO : '') + '<span>' + esc(b.txt) + '</span></p>';
      case 'comentarios': {
        var cs = (b.coms || []).filter(function(c){ return c && String(c.nome || '').trim() && String(c.txt || '').trim(); });
        if (!cs.length) return vivo ? '' : '<div class="qz-coms"><p class="qz-coms-vazio">Os comentários aparecem aqui. Sem nenhum, o bloco não sai no ar.</p></div>';
        if (b.estilo === 'whats'){
          return '<div class="qz-wa">' + (String(b.titulo || '').trim() ? '<p class="qz-wa-tit">' + esc(b.titulo) + '</p>' : '') +
            cs.map(function(c){
              return '<div class="qz-wa-bolha"><b>' + esc(c.nome) + (String(c.tempo || '').trim() ? ' · ' + esc(c.tempo) : '') + '</b><p>' + esc(c.txt) + '</p>' +
                '<span class="qz-wa-hora">' + esc(String(c.hora || '').trim()) + '<i aria-hidden="true">✓✓</i></span></div>';
            }).join('') + '</div>';
        }
        return '<div class="qz-coms"><div class="qz-coms-cab">' + SVG_BALAO + '<span><b>' + cs.length + (cs.length === 1 ? ' comentário' : ' comentários') + '</b>' + (b.titulo ? ' · ' + esc(b.titulo) : '') + '</span></div>' +
          cs.map(function(c){
            var pe = [c.tempo, Number(c.curtidas) > 0 ? num(c.curtidas) + (Number(c.curtidas) === 1 ? ' curtida' : ' curtidas') : ''].filter(Boolean).join(' · ');
            return '<div class="qz-com">' + (c.foto ? '<img class="qz-com-foto" src="' + esc(c.foto) + '" alt="" loading="lazy" decoding="async">' : '<span class="qz-com-foto" aria-hidden="true">' + esc(String(c.nome).trim().charAt(0).toUpperCase()) + '</span>') +
              '<div><p><b>' + esc(c.nome) + '</b> ' + esc(c.txt) + '</p>' + (pe ? '<small>' + esc(pe) + '</small>' : '') + '</div></div>';
          }).join('') + '</div>';
      }
      case 'numero': {
        var v = st.nums[b.id] != null ? st.nums[b.id] : b.valor;
        return '<div class="qz-num"><div class="qz-num-valor"><span data-num-v="' + esc(b.id) + '">' + dec(v) + '</span><small>' + esc(b.unidade) + '</small></div>' +
          '<div class="qz-passo"><button type="button" data-qz="menos" data-bloco="' + esc(b.id) + '" aria-label="Menos">−</button>' +
          '<input type="range" data-qz-range="' + esc(b.id) + '" min="' + (Number(b.min) || 0) + '" max="' + (Number(b.max) || 10) + '" step="' + (Number(b.passo) || 1) + '" value="' + v + '" aria-label="Valor">' +
          '<button type="button" data-qz="mais" data-bloco="' + esc(b.id) + '" aria-label="Mais">+</button></div></div>';
      }
      case 'campo':
        return '<input class="qz-campo" data-qz-nome autocomplete="given-name" placeholder="' + esc(b.placeholder) + '" value="' + esc(st.nome) + '" aria-label="' + esc(b.placeholder) + '">' +
          '<p class="qz-privado">Usamos só pra personalizar seu resultado.</p>';
      case 'cronometro':
        return '<div class="qz-crono"><div class="qz-crono-rot">' + rico(b.rotulo) + '</div><div class="qz-crono-cx">' +
          '<span><b data-qz-crono="mm">00</b><small>min</small></span><i>:</i><span><b data-qz-crono="ss">00</b><small>seg</small></span></div></div>';
      case 'resultado':
        return '<div class="qz-res">' + '<div class="qz-res-valor">' + rico(b.valor) + '</div>' +
          (String(b.legenda || '').trim() ? '<div class="qz-res-leg">' + rico(b.legenda) + '</div>' : '') +
          (String(b.selo || '').trim() ? '<span class="qz-res-selo">' + esc(b.selo) + '</span>' : '') +
          (String(b.txt || '').trim() ? '<p class="qz-res-txt">' + rico(b.txt) + '</p>' : '') + '</div>';
      case 'aviso':
        return String(b.txt || '').trim() ? '<div class="qz-aviso' + (b.estilo === 'info' ? ' qz-aviso-info' : '') + '" role="note">' + (b.estilo === 'info' ? SVG_INFO : SVG_ALERTA) + '<p>' + rico(b.txt) + '</p></div>' : '';
      case 'lista': {
        var itens = (b.itens || []).filter(function(x){ return String(x || '').trim(); });
        if (!itens.length) return vivo ? '' : '<p class="qz-lista-vazia">Os itens da lista aparecem aqui. Sem nenhum, o bloco não sai no ar.</p>';
        return (String(b.titulo || '').trim() ? '<p class="qz-lista-tit">' + rico(b.titulo) + '</p>' : '') +
          '<ul class="qz-lista">' + itens.map(function(it){ return '<li>' + SVG_CHECK + '<span>' + rico(it) + '</span></li>'; }).join('') + '</ul>';
      }
      case 'grafico':   return '<div class="qz-graf">' + grafico(b) + '</div>';
      case 'medidores': return medidores(b);
      case 'carregando':
        return '<div class="qz-carga"><div class="qz-carga-topo"><span>' + esc(b.titulo) + '</span><span data-qz-pct>0%</span></div>' +
          '<div class="qz-carga-barra"><i data-qz-barra></i></div>' +
          (b.itens || []).map(function(it){ return '<div class="qz-carga-item"><i></i><span>' + esc(it) + '</span></div>'; }).join('') + '</div>';
    }
    return '';
  }

  function grafico(b){
    var v = variaveis(), W = 400, H = 232, x0 = 30, x1 = 370, yb = 188, yt = 46;
    var gid = 'qzg' + String(b.id).replace(/[^a-z0-9]/gi, ''), grad = b.estilo !== 'tema';
    var cor = 'var(--q-cor)';
    var stops = grad ? '<stop offset="0" style="stop-color:var(--q-alerta)"/><stop offset=".5" style="stop-color:var(--q-meio)"/><stop offset="1" style="stop-color:var(--q-bom)"/>'
                     : '<stop offset="0" stop-color="' + cor + '"/><stop offset="1" stop-color="' + cor + '"/>';
    var grade = '';
    for (var k = 0; k <= 4; k++){ var y = yb - (yb - yt) * k / 4; grade += '<line x1="' + x0 + '" x2="' + x1 + '" y1="' + y + '" y2="' + y + '" style="stroke:var(--q-linha)" stroke-width="1"/>'; }
    var rotDe = esc(String(b.de || '').replace('{dias}', v.dias)), rotAte = esc(String(b.ate || '').replace('{dias}', v.dias));
    var w1 = rotDe.length * 7.4 + 18, w2 = rotAte.length * 7.4 + 18;
    function pilula(x, y, w, txt){ return txt ? '<g transform="translate(' + x + ' ' + y + ')"><rect width="' + w + '" height="24" rx="7" style="fill:var(--q-fundo);stroke:var(--q-linha)"/><text x="' + (w / 2) + '" y="16" text-anchor="middle" font-size="11.5" font-weight="700" style="fill:var(--q-tinta)">' + txt + '</text></g>' : ''; }
    return '<svg viewBox="0 0 ' + W + ' ' + H + '" role="img" aria-label="De 0 hoje até ' + esc(v.total) + ' em ' + v.dias + ' dias">' +
      '<defs><linearGradient id="' + gid + '" gradientUnits="userSpaceOnUse" x1="' + x0 + '" y1="0" x2="' + x1 + '" y2="0">' + stops + '</linearGradient></defs>' + grade +
      '<path d="M' + x0 + ' ' + yb + ' L' + x1 + ' ' + yt + ' L' + x1 + ' ' + yb + ' Z" fill="url(#' + gid + ')" opacity="' + (grad ? .26 : .12) + '"/>' +
      '<path d="M' + x0 + ' ' + yb + ' L' + x1 + ' ' + yt + '" stroke="url(#' + gid + ')" stroke-width="3" fill="none" stroke-linecap="round"/>' +
      '<circle cx="' + x0 + '" cy="' + yb + '" r="6" style="fill:' + (grad ? 'var(--q-alerta)' : cor) + ';stroke:var(--q-fundo)" stroke-width="2.5"/>' +
      '<circle cx="' + x1 + '" cy="' + yt + '" r="6" style="fill:' + (grad ? 'var(--q-bom)' : cor) + ';stroke:var(--q-fundo)" stroke-width="2.5"/>' +
      pilula(x0 - 6, yb - 38, w1, rotDe) + pilula(x1 - w2 + 6, yt - 38, w2, rotAte) +
      '<text x="' + x0 + '" y="' + (H - 16) + '" font-size="11.5" style="fill:var(--q-apoio)">0 h</text>' +
      '<text x="' + x1 + '" y="' + (H - 16) + '" font-size="11.5" text-anchor="end" style="fill:var(--q-apoio)">' + esc(v.total) + ' h</text></svg>';
  }
  function medidores(b){
    var sem = b.estilo !== 'tema';
    function card(p, cor, txt){ return '<div><div class="qz-tubo"><i style="height:' + p + '%;background:' + cor + '"></i><em style="color:' + (p >= 30 ? '#fff' : 'var(--q-apoio)') + '">' + p + '%</em></div><p>' + rico(txt) + '</p></div>'; }
    return '<div class="qz-med">' + card(10, sem ? 'var(--q-alerta)' : 'color-mix(in srgb,var(--q-cor) 40%,transparent)', b.antes) + card(100, sem ? 'var(--q-bom)' : 'var(--q-cor)', b.depois) + '</div>';
  }

  // Cronômetro que não reinicia ao recarregar: guarda a hora de fim no navegador
  function inicioCrono(b){
    var dur = (Number(b.min) || 10) * 60000;
    if (!vivo || !b.fixo) return Date.now() + dur;
    var chave = 'qz_crono_' + (quiz.id || quiz.slug || '') + '_' + b.id;
    try {
      var salvo = Number(localStorage.getItem(chave));
      if (salvo && salvo > Date.now() - 86400000) return salvo;
      var fim = Date.now() + dur; localStorage.setItem(chave, String(fim)); return fim;
    } catch (e) { return Date.now() + dur; }
  }
  function tickCrono(){
    var mm = raiz.querySelectorAll('[data-qz-crono="mm"]'); if (!mm.length) return;
    var resta = Math.max(0, st.cronoFim - Date.now());
    var m = String(Math.floor(resta / 60000)).padStart(2, '0'), s = String(Math.floor(resta / 1000) % 60).padStart(2, '0');
    Array.prototype.forEach.call(mm, function(e){ e.textContent = m; });
    Array.prototype.forEach.call(raiz.querySelectorAll('[data-qz-crono="ss"]'), function(e){ e.textContent = s; });
  }
  tick = setInterval(tickCrono, 250);

  function rodarCarga(b){
    var ms = (Number(b.seg) || 4) * 1000, t0 = performance.now();
    var itens = raiz.querySelectorAll('.qz-carga-item'), n = itens.length || 1;
    var pctEl = raiz.querySelector('[data-qz-pct]'), barra = raiz.querySelector('[data-qz-barra]');
    function passo(agora){
      if (destruido) return;
      var p = Math.min(1, (agora - t0) / ms);
      if (pctEl) pctEl.textContent = Math.round(p * 100) + '%';
      if (barra) barra.style.width = (p * 100) + '%';
      Array.prototype.forEach.call(itens, function(it, k){
        var q = Math.max(0, Math.min(1, (p - k / n) * n));
        it.querySelector('i').style.width = (q * 100) + '%';
        it.classList.toggle('qz-cheio', q >= 1);
      });
      if (p < 1){ st.raf = requestAnimationFrame(passo); return; }
      var avanca = typeof op.avancarCarga === 'function' ? op.avancarCarga() : true;
      if (avanca) st.timers.push(setTimeout(function(){ ir(st.i + 1); }, 350));
      else st.timers.push(setTimeout(function(){ pintar(false); }, 1200));
    }
    st.raf = requestAnimationFrame(passo);
  }

  // ── navegação ───────────────────────────────────────────────────────────
  function ir(i, voltando){
    var n = telas().length; if (!n) return;
    var alvo = Math.max(0, Math.min(i, n - 1));
    if (!voltando && alvo !== st.i) st.hist.push(st.i);
    st.i = alvo;
    pintar(true);
    if (typeof op.aoTela === 'function') op.aoTela(st.i);
  }
  function proximaDe(b, opId){
    var o = b && opId && (b.ops || []).filter(function(x){ return x.id === opId; })[0];
    if (o && o.pular){
      var j = -1; telas().forEach(function(t, k){ if (t.id === o.pular) j = k; });
      if (j >= 0) return j;
    }
    return st.i + 1;
  }
  // Ao sair de uma tela, registra os números que a pessoa escolheu nela
  function registrarNumeros(){
    var tela = telas()[st.i]; if (!tela) return;
    (tela.blocos || []).forEach(function(b){
      if (b.tipo !== 'numero') return;
      var v = st.nums[b.id] != null ? st.nums[b.id] : b.valor;
      st.nums[b.id] = v;
      emitir('resp', { t: tela.id, b: b.id, valor: v });
    });
  }

  function urlDestino(b){
    var p = perfilCalculado();
    var destino = String(b.porPerfil ? (p && p.url) || '' : (b.url || '')).trim();
    if (!destino) return '';
    if (!/^https?:\/\//i.test(destino)) destino = 'https://' + destino;
    var u; try { u = new URL(destino); } catch (e) { return ''; }
    new URLSearchParams(op.parametros || '').forEach(function(v, k){
      if (/^tmx_(qid|quiz|perfil)$/.test(k)) return;
      if (!u.searchParams.has(k)) u.searchParams.set(k, v);
    });
    if (op.vid) u.searchParams.set('tmx_qid', op.vid);
    if (quiz.slug) u.searchParams.set('tmx_quiz', quiz.slug);
    if (b.porPerfil && p) u.searchParams.set('tmx_perfil', p.id);
    return u.toString();
  }

  function aoClicar(e){
    var el = e.target.closest('[data-qz]'); if (!el || !raiz.contains(el)) return;
    var acao = el.getAttribute('data-qz'), b = acharBloco(el.getAttribute('data-bloco')), tela = telas()[st.i];
    if (acao === 'voltar'){ if (st.hist.length) ir(st.hist.pop(), true); return; }
    if (acao === 'op' && b){
      var id = el.getAttribute('data-op');
      if (b.modo === 'varias'){
        if (revela(b) && st.revelado[b.id]) return;   // depois de revelar a resposta fica travada
        var marc = st.resp[b.id] = st.resp[b.id] || [];
        var k = marc.indexOf(id);
        if (k >= 0) marc.splice(k, 1); else marc.push(id);
        el.classList.toggle('qz-marcada', k < 0); el.setAttribute('aria-pressed', k < 0);
        var cx = el.querySelector('.qz-mk-caixinha,.qz-mk-circulo'); if (cx) cx.textContent = k < 0 ? '✓' : '';
        Array.prototype.forEach.call(raiz.querySelectorAll('[data-qz="seguir"]'), function(x){ if (x.getAttribute('data-bloco') === b.id) x.disabled = !marc.length; });
        Array.prototype.forEach.call(raiz.querySelectorAll('[data-qz-conta]'), function(x){ if (x.getAttribute('data-qz-conta') === b.id) x.innerHTML = contaTxt(marc.length); });
      } else {
        st.resp[b.id] = [id];
        Array.prototype.forEach.call(el.parentElement.querySelectorAll('.qz-op'), function(x){
          var on = x === el; x.classList.toggle('qz-marcada', on); x.setAttribute('aria-pressed', on);
        });
        emitir('resp', { t: tela.id, b: b.id, ops: [id] });
        st.timers.push(setTimeout(function(){ ir(proximaDe(b, id)); }, semMovimento ? 120 : 320));
      }
      return;
    }
    if (acao === 'seguir' && b){
      if (revela(b) && !st.revelado[b.id]){
        // primeiro toque revela; a resposta conta aqui, quem sai depois de ver já respondeu
        if (!(st.resp[b.id] || []).length) return;
        st.revelado[b.id] = 1; st.animarRev = b.id;
        emitir('resp', { t: tela.id, b: b.id, ops: (st.resp[b.id] || []).slice() });
        pintar(false); st.animarRev = '';
        return;
      }
      if (!revela(b)) emitir('resp', { t: tela.id, b: b.id, ops: (st.resp[b.id] || []).slice() });
      ir(st.i + 1); return;
    }
    if ((acao === 'mais' || acao === 'menos') && b){
      var atual = st.nums[b.id] != null ? st.nums[b.id] : b.valor;
      var passo = Number(b.passo) || 1;
      var v = Math.max(Number(b.min) || 0, Math.min(Number(b.max) || 10, atual + (acao === 'mais' ? passo : -passo)));
      st.nums[b.id] = Math.round(v * 100) / 100;
      var r = raiz.querySelector('[data-qz-range="' + b.id + '"]'); if (r) r.value = st.nums[b.id];
      var t = raiz.querySelector('[data-num-v="' + b.id + '"]'); if (t) t.textContent = dec(st.nums[b.id]);
      return;
    }
    if (acao === 'botao' && b){
      registrarNumeros();
      if (b.acao !== 'link'){ ir(st.i + 1); return; }
      var url = urlDestino(b), p = perfilCalculado();
      if (!vivo){ if (typeof op.aoLink === 'function') op.aoLink(url, { perfil: p, bloco: b }); return; }
      if (!url) return;   // sem link configurado: no ar não há pra onde ir
      saiu = true; clearTimeout(tSaida);   // já está indo: o tempo parado não manda de novo
      emitir('clique', { t: tela.id, b: b.id, p: p ? p.id : '' });
      setTimeout(function(){ doc.defaultView.location.href = url; }, 80);
    }
  }
  function aoDigitar(e){
    var r = e.target.closest && e.target.closest('[data-qz-range]');
    if (r){ var id = r.getAttribute('data-qz-range'); st.nums[id] = Number(r.value); var t = raiz.querySelector('[data-num-v="' + id + '"]'); if (t) t.textContent = dec(st.nums[id]); }
    if (e.target.hasAttribute && e.target.hasAttribute('data-qz-nome')){
      st.nome = e.target.value;
      Array.prototype.forEach.call(corpo.querySelectorAll('[data-qz="botao"]'), function(x){ x.disabled = !st.nome.trim(); });
    }
  }
  function aoTeclar(e){
    if (e.target.hasAttribute && e.target.hasAttribute('data-qz-nome') && e.key === 'Enter' && st.nome.trim()){
      var bt = corpo.querySelector('[data-qz="botao"]'); if (bt) bt.click();
    }
  }
  raiz.addEventListener('click', aoClicar);
  raiz.addEventListener('input', aoDigitar);
  raiz.addEventListener('keydown', aoTeclar);

  // Saída (17/12/2026, pedido do Thiago): no ar, quem fica parada tempo demais ou aperta voltar vai direto pro link
  // do primeiro botão que abre link (a aula), como se tivesse tocado nele. quiz.saida = { tempo: segundos (0 = não), voltar }.
  var win = doc.defaultView, saida = (quiz && quiz.saida) || {}, saiu = false, tSaida = 0, voltarPreso = false;
  var segSaida = Number(saida.tempo) > 0 ? Math.max(10, Math.min(600, Math.round(Number(saida.tempo)))) : 0;
  function botaoDeSaida(){
    var achou = null;
    telas().forEach(function(t){ (t.blocos || []).forEach(function(b){
      if (!achou && b.tipo === 'botao' && b.acao === 'link' && (b.porPerfil || String(b.url || '').trim())) achou = b;
    }); });
    return achou;
  }
  function sair(porque){
    if (saiu || destruido || !win) return;
    var b = botaoDeSaida(), url = b ? urlDestino(b) : '';
    if (!url) return;
    saiu = true; clearTimeout(tSaida);
    var p = perfilCalculado(), t = telas()[st.i];
    emitir('clique', { t: t ? t.id : '', b: b.id, p: p ? p.id : '', s: porque });
    // replace: voltar da aula não cai de novo no quiz parado
    setTimeout(function(){ win.location.replace(url); }, 80);
  }
  function armarSaida(){
    if (!segSaida || saiu || destruido || filaPre || !ligouSaida) return;
    clearTimeout(tSaida);
    tSaida = setTimeout(function(){ sair('tempo'); }, segSaida * 1000);
  }
  // O Chrome pula, no voltar, a entrada de histórico criada sem toque da pessoa: por isso a trava nasce num toque
  // que conta como interação (no celular o pointerdown e o touchstart ainda não contam; o pointerup, o touchend e o click sim)
  function prenderVoltar(){
    if (voltarPreso || !saida.voltar || !win || !win.history || typeof win.history.pushState !== 'function') return;
    var ua = win.navigator && win.navigator.userActivation;
    if (ua && !ua.isActive) return;
    voltarPreso = true;
    try { win.history.pushState({ qzSaida: 1 }, '', win.location.href); } catch (e) {}
  }
  var EV_MEXER = ['pointerdown', 'pointerup', 'touchstart', 'touchend', 'keydown', 'click'];
  function aoMexer(){ armarSaida(); prenderVoltar(); }
  function aoVoltarNavegador(){ if (voltarPreso) sair('voltar'); }
  var ligouSaida = vivo && win && typeof win.addEventListener === 'function' && (segSaida || saida.voltar) && botaoDeSaida();
  if (ligouSaida){
    EV_MEXER.forEach(function(ev){ win.addEventListener(ev, aoMexer, { passive: true }); });
    win.addEventListener('scroll', armarSaida, { passive: true });
    win.addEventListener('popstate', aoVoltarNavegador);
    armarSaida();
  }

  emitir('ver', {});
  pintar(false);

  return {
    estado: st,
    ir: function(i, limparHistorico){ if (limparHistorico) st.hist = i > 0 ? [i - 1] : []; ir(i, !!limparHistorico); },
    atualizar: function(novo){ quiz = novo; pintar(false); },
    reiniciar: function(){ st.i = 0; st.hist = []; st.resp = {}; st.nums = {}; st.nome = ''; st.cronoFim = 0; st.vistas = {}; st.fimEnviado = false; st.revelado = {}; pintar(true); if (typeof op.aoTela === 'function') op.aoTela(0); },
    perfil: perfilCalculado,
    urlDestino: urlDestino,
    destruir: function(){
      destruido = true; limparTimers(); clearInterval(tick); clearTimeout(tSaida);
      if (filaPre){ filaPre = null; largarPre(); }
      if (ligouSaida){
        EV_MEXER.forEach(function(ev){ win.removeEventListener(ev, aoMexer); });
        win.removeEventListener('scroll', armarSaida); win.removeEventListener('popstate', aoVoltarNavegador);
      }
      raiz.removeEventListener('click', aoClicar); raiz.removeEventListener('input', aoDigitar); raiz.removeEventListener('keydown', aoTeclar);
    }
  };
}

window.QuizMotor = { montar: montar, versao: '1' };
})();
