"""Konsola web MPAGR: logowanie, pasek stanu, wykresy i rozłączanie sesji."""
from __future__ import annotations

from fastapi import APIRouter
from fastapi.responses import HTMLResponse

PAGE = r"""<!doctype html>
<html lang="pl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>MPAGR console</title>
<style>
#bulk-progress{position:sticky;top:48px;z-index:7}
tr.hot td{background:#0d2a17;color:#7ee787}
tr.blocked td,tr.blocked:hover td{background:#3a1416;color:#ffa198}
.mark{display:inline-block;margin-left:6px;padding:0 6px;border-radius:999px;font-size:10px;font-weight:700;white-space:nowrap;border:1px solid}
.mark.bad{background:#8b1e1e;border-color:#f85149;color:#fff}
.mark.warn{border-color:#d29922;color:#d29922}
.mark.info{border-color:#58a6ff;color:#58a6ff;font-weight:400}
.mark.none{border-color:#30363d;color:#8b949e;font-weight:400}
.mark.ipoe{border-color:#2dd4bf;color:#2dd4bf}
.acwrap{position:relative;display:inline-block}
.aclist{position:absolute;top:calc(100% + 4px);left:0;z-index:20;width:max-content;min-width:100%;max-width:min(560px,92vw);max-height:340px;overflow:auto;background:var(--panel);border:1px solid var(--bd);border-radius:6px;box-shadow:0 8px 24px #0009}
.aclist div{display:flex;gap:10px;align-items:baseline;padding:5px 10px;cursor:pointer;white-space:nowrap}
.aclist div.on,.aclist div:hover{background:#1f6feb33}
.aclist b{min-width:130px;font-weight:600}
.aclist span{flex:1;overflow:hidden;text-overflow:ellipsis}
.aclist small{color:var(--dim)}
.aclist p{margin:0;padding:8px 10px;color:var(--dim)}
.ifdescr{font-size:11px;color:var(--dim);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
#out a[data-lgc],#stlogins a[data-lgc]{color:var(--acc);text-decoration:none}
#out a[data-lgc]:hover,#stlogins a[data-lgc]:hover{text-decoration:underline}
#lgtab{margin-bottom:8px}
.lg-ok td{background:#2ea04326}
.lg-rejected td{background:#f8514933}
.lg-ended td{background:#d2992233}
.lgtab tbody tr.row{cursor:pointer}
.lgtab tr.det td{background:var(--panel);white-space:normal}
.lgdet{display:flex;flex-wrap:wrap;gap:6px 24px}
.lgdet span small{color:var(--dim);margin-right:6px}
.lgkey i{display:inline-block;width:10px;height:10px;border-radius:2px;margin:0 4px 0 12px}
.toplist{width:100%}
.toplist td.barc{width:45%}
.toplist .ibar i.bad{background:#f85149}
.typegrid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px}
.typecard{text-align:center;border:1px solid var(--bd);border-radius:8px;padding:10px 6px;background:var(--panel)}
.typecard.sum{border-color:#58a6ff66}
.typecard svg .dnum{fill:var(--fg);font-weight:700}
.typecard svg .dsub{fill:var(--dim);font-size:11px}
.typecard h4{margin:0 0 6px;font-size:13px}
.typecard .row{display:flex;justify-content:center;gap:6px;align-items:center;font-size:12px;margin-top:3px}
.typecard .row i{width:8px;height:8px;border-radius:2px;display:inline-block}
.typecard .row small{color:var(--dim)}
.seg{display:inline-flex;border:1px solid var(--bd);border-radius:999px;overflow:hidden}
.seg button{background:var(--panel);border:0;border-right:1px solid var(--bd);color:var(--dim);padding:5px 14px;font:inherit;cursor:pointer}
.seg button:last-child{border-right:0}
.seg button.sel{background:#1f6feb;color:#fff;font-weight:600}
.seg button b{font-weight:400;opacity:.75;margin-left:4px;font-size:11px}
.alert{padding:8px 12px;margin:8px 0;border-radius:6px;border:1px solid;font-weight:600}
.alert.bad{background:#3a1416;border-color:#f85149;color:#ffa198}
.alert.warn{border-color:#d29922;color:#d29922}
.alert.info{border-color:#58a6ff;color:#58a6ff}
.blocked-login{color:#ff7b72;font-weight:700}
/* przyciski niedostępne dla roli zalogowanego konta */
.fresh{color:var(--dim);font-size:12px;margin:2px 0 10px}
.fresh.old{color:#d29922}
body.no-term [data-act="term"],body.no-term #nav button[data-t="terminate"],
body.no-logs #nav button[data-t="logs"],body:not(.is-admin) #nav button[data-t="access"]{display:none}
.tname .mark{margin-left:0;align-self:flex-start;width:fit-content}
.bulk-bar{height:18px;background:#21262d;border-radius:5px;overflow:hidden;margin:8px 0}
.bulk-fill{height:100%;background:#238636;transition:width .3s}
:root{--bg:#0f1115;--fg:#d7dbe0;--dim:#8b949e;--acc:#58a6ff;--ok:#3fb950;--err:#f85149;--warn:#d29922;--bd:#30363d;--panel:#161b22}
*{box-sizing:border-box}
body{margin:0;font:13px/1.45 ui-monospace,SFMono-Regular,Menlo,monospace;background:var(--bg);color:var(--fg)}
header{display:flex;gap:10px;align-items:center;padding:8px 14px;border-bottom:1px solid var(--bd);
  position:sticky;top:0;background:var(--bg);z-index:8;flex-wrap:wrap}
header b{color:var(--acc);letter-spacing:.08em;font-size:14px}
nav{display:flex;gap:6px;flex-wrap:wrap;align-items:center}
nav button{background:var(--panel);border:1px solid var(--bd);color:var(--dim);
  padding:6px 14px;cursor:pointer;border-radius:999px;font:inherit;line-height:1;
  transition:color .15s,border-color .15s,background .15s}
nav button:hover{color:var(--fg);border-color:var(--acc)}
nav button.on{color:#fff;background:#1f6feb;border-color:#1f6feb;font-weight:600}
input,select{background:#0d1117;border:1px solid var(--bd);color:var(--fg);padding:4px 8px;border-radius:4px;font:inherit}
main{padding:14px;max-width:1680px}
h3{color:var(--acc);margin:14px 0 6px;font-size:12px;text-transform:uppercase;letter-spacing:.08em}
table{border-collapse:collapse;width:100%;margin:6px 0 12px;font-size:12px}
th,td{border-bottom:1px solid var(--bd);padding:4px 8px;text-align:left;vertical-align:top;white-space:pre-wrap}
th{color:var(--dim);font-weight:600}td.r,th.r{text-align:right}td.c,th.c{text-align:center}
tr.click{cursor:pointer}tr.click:hover td,tr:hover td{background:var(--panel)}
form{display:flex;flex-wrap:wrap;gap:8px;margin:6px 0 12px;align-items:center}
button.go{background:#1f6feb;border:0;color:#fff;padding:5px 12px;border-radius:4px;cursor:pointer;font:inherit}
button.ghost{background:var(--panel);border:1px solid var(--bd);color:var(--fg);padding:3px 9px;border-radius:4px;cursor:pointer;font:inherit}
button.danger{background:#8b1e1e;border:1px solid #b62324;color:#fff;padding:3px 9px;border-radius:4px;cursor:pointer;font:inherit}
button.icon{display:inline-flex;align-items:center;justify-content:center;width:26px;height:24px;padding:0;border-radius:4px;border:1px solid var(--bd);background:var(--panel);color:var(--fg);cursor:pointer}
button.icon:hover{border-color:var(--acc);color:var(--acc)}
button.icon.r:hover{border-color:var(--err);color:var(--err)}
button.icon.s:hover{border-color:var(--warn);color:var(--warn)}
button:disabled{opacity:.45;cursor:not-allowed}
button.ghost.sel{background:#1f6feb;border-color:#1f6feb;color:#fff}
pre{background:#0d1117;border:1px solid var(--bd);padding:10px;overflow:auto;border-radius:4px;max-height:340px}
.ok{color:var(--ok)}.err{color:var(--err)}.warn{color:var(--warn)}.dim{color:var(--dim)}
.kv{display:grid;grid-template-columns:250px 1fr;gap:2px 12px;margin:6px 0 12px}
.kv div:nth-child(odd){color:var(--dim)}
.acts{display:flex;gap:6px;flex-wrap:wrap;margin:8px 0;align-items:center}
.grid2{display:grid;grid-template-columns:repeat(auto-fit,minmax(340px,1fr));gap:12px}
.card{border:1px solid var(--bd);border-radius:6px;padding:10px;background:#0b0e13}
.chart .row{display:grid;grid-template-columns:minmax(140px,240px) minmax(80px,1fr) 100px;gap:10px;align-items:center;margin:5px 0;font-size:12px}
.chart .traffic{grid-column:1/-1}
.traffic-row{display:grid;grid-template-columns:minmax(220px,34%) minmax(100px,1fr) 110px;gap:12px;align-items:center;margin:7px 0}
.traffic-label{overflow-wrap:anywhere;color:var(--fg)}
.traffic-label span{display:block;color:var(--dim);font-size:10px}
.traffic-track{background:#161b22;border-radius:4px;min-width:80px}
.traffic-bar{height:16px;background:#58a6ff;border-radius:4px;min-width:2px}
.traffic-bar.p{background:#8957e5}
.traffic-value{text-align:right;white-space:nowrap;font-variant-numeric:tabular-nums}
.chart .bar{background:#1f6feb;height:12px;border-radius:3px;min-width:2px}
.chart .bar.g{background:#238636}.chart .bar.y{background:#d29922}.chart .bar.p{background:#8957e5}
.chart .lbl{color:var(--dim);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.chart .val{text-align:right;white-space:nowrap}
.log-results{white-space:pre-wrap;overflow-wrap:anywhere;max-height:65vh}
@media(max-width:800px){.traffic-row{grid-template-columns:minmax(130px,40%) minmax(60px,1fr) 85px;gap:6px}}
.tl{margin:8px 0;border:1px solid var(--bd);border-radius:6px;padding:8px;background:#0b0e13}
.axis{position:relative;height:20px;margin-left:170px;border-bottom:1px solid var(--bd)}
.axis span{position:absolute;top:0;font-size:10px;color:var(--dim);white-space:nowrap;border-left:1px solid #30363d;padding-left:3px}
.lane{display:grid;grid-template-columns:162px 1fr;gap:8px;align-items:center;margin:3px 0}
.name{color:var(--dim);font-size:11px;text-align:right;padding-right:4px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.track{position:relative;height:24px;background:#0d1117;border:1px solid #21262d;border-radius:4px;overflow:hidden}
.grid{position:absolute;top:0;bottom:0;width:1px;background:#1b222b}
.now{position:absolute;top:0;bottom:0;width:1px;background:#f0883e}
.bar2{position:absolute;top:3px;height:18px;border-radius:3px;background:#1f6feb;overflow:hidden;font-size:10px;line-height:18px;color:#fff;padding:0 4px;white-space:nowrap;cursor:pointer;min-width:2px}
.bar2.sess{background:#238636}.bar2.sess.done{background:#2d5a35}
.bar2.v4{background:#8957e5}.bar2.v6{background:#1f6feb}.bar2.v6pd{background:#2f81f7}
.bar2.band{background:#0ea5a5}.bar2.nat,.bar2.nat1n{background:#d29922;color:#0f1115}.bar2.active{outline:1px solid #3fb950}
.legend{display:flex;gap:12px;color:var(--dim);font-size:11px;margin:6px 0;flex-wrap:wrap}
.legend i{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:4px}
#toast{position:fixed;right:16px;bottom:16px;max-width:660px;background:var(--panel);border:1px solid var(--bd);border-radius:6px;padding:10px 14px;display:none;z-index:30;box-shadow:0 6px 24px #0008}
.modal{position:fixed;inset:0;background:#000a;display:none;z-index:40;padding:32px;overflow:auto}
.modal .box{background:var(--bg);border:1px solid var(--bd);border-radius:8px;max-width:1150px;margin:0 auto;padding:16px}
#login{position:fixed;inset:0;background:#0b0e13;display:none;z-index:50;align-items:center;justify-content:center}
#login .card{min-width:340px}
#login h2{margin:0 0 12px;color:var(--acc);font-size:15px}
#login input{width:100%;margin-bottom:8px}
.status{color:var(--dim);font-size:11px;display:flex;gap:10px;align-items:center}
.status b{color:var(--fg);font-weight:600}

#login{display:flex}
#login.hidden{display:none}

/* Wykresy: długi login nie rozpycha układu. */
.grid2{grid-template-columns:repeat(auto-fit,minmax(520px,1fr))}
.chart .row{display:grid;grid-template-columns:minmax(0,1.7fr) minmax(70px,2.3fr) 112px;
  gap:8px;align-items:center;margin:3px 0;font-size:11px}
.chart .lbl{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:100%}
.chart .val{white-space:nowrap;text-align:right;font-variant-numeric:tabular-nums}
@media (max-width:760px){
  .grid2{grid-template-columns:1fr}
  .chart .row{grid-template-columns:minmax(0,1.2fr) 1.4fr 92px}
}
/* Widok stats: wykres kołowy, lista interfejsów, top RX/TX. */

.trow{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1.15fr) 84px;
  gap:8px;align-items:center;margin:2px 0}
.tname{display:flex;flex-direction:column;min-width:0}
.tlogin{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-size:12px}
.tip{color:var(--dim);font-size:10px}
.tbar{background:#0d1117;border-radius:3px;height:12px;overflow:hidden}
.tbar i{display:block;height:12px;background:#1f6feb;border-radius:3px}
.tbar i.p{background:#8957e5}
.tval{text-align:right;font-size:12px}

.igroup{margin:10px 0 16px}
.ihdr{display:flex;gap:10px;align-items:center;font-size:12px;margin-bottom:5px}
.ihdr b{color:var(--acc);font-size:13px}
.ilist{display:flex;flex-direction:column;gap:2px}
.irow{display:grid;grid-template-columns:minmax(180px,320px) minmax(0,1fr) 56px;
  gap:10px;align-items:center;font-size:12px}
.irow.ifhidden{display:none}
.iname{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.ibar{height:11px;background:#0d1117;border-radius:3px;overflow:hidden}
.ibar i{display:block;height:11px;background:#0f766e;border-radius:3px}
.icount{text-align:right;font-weight:600}
button.tiny{padding:2px 9px;font-size:11px}
.trow{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1.15fr) 84px;
  gap:8px;align-items:center;margin:2px 0}
.tname{display:flex;flex-direction:column;min-width:0}
.tlogin{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-size:12px}
.tip{color:var(--dim);font-size:10px}
.tbar{background:#0d1117;border-radius:3px;height:12px;overflow:hidden}
.tbar i{display:block;height:12px;background:#1f6feb;border-radius:3px}
.tbar i.p{background:#8957e5}
.tval{text-align:right;font-size:12px}
.igroup{margin:10px 0 16px}
.ihdr{display:flex;gap:10px;align-items:center;font-size:12px;margin-bottom:5px}
.ihdr b{color:var(--acc);font-size:13px}
.ilist{display:flex;flex-direction:column;gap:2px}
.irow{display:grid;grid-template-columns:minmax(180px,320px) minmax(0,1fr) 56px;
  gap:10px;align-items:center;font-size:12px}
.irow.ifhidden{display:none}
.iname{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.ibar{height:11px;background:#0d1117;border-radius:3px;overflow:hidden}
.ibar i{display:block;height:11px;background:#0f766e;border-radius:3px}
.icount{text-align:right;font-weight:600}
button.tiny{padding:2px 9px;font-size:11px}
.ifhidden{display:none!important}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin:4px 0 8px}
.kpi{border:1px solid var(--bd);border-radius:6px;background:#0b0e13;padding:8px 12px}
.kpi .k{color:var(--dim);font-size:11px}
.kpi .v{font-size:22px;font-weight:700;white-space:nowrap}
.kpi .s{color:var(--dim);font-size:11px}
.kpi.bad .v{color:var(--err)}
.chips{display:flex;flex-wrap:wrap;gap:6px;align-items:center;margin:4px 0}
.chip{display:inline-block;border:1px solid var(--bd);border-radius:999px;padding:1px 10px;font-size:12px;white-space:nowrap}
.chip.up{border-color:#238636}.chip.down{border-color:var(--err);color:var(--err)}
.chip.warn{border-color:var(--warn);color:var(--warn)}.chip.bad{border-color:var(--err);color:#ffa198;background:#3a1416}
button.chip{background:transparent;color:var(--dim);cursor:pointer;font:inherit;font-size:12px}
button.chip.sel{color:var(--fg);border-color:var(--acc);background:#10233f}
.cols{display:flex;align-items:flex-end;gap:4px;height:150px;margin-top:6px}
.col{flex:1;display:flex;flex-direction:column;justify-content:flex-end;align-items:center;min-width:0;height:100%}
.col .n{font-size:10px;color:var(--dim)}
.col .stack{width:100%;max-width:46px;display:flex;flex-direction:column;justify-content:flex-end}
.col .stack i{display:block;width:100%;background:#1f6feb}
.col .stack i.g{background:#238636}.col .stack i.r{background:#f85149}
.col .stack i.s{background:#484f58}.col .stack i.bad{background:#f85149}
.col .x{font-size:10px;color:var(--dim);margin-top:3px;white-space:nowrap;line-height:1.25;text-align:center;height:26px}
.ifacebar{margin-top:12px}
.brow{display:grid;grid-template-columns:minmax(0,1.4fr) minmax(0,1fr) auto auto;gap:10px;padding:2px 0;border-bottom:1px solid #1c2128;font-size:12px}
.brow span{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.brow a{color:#ffa198;cursor:pointer}
.band{white-space:nowrap}.band .dl{color:var(--acc)}.band .ul{color:#a371f7;margin-left:6px}
.band.blk .dl,.band.blk .ul{color:var(--err)}
.rowacts{display:flex;flex-wrap:nowrap;gap:3px;justify-content:center}
.hs{margin-right:2px}
.loader{position:fixed;top:50%;left:50%;transform:translate(-50%,-50%);z-index:40;display:flex;flex-direction:column;align-items:center;gap:12px;padding:22px 30px;border:1px solid var(--bd);border-radius:12px;background:rgba(22,27,34,.94);box-shadow:0 10px 40px rgba(0,0,0,.5);color:var(--dim);pointer-events:none;opacity:0;animation:loader-in .2s ease .15s forwards}
.loader i{width:44px;height:44px;border-radius:50%;border:4px solid #21304a;border-top-color:var(--acc);animation:loader-spin .8s linear infinite}
th.sort{cursor:pointer;user-select:none;white-space:nowrap}
th.sort:hover{color:var(--fg)}
th.sort i{font-style:normal;display:inline-block;width:11px;text-align:center;opacity:.35}
th.sort.on{color:var(--acc)}th.sort.on i{opacity:1}
.pager{display:flex;flex-wrap:wrap;gap:4px;align-items:center;margin:6px 0}
.pager button{min-width:30px}
.pager .info{color:var(--dim);font-size:12px;margin-right:8px}
.chead{display:flex;flex-wrap:wrap;gap:8px 14px;align-items:center;border:1px solid var(--bd);border-left:4px solid var(--ok);border-radius:8px;background:#0b0e13;padding:12px 16px;margin:10px 0}
.chead.blocked{border-left-color:var(--err);background:#1d0f11}
.chead.offline{border-left-color:var(--dim)}
.chead .why{flex-basis:100%;color:#ffa198;font-size:12px}
.chead .login{font-size:18px;font-weight:700;overflow-wrap:anywhere}
.chead .meta{color:var(--dim);font-size:12px}.chead .meta b{color:var(--fg);font-weight:600}
.ccards{display:grid;grid-template-columns:repeat(auto-fit,minmax(360px,1fr));gap:12px;margin:10px 0}
.ccard{border:1px solid var(--bd);border-radius:8px;background:#0b0e13;padding:12px 14px;min-width:0}
.ccard h4{margin:0 0 8px;color:var(--acc);font-size:11px;text-transform:uppercase;letter-spacing:.08em}
.fields{display:grid;grid-template-columns:minmax(90px,max-content) minmax(0,1fr);gap:4px 14px;margin:0}
.fields dt{color:var(--dim)}.fields dd{margin:0;overflow-wrap:anywhere}
.bignum{display:grid;grid-template-columns:1fr 1fr;gap:10px}
.bignum>div{border:1px solid #21262d;border-radius:6px;padding:8px 10px;min-width:0}
.bignum .k{color:var(--dim);font-size:11px}
.bignum .v{font-size:20px;font-weight:700;white-space:nowrap}
.bignum .s{color:var(--dim);font-size:11px}
.bignum .down .v,.down-c{color:var(--acc)}.bignum .up .v,.up-c{color:#a371f7}
.meter{height:6px;background:#21262d;border-radius:3px;overflow:hidden;margin:6px 0 2px}
.meter i{display:block;height:6px;background:var(--acc);border-radius:3px}
.meter.u i{background:#a371f7}.meter.t i{background:#238636}
.speedline{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:10px}
.speedline .band{font-size:17px;font-weight:700}
.tag{display:inline-block;border:1px solid var(--bd);border-radius:999px;padding:0 8px;font-size:11px;white-space:nowrap}
.tag.ok{border-color:#238636;color:var(--ok)}.tag.diff{border-color:var(--warn);color:var(--warn)}
.fields .mark{margin-left:6px}
@media(max-width:800px){.ccards{grid-template-columns:1fr}}
.helpbtn{display:inline-flex;align-items:center;justify-content:center;width:26px;height:26px;border-radius:50%;border:1px solid var(--bd);background:var(--panel);color:var(--acc);font-weight:700;text-decoration:none}
.helpbtn:hover{border-color:var(--acc);background:#1f6feb;color:#fff}
.ifgrid{display:grid;grid-template-columns:repeat(auto-fit,minmax(430px,1fr));gap:12px;margin:6px 0 12px}
.ifcard{border:1px solid var(--bd);border-radius:8px;background:#0b0e13;padding:12px 14px;min-width:0}
.ifhead{display:flex;flex-wrap:wrap;gap:4px 14px;align-items:baseline;margin-bottom:8px}
.ifhead b{color:var(--acc);font-size:14px}
.ifhead .big{margin-left:auto;font-size:20px;font-weight:700}
.ifcard table{margin:0;table-layout:fixed}
.ifcard th,.ifcard td{padding:3px 6px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.ifcard td.barc{vertical-align:middle}
.ifcard .ibar{display:block}
@media(max-width:520px){.ifgrid{grid-template-columns:1fr}.ifcard .opt{display:none}}
@keyframes loader-spin{to{transform:rotate(360deg)}}
@keyframes loader-in{to{opacity:1}}
@media (prefers-reduced-motion:reduce){.loader i{animation-duration:2.4s}}
</style></head><body>
<header>
  <b>MPAGR</b>
  <nav id="nav">
    <button data-t="stats" class="on">Statystyki</button><button data-t="sessions">Sesje</button>
    <button data-t="client">Klient</button><button data-t="logins">Logowania</button><button data-t="timeline">Oś czasu</button>
    <button data-t="nat444">NAT444</button><button data-t="actions">Akcje</button>
    <button data-t="terminate">Rozłączanie</button><button data-t="logs">Logi</button>
    <button data-t="access">Dostępy</button>
  </nav>
  <button class="ghost" id="btn-refresh" title="wymuś nowy odczyt sesji" style="display:none">Odczytaj z routerów</button>
  <span class="status" id="hdr-status"></span>
  <span style="margin-left:auto;display:flex;gap:8px;align-items:center">
    <a class="helpbtn" id="help" href="/guide/MPAGR-dokumentacja.md#widok-statystyki" target="_blank" rel="noopener" title="Pomoc do tego widoku" aria-label="Pomoc">?</a>
    <span class="status" id="who"></span>
    <button class="ghost" id="logout" title="wyloguj">wyloguj</button>
  </span>
</header>
<main id="view"></main><div id="toast"></div>
<div class="modal" id="modal"><div class="box"><div id="mbody"></div>
<div style="margin-top:10px"><button class="ghost" onclick="closeModal()">zamknij</button></div></div></div>
<div id="login"><div class="card"><h2>MPAGR — logowanie</h2>
<form id="login-form"><input id="lu" placeholder="użytkownik" autocomplete="username">
<input id="lp" type="password" placeholder="hasło" autocomplete="current-password">
<button class="go" style="width:100%">zaloguj</button>
<div id="lerr" class="err" style="margin-top:8px"></div></form>
<div class="dim" style="margin-top:8px;font-size:11px">konto systemowe Linux (PAM) lub admin lokalny</div>
</div></div>
<script>

const GRAFANA={base:'/grafana', dash:'d-solo/mpagr-pppoe/mpagr-e28094-pppoe-per-login',
               panel:'panel-8', ds:'', ranges:['1h','6h','12h','24h','2d','7d'], def:'24h'};

function grafanaUrl(login,range){
  const q=new URLSearchParams({from:'now-'+(range||GRAFANA.def),to:'now',
    timezone:'browser',refresh:'30s',orgId:'1','var-login':login,panelId:GRAFANA.panel});
  if(GRAFANA.ds) q.set('var-DS',GRAFANA.ds);
  return GRAFANA.base+'/'+GRAFANA.dash+'?'+q.toString();
}

function loadGrafana(login){
  const box=$('#gr'); if(!box) return;
  const range=window._grRange||GRAFANA.def;
  const tabs=GRAFANA.ranges.map(r=>'<button class="ghost'+(r===range?' sel':'')+
    '" data-gr="'+r+'">'+r+'</button>').join('');
  box.innerHTML='<div class="acts"><span class="dim">Grafana:</span>'+tabs+'</div>'+
    '<iframe src="'+esc(grafanaUrl(login,range))+'" loading="lazy" '+
    'style="width:100%;height:280px;border:1px solid var(--bd);border-radius:6px;background:#0d1117"></iframe>';
  box.querySelectorAll('[data-gr]').forEach(b=>b.onclick=function(){
    window._grRange=b.dataset.gr; loadGrafana(login);});
}

const $=(s,r=document)=>(r||document).querySelector(s);
const esc=v=>(v===null||v===undefined)?'':String(v).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
const ICON={
  radius:'<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 3v9"/><path d="M6.6 6.6a8 8 0 1 0 10.8 0"/></svg>',
  ssh:'<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="6" cy="6" r="3"/><circle cx="6" cy="18" r="3"/><path d="M20 4 8.1 15.9M14.5 14.5 20 20M8.1 8.1 12 12"/></svg>',
  diag:'<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg>',
  telnet:'<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M4 5h16v12H4z"/><path d="m7 21 3-4M17 21l-3-4"/><path d="m8 10 2 2-2 2M13 14h3"/></svg>',
  time:'<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></svg>'
};

/* Kółko ładowania na środku ekranu; znika, gdy wynik zastąpi zawartość. */
const loader=text=>`<div class="loader" role="status"><i></i><span>${text||'ładowanie…'}</span></div>`;

/* HTTP */
async function api(path,opts){
  opts=opts||{};
  opts.headers=Object.assign({},opts.headers||{});
  const r=await fetch(path,opts);
  const txt=await r.text();
  let d; try{d=JSON.parse(txt);}catch(e){d={raw:txt};}
  if(r.status===401 && !path.startsWith('/ui/login')){ showLogin(); throw new Error('wymagane logowanie'); }
  if(!r.ok) throw new Error(d.detail||d.error||('HTTP '+r.status));
  return d;
}
function toast(html,kind){const t=$('#toast');t.className=kind||'';t.innerHTML=html;t.style.display='block';
  if(t._h) clearTimeout(t._h); t._h=setTimeout(()=>{t.style.display='none';},12000);}
function openModal(html){$('#mbody').innerHTML=html;$('#modal').style.display='block';}
function closeModal(){$('#modal').style.display='none';}
function flatten(obj,prefix){const out=[];
  for(const k of Object.keys(obj||{})){const v=obj[k];const n=prefix?prefix+'.'+k:k;
    if(v&&typeof v==='object'&&!Array.isArray(v)) out.push(...flatten(v,n));
    else if(Array.isArray(v)) out.push([n,v.join(', ')]);
    else out.push([n,v===null?'':v]);}
  return out;}

/* Oznaczenia sesji: blokada i różnice IPv6 między bazą a routerem */
function isBlocked(marks){
  return (marks||[]).some(m=>m.code==='blocked'&&m.level==='bad');
}
function markBadges(marks, prefix){
  return (marks||[]).filter(m=>m.code.startsWith(prefix||''))
    .map(m=>`<span class="mark ${esc(m.level)}" title="${esc(m.title)}">${esc(m.label)}</span>`)
    .join('');
}

const COLUMN_LABELS={start:'początek',stop:'koniec',ip:'IP',session_id:'ID sesji',cause:'powód zakończenia',
  duration:'czas trwania',rx:'pobrane',tx:'wysłane',nas:'NAS',active:'stan',public_ip:'publiczny IP',ports:'porty',
  framed_ip:'IP klienta',minutes:'minuty',external_ip:'zewnętrzny IP'};

function render(data,el){
  if(!data) return;
  (data.alerts||[]).forEach(m=>el.insertAdjacentHTML('beforeend',
    `<div class="alert ${esc(m.level)}">${esc(m.label)} — ${esc(m.title)}</div>`));
  if(data.summary){const s=data.summary;
    el.insertAdjacentHTML('beforeend','<h3>Podsumowanie okresu</h3><div class="kv">'+
      Object.keys(s).map(k=>`<div>${esc(k)}</div><div>${esc(s[k])}</div>`).join('')+'</div>');}
  (data.kv||[]).forEach(b=>el.insertAdjacentHTML('beforeend',
    `<h3>${esc(b.title)}</h3><div class="kv">`+
    (b.items||[]).map(p=>`<div>${esc(p[0])}</div><div>${esc(p[1])}</div>`).join('')+'</div>'));
  (data.tables||[]).forEach(t=>{
    const rows=t.rows||[]; const al=t.align||{};
    el.insertAdjacentHTML('beforeend',`<h3>${esc(t.title)} — ${rows.length}</h3>`);
    if(!rows.length){el.insertAdjacentHTML('beforeend','<p class="dim">(brak danych)</p>');return;}
    el.insertAdjacentHTML('beforeend','<table><thead><tr>'+
      t.columns.map(c=>`<th class="${al[c]==='r'?'r':(al[c]==='c'?'c':'')}">${esc(COLUMN_LABELS[c]||c)}</th>`).join('')+
      '</tr></thead><tbody>'+
          rows.map((r,n)=>{
        const hot = r.some(v=>v===true||v==='YES'||String(v).toUpperCase()==='ACTIVE');
        const marks = (t.marks||[])[n];
        return `<tr class="${isBlocked(marks)?'blocked':(hot?'hot':'')}">`+
          r.map((v,i)=>{const a=al[t.columns[i]];
            return `<td class="${a==='r'?'r':(a==='c'?'c':'')}">${esc(v)}</td>`;}).join('')+
          '</tr>';
      }).join('')+
      (t.footer?'<tr class="dim">'+t.footer.map(v=>`<td>${esc(v)}</td>`).join('')+'</tr>':'')+
      '</tbody></table>');
    if(t.note) el.insertAdjacentHTML('beforeend',`<p class="dim">${esc(t.note)}</p>`);});
  (data.notes||[]).forEach(n=>el.insertAdjacentHTML('beforeend',`<p class="dim">${esc(n)}</p>`));
  if(data.error) el.insertAdjacentHTML('beforeend',`<pre class="err">${esc(data.error)}</pre>`);
}

/* Wykresy */
/* Udział PPPoE i IPoE: razem i dla każdego routera. */
function typeDonut(name, total, ipoe, cls){
  const R=42, C=2*Math.PI*R, pppoe=total-ipoe;
  /* mały udział też musi być widoczny na pierścieniu */
  const part=!ipoe?0:!pppoe?C:Math.min(Math.max(ipoe/total*C,6),C-6);
  const ring=(color,len,off,label)=>len?`<circle r="${R}" cx="52" cy="52" fill="none" stroke="${color}" stroke-width="11" `+
    `stroke-dasharray="${len} ${C-len}" stroke-dashoffset="${-off}" transform="rotate(-90 52 52)"><title>${label}</title></circle>`:'';
  const line=(color,label,n)=>`<div class="row"><i style="background:${color}"></i>${label} <b>${n}</b>`+
    `<small>${total?(n/total*100).toFixed(1):'0.0'}%</small></div>`;
  return `<div class="typecard${cls||''}"><h4>${esc(name)}</h4><svg viewBox="0 0 104 104" width="104" height="104">`+
    (total?'':`<circle r="${R}" cx="52" cy="52" fill="none" stroke="#30363d" stroke-width="11"/>`)+
    ring('#58a6ff',C-part,0,'PPPoE: '+pppoe)+ring('#2dd4bf',part,C-part,'IPoE: '+ipoe)+
    `<text x="52" y="52" text-anchor="middle" class="dnum" style="font-size:17px">${total}</text>`+
    `<text x="52" y="67" text-anchor="middle" class="dsub">sesji</text></svg>`+
    line('#58a6ff','PPPoE',pppoe)+line('#2dd4bf','IPoE',ipoe)+'</div>';
}
function chartTypes(x){
  return '<div class="card"><h3 style="margin-top:0">Sesje PPPoE i IPoE</h3><div class="typegrid">'+
    typeDonut('Wszystkie routery', x.sessions||0, x.ipoe||0, ' sum')+
    (x.routers||[]).map(r=>typeDonut(r.name, r.sessions||0, r.ipoe||0)).join('')+'</div></div>';
}

/* Logowania z bazy RADIUS */
function fmtSpan(seconds){
  const s=Math.round(seconds), d=Math.floor(s/86400), p=n=>String(n).padStart(2,'0');
  return (d?d+'d ':'')+p(Math.floor(s%86400/3600))+':'+p(Math.floor(s%3600/60))+':'+p(s%60);
}
/* login prowadzi do diagnostyki klienta (w głównym panelu i w podglądzie /logowania) */
const loginLink=l=>l?`<a href="#" data-lgc="${esc(l)}">${esc(l)}</a>`:'<span class="dim">(pusty login)</span>';
function bindLogins(box){
  box.querySelectorAll('[data-lgc]').forEach(a=>a.onclick=ev=>{
    ev.preventDefault(); ev.stopPropagation();
    switchView('client');
    setTimeout(()=>{ const i=$('#id'); if(i){ i.value=a.dataset.lgc; $('#fcli').requestSubmit(); } },0);
  });
}

const blockBtn=l=>window._canBlock&&l&&!/^([0-9a-f]{4}[:.-]?){3}@/i.test(l)
  ?`<button type="button" class="ghost tiny" data-block="${esc(l)}">zablokuj</button>`:'';
function openBlock(login){
  window._lg=window._lg||{status:'all',days:1,limit:{events:100,top:10},q:'',every:false,auto:false};
  window._lg.tab='deny'; window._lg.prefill=login; switchView('logins');
}
function bindBlockButtons(box){
  box.querySelectorAll('[data-block]').forEach(b=>b.onclick=ev=>{ev.stopPropagation();openBlock(b.dataset.block);});
}

function topTable(rows, bad, actions){
  if(!rows.length) return '<p class="dim">brak danych</p>';
  const max=Math.max(1,...rows.map(r=>r.attempts));
  return '<table class="toplist"><thead><tr><th>login</th><th></th><th class="r">'+
    (bad?'błędne próby':'połączenia')+'</th><th></th>'+(actions?'<th></th>':'')+'</tr></thead><tbody>'+
    rows.map(r=>`<tr><td>${loginLink(r.login)}</td><td class="barc"><span class="ibar">`+
      `<i class="${bad?'bad':''}" style="width:${Math.max(1,Math.round(r.attempts/max*100))}%"></i></span></td>`+
      `<td class="r">${r.attempts}</td><td>${r.online?'<span class="mark ipoe">online</span>':''}`+
      `${r.blocked?'<span class="mark bad">zablokowany</span>':''}</td>`+
      (actions?`<td class="r">${r.blocked?'':blockBtn(r.login)}</td>`:'')+'</tr>').join('')+
    '</tbody></table>';
}

async function loginTop(st){
  const out=$('#out'), tab=st.tab;
  out.innerHTML=loader('ładowanie zestawienia…');
  try{
    const d=await api(`/radius/top?reply=${tab}&days=${st.days}&limit=${st.limit.top}`);
    if(CURRENT_VIEW!=='logins'||st.tab!==tab) return;
    out.innerHTML='<div class="card">'+topTable(d.rows, tab==='rejected', window._canBlock)+'</div>';
    bindLogins(out); bindBlockButtons(out);
  }catch(e){ out.innerHTML=`<pre class="err">${esc(e.message)}</pre>`; }
}

async function loginEvents(st, quiet){
  const out=$('#out'), seq=window._lgSeq=(window._lgSeq||0)+1;
  if(!quiet) out.innerHTML=loader('ładowanie logowań…');
  try{
    const d=await api(`/radius/events?limit=${st.limit.events}&status=${st.status}&every=${st.every}&q=${encodeURIComponent(st.q)}`);
    if(seq!==window._lgSeq||CURRENT_VIEW!=='logins'||st.tab!=='events') return;
    const label={ok:'udane',rejected:'błędne',ended:'rozłączone'};
    out.innerHTML=d.rows.length?'<table class="lgtab"><thead><tr><th>czas logowania</th><th>login</th><th>wynik</th>'+
      '<th>powód rozłączenia</th><th>router</th><th>IP</th></tr></thead><tbody>'+
      d.rows.map((r,i)=>`<tr class="row lg-${r.state}" data-i="${i}"><td>${esc(r.time||'')}</td><td>${loginLink(r.login)}</td>`+
        `<td>${label[r.state]}</td><td>${r.state==='ended'?esc(r.cause||'brak informacji'):''}</td>`+
        `<td>${esc(r.router||'')}</td><td>${esc(r.ip||'')}</td></tr>`).join('')+'</tbody></table>'
      :'<p class="dim">brak pasujących logowań</p>';
    out.querySelectorAll('tr.row').forEach(tr=>tr.onclick=()=>{
      const next=tr.nextElementSibling;
      if(next&&next.classList.contains('det')) return next.remove();
      const r=d.rows[+tr.dataset.i];
      const items=r.router===undefined
        ?[['sesja',r.state==='rejected'?'logowanie odrzucone, sesja nie powstała':'brak rekordu w radacct']]
        :[['router',r.router],['port',r.port],['IP',r.ip],['MAC',r.mac],['start sesji',r.start],
          /* trwająca sesja: czas z radacct jest nieaktualny, liczy się chwila aktualizacji */
          ...(r.stop?[['ostatnia aktualizacja',r.update],['koniec sesji',r.stop],
                      ['czas trwania',r.seconds===null||r.seconds===undefined?'':fmtSpan(r.seconds)]]
                    :[['czas aktualizacji',r.update||'brak'],['koniec sesji','trwa']]),
          ['powód rozłączenia',r.cause]];
      tr.insertAdjacentHTML('afterend','<tr class="det"><td colspan="6"><div class="lgdet">'+
        items.filter(x=>x[1]).map(x=>`<span><small>${x[0]}</small>${esc(x[1])}</span>`).join('')+
        (r.state==='rejected'?blockBtn(r.login):'')+'</div></td></tr>');
      bindBlockButtons(tr.nextElementSibling);
    });
    bindLogins(out);
  }catch(e){ out.innerHTML=`<pre class="err">${esc(e.message)}</pre>`; }
}

/* Ręczne blokady PPPoE (radius.deny_pppoe) */
function blockNote(d){
  if(!d) return 'sesja nie była rozłączana';
  if(d.status==='ok') return 'sesja rozłączona';
  if(d.status==='offline') return 'klient nie ma teraz sesji';
  return 'sesji nie rozłączono: '+(d.error||d.status);
}
async function loginDeny(st){
  const out=$('#out'), can=window._canBlock;
  const prefill=st.prefill||''; st.prefill='';
  out.innerHTML=(can?'<div class="card"><h3 style="margin-top:0">Nowa blokada</h3><form id="fdeny">'+
      `<input id="dl" placeholder="login PPPoE" size="24" maxlength="64" required value="${esc(prefill)}">`+
      '<input id="dh" placeholder="opis, np. powód blokady" size="34" maxlength="64" required>'+
      '<input id="di" placeholder="adres IP" size="30">'+
      '<label class="dim"><input type="checkbox" id="dd" checked> rozłącz trwającą sesję</label>'+
      '<button class="go">zablokuj</button></form><div class="dim" id="dhint"></div></div>':'')+
    '<form id="fdq"><input id="dq" placeholder="szukaj: login, IP, opis" size="30">'+
    (can?'<label class="dim"><input type="checkbox" id="dr" checked> po usunięciu rozłącz sesję</label>':'')+
    '</form><div id="dlist"></div>';
  const list=$('#dlist');
  let rows=[];
  const label={blocked:'<span class="mark bad">w blokadzie</span>',
    pending:'<span class="mark warn">sesja sprzed blokady</span>',offline:'<span class="dim">offline</span>'};
  const draw=()=>{
    const q=$('#dq').value.trim().toLowerCase();
    const seen=rows.filter(r=>!q||[r.login,r.ip,r.host].some(v=>String(v).toLowerCase().includes(q)));
    list.innerHTML=seen.length?`<p class="dim">Wpisów: ${seen.length}</p><table class="lgtab"><thead><tr><th>login</th>`+
      '<th>adres IP</th><th>prędkość</th><th>opis</th><th>stan</th><th></th></tr></thead><tbody>'+
      seen.map(r=>`<tr><td>${loginLink(r.login)}</td><td>${esc(r.ip)}</td><td>${esc(r.speed)}</td>`+
        `<td>${esc(r.host)}</td><td>${label[r.state]}${r.router?' <span class="dim">'+esc(r.router)+'</span>':''}</td>`+
        `<td class="r">${can?`<button type="button" class="ghost tiny" data-del="${esc(r.login)}">usuń</button>`:''}</td></tr>`).join('')+
      '</tbody></table>':'<p class="dim">brak blokad</p>';
    bindLogins(list);
    list.querySelectorAll('[data-del]').forEach(b=>b.onclick=async()=>{
      const login=b.dataset.del, drop=$('#dr').checked;
      if(!confirm(`Usunąć blokadę ${login}${drop?' i rozłączyć sesję':''}?`)) return;
      b.disabled=true;
      try{
        const d=await api(`/radius/deny?login=${encodeURIComponent(login)}&disconnect=${drop}`,{method:'DELETE'});
        toast(`Usunięto blokadę <b>${esc(d.login)}</b>; ${esc(blockNote(d.disconnect))}.`,'ok');
        await load();
      }catch(e){ b.disabled=false; toast(esc(e.message),'err'); }
    });
  };
  const load=async()=>{
    try{
      const d=await api('/radius/deny');
      if(CURRENT_VIEW!=='logins'||st.tab!=='deny') return;
      rows=d.rows; draw();
      const hint=$('#dhint');
      if(hint) hint.innerHTML=`Pula ${esc(d.network)}, prędkość ${esc(d.speed)}. Puste pole adresu oznacza pierwszy wolny.`+
        (d.in_sources?'':' <span class="err">Źródło „deny” jest wyłączone w pppoe.sources.</span>');
      if(can) api('/radius/deny/next-ip').then(n=>{ const f=$('#di'); if(f) f.placeholder=n.ip+' (pierwszy wolny)'; })
        .catch(e=>{ const h=$('#dhint'); if(h) h.textContent=e.message; });
    }catch(e){ list.innerHTML=`<pre class="err">${esc(e.message)}</pre>`; }
  };
  $('#fdq').onsubmit=ev=>ev.preventDefault();
  $('#dq').oninput=draw;
  if(can) $('#fdeny').onsubmit=async ev=>{
    ev.preventDefault();
    const btn=$('#fdeny button'); btn.disabled=true;
    try{
      const d=await api('/radius/deny',{method:'POST',headers:{'content-type':'application/json'},
        body:JSON.stringify({login:$('#dl').value.trim(),host:$('#dh').value.trim(),
          ip:$('#di').value.trim()||null,disconnect:$('#dd').checked})});
      toast(`Zablokowano <b>${esc(d.login)}</b> z adresem ${esc(d.ip)}; ${esc(blockNote(d.disconnect))}.`,'ok');
      $('#dl').value=''; $('#dh').value=''; $('#di').value='';
      await load();
    }catch(e){ toast(esc(e.message),'err'); }
    btn.disabled=false;
  };
  list.innerHTML=loader('ładowanie blokad…');
  await load();
  if(prefill&&can&&$('#dh')) $('#dh').focus();
}

/* Zestawienia w statystykach ładują się osobno, żeby nie opóźniać reszty. */
async function statsLogins(){
  const box=$('#stlogins');
  if(!box) return;
  const card=(title,tab,body)=>`<div class="card"><h3 style="margin-top:0">${title}</h3>${body}`+
    `<button type="button" class="ghost tiny" data-lgtab="${tab}">Cała lista</button></div>`;
  const bind=()=>{
    bindLogins(box);
    box.querySelectorAll('[data-lgtab]').forEach(b=>b.onclick=()=>{
      window._lg=window._lg||{status:'all',days:1,limit:{events:100,top:10},q:'',every:false,auto:false};
      window._lg.tab=b.dataset.lgtab; switchView('logins');
    });
  };
  bind();   /* poprzedni wynik widać do czasu odświeżenia */
  try{
    const [bad,good]=await Promise.all(['rejected','accepted'].map(k=>api(`/radius/top?reply=${k}&days=1&limit=10`)));
    if(!box.isConnected) return;
    box.innerHTML=window._stLogins=card('Błędne logowania dziś (top 10)','rejected',topTable(bad.rows,true))+
      card('Najczęściej łączący się dziś (top 10)','accepted',topTable(good.rows,false));
    bind();
  }catch(e){ box.innerHTML=`<p class="dim">Logowania: ${esc(e.message)}</p>`; }
}

function parseBytes(txt){
  if(txt===null||txt===undefined) return 0;
  const m=String(txt).trim().match(/^([\d.,]+)\s*(B|KiB|MiB|GiB|TiB|PiB)?/i);
  if(!m) return 0;
  const v=parseFloat(m[1].replace(',','.'))||0;
  const u=(m[2]||'B').toLowerCase();
  const mult={b:1,kib:1024,mib:1024**2,gib:1024**3,tib:1024**4,pib:1024**5}[u]||1;
  return v*mult;
}
function fmtBytes(v){
  const u=['B','KiB','MiB','GiB','TiB','PiB']; let i=0; v=Number(v)||0;
  while(v>=1024 && i<u.length-1){ v/=1024; i++; }
  return (i? v.toFixed(1):v.toFixed(0))+' '+u[i];
}
function shortLogin(l,n){
  const s=String(l||''); n=n||26;
  return s.length<=n ? s : s.slice(0,n-1)+'…';
}

function chartTop(title, rows, cls, marks){
  const items=(rows||[]).map((r,n)=>({login:String(r[0]??''), ip:String(r[1]??''),
                                  marks:(marks||[])[n]||[],
                                  value:parseBytes(r[2])}))
    .filter(x=>x.value>0).sort((a,b)=>b.value-a.value);
  const max=items.length?items[0].value:1;
  let html=`<div class="card"><h3 style="margin-top:0">${esc(title)}</h3>`;
  if(!items.length) html+='<p class="dim">brak danych</p>';
  items.slice(0,10).forEach(x=>{
    const w=Math.max(1,Math.round(x.value/max*100));
    html+=`<div class="trow">
      <div class="tname"><span class="tlogin ${isBlocked(x.marks)?'blocked-login':''}" title="${esc(x.login)}">`+
      `${esc(shortLogin(x.login,26))}</span>${markBadges(x.marks,'blocked')}<span class="tip">${esc(x.ip)}</span></div>`+
      `<div class="tbar"><i class="${cls||''}" style="width:${w}%"></i></div>`+
      `<div class="tval">${esc(fmtBytes(x.value))}</div></div>`;
  });
  return html+'</div>';
}

/* 1 sesja, 2 sesje, 5 sesji */
function plural(n,one,few,many){
  if(n===1) return one;
  const d=n%10, h=n%100;
  return d>=2&&d<=4&&(h<12||h>14)?few:many;
}

/* Osobna karta na router; długości pasków są porównywalne między kartami. */
function chartIfaceGroups(rows, perPage){
  perPage=perPage||10;
  const groups={};
  (rows||[]).forEach(r=>{
    const rn=String(r[0]??'?');
    (groups[rn]=groups[rn]||[]).push({iface:String(r[1]??'-'), n:Number(r[2])||0, rx:r[3], tx:r[4], descr:String(r[6]||'')});
  });
  const total=rn=>groups[rn].reduce((s,x)=>s+x.n,0);
  const names=Object.keys(groups).sort((a,b)=>total(b)-total(a));
  let html='<h3 title="Długość paska odpowiada liczbie sesji; skala jest taka sama na wszystkich routerach">Sesje na interfejsach</h3>';
  if(!names.length) return html+'<p class="dim">brak danych</p>';
  const max=Math.max.apply(null,[1].concat((rows||[]).map(r=>Number(r[2])||0)));
  html+='<div class="ifgrid">';
  names.forEach((rn,gi)=>{
    const list=groups[rn].sort((a,b)=>b.n-a.n);
    const sum=total(rn), id='ifg'+gi;
    html+=`<section class="ifcard"><div class="ifhead"><b>${esc(rn)}</b>`+
      `<span class="dim">${list.length} ${plural(list.length,'interfejs','interfejsy','interfejsów')} · `+
      `średnio ${Math.round(sum/list.length)} na interfejs</span>`+
      `<span class="big">${sum}<span class="dim" style="font-size:11px"> ${plural(sum,'sesja','sesje','sesji')}</span></span></div>`+
      '<table><colgroup><col style="width:34%"><col><col style="width:52px"><col class="opt" style="width:82px"><col class="opt" style="width:82px"></colgroup>'+
      '<thead><tr><th>interfejs</th><th></th><th class="r">sesje</th><th class="r opt" title="pobrane przez abonentów w bieżących sesjach">↓ pobrane</th>'+
      `<th class="r opt" title="wysłane przez abonentów w bieżących sesjach">↑ wysłane</th></tr></thead><tbody data-iflist="${id}">`;
    list.forEach((x,i)=>{
      const w=Math.max(1,Math.round(x.n/max*100));
      html+=`<tr class="${i>=perPage?'ifhidden':''}"><td title="${esc([x.iface,x.descr].filter(Boolean).join(' · '))}">${esc(shortIface(x.iface))}`+
        `${x.descr?`<div class="ifdescr">${esc(x.descr)}</div>`:''}</td>`+
        `<td class="barc"><span class="ibar"><i style="width:${w}%"></i></span></td>`+
        `<td class="r" title="${(100*x.n/sum).toFixed(1)}% sesji routera">${x.n}</td>`+
        `<td class="r opt down-c">${esc(x.rx??'-')}</td><td class="r opt up-c">${esc(x.tx??'-')}</td></tr>`;
    });
    html+='</tbody></table>'+(list.length>perPage
      ?`<button class="ghost tiny" data-ifmore="${id}" data-less="Zwiń" data-more="Pokaż wszystkie (${list.length})">Pokaż wszystkie (${list.length})</button>`:'')+
      '</section>';
  });
  return html+'</div>';
}

function chartBuckets(title, rows, labelIdx, valueIdx, cls){
  const items=(rows||[]).map(r=>({l:String(r[labelIdx]??''), v:Number(r[valueIdx])||0}));
  const max=Math.max(1, ...items.map(x=>x.v));
  let html=`<div class="card chart"><h3 style="margin-top:0">${esc(title)}</h3>`;
  items.forEach(x=>{
    const w=Math.max(1,Math.round(x.v/max*100));
    html+=`<div class="row"><div class="lbl">${esc(x.l)}</div>`+
      `<div><div class="bar ${cls||''}" style="width:${w}%"></div></div>`+
      `<div class="val">${x.v}</div></div>`;
  });
  return html+'</div>';
}

/* Pionowy wykres słupkowy; kolumna: {x, n, title, parts:[[wartość, klasa]]}. */
function columns(items){
  const sum=c=>c.parts.reduce((t,p)=>t+p[0],0);
  const max=Math.max.apply(null,[1].concat(items.map(sum)));
  return '<div class="cols">'+items.map(c=>
    `<div class="col" title="${esc(c.title)}"><span class="n">${c.n||''}</span><div class="stack">`+
    c.parts.filter(p=>p[0]>0).map(p=>
      `<i class="${p[1]||''}" style="height:${Math.max(2,Math.round(p[0]/max*95))}px"></i>`).join('')+
    `</div><span class="x">${c.x}</span></div>`).join('')+'</div>';
}

function chartActions(hours){
  hours=hours||[];
  const total=k=>hours.reduce((t,h)=>t+h[k],0);
  const items=hours.map(h=>({
    x:h.label.slice(0,2), n:(h.ok+h.err)||'',
    title:`${h.label} — OK ${h.ok}, błędy ${h.err}, pominięte ${h.skipped}`,
    parts:[[h.skipped,'s'],[h.err,'r'],[h.ok,'g']]}));
  return `<div class="card"><h3 style="margin-top:0">Akcje z ostatnich 24 godzin `+
    `<span class="dim">(<span class="ok">OK ${total('ok')}</span> · `+
    `<span class="err">błędy ${total('err')}</span> · pominięte ${total('skipped')})</span></h3>`+
    columns(items)+'</div>';
}

/* Prędkości w kbit/s zapisane jako down/up. */
function fmtKbps(v){
  const n=Number(v);
  if(!isFinite(n)) return String(v);
  if(n>=1000000) return +(n/1000000).toFixed(1)+'G';
  if(n>=1000) return +(n/1000).toFixed(1)+'M';
  return n+'k';
}
function bandParts(band){
  const m=String(band||'').match(/^\s*(\d+)\s*\/\s*(\d+)/);
  return m?[m[1],m[2]]:null;
}
function bandHtml(band,blocked){
  const p=bandParts(band);
  if(!p) return esc(band||'-');
  return `<span class="band${blocked?' blk':''}" title="${esc(band)} kbit/s (down/up)">`+
    `<span class="dl">↓${fmtKbps(p[0])}</span><span class="ul">↑${fmtKbps(p[1])}</span></span>`;
}
function fmtAge(seconds){
  if(seconds===null||seconds===undefined) return '-';
  const s=Math.round(seconds);
  return (s<120?s+' s':Math.floor(s/60)+' min '+(s%60)+' s')+' temu';
}
/* Informacja o wieku danych: sesje pochodzą z pamięci MPAGR, a nie z odczytu na żywo. */
function freshHtml(age){
  if(age===null||age===undefined) return '';
  const old=age>300;
  return `<div class="fresh${old?' old':''}" title="Dane sesji są odświeżane z routerów cyklicznie">`+
    `Dane z pamięci MPAGR, odczytane z routerów ${fmtAge(age)}. To nie jest odczyt na żywo.`+
    (old?' <b>Dane mogą być nieaktualne.</b>':'')+'</div>';
}
function shortIface(name){
  return String(name??'').replace(/virtual-?ethernet\s*/i,'VE');
}

function chartBands(bands){
  const top=(bands||[]).slice(0,11);
  const rest=(bands||[]).slice(11).reduce((t,b)=>t+b[1],0);
  const items=top.map(b=>{
    const p=bandParts(b[0]);
    const blocked=b[0]==='64/64'||b[0]==='32/32';
    return {x:p?`↓${fmtKbps(p[0])}<br>↑${fmtKbps(p[1])}`:esc(b[0]), n:b[1],
            title:`${b[0]} — ${b[1]} sesji`, parts:[[b[1],blocked?'bad':'']]};
  });
  if(rest) items.push({x:'inne',n:rest,title:`pozostałe prędkości — ${rest} sesji`,parts:[[rest,'s']]});
  return '<div class="card"><h3 style="margin-top:0" title="liczba sesji z daną prędkością na routerze">Sesje według prędkości</h3>'+
    (items.length?columns(items):'<p class="dim">brak danych</p>')+'</div>';
}

function blockedCard(table,total){
  const rows=(table&&table.rows)||[];
  let html=`<div class="card"><h3 style="margin-top:0">Klienci w blokadzie `+
    `<span class="dim">(${total})</span> `+
    (rows.length>10?'<button class="ghost tiny" data-ifmore="blk">więcej</button>':'')+
    '</h3>';
  if(!rows.length) return html+'<p class="dim">nikt nie jest zablokowany</p></div>';
  html+='<div data-iflist="blk">'+rows.map((r,i)=>
    `<div class="brow${i>=10?' ifhidden':''}" title="${esc(r[4])}">`+
    `<span><a data-act="client" data-ident="${esc(r[0])}">${esc(r[0])}</a></span>`+
    `<span class="dim">${esc(r[1])}</span><span>${bandHtml(r[2],true)}</span>`+
    `<span class="dim">${esc(r[3])}</span></div>`).join('')+'</div>';
  if(total>rows.length) html+=`<p class="dim">pokazano ${rows.length} z ${total}</p>`;
  return html+'</div>';
}

function statsSummary(d){
  const x=d.dashboard||{}, n=x.sessions||0;
  const pct=v=>n?Math.round(v/n*100)+'% sesji':'';
  const tile=(k,v,sub,cls)=>`<div class="kpi ${cls||''}"><div class="k">${k}</div>`+
    `<div class="v">${esc(v)}</div><div class="s">${esc(sub||'')}</div></div>`;
  let html='<div class="kpis">'+
    tile('Aktywne sesje',n,`routery dostępne: ${(x.routers||[]).filter(r=>r.up).length} z ${(x.routers||[]).length}`)+
    tile('IPoE',x.ipoe||0,`PPPoE: ${x.pppoe||0}`)+
    tile('W blokadzie',x.blocked||0,pct(x.blocked||0),x.blocked?'bad':'')+
    tile('IPv6 ND',x.ipv6_nd||0,pct(x.ipv6_nd||0))+
    tile('IPv6 PD',x.ipv6_pd||0,pct(x.ipv6_pd||0))+
    tile('IPv6 nieużywany',x.ipv6_unused||0,'jest w bazie, brak na routerze')+
    tile('Pobrane',x.rx||'-','łącznie w aktywnych sesjach')+
    tile('Wysłane',x.tx||'-','łącznie w aktywnych sesjach')+'</div>';
  html+='<div class="chips">'+(x.routers||[]).map(r=>
    `<span class="chip ${r.up?'up':'down'}" title="${esc(r.error||'')}">${r.up?'●':'✕'} `+
    `${esc(r.name)} · ${r.sessions}${r.ipoe?` (IPoE ${r.ipoe})`:''}</span>`).join('')+'</div>';
  html+='<div class="chips dim">'+
    `<span>ostatni odczyt ${fmtAge(x.cache_age)}</span>·`+
    `<span>przeliczono o ${esc(String(x.computed_at||'').slice(11))}</span>·`+
    `<span>zadania w kolejce: ${esc(x.jobs)}</span>·<span title="pppoe.orphan_policy">sesje spoza bazy: ${x.orphan_policy==='terminate'?'rozłączane':'tylko raport'}</span>·`+
    `<span>wersja ${esc(x.version)}</span>`+
    (x.dry_run?' <span class="chip warn">tryb testowy — akcje nie są wysyłane</span>':'')+
    (x.last_error?` <span class="chip bad" title="${esc(x.last_error)}">ostatni błąd: ${esc(String(x.last_error).slice(0,80))}</span>`:'')+
    '</div>';
  return html;
}

function drawStats(el, stats){
  const tables=stats.tables||[];
  const table=p=>tables.find(t=>String(t.title||'').toLowerCase().startsWith(p))||{};
  const rows=p=>table(p).rows||[];
  const x=stats.dashboard||{};
  el.innerHTML=statsSummary(stats)+
    '<div style="margin-top:8px">'+chartTypes(x)+'</div>'+
    '<div class="grid2" style="margin-top:12px">'+
      chartTop('Najwięcej pobranych danych (top 10)', rows('top 10 rx'), '', table('top 10 rx').marks)+
      chartTop('Najwięcej wysłanych danych (top 10)', rows('top 10 tx'), 'p', table('top 10 tx').marks)+'</div>'+
    '<div class="grid2" style="margin-top:12px" id="stlogins">'+(window._stLogins||'')+'</div>'+
    '<div class="grid2" style="margin-top:12px">'+
      chartBuckets('Czas trwania sesji', rows('uptime'), 0, 1, 'y')+
      chartActions(x.actions_24h)+'</div>'+
    '<div class="grid2" style="margin-top:12px">'+
      blockedCard(table('klienci w blokadzie'), x.blocked||0)+
      chartBands(x.bands)+'</div>'+
    chartIfaceGroups(rows('interfejsy'), 10);
  render({notes:stats.notes, error:stats.error}, el);
  statsLogins();
}

function methodButtons(r){
  const kind = String(r.router_kind || '').toLowerCase();
  const login = esc(r.username);
  const ip = esc(r.pppoe_ip);
  const router = esc(r.router || '');

  if(kind === 'accel'){
    // accel-ppp: rozłączanie tylko przez telnet.
    return `<button class="icon r" data-act="term" data-login="${login}"
      data-ip="${ip}" data-method="telnet"
      title="rozłącz przez Telnet na ${router}">${ICON.telnet}</button>`;
  }

  // NE8000: RADIUS Disconnect albo SSH cut.
  return `<button class="icon r" data-act="term" data-login="${login}"
      data-ip="${ip}" data-method="radius"
      title="RADIUS Disconnect">${ICON.radius}</button>
    <button class="icon s" data-act="term" data-login="${login}"
      data-ip="${ip}" data-method="ssh"
      title="cut access-user przez SSH na ${router}">${ICON.ssh}</button>`;
}

/* Rozłączanie */
const errText=x=>(x&&(x.error||x.reason||x.status))||'';
function resultsHtml(res){
  const rows=(res&&res.results)||[];
  const ok=rows.filter(r=>r.status==='ok').length;
  const bad=rows.filter(r=>r.status!=='ok');
  let h=`<b>${esc((res&&res.method)||'')}</b> — <span class="${bad.length?'err':'ok'}">${ok}/${rows.length} OK</span>`;
  if(rows.length) h+='<pre>'+esc(rows.map(r=>
    `${r.login||r.username} @ ${r.ip} → ${r.status}${r.nas?'  nas='+r.nas:''}`+
    `${(r.status!=='ok'&&errText(r))?'  ['+errText(r)+']':''}`).join('\n'))+'</pre>';
  if(res&&res.error) h+=`<pre class="warn">${esc(res.error)}</pre>`;
  return h;
}
function showJobResult(job){
  const res=(job&&job.result)||{};
  const bad=((res.results)||[]).filter(r=>r.status!=='ok');
  toast(resultsHtml(res),bad.length?'err':'');
  const box=document.createElement('div');
  render({kv:[{title:'Zadanie '+esc(job.id),items:[['status',job.status],['kind',job.kind],
      ['czas [ms]',job.duration_ms||'-']]}].concat(res.kv||[]),
    tables:res.tables||[],notes:res.notes||[],error:res.error},box);
  openModal(box.innerHTML);
}
async function pollJob(id,btn,quiet){
  const t0=Date.now();
  while(true){
    let job;
    try{ job=await api('/jobs/'+encodeURIComponent(id)); }
    catch(e){ if(btn)btn.disabled=false; if(!quiet) toast(`<span class="err">${esc(e.message)}</span>`,'err'); return null; }
    if(job.status==='done'||job.status==='error'){ if(btn)btn.disabled=false; if(!quiet) showJobResult(job); return job; }
    if(Date.now()-t0>180000){ if(btn)btn.disabled=false;
      if(!quiet) toast(`<span class="warn">Zadanie ${esc(id)} nadal w kolejce</span>`,'warn'); return null; }
    await sleep(1000);
  }
}
async function terminateFlow(payload,btn){
  if(!confirm(`Rozłączyć: ${payload.field}=${payload.match} (${payload.method})?`)) return;
  if(btn)btn.disabled=true;
  toast('<b>Wysłano zlecenie rozłączenia…</b>');
  let res=null;
  try{
    res=await api('/diag/terminate',{method:'POST',headers:{'content-type':'application/json'},
      body:JSON.stringify(Object.assign({},payload,{queue:true}))});
  }catch(e){
    try{
      res=await api('/diag/terminate',{method:'POST',headers:{'content-type':'application/json'},
        body:JSON.stringify(payload)});
    }catch(e2){ if(btn)btn.disabled=false; toast(`<span class="err">${esc(e2.message)}</span>`,'err'); return; }
    if(btn)btn.disabled=false; toast(resultsHtml(res),''); return;
  }
  if(res&&res.job_id){ await pollJob(res.job_id,btn); return; }
  if(btn)btn.disabled=false;
  toast(resultsHtml(res),'');
}
function bulkProgressHtml(job){
  const total=Number(job.bulk_total||job.count||0);
  const done=Number(job.bulk_done||0);
  const ok=Number(job.bulk_ok||0);
  const failed=Number(job.bulk_failed||0);
  const remaining=Number(
    job.bulk_remaining===undefined?Math.max(0,total-done):job.bulk_remaining
  );
  const pct=total?Math.min(100,Math.round(done/total*100)):0;
  const current=job.bulk_current||'-';

  return `
    <div class="card" style="margin:10px 0">
      <h3 style="margin-top:0">Rozłączanie zbiorcze — ${esc(job.status||'running')}</h3>
      <div class="dim">
        ${done} / ${total} · OK: <span class="ok">${ok}</span>
        · błędy: <span class="${failed?'err':'dim'}">${failed}</span>
        · zostało: ${remaining}
      </div>
      <div class="bulk-bar">
        <div class="bulk-fill" style="width:${pct}%;background:${failed?'#d29922':'#238636'}"></div>
      </div>
      <div class="dim">${pct}% · aktualnie: <b>${esc(current)}</b></div>
      <div class="dim" style="margin-top:6px">zadanie: ${esc(job.id||'-')}</div>
    </div>`;
}

async function pollBulkJob(jobId, container, button){
  const started=Date.now();

  while(true){
    let job;
    try{
      job=await api('/jobs/'+encodeURIComponent(jobId));
    }catch(e){
      if(button) button.disabled=false;
      toast(`<span class="err">${esc(e.message)}</span>`,'err');
      return null;
    }

    container.innerHTML=bulkProgressHtml(job);

    if(job.status==='done'||job.status==='done_with_errors'||job.status==='error'){
      if(button) button.disabled=false;

      const result=job.result||{};
      const total=Number(job.bulk_total||result.count||0);
      const ok=Number(job.bulk_ok||result.ok||0);
      const failed=Number(job.bulk_failed||result.failed||0);

      container.insertAdjacentHTML(
        'beforeend',
        `<div class="${failed?'warn':'ok'}">
          Zakończono: ${ok} OK, ${failed} błędów
          ${total?` (łącznie ${total})`:''}
        </div>`
      );

      const rows=result.results||[];
      if(rows.length){
        const bad=rows.filter(r=>
          !['ok','reported'].includes(String(r.status||''))
        );
        if(bad.length){
          container.insertAdjacentHTML(
            'beforeend',
            '<pre>'+esc(bad.map(r=>
              `${r.login||r.username||'-'} @ ${r.ip||'-'} → ${r.status}`+
              `${r.error?' ['+r.error+']':''}`
            ).join('\n'))+'</pre>'
          );
        }
      }

      toast(
        `<b>Rozłączanie zbiorcze zakończone:</b> ${ok} OK`+
        (failed?` <span class="err">${failed} błędów</span>`:''),
        failed?'err':''
      );

      return job;
    }

    if(Date.now()-started>15*60*1000){
      if(button) button.disabled=false;
      toast(
        `<span class="warn">Rozłączanie zbiorcze (zadanie ${esc(jobId)}) trwa ponad 15 minut</span>`,
        'warn'
      );
      return null;
    }

    await sleep(1000);
  }
}

async function bulkTerminate(logins,btn){
  if(!logins.length){
    toast('<span class="warn">nie zaznaczono sesji</span>','warn');
    return;
  }

  if(!confirm(`Rozłączyć ${logins.length} sesji?`)) return;

  if(btn) btn.disabled=true;

  const old=$('#bulk-progress');
  if(old) old.remove();

  const box=document.createElement('div');
  box.id='bulk-progress';
  const anchor=$('#out')||$('#view');
  anchor.parentNode.insertBefore(box,anchor);

  box.innerHTML=
    '<div class="card"><b>Tworzenie zadania zbiorczego…</b></div>';

  let response;
  try{
    response=await api('/diag/terminate/bulk',{
      method:'POST',
      headers:{'content-type':'application/json'},
      body:JSON.stringify({
        logins:logins,
        method:'auto'
      })
    });
  }catch(e){
    if(btn) btn.disabled=false;
    toast(`<span class="err">${esc(e.message)}</span>`,'err');
    return;
  }

  const jobId=response.job_id||(response.jobs||[])[0];
  if(!jobId){
    if(btn) btn.disabled=false;
    toast('<span class="err">API nie zwróciło identyfikatora zadania zbiorczego</span>','err');
    return;
  }

  await pollBulkJob(jobId,box,btn);
  refreshStatus();
}
async function routerMassTerminate(btn){
  const rn=($('#rw')&&$('#rw').value)||'';
  if(!rn){ toast('<span class="warn">wybierz router w filtrze powyżej</span>','warn'); return; }
  if(!confirm('Rozłączyć wszystkich klientów z '+rn+' (jedno logowanie)?')) return;
  if(btn) btn.disabled=true;
  try{
    const res=await api('/diag/terminate',{method:'POST',
      headers:{'content-type':'application/json'},
      body:JSON.stringify({field:'router',match:rn,method:'auto',force:true})});
    const rows=res.results||[];
    const ok=rows.filter(r=>r.status==='ok'||r.status==='reported').length;
    toast(`<b>${esc(rn)}:</b> ${ok}/${rows.length} OK <span class="dim">(metoda: ${esc(res.method||'-')})</span>`+
      (res.error?`<pre class="warn">${esc(res.error)}</pre>`:''), rows.some(r=>r.status==='error')?'err':'');
  }catch(e){ toast(`<span class="err">${esc(e.message)}</span>`,'err'); }
  finally{ if(btn) btn.disabled=false; }
}
async function showAction(id){
  let data=null;
  try{ data=await api('/diag/action/'+encodeURIComponent(id)); }
  catch(e){
    try{ const raw=await api('/actions/'+encodeURIComponent(id));
      data={kv:[{title:'Akcja '+(raw.id||id),items:flatten(raw)}]}; }
    catch(e2){ toast(`<span class="err">${esc(e2.message)}</span>`,'err'); return; }
  }
  const box=document.createElement('div'); render(data,box); openModal(box.innerHTML);
}

/* Timeline */
function axisTicks(from,to){
  const span=to-from; let step=86400000;
  if(span<=86400000) step=3600000;
  else if(span<=3*86400000) step=6*3600000;
  while(span/step>18) step*=2;
  const out=[]; let t=new Date(from); t.setMinutes(0,0,0);
  while(t.getTime()<=to){ if(t.getTime()>=from) out.push(t.getTime()); t=new Date(t.getTime()+step); }
  return out;
}
function fmtTick(ts,span){ const d=new Date(ts);
  return span<=2*86400000 ? d.toLocaleString('pl-PL',{hour:'2-digit',minute:'2-digit'})
                          : d.toLocaleDateString('pl-PL',{day:'2-digit',month:'2-digit'}); }
function fmtFull(ts){ return new Date(ts*1000).toLocaleString('pl-PL'); }
function drawTimeline(data,el){
  const from=data.from_ts*1000, to=data.to_ts*1000, span=Math.max(1,to-from);
  const pct=ts=>Math.min(100,Math.max(0,((ts*1000)-from)/span*100));
  const ticks=axisTicks(from,to);
  let html='<div class="legend">'+
    '<span><i class="bar2 sess"></i>sesja</span><span><i class="bar2 v4"></i>IPv4</span>'+
    '<span><i class="bar2 v6"></i>IPv6 ND</span><span><i class="bar2 v6pd"></i>IPv6 PD</span>'+
    '<span><i class="bar2 band"></i>prędkość</span><span><i class="bar2 nat"></i>NAT444</span></div>';
  html+='<div class="axis">'+ticks.map(t=>`<span style="left:${pct(t/1000)}%">${fmtTick(t,span)}</span>`).join('')+'</div>';
  (data.lanes||[]).forEach(lane=>{
    html+=`<div class="lane"><div class="name">${esc(lane.label)}</div><div class="track">`;
    html+=ticks.map(t=>`<div class="grid" style="left:${pct(t/1000)}%"></div>`).join('');
    html+=`<div class="now" style="left:${pct(data.to_ts)}%" title="teraz"></div>`;
    if(!(lane.bars||[]).length)
      html+='<span class="dim" style="position:absolute;left:8px;top:4px;font-size:11px">brak danych</span>';
    (lane.bars||[]).forEach(bar=>{
      const left=pct(bar.from_ts), right=pct(bar.to_ts);
      const w=Math.max(0.35,right-left);
      const info=JSON.stringify({lane:lane.label,label:bar.label,from:fmtFull(bar.from_ts),
                                 to:fmtFull(bar.to_ts),meta:bar.meta||{}});
      html+=`<div class="bar2 ${lane.css} ${bar.kind||''}" style="left:${left}%;width:${w}%"`+
        ` data-info="${esc(info)}" title="${esc((bar.label||'')+' | '+fmtFull(bar.from_ts)+' → '+fmtFull(bar.to_ts))}">`+
        `${w>5?esc(bar.label):''}</div>`;});
    html+='</div></div>';});
  el.insertAdjacentHTML('beforeend',`<div class="tl">${html}</div>`);
}

/* Widoki */
/* klucz sortowania w API, gdy inny niż nazwa pola */
const SORT_KEYS={username:'login',pppoe_ip:'ip',uptime_human:'uptime'};
const SESS_COLS=[['username','login'],['pppoe_ip','IP'],['pppoe_ip6','IPv6 /64'],
  ['pppoe_ip6_dp','IPv6 PD'],['user_group','User-Group'],['iface','interfejs'],['band','prędkość'],
  ['uptime_human','czas sesji'],['router','router'],['client_id','ID klienta'],['state','stan']];
window._ui={sessions_limit:50,sessions_sort:'uptime',sessions_direction:'asc',nat444_days:7,timeline_days:7};

/* <option> z zaznaczoną wartością domyślną; wartość spoza listy jest dopisywana. */
function options(list,selected){
  const all=list.some(o=>String(o[0])===String(selected))?list:list.concat([[selected,selected]]);
  return all.map(o=>`<option value="${esc(o[0])}"${String(o[0])===String(selected)?' selected':''}>${esc(o[1])}</option>`).join('');
}

function routerOptions(){
  return '<select id="rw" title="pokaż sesje z jednego routera"><option value="">Router: wszystkie</option>'+
    ((window._routers)||[]).map(r=>`<option value="${esc(r.name)}" title="${esc(r.host||'brak w konfiguracji')}">`+
      `${esc(r.name)}${r.sessions===undefined?'':' · '+r.sessions}</option>`).join('')+
    '</select>';
}

/* Podpowiedzi interfejsów w wyszukiwarce sesji (nazwy i opisy z routerów). */
async function ifaceList(){
  const c=window._ifaces;
  if(c&&Date.now()-c.at<60000) return c.items;
  try{
    const d=await api('/diag/interfaces');
    window._ifaces={at:Date.now(),items:d.interfaces||[]};
  }catch(e){ return []; }
  return window._ifaces.items;
}

function ifaceSuggest(){
  const input=$('#m'), field=$('#f'), box=$('#ac'), rw=$('#rw');
  let hits=[], pos=-1;
  const close=()=>{ box.hidden=true; pos=-1; };
  const pick=i=>{
    const x=hits[i];
    if(!x) return;
    input.value=shortIface(x.name);
    if(rw) rw.value=x.router;      /* ta sama nazwa bywa na kilku routerach */
    close(); window._sess.page=1; runShow(null);
  };
  const draw=()=>{
    box.innerHTML=hits.length?hits.map((x,i)=>
      `<div data-i="${i}" class="${i===pos?'on':''}" title="${esc(x.name)}"><b>${esc(shortIface(x.name))}</b>`+
      `<span>${esc(x.description)}</span><small>${esc(x.router)} · sesje: ${x.sessions}</small></div>`).join('')
      :'<p>brak pasujących interfejsów</p>';
    box.querySelectorAll('[data-i]').forEach(n=>n.onmousedown=ev=>{ev.preventDefault();pick(+n.dataset.i);});
    const on=box.querySelector('.on');
    if(on) on.scrollIntoView({block:'nearest'});
  };
  const open=async()=>{
    if(field.value!=='if') return close();
    const items=await ifaceList();
    if(field.value!=='if'||document.activeElement!==input) return;
    const text=input.value.trim().toLowerCase();
    const router=rw?rw.value:'';
    hits=items.filter(x=>(!router||x.router===router)&&
      (!text||[x.name,shortIface(x.name),x.description,x.router].join(' ').toLowerCase().includes(text))).slice(0,300);
    pos=-1; box.hidden=false; draw();
  };
  input.oninput=open;
  input.onfocus=open;
  input.onblur=close;
  input.onkeydown=ev=>{
    if(box.hidden) return;
    if(ev.key==='ArrowDown'||ev.key==='ArrowUp'){
      ev.preventDefault();
      pos=Math.max(0,Math.min(hits.length-1,pos+(ev.key==='ArrowDown'?1:-1))); draw();
    }else if(ev.key==='Enter'&&pos>=0){ ev.preventDefault(); pick(pos); }
    else if(ev.key==='Escape'||ev.key==='Enter') close();
  };
  field.onchange=()=>{
    input.value='';
    input.placeholder=field.value==='if'?'nazwa lub opis interfejsu':'fraza (puste = wszystkie)';
    close();
    if(field.value==='if') input.focus();
  };
  return close;
}

const views={
  stats: async el=>{
    el.innerHTML=loader('ładowanie statystyk…');
    const d=await api('/diag/stats');
    if(CURRENT_VIEW==='stats') drawStats(el,d);
  },
   sessions: async el=>{
    await loadRouters();           /* aktualne liczby sesji przy routerach */
    if(CURRENT_VIEW!=='sessions') return;
    el.innerHTML=`
      <form id="fsess">
        <span class="seg" id="atype">
          <button type="button" class="sel" data-type="all">Wszystkie<b></b></button>
          <button type="button" data-type="pppoe">PPPoE<b></b></button>
          <button type="button" data-type="ipoe">IPoE<b></b></button>
        </span>

        <select id="f" title="pole, w którym szukać">
          ${options([['login','Login'],['ip','Adres IP'],['mac','Adres MAC'],['client','ID klienta'],
            ['group','User-Group'],['if','Interfejs'],['ip6','Prefiks IPv6 /64'],['pd','Delegacja IPv6 (PD)'],
            ['band','Prędkość (kbit/s)'],['state','Stan sesji']],'login')}
        </select>

        <span class="acwrap"><input id="m" placeholder="fraza (puste = wszystkie)" size="30" autocomplete="off">
          <div class="aclist" id="ac" hidden></div></span>
        ${routerOptions()}

        <label class="dim">pokaż
          <select id="n">${options([[10,10],[50,50],[100,100],[200,200],[500,500],[1000,1000]],window._ui.sessions_limit)}</select>
        </label>

        <label class="dim">
          <input type="checkbox" id="auto"> auto 10 s
        </label>
        <button class="go">szukaj</button>
      </form>

      <div class="acts">
        <button type="button" class="ghost" id="select-visible">zaznacz widoczne</button>
        <button type="button" class="ghost" id="select-none">odznacz</button>
        <button type="button" class="danger" id="bulk" disabled>
          rozłącz zaznaczone
        </button>
        <span class="dim" id="selinfo">zaznaczono: 0</span>
      </div>
      <div id="out"></div>`;

    const bind=(selector,event,handler)=>{
      const node=$(selector);
      if(node) node[event]=handler;
    };

    window._sess={page:1,sort:window._ui.sessions_sort,direction:window._ui.sessions_direction,type:'all'};
    el.querySelectorAll('#atype button').forEach(b=>b.onclick=()=>{
      el.querySelectorAll('#atype button').forEach(x=>x.classList.toggle('sel',x===b));
      window._sess.type=b.dataset.type; window._sess.page=1; runShow(null);
    });
    bind('#fsess','onsubmit',ev=>{window._sess.page=1;return runShow(ev);});
    bind('#n','onchange',()=>{window._sess.page=1;runShow(null);});
    bind('#rw','onchange',()=>{window._sess.page=1;runShow(null);});
    window._ifaces=null;
    ifaceSuggest();

    bind('#select-visible','onclick',()=>{
      document.querySelectorAll('.chk').forEach(c=>{c.checked=true;});
      selUpdate();
    });

    bind('#select-none','onclick',()=>{
      document.querySelectorAll('.chk').forEach(c=>{c.checked=false;});
      selUpdate();
    });

    bind('#bulk','onclick',function(){
      bulkTerminate(selectedLogins(),this);
    });

    bind('#auto','onchange',function(){
      if(window._sessTimer){
        clearInterval(window._sessTimer);
        window._sessTimer=null;
      }
      if(this.checked){
        window._sessTimer=setInterval(()=>runShow(null),10000);
      }
    });

    return runShow(null);
  },
  
  client: async el=>{
    el.innerHTML=`<form id="fcli"><input id="id" placeholder="IP, login lub MAC" size="34" required>
      <label class="dim">dni <input id="d" type="number" value="7" min="1" max="120" style="width:74px"></label>
      <label class="dim"><input id="raw" type="checkbox"> surowe dane z routera</label>
      <button class="go">pokaż</button></form><div id="out"></div><div id="gr"></div>`;
    $('#fcli').onsubmit=runClient;
  },

  timeline: async el=>{
    el.innerHTML=`<form id="fz"><input id="id" placeholder="IP, login lub MAC" size="32" required>
      <span id="zoom"><button type="button" class="ghost" data-d="1">1d</button>
      <button type="button" class="ghost" data-d="3">3d</button>
      <button type="button" class="ghost" data-d="7">7d</button>
      <button type="button" class="ghost" data-d="30">30d</button></span>
      <input id="d" type="number" value="${window._ui.timeline_days}" min="1" max="120" style="width:74px">
      <button class="go">pokaż</button></form><div id="out"></div>`;
    $('#fz').onsubmit=runTimeline;
    const mark=()=>el.querySelectorAll('#zoom button').forEach(
      b=>b.classList.toggle('sel',b.dataset.d===$('#d').value));
    el.querySelectorAll('#zoom button').forEach(b=>b.onclick=()=>{
      $('#d').value=b.dataset.d; mark();
      if($('#id').value.trim()) runTimeline(null);
    });
    $('#d').oninput=mark;
    mark();
  },

  logins: async el=>{
    const st=window._lg=window._lg||{tab:'events',status:'all',days:1,limit:{events:100,top:10},q:'',every:false,auto:false};
    const tabs=[['events','Próby logowania'],['rejected','Błędne logowania'],['accepted','Najczęściej łączący się'],['deny','Blokady']].filter(t=>!(window._viewOnly&&t[0]==='deny'));
    if(st.tab==='deny'){
      el.innerHTML='<div class="seg" id="lgtab">'+
        tabs.map(t=>`<button type="button" data-v="${t[0]}" class="${st.tab===t[0]?'sel':''}">${t[1]}</button>`).join('')+
        '</div><div id="out"></div>';
      el.querySelectorAll('#lgtab button').forEach(b=>b.onclick=()=>{st.tab=b.dataset.v;switchView('logins');});
      return loginDeny(st);
    }
    const top=st.tab!=='events';
    el.innerHTML='<div class="seg" id="lgtab">'+
      tabs.map(t=>`<button type="button" data-v="${t[0]}" class="${st.tab===t[0]?'sel':''}">${t[1]}</button>`).join('')+'</div>'+
      '<form id="flg">'+(top
        ?`<select id="lgd">${options([['1','dziś'],['7','ostatnie 7 dni'],['30','ostatnie 30 dni']],String(st.days))}</select>`+
         `<select id="lgn">${options([['10','top 10'],['100','top 100']],String(st.limit.top))}</select>`
        :`<input id="lgq" placeholder="login, adres IP lub MAC" size="30" value="${esc(st.q)}">`+
         `<select id="lgs">${options([['all','wszystkie'],['ok','udane'],['rejected','błędne'],['ended','rozłączone']],st.status)}</select>`+
         `<select id="lgn">${options([['100','100 wpisów'],['300','300 wpisów'],['500','500 wpisów']],String(st.limit.events))}</select>`+
         `<label class="dim"><input type="checkbox" id="lge" ${st.every?'checked':''}> każda próba osobno</label>`+
         `<label class="dim"><input type="checkbox" id="lga" ${st.auto?'checked':''}> odświeżaj co 30 s</label>`)+
      '<button class="go">pokaż</button></form>'+
      (top?'':'<div class="dim lgkey"><i style="background:#2ea043"></i>udane<i style="background:#f85149"></i>błędne<i style="background:#d29922"></i>sesja zakończona</div>')+
      '<div id="out"></div>';
    el.querySelectorAll('#lgtab button').forEach(b=>b.onclick=()=>{st.tab=b.dataset.v;switchView('logins');});
    const read=()=>{
      if(top){ st.days=+$('#lgd').value; st.limit.top=+$('#lgn').value; }
      else{ st.q=$('#lgq').value.trim(); st.status=$('#lgs').value; st.limit.events=+$('#lgn').value;
            st.every=$('#lge').checked; st.auto=$('#lga').checked; }
    };
    const run=()=>top?loginTop(st):loginEvents(st);
    $('#flg').onsubmit=ev=>{ev.preventDefault();read();run();};
    el.querySelectorAll('#flg select,#flg input[type=checkbox]').forEach(n=>n.onchange=()=>{read();run();});
    if(!top){
      const timer=setInterval(()=>{
        if(CURRENT_VIEW!=='logins'||window._lgTimer!==timer) return clearInterval(timer);
        if(st.auto&&st.tab==='events'&&!document.querySelector('.lgtab tr.det')) loginEvents(st,true);
      },30000);
      window._lgTimer=timer;
    }
    return run();
  },

  access: async el=>{
    el.innerHTML=loader('ładowanie…');
    const d=await api('/auth/access');
    const tag=x=>`<span class="mark info">${esc(x)}</span>`;
    const roles=Object.entries(d.roles).map(([r,s])=>`<tr><td><b>${esc(r)}</b></td><td>${s.map(tag).join(' ')}</td></tr>`).join('');
    const scopes=Object.entries(d.scopes).map(([k,v])=>`<tr><td>${tag(k)}</td><td>${esc(v)}</td></tr>`).join('');
    const keys=d.keys.length?d.keys.map(k=>`<tr><td>${esc(k.id)}</td><td>${esc(k.team||'')}</td><td>${esc(k.role)}</td>`+
      `<td>${k.scopes.map(tag).join(' ')}</td><td>${esc(k.description)}</td>`+
      `<td>${k.enabled?'<span class="ok">aktywny</span>':'<span class="dim">wyłączony</span>'}</td></tr>`).join('')
      :'<tr><td colspan="6" class="dim">brak kluczy API</td></tr>';
    const groups=Object.entries(d.groups.role_map).map(([g,r])=>`<tr><td>${esc(g)}</td><td>${esc(r)}</td></tr>`).join('');
    const locals=d.local_users.map(u=>`<tr><td>${esc(u.user)}</td><td>${esc(u.role)}</td><td>${esc(u.team)}</td>`+
      `<td>${u.enabled?'<span class="ok">aktywne</span>':'<span class="dim">wyłączone</span>'}</td></tr>`).join('')||
      '<tr><td colspan="4" class="dim">brak kont lokalnych</td></tr>';
    el.innerHTML=(d.problems.length?'<div class="card"><h3 style="margin-top:0">Do poprawienia w konfiguracji</h3>'+
        d.problems.map(p=>`<div class="err">${esc(p)}</div>`).join('')+'</div>':'')+
      '<div class="grid2">'+
      `<div class="card"><h3 style="margin-top:0">Role</h3><table class="lgtab"><tbody>${roles}</tbody></table></div>`+
      `<div class="card"><h3 style="margin-top:0">Zakresy</h3><table class="lgtab"><tbody>${scopes}</tbody></table></div></div>`+
      `<div class="card"><h3 style="margin-top:0">Klucze API</h3><table class="lgtab"><thead><tr><th>id</th><th>zespół</th><th>rola</th>`+
      `<th>zakresy</th><th>opis</th><th>stan</th></tr></thead><tbody>${keys}</tbody></table></div>`+
      `<div class="grid2"><div class="card"><h3 style="margin-top:0">Grupy Linux a role</h3>`+
      `<table class="lgtab"><thead><tr><th>grupa</th><th>rola</th></tr></thead><tbody>${groups}</tbody></table>`+
      `<p class="dim">Bez dopasowania: rola „${esc(d.groups.default_role)}”.`+
      `${d.groups.require_group?' Wymagana grupa: '+esc(d.groups.require_group)+'.':''}</p></div>`+
      `<div class="card"><h3 style="margin-top:0">Konta lokalne</h3><table class="lgtab"><thead><tr><th>konto</th><th>rola</th>`+
      `<th>zespół</th><th>stan</th></tr></thead><tbody>${locals}</tbody></table></div></div>`;
  },

  nat444: async el=>{
    el.innerHTML=`<form id="fnat">
      <select id="nmode">
        <option value="client">po IP klienta lub loginie</option>
        <option value="find">kto miał publiczny IP i port o danej porze</option>
        <option value="lookup">wszystkie przypisania publicznego IP i portu</option>
      </select>
      <input id="ip" placeholder="IP, login albo MAC" size="28">
      <input id="pip" placeholder="publiczny IP (NATPublicAddress)" size="20">
      <input id="port" placeholder="port" size="7">
      <input id="when" placeholder="2026-10-27 11:13:00 (puste = teraz)" size="28">
      <label class="dim" id="dlab">dni <input id="d" type="number" value="${window._ui.nat444_days}" min="1" max="120" style="width:74px"></label>
      <label class="dim" id="actlab"><input id="act" type="checkbox"> tylko aktywne</label>
      <button class="go">szukaj</button></form>
      <p class="dim" id="nhint"></p><div id="out"></div>`;
    $('#fnat').onsubmit=runNat;
    $('#nmode').onchange=natModeSync;
    natModeSync();
  },

  actions: async el=>{
    el.innerHTML=`<form id="fact"><span class="chips" id="actf"></span>
      <input id="aq" placeholder="filtr: login, IP, router, błąd" size="30">
      <button class="go">odśwież</button></form><div id="out"></div>`;
    $('#fact').onsubmit=runActions;
    $('#aq').oninput=drawActions;
    return runActions(null);
  },

  terminate: async el=>{
    el.innerHTML=`<form id="fterm"><select id="f">${options([['login','Login (zawiera)'],['username','Login (dokładnie)'],
      ['ip','Adres IP'],['client','ID klienta'],['mac','Adres MAC']],'login')}</select>
      <input id="m" placeholder="fraza" size="30" required>${routerOptions()}
        <select id="mth">
          <option value="auto">metoda wg routera</option>
          <option value="telnet">Telnet (accel-ppp)</option>
          <option value="radius">RADIUS (NE8000)</option>
          <option value="ssh">SSH (NE8000)</option>
        </select>
      <label class="dim" title="wykonaj także powyżej limitu liczby sesji"><input id="fr" type="checkbox"> pomiń limit</label>
      <button class="danger">rozłącz</button></form><div id="out"></div>`;
    $('#fterm').onsubmit=runTerm;
  },

  logs: async el=>{
    const now=new Date();
    const ago=new Date(now.getTime()-3600000);
    const iso=d=>{
      const p=n=>String(n).padStart(2,'0');
      return d.getFullYear()+'-'+p(d.getMonth()+1)+'-'+p(d.getDate())+
        'T'+p(d.getHours())+':'+p(d.getMinutes());
    };
    el.innerHTML='<form id="flogs">'+
      '<label class="dim">od <input id="ls" type="datetime-local" value="'+iso(ago)+'"></label>'+
      '<label class="dim">do <input id="le" type="datetime-local" value="'+iso(now)+'"></label>'+
      '<input id="lp" placeholder="filtr tekstowy (opcjonalnie)" size="24">'+
      '<select id="lf"><option value="log">.log</option><option value="txt">.txt</option></select>'+
      '<button class="go">szukaj i wyświetl</button>'+
      '<button type="button" class="ghost" id="logs-download" disabled>pobierz wynik</button>'+
      '</form><div id="logs-summary" class="dim"></div><div id="out"></div>';
    $('#flogs').onsubmit=runLogs;
    $('#logs-download').onclick=downloadLogs;
    await runLogs(null);
  },

  log: async el=>{
    // Widok "log" przekierowuje do "logs".
    switchView("logs");
  }


};
function sortHeader(c){
  const key=SORT_KEYS[c[0]]||c[0], on=window._sess.sort===key;
  const arrow=on?(window._sess.direction==='asc'?'▲':'▼'):'↕';
  /* "asc" dla uptime to od najnowszych sesji */
  const hint=key==='uptime'?'sortuj po czasie trwania (▲ od najnowszych)':'sortuj';
  return `<th class="sort${on?' on':''}" data-sort="${key}" title="${hint}">${esc(c[1])} <i>${arrow}</i></th>`;
}

function pagerHtml(d,returned){
  const page=d.page||1, pages=d.pages||1, first=(d.offset||0)+1;
  let html=`<div class="pager"><span class="info">${returned?first+'–'+(first+returned-1):0} z ${d.count}</span>`;
  if(pages>1){
    const nums=[...new Set([1,page-2,page-1,page,page+1,page+2,pages])]
      .filter(n=>n>=1&&n<=pages).sort((a,b)=>a-b);
    const btn=(n,label,off,title)=>`<button type="button" class="ghost tiny${n===page&&!title?' sel':''}" data-page="${n}"${off?' disabled':''}${title?' title="'+title+'"':''}>${label}</button>`;
    html+=btn(page-1,'‹',page<=1,'poprzednia strona');
    let last=0;
    nums.forEach(n=>{ if(n-last>1) html+='<span class="dim">…</span>'; html+=btn(n,n); last=n; });
    html+=btn(page+1,'›',page>=pages,'następna strona');
  }
  return html+'</div>';
}

async function runShow(ev){
  if(ev&&ev.preventDefault) ev.preventDefault();

  const out=$('#out');
  if(!out) return false;

  const params={
    field:$('#f')?$('#f').value:'login',
    match:$('#m')?$('#m').value:'',
    limit:$('#n')?$('#n').value:window._ui.sessions_limit,
    sort:window._sess.sort,
    direction:window._sess.direction,
    page:window._sess.page,
    type:window._sess.type,
    include_raw:'false'
  };

  const q=new URLSearchParams(params);
  const rw=$('#rw');
  if(rw&&rw.value.trim()) q.set('router',rw.value.trim());

  const auto=$('#auto')&&$('#auto').checked;
  if(!out.innerHTML||!out.querySelector('table')){
    out.innerHTML=loader('ładowanie sesji…');
  }else if(!auto){
    out.insertAdjacentHTML('afterbegin',loader('ładowanie sesji…'));
  }

  const seq=window._sessSeq=(window._sessSeq||0)+1;
  try{
    const d=await api('/diag/sessions?'+q.toString());
    if(seq!==window._sessSeq) return false;   /* jest nowsze zapytanie */
    window._sess.page=d.page||1;
    if(d.types) document.querySelectorAll('#atype button').forEach(b=>{
      const t=b.dataset.type;
      b.querySelector('b').textContent=t==='all'?d.types.pppoe+d.types.ipoe:d.types[t];
    });
    const checked=new Set(selectedLogins());
    const rows=d.rows||[];
    const returned=d.returned===undefined?rows.length:d.returned;

    out.innerHTML=`<h3>sesje — ${d.count}</h3>`+pagerHtml(d,returned);

    (d.notes||[]).forEach(n=>{
      out.insertAdjacentHTML(
        'beforeend',`<p class="dim">${esc(n)}</p>`
      );
    });

    if(!rows.length){
      out.insertAdjacentHTML(
        'beforeend','<p class="dim">(brak danych)</p>'
      );
      selUpdate();
      return false;
    }

    let html=
      '<table><thead><tr>'+
      '<th class="c"><input type="checkbox" id="chkall"></th>'+
      SESS_COLS.map(c=>sortHeader(c)).join('')+
      '<th class="c">akcje</th></tr></thead><tbody>';

    rows.forEach(r=>{
      const selected=checked.has(r.username)?' checked':'';

      html+=
        `<tr class="${isBlocked(r.marks)?'blocked':''}"><td class="c">`+
        `<input type="checkbox" class="chk" `+
        `data-login="${esc(r.username)}"${selected}></td>`+
        SESS_COLS.map(c=>{
          let extra='';
          if(c[0]==='username')
            extra=(r.access_type==='ipoe'?'<span class="mark ipoe">IPoE</span>':'')+markBadges(r.marks,'blocked');
          else if(c[0]==='pppoe_ip6')
            extra=markBadges(r.marks,'ipv6_none_ndra')+markBadges(r.marks,'ipv6_unused_ndra')+markBadges(r.marks,'ipv6_mismatch_ndra');
          else if(c[0]==='pppoe_ip6_dp')
            extra=markBadges(r.marks,'ipv6_none_pd')+markBadges(r.marks,'ipv6_unused_pd')+markBadges(r.marks,'ipv6_mismatch_pd');
          let value=esc(r[c[0]]);
          if(c[0]==='band') value=bandHtml(r.band,isBlocked(r.marks));
          else if(c[0]==='iface') value=`<span title="${esc([r.vlan,r.iface,r.iface_descr].filter(Boolean).join(' · '))}">${esc(shortIface(r.vlan||r.iface))}</span>`;
          return `<td>${value}${extra}</td>`;
        }).join('')+
        `<td class="c"><div class="rowacts">${methodButtons(r)}`+
        `<button class="icon" data-act="client" `+
        `data-ident="${esc(r.username)}" title="karta klienta">`+
        `${ICON.diag}</button>`+
        `<button class="icon" data-act="timeline" `+
        `data-ident="${esc(r.username)}" title="oś czasu">`+
        `${ICON.time}</button></div></td></tr>`;
    });

    out.insertAdjacentHTML('beforeend',html+'</tbody></table>'+pagerHtml(d,returned));

    out.querySelectorAll('[data-page]').forEach(b=>{
      b.onclick=()=>{ window._sess.page=+b.dataset.page; runShow(null); };
    });
    out.querySelectorAll('[data-sort]').forEach(th=>{
      th.onclick=()=>{
        const s=window._sess, key=th.dataset.sort;
        if(s.sort===key) s.direction=s.direction==='asc'?'desc':'asc';
        else{ s.sort=key; s.direction='asc'; }
        s.page=1; runShow(null);
      };
    });

    const all=$('#chkall');
    if(all){
      all.onchange=()=>{
        document.querySelectorAll('.chk').forEach(c=>{
          c.checked=all.checked;
        });
        selUpdate();
      };
    }

    document.querySelectorAll('.chk').forEach(c=>{
      c.onchange=selUpdate;
    });

    selUpdate();
  }catch(e){
    out.innerHTML=`<pre class="err">${esc(e.message)}</pre>`;
  }

  return false;
}

function selectedLogins(){
  const logins=new Set();
  document.querySelectorAll('.chk:checked').forEach(c=>{
    if(c.dataset.login) logins.add(c.dataset.login);
  });
  return Array.from(logins);
}

function selUpdate(){
  const visible=Array.from(document.querySelectorAll('.chk'));
  const selected=selectedLogins().length;
  const info=$('#selinfo');
  const button=$('#bulk');
  const all=$('#chkall');

  if(info) info.textContent=`zaznaczono: ${selected} / ${visible.length}`;
  if(button) button.disabled=selected===0;
  if(all) all.checked=visible.length>0&&selected===visible.length;
}

function clientActions(session, ident){
  const kind = String(session.router_kind || '').toLowerCase();
  const login = esc(session.username || ident);
  const ip = esc(session.pppoe_ip || '');

  if(kind === 'accel'){
    return `<button class="icon r" data-act="term" data-login="${login}"
      data-ip="${ip}" data-method="telnet"
      title="rozłącz przez Telnet">${ICON.telnet}</button>
      <button class="ghost" data-act="timeline" data-ident="${login}">Oś czasu</button>`;
  }

  return `<button class="danger" data-act="term" data-login="${login}"
      data-ip="${ip}" data-method="radius">Rozłącz (RADIUS)</button>
    <button class="ghost" data-act="term" data-login="${login}"
      data-ip="${ip}" data-method="ssh">Rozłącz (SSH)</button>
    <button class="ghost" data-act="timeline" data-ident="${login}">Oś czasu</button>`;
}

async function loadGrafana(login, range){
  const box=$('#gr');
  if(!box) return;
  if(!login){ box.innerHTML=''; return; }
  box.innerHTML='<p class="dim">ładowanie wykresów Grafany…</p>';
  try{
    const d=await api('/grafana/embed/'+encodeURIComponent(login)+
                      '?range='+encodeURIComponent(range||'1d'));
    if(!d || !d.enabled || !(d.panels||[]).length){
      box.innerHTML='<p class="dim">Grafana: brak paneli w konfiguracji '+
        '(GET /grafana/panels pokaże dostępne)</p>';
      return;
    }
    const ranges=d.ranges||['1h','6h','12h','1d','2d','7d'];
    const btns=ranges.map(r=>
      '<button class="ghost'+(r===d.range?' sel':'')+'" data-gr="'+esc(r)+'">'+esc(r)+'</button>'
    ).join('');
    let html='<h3 style="margin-top:14px">Grafana <span class="dim">— '+
      esc(d.login)+' ('+esc(d.range)+')</span></h3>';
    html+='<div class="acts">'+btns+'</div><div class="grid2">';
    d.panels.forEach(p=>{
      html+='<div class="card"><div class="dim" style="margin-bottom:4px">'+
        esc(p.title||p.id)+'</div>'+
        '<iframe src="'+esc(p.iframe)+'" width="'+(p.width||460)+'" height="'+(p.height||210)+'"'+
        ' frameborder="0" loading="lazy"'+
        ' style="max-width:100%;border:1px solid #30363d;border-radius:4px"></iframe></div>';
    });
    html+='</div>';
    box.innerHTML=html;
    box.querySelectorAll('[data-gr]').forEach(btn=>{
      btn.onclick=()=>loadGrafana(login, btn.dataset.gr);
    });
  }catch(e){
    box.innerHTML='<p class="warn">Grafana: '+esc(e.message||e)+'</p>';
  }
}

const card=(title,body)=>`<section class="ccard"><h4>${esc(title)}</h4>${body}</section>`;
const fields=rows=>'<dl class="fields">'+rows.filter(Boolean).map(r=>`<dt>${esc(r[0])}</dt><dd>${r[1]}</dd>`).join('')+'</dl>';
const text=v=>(v===null||v===undefined||v===''||v==='-')?'<span class="dim">—</span>':esc(v);
const speedHtml=(pair,blocked)=>pair?bandHtml(pair[0]+'/'+pair[1],blocked):'<span class="dim">—</span>';

function meter(value,max,cls){
  if(!max) return '';
  const pct=Math.min(100,100*value/max);
  return `<div class="meter ${cls||''}"><i style="width:${pct.toFixed(1)}%"></i></div>`;
}

function speedCard(c){
  const blocked=!!c.blocked, same=c.band&&c.band_db&&c.band[0]===c.band_db[0]&&c.band[1]===c.band_db[1];
  let line='<div class="speedline">';
  if(same) line+=speedHtml(c.band,blocked)+'<span class="tag ok" title="router i baza mają tę samą prędkość">✓ zgodne z bazą</span>';
  else if(c.band&&c.band_db) line+='<span class="dim">router</span>'+speedHtml(c.band,blocked)+
    '<span class="dim">baza</span>'+speedHtml(c.band_db,blocked)+'<span class="tag diff">≠ różni się od bazy</span>';
  else if(c.band) line+=speedHtml(c.band,blocked)+'<span class="tag">brak w bazie</span>';
  else line+='<span class="dim">router nie podaje prędkości</span>'+(c.band_db?' <span class="dim">baza</span>'+speedHtml(c.band_db,blocked):'');
  line+='</div>';
  const now=(dir,i,cls,label)=>{
    const value=c.rate?c.rate[i]:null, max=c.band?c.band[i]:0;
    const share=!c.rate||!max?'':(value>1.1*max?'powyżej limitu '+fmtKbps(max):Math.round(100*value/max)+'% z '+fmtKbps(max));
    return `<div class="${dir}"><div class="k">${label}</div><div class="v">${c.rate?fmtKbps(value)+'bit/s':'—'}</div>`+
      meter(value||0,c.rate?max:0,cls)+`<div class="s">${share}</div></div>`;
  };
  let html=line+'<div class="bignum">'+now('down',0,'','↓ teraz pobiera')+now('up',1,'u','↑ teraz wysyła')+'</div>';
  if(c.rate_ipv4||c.rate_ipv6){
    const part=(label,p)=>p?[label,`<span class="down-c">↓${fmtKbps(p[0])}</span> <span class="up-c">↑${fmtKbps(p[1])}</span>`]:null;
    html+='<div style="margin-top:8px">'+fields([part('IPv4',c.rate_ipv4),part('IPv6',c.rate_ipv6)])+'</div>';
  }
  return card('Prędkość',html);
}

function trafficCard(c){
  const sum=c.rx_bytes+c.tx_bytes;
  const box=(dir,label,bytes,pkts)=>`<div class="${dir}"><div class="k">${label}</div>`+
    `<div class="v">${fmtBytes(bytes)}</div><div class="s">${Number(pkts).toLocaleString('pl-PL')} pakietów</div></div>`;
  const share=sum?`<div class="meter" style="background:#a371f7" title="udział pobierania i wysyłania">`+
    `<i style="width:${(100*c.rx_bytes/sum).toFixed(1)}%"></i></div>`:'';
  return card('Transfer w sesji','<div class="bignum">'+box('down','↓ pobrane',c.rx_bytes,c.rx_pkts)+
    box('up','↑ wysłane',c.tx_bytes,c.tx_pkts)+'</div>'+share);
}

function ipv6Html(p){
  const mark=p.mark?`<span class="mark ${esc(p.mark.level)}" title="${esc(p.mark.title)}">${esc(p.mark.label)}</span>`:'';
  let html=p.used?esc(p.used):'';
  if(p.used&&!p.mark&&p.db===p.used) html+=' <span class="tag ok" title="zgodny z bazą">✓ baza</span>';
  html+=mark;
  if(p.db&&p.db!==p.used) html+=`<div class="dim">w bazie: ${esc(p.db)}</div>`;
  if(p.released) html+=`<div class="dim">zwolniony: ${esc(p.released)}</div>`;
  return html||'<span class="dim">—</span>';
}

function limitHtml(t){
  if(!t) return null;
  if(t.unlimited) return ['limit czasu','brak limitu'];
  const bar=t.limit&&t.used!==null?meter(t.used,t.limit,'t'):'';
  return ['limit czasu',`${text(t.limit_text)}${bar}<span class="dim">wykorzystano ${esc(t.used_text)}, pozostało ${esc(t.remain_text)}</span>`];
}

function clientCardHtml(c){
  const chips=(c.ipv6||[]).filter(p=>p.mark).map(p=>`<span class="mark ${esc(p.mark.level)}" title="${esc(p.mark.title)}">${esc(p.mark.label)}</span>`).join('');
  const type=c.access_type==='ipoe'?'IPoE':'PPPoE';
  const head=`<div class="chead${c.blocked?' blocked':''}">`+
    `<span class="chip ${c.blocked?'bad':'up'}">${c.blocked?'● blokada':'● online'}</span>`+
    `<span class="login">${esc(c.login)}</span><span class="mark ${type==='IPoE'?'ipoe':'none'}">${type}</span>`+
    `<span class="meta">IP <b>${text(c.ip)}</b></span>`+
    `<span class="meta">czas sesji <b>${text(c.uptime)}</b></span>`+
    `<span class="meta">router <b>${text(c.router)}</b></span>${chips}`+
    (c.blocked?`<div class="why">Powód: ${esc(c.blocked.title)}</div>`:'')+'</div>';

  const session=card('Sesja',fields([
    ['typ dostępu',type],
    ['połączony od',text(c.connected_at)],
    ['interfejs',c.interface?`<span title="${esc(c.interface)}">${esc(shortIface(c.interface))}</span>`+
      (c.interface_descr?`<div class="ifdescr">${esc(c.interface_descr)}</div>`:''):text('')],
    ['User-Group',text(c.user_group)],
    ['stan',text(c.state)],
    c.started===null||c.started===undefined?null:['usługa w bazie',Number(c.started)?'aktywna':'<span class="err">wyłączona</span>'],
    ['ID klienta',text(c.client_id)],
    limitHtml(c.time_limit)]));
  const addresses=card('Adresy',fields([
    ['IPv4',text(c.ip)]].concat((c.ipv6||[]).map(p=>[p.label,ipv6Html(p)])).concat([
    ['MAC',text(c.mac)],
    ['NAT444',text(c.nat444)],
    c.nat1n?['NAT 1:1 / 1:N',esc(c.nat1n)]:null])));
  const customer=c.customer?card('Abonent',fields(c.customer.map(i=>[i[0],text(i[1])]))):'';
  return head+'<div class="ccards">'+speedCard(c)+trafficCard(c)+session+addresses+customer+'</div>';
}

/* Sesje jako karty; dla klienta offline te same ramki z bloków klucz-wartość. */
function drawClient(data,el){
  const cards=data.cards||[];
  el.insertAdjacentHTML('beforeend',freshHtml(data.cache_age));
  if(cards.length){
    cards.forEach(c=>el.insertAdjacentHTML('beforeend',clientCardHtml(c)));
  }else{
    (data.alerts||[]).forEach(m=>el.insertAdjacentHTML('beforeend',
      `<div class="chead offline"><span class="chip ${m.level==='bad'?'bad':'warn'}">${esc(m.label)}</span>`+
      `<span class="login">${esc(data.ident)}</span><span class="meta">${esc(m.title)}</span></div>`));
    if((data.kv||[]).length) el.insertAdjacentHTML('beforeend','<div class="ccards">'+
      data.kv.map(b=>card(b.title,fields((b.items||[]).map(i=>[i[0],text(i[1])])))).join('')+'</div>');
  }
  el.insertAdjacentHTML('beforeend','<div id="act"></div>');
  const rest=document.createElement('div');
  el.appendChild(rest);
  render({tables:data.tables,notes:data.notes,error:data.error},rest);
}

async function runClient(ev){
  if(ev&&ev.preventDefault) ev.preventDefault();
  const idInput=$('#id'), output=$('#out');
  if(!idInput||!output) return false;

  const ident=idInput.value.trim();
  if(!ident){ output.innerHTML='<p class="warn">Podaj login lub IP.</p>'; return false; }

  const q=new URLSearchParams({
    days: $('#d') ? $('#d').value : '7',
    include_raw: $('#raw') ? String($('#raw').checked) : 'false'
  });

  output.innerHTML=loader('ładowanie diagnostyki…');
  if($('#gr')) $('#gr').innerHTML='';
  try{
    const data=await api('/diag/client/'+encodeURIComponent(ident)+'?'+q.toString());
    output.innerHTML='';
    drawClient(data,output);

    const session=data.session||{};
    const login=session.username||ident;                 /* potrzebne do loadGrafana() */
    const kind=String(session.router_kind||'').toLowerCase();

    const box=$('#act');
    if(box){
      let html='<div class="acts">';
      if(!data.session){
        /* brak aktywnej sesji — nie ma czego rozłączać */
      }else if(kind==='accel'){
        html+='<button class="danger" data-act="term" data-login="'+esc(login)+
              '" data-method="telnet">Rozłącz (telnet)</button>';
      }else{
        html+='<button class="danger" data-act="term" data-login="'+esc(login)+
              '" data-method="radius">Rozłącz (RADIUS)</button>'+
              '<button class="ghost" data-act="term" data-login="'+esc(login)+
              '" data-method="ssh">Rozłącz (SSH)</button>';
      }
      html+='<button class="ghost" data-act="timeline" data-ident="'+esc(login)+'">Oś czasu</button>'+
            '<button class="ghost" data-act="nat444" data-ip="'+esc(session.pppoe_ip||ident)+'">NAT444</button>'+
            '</div>';
      box.innerHTML=html;
    }

    loadGrafana(login);
  }catch(err){
    output.innerHTML='<pre class="err">'+esc(err.message||err)+'</pre>';
  }
  return false;
}


async function runTimeline(ev){
  if(ev&&ev.preventDefault) ev.preventDefault();
  const out=$('#out'); out.innerHTML=loader('ładowanie osi czasu…');
  try{
    const d=await api('/diag/timeline/'+encodeURIComponent($('#id').value.trim())+'?days='+$('#d').value);
    out.innerHTML=`<h3>Oś czasu: ${esc(d.login||d.ident)}${d.ip?(' ('+esc(d.ip)+')'):''} — ${d.days} dni</h3>`;
    drawTimeline(d,out);
    (d.notes||[]).forEach(n=>out.insertAdjacentHTML('beforeend',`<p class="dim">${esc(n)}</p>`));
    if((d.sessions||[]).length){
      render({tables:[{title:'Sesje RADIUS w wybranym okresie',
        columns:['start','stop','ip','session_id','cause','duration','rx','tx','nas'],
        align:{duration:'r',rx:'r',tx:'r'},
        rows:d.sessions.map(s=>[s.start,s.stop,s.ip,s.session_id,s.cause,s.duration,s.rx,s.tx,s.nas])}]},out);
    }
  }catch(e){ out.innerHTML=`<pre class="err">${esc(e.message)}</pre>`; }
  return false;
}
const NAT_COLS=[['public_ip','publiczny IP'],['ports','porty'],
  ['framed_ip','IP klienta'],['session_id','ID sesji'],
  ['start','od'],['stop','do'],['stan','stan'],['minutes','min']];

function natModeSync(){
  const mode=($('#nmode')&&$('#nmode').value)||'client';
  const isPort=(mode==='find'||mode==='lookup');
  const show=(id,on)=>{const e=$('#'+id); if(e) e.style.display=on?'':'none';};
  show('ip',!isPort); show('dlab',!isPort); show('actlab',!isPort);
  show('pip',isPort); show('port',isPort); show('when',isPort);
  const hint=$('#nhint');
  if(hint) hint.textContent = isPort
    ? 'Szuka FramedIPAddress i Acct-Session-Id dla pary publiczny IP + port w podanym momencie ('
      +(mode==='find'?'funkcja MySQL nat444_find':'procedura MySQL nat444_lookup')
      +'). Puste pole czasu = teraz.'
    : 'Wszystkie aktywne przypisania oraz zakończone w ostatnich „dni” — dla adresu klienta albo loginu.';
}

function natRender(el,d){
  el.innerHTML='';
  if(d&&d.error) el.insertAdjacentHTML('beforeend',`<pre class="err">${esc(d.error)}</pre>`);
  ((d&&d.kv)||[]).forEach(b=>el.insertAdjacentHTML('beforeend',
    `<h3>${esc(b.title)}</h3><div class="kv">`+
    (b.items||[]).map(p=>`<div>${esc(p[0])}</div><div>${esc(p[1])}</div>`).join('')+'</div>'));
  const rows=(d&&d.rows)||[];
  el.insertAdjacentHTML('beforeend',
    `<h3>${esc((d&&d.title)||'wynik')} — ${d&&d.count!==undefined?d.count:rows.length}</h3>`);
  if(!rows.length){
    el.insertAdjacentHTML('beforeend','<p class="dim">(brak przypisania w podanym momencie)</p>');
  }else{
    let html='<table><thead><tr>'+
      NAT_COLS.map(c=>`<th${c[0]==='minutes'?' class="r"':''}>${esc(c[1])}</th>`).join('')+
      '<th class="c">akcje</th></tr></thead><tbody>';
    rows.forEach(r=>{
      const stan=r.stan||(r.active?'ACTIVE':'CLOSED');
      html+=`<tr><td>${esc(r.public_ip)}</td><td>${esc(r.ports)}</td>`+
        `<td>${esc(r.framed_ip)}</td><td>${esc(r.session_id)}</td>`+
        `<td>${esc(r.start)}</td><td>${esc(r.stop||'—')}</td>`+
        `<td class="${r.active?'ok':'dim'}">${esc(stan)}</td>`+
        `<td class="r">${esc(r.minutes===null||r.minutes===undefined?'-':r.minutes)}</td>`+
        `<td class="c">`+
        (r.framed_ip?`<button class="icon" data-act="client" data-ident="${esc(r.framed_ip)}" title="diagnostyka klienta ${esc(r.framed_ip)}">${ICON.diag}</button>`:'')+
        (r.session_id?`<button class="icon" data-act="natsess" data-id="${esc(r.session_id)}" title="przypisania portów tej sesji">${ICON.time}</button>`:'')+
        `</td></tr>`;
    });
    el.insertAdjacentHTML('beforeend',html+'</tbody></table>');
  }
  ((d&&d.notes)||[]).forEach(n=>el.insertAdjacentHTML('beforeend',`<p class="dim">${esc(n)}</p>`));
}

async function runNat(ev){
  if(ev&&ev.preventDefault) ev.preventDefault();
  const out=$('#out'); if(!out) return false;
  const mode=($('#nmode')&&$('#nmode').value)||'client';
  out.innerHTML=loader('szukanie w NAT444…');
  try{
    if(mode==='client'){
      const ip=($('#ip').value||'').trim();
      if(!ip){ out.innerHTML='<p class="warn">podaj IP klienta albo login</p>'; return false; }
      const isIp=/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)||(ip.includes(':')&&!ip.includes('@'));
      const q=new URLSearchParams({days:$('#d').value,
                                   active_only:$('#act').checked});
      q.set(isIp?'ip':'login',ip);
      const d=await api('/nat444?'+q.toString());
      out.innerHTML=''; render(d,out);
      return false;
    }
    const pip=($('#pip').value||'').trim(), port=($('#port').value||'').trim();
    if(!pip||!port){
      out.innerHTML='<p class="warn">podaj publiczny IP i port</p>';
      return false;
    }
    const q=new URLSearchParams({public_ip:pip,port:port});
    const when=($('#when').value||'').trim();
    if(when) q.set('when',when);
    const d=await api('/nat444/'+(mode==='find'?'find':'lookup')+'?'+q.toString());
    natRender(out,d);
  }catch(e){ out.innerHTML=`<pre class="err">${esc(e.message)}</pre>`; }
  return false;
}

const ACT_GROUPS=[['ok','OK'],['err','błędy'],['skipped','pominięte']];
const ACT_KINDS={coa:'zmiana prędkości (CoA)',disconnect:'rozłączenie'};
const actGroup=a=>a.status==='ok'?'ok':(a.status==='skipped'||a.status==='reported'?'skipped':'err');
window._actShow={ok:true,err:true,skipped:false};
try{ Object.assign(window._actShow,JSON.parse(localStorage.getItem('mpagr-actions')||'{}')); }catch(e){}

function drawActions(){
  const out=$('#out'), box=$('#actf');
  if(!out||!box) return;
  const all=window._actions||[], show=window._actShow;
  const count={ok:0,err:0,skipped:0};
  all.forEach(a=>count[actGroup(a)]++);
  box.innerHTML=ACT_GROUPS.map(g=>
    `<button type="button" class="chip${show[g[0]]?' sel':''}" data-actf="${g[0]}">`+
    `${show[g[0]]?'✓ ':''}${g[1]} ${count[g[0]]}</button>`).join('');
  box.querySelectorAll('[data-actf]').forEach(b=>b.onclick=()=>{
    show[b.dataset.actf]=!show[b.dataset.actf];
    try{ localStorage.setItem('mpagr-actions',JSON.stringify(show)); }catch(e){}
    drawActions();
  });
  const needle=(($('#aq')&&$('#aq').value)||'').trim().toLowerCase();
  const rows=all.filter(a=>show[actGroup(a)]&&(!needle||
    [a.login,a.username,a.ip,a.router,a.nas,errText(a)].join(' ').toLowerCase().includes(needle)));
  if(!rows.length){
    out.innerHTML='<p class="dim">brak akcji dla wybranych filtrów</p>';
    return;
  }
  let html='<table><thead><tr><th>czas</th><th>status</th><th>akcja</th><th>login</th><th>ip</th>'+
    '<th>router / metoda</th><th class="r">ms</th><th>opis</th></tr></thead><tbody>';
  let day='';
  rows.forEach(a=>{
    const d=a.ts?new Date(a.ts*1000):null;
    const date=d?d.toLocaleDateString('pl-PL'):'-';
    if(date!==day){ day=date; html+=`<tr class="dim"><td colspan="8"><b>${esc(date)}</b></td></tr>`; }
    const g=actGroup(a);
    html+=`<tr class="click" data-act="action" data-id="${esc(a.id)}">`+
      `<td>${esc(d?d.toLocaleTimeString('pl-PL'):'-')}</td>`+
      `<td><span class="chip ${g==='ok'?'up':(g==='err'?'bad':'')}">${esc(a.status)}</span></td>`+
      `<td>${esc(ACT_KINDS[a.kind]||a.kind)}</td><td>${esc(a.login||a.username)}</td><td>${esc(a.ip)}</td>`+
      `<td>${esc(a.router||a.nas||'-')} <span class="dim">${esc(a.method||'')}</span></td>`+
      `<td class="r">${esc(a.duration_ms)}</td><td class="dim">${esc(a.error||a.reason||'')}</td></tr>`;
  });
  out.innerHTML=html+'</tbody></table>';
}

async function runActions(ev){
  if(ev&&ev.preventDefault) ev.preventDefault();
  const out=$('#out'); out.innerHTML=loader('ładowanie akcji…');
  try{
    window._actions=(await api('/actions?limit=500')).actions||[];
    drawActions();
  }catch(e){ out.innerHTML=`<pre class="err">${esc(e.message)}</pre>`; }
  return false;
}

async function runTerm(ev){
  if(ev&&ev.preventDefault) ev.preventDefault();
  const body={field:$('#f').value,match:$('#m').value,method:$('#mth').value,force:$('#fr').checked};
  const rw=$('#rw'); if(rw&&rw.value.trim()) body.router=rw.value.trim();
  await terminateFlow(body,ev?ev.submitter:null);
  return false;
}

async function runLogs(ev){
  if(ev&&ev.preventDefault) ev.preventDefault();
  const out=$('#out');
  if(!out) return false;

  const query=new URLSearchParams({
    start:$('#ls') ? $('#ls').value : '',
    end:$('#le') ? $('#le').value : '',
    pattern:$('#lp') ? $('#lp').value.trim() : '',
    limit:'20000'
  });
  out.innerHTML=loader('wyszukiwanie logów…');

  try{
    const data=await api('/logs/search?'+query.toString());
    const lines=data.lines||[];
    const summary=$('#logs-summary');
    if(summary) summary.textContent='Znaleziono: '+lines.length+
      (data.truncated?' (wynik ograniczony limitem)':'');

    if(!lines.length){
      out.innerHTML='<p class="dim">brak wpisów dla wybranego zakresu</p>';
    }else{
      // esc() zabezpiecza treść logu przed interpretacją jako HTML.
      out.innerHTML='<pre class="log-results">'+esc(lines.join('\n'))+'</pre>';
    }

    const download=$('#logs-download');
    if(download){
      download.disabled=false;
      download.dataset.query=query.toString();
    }
  }catch(err){
    out.innerHTML='<pre class="err">'+esc(err.message||err)+'</pre>';
    const download=$('#logs-download');
    if(download) download.disabled=true;
  }
  return false;
}

function downloadLogs(){
  const button=$('#logs-download');
  if(!button||button.disabled) return;
  const query=button.dataset.query||'';
  // Te same filtry co dla wyświetlonego wyniku.
  window.location.href='/logs/download?'+query+
    '&fmt='+encodeURIComponent($('#lf') ? $('#lf').value : 'log');
}

/* Nawigacja */
function gotoView(name){
  const b=document.querySelector(`nav button[data-t="${name}"]`);
  if(b) b.click();
}
function gotoTimeline(ident){ gotoView('timeline'); setTimeout(()=>{$('#id').value=ident;runTimeline(null);},60); }
function gotoNat(ip){ gotoView('nat444'); setTimeout(()=>{
  if($('#nmode')) $('#nmode').value='client';
  if(typeof natModeSync==='function') natModeSync();
  if($('#ip')) $('#ip').value=ip;
  runNat(null);},60); }
function gotoClient(ident){ gotoView('client'); setTimeout(()=>{$('#id').value=ident;runClient(null);},60); }

function bindNav(){
  document.querySelectorAll('nav button').forEach(b=>{
    b.onclick=()=>switchView(b.dataset.t);
  });
}
/* Rozdziały instrukcji w dokumentacji, otwierane przyciskiem "?". */
const HELP={stats:'widok-statystyki',sessions:'widok-sesje',client:'widok-klient',
  timeline:'widok-os-czasu',nat444:'widok-nat444',actions:'widok-akcje',
  terminate:'widok-rozlaczanie',logs:'widok-logi',logins:'widok-logowania',access:'dostepy-i-uprawnienia'};
let CURRENT_VIEW='stats';
function switchView(name){
  CURRENT_VIEW=name||'stats';
  if(window._sessTimer){ clearInterval(window._sessTimer); window._sessTimer=null; }
  $('#help').href='/guide/MPAGR-dokumentacja.md#'+(HELP[CURRENT_VIEW]||HELP.stats);
  document.querySelectorAll('nav button').forEach(x=>x.classList.toggle('on',x.dataset.t===CURRENT_VIEW));
  const el=$('#view'); el.innerHTML='';
  const fn=views[CURRENT_VIEW]||views.stats;
  Promise.resolve().then(()=>fn(el)).catch(err=>{
    el.innerHTML=`<pre class="err">${esc(err.message)}</pre>`;
  });
}

document.addEventListener('click', async ev=>{
  const more=ev.target.closest?ev.target.closest('[data-ifmore]'):null;
  if(more){
    const list=document.querySelector('[data-iflist="'+more.dataset.ifmore+'"]');
    if(list){
      const hidden=list.querySelectorAll('.ifhidden');
      if(hidden.length){                       // rozwiń
        hidden.forEach(r=>r.classList.remove('ifhidden'));
        more.textContent=more.dataset.less||'mniej';
      }else{                                   // zwiń do 10
        Array.from(list.children).forEach((r,i)=>{
          if(i>=10) r.classList.add('ifhidden');
        });
        more.textContent=more.dataset.more||'więcej';
      }
    }
    return;
  }
  const bar=ev.target.closest?ev.target.closest('.bar2'):null;
  if(bar&&bar.dataset.info){
    try{ const info=JSON.parse(bar.dataset.info);
      openModal(`<h3>${esc(info.lane||'')} — ${esc(info.label||'-')}</h3>`+
        `<div class="kv"><div>od</div><div>${esc(info.from)}</div>`+
        `<div>do</div><div>${esc(info.to)}</div></div>`+
        `<pre>${esc(JSON.stringify(info.meta,null,2))}</pre>`);
    }catch(e){}
    return;
  }
  const el=ev.target.closest?ev.target.closest('[data-act]'):null;
  if(!el) return;
  const act=el.dataset.act;
  if(act==='term'){
    await terminateFlow({field:'login',match:el.dataset.login,
                         method:el.dataset.method||'radius',force:false},
                        el.tagName==='BUTTON'?el:null);
  }else if(act==='client'){ gotoClient(el.dataset.ident); }
  else if(act==='timeline'){ gotoTimeline(el.dataset.ident); }
  else if(act==='nat444'){ gotoNat(el.dataset.ip); }
   else if(act==='natsess'){
    try{
      const d=await api('/nat444/session/'+encodeURIComponent(el.dataset.id));
      const box=document.createElement('div'); natRender(box,d); openModal(box.innerHTML);
    }catch(e){ toast(`<span class="err">${esc(e.message)}</span>`,'err'); }
  }
  else if(act==='action'){ await showAction(el.dataset.id); }
});

/* Status (cache/jobs) */
function setWho(principal){
  if(!principal){ $('#who').textContent=''; return; }
  $('#who').textContent=principal.name+' ('+principal.method+
    (principal.team?(' / '+principal.team):'')+')';
}
/* Liczniki ostatniego porównania sesji z bazą. */
const CYCLE_NAMES={
  coa:['CoA','zmiany prędkości zlecone przy ostatnim porównaniu'],
  disconnect:['rozłączenia','sesje do rozłączenia przy ostatnim porównaniu'],
  ignored:['różnice bez akcji','router różni się od bazy, ale reguły nie przewidują akcji (np. brak IPv6)'],
  missing_db:['offline','klienci z bazy bez sesji na routerze'],
  orphaned:['spoza bazy','sesje na routerze bez wpisu w bazie']};
function cycleHtml(text){
  if(!text) return '';
  const blocked=String(text).match(/BLOCKED:(.*)$/);
  let h='';
  String(text).split(' BLOCKED:')[0].replace(/(\w+)=(\d+)/g,(m,key,value)=>{
    const name=CYCLE_NAMES[key]||[key,''];
    const hot=(key==='coa'||key==='disconnect'||key==='orphaned')&&Number(value)>0;
    h+=` <span class="chip hs${hot?' warn':''}" title="${esc(name[1])}">${esc(name[0])} <b>${value}</b></span>`;
  });
  if(blocked) h+=` <span class="chip bad" title="${esc(blocked[1])}">akcje wstrzymane</span>`;
  return h;
}
async function refreshStatus(){
  try{
    const s=await api('/ui/status');
    $('#hdr-status').innerHTML=
      `sesje <b>${s.sessions}</b> · odczyt <b>${fmtAge(s.cache_age)}</b>`+
      ` · zadania <b>${s.jobs}</b>`+
      (s.blocked?' · <span class="err">akcje zablokowane</span>':'')+
      (s.ppp?` · <span class="dim">ostatnie porównanie:</span>${cycleHtml(s.ppp)}`:'');
  }catch(e){
    try{
      const d=await api('/sessions?limit=1');
      $('#hdr-status').innerHTML=`sesje <b>${d.count}</b> · odczyt <b>${fmtAge(d.age)}</b>`;
    }catch(e2){ $('#hdr-status').textContent=''; }
  }
}
function startStatus(){
  if(window._statusTimer) clearInterval(window._statusTimer);
  refreshStatus();
  window._statusTimer=setInterval(refreshStatus,5000);
}

/* Logowanie / start */
function showLogin(){ $('#login').style.display='flex';
  if(document.activeElement!==$('#lu')) $('#lu').focus(); }
function hideLogin(){ $('#login').style.display='none'; }

async function loadRouters(){
  try{ const d=await api('/config/routers'); window._routers=(d&&d.routers)||[]; }
  catch(e){ window._routers=[]; }
}

async function boot(){
  bindNav();
  try{
    const me=await api('/me');
    setWho(me&&me.principal); hideLogin();
    Object.assign(window._ui,(me&&me.ui)||{});
    $('#btn-refresh').style.display=(me&&me.can_refresh)?'':'none';
    window._canBlock=!!(me&&me.can_terminate);
    document.body.classList.toggle('no-term',!(me&&me.can_terminate));
    document.body.classList.toggle('no-logs',!(me&&me.can_logs));
    document.body.classList.toggle('is-admin',!!(me&&me.can_admin));
  }catch(e){ showLogin(); return; }
  await loadRouters();
  switchView(CURRENT_VIEW);
  startStatus();
}

$('#login-form').onsubmit=async ev=>{
  ev.preventDefault();
  $('#lerr').textContent='';
  const btn=ev.submitter||$('#login-form button');
  if(btn) btn.disabled=true;
  try{
    await api('/ui/login',{method:'POST',headers:{'content-type':'application/json'},
      body:JSON.stringify({user:$('#lu').value.trim(),password:$('#lp').value})});
    $('#lp').value='';
    await boot();                       // ładuje widok bez przeładowania strony
    toast('<b>Zalogowano</b>');
  }catch(e){ $('#lerr').textContent=e.message; }
  finally{ if(btn) btn.disabled=false; }
};
$('#btn-refresh').onclick=async function(){
  const btn=this; const label=btn.textContent; btn.disabled=true; btn.textContent='…';
  try{
    const d=await api('/diag/refresh',{method:'POST'});
    const count=(d&&d.count)||0;
    toast(`<b>cache odświeżony:</b> ${count} sesji`);
    refreshStatus();
    if(CURRENT_VIEW==='sessions'||CURRENT_VIEW==='stats') switchView(CURRENT_VIEW);
  }catch(e){ toast(`<span class="err">${esc(e.message)}</span>`,'err'); }
  finally{ btn.disabled=false; btn.textContent=label; }
};

$('#logout').onclick=async()=>{
  try{ await api('/ui/logout',{method:'POST'}); }catch(e){}
  if(window._statusTimer) clearInterval(window._statusTimer);
  if(window._sessTimer) clearInterval(window._sessTimer);
  location.reload();
};

boot();
</script></body></html>
"""


def create_web_router(ctx) -> APIRouter:
    """Buduje router konsoli web."""
    router = APIRouter()

    @router.get("/ui", response_class=HTMLResponse, include_in_schema=False)
    def ui():
        """Zwraca stronę konsoli web (bez cache przeglądarki, żeby po aktualizacji był nowy kod)."""
        return HTMLResponse(PAGE, headers={"Cache-Control": "no-store"})

    @router.get("/", include_in_schema=False)
    def root():
        """Zwraca nazwę usługi i adresy konsoli oraz dokumentacji."""
        return {"service": "mpagr", "ui": "/ui", "docs": "/docs"}

    return router