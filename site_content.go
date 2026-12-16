package main

import (
	"html"
	"strconv"
	"strings"
	"unsafe"
)

// ---------------------------------------------------------------------------
// Driftline cover content
//
// The playable endless arena vertical shooter, the leaderboard and
// the about page,
// rendered per request from live state. The page claims exactly what the
// server does: an arena shooter in the browser, rooms of up to 32
// pilots, a local leaderboard and UDP telemetry from native clients
// on the same port.
// ---------------------------------------------------------------------------

// driftlineArenaPage is the game client (the name predates the
// shooter): an endless canvas vertical shoot-em-up -- three fighters
// with skills, drone waves with an upgrade choice after each cleared
// wave, elite enemies in later waves, a capital-ship boss every
// fifth wave, power-ups, particles, parallax starfield and optional
// WebAudio effects, adapted from pimenta by izag8216 under the MIT
// License (the attribution rides in the page script and on the
// about page). The script and styles are minified (whitespace and
// syntax only, names kept) because the page is served raw; the
// readable source is the endless-hybrid page this was built from.
// Score submission on game over or on demand, a status poll every
// five seconds and a presence-socket join whose failure is
// harmless -- the game keeps playing either way. The socket is a presence/telemetry
// channel: the join is accepted silently and no welcome or state message
// is promised or read; the lobby count comes from the status poll alone.
// The game face is authored as three source constants -- shell
// head, stylesheet, script -- plus the body markup between
// them. There is no runtime extractor parsing <style>/<script>
// back out of a monolith page: what is served at
// /assets/arena.css|js is exactly arenaCSS/arenaJS below, the
// homepage shell is assembled from the same parts in
// site_assets.go, and driftlineArenaPage (the single-file form
// the retired faces mirror) is their plain concatenation.
// The two historical <style> blocks are one stylesheet here;
// cascade order is unchanged.
const arenaHead = `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Driftline - Endless Hybrid Space Combat</title>
<meta name="description" content="Driftline: a small private endless arena shooter in your browser, with escalating waves and a local leaderboard.">
<meta name="theme-color" content="#0e1420">
<link rel="icon" href="/favicon.ico">
`

const arenaCSS = `:root{--bg:#0e1420;--panel:#16233a;--line:#2b4066;--fg:#e8eef7;--mut:#9db2cc;--acc:#8fd0ff;--btn:#1d4e89}
*{box-sizing:border-box}body{font-family:system-ui,-apple-system,Segoe UI,sans-serif;background:radial-gradient(120% 60% at 50% 0,
#16233a,var(--bg) 60%) fixed;color:var(--fg);margin:0;line-height:1.5}header,main{max-width:560px;margin:0 auto;
padding:14px 16px}h1{margin:0 0 6px;font-size:1.9rem;letter-spacing:.04em}h2{font-size:1.1rem;margin:22px 0 8px}
p{margin:6px 0}nav{display:flex;gap:6px;flex-wrap:wrap;margin-bottom:10px}nav a{color:var(--acc);text-decoration:none;
padding:3px 10px;border:1px solid var(--line);border-radius:999px;font-size:.9rem}nav a:hover{background:var(--panel)}
a:focus-visible,button:focus-visible,input:focus-visible{outline:2px solid var(--acc);outline-offset:2px}canvas{
background:#0a1120;border:1px solid var(--line);border-radius:8px;width:min(100%,480px);aspect-ratio:3/4;height:auto;
touch-action:none;display:block;margin:0 auto;box-shadow:0 8px 30px #00000073,0 0 44px #8fd0ff1f}button,input{
font:inherit;padding:7px 12px;border-radius:6px;border:1px solid var(--line);background:var(--panel);color:var(--fg)}
button{cursor:pointer}button:hover{border-color:var(--acc)}button:active{transform:translateY(1px)}button.primary{
background:var(--btn);border-color:var(--btn);color:#fff}.muted{color:var(--mut)}.small{font-size:.9rem}.row{display:flex;
gap:8px;flex-wrap:wrap;align-items:center;justify-content:center;margin-top:12px}#msg{flex-basis:100%;text-align:center;
min-height:1.5em}#top{padding:0 0 0 1.6rem;margin:0}#top li{padding:3px 0;border-bottom:1px solid var(--line)}
#top li b{float:right;font-variant-numeric:tabular-nums}canvas,button{user-select:none;-webkit-user-select:none;
-webkit-tap-highlight-color:transparent}body.px canvas{image-rendering:pixelated;border-radius:2px;border:3px solid var(--btn)}
body.px h1{font-family:ui-monospace,Menlo,Consolas,monospace;text-transform:uppercase;letter-spacing:.14em;text-shadow:3px 3px 0 var(--btn)}

:root{color-scheme:dark;--bg:#050914;--panel:rgba(12,22,42,.82);--line:rgba(112,177,255,.25);--fg:#edf6ff;
--mut:#8ea9c9;--acc:#75dcff;--btn:#1765a8}html{min-height:100%;background:#050914}body{min-height:100vh;background:radial-gradient(ellipse at 50% -12%,
#183b68,#0a1730 34%,#050914 72%) fixed;color:var(--fg);font-family:Inter,ui-sans-serif,system-ui,-apple-system,
Segoe UI,sans-serif;letter-spacing:.012em}body:before{content:"";position:fixed;inset:0;pointer-events:none;opacity:.16;
background-image:linear-gradient(rgba(120,180,255,.08) 1px,transparent 1px),linear-gradient(90deg,rgba(120,180,
255,.08) 1px,transparent 1px);background-size:48px 48px;mask-image:linear-gradient(to bottom,black,transparent 85%)}
header,main{position:relative;max-width:760px;padding-left:20px;padding-right:20px}header{padding-top:26px;padding-bottom:14px}
h1{font-size:clamp(2rem,7vw,3.1rem);font-weight:900;letter-spacing:.19em;text-transform:uppercase;background:linear-gradient(110deg,
#fff 5%,#8ee8ff 42%,#8c9dff 85%);-webkit-background-clip:text;background-clip:text;color:transparent;text-shadow:0 0 36px rgba(90,
190,255,.22);margin-bottom:10px}header>p:first-of-type{font-size:1rem;color:#d4e8ff;max-width:650px}nav{gap:8px;
margin:15px 0 13px}nav a{padding:6px 13px;border-radius:999px;border:1px solid rgba(120,190,255,.22);background:#0d1d358c;
color:#aeeaff;font-size:.82rem;letter-spacing:.04em;transition:.2s}nav a:hover{background:#2e73ae40;border-color:#6bdcff;
box-shadow:0 0 18px #46beff26}header .small{font-size:.82rem;line-height:1.65;color:#90a9c9}main{padding-top:10px;
padding-bottom:44px}canvas{width:min(100%,520px);border:1px solid rgba(107,190,255,.55);border-radius:17px;background:#050b19;
box-shadow:0 22px 70px #0000009e,0 0 0 5px #2c77be14,0 0 55px #32a0ff2b;overflow:hidden}body.px canvas{border:1px solid rgba(107,
190,255,.55);border-radius:17px;image-rendering:auto}.row{max-width:650px;margin:16px auto 0;padding:14px;gap:9px;
border:1px solid rgba(105,166,235,.2);border-radius:16px;background:linear-gradient(145deg,#0f1f38db,#070f1ee0);
box-shadow:0 14px 36px #00000040;backdrop-filter:blur(14px)}.row>span{font-size:.9rem;padding:4px 7px;color:#b9d4ef}
.row>span b{color:#fff;font-variant-numeric:tabular-nums}button,input{border:1px solid rgba(115,176,240,.25);border-radius:10px;
background:linear-gradient(180deg,#1b314ef5,#0d1b30f5);color:#eaf6ff;padding:9px 13px;transition:border-color .18s,
background .18s,box-shadow .18s,transform .18s}button{font-size:.84rem;letter-spacing:.025em}button:hover{border-color:#6edcff;
background:linear-gradient(180deg,#214e78,#153555);box-shadow:0 0 18px #4abeff2b;transform:translateY(-1px)}button:active{
transform:translateY(1px)}button.primary{background:linear-gradient(115deg,#1679bd,#514ec0);border-color:#58cfff;
box-shadow:0 5px 20px #2389dc40}input{min-width:130px;max-width:180px}#msg{color:#8ee9ff;min-height:1.7em}h2{font-size:.92rem;
text-transform:uppercase;letter-spacing:.17em;color:#9edfff;margin:28px 0 12px}#top{list-style:none;padding:0;
counter-reset:pilot;max-width:650px;margin:auto}#top li{counter-increment:pilot;padding:10px 14px;margin:6px 0;
border:1px solid rgba(105,166,235,.15);border-radius:10px;background:#0c192ead;color:#d8eaff}#top li:before{content:"0" counter(pilot);
color:#69d9ff;font:700 .75rem ui-monospace,monospace;margin-right:14px;letter-spacing:.1em}#top li b{color:#fff}
@media(max-width:520px){header,main{padding-left:12px;padding-right:12px}header{padding-top:18px}.row{padding:10px;
gap:7px}.row>span{font-size:.82rem}button,input{padding:8px 10px;font-size:.8rem}canvas{border-radius:12px}}@media(prefers-reduced-motion:reduce){
*,*:before,*:after{scroll-behavior:auto!important;transition:none!important}}.game-shell{position:relative;width:min(100%,
520px);margin:0 auto;isolation:isolate}.game-shell canvas{width:100%;margin:0}.start-panel{position:absolute;inset:0;
z-index:4;display:grid;place-items:center;padding:22px;border-radius:17px;overflow:hidden;background:radial-gradient(ellipse at 50% 35%,
#114b7e38,#030813e0 72%);backdrop-filter:blur(3px);text-align:center}.start-panel:before,.start-panel:after{content:"";
position:absolute;pointer-events:none}.start-panel:before{inset:10px;border:1px solid rgba(116,213,255,.32);border-radius:13px;
box-shadow:inset 0 0 36px #389eff14,0 0 26px #2faeff1a}.start-panel:after{width:180%;height:1px;top:20%;left:-40%;
background:linear-gradient(90deg,transparent,rgba(105,220,255,.45),transparent);transform:rotate(-24deg);box-shadow:0 0 24px #46c3ff59}
.start-content{position:relative;z-index:1;width:100%;max-width:380px}.start-kicker{font:700 .68rem ui-monospace,
monospace;letter-spacing:.28em;color:#75ddff;text-transform:uppercase}.start-title{font-size:clamp(2.3rem,9vw,
3.6rem);font-weight:950;letter-spacing:.12em;line-height:1.05;margin:10px 0 5px;color:#f4fbff;text-shadow:0 0 28px rgba(75,
196,255,.65),0 3px 0 #183c68}.start-sub{font-size:.78rem;letter-spacing:.2em;color:#a9c9eb;text-transform:uppercase;
margin-bottom:24px}.ship-select{display:flex;gap:8px;margin:0 auto 17px;justify-content:center}.ship-select button{
flex:1;min-width:0;padding:10px 5px;font-size:.75rem;background:#0a1c34cc}.ship-select button.active{border-color:#75e4ff;
color:#fff;background:linear-gradient(145deg,#1874accc,#414196b8);box-shadow:0 0 20px #46c5ff33}.start-launch{
width:min(100%,270px);padding:14px 20px!important;font-size:.95rem!important;font-weight:900!important;letter-spacing:.16em!important;
border-radius:999px!important;background:linear-gradient(110deg,#087fbd,#5b55cf)!important;border:1px solid #8beaff!important;
box-shadow:0 8px 32px #1990e659,inset 0 1px #ffffff38!important}.start-hint{font-size:.72rem;color:#9ab7d8;line-height:1.8;
margin-top:18px}.start-stats{display:flex;justify-content:center;gap:20px;margin:18px 0 0;color:#c5ddf6;font:.68rem ui-monospace,
monospace;letter-spacing:.08em}.start-stats span{display:grid;gap:3px}.start-stats b{font-size:1rem;color:#7fe3ff}
@media(max-width:520px){.start-panel{padding:16px}.start-sub{margin-bottom:17px}.start-hint{margin-top:12px}}.upgrade-panel{
position:absolute;inset:0;z-index:5;display:grid;place-items:center;padding:18px;background:radial-gradient(ellipse at 50% 40%,
#164971b8,#030813f5 78%);backdrop-filter:blur(5px);text-align:center}.upgrade-panel[hidden]{display:none}.upgrade-content{
width:100%;max-width:430px;position:relative}.upgrade-content h2{font-size:1.45rem;letter-spacing:.13em;margin:8px 0;
color:#f2fbff}.upgrade-sub,.upgrade-hint{font-size:.76rem;color:#a9c9eb}.upgrade-choices{display:grid;gap:10px;
margin:18px 0}.upgrade-card{display:grid;grid-template-columns:42px 1fr;gap:10px;align-items:center;text-align:left;
padding:12px;border:1px solid rgba(116,213,255,.35);border-radius:12px;background:linear-gradient(120deg,#0f304df0,
#191c40f0);color:#eaf7ff;cursor:pointer;transition:transform .15s,border-color .15s,box-shadow .15s}.upgrade-card:hover,
.upgrade-card:focus-visible{transform:translateY(-2px);border-color:#8beaff;box-shadow:0 0 22px #41beff33}.upgrade-icon{
font-size:1.7rem;text-align:center;filter:drop-shadow(0 0 8px rgba(90,210,255,.5))}.upgrade-card b{display:block;
font-size:.9rem;letter-spacing:.04em}.upgrade-card small{display:block;color:#a9c9eb;font-size:.73rem;line-height:1.4;
margin-top:3px}@media(max-width:520px){.upgrade-panel{padding:13px}.upgrade-choices{gap:8px}.upgrade-card{padding:10px}
}`

const arenaMarkup = `
</head>
<body><header><h1>Driftline</h1><nav><a href="/">Play</a>
<a href="/leaderboard">Leaderboard</a><a href="/spectate">Spectate</a>
<a href="/media">Media</a><a href="/gallery">Gallery</a>
<a href="/about">About</a>
<a href="/api/status">Server status</a></nav>
<p>Endless arena sci-fi shooter. Survive escalating drone waves, install combat upgrades, and destroy a capital ship every fifth wave.</p>
<p class="muted small">Move with arrows, WASD, mouse or touch drag. Guns fire on their own; B or Space drops a bomb, Q uses your ship skill, F transforms into a trio, P pauses.
The Style button switches between Pixel and Vector looks.
Scores go to the local leaderboard.</p>
<p class="muted small"><span id="online"></span> <span id="assets"></span></p></header>
<main><div class="game-shell">
<canvas id="game" width="480" height="640" role="img" aria-label="Driftline game area. Fly with arrow keys, WASD, mouse or touch."></canvas>
<section id="startPanel" class="start-panel" aria-label="Game start menu">
<div class="start-content">
<div class="start-kicker">Endless combat protocol</div>
<div class="start-title">DRIFTLINE</div>
<div class="start-sub">Survive · Adapt · Dominate</div>
<div class="ship-select" aria-label="Choose your fighter">
<button type="button" data-ship="0" class="active">01 · FALCON</button>
<button type="button" data-ship="1">02 · WRAITH</button>
<button type="button" data-ship="2">03 · TITAN</button>
</div>
<button id="startGame" type="button" class="primary start-launch">▶ &nbsp; INITIATE FLIGHT</button>
<div class="start-hint">MOVE · WASD / ARROWS / TOUCH<br>WEAPONS AUTO-FIRE · Q SKILL · B BOMB · P PAUSE</div>
<div class="start-stats"><span><b>03</b>FIGHTERS</span><span><b>∞</b>WAVES</span><span><b>01</b>MISSION</span></div>
</div>
</section>
<section id="upgradePanel" class="upgrade-panel" aria-label="Choose a combat upgrade" hidden>
<div class="upgrade-content">
<div class="start-kicker">Combat data acquired</div>
<h2>SELECT AN UPGRADE</h2>
<p class="upgrade-sub">Choose one module before the next wave.</p>
<div id="upgradeChoices" class="upgrade-choices"></div>
<p class="upgrade-hint">Tap a module or press 1, 2, or 3</p>
</div>
</section>
</div>
<div class="row"><span>Score: <b id="score">0</b></span>
<span class="muted">Best: <b id="best">0</b></span>
<input id="name" placeholder="pilot name" aria-label="Pilot name" maxlength="24" autocomplete="nickname">
<button id="submit" class="primary">Submit score</button>
<button id="restart">Restart</button>
<button id="pause">Pause</button>
<button id="bomb">Bomb</button>
<button id="style">Style: Pixel</button>
<button id="ship">Ship: Falcon</button>
<button id="skill">Skill</button>
<button id="form">Transform</button>
<button id="sound">Sound: off</button>
<span id="msg" class="muted" role="status" aria-live="polite"></span></div>
<noscript><p>Driftline needs JavaScript to run.</p></noscript>
<h2>Top pilots</h2><ol id="top"></ol></main>
`

const arenaJS = `/*
 * Driftline vertical shooter.
 * Game design and mechanics adapted from pimenta by izag8216
 * (single-file canvas shoot-em-up: enemy waves, boss, power-ups,
 * particles, parallax starfield, WebAudio effects), reskinned as a
 * fighter-versus-drones shooter. No external libraries;
 * every sprite is drawn with canvas paths or in-code pixel maps, so gameplay
 * needs no asset pack.
 *
 * MIT License
 * Copyright (c) 2026 izag8216
 * Permission is hereby granted, free of charge, to any person
 * obtaining a copy of this software and associated documentation
 * files (the "Software"), to deal in the Software without
 * restriction, including without limitation the rights to use, copy,
 * modify, merge, publish, distribute, sublicense, and/or sell copies
 * of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions: the above
 * copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
"use strict";var W=480,H=640,cv=document.getElementById("game"),ctx=cv.getContext("2d"),dpr=Math.min(2,window.devicePixelRatio||1);
cv.width=W*dpr,cv.height=H*dpr;var reduceMotion=!!(window.matchMedia&&matchMedia("(prefers-reduced-motion: reduce)").matches),
popups=[],bombs=0,banner={text:"",t:0},best=0,nameEl=document.getElementById("name");try{best=+localStorage.getItem("driftline-best")||0,
nameEl.value=localStorage.getItem("driftline-name")||""}catch{}document.getElementById("best").textContent=best;
function say(t,big){msgEl.textContent=t,big&&(banner.text=big,banner.t=1.8)}var mctx=ctx,pc=document.createElement("canvas"),
pctx,pixel=!1,FS=1,FF="system-ui",rings=[],scanC=null;pc.width=W/2,pc.height=H/2,pctx=pc.getContext("2d");try{
pixel=localStorage.getItem("driftline-style")==="pixel"}catch{}function applyStyle(){FS=pixel?1.1:1,FF=pixel?"ui-monospace,Menlo,Consolas,monospace":"system-ui",
document.body.classList.toggle("px",pixel),document.getElementById("style").textContent="Visual: "+(pixel?"Pixel":"Cinematic")}
var PAL={w:"#dbe7f5",b:"#8fd0ff",d:"#1d4e89",y:"#ffd75e",r:"#e05e5e",R:"#7a2a2a",p:"#c77dff",P:"#7a3fb0",g:"#7d8aa0",
G:"#55637a",k:"#2b4066",o:"#ffb35e",e:"#5ee08a",E:"#1f6b3a",m:"#ff5e9d"};function tint(hex,k){var n=parseInt(hex.slice(1),
16),R=n>>16,G=n>>8&255,B=n&255;return k>0?(R+=(255-R)*k,G+=(255-G)*k,B+=(255-B)*k):(R*=1+k,G*=1+k,B*=1+k),"rgb("+(R|0)+","+(G|0)+","+(B|0)+")"}
function shade(F,x,y,ch){var col=PAL[ch]||"#ffffff",g=function(a,b){return F[b]&&F[b].charAt(a)||"."};return g(x,
y-1)==="."||g(x-1,y)==="."?tint(col,.35):g(x,y+1)==="."||g(x+1,y)==="."?tint(col,-.4):col}function mk(rows,wd){
var full=rows.map(function(s){return s=s.padStart(wd,"."),s+s.split("").reverse().join("").slice(1)}),w=wd*2-1,
h=full.length,cs=[0,1].map(function(){var c=document.createElement("canvas");return c.width=w+2,c.height=h+2,c}
),a=cs[0].getContext("2d"),f=cs[1].getContext("2d"),D=[[0,1],[0,-1],[1,0],[-1,0]];return[0,1].forEach(function(pass){
full.forEach(function(row,y){for(var x=0;x<w;x++){var ch=row.charAt(x);ch!=="."&&(pass===0?(a.fillStyle=f.fillStyle="#050a14",
D.forEach(function(d){a.fillRect(x+1+d[0],y+1+d[1],1,1),f.fillRect(x+1+d[0],y+1+d[1],1,1)})):(a.fillStyle=shade(full,
x,y,ch),a.fillRect(x+1,y+1,1,1),f.fillStyle="#fff",f.fillRect(x+1,y+1,1,1)))}})}),{n:cs[0],f:cs[1],w:w+2,h:h+2}
}var SPR={player:mk(["......w","......w",".....wb",".....wb","....wby","....wbb","..d.wbb",".dd.www","ddwwwww",
"dwwwwdw"],7),drone:mk(["....rr","..rrrr",".rrRRy","rrRyyy","rrRRyy",".rrRRr","..rr.r","...r.."],6),interceptor:mk(["......Pp",
".....Ppp","....Pppy","P..Ppppy","PP.pppyy","PPPppppp","Pp.PppPp",".....P.p"],8),gunship:mk(["...gggggg",".GggggGgg",
"GGgggggrr","GGggkgrry","Gggggkrry",".gggggggr",".kggggggg",".kgggGggg","..kg.gggg"],9),boss:mk(["gggggg","kkkkkgbgbgbg",
"GGggggggggggggggg","GGGggggggggrrrrrr","GGGGgggggggrrRRyy","GGGGgggggggrrRyyy","GGGggggggggrrrrrr",".GGgggggggggggggg",
"..Gggkkgggggggggg","......kk.....kgg"],18),boss2:mk([".........eeee","E..E...EeeeeEee","EE.EE.EEeeeeeee","EEEEEEEeeemmmmm",
".EEEEEEEeemmyyy","..EEEEEeeeemmyy","...EEEEEEeeeeee",".....EE.EEEeeee",".......E...EEee"],18),boss3:mk([".......ooooo",
"....oooorrrrrr","..ooorrrrRRRRR",".oorrRRRyyyyyy","oorrRyyyyyyyyy",".oorrRRRyyyyyy","..ooorrrrRRRRR","....oooorrrrrr",
".......ooooo"],18),wraith:mk(["......k","......b",".....kb","....kkb","...kbbw","..kkbbw",".kkkkbw","kkk.kkk",
"k...kkd"],7),titan:mk([".....gg","....ggo","...gggo","..ggGGo",".ggGGoy","GgggGoy","GGggGGo","Gg.gGGg","GG.gGo."],
8),mini:mk(["...b","..bw",".bww","bwwd","b.wd"],4)},SHIPS=[{n:"Falcon",desc:"balanced",skill:"Overdrive",spr:"player",
spd:295,fire:.13,lives:3,dmg:1,r:13},{n:"Wraith",desc:"fast, tiny hitbox",skill:"Phase",spr:"wraith",spd:360,fire:.11,
lives:3,dmg:1,r:10},{n:"Titan",desc:"tough, strong shots",skill:"Nova",spr:"titan",spd:240,fire:.16,lives:4,dmg:2,
r:15}],shipIdx=0,ship=SHIPS[0],charge=0,skillCD=0,skillMax=14;try{shipIdx=((+localStorage.getItem("driftline-ship")||0)%3+3)%3}
catch{}ship=SHIPS[shipIdx],document.getElementById("ship").textContent="Ship: "+ship.n;function setShip(i){if(!(state!=="ready"&&state!=="over")){
shipIdx=(i%3+3)%3,ship=SHIPS[shipIdx],document.getElementById("ship").textContent="Ship: "+ship.n;try{localStorage.setItem("driftline-ship",
shipIdx)}catch{}state==="ready"&&newGame()}}var vs={t:0,max:1,f:0,line:""},trail=[],lastTx=0,lastTy=0,BNAME=["DREADNOUGHT",
"MANTIS","CORE"],TAUNTS=[["Fresh meat! Show me what you have.","Another pilot. How boring.","Turn back now, little fighter."],
["You dare scratch my armor?!","Now I get serious.","Impressive. Now die."],["Witness my true power!","This is where your line ends!",
"You cannot escape the core!"]];function startVs(f,max){vs.t=vs.max=max,vs.f=f,vs.line=TAUNTS[f][Math.floor(Math.random()*3)],
shake=10,sfx("vs")}function reap(){for(var i=enemies.length-1;i>=0;i--){var e=enemies[i];e.hp>0||(enemies.splice(i,
1),runStats.kills++,e.kind==="boss"&&runStats.bosses++,addScore(e.score,e.x,e.y),boom(e.x,e.y,e.kind==="boss"?"#ffd75e":"#ff9d5e",
e.kind==="boss"?110:26,e.kind==="boss"?380:230),sfx(e.kind==="boss"?"bigboom":"boom",e.x),e.kind==="boss"?(bossRef=null,
shake=13,waveT=1.6,charge=100,say("Capital ship destroyed.","SHIP DESTROYED")):dropPowerup(e.x,e.y))}}function laserDmg(dt){
enemies.forEach(function(e){e.y<player.y&&Math.abs(e.x-player.x)<e.r+8&&(e.hp-=(e.kind==="boss"?14:30)*dt,e.flash=.05)}
),Math.random()<.5&&boom(player.x+rnd(-4,4),rnd(40,player.y-20),"#ff9de6",1,30),reap()}function formTrio(){player.tri=10,
player.wing=2,boom(player.x,player.y,"#5ee0ff",24,220),sfx("life"),say("Trio formation.","TRIO FORM")}function transform(){
state!=="playing"||charge<100||(charge=0,formTrio())}function useSkill(){if(!(state!=="playing"||skillCD>0)){if(skillCD=skillMax,
shipIdx===0)player.odT=5,say("Overdrive engaged.","OVERDRIVE");else if(shipIdx===1)player.invulnT=2.5,player.boostT=2.5,
say("Phase dash.","PHASE");else{for(var k=0;k<24;k++){var a=k*Math.PI/12;bullets.push({x:player.x,y:player.y,vx:Math.cos(a)*420,
vy:Math.sin(a)*420,r:4,dmg:3})}ebullets=ebullets.filter(function(b){return Math.hypot(b.x-player.x,b.y-player.y)>140}
),shake=8,say("Nova blast.","NOVA")}boom(player.x,player.y,"#8fd0ff",30,260),sfx("skill"+shipIdx)}}var bgC=document.createElement("canvas"),
nebC=document.createElement("canvas"),plC=document.createElement("canvas"),bloomC=document.createElement("canvas"),
GL={};bgC.width=nebC.width=W,bgC.height=nebC.height=H,plC.width=plC.height=200,bloomC.width=120,bloomC.height=160,
(function(){var c=bgC.getContext("2d"),g=c.createLinearGradient(0,0,0,H);g.addColorStop(0,"#070d1a"),g.addColorStop(1,
"#14263f"),c.fillStyle=g,c.fillRect(0,0,W,H),c=nebC.getContext("2d"),[[.78,.28,230,"90,70,180",.28],[.1,.78,240,
"40,140,170",.22],[.5,.55,200,"170,60,120",.14]].forEach(function(n){[-H,0,H].forEach(function(dy){var cy=H*n[1]+dy,
q=c.createRadialGradient(W*n[0],cy,10,W*n[0],cy,n[2]);q.addColorStop(0,"rgba("+n[3]+","+n[4]+")"),q.addColorStop(1,
"rgba("+n[3]+",0)"),c.fillStyle=q,c.fillRect(0,0,W,H)})}),c=plC.getContext("2d");var pg=c.createRadialGradient(80,
78,6,100,100,62);pg.addColorStop(0,"#7fa6e8"),pg.addColorStop(.55,"#35569a"),pg.addColorStop(1,"#0e1a3a"),c.fillStyle=pg,
c.beginPath(),c.arc(100,100,56,0,7),c.fill(),c.strokeStyle="rgba(143,208,255,0.35)",c.lineWidth=3,c.beginPath(),
c.arc(100,100,56,0,7),c.stroke(),c.translate(100,100),c.rotate(-.35),c.strokeStyle="rgba(200,170,255,0.5)",c.lineWidth=5,
c.beginPath(),c.ellipse(0,0,92,18,0,0,7),c.stroke()})();function glow(col){if(!GL[col]){var k=document.createElement("canvas");
k.width=k.height=64;var x=k.getContext("2d"),g=x.createRadialGradient(32,32,0,32,32,32);g.addColorStop(0,col),
g.addColorStop(1,"rgba(0,0,0,0)"),x.fillStyle=g,x.fillRect(0,0,64,64),GL[col]=k}return GL[col]}function drawGlow(col,
x,y,rad,a){ctx.globalAlpha=Math.max(0,Math.min(1,a)),ctx.drawImage(glow(col),x-rad,y-rad,rad*2,rad*2)}function drawSprite(sp,
x,y,S,fl){ctx.imageSmoothingEnabled=!1,ctx.drawImage(fl?sp.f:sp.n,Math.round(x-sp.w*S/2),Math.round(y-sp.h*S/2),
sp.w*S,sp.h*S)}applyStyle();var scoreEl=document.getElementById("score"),msgEl=document.getElementById("msg"),
keys={},pointer=null,state="ready",last=performance.now(),shake=0,player,enemies,bullets,ebullets,parts,powerups,
stars,wave,spawnQueue,upgradeChoices=[],upgradeHistory=[],runStats={kills:0,bosses:0,damageTaken:0},score,lives,
combo,comboT,spawnT,waveT,submitted,bossRef,flashT,audio=null,soundOn=!1,lastShotSfx=0;function resetStars(){stars=[];
for(var i=0;i<130;i++)stars.push({x:Math.random()*W,y:Math.random()*H,s:.3+Math.random()*1.7,v:18+Math.random()*95}
)}function newGame(){player={x:W/2,y:H-90,r:ship.r,speed:ship.spd,fireT:0,spreadT:0,boostT:0,shield:!1,invulnT:0,
tilt:0,odT:0,laserT:0,homeT:0,homeFire:0,tri:0,wing:0,fireRateMult:1,damageMult:1,speedMult:1,permaSpread:0,maxLives:ship.lives,
scoreMult:1},upgradeHistory=[],runStats={kills:0,bosses:0,damageTaken:0},document.getElementById("upgradePanel").hidden=!0,
enemies=[],bullets=[],ebullets=[],parts=[],powerups=[],popups=[],rings=[],trail=[],vs.t=0,bombs=1,wave=0,spawnQueue=0,
spawnT=0,waveT=.6,score=0,lives=ship.lives,charge=0,skillCD=0,combo=0,comboT=0,submitted=!1,bossRef=null,flashT=0,
shake=0,scoreEl.textContent="0",msgEl.textContent="",resetStars()}function startWave(){if(wave++,waveT=0,sfx("wave"),
wave%5===0){spawnBoss(),say("Wave "+wave+": capital ship inbound.","CAPITAL SHIP");return}spawnQueue=Math.min(36,
6+wave*3),spawnT=.2,say("Wave "+wave,"WAVE "+wave)}function spawnEnemy(){var roll=Math.random(),kind="drone";wave>=2&&roll>.78?kind="gunship":wave>=1&&roll>.45&&(kind="interceptor");
var base={kind,x:36+Math.random()*(W-72),y:-34,t:Math.random()*6,fireT:.8+Math.random()*1.4,flash:0};kind==="drone"&&(base.hp=1+Math.floor(wave/6),
base.r=14,base.vy=88+wave*4,base.score=100),kind==="interceptor"&&(base.hp=3+Math.floor(wave/4),base.r=16,base.vy=64+wave*3,
base.score=250),kind==="gunship"&&(base.hp=9+wave,base.r=25,base.vy=34+wave*1.5,base.score=600),wave>=8&&Math.random()<Math.min(.28,
.035+(wave-8)*.012)&&(base.elite=!0,base.hp=Math.ceil(base.hp*2.2),base.vy*=1.18,base.score=Math.round(base.score*2.4),
base.r+=3),base.maxHp=base.hp,enemies.push(base)}function spawnBoss(){var hp=140+wave*22;bossRef={kind:"boss",
x:W/2,y:-70,r:64,hp,maxHp:hp,vy:42,t:0,fireT:1.2,spawnT:4,score:5e3,flash:0,entered:!1,form:0},enemies.push(bossRef),
startVs(0,1.3)}function boom(x,y,color,n,power){if(parts.length>400&&(n=Math.min(n,4)),n>=20){rings.push({x,y,
t:.4,m:.4,R:Math.min(power*.5,200),c:color});for(var s2=0;s2<6;s2++)parts.push({x:x+rnd(-8,8),y:y+rnd(-8,8),vx:rnd(-20,
20),vy:rnd(-40,-5),life:.9,max:.9,color:"#3a4358",r:rnd(5,9)})}for(var i=0;i<n;i++){var a=Math.random()*6.283,
sp=30+Math.random()*power;parts.push({x,y,vx:Math.cos(a)*sp,vy:Math.sin(a)*sp,life:.35+Math.random()*.55,max:.9,
color,r:1.5+Math.random()*2.6})}}function dropPowerup(x,y){if(!(Math.random()>.2)){var kinds=["spread","speed",
"shield","bomb","spread","speed","shield","life","laser","homing","tri"];powerups.push({x,y,r:12,vy:105,kind:kinds[Math.floor(Math.random()*kinds.length)],
t:0})}}function addScore(base,x,y){combo++,comboT=3;var mult=1+Math.min(4,Math.floor(combo/10));score+=Math.round(base*mult*(player?player.scoreMult:1)),
scoreEl.textContent=String(score),x!==void 0&&(popups.push({x,y,t:.8,txt:"+"+Math.round(base*mult*player.scoreMult)}
),charge=Math.min(100,charge+5),skillCD-=.4)}function fireGuns(dt){if(player.fireT-=dt,!(player.fireT>0)){player.fireT=ship.fire/player.fireRateMult/(player.odT>0?2:1);
var angles=player.spreadT>0||player.permaSpread>0?[-.24,-.12,0,.12,.24]:[0];player.spreadT>0&&player.spreadT<4&&(angles=[-.16,
0,.16]);for(var i=0;i<angles.length;i++)bullets.push({x:player.x+Math.sin(angles[i])*10,y:player.y-18,vx:Math.sin(angles[i])*560,
vy:-Math.cos(angles[i])*560,r:3.5,dmg:ship.dmg*player.damageMult});for(var w=0;w<player.wing;w++)bullets.push({
x:player.x+(w?38:-38),y:player.y-4,vx:0,vy:-560,r:3.5,dmg:1});boom(player.x,player.y-20,"#ffe28a",1,25),sfx("shoot",
player.x)}}function enemyShoot(e){var dx=player.x-e.x,dy=player.y-e.y,d=Math.max(1,Math.hypot(dx,dy)),sp=e.kind==="boss"?205:175+wave*4;
function shot(a){ebullets.push({x:e.x,y:e.y+e.r*.6,vx:Math.cos(a)*sp,vy:Math.sin(a)*sp,r:4})}var aim=Math.atan2(dy,
dx);if(e.kind==="interceptor")shot(aim);else if(e.kind==="gunship")shot(aim-.22),shot(aim),shot(aim+.22);else if(e.kind==="boss"){
var frac=e.hp/e.maxHp;if(frac>.66)shot(aim-.14),shot(aim),shot(aim+.14);else if(frac>.33)for(var i=-2;i<=2;i++)shot(Math.PI/2+i*.24);
else for(var j=0;j<10;j++)shot(e.t*1.7+j*.628)}}function dropBomb(){state!=="playing"||bombs<=0||(bombs--,ebullets=[],
shake=12,flashT=.1,player.invulnT=Math.max(player.invulnT,.6),boom(player.x,player.y,"#c77dff",60,420),sfx("bomb"),
enemies.forEach(function(e){e.hp-=e.kind==="boss"?25:12,e.flash=.2}),reap(),say("Bomb away."))}function hurtPlayer(){
if(!(player.invulnT>0||state!=="playing")){if(player.wing>0){player.wing--,player.invulnT=1,boom(player.x+(player.wing?38:-38),
player.y,"#5ee0ff",20,200),sfx("hurt"),msgEl.textContent="Wingman lost.";return}if(player.shield){player.shield=!1,
player.invulnT=1.2,boom(player.x,player.y,"#7dffb0",18,160),sfx("shield"),msgEl.textContent="Shield absorbed the hit.";
return}if(lives--,runStats.damageTaken++,combo=0,shake=9,flashT=.18,boom(player.x,player.y,"#ffb35e",34,240),sfx("hurt"),
player.spreadT=0,player.boostT=0,lives<=0){gameOver();return}player.invulnT=2.2,player.x=W/2,player.y=H-90,msgEl.textContent="Fighter lost - "+lives+" left."}
}var UPGRADE_POOL=[{id:"overclock",icon:"\u26A1",name:"Overclocked Reactor",desc:"Fire rate +18%. More shots, more pressure.",
apply:function(){player.fireRateMult*=1.18}},{id:"weapon",icon:"\u2726",name:"Plasma Focusing",desc:"Weapon damage +25%. Hits harder against armor.",
apply:function(){player.damageMult*=1.25}},{id:"spread",icon:"\u2723",name:"Multi-Lock Array",desc:"Permanent five-lane spread fire.",
apply:function(){player.permaSpread=1}},{id:"thruster",icon:"\u27A4",name:"Vector Thrusters",desc:"Movement speed +14%. Easier to dodge.",
apply:function(){player.speedMult*=1.14,player.speed=ship.spd*player.speedMult}},{id:"hull",icon:"\u2B21",name:"Reinforced Hull",
desc:"Maximum hull +1 and repair one life.",apply:function(){player.maxLives=Math.min(8,player.maxLives+1),lives=Math.min(player.maxLives,
lives+1)}},{id:"shield",icon:"\u25C8",name:"Aegis Shield",desc:"Restore a protective shield immediately.",apply:function(){
player.shield=!0}},{id:"bomb",icon:"\u2739",name:"Singularity Bomb",desc:"Add one bomb, up to the carry limit of five.",
apply:function(){bombs=Math.min(5,bombs+1)}},{id:"score",icon:"\u25C6",name:"Combat Analytics",desc:"Score gain +15% for the rest of this run.",
apply:function(){player.scoreMult*=1.15}},{id:"missile",icon:"\u27B6",name:"Hunter Drones",desc:"Homing missiles stay active longer.",
apply:function(){player.homeT=Math.max(player.homeT,14)}},{id:"laser",icon:"\u2301",name:"Particle Lance",desc:"Activate a sustained laser beam.",
apply:function(){player.laserT=Math.max(player.laserT,9)}}];function openUpgradeSelection(){if(state==="playing"){
state="upgrade",upgradeChoices=[];for(var pool=UPGRADE_POOL.filter(function(u){return!(u.id==="spread"&&player.permaSpread)}
);upgradeChoices.length<3&&pool.length;){var idx=Math.floor(Math.random()*pool.length);upgradeChoices.push(pool.splice(idx,
1)[0])}var host=document.getElementById("upgradeChoices");host.textContent="",upgradeChoices.forEach(function(u,
i){var b=document.createElement("button");b.type="button",b.className="upgrade-card";var ic=document.createElement("span");
ic.className="upgrade-icon",ic.textContent=u.icon;var tx=document.createElement("span"),hd=document.createElement("b"),
sm=document.createElement("small");hd.textContent=String(i+1)+". "+u.name,sm.textContent=u.desc,tx.appendChild(hd),
tx.appendChild(sm),b.appendChild(ic),b.appendChild(tx),b.addEventListener("click",function(){chooseUpgrade(i)}
),host.appendChild(b)}),document.getElementById("upgradePanel").hidden=!1,say("Wave "+wave+" cleared. Select one upgrade.",
"SYSTEM UPGRADE")}}function chooseUpgrade(i){if(!(state!=="upgrade"||!upgradeChoices[i])){var u=upgradeChoices[i];
u.apply(),upgradeHistory.push(u.id),document.getElementById("upgradePanel").hidden=!0,state="playing",waveT=.25,
startWave(),say(u.name+" installed.","UPGRADE INSTALLED")}}function gameOver(){if(state="over",shake=14,boom(player.x,
player.y,"#ffd75e",70,330),sfx("over"),msgEl.textContent="Game over - score "+score+".",score>best){best=score,
document.getElementById("best").textContent=best;try{localStorage.setItem("driftline-best",best)}catch{}}score>0&&(nameEl.value.trim()?submitScore(!0):msgEl.textContent+=" Enter a pilot name to save it.")}
function update(dt){var i,e,b;for(i=0;i<stars.length;i++){var s=stars[i];s.y+=s.v*dt*(state==="playing"?1.7:.5),
s.y>H&&(s.y=-2,s.x=Math.random()*W)}if(parts=parts.filter(function(p){return p.life-=dt,p.x+=p.vx*dt,p.y+=p.vy*dt,
p.vx*=.96,p.vy*=.96,p.life>0}),shake>0&&(shake=Math.max(0,shake-dt*26)),flashT>0&&(flashT-=dt),banner.t>0&&(banner.t-=dt),
rings=rings.filter(function(q){return q.t-=dt,q.t>0}),trail=trail.filter(function(q){return q.t-=dt,q.t>0}),popups=popups.filter(function(p){
return p.t-=dt,p.y-=28*dt,p.t>0}),state==="playing"){if(vs.t>0){vs.t-=dt;return}comboT>0&&(comboT-=dt,comboT<=0&&(combo=0));
var sp=player.speed*(player.boostT>0?1.55:1),mx=0,my=0;if((keys.arrowleft||keys.a)&&(mx-=1),(keys.arrowright||keys.d)&&(mx+=1),
(keys.arrowup||keys.w)&&(my-=1),(keys.arrowdown||keys.s)&&(my+=1),mx||my){var m=Math.hypot(mx,my);player.x+=mx/m*sp*dt,
player.y+=my/m*sp*dt,pointer=null}else if(pointer){var dx=pointer.x-player.x,dy=pointer.y-player.y,dist=Math.hypot(dx,
dy),step=Math.min(dist,sp*2.1*dt);dist>1&&(player.x+=dx/dist*step,player.y+=dy/dist*step)}if(player.tilt+=((mx*.35||0)-player.tilt)*Math.min(1,
dt*10),player.x=Math.max(20,Math.min(W-20,player.x)),player.y=Math.max(40,Math.min(H-26,player.y)),Math.hypot(lastTx-player.x,
lastTy-player.y)>2&&(trail.push({x:player.x,y:player.y,t:.22}),lastTx=player.x,lastTy=player.y),player.spreadT>0&&(player.spreadT-=dt),
player.boostT>0&&(player.boostT-=dt),player.invulnT>0&&(player.invulnT-=dt),player.odT>0&&(player.odT-=dt),skillCD>0&&(skillCD-=dt),
player.tri>0&&(player.tri-=dt,player.tri<=0&&(player.wing=0)),player.laserT>0&&(player.laserT-=dt,laserDmg(dt)),
player.homeT>0&&(player.homeT-=dt,player.homeFire-=dt,player.homeFire<=0)){player.homeFire=.45;for(var hs=-1;hs<=1;
hs+=2)bullets.push({x:player.x+hs*14,y:player.y-6,vx:hs*140,vy:-220,r:4,dmg:2,hom:!0})}for(fireGuns(dt),Math.random()<.7&&parts.push({
x:player.x+(Math.random()-.5)*4,y:player.y+16,vx:(Math.random()-.5)*20,vy:80+Math.random()*60,life:.3,max:.3,color:Math.random()<.5?"#ffb35e":"#ffe28a",
r:1.5+Math.random()*1.5}),spawnQueue>0?(spawnT-=dt,spawnT<=0&&(spawnEnemy(),spawnQueue--,spawnT=Math.max(.28,.85-wave*.04))):enemies.length===0&&(waveT-=dt,
waveT<=0&&(wave>0?(score+=Math.round(250*wave*(player.scoreMult||1)),popups.push({x:W/2,y:H*.42,t:1.2,txt:"WAVE CLEAR +"+Math.round(250*wave*(player.scoreMult||1))}
),scoreEl.textContent=String(score),openUpgradeSelection()):startWave())),i=enemies.length-1;i>=0;i--){if(e=enemies[i],
e.t+=dt,e.flash>0&&(e.flash-=dt),e.kind==="drone")e.y+=e.vy*dt,e.x+=Math.sin(e.t*2.6)*46*dt;else if(e.kind==="interceptor")e.y+=e.vy*dt,
e.x+=Math.sin(e.t*1.7)*120*dt;else if(e.kind==="gunship")e.y<120?e.y+=e.vy*dt:(e.x+=Math.sin(e.t*.7)*55*dt,e.y+=13*dt);
else if(e.kind==="boss"){var bf=e.hp<e.maxHp*.33?2:e.hp<e.maxHp*.66?1:0;e.entered&&bf!==e.form&&(e.form=bf,shake=14,
flashT=.15,ebullets=[],boom(e.x,e.y,"#ffd75e",60,380),sfx("alarm"),startVs(bf,1.1),say("Capital ship changes form.",
"FORM "+(bf+1))),e.entered?(e.x=W/2+Math.sin(e.t*[.45,.8,1.1][e.form])*(W/2-96),e.form===2&&(e.y=104+Math.sin(e.t*1.6)*40)):(e.y+=e.vy*dt,
e.y>=104&&(e.y=104,e.entered=!0)),e.entered&&e.hp<e.maxHp*.55&&(e.spawnT-=dt,e.spawnT<=0&&(e.spawnT=5,enemies.push({
kind:"drone",x:e.x-56,y:e.y+30,r:14,hp:2,maxHp:2,vy:96,t:0,fireT:9,score:100,flash:0}),enemies.push({kind:"drone",
x:e.x+56,y:e.y+30,r:14,hp:2,maxHp:2,vy:96,t:2,fireT:9,score:100,flash:0})))}if(e.x=Math.max(e.r,Math.min(W-e.r,
e.x)),(e.kind!=="drone"||wave>=3)&&(e.fireT-=dt,e.fireT<=0&&e.y>10&&e.y<H-160&&(enemyShoot(e),e.fireT=(e.kind==="boss"?.95:1.7+Math.random()*1.3)*Math.max(.55,
1-wave*.02))),e.y>H+50){enemies.splice(i,1),e===bossRef&&(bossRef=null);continue}Math.hypot(e.x-player.x,e.y-player.y)<e.r+player.r-3&&(e.kind!=="boss"&&(enemies.splice(i,
1),boom(e.x,e.y,"#ff9d5e",22,200)),hurtPlayer())}bullets=bullets.filter(function(bl){if(bl.hom){for(var tg=null,
bd=1e9,q=0;q<enemies.length;q++){var dd=Math.hypot(enemies[q].x-bl.x,enemies[q].y-bl.y);dd<bd&&(bd=dd,tg=enemies[q])}
if(tg){for(var cur=Math.atan2(bl.vy,bl.vx),df=Math.atan2(tg.y-bl.y,tg.x-bl.x)-cur;df>Math.PI;)df-=6.283;for(;df<-Math.PI;
)df+=6.283;cur+=df*Math.min(1,dt*6),bl.vx=Math.cos(cur)*340,bl.vy=Math.sin(cur)*340}}if(bl.x+=bl.vx*dt,bl.y+=bl.vy*dt,
bl.y<-16||bl.y>H+16||bl.x<-16||bl.x>W+16)return!1;for(var j=0;j<enemies.length;j++)if(e=enemies[j],Math.hypot(e.x-bl.x,
e.y-bl.y)<e.r+bl.r)return e.hp-=bl.dmg||1,e.flash=.07,boom(bl.x,bl.y,"#fff3b0",3,90),sfx("hit",bl.x),e.hp<=0&&(enemies.splice(j,
1),runStats.kills++,e.kind==="boss"&&runStats.bosses++,addScore(e.score,e.x,e.y),boom(e.x,e.y,e.kind==="boss"?"#ffd75e":"#ff9d5e",
e.kind==="boss"?110:26,e.kind==="boss"?380:230),sfx(e.kind==="boss"?"bigboom":"boom",e.x),e.kind==="boss"?(bossRef=null,
shake=13,waveT=1.6,say("Capital ship destroyed.","SHIP DESTROYED")):dropPowerup(e.x,e.y)),!1;return!0}),ebullets=ebullets.filter(function(bl){
return bl.x+=bl.vx*dt,bl.y+=bl.vy*dt,bl.y>H+16||bl.y<-16||bl.x<-16||bl.x>W+16?!1:Math.hypot(bl.x-player.x,bl.y-player.y)<bl.r+player.r-4?(hurtPlayer(),
!1):!0}),powerups=powerups.filter(function(p){return p.t+=dt,p.y+=p.vy*dt,p.x+=Math.sin(p.t*3)*22*dt,p.y>H+20?!1:Math.hypot(p.x-player.x,
p.y-player.y)<p.r+player.r+4?(p.kind==="spread"&&(player.spreadT=10,msgEl.textContent="Spread shot online."),p.kind==="speed"&&(player.boostT=8,
msgEl.textContent="Engine boost online."),p.kind==="shield"&&(player.shield=!0,msgEl.textContent="Shield up."),
p.kind==="bomb"&&(bombs=Math.min(5,bombs+1),msgEl.textContent="Bomb ready (B / Space)."),p.kind==="life"&&(lives=Math.min(player.maxLives,
lives+1),msgEl.textContent="Extra life."),p.kind==="laser"&&(player.laserT=6,msgEl.textContent="Laser beam online."),
p.kind==="homing"&&(player.homeT=9,msgEl.textContent="Homing missiles online."),p.kind==="tri"&&formTrio(),boom(p.x,
p.y,"#aef3ff",14,140),sfx(p.kind==="life"?"life":p.kind==="shield"?"shield":"power"),!1):!0})}}function poly(points,
fill){ctx.beginPath(),ctx.moveTo(points[0][0],points[0][1]);for(var i=1;i<points.length;i++)ctx.lineTo(points[i][0],
points[i][1]);ctx.closePath(),ctx.fillStyle=fill,ctx.fill()}function drawPlayerVec(){if(state!=="over"&&!(player.invulnT>0&&Math.floor(player.invulnT*12)%2===0)){
ctx.save(),ctx.translate(player.x,player.y),ctx.rotate(player.tilt);var flame=10+Math.random()*9;poly([[-5,14],
[0,14+flame],[5,14]],"#ffb35e"),poly([[0,-22],[5,-4],[20,13],[8,10],[4,16],[-4,16],[-8,10],[-20,13],[-5,-4]],"#dbe7f5"),
poly([[0,-22],[5,-4],[4,8],[-4,8],[-5,-4]],"#8fd0ff"),poly([[-20,13],[-8,10],[-9,16]],"#1d4e89"),poly([[20,13],
[8,10],[9,16]],"#1d4e89"),ctx.fillStyle="#ffd75e",ctx.beginPath(),ctx.arc(0,-8,3.4,0,7),ctx.fill(),ctx.restore(),
player.shield&&(ctx.beginPath(),ctx.arc(player.x,player.y,25,0,7),ctx.strokeStyle="rgba(125,255,176,0.85)",ctx.lineWidth=2,
ctx.stroke())}}function drawEnemyVec(e){ctx.save(),ctx.translate(e.x,e.y);var body=e.flash>0?"#ffffff":null;if(e.kind==="drone")poly([[0,
16],[13,-6],[5,-13],[-5,-13],[-13,-6]],body||"#e05e5e"),ctx.fillStyle="#5e1d1d",ctx.beginPath(),ctx.arc(0,0,5,
0,7),ctx.fill(),ctx.fillStyle="#ffd75e",ctx.beginPath(),ctx.arc(0,0,2.2,0,7),ctx.fill();else if(e.kind==="interceptor")poly([[0,
20],[7,2],[22,-12],[8,-8],[4,-18],[-4,-18],[-8,-8],[-22,-12],[-7,2]],body||"#c77dff"),ctx.fillStyle="#ffd75e",
ctx.beginPath(),ctx.arc(0,2,4,0,7),ctx.fill();else if(e.kind==="gunship")poly([[-26,-14],[26,-14],[20,16],[8,24],
[-8,24],[-20,16]],body||"#7d8aa0"),poly([[-26,-14],[-38,8],[-20,16]],body||"#55637a"),poly([[26,-14],[38,8],[20,
16]],body||"#55637a"),ctx.fillStyle="#e05e5e",ctx.beginPath(),ctx.arc(0,2,8,0,7),ctx.fill(),ctx.fillStyle="#ffd75e",
ctx.beginPath(),ctx.arc(0,2,3.4,0,7),ctx.fill(),ctx.fillStyle="#2b4066",ctx.fillRect(-22,14,7,12),ctx.fillRect(15,
14,7,12);else{poly([[-78,-30],[78,-30],[62,26],[30,44],[-30,44],[-62,26]],body||"#5b6b84"),poly([[-78,-30],[-104,
16],[-62,26]],body||"#43536b"),poly([[78,-30],[104,16],[62,26]],body||"#43536b"),poly([[-34,-46],[34,-46],[46,
-30],[-46,-30]],body||"#71839f"),ctx.fillStyle="#e05e5e",ctx.beginPath(),ctx.arc(0,4,17,0,7),ctx.fill(),ctx.fillStyle="#ffd75e",
ctx.beginPath(),ctx.arc(0,4,7,0,7),ctx.fill(),ctx.fillStyle="#2b4066",ctx.fillRect(-58,22,11,20),ctx.fillRect(47,
22,11,20),ctx.fillRect(-6,34,12,20),ctx.fillStyle="#8fd0ff";for(var i=-3;i<=3;i++)ctx.fillRect(i*17-3,-22,6,4)}
ctx.restore(),(e.kind==="gunship"||e.kind==="interceptor")&&e.hp<e.maxHp&&(ctx.fillStyle="#2b4066",ctx.fillRect(e.x-18,
e.y-e.r-10,36,4),ctx.fillStyle="#7dffb0",ctx.fillRect(e.x-18,e.y-e.r-10,36*Math.max(0,e.hp/e.maxHp),4))}function drawVs(){
var p=1-vs.t/vs.max,e=1-Math.pow(1-Math.min(1,p/.3),3),cy=H*.42,i;for(ctx.fillStyle="rgba(4,8,16,0.74)",ctx.fillRect(0,
H*.22,W,H*.5),ctx.fillStyle="rgba(255,255,255,0.16)",i=0;i<16;i++)ctx.fillRect((i*97+p*1500)%(W+120)-60,H*.22+i*61%(H*.5),
120,2);if(ctx.fillStyle="#ffd75e",ctx.fillRect(0,H*.22,W*e,4),ctx.fillRect(W-W*e,H*.72-4,W*e,4),drawSprite(SPR[ship.spr],
-90+(W*.25+90)*e,cy,6,!1),drawSprite(SPR[["boss","boss2","boss3"][vs.f]],W+120-(W+120-W*.7)*e,cy,4,!1),ctx.textAlign="center",
ctx.textBaseline="middle",ctx.font="bold "+Math.round(14*FS)+"px "+FF,ctx.fillStyle="#8fd0ff",ctx.fillText(ship.n.toUpperCase(),
W*.25,cy+72),ctx.fillStyle="#ff7d7d",ctx.fillText(BNAME[vs.f],W*.7,cy+72),p>.25){var sz=Math.round((54+(p<.45?(.45-p)*140:0))*FS);
ctx.font="bold "+sz+"px "+FF,ctx.lineWidth=5,ctx.strokeStyle="#050a14",ctx.strokeText("VS",W/2,cy),ctx.fillStyle="#ffd75e",
ctx.fillText("VS",W/2,cy)}var by=H*.58;ctx.fillStyle="#050a14",ctx.fillRect(24,by,W-48,58),ctx.strokeStyle="#ffd75e",
ctx.lineWidth=2,ctx.strokeRect(24,by,W-48,58);var n=Math.max(0,Math.min(vs.line.length,Math.floor((p-.25)/.45*vs.line.length)));
ctx.textAlign="left",ctx.font="bold "+Math.round(12*FS)+"px "+FF,ctx.fillStyle="#ff7d7d",ctx.fillText(BNAME[vs.f]+":",
36,by+16),ctx.font=Math.round(14*FS)+"px "+FF,ctx.fillStyle="#e8eef7",ctx.fillText(vs.line.slice(0,n),36,by+38),
p<.1&&(ctx.fillStyle="rgba(255,255,255,"+.6*(1-p/.1)+")",ctx.fillRect(0,0,W,H)),ctx.textBaseline="top"}function drawPlayer(){
if(state!=="over")for(var w=0;w<player.wing;w++)drawSprite(SPR.mini,player.x+(w?38:-38),player.y+4,2,!1);if(!pixel)return drawPlayerVec();
if(state!=="over"&&!(player.invulnT>0&&Math.floor(player.invulnT*12)%2===0)){var fl=4+Math.floor(Math.random()*3)*2;
ctx.fillStyle="#ffb35e",ctx.fillRect(player.x-4,player.y+12,8,fl+4),ctx.fillStyle="#ffe28a",ctx.fillRect(player.x-2,
player.y+12,4,fl),drawSprite(SPR[ship.spr],player.x,player.y,2,!1),player.shield&&(ctx.beginPath(),ctx.arc(player.x,
player.y,25,0,7),ctx.strokeStyle="rgba(125,255,176,0.85)",ctx.lineWidth=2,ctx.stroke())}}function drawEnemy(e){
if(!pixel)return drawEnemyVec(e);var S={drone:2,interceptor:2,gunship:3,boss:5}[e.kind],sp=SPR[e.kind==="boss"?["boss",
"boss2","boss3"][e.form]:e.kind],hh=sp.h*S/2;(e.kind==="boss"?[-46,46]:[0]).forEach(function(dx){ctx.fillStyle=Math.floor(e.t*12)%2?"#ffb35e":"#ffe28a",
ctx.fillRect(Math.round(e.x+dx-2),Math.round(e.y-hh-6),4,6+Math.floor(e.t*12)%2*4)}),drawSprite(sp,e.x,e.y,S,e.flash>0),
(e.kind==="gunship"||e.kind==="interceptor")&&e.hp<e.maxHp&&(ctx.fillStyle="#2b4066",ctx.fillRect(e.x-18,e.y-e.r-10,
36,4),ctx.fillStyle="#7dffb0",ctx.fillRect(e.x-18,e.y-e.r-10,36*Math.max(0,e.hp/e.maxHp),4))}function premiumShipFinish(){
if(!(state==="over"||pixel)){var x=player.x,y=player.y,t=performance.now()*.001;ctx.save(),ctx.translate(x,y),
ctx.rotate(player.tilt),ctx.globalCompositeOperation="lighter";var flame=18+Math.sin(t*27)*4+(player.boostT>0||player.odT>0?15:0),
fg=ctx.createLinearGradient(0,12,0,38+flame);fg.addColorStop(0,"rgba(210,250,255,.95)"),fg.addColorStop(.28,"rgba(63,210,255,.9)"),
fg.addColorStop(1,"rgba(36,91,255,0)"),ctx.fillStyle=fg,ctx.beginPath(),ctx.moveTo(-5,11),ctx.quadraticCurveTo(-2,
24,0,34+flame),ctx.quadraticCurveTo(2,24,5,11),ctx.fill(),ctx.globalCompositeOperation="source-over";var metal=ctx.createLinearGradient(-20,
-10,20,12);metal.addColorStop(0,"rgba(255,255,255,.72)"),metal.addColorStop(.42,"rgba(115,208,255,.2)"),metal.addColorStop(1,
"rgba(15,44,88,.5)"),ctx.fillStyle=metal,ctx.beginPath(),ctx.moveTo(0,-24),ctx.lineTo(5,-5),ctx.lineTo(18,12),
ctx.lineTo(7,9),ctx.lineTo(0,15),ctx.lineTo(-7,9),ctx.lineTo(-18,12),ctx.lineTo(-5,-5),ctx.closePath(),ctx.fill(),
ctx.strokeStyle="rgba(192,245,255,.85)",ctx.lineWidth=1,ctx.stroke(),ctx.strokeStyle="rgba(99,222,255,.65)",ctx.lineWidth=1.2,
ctx.beginPath(),ctx.moveTo(-13,8),ctx.lineTo(-5,3),ctx.lineTo(0,-17),ctx.lineTo(5,3),ctx.lineTo(13,8),ctx.stroke(),
ctx.fillStyle="#eaffff",ctx.shadowColor="#5ce6ff",ctx.shadowBlur=12,ctx.beginPath(),ctx.ellipse(0,-7,3.2,7,0,0,
Math.PI*2),ctx.fill(),ctx.shadowBlur=0,ctx.fillStyle="rgba(109,226,255,.85)",ctx.fillRect(-15,10,5,2),ctx.fillRect(10,
10,5,2),ctx.restore(),player.shield&&(ctx.save(),ctx.globalCompositeOperation="lighter",ctx.strokeStyle="rgba(113,255,211,.65)",
ctx.lineWidth=1.2,ctx.setLineDash([5,4]),ctx.beginPath(),ctx.arc(x,y,29+Math.sin(t*4)*1.5,0,Math.PI*2),ctx.stroke(),
ctx.setLineDash([]),ctx.restore())}}function premiumEnemyFinish(e){if(!pixel){if(ctx.save(),ctx.translate(e.x,
e.y),ctx.globalCompositeOperation="lighter",e.elite){var ep=.5+.5*Math.sin(e.t*7);ctx.globalAlpha=.35+.25*ep,ctx.strokeStyle="#d98bff",
ctx.lineWidth=2,ctx.beginPath(),ctx.arc(0,0,e.r+7+ep*3,0,Math.PI*2),ctx.stroke(),ctx.globalAlpha=1}var c=e.kind==="boss"?"rgba(255,95,110,.8)":e.kind==="interceptor"?"rgba(208,125,255,.75)":"rgba(255,142,111,.7)";
if(ctx.strokeStyle=c,ctx.lineWidth=e.kind==="boss"?1.6:1,e.kind==="boss"){var pulse=.5+.5*Math.sin(e.t*4.2);ctx.globalAlpha=.28+.18*pulse,
ctx.strokeStyle="rgba(255,90,110,.8)",ctx.lineWidth=2,ctx.beginPath(),ctx.ellipse(0,5,94+Math.sin(e.t*2)*5,48,
0,0,Math.PI*2),ctx.stroke(),ctx.globalAlpha=1,ctx.beginPath(),ctx.moveTo(-70,-18),ctx.lineTo(-38,-8),ctx.lineTo(-18,
-24),ctx.moveTo(70,-18),ctx.lineTo(38,-8),ctx.lineTo(18,-24),ctx.stroke(),ctx.strokeStyle="rgba(255,218,153,.7)",
ctx.beginPath(),ctx.moveTo(-54,25),ctx.lineTo(-26,32),ctx.lineTo(0,37),ctx.lineTo(26,32),ctx.lineTo(54,25),ctx.stroke(),
ctx.fillStyle="rgba(255,80,100,.18)",ctx.fillRect(-58,-27,116,4),ctx.fillStyle="rgba(255,90,110,.85)",ctx.shadowColor="#ff536f",
ctx.shadowBlur=18,[-48,0,48].forEach(function(px){ctx.beginPath(),ctx.arc(px,18,3+pulse*1.5,0,Math.PI*2),ctx.fill()}
),ctx.shadowBlur=0}else{var engine=e.kind==="gunship"?11:7;ctx.globalAlpha=.65,ctx.fillStyle=c,ctx.shadowColor=c,
ctx.shadowBlur=13,[-engine,engine].forEach(function(px){ctx.beginPath(),ctx.ellipse(px,e.r*.55,2.2,5+Math.sin(e.t*20+px)*1.5,
0,0,Math.PI*2),ctx.fill()}),ctx.shadowBlur=0,ctx.globalAlpha=1,ctx.beginPath(),ctx.moveTo(-e.r*.7,-e.r*.25),ctx.lineTo(0,
-e.r*.65),ctx.lineTo(e.r*.7,-e.r*.25),ctx.stroke(),ctx.fillStyle=c,ctx.shadowColor=c,ctx.shadowBlur=10,ctx.beginPath(),
ctx.arc(0,2,e.kind==="gunship"?4:2.5,0,Math.PI*2),ctx.fill(),ctx.shadowBlur=0}if(e.flash>0){ctx.globalAlpha=Math.min(1,
e.flash*12),ctx.strokeStyle="#fff",ctx.lineWidth=2;for(var k=0;k<4;k++){var a=e.t*17+k*Math.PI/2;ctx.beginPath(),
ctx.moveTo(Math.cos(a)*e.r*.45,Math.sin(a)*e.r*.45),ctx.lineTo(Math.cos(a)*(e.r+8),Math.sin(a)*(e.r+8)),ctx.stroke()}
}ctx.restore()}}function premiumSpaceOverlay(){if(!pixel){var t=performance.now()*.001;ctx.save(),ctx.globalCompositeOperation="screen",
ctx.strokeStyle="rgba(94,170,255,.075)",ctx.lineWidth=1;for(var i=0;i<3;i++)ctx.beginPath(),ctx.ellipse(W*.5,H*.48,
120+i*48,210+i*60,Math.sin(t*.08+i)*.08,0,Math.PI*2),ctx.stroke();var haze=ctx.createRadialGradient(W*.5,H*.78,
4,W*.5,H*.78,260);haze.addColorStop(0,"rgba(30,105,180,.08)"),haze.addColorStop(1,"rgba(30,105,180,0)"),ctx.fillStyle=haze,
ctx.fillRect(0,0,W,H),ctx.restore()}}function draw(){var startPanel=document.getElementById("startPanel");startPanel&&(startPanel.style.display=state==="ready"?"grid":"none");
var m=pixel;ctx=m?pctx:mctx,m?(ctx.setTransform(.5,0,0,.5,0,0),ctx.imageSmoothingEnabled=!1):ctx.setTransform(dpr,
0,0,dpr,0,0),ctx.save(),shake>0&&!reduceMotion&&ctx.translate((Math.random()-.5)*shake,(Math.random()-.5)*shake);
var b;ctx.drawImage(bgC,-16,-16,W+32,H+32);var oy=Date.now()/90%H,py=Date.now()/160%(H+360)-180;ctx.drawImage(nebC,
0,oy),ctx.drawImage(nebC,0,oy-H),ctx.drawImage(plC,W*.18-100,py-100),premiumSpaceOverlay();for(var i=0;i<stars.length;
i++){var s=stars[i];ctx.fillStyle=s.s>1.5?"#e8eef7":i%7===0?"#ffd9a0":i%5===0?"#9fd0ff":"#7f97b8",ctx.globalAlpha=.55+.45*Math.sin(Date.now()/300+i),
!m&&state==="playing"&&s.v>75?ctx.fillRect(s.x,s.y,s.s,Math.min(20,s.v*.105)):ctx.fillRect(s.x,s.y,s.s,s.s*2.4),
ctx.globalAlpha=1}for(i=0;i<powerups.length;i++){var p=powerups[i],col={spread:"#ff7d7d",speed:"#ffb35e",shield:"#7dffb0",
bomb:"#c77dff",life:"#8fd0ff",laser:"#ff5ec8",homing:"#ffd75e",tri:"#5ee0ff"}[p.kind];ctx.globalCompositeOperation="lighter",
drawGlow(col,p.x,p.y,28,.45+.25*Math.sin(p.t*8)),ctx.globalCompositeOperation="source-over",ctx.globalAlpha=1,
ctx.beginPath(),ctx.arc(p.x,p.y,p.r,0,7),ctx.fillStyle="#16233a",ctx.fill(),ctx.strokeStyle=col,ctx.lineWidth=2.4,
ctx.stroke(),ctx.fillStyle=col,ctx.font="bold "+Math.round(13*FS)+"px "+FF,ctx.textAlign="center",ctx.textBaseline="middle",
ctx.fillText({spread:"S",speed:"E",shield:"O",bomb:"B",life:"+",laser:"L",homing:"H",tri:"T"}[p.kind],p.x,p.y+1)}
for(ctx.globalCompositeOperation="lighter",i=0;i<enemies.length;i++){var ge=enemies[i];drawGlow(ge.kind==="boss"?"rgba(255,90,90,0.7)":ge.kind==="interceptor"?"rgba(199,125,255,0.7)":"rgba(255,110,80,0.6)",
ge.x,ge.y,ge.r*2.2,.35+.1*Math.sin(ge.t*6))}for(ctx.globalAlpha=1,ctx.globalCompositeOperation="source-over",i=0;
i<enemies.length;i++)drawEnemy(enemies[i]),premiumEnemyFinish(enemies[i]);if(player.laserT>0&&state==="playing"){
ctx.globalCompositeOperation="lighter";var lw=8+Math.sin(Date.now()/40)*2;ctx.fillStyle="rgba(255,94,200,0.55)",
ctx.fillRect(player.x-lw,0,lw*2,player.y-18),ctx.fillStyle="rgba(255,255,255,0.9)",ctx.fillRect(player.x-2,0,4,
player.y-18),ctx.globalCompositeOperation="source-over"}for(ctx.fillStyle="#ffe28a",ctx.globalCompositeOperation="lighter",
i=0;i<bullets.length;i++){b=bullets[i];var bc=b.hom?"rgba(255,215,94,.95)":b.dmg>1?"rgba(255,145,86,.95)":"rgba(255,235,164,.95)";
ctx.strokeStyle=bc,ctx.lineCap="round",ctx.lineWidth=b.dmg>1?4:2.5,ctx.globalAlpha=.72,ctx.beginPath(),ctx.moveTo(b.x-b.vx*.075,
b.y-b.vy*.075),ctx.lineTo(b.x,b.y+7),ctx.stroke(),ctx.globalAlpha=1,ctx.fillStyle="#fff7d7",ctx.fillRect(b.x-1.3,
b.y-4,2.6,8),drawGlow(b.hom?"rgba(255,190,70,.9)":b.dmg>1?"rgba(255,115,70,.9)":"rgba(255,210,100,.9)",b.x,b.y,
b.dmg>1?19:13,.58)}for(ctx.lineCap="butt",i=0;i<ebullets.length;i++)b=ebullets[i],ctx.globalAlpha=.18,ctx.beginPath(),
ctx.arc(b.x,b.y,b.r+6,0,7),ctx.fillStyle="#ff315f",ctx.fill(),drawGlow("rgba(255,55,105,0.95)",b.x,b.y,19,.7),
ctx.globalAlpha=.65,ctx.strokeStyle="rgba(255,160,180,.8)",ctx.lineWidth=1.2,ctx.beginPath(),ctx.arc(b.x,b.y,b.r+2,
0,7),ctx.stroke(),ctx.globalAlpha=.35,ctx.strokeStyle="#ff5e7d",ctx.lineWidth=b.r*1.6,ctx.beginPath(),ctx.moveTo(b.x,
b.y),ctx.lineTo(b.x-b.vx*.05,b.y-b.vy*.05),ctx.stroke(),ctx.globalAlpha=1,ctx.beginPath(),ctx.arc(b.x,b.y,b.r,
0,7),ctx.fillStyle="#ff5e7d",ctx.fill(),ctx.beginPath(),ctx.arc(b.x,b.y,1.8,0,7),ctx.fillStyle="#fff",ctx.fill();
if(state==="playing"){for(ctx.globalCompositeOperation="lighter",i=0;i<trail.length;i++){var tq=trail[i];ctx.globalAlpha=tq.t/.22*(player.boostT>0||player.odT>0?.5:.2),
drawSprite(SPR[ship.spr],tq.x,tq.y+(1-tq.t/.22)*6,2,!0)}drawGlow("rgba(143,208,255,0.8)",player.x,player.y,34,
.3),drawGlow("rgba(255,160,70,0.9)",player.x,player.y+20,18,.5),ctx.globalAlpha=1}for(ctx.globalCompositeOperation="source-over",
drawPlayer(),premiumShipFinish(),i=0;i<rings.length;i++){var rg=rings[i];ctx.globalCompositeOperation="lighter",
drawGlow(rg.c,rg.x,rg.y,rg.R*.5*(2-rg.t/rg.m),rg.t/rg.m*.8),drawGlow("#ffffff",rg.x,rg.y,rg.R*.2,Math.pow(rg.t/rg.m,
2)),ctx.globalCompositeOperation="source-over",ctx.globalAlpha=rg.t/rg.m*.8;var rp=1-rg.t/rg.m,rr=rg.R*rp+4;ctx.strokeStyle=rg.c,
ctx.lineWidth=3.5*(1-rp*.45),ctx.beginPath(),ctx.arc(rg.x,rg.y,rr,0,7),ctx.stroke(),ctx.globalAlpha=rg.t/rg.m*.42,
ctx.lineWidth=1.2,ctx.beginPath(),ctx.arc(rg.x,rg.y,rr+8+rp*12,0,7),ctx.stroke(),ctx.globalAlpha=rg.t/rg.m*.24,
ctx.beginPath(),ctx.arc(rg.x,rg.y,rr*.72,0,7),ctx.stroke()}for(i=0;i<parts.length;i++){var pt=parts[i],pa=Math.max(0,
pt.life/pt.max);if(ctx.globalAlpha=pa,ctx.fillStyle=pt.color,m){var q=Math.max(2,Math.round(pt.r/2)*2);ctx.fillRect(Math.round(pt.x/2)*2,
Math.round(pt.y/2)*2,q,q)}else pt.r>3&&(ctx.strokeStyle=pt.color,ctx.lineWidth=Math.max(1,pt.r*.55),ctx.beginPath(),
ctx.moveTo(pt.x,pt.y),ctx.lineTo(pt.x-pt.vx*.035,pt.y-pt.vy*.035),ctx.stroke()),ctx.beginPath(),ctx.arc(pt.x,pt.y,
pt.r*(.55+.45*pa),0,7),ctx.fill(),pt.r>2.4&&pa>.35&&(ctx.fillStyle="rgba(255,245,215,.75)",ctx.beginPath(),ctx.arc(pt.x,
pt.y,pt.r*.28,0,7),ctx.fill())}for(ctx.globalAlpha=1,ctx.font="bold "+Math.round(13*FS)+"px "+FF,ctx.textAlign="center",
ctx.textBaseline="middle",ctx.fillStyle="#ffe28a",i=0;i<popups.length;i++){var pp=popups[i];ctx.globalAlpha=Math.min(1,
pp.t*2),ctx.fillText(pp.txt,pp.x,pp.y)}ctx.globalAlpha=1,ctx.textBaseline="top",ctx.fillStyle="rgba(5,10,20,0.5)",
ctx.fillRect(0,0,W,46),ctx.fillStyle="#2b4066",ctx.fillRect(0,46,W,1),ctx.shadowColor="rgba(0,0,0,0.85)",ctx.shadowOffsetX=ctx.shadowOffsetY=m?2:1,
ctx.fillStyle="#e8eef7",ctx.font="bold "+Math.round(16*FS)+"px "+FF,ctx.textAlign="left",ctx.textBaseline="top",
ctx.fillText("SCORE "+score,12,10),ctx.textAlign="right",ctx.fillText("ENDLESS  \xB7  WAVE "+Math.max(1,wave),
W-12,10),ctx.textAlign="left",ctx.font=""+Math.round(13*FS)+"px "+FF,ctx.fillStyle="#9db2cc";var hud="Bomb x"+bombs;
for(combo>=5&&(hud+="   Combo x"+(1+Math.min(4,Math.floor(combo/10)))+" ("+combo+")"),player.spreadT>0&&(hud+="   Spread "+Math.ceil(player.spreadT)+"s"),
player.boostT>0&&(hud+="   Boost "+Math.ceil(player.boostT)+"s"),player.shield&&(hud+="   Shield"),upgradeHistory.length&&(hud+="   Mods "+upgradeHistory.length),
i=0;i<lives;i++)poly([[0,-6],[5,5],[0,3],[-5,5]].map(function(q2){return[q2[0]+19+i*16,q2[1]+39]}),"#8fd0ff");
ctx.fillStyle="#9db2cc",ctx.fillText(hud,104,32);var by=H-18,fx=[];if(ctx.fillStyle="#2b4066",ctx.fillRect(12,
by,110,8),ctx.fillRect(W-122,by,110,8),ctx.fillStyle=skillCD<=0?"#7dffb0":"#8fd0ff",ctx.fillRect(12,by,110*(1-Math.max(0,
skillCD)/skillMax),8),ctx.fillStyle=charge>=100?"#ffd75e":"#c77dff",ctx.fillRect(W-122,by,110*charge/100,8),ctx.font=Math.round(11*FS)+"px "+FF,
ctx.fillStyle="#9db2cc",ctx.fillText("Q "+ship.skill+(skillCD<=0?" ready":""),12,by-14),player.laserT>0&&fx.push("Laser "+Math.ceil(player.laserT)),
player.homeT>0&&fx.push("Homing "+Math.ceil(player.homeT)),player.tri>0&&fx.push("Trio "+Math.ceil(player.tri)),
player.odT>0&&fx.push("Overdrive"),ctx.textAlign="right",ctx.fillText("F transform"+(charge>=100?" ready":""),
W-12,by-14),ctx.textAlign="center",ctx.fillText(fx.join("  "),W/2,by-30),ctx.textAlign="left",ctx.shadowColor="transparent",
ctx.shadowOffsetX=ctx.shadowOffsetY=0,bossRef&&bossRef.entered&&(ctx.fillStyle="#2b4066",ctx.fillRect(60,54,W-120,
10),ctx.fillStyle="#e05e5e",ctx.fillRect(60,54,(W-120)*Math.max(0,bossRef.hp/bossRef.maxHp),10),ctx.fillStyle="#e8eef7",
ctx.font="bold "+Math.round(11*FS)+"px "+FF,ctx.textAlign="center",ctx.fillText(["DREADNOUGHT","MANTIS","CORE"][bossRef.form],
W/2,66)),banner.t>0&&state==="playing"&&vs.t<=0&&(ctx.globalAlpha=Math.min(1,banner.t),ctx.fillStyle="#e8eef7",
ctx.font="bold "+Math.round(28*FS)+"px "+FF,ctx.textAlign="center",ctx.textBaseline="middle",ctx.fillText(banner.text,
W/2,H*.32),ctx.globalAlpha=1,ctx.textBaseline="top"),flashT>0&&!reduceMotion&&(ctx.fillStyle="rgba(255,80,80,0.22)",
ctx.fillRect(0,0,W,H)),vs.t>0&&state==="playing"&&drawVs(),ctx.textAlign="center",state==="ready"?(ctx.fillStyle="rgba(6,10,18,0.55)",
ctx.fillRect(0,0,W,H),ctx.fillStyle="#e8eef7",ctx.font="bold "+Math.round(34*FS)+"px "+FF,ctx.fillText("DRIFTLINE",
W/2,H/2-70),["player","wraith","titan"].forEach(function(k,i2){ctx.globalAlpha=i2===shipIdx?1:.4,drawSprite(SPR[k],
W/2+(i2-1)*90,H/2-135,i2===shipIdx?4:3,!1)}),ctx.globalAlpha=1,ctx.font=""+Math.round(16*FS)+"px "+FF,ctx.fillStyle="#c8d7ec",
ctx.fillText("Click, tap or press Enter to launch",W/2,H/2-28),ctx.font=""+Math.round(13*FS)+"px "+FF,ctx.fillStyle="#9db2cc",
ctx.fillText("WASD / arrows / mouse / touch - guns auto-fire",W/2,H/2+2),ctx.fillText("Pickups: S spread, E boost, O shield, B bomb, + life",
W/2,H/2+26),ctx.fillText("B / Space drops a bomb. Capital ship every fifth wave",W/2,H/2+50),ctx.fillText("Ship "+(shipIdx+1)+"/3 "+ship.n+": "+ship.desc+", "+ship.skill,
W/2,H/2+78),ctx.fillText("1/2/3 ship, Q skill, F transform trio",W/2,H/2+100),ctx.fillText("Pickups also: L laser, H homing, T trio",
W/2,H/2+122)):state==="upgrade"?(ctx.fillStyle="rgba(4,9,20,0.35)",ctx.fillRect(0,0,W,H)):state==="paused"?(ctx.fillStyle="rgba(6,10,18,0.55)",
ctx.fillRect(0,0,W,H),ctx.fillStyle="#e8eef7",ctx.font="bold "+Math.round(30*FS)+"px "+FF,ctx.fillText("PAUSED",
W/2,H/2-16),ctx.font=""+Math.round(14*FS)+"px "+FF,ctx.fillStyle="#9db2cc",ctx.fillText("P or Pause button to resume",
W/2,H/2+16)):state==="over"&&(ctx.fillStyle="rgba(6,10,18,0.55)",ctx.fillRect(0,0,W,H),ctx.fillStyle="#e8eef7",
ctx.font="bold "+Math.round(32*FS)+"px "+FF,ctx.fillText("GAME OVER",W/2,H/2-46),ctx.font=""+Math.round(18*FS)+"px "+FF,
ctx.fillText("Score "+score+" - wave "+wave+(score>0&&score>=best?" - new best!":""),W/2,H/2-8),ctx.font=""+Math.round(14*FS)+"px "+FF,
ctx.fillStyle="#9db2cc",ctx.fillText("Kills "+runStats.kills+"  \xB7  Bosses "+runStats.bosses+"  \xB7  Modules "+upgradeHistory.length,
W/2,H/2+24),ctx.fillText("Enter or Restart to fly again",W/2,H/2+50),ctx.fillText("Ship: "+ship.n+" (press 1/2/3 to switch)",
W/2,H/2+74)),ctx.restore(),m){if(mctx.setTransform(1,0,0,1,0,0),mctx.imageSmoothingEnabled=!1,mctx.drawImage(pc,
0,0,cv.width,cv.height),!scanC){scanC=document.createElement("canvas"),scanC.width=cv.width,scanC.height=cv.height;
var sc=scanC.getContext("2d");sc.fillStyle="rgba(0,0,0,0.13)";for(var y=0;y<cv.height;y+=4*dpr)sc.fillRect(0,y,
cv.width,dpr);var vg=sc.createRadialGradient(cv.width/2,cv.height/2,cv.height*.35,cv.width/2,cv.height/2,cv.height*.75);
vg.addColorStop(0,"rgba(0,0,0,0)"),vg.addColorStop(1,"rgba(0,0,0,0.35)"),sc.fillStyle=vg,sc.fillRect(0,0,cv.width,
cv.height)}mctx.drawImage(scanC,0,0)}var bx=bloomC.getContext("2d");bx.globalCompositeOperation="copy",bx.drawImage(m?pc:cv,
0,0,bloomC.width,bloomC.height),mctx.setTransform(1,0,0,1,0,0),mctx.imageSmoothingEnabled=!0,mctx.globalCompositeOperation="lighter",
mctx.globalAlpha=.2,mctx.drawImage(bloomC,0,0,cv.width,cv.height),mctx.globalAlpha=1,mctx.globalCompositeOperation="source-over"}
function frame(now){var dt=Math.min(.05,(now-last)/1e3);last=now,update(dt),draw(),requestAnimationFrame(frame)}
var master=null,noiseBuf=null,musicT=0,musicStep=0,musicTimer=null,lastHitSfx=0,lastBoomSfx=0;function ensureAudio(){
if(soundOn){if(!audio)try{audio=new(window.AudioContext||window.webkitAudioContext);var comp=audio.createDynamicsCompressor();
master=audio.createGain(),master.gain.value=.9,master.connect(comp),comp.connect(audio.destination),noiseBuf=audio.createBuffer(1,
audio.sampleRate,audio.sampleRate);for(var d=noiseBuf.getChannelData(0),i=0;i<d.length;i++)d[i]=Math.random()*2-1}
catch{audio=null}audio&&audio.state==="suspended"&&audio.resume(),audio&&!musicTimer&&(musicTimer=setInterval(music,
100))}}function out(x){if(x===void 0||!audio.createStereoPanner)return master;var p=audio.createStereoPanner();
return p.pan.value=Math.max(-.8,Math.min(.8,(x-W/2)/(W/2))),p.connect(master),p}function rnd(a,b){return a+Math.random()*(b-a)}
function tone(freq,dur,type,vol,slide,dest,delay){if(!(!audio||!soundOn)){var t=audio.currentTime+(delay||0),osc=audio.createOscillator(),
gain=audio.createGain();osc.type=type,osc.frequency.setValueAtTime(freq,t),slide&&osc.frequency.exponentialRampToValueAtTime(Math.max(30,
freq+slide),t+dur),gain.gain.setValueAtTime(vol,t),gain.gain.exponentialRampToValueAtTime(.001,t+dur),osc.connect(gain),
gain.connect(dest||master),osc.start(t),osc.stop(t+dur+.02)}}function noise(dur,vol,f0,f1,type,dest,delay){if(!(!audio||!soundOn)){
var t=audio.currentTime+(delay||0),s=audio.createBufferSource(),f=audio.createBiquadFilter(),g=audio.createGain();
s.buffer=noiseBuf,s.loop=!0,f.type=type||"lowpass",f.frequency.setValueAtTime(f0,t),f.frequency.exponentialRampToValueAtTime(Math.max(40,
f1),t+dur),g.gain.setValueAtTime(vol,t),g.gain.exponentialRampToValueAtTime(.001,t+dur),s.connect(f),f.connect(g),
g.connect(dest||master),s.start(t,Math.random()*.5),s.stop(t+dur+.02)}}function sfx(kind,x){if(!(!soundOn||!audio)){
var now=performance.now(),o=out(x),v=rnd(.9,1.1),f;if(kind==="shoot"){if(now-lastShotSfx<80)return;lastShotSfx=now,
f=rnd(780,980),tone(f,.07,"square",.02,-f*.6,o),tone(f*.5,.05,"sawtooth",.012,-f*.2,o)}else if(kind==="hit"){if(now-lastHitSfx<45)return;
lastHitSfx=now,noise(.04,.05,4e3,1500,"bandpass",o),tone(rnd(300,420),.04,"triangle",.03,-120,o)}else if(kind==="boom"){
if(now-lastBoomSfx<50)return;lastBoomSfx=now,noise(rnd(.3,.42),.22,rnd(1600,2400),160,"lowpass",o),tone(rnd(110,
150)*v,.3,"sine",.2,-80,o)}else if(kind==="bigboom")noise(1.1,.35,3e3,90,"lowpass",o),tone(70,.9,"sine",.35,-40,
o),noise(.5,.15,900,200,"bandpass",o,.15),tone(45,1.2,"triangle",.2,-15,o,.05);else if(kind==="hurt")noise(.35,
.3,2500,150,"lowpass",o),tone(200,.35,"sawtooth",.12,-150,o),tone(90,.5,"sine",.25,-50,o);else if(kind==="bomb")tone(180,
.5,"sawtooth",.1,900,o),noise(.9,.4,5e3,100,"lowpass",o,.25),tone(60,1,"sine",.35,-30,o,.25);else if(kind==="power")[523,
659,784,1047].forEach(function(q,i2){tone(q,.11,"square",.04,0,o,i2*.06)});else if(kind==="life")[392,523,659,
784,1047].forEach(function(q,i2){tone(q,.14,"triangle",.08,0,o,i2*.07)});else if(kind==="shield")tone(420,.25,
"sine",.1,500,o),noise(.25,.06,6e3,1200,"bandpass",o);else if(kind==="skill0")tone(200,.5,"sawtooth",.07,1400,
o),[440,554,659,880].forEach(function(q,i2){tone(q,.12,"square",.04,0,o,.05*i2)}),noise(.4,.08,800,6e3,"bandpass",
o);else if(kind==="skill1")noise(.45,.14,500,7e3,"bandpass",o),tone(900,.4,"sine",.1,-700,o),tone(1200,.2,"triangle",
.06,800,o,.05);else if(kind==="skill2")tone(80,.25,"sawtooth",.1,300,o),noise(.8,.4,5e3,120,"lowpass",o,.22),tone(55,
.9,"sine",.4,-25,o,.22),tone(1500,.4,"square",.03,-1200,o,.22);else if(kind==="vs")tone(90,.6,"sawtooth",.14,-40,
o),noise(.5,.25,3500,200,"lowpass",o),tone(180,.2,"square",.06,-100,o,.05),[220,277,330].forEach(function(q){tone(q,
.5,"sawtooth",.04,0,o,.15)});else if(kind==="wave")noise(.7,.09,300,3e3,"bandpass",o),tone(220,.5,"triangle",.05,
220,o);else if(kind==="alarm")for(var i=0;i<4;i++)tone(420,.2,"sawtooth",.07,-120,o,i*.28),tone(330,.2,"sawtooth",
.05,-90,o,i*.28+.14);else kind==="over"&&([330,262,196,131].forEach(function(q,i2){tone(q,.4,"sawtooth",.1,-q*.3,
o,i2*.28)}),noise(1,.2,1500,60,"lowpass",o,.2))}}function music(){if(!(!audio||!soundOn)){var step=bossRef?.16:.21;
for(musicT<audio.currentTime&&(musicT=audio.currentTime+.05);musicT<audio.currentTime+.4;){var dl=musicT-audio.currentTime,
i=musicStep%8,bar=Math.floor(musicStep/8)%4;if(state==="playing"){var root=[55,43.65,49,41.2][bar];tone(root*(i%4===2?2:1),
step*.9,"triangle",.09,0,master,dl),i%2===0&&noise(.03,.025,7e3,5e3,"highpass",master,dl),(i===0||i===4)&&tone(120,
.1,"sine",.14,-80,master,dl),tone(root*8*[1,1.2,1.5,1.2,1,1.5,1.78,1.5][i],step*.8,"square",.012,0,master,dl)}
musicT+=step,musicStep++}}}function launch(){state!=="upgrade"&&(ensureAudio(),state==="ready"?(state="playing",
waveT=.4):state==="over"?(newGame(),state="playing",waveT=.4):state==="paused"&&(state="playing"))}function togglePause(){
state!=="upgrade"&&(state==="playing"?state="paused":state==="paused"&&(state="playing"))}addEventListener("keydown",
function(e){var tg=e.target&&e.target.tagName;if(tg==="INPUT"){e.key==="Enter"&&submitScore(!1);return}if(!(tg==="BUTTON"&&(e.key==="Enter"||e.key===" "))){
var k=e.key.toLowerCase();if(keys[k]=!0,["arrowleft","arrowright","arrowup","arrowdown"," "].indexOf(k)>=0&&e.preventDefault(),
ensureAudio(),state==="upgrade"&&k>="1"&&k<="3"){chooseUpgrade(+k-1);return}k==="enter"&&launch(),(k==="b"||k===" ")&&dropBomb(),
k==="q"&&useSkill(),k==="f"&&transform(),(k==="1"||k==="2"||k==="3")&&setShip(+k-1),(k==="p"||k==="escape")&&togglePause()}
}),addEventListener("keyup",function(e){keys[e.key.toLowerCase()]=!1}),addEventListener("blur",function(){keys={
},state==="playing"&&togglePause()}),document.addEventListener("visibilitychange",function(){document.hidden&&state==="playing"&&togglePause()}
);function pointerPos(e){var r=cv.getBoundingClientRect();return{x:(e.clientX-r.left)*W/r.width,y:(e.clientY-r.top)*H/r.height-46}
}cv.addEventListener("mousemove",function(e){pointer=pointerPos(e)}),cv.addEventListener("mousedown",function(e){
pointer=pointerPos(e),launch()}),cv.addEventListener("touchstart",function(e){e.preventDefault(),pointer=pointerPos(e.touches[0]),
launch()},{passive:!1}),cv.addEventListener("touchmove",function(e){e.preventDefault(),pointer=pointerPos(e.touches[0])}
,{passive:!1}),cv.addEventListener("touchend",function(e){e.preventDefault()},{passive:!1}),document.getElementById("startGame").onclick=function(){
launch()},document.querySelectorAll(".ship-select button").forEach(function(btn){btn.classList.toggle("active",
Number(btn.getAttribute("data-ship"))===shipIdx),btn.addEventListener("click",function(){setShip(Number(btn.getAttribute("data-ship"))),
document.querySelectorAll(".ship-select button").forEach(function(b){b.classList.toggle("active",b===btn)})})}
),document.getElementById("restart").onclick=function(){newGame(),state="playing",waveT=.4,ensureAudio()},document.getElementById("pause").onclick=function(){
togglePause()},document.getElementById("bomb").onclick=function(){dropBomb()},document.getElementById("ship").onclick=function(){
setShip(shipIdx+1)},document.getElementById("skill").onclick=function(){useSkill()},document.getElementById("form").onclick=function(){
transform()},document.getElementById("style").onclick=function(){pixel=!pixel;try{localStorage.setItem("driftline-style",
pixel?"pixel":"vector")}catch{}applyStyle()},document.getElementById("sound").onclick=function(){soundOn=!soundOn,
this.textContent="Sound: "+(soundOn?"on":"off"),ensureAudio()};function refreshTop(){fetch('/api/leaderboard').then(function(r){
return r.json()}).then(function(data){var list=document.getElementById("top");if(list.textContent="",(data.scores||[]).slice(0,
5).forEach(function(row){var li2=document.createElement("li"),sc=document.createElement("b");sc.textContent=row.score,
li2.appendChild(sc),li2.appendChild(document.createTextNode(row.name)),list.appendChild(li2)}),!data.scores||!data.scores.length){
var li=document.createElement("li");li.textContent="No scores yet. Yours could be first.",list.appendChild(li)}
}).catch(function(){})}function submitScore(auto){if(submitted){auto||(msgEl.textContent="Score already saved.");
return}if(score<=0){auto||(msgEl.textContent="Score some points first.");return}submitted=!0;var name=nameEl.value.trim()||"pilot";
try{localStorage.setItem("driftline-name",name)}catch{}fetch('/api/score',{method:"POST",headers:{"Content-Type":"application/json"}
,body:JSON.stringify({name,score})}).then(function(r){msgEl.textContent=r.ok?"Score saved to leaderboard.":"Submit failed.",
r.ok||(submitted=!1),refreshTop()}).catch(function(){submitted=!1,msgEl.textContent="Submit failed."})}document.getElementById("submit").onclick=function(){
submitScore(!1)};function pollStatus(){document.hidden||fetch('/api/status').then(function(r){return r.json()}
).then(function(s){document.getElementById("online").textContent=s.players_online+(s.players_online===1?" pilot":" pilots")+" online, room arena-1."}
).catch(function(){})}newGame(),requestAnimationFrame(frame),pollStatus(),setInterval(pollStatus,5e3),refreshTop(),
fetch('/api/assets').then(function(r){if(!r.ok)throw new Error("assets");return r.json()}).then(function(a){document.getElementById("assets").textContent="Asset pack "+a.asset_pack+": "+a.present+"/"+a.total+" verified."}
).catch(function(){document.getElementById("assets").textContent="Asset pack verification unavailable."});try{
var wsRetry=1e3;function connectPresence(){var ws=new WebSocket((location.protocol==="https:"?"wss://":"ws://")+location.host+"/api/presence");ws.onopen=function(){wsRetry=1e3;
try{ws.send(JSON.stringify({type:"join",name:"browser"}))}catch{}};ws.onerror=function(){try{ws.close()}catch{}};ws.onclose=function(){
setTimeout(connectPresence,wsRetry);wsRetry=Math.min(wsRetry*2,3e4)}}connectPresence()}catch{}`

const driftlineArenaPage = arenaHead + "<style>" + arenaCSS +
	"</style>" + arenaMarkup + "<script>" + arenaJS +
	"</script></body></html>"

// driftlinePageStyle is the shared stylesheet for the about,
// leaderboard and error pages, in the game page's theme.
const driftlinePageStyle = "<style>body{font-family:system-ui,sans-serif;" +
	"background:#0e1420;color:#e8eef7;max-width:760px;margin:0 auto;" +
	"padding:20px;line-height:1.5}a{color:#8fd0ff}</style>"

// Precomputed page bytes: the cover serves these on every request,
// so converting the string constants per request would copy the
// whole game page each time for nothing. The views alias the
// constants instead of copying them at init -- a second resident
// copy of the whole game page bought nothing, since no caller
// mutates a response body (writeResponse only reads it, the same
// sharing the error pages below already rely on).
func constBytes(s string) []byte {
	return unsafe.Slice(unsafe.StringData(s), len(s))
}

var (
	driftlineArenaPageBytes = constBytes(driftlineArenaPage)
	driftlineAboutPageBytes = constBytes(driftlineAboutPage)
)

// driftlineAboutPage is the player-facing brief: the arena
// shooter, the local leaderboard, lobby presence, UDP telemetry
// and the asset-pack manifest. It claims no welcome or state
// message on the presence socket, because none happens. It names
// the state files in one sentence, verbatim as they appear in the
// state directory listing, so every file there is claimed; deeper
// internals (loopback workers, sync configuration) stay in the
// retired servers' docstrings and code comments.
const driftlineAboutPage = `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>About Driftline</title><link rel="icon" href="/favicon.ico">` + driftlinePageStyle + `</head><body><h1>About Driftline</h1>
<p>Driftline is a small realtime browser game: an endless arena
vertical shooter. Choose Falcon, Wraith or Titan, each with its own skill, and fly through waves of enemy drones,
interceptors and gunships, grab spread-shot, engine-boost, shield, bomb, extra-life, laser, homing and trio-ship
power-ups, and take on the capital ship every fifth wave, which changes form as it takes damage. The game
runs in your browser with an endless progression loop: after each cleared wave,
pilots select one combat upgrade; elite enemies begin appearing in later waves,
and the capital ship keeps returning. Scores go to the local leaderboard and the
lobby shows who is around on this small private server. Ambient
bot pilots may keep the arena warm when it is quiet;
human pilots always get priority and bots yield as humans join.
Game clients can also send UDP game datagrams on the same port
(join, ping and heartbeat get real replies); the
browser client uses the presence socket instead.</p>
<p>Scores go to the local leaderboard. The lobby count shows how
many pilots are around: presence is counted from browsers in the
lobby (game, status and score activity, told apart by a session
cookie) and joined presence sockets (ambient bot pilots
included), and the count comes from
polling the status API. Joining the presence socket is silent --
there is no welcome or state message. Server status:
<a href="/api/status">/api/status</a>.</p>
<p>The browser client is embedded in the server script. The
native engine content pack is downloaded on first start and
verified at startup; rooms run from the native engine.
Pack status: <a href="/api/assets">/api/assets</a>.</p>
<p>Game design adapted from pimenta by izag8216, used under the
MIT License; sprites are drawn in code. The packs carry
native engine content, not browser artwork.</p>
<p>Watch the arena live from <a href="/spectate">Spectate</a>: rooms, pilots online and the current top scores, refreshed every few seconds. The server also hosts a small <a href="/media">media library</a> for the owner -- direct fetch, no transcoding, playback by signed link.</p>
<p>Server state is kept in .local/state/: driftline-store.json (server store, with a driftline-store.json.bak backup), driftline.json (leaderboard, with a driftline.json.bak backup), driftline-cache.db (engine cache), driftline-assets.json (resource list) and session.dat (session export); an older engine cache may remain as driftline-cache-legacy.db.
Administrator settings are kept in driftline-settings.dat in the
server directory, with a driftline-settings.dat.bak backup. Damaged copies may be kept aside as .bad-<time> files.</p>
<p><a href="/">Play</a> - <a href="/leaderboard">Leaderboard</a> - <a href="/spectate">Spectate</a> - <a href="/media">Media</a> - <a href="/gallery">Gallery</a></p></body></html>`

// The leaderboard page renders the top scores with names escaped: a pilot name
// is attacker-controlled text and must never become markup. The escape
// set is exactly html.EscapeString's (<, >, &, " and '), written straight
// into the page buffer: this is the one cover page rebuilt per request,
// and the fmt.Fprintf + EscapeString form cost ~66 allocations for a
// 20-row board where this costs the buffer alone.
const leaderboardHead = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">" +
	"<title>Driftline leaderboard</title>" + driftlinePageStyle +
	"</head><body><h1>Leaderboard</h1><ol>"

const leaderboardFoot = "</ol><p><a href=\"/\">Play</a> - <a href=\"/spectate\">Spectate</a> - <a href=\"/media\">Media</a> - <a href=\"/about\">About</a></p></body></html>"

// appendLeaderboardPage appends the board page to b. The caller
// lends a pooled buffer (jsonBuf): a fresh presized page was
// 1280 B and one allocation for a 20-row board on every
// /leaderboard answer, measured, for bytes writeResponse only
// reads before the buffer goes back.
func appendLeaderboardPage(b []byte, scores []scoreEntry) []byte {
	b = append(b, leaderboardHead...)
	if len(scores) == 0 {
		b = append(b, "<li>No scores yet.</li>"...)
	}
	for _, s := range scores {
		b = append(b, "<li>"...)
		b = appendHTMLEscaped(b, s.Name)
		b = append(b, " — "...)
		b = strconv.AppendInt(b, int64(s.Score), 10)
		b = append(b, "</li>"...)
	}
	return append(b, leaderboardFoot...)
}

// appendLeaderboardHTML appends the board page straight from the
// live scores under the lock, without the snapshot copy.
func (st *driftlineState) appendLeaderboardHTML(b []byte, limit int) []byte {
	st.mu.Lock()
	defer st.mu.Unlock()
	n := len(st.scores)
	if limit >= 0 && n > limit {
		n = limit
	}
	return appendLeaderboardPage(b, st.scores[:n])
}

// appendHTMLEscaped appends s with html.EscapeString's replacements,
// without the intermediate string.
func appendHTMLEscaped(b []byte, s string) []byte {
	start := 0
	for i := 0; i < len(s); i++ {
		var esc string
		switch s[i] {
		case '<':
			esc = "&lt;"
		case '>':
			esc = "&gt;"
		case '&':
			esc = "&amp;"
		case '"':
			esc = "&#34;"
		case '\'':
			esc = "&#39;"
		default:
			continue
		}
		b = append(b, s[start:i]...)
		b = append(b, esc...)
		start = i + 1
	}
	return append(b, s[start:]...)
}

// robotsBody is the whole robots.txt: the API is not for crawlers, the game
// is. Constant, so it is built once like the other cover pages instead of
// converted from a string on every request.
var robotsPageBytes = constBytes("User-agent: *\nDisallow: /api/\n")

func (s *runtimeState) robotsBody() []byte {
	return robotsPageBytes
}

// appErrorPage is the HTML error shape for non-API routes, in the same
// minimal form the game pages use.
func appErrorPage(status int, title, heading string) []byte {
	b := make([]byte, 0, len(driftlinePageStyle)+len(title)+len(heading)+160)
	b = append(b, "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>"...)
	b = append(b, title...)
	b = append(b, "</title>"...)
	b = append(b, driftlinePageStyle...)
	b = append(b, "</head><body><h1>"...)
	b = strconv.AppendInt(b, int64(status), 10)
	b = append(b, " — "...)
	b = append(b, heading...)
	return append(b, "</h1><p><a href=\"/\">Back to Driftline</a></p></body></html>"...)
}

// The error pages the router actually serves are constant documents;
// building them per request only allocated. Callers never mutate a
// response body (writeResponse only reads it), so sharing is safe.
var (
	notFoundPageBytes   = appErrorPage(404, "Not found", "page not found")
	badRequestPageBytes = appErrorPage(400, "Bad request", "bad request")
	uriTooLongPageBytes = appErrorPage(414, "URI too long", "uri too long")
	serverBusyPageBytes = appErrorPage(503, "Service unavailable", "server busy")
	// The remaining reasonPhrase statuses, in the exact
	// (title, lower-case heading) spelling the per-request
	// appErrorPage + strings.ToLower form produced: a 429 shed
	// or a 413/426/500 answer rebuilt the same constant page
	// (384 B, one allocation, plus the ToLower copy) every time.
	okPageBytes            = appErrorPage(200, "OK", "ok")
	createdPageBytes       = appErrorPage(201, "Created", "created")
	payloadTooLargeBytes   = appErrorPage(413, "Payload Too Large", "payload too large")
	upgradeRequiredBytes   = appErrorPage(426, "Upgrade Required", "upgrade required")
	tooManyRequestsBytes   = appErrorPage(429, "Too Many Requests", "too many requests")
	internalErrorPageBytes = appErrorPage(500, "Internal Server Error", "internal server error")
	methodNotAllowedBytes  = appErrorPage(405, "Method Not Allowed", "method not allowed")
	requestTimeoutBytes    = appErrorPage(408, "Request Timeout", "request timeout")
)

// errorPageFor is the constant HTML error page for status, in the
// spelling writeError and the relay handshake re-answer served:
// reasonPhrase as the title, its lower case as the heading. A
// status outside reasonPhrase's table keeps the built form.
func errorPageFor(status int) []byte {
	switch status {
	case 200:
		return okPageBytes
	case 201:
		return createdPageBytes
	case 400:
		return badRequestPageBytes
	case 404:
		return notFoundPageBytes
	case 405:
		return methodNotAllowedBytes
	case 408:
		return requestTimeoutBytes
	case 413:
		return payloadTooLargeBytes
	case 414:
		return uriTooLongPageBytes
	case 426:
		return upgradeRequiredBytes
	case 429:
		return tooManyRequestsBytes
	case 500:
		return internalErrorPageBytes
	case 503:
		return serverBusyPageBytes
	}
	return appErrorPage(status, reasonPhrase(status), "error")
}

// notFoundPage is the unknown-route page.
func notFoundPage() []byte {
	return notFoundPageBytes
}

// notFoundPageFor is the 404 page for one requested path: the
// heading quietly links to <path>/login, styled to inherit the
// heading look. Every 404 -- unknown route, media miss, the
// operator door unauthenticated -- is built by this one
// function from the path the requester themselves sent, so
// the answer carries no information beyond their own input:
// a candidate secret path and a same-length unknown path get
// byte-identical shape and size (the old secret-door page
// alone carried the link, 416B vs the ordinary 342B, a
// confirmation oracle for anyone scanning paths). The
// operator door keeps its click-the-heading entry; an unknown
// path's heading leads to its own /login, which 404s the
// same way.
func notFoundPageFor(path string) []byte {
	base := strings.TrimSuffix(path, "/")
	return []byte("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">" +
		"<title>Not found</title>" + driftlinePageStyle + "</head><body><h1>" +
		"<a href=\"" + html.EscapeString(base) + "/login\" " +
		"style=\"color:inherit;text-decoration:none\">404 — page not found</a></h1>" +
		"<p><a href=\"/\">Back to Driftline</a></p></body></html>")
}
