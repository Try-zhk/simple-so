package main

// Spectate channel: a read-only live view of the arena rooms.
// Snapshot JSON at /api/spectate, page at /spectate polling it.
// The payload is the same real room/presence snapshot the status
// API serves, never invented match data.

import "strconv"

const spectatePage = `<!doctype html><html lang="en"><head><meta charset="utf-8">` +
	`<title>Driftline spectate</title>` +
	`<link rel="stylesheet" href="/assets/game.css"></head><body>` +
	`<h1>Driftline spectate</h1><p id=s>Loading...</p>` +
	`<ol id=board></ol><p><a href="/">Play</a> - ` +
	`<a href="/leaderboard">Leaderboard</a> - ` +
	`<a href="/media">Media</a> - <a href="/gallery">Gallery</a> - ` +
	`<a href="/about">About</a></p><script>` +
	// Polling discipline: never overlap requests, pause while the
	// tab is hidden, surface failures instead of freezing on
	// stale numbers, and back off while the server is unreachable.
	`var busy=false,delay=3000;` +
	`function poll(){if(busy||document.hidden){setTimeout(poll,delay);return}` +
	`busy=true;var ctl=window.AbortController?new AbortController():null;` +
	`var timer=ctl?setTimeout(()=>ctl.abort(),10000):0;` +
	`fetch('/api/spectate',ctl?{signal:ctl.signal}:undefined)` +
	`.then(r=>{if(!r.ok)throw 0;return r.json()})` +
	`.then(d=>{delay=3000;` +
	`document.getElementById('s').textContent='Online '+d.players_online+` +
	`' ('+d.humans+' human, '+d.ambient_bots+' ambient bots) - '+d.rooms.map(r=>r.name+' '+r.players+'/'+r.capacity).join(' - ');` +
	`document.getElementById('board').textContent=` +
	`d.top.scores.map(s=>s.name+' '+s.score).join(' - ')})` +
	`.catch(()=>{delay=Math.min(delay*2,30000);` +
	`document.getElementById('s').textContent='Reconnecting...'})` +
	`.then(()=>{clearTimeout(timer);busy=false;setTimeout(poll,delay)})}` +
	`poll()</script></body></html>`

func (s *runtimeState) spectateJSON() []byte {
	snap, uptime := s.snapshotValues()
	b := []byte{'{'}
	b = appendStatusFields(b, snap, uptime)
	b = append(b, `,"top":`...)
	b = s.driftState().appendScoresJSON(b, 10)
	b = append(b, `,"at":`...)
	b = strconv.AppendInt(b, uptime, 10)
	return append(b, '}')
}
