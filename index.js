/*
 * Réseau Palabre (Cloudflare Workers).
 *  - Annuaire : pseudos uniques, demandes d'ami, invitations, codes, présence.
 *  - Salle    : une par PC qui héberge. Fait passer les connexions de ses membres jusqu'à lui, à travers les box.
 * Aucun message, fichier ou mot de passe n'est enregistré ici : la Salle transmet, l'hôte garde.
 */
import { DurableObject } from 'cloudflare:workers';

const enc = new TextEncoder(), dec = new TextDecoder(), HOST = /^h[a-f0-9]{30}$/, UID = /^u[a-f0-9]{26}$/, NAME = /^[a-z0-9_.-]{2,24}$/, CODE = /^[A-Z0-9]{10}$/;
const CORS = { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Headers': 'authorization, content-type, x-name, range', 'Access-Control-Expose-Headers': 'content-length, content-range', 'Access-Control-Max-Age': '86400' };
const hex = (b) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, '0')).join(''), rnd = (n = 16) => hex(crypto.getRandomValues(new Uint8Array(n))), un64 = (s) => Uint8Array.from(atob(String(s)), (c) => c.charCodeAt(0));
/* Vérifie qui parle : signature Ed25519, identifiant déduit de la clé. */
async function who(pub, sig, text, pre, len) { try { const der = un64(pub); if (der.length !== 44) return null; const k = await crypto.subtle.importKey('spki', der, { name: 'Ed25519' }, false, ['verify']); if (!(await crypto.subtle.verify({ name: 'Ed25519' }, k, un64(sig), enc.encode(text)))) return null; return pre + hex(await crypto.subtle.digest('SHA-256', der)).slice(0, len); } catch { return null; } }

export default {
  async fetch(req, env) {
    const u = new URL(req.url), up = req.headers.get('Upgrade') === 'websocket';
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS });
    if (u.pathname === '/' || u.pathname === '/sante') return Response.json({ palabre: 'reseau', v: 1 }, { headers: CORS });
    if (u.pathname === '/etat') { const r = await env.ANNUAIRE.get(env.ANNUAIRE.idFromName('un')).fetch(req); return new Response(r.body, { status: r.status, headers: { ...CORS, 'Content-Type': 'application/json' } }); }
    if (u.pathname === '/annuaire' && up) return env.ANNUAIRE.get(env.ANNUAIRE.idFromName('un')).fetch(req);
    const m = /^\/h\/(h[a-f0-9]{30})(\/.*)?$/.exec(u.pathname); if (m) return env.SALLE.get(env.SALLE.idFromName(m[1])).fetch(req);
    return new Response('Introuvable', { status: 404, headers: CORS });
  },
};

/* ---------- Passage vers un hôte ---------- */
const T = { OPEN: 1, TEXT: 2, CLOSE: 3, REQ: 4, BODY: 5, END: 6, ACK: 7, ABORT: 8, RESP: 9 }, WIN = 8, PART = 256 * 1024;
const frame = (t, id, p) => { const b = p == null ? new Uint8Array(0) : typeof p === 'string' ? enc.encode(p) : p, o = new Uint8Array(5 + b.length); o[0] = t; new DataView(o.buffer).setUint32(1, id); o.set(b, 5); return o; };
export class Salle extends DurableObject {
  constructor(ctx, env) { super(ctx, env); this.req = new Map(); ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair('ping', 'pong')); }
  host() { return this.ctx.getWebSockets('hote').find((w) => w.readyState === 1 && w.deserializeAttachment()?.ok); }
  newId() { let i; do i = crypto.getRandomValues(new Uint32Array(1))[0]; while (this.req.has(i) || this.ctx.getWebSockets('c' + i).length); return i; }
  async fetch(req) {
    const u = new URL(req.url), [, id, rest = '/'] = /^\/h\/(h[a-f0-9]{30})(\/.*)?$/.exec(u.pathname), up = req.headers.get('Upgrade') === 'websocket', ip = req.headers.get('CF-Connecting-IP') || '';
    if (up && rest === '/_hote') { const p = new WebSocketPair(), nonce = rnd(); this.ctx.acceptWebSocket(p[1], ['hote']); p[1].serializeAttachment({ id, nonce, at: Date.now() }); p[1].send(JSON.stringify({ nonce })); return new Response(null, { status: 101, webSocket: p[0] }); }
    const h = this.host(); if (!h) return new Response(JSON.stringify({ error: 'Cette personne n’a pas Palabre ouvert.' }), { status: 503, headers: { ...CORS, 'Content-Type': 'application/json' } });
    const n = this.newId();
    if (up) { if (this.ctx.getWebSockets('client').length >= 500) return new Response('Complet', { status: 503 }); const p = new WebSocketPair(); this.ctx.acceptWebSocket(p[1], ['client', 'c' + n]); p[1].serializeAttachment({ n }); h.send(frame(T.OPEN, n, JSON.stringify({ ip }))); return new Response(null, { status: 101, webSocket: p[0] }); }
    if (!['GET', 'HEAD', 'POST'].includes(req.method)) return new Response(null, { status: 405, headers: CORS }); if (this.req.size > 60) return new Response('Trop de demandes', { status: 429, headers: CORS });
    const r = { sent: 0, ok: null, ko: null, wake: null, w: null, chain: Promise.resolve() }, got = new Promise((ok, ko) => { r.ok = ok; r.ko = ko; }); this.req.set(n, r); const heads = {}; for (const k of ['authorization', 'content-type', 'content-length', 'x-name', 'range']) { const v = req.headers.get(k); if (v) heads[k] = v; }
    h.send(frame(T.REQ, n, JSON.stringify({ method: req.method, path: rest + u.search, headers: heads, ip })));
    const push = async () => { if (req.body) for await (const c of req.body) for (let i = 0; i < c.length; i += PART) { while (r.sent >= WIN) await new Promise((q) => { r.wake = q; }); if (!this.req.has(n)) return; r.sent++; this.host()?.send(frame(T.BODY, n, c.subarray(i, i + PART))); } this.host()?.send(frame(T.END, n)); };
    const t = setTimeout(() => r.ko(new Error('trop long')), 120000);
    push().catch(() => {}); try { return await got; } catch { this.host()?.send(frame(T.ABORT, n)); this.req.delete(n); return new Response(JSON.stringify({ error: 'Cette personne ne répond pas.' }), { status: 504, headers: { ...CORS, 'Content-Type': 'application/json' } }); } finally { clearTimeout(t); }
  }
  async webSocketMessage(ws, m) {
    const a = ws.deserializeAttachment();
    if (a.n !== undefined) { if (typeof m === 'string' && m.length <= 300000) { const h = this.host(); if (h) h.send(frame(T.TEXT, a.n, m)); else ws.close(1012, 'hote parti'); } return; }
    if (!a.ok) {
      let d; try { d = JSON.parse(m); } catch { return ws.close(1008); } if ((await who(d.pub, d.sig, `palabre-hote\n${a.id}\n${a.nonce}`, 'h', 30)) !== a.id) return ws.close(1008, 'refus');
      for (const o of this.ctx.getWebSockets('hote')) if (o !== ws) { o.serializeAttachment({}); o.close(4000, 'remplace'); } this.drop(); ws.serializeAttachment({ id: a.id, ok: true }); return ws.send(JSON.stringify({ ok: true }));
    }
    if (typeof m === 'string') return; const v = new DataView(m), t = v.getUint8(0), n = v.getUint32(1), p = new Uint8Array(m, 5);
    if (t === T.TEXT || t === T.CLOSE) { const c = this.ctx.getWebSockets('c' + n)[0]; if (!c) return; if (t === T.TEXT) c.send(dec.decode(p)); else c.close(1000); return; }
    const r = this.req.get(n); if (!r) { if (t === T.BODY) ws.send(frame(T.ABORT, n)); return; }
    if (t === T.ACK) { r.sent--; r.wake?.(); r.wake = null; }
    else if (t === T.RESP) { const d = JSON.parse(dec.decode(p)), len = +d.headers['content-length'], s = len > 0 ? new FixedLengthStream(len) : new TransformStream(), nul = [101, 204, 205, 304].includes(d.status) || d.vide; r.w = s.writable.getWriter(); r.w.closed.catch(() => { if (this.req.delete(n)) this.host()?.send(frame(T.ABORT, n)); }); const H = new Headers(CORS); for (const [k, x] of Object.entries(d.headers)) if (/^(content-(type|length|range|disposition|security-policy)|accept-ranges|cache-control|x-content-type-options)$/.test(k)) H.set(k, x); if (nul) { this.req.delete(n); r.w.close().catch(() => {}); } r.ok(new Response(nul ? null : s.readable, { status: d.status, headers: H, encodeBody: 'manual' })); }
    else if (t === T.BODY) r.chain = r.chain.then(() => r.w.write(p)).then(() => this.host()?.send(frame(T.ACK, n)), () => {});
    else if (t === T.END) r.chain = r.chain.then(() => r.w?.close()).catch(() => {}).finally(() => this.req.delete(n));
    else if (t === T.ABORT) { this.req.delete(n); r.w?.abort().catch(() => {}); r.ko(new Error('abandon')); }
  }
  drop() { for (const c of this.ctx.getWebSockets('client')) c.close(1012, 'hote parti'); for (const [, r] of this.req) { r.ko(new Error('hote parti')); r.w?.abort().catch(() => {}); r.wake?.(); } this.req.clear(); }
  async webSocketClose(ws) { const a = ws.deserializeAttachment(); try { ws.close(); } catch { /* déjà fermé */ } if (a?.n !== undefined) this.host()?.send(frame(T.CLOSE, a.n)); else if (a?.ok && !this.host()) this.drop(); }
  async webSocketError(ws) { return this.webSocketClose(ws); }
}

/* ---------- Annuaire ---------- */
class Err extends Error {}
const fail = (m) => { throw new Err(m); }, DAY = 864e5;
export class Annuaire extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env); this.sql = ctx.storage.sql; ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair('ping', 'pong')); this.ban = { at: 0, l: new Set() };
    this.sql.exec(`CREATE TABLE IF NOT EXISTS u(uid TEXT PRIMARY KEY, name TEXT UNIQUE, disp TEXT, minor INT, host TEXT, seen INT);
      CREATE TABLE IF NOT EXISTS r(a TEXT, b TEXT, st TEXT, via TEXT, at INT, PRIMARY KEY(a, b)) WITHOUT ROWID; CREATE INDEX IF NOT EXISTS u_host ON u(host);
      CREATE TABLE IF NOT EXISTS i(id TEXT PRIMARY KEY, dst TEXT, src TEXT, data TEXT, at INT); CREATE INDEX IF NOT EXISTS i_dst ON i(dst);
      CREATE TABLE IF NOT EXISTS c(code TEXT PRIMARY KEY, host TEXT, exp INT); CREATE TABLE IF NOT EXISTS q(k TEXT PRIMARY KEY, n INT, day INT);
      CREATE TABLE IF NOT EXISTS w(uid TEXT, host TEXT, PRIMARY KEY(uid, host)) WITHOUT ROWID; CREATE INDEX IF NOT EXISTS w_host ON w(host);`);
  }
  one(q, ...a) { return this.sql.exec(q, ...a).toArray()[0] || null; } all(q, ...a) { return this.sql.exec(q, ...a).toArray(); }
  quota(k, max, msg) { const d = Math.floor(Date.now() / DAY), r = this.one('SELECT n, day FROM q WHERE k = ?', k), n = r?.day === d ? r.n + 1 : 1; if (n > max) fail(msg || 'Tu en as fait beaucoup aujourd’hui. Réessaie demain.'); this.sql.exec('INSERT INTO q VALUES(?, ?, ?) ON CONFLICT(k) DO UPDATE SET n = excluded.n, day = excluded.day', k, n, d); }
  sockets(uid, not) { return this.ctx.getWebSockets(uid).filter((w) => w !== not && w.readyState === 1 && w.deserializeAttachment()?.uid === uid); }
  on(uid) { return this.sockets(uid).length > 0; }
  tell(uid, ev, d) { for (const w of this.sockets(uid)) try { w.send(JSON.stringify({ ev, d })); } catch { /* parti */ } }
  rel(a, b) { return this.one('SELECT * FROM r WHERE a = ? AND b = ?', a, b); }
  put(a, b, st, via = '') { this.sql.exec('INSERT INTO r VALUES(?, ?, ?, ?, ?) ON CONFLICT(a, b) DO UPDATE SET st = excluded.st, via = excluded.via, at = excluded.at', a, b, st, via, Date.now()); }
  del(a, b) { this.sql.exec('DELETE FROM r WHERE a = ? AND b = ?', a, b); }
  view(me, x) { const u = this.one('SELECT * FROM u WHERE uid = ?', x.b); if (!u) return null; const f = x.st === 'friend'; return { uid: u.uid, name: u.name, disp: u.disp, st: x.st, ...(f ? { on: this.on(u.uid), host: u.host, via: x.via } : {}), ...(x.st === 'in' && me.minor && !u.minor ? { adulte: true } : {}) }; }
  friend(a, b) { const me = this.one('SELECT * FROM u WHERE uid = ?', a), x = this.rel(a, b); this.tell(a, 'ami', (me && x && ['in', 'out', 'friend', 'block'].includes(x.st) && this.view(me, x)) || { uid: b, st: '' }); }
  async banned(uid) { if (Date.now() - this.ban.at > 600000) { this.ban.at = Date.now(); try { const r = await fetch(this.env.SITE + 'protection.json', { signal: AbortSignal.timeout(4000) }); if (r.ok) { const j = await r.json(); this.ban.l = new Set(j.bannis || []); } } catch { /* on garde la dernière liste */ } } return this.ban.l.has(uid); }
  /* La connexion porte l'identifiant annoncé, mais ne compte qu'une fois la signature vérifiée. */
  /* Seulement des totaux, pour l'espace admin du site. */
  etat() { const l = new Set(this.ctx.getWebSockets().map((w) => (w.readyState === 1 ? w.deserializeAttachment()?.uid : null)).filter(Boolean)); return { palabre: 'reseau', enLigne: l.size, comptes: this.one('SELECT COUNT(*) AS n FROM u').n }; }
  async fetch(req) { if (new URL(req.url).pathname === '/etat') return Response.json(this.etat()); const want = new URL(req.url).searchParams.get('u') || ''; if (!UID.test(want)) return new Response('Identifiant manquant', { status: 400 }); if (this.ctx.getWebSockets(want).length > 8) return new Response('Trop de connexions', { status: 429 }); const p = new WebSocketPair(), nonce = rnd(24); this.ctx.acceptWebSocket(p[1], [want]); p[1].serializeAttachment({ nonce, want }); p[1].send(JSON.stringify({ ev: 'nonce', d: nonce })); return new Response(null, { status: 101, webSocket: p[0] }); }
  async webSocketMessage(ws, raw) {
    let q; try { q = JSON.parse(raw); if (raw.length > 8000) throw 0; } catch { return ws.close(1008); } const say = (ok, d) => { try { ws.send(JSON.stringify({ i: q.i, ok, d: d ?? null })); } catch { /* parti */ } };
    try { const d = q.d && typeof q.d === 'object' ? q.d : {}, a = ws.deserializeAttachment(); if (!a.uid) { if (q.op !== 'entrer') fail('Connecte-toi d’abord.'); return say(true, await this.enter(ws, a, d)); } if (!Object.hasOwn(OPS, q.op)) fail('Action inconnue.'); say(true, await OPS[q.op].call(this, d, this.one('SELECT * FROM u WHERE uid = ?', a.uid) || fail('Compte retiré.'), ws)); }
    catch (e) { if (!(e instanceof Err)) console.error(q.op, e.stack); say(false, e instanceof Err ? e.message : 'Le réseau Palabre a un souci. Réessaie dans un moment.'); }
  }
  async enter(ws, a, d) {
    const uid = await who(d.pub, d.sig, `palabre-reseau\n${a.nonce}`, 'u', 26); if (!uid || uid !== a.want) fail('Identité refusée.'); if (await this.banned(uid)) fail('Ce compte est banni du réseau Palabre.');
    const disp = String(d.disp || d.name || '').slice(0, 32), host = HOST.test(d.host) ? d.host : '', minor = d.minor === false ? 0 : 1; let me = this.one('SELECT * FROM u WHERE uid = ?', uid);
    if (!me) { const name = String(d.name || '').trim().toLowerCase(); if (!NAME.test(name) || name === 'tous') return { pris: name }; const o = this.one('SELECT uid, seen FROM u WHERE name = ?', name); if (o) { if (o.seen > Date.now() - 400 * DAY) return { pris: name }; this.wipe(o.uid); } this.sql.exec('INSERT INTO u VALUES(?, ?, ?, ?, ?, ?)', uid, name, disp || name, minor, host, Date.now()); }
    else this.sql.exec('UPDATE u SET disp = ?, minor = ?, host = ?, seen = ? WHERE uid = ?', disp || me.name, minor, host, Date.now(), uid);
    const first = !this.on(uid); ws.serializeAttachment({ uid, want: uid }); me = this.one('SELECT * FROM u WHERE uid = ?', uid); if (first) this.presence(me, true);
    this.sql.exec('DELETE FROM i WHERE at < ?', Date.now() - 14 * DAY);
    return { uid, name: me.name, amis: this.all("SELECT * FROM r WHERE a = ? AND st IN ('in','out','friend','block')", uid).map((x) => this.view(me, x)).filter(Boolean), inv: this.all('SELECT * FROM i WHERE dst = ? ORDER BY at DESC LIMIT 50', uid).map((x) => ({ id: x.id, at: x.at, ...JSON.parse(x.data) })) };
  }
  presence(me, on) { for (const x of this.all("SELECT b FROM r WHERE a = ? AND st = 'friend'", me.uid)) this.tell(x.b, 'la', { uid: me.uid, on, host: me.host }); if (on && me.host) for (const w of this.all('SELECT uid FROM w WHERE host = ?', me.host)) this.tell(w.uid, 'hote', { host: me.host }); }
  wipe(uid) { const l = this.all('SELECT b FROM r WHERE a = ?', uid); for (const t of ['DELETE FROM u WHERE uid = ?', 'DELETE FROM r WHERE a = ?', 'DELETE FROM r WHERE b = ?', 'DELETE FROM i WHERE dst = ?', 'DELETE FROM i WHERE src = ?', 'DELETE FROM w WHERE uid = ?']) this.sql.exec(t, uid); for (const x of l) this.tell(x.b, 'ami', { uid, st: '' }); }
  async webSocketClose(ws) { const a = ws.deserializeAttachment(); try { ws.close(); } catch { /* déjà fermé */ } if (a?.uid && !this.sockets(a.uid, ws).length) { const me = this.one('SELECT * FROM u WHERE uid = ?', a.uid); if (me) { this.sql.exec('UPDATE u SET seen = ? WHERE uid = ?', Date.now(), a.uid); this.presence(me, false); } } }
  async webSocketError(ws) { return this.webSocketClose(ws); }
}

const REFUS = 'Cette personne accepte seulement les invitations de ses amis.', MOIS = 30 * DAY;
const OPS = {
  /* Demande d'ami avec le pseudo exact : aucune liste ni recherche approximative, pour qu'on ne puisse pas parcourir les gens. */
  ajouter(d, me) {
    const name = String(d.name || '').trim().replace(/^@/, '').toLowerCase(); if (!name) fail('Écris un pseudo.'); this.quota('a' + me.uid, 60);
    const t = d.uid ? this.one('SELECT * FROM u WHERE uid = ?', String(d.uid)) : this.one('SELECT * FROM u WHERE name = ?', name); if (!t) fail(`Personne ne s'appelle « ${name.slice(0, 32)} » sur Palabre. Vérifie l'orthographe, et que cette personne a bien la dernière version.`); if (t.uid === me.uid) fail('C’est toi !');
    const mine = this.rel(me.uid, t.uid), his = this.rel(t.uid, me.uid); if (mine?.st === 'friend') fail('Vous êtes déjà amis.'); if (mine?.st === 'block') fail('Débloque d’abord cette personne.');
    if (his?.st === 'out') { this.put(me.uid, t.uid, 'friend', t.uid); this.put(t.uid, me.uid, 'friend', t.uid); this.friend(me.uid, t.uid); this.friend(t.uid, me.uid); return { st: 'friend', disp: t.disp }; }
    this.put(me.uid, t.uid, 'out'); if (his?.st !== 'block' && !(his?.st === 'non' && his.at > Date.now() - MOIS)) { const neuf = his?.st !== 'in'; this.put(t.uid, me.uid, 'in'); if (neuf) this.friend(t.uid, me.uid); } this.friend(me.uid, t.uid); return { st: 'out', disp: t.disp };
  },
  accepter(d, me) { const b = String(d.uid), x = this.rel(me.uid, b); if (x?.st !== 'in' || this.rel(b, me.uid)?.st !== 'out') fail('Cette demande n’existe plus.'); this.put(me.uid, b, 'friend', b); this.put(b, me.uid, 'friend', b); this.friend(me.uid, b); this.friend(b, me.uid); },
  retirer(d, me) { const b = String(d.uid), x = this.rel(me.uid, b); if (!x) return; if (x.st === 'in') { this.put(me.uid, b, 'non'); this.friend(me.uid, b); return; } this.del(me.uid, b); if (x.st !== 'block' && ['in', 'friend'].includes(this.rel(b, me.uid)?.st)) { this.del(b, me.uid); this.friend(b, me.uid); } this.friend(me.uid, b); },
  bloquer(d, me) { const b = String(d.uid); if (!UID.test(b) || b === me.uid) fail('Personne introuvable.'); this.put(me.uid, b, 'block'); if (['friend', 'in'].includes(this.rel(b, me.uid)?.st)) { this.del(b, me.uid); this.friend(b, me.uid); } this.sql.exec('DELETE FROM i WHERE dst = ? AND src = ?', me.uid, b); this.friend(me.uid, b); },
  /* Invitation dans un serveur, avec un pseudo. */
  inviter(d, me) {
    this.quota('i' + me.uid, 60); const name = String(d.name || '').trim().replace(/^@/, '').toLowerCase(), t = d.uid ? this.one('SELECT * FROM u WHERE uid = ?', String(d.uid)) : this.one('SELECT * FROM u WHERE name = ?', name); if (!t) fail(`Personne ne s'appelle « ${name.slice(0, 32)} » sur Palabre.`); if (t.uid === me.uid) fail('C’est toi !'); if (!CODE.test(d.code) || !HOST.test(d.host)) fail('Invitation incomplète.');
    const his = this.rel(t.uid, me.uid)?.st; if (his === 'block') return { disp: t.disp }; if (his !== 'friend' && t.minor) fail(REFUS); if (d.adult && t.minor) fail(REFUS); if (this.one('SELECT COUNT(*) n FROM i WHERE dst = ? AND src = ?', t.uid, me.uid).n >= 5) fail('Cette personne a déjà plusieurs invitations de toi.');
    const id = rnd(8), data = { from: me.uid, name: me.name, disp: me.disp, code: d.code, host: d.host, space: String(d.space || 'un serveur').slice(0, 40), color: /^#[0-9a-f]{6}$/i.test(d.color) ? d.color : '#f0a63c' }; this.sql.exec('INSERT INTO i VALUES(?, ?, ?, ?, ?)', id, t.uid, me.uid, JSON.stringify(data), Date.now()); this.tell(t.uid, 'inv', { id, at: Date.now(), ...data }); return { disp: t.disp };
  },
  vu(d, me) { this.sql.exec('DELETE FROM i WHERE id = ? AND dst = ?', String(d.id), me.uid); this.tell(me.uid, 'inv.fin', { id: String(d.id) }); },
  /* Un code d'invitation seul suffit : l'annuaire retient sur quel PC il se trouve. */
  code(d, me) { if (!CODE.test(d.code) || !HOST.test(d.host)) fail('Code incorrect.'); this.quota('c' + me.uid, 200); const o = this.one('SELECT host FROM c WHERE code = ?', d.code); if (o && o.host !== d.host) fail('Ce code est déjà pris.'); this.sql.exec('INSERT OR REPLACE INTO c VALUES(?, ?, ?)', d.code, d.host, +d.exp > 0 ? +d.exp : Date.now() + 3650 * DAY); this.sql.exec('DELETE FROM c WHERE exp < ?', Date.now()); },
  ou(d, me) { this.quota('o' + me.uid, 100, 'Trop d’essais aujourd’hui. Réessaie demain.'); const c = this.one('SELECT host FROM c WHERE code = ? AND exp > ?', String(d.code || '').toUpperCase(), Date.now()); if (!c) fail('Ce code n’existe pas ou a expiré.'); return { host: c.host }; },
  /* Hôtes dont on attend le retour, pour s'y reconnecter tout de suite sans les appeler sans arrêt. */
  attendre(d, me) { const l = (Array.isArray(d.hosts) ? d.hosts : []).filter((h) => HOST.test(h)).slice(0, 100); this.sql.exec('DELETE FROM w WHERE uid = ?', me.uid); for (const h of l) this.sql.exec('INSERT OR IGNORE INTO w VALUES(?, ?)', me.uid, h); return l.filter((h) => this.all('SELECT uid FROM u WHERE host = ?', h).some((x) => this.on(x.uid))); },
  quitter(_d, me, ws) { this.presence(me, false); this.wipe(me.uid); ws.serializeAttachment({}); },
};
