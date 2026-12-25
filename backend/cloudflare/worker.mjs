// REWIND for Hevy — Cloudflare Worker backend (Free plan: KV + Cron */15, no card)
// Port of backend/server.mjs. Secrets only in Worker env; tokens AES-GCM encrypted in KV.
const SCOPES = 'modify-routine read-exercise';
const enc = new TextEncoder(), dec = new TextDecoder();
const hex = (b) => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
const unhex = (s) => Uint8Array.from(s.match(/../g).map(h => parseInt(h, 16)));
async function sha256(s) { return hex(await crypto.subtle.digest('SHA-256', enc.encode(s))); }
async function aesKey(env) { return crypto.subtle.importKey('raw', unhex(env.REWIND_ENC_KEY), 'AES-GCM', false, ['encrypt', 'decrypt']); }
async function encrypt(env, plain) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const data = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await aesKey(env), enc.encode(plain));
  return { iv: hex(iv), data: hex(data) };
}
async function decrypt(env, box) {
  return dec.decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unhex(box.iv) }, await aesKey(env), unhex(box.data)));
}
async function hmac(env, s) {
  const k = await crypto.subtle.importKey('raw', enc.encode(env.REWIND_ENC_KEY || 'unset'), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return hex(await crypto.subtle.sign('HMAC', k, enc.encode(s)));
}
const userKey = async (uid) => 'user:' + await sha256(uid);
async function loadUser(env, uid) { const v = await env.REWIND_KV.get(await userKey(uid)); return v ? JSON.parse(v) : null; }
async function saveUser(env, uid, rec) { await env.REWIND_KV.put(await userKey(uid), JSON.stringify(rec)); }
async function tokenRequest(env, fields) {
  // Trim env values: a pasted secret with trailing newline/space fails client auth (401)
  // even though the registered secret is correct. Values themselves are never logged.
  const res = await fetch(env.HEVY_TOKEN_URL || 'https://hevy.com/api/token', {
    method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ ...fields, client_id: (env.HEVY_CLIENT_ID || '').trim(), client_secret: (env.HEVY_CLIENT_SECRET || '').trim() }),
  });
  if (!res.ok) {
    let detail = '';
    try { const e = await res.json(); detail = String(e.error_description || e.error || '').slice(0, 120); } catch {}
    throw new Error(`token request failed (${res.status})${detail ? ': ' + detail : ''}`);
  }
  return res.json();
}
async function hevyFetch(env, token, method, p, body) {
  const res = await fetch(`https://api.hevyapp.com${p}`, {
    method, headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: body ? JSON.stringify(body) : undefined,
  });
  if (!res.ok) {
    // Surface upstream detail (sanitized, capped) so failures are diagnosable,
    // never a blind status. Strip anything token/secret-shaped just in case.
    let detail = '';
    try {
      const e = await res.json();
      detail = String(e.error_description || e.error || e.message || '')
        .replace(/[A-Za-z0-9_-]{32,}/g, '[redacted]').slice(0, 120);
    } catch {}
    throw new Error(`Hevy API ${method} ${p} -> ${res.status}${detail ? ': ' + detail : ''}`);
  }
  return res.status === 204 ? null : res.json();
}
async function freshToken(env, uid) {
  const rec = await loadUser(env, uid);
  if (!rec) throw new Error('not connected');
  const tokens = JSON.parse(await decrypt(env, rec.tokens));
  if (Date.now() < tokens.expires_at - 60_000) return tokens.access_token;
  const t = await tokenRequest(env, { grant_type: 'refresh_token', refresh_token: tokens.refresh_token });
  rec.tokens = await encrypt(env, JSON.stringify({ access_token: t.access_token, refresh_token: t.refresh_token, expires_at: Date.now() + t.expires_in * 1000 }));
  await saveUser(env, uid, rec); // persist rotated refresh token before use
  return t.access_token;
}
async function snapshotUser(env, uid, reason = 'poll') {
  const token = await freshToken(env, uid);
  const rec = await loadUser(env, uid);
  // Hevy docs: GET /v1/routines page>=1, pageSize max 10 (100 -> 400
  // "pageSize must be less than or equal to 10"), response
  // {page, page_count, routines[]}. Page through all of them; an account
  // with no routines returns an empty array, which is a valid snapshot.
  const routines = [];
  for (let page = 1; ; page++) {
    const list = await hevyFetch(env, token, 'GET', `/v1/routines?page=${page}&pageSize=10`);
    const batch = Array.isArray(list) ? list : (list.routines || []);
    routines.push(...batch);
    const pageCount = Number(list?.page_count) || 1;
    if (page >= pageCount || batch.length === 0) break;
  }
  let added = 0; rec.versions = rec.versions || {};
  for (const r of routines) {
    const h = await sha256(JSON.stringify(r));
    const versions = rec.versions[r.id] = rec.versions[r.id] || [];
    if (versions.length && versions[versions.length - 1].hash === h) continue;
    versions.push({ id: crypto.randomUUID(), at: new Date().toISOString(), reason, hash: h, routine: r });
    rec.versions[r.id] = [...versions.filter(v => v.name), ...versions.filter(v => !v.name).slice(-100)]
      .sort((a, b) => a.at.localeCompare(b.at));
    added++;
  }
  rec.last_poll_at = new Date().toISOString();
  if (added || reason !== 'poll') await saveUser(env, uid, rec); // KV free: 1,000 writes/day — hash-gate writes too
  return added;
}
async function restoreVersion(env, uid, routineId, versionId, previewOnly) {
  const token = await freshToken(env, uid);
  const rec = await loadUser(env, uid);
  const version = (rec.versions?.[routineId] || []).find(v => v.id === versionId);
  if (!version) throw new Error('version not found');
  const current = await hevyFetch(env, token, 'GET', `/v1/routines/${routineId}`);
  if (previewOnly) return { current, payload: version.routine, changed: await sha256(JSON.stringify(current)) !== version.hash };
  await snapshotUser(env, uid, 'pre-restore-undo');
  const result = await hevyFetch(env, token, 'PUT', `/v1/routines/${routineId}`, { routine: version.routine });
  await snapshotUser(env, uid, 'post-restore');
  return result;
}
const json = (code, obj, extra = {}) => new Response(JSON.stringify(obj), { status: code, headers: { 'Content-Type': 'application/json', ...extra } });
// Official backend UI: same-origin, cookie session only — no uid in any URL.
const APP_HTML = `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>REWIND for Hevy</title><body style="font-family:system-ui;max-width:720px;margin:2rem auto;padding:0 1rem">
<h1>REWIND for Hevy</h1><p id="who">Checking session…</p>
<p><button id="snap">Snapshot now</button> <button id="refresh">Refresh versions</button></p>
<div id="list"></div><pre id="out" style="white-space:pre-wrap"></pre>
<script>
const out=document.getElementById('out'),list=document.getElementById('list');
const show=o=>out.textContent=typeof o==='string'?o:JSON.stringify(o,null,2);
async function api(p,m='GET'){const r=await fetch(p,{method:m,credentials:'same-origin'});const j=await r.json().catch(()=>({}));if(!r.ok)throw new Error(j.error||r.status);return j}
async function load(){try{const s=await api('/api/session');document.getElementById('who').textContent=s.connected?('Connected as '+(s.username||s.uid)):'Not connected';
 const e=await api('/api/export');list.innerHTML='';
 for(const[rid,vs]of Object.entries(e.versions||{}))for(const v of vs){const d=document.createElement('div');
  d.textContent=(v.routine?.title||rid)+' · '+v.at+' · '+v.reason+' ';
  const pv=document.createElement('button');pv.textContent='Preview restore';
  pv.onclick=async()=>{try{show(await api('/api/restore/preview?routine='+encodeURIComponent(rid)+'&version='+v.id));
   const ap=document.createElement('button');ap.textContent='Approve restore';
   ap.onclick=async()=>{try{show(await api('/api/restore?routine='+encodeURIComponent(rid)+'&version='+v.id,'POST'));load()}catch(x){show(String(x))}};
   out.after(ap)}catch(x){show(String(x))}};
  d.append(pv);list.append(d)}
 if(!list.children.length)list.textContent='No versions yet — press Snapshot now.';
}catch(x){document.getElementById('who').innerHTML='Not connected. <a href="/auth/start">Connect Hevy</a>';show(String(x))}}
document.getElementById('snap').onclick=async()=>{try{show(await api('/api/snapshot','POST'));load()}catch(x){show(String(x))}};
document.getElementById('refresh').onclick=load;load();
</script></body></html>`;
async function sessionUid(env, req) {
  const m = (req.headers.get('cookie') || '').match(/rewind_session=([^;]+)/);
  if (!m) return null;
  const [uidEnc, sig] = m[1].split('.');
  const uid = decodeURIComponent(uidEnc || '');
  return sig && sig === await hmac(env, uid) ? uid : null;
}
export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    try {
      if (url.pathname === '/health') return json(200, { ok: true, scopes: SCOPES, poll: 'cron */15 * * * *', configured: Boolean(env.HEVY_CLIENT_ID && env.HEVY_CLIENT_SECRET && env.REWIND_ENC_KEY) });
      if (url.pathname === '/auth/start') {
        if (!env.HEVY_CLIENT_ID) return json(503, { error: 'developer app not registered yet' });
        const state = hex(crypto.getRandomValues(new Uint8Array(24)));
        await env.REWIND_KV.put('state:' + state, String(Date.now()), { expirationTtl: 600 });
        const q = new URLSearchParams({ client_id: env.HEVY_CLIENT_ID, redirect_uri: env.HEVY_REDIRECT_URI, state });
        return Response.redirect(`https://hevy.com/oauth/authorize?${q}`, 302);
      }
      if (url.pathname === '/auth/callback') {
        const { code, state, error } = Object.fromEntries(url.searchParams);
        if (error) return json(400, { error: 'connect declined; nothing stored' });
        const issued = state && await env.REWIND_KV.get('state:' + state);
        if (!code || !issued || Date.now() - Number(issued) > 600_000) return json(400, { error: 'invalid or expired state/code' });
        await env.REWIND_KV.delete('state:' + state);
        if (!env.HEVY_CLIENT_SECRET || !env.REWIND_ENC_KEY) return json(503, { error: 'backend secret not configured yet' });
        // redirect_uri identical to authorize step (RFC 6749 §4.1.3: required when sent there)
        const t = await tokenRequest(env, { grant_type: 'authorization_code', code, redirect_uri: (env.HEVY_REDIRECT_URI || '').trim() });
        const uid = t.user_id || t.username;
        const prev = await loadUser(env, uid); // reconnect must never wipe version history
        await saveUser(env, uid, { uid, username: t.username || prev?.username || null, connected_at: new Date().toISOString(), versions: prev?.versions || {},
          tokens: await encrypt(env, JSON.stringify({ access_token: t.access_token, refresh_token: t.refresh_token, expires_at: Date.now() + t.expires_in * 1000 })) });
        let snapshot = 'done'; try { await snapshotUser(env, uid, 'connect'); } catch { snapshot = 'pending'; }
        const cookie = `rewind_session=${encodeURIComponent(uid)}.${await hmac(env, uid)}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=2592000`;
        // uid is t.user_id, NOT the username — return it, or the browser can never call /api/*
        return json(200, { connected: true, uid, username: t.username || null, snapshot, app: '/app' }, { 'Set-Cookie': cookie });
      }
      if (url.pathname === '/app') return new Response(APP_HTML, { headers: { 'Content-Type': 'text/html; charset=utf-8' } });
      if (url.pathname.startsWith('/api/')) {
        // Cookie session is the credential; uid query no longer required (uid is the
        // opaque Hevy user_id, which the browser cannot guess). If uid is supplied it
        // must still match the session, so nobody can act for another user.
        const uid = await sessionUid(env, req);
        const qUid = url.searchParams.get('uid');
        if (!uid || (qUid && qUid !== uid)) return json(401, { error: 'connect Hevy first' });
        const u = uid;
        if (url.pathname === '/api/session') { const rec = await loadUser(env, u); return json(200, { connected: Boolean(rec), uid: u, username: rec?.username || null }); }
        if (url.pathname === '/api/snapshot' && req.method === 'POST') return json(200, { added: await snapshotUser(env, u, 'manual') });
        if (url.pathname === '/api/restore/preview') return json(200, await restoreVersion(env, u, url.searchParams.get('routine'), url.searchParams.get('version'), true));
        if (url.pathname === '/api/restore' && req.method === 'POST') return json(200, await restoreVersion(env, u, url.searchParams.get('routine'), url.searchParams.get('version'), false));
        if (url.pathname === '/api/disconnect' && req.method === 'POST') { await env.REWIND_KV.delete(await userKey(u)); return json(200, { disconnected: true, data_deleted: true }); }
        if (url.pathname === '/api/export') { const rec = await loadUser(env, u); if (!rec) return json(404, { error: 'not connected' }); const { tokens, ...safe } = rec; return json(200, safe); }
      }
      return json(404, { error: 'not found' });
    } catch (e) { return json(500, { error: e.message }); }
  },
  async scheduled(event, env) { // Cron */15 — hash-gated, KV-write-gated
    let cursor;
    do {
      const page = await env.REWIND_KV.list({ prefix: 'user:', cursor });
      for (const k of page.keys) {
        try { const rec = JSON.parse(await env.REWIND_KV.get(k.name)); if (rec?.uid) await snapshotUser(env, rec.uid); } catch {}
      }
      cursor = page.list_complete ? null : page.cursor;
    } while (cursor);
  },
};
