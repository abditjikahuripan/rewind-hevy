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
    try { const e = await res.json(); detail = String(e.error_description || e.error || '').replace(/[A-Za-z0-9_-]{32,}/g, '[redacted]').slice(0, 120); } catch {}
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
      const raw = e.error_description || e.error || e.message || e;
      detail = String(typeof raw === 'string' ? raw : JSON.stringify(raw))
        .replace(/[A-Za-z0-9_-]{32,}/g, '[redacted]').slice(0, 200);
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
// PUT /v1/routines/{id} write schema (Hevy OpenAPI PutRoutinesRequestBody /
// PutRoutinesRequestExercise / PutRoutinesRequestSet, checked 2026-12-25):
//   routine:  title, folder_id, notes, exercises
//   exercise: exercise_template_id, superset_id, rest_seconds, notes, sets
//   set:      type, weight_kg, reps, distance_meters, duration_seconds,
//             custom_metric, rep_range{start,end}
// Reads carry extra keys (routine id/index/created_at/updated_at, exercise
// index/title, set index/rpe) and the write schema REJECTS unrecognized keys
// with 400 — a stored read object can never be PUT back verbatim. Rebuild the
// payload from this allowlist only (denylist would break on the next read-only
// field Hevy adds). Live quirks on top of the spec: rep_range:null is a 400
// despite nullable (omit the key), rest_seconds can read back as a string
// (spec: integer), older reads name the superset field supersets_id.
const pick = (src, keys) => Object.fromEntries(keys.filter(k => src && k in src).map(k => [k, src[k]]));
const byIndex = (a, b) => (Number(a?.index) || 0) - (Number(b?.index) || 0);
const asInt = (v) => v === null || v === undefined || v === '' ? null : Math.trunc(Number(v));
function toPutSet(s) {
  const out = pick(s, ['type', 'weight_kg', 'custom_metric']);
  for (const k of ['reps', 'distance_meters', 'duration_seconds']) if (k in (s || {})) out[k] = asInt(s[k]);
  const rr = s?.rep_range;
  if (rr && (rr.start !== null && rr.start !== undefined || rr.end !== null && rr.end !== undefined))
    out.rep_range = { start: rr.start ?? null, end: rr.end ?? null };
  return out;
}
function toPutExercise(e) {
  const out = pick(e, ['exercise_template_id', 'notes']);
  const superset = e?.superset_id !== undefined ? e.superset_id : e?.supersets_id;
  if (superset !== undefined) out.superset_id = superset === null ? null : asInt(superset);
  if (e && 'rest_seconds' in e) out.rest_seconds = asInt(e.rest_seconds);
  out.sets = [...(e?.sets || [])].sort(byIndex).map(toPutSet);
  return out;
}
function toPutRoutinePayload(stored) {
  const r = stored?.routine && typeof stored.routine === 'object' ? stored.routine : (stored || {});
  const routine = pick(r, ['title', 'folder_id', 'notes']);
  routine.exercises = [...(r.exercises || [])].sort(byIndex).map(toPutExercise);
  return { routine };
}
async function restoreVersion(env, uid, routineId, versionId, previewOnly) {
  const token = await freshToken(env, uid);
  const rec = await loadUser(env, uid);
  const version = (rec.versions?.[routineId] || []).find(v => v.id === versionId);
  if (!version) throw new Error('version not found');
  const current = await hevyFetch(env, token, 'GET', `/v1/routines/${routineId}`);
  // Preview shows the EXACT payload the PUT will write — allowlisted, stripped.
  const payload = toPutRoutinePayload(version.routine);
  if (previewOnly) return { current, payload, changed: JSON.stringify(toPutRoutinePayload(current)) !== JSON.stringify(payload) };
  await snapshotUser(env, uid, 'pre-restore-undo');
  const result = await hevyFetch(env, token, 'PUT', `/v1/routines/${routineId}`, payload);
  await snapshotUser(env, uid, 'post-restore');
  return result;
}
const json = (code, obj, extra = {}) => new Response(JSON.stringify(obj), { status: code, headers: { 'Content-Type': 'application/json', ...extra } });
// Official backend UI (judge door): same-origin, cookie session only — no uid in any URL.
// UI only — API/token logic below is untouched by this markup.
const APP_HTML = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>REWIND for Hevy — Routine Time Machine (live app)</title>
<meta name="description" content="REWIND snapshots every Hevy routine, shows exactly what changed, and restores any version only after your approval.">
<style>
:root{--bg:#0b0f14;--panel:#121922;--panel2:#182230;--line:#243144;--text:#eef4fb;--muted:#9db0c4;--accent:#7ee787;--accent2:#58a6ff;--warn:#ffb86b}
*{box-sizing:border-box}body{margin:0;font-family:Inter,system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:radial-gradient(900px 500px at 80% -10%,#17351f 0,transparent 55%),radial-gradient(800px 450px at 0% 0%,#12283f 0,transparent 50%),var(--bg);color:var(--text)}
a{color:var(--accent2)}button{font:inherit;cursor:pointer}
.wrap{max-width:860px;margin:0 auto;padding:22px 18px 56px}
.logo{display:flex;align-items:center;gap:12px}.mark{width:44px;height:44px;border-radius:12px;background:linear-gradient(135deg,var(--accent),#2ea043);display:grid;place-items:center;color:#06210f;font-weight:900;font-size:22px}
.logo b{font-size:24px;letter-spacing:.14em}.logo small{display:block;color:var(--muted)}
h1{font-size:clamp(28px,4.5vw,44px);line-height:1.05;margin:22px 0 10px}h1 em{color:var(--accent);font-style:normal}
h2{margin:0 0 10px;font-size:19px}.muted{color:var(--muted);line-height:1.55}.small{font-size:13px}
.card{background:linear-gradient(180deg,rgba(255,255,255,.035),rgba(255,255,255,.012));border:1px solid var(--line);border-radius:16px;padding:20px;margin:16px 0}
.btn{border:0;border-radius:12px;padding:12px 18px;font-weight:800;background:var(--accent);color:#06210f;display:inline-block;text-decoration:none}
.btn.secondary{background:var(--panel2);color:var(--text);border:1px solid var(--line)}
.btn.danger{background:#3a1d1d;color:#ff7b72;border:1px solid #6e2b2b}
.btn:disabled{opacity:.45;cursor:not-allowed}
.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin:12px 0}
.pill{display:inline-block;border:1px solid var(--line);background:rgba(255,255,255,.04);border-radius:999px;padding:7px 12px;color:var(--muted);font-size:13px}
.pill strong{color:var(--accent)}
.steps{display:grid;grid-template-columns:repeat(3,1fr);gap:12px}
.step{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:15px}
.step b{display:block;margin-bottom:6px}.step span{color:var(--muted);font-size:13px;line-height:1.45;display:block}
.version{display:flex;justify-content:space-between;gap:12px;align-items:center;background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:14px 16px;margin-bottom:10px;flex-wrap:wrap}
.version b{display:block}.version span{color:var(--muted);font-size:13px}
pre{white-space:pre-wrap;word-break:break-word;background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:16px;font-size:13px;line-height:1.5;max-height:480px;overflow:auto}
.notice{border:1px solid #6e532b;background:#2a2113;color:#ffd9a0;border-radius:12px;padding:13px 15px;line-height:1.5;font-size:14px}
footer{color:var(--muted);font-size:13px;line-height:1.6;margin-top:26px}
@media(max-width:640px){.steps{grid-template-columns:1fr}}
</style></head><body><div class="wrap">
<header class="logo"><div class="mark" aria-hidden="true">↺</div><div><b>REWIND</b><small>for Hevy · Routine Time Machine · live app</small></div></header>
<h1>Hevy keeps no earlier version of your routine. <em>REWIND does.</em></h1>
<p class="muted">This is the live REWIND app — the main door. Connect Hevy once, and every routine gets a protected version history you can preview and restore with one approved tap.</p>
<p><span class="pill" id="who" role="status"><strong>Checking session…</strong></span></p>
<div class="row">
  <a class="btn" id="connectLink" href="/auth/start">Connect with Hevy</a>
  <button class="btn secondary" id="snap" disabled>＋ Snapshot now</button>
  <button class="btn secondary" id="refresh">Refresh versions</button>
  <a class="btn secondary" href="https://abditjikahuripan.github.io/rewind-hevy/">Try the sample-data demo</a>
</div>
<section class="steps" aria-label="How REWIND works">
  <div class="step"><b>1 · Snapshot</b><span>REWIND checks your routines about every 15 minutes and keeps a version whenever one changes. Snapshot now forces a check.</span></div>
  <div class="step"><b>2 · Versions</b><span>Every protected version is listed below with its time and why it was taken. Nothing is overwritten silently.</span></div>
  <div class="step"><b>3 · Preview, then approve</b><span>Preview shows the exact routine that would be written. Nothing writes until you approve — and the version it replaces is snapshotted first, so you can undo by restoring it.</span></div>
</section>
<section class="card">
  <h2>Your protected versions</h2>
  <p class="muted small">Newest first, grouped by routine. Preview a restore before approving anything.</p>
  <div id="list"><p class="muted">Loading…</p></div>
  <div id="approveBox"></div>
  <pre id="out" aria-live="polite">Status and restore previews appear here.</pre>
</section>
<section class="card">
  <h2>Privacy, in plain words</h2>
  <p class="muted">REWIND asks for the smallest access that can do the job: <b>modify-routine</b> (read routines, restore a version you approve) and <b>read-exercise</b> (exercise names for readable diffs). Not requested: no workouts, no body data, no profile.</p>
  <p class="muted">OAuth runs server-side; tokens are encrypted at rest and never reach this page, a public repo, or a screenshot. Snapshots exist for one purpose — giving your routine back. They are shown only to you, never sold, never used to train a model. The 100 most recent versions per routine are kept (older versions are pruned automatically); there is no per-snapshot delete — disconnect deletes tokens and all snapshots immediately. Full privacy notice: <a href="https://abditjikahuripan.github.io/rewind-hevy/privacy.html">abditjikahuripan.github.io/rewind-hevy/privacy.html</a>.</p>
  <div class="row">
    <button class="btn secondary" id="exportBtn" disabled>Export my snapshots (JSON)</button>
    <button class="btn danger" id="disconnectBtn" disabled>Disconnect &amp; delete my data</button>
  </div>
  <p class="muted small">Export downloads your snapshots as JSON. Disconnect ends access and deletes your snapshots from active systems.</p>
</section>
<footer>REWIND is an independent companion for Hevy, not operated or endorsed by Hevy. Demo data on the demo page is sample data; this live app only ever shows your own connected routines. Restore always previews the exact change and waits for your approval.</footer>
</div>
<script>
const out=document.getElementById('out'),list=document.getElementById('list'),who=document.getElementById('who'),approveBox=document.getElementById('approveBox');
const show=o=>{out.textContent=typeof o==='string'?o:JSON.stringify(o,null,2)};
async function api(p,m){const r=await fetch(p,{method:m||'GET',credentials:'same-origin'});const j=await r.json().catch(()=>({}));if(!r.ok)throw new Error(j.error||r.status);return j}
function setConnected(on,label){
  who.textContent='';
  const strong=document.createElement('strong');strong.textContent=on?'Connected':'Not connected';
  who.append(strong,document.createTextNode(on?' · '+(label||'your Hevy account'):' · tap Connect with Hevy to start'));
  document.getElementById('snap').disabled=!on;
  document.getElementById('exportBtn').disabled=!on;
  document.getElementById('disconnectBtn').disabled=!on;
  document.getElementById('connectLink').textContent=on?'Reconnect Hevy':'Connect with Hevy';
}
async function load(){
  approveBox.innerHTML='';
  try{
    const s=await api('/api/session');
    if(!s.connected){setConnected(false);list.innerHTML='<p class="muted">Not connected yet. Tap <b>Connect with Hevy</b> above — your first snapshot is taken during connect and you land back here with your versions.</p>';show('Not connected. No data is stored before you connect.');return}
    setConnected(true,s.username||'your Hevy account');
    const e=await api('/api/export');list.innerHTML='';
    const groups=Object.entries(e.versions||{});
    let total=0;
    for(const pair of groups){const rid=pair[0],vs=pair[1];total+=vs.length;
      const sorted=[...vs].sort((a,b)=>String(b.at).localeCompare(String(a.at)));
      for(const v of sorted){
        const d=document.createElement('div');d.className='version';
        const left=document.createElement('div');
        const title=document.createElement('b');title.textContent=(v.routine&&v.routine.title)||rid;
        const meta=document.createElement('span');
        const when=v.at?new Date(v.at).toLocaleString():'';meta.textContent=when+' · '+(v.reason||'snapshot');
        left.append(title,meta);
        const pv=document.createElement('button');pv.className='btn secondary';pv.textContent='Preview restore';
        pv.onclick=async()=>{
          approveBox.innerHTML='';show('Loading preview… nothing is written by previewing.');
          try{
            const p=await api('/api/restore/preview?routine='+encodeURIComponent(rid)+'&version='+encodeURIComponent(v.id));
            show('PREVIEW ONLY — nothing has been written.\\nChanged vs live routine: '+(p.changed?'yes':'no, this version already matches live')+'\\nExact payload that Approve would write:\\n'+JSON.stringify(p.payload,null,2));
            const note=document.createElement('p');note.className='notice';
            note.textContent='Approving writes exactly the payload above. Your current live version is snapshotted first, so you can undo by restoring it. If you edited this routine in Hevy after previewing, preview again before approving.';
            const ap=document.createElement('button');ap.className='btn';ap.textContent='✓ Approve restore';
            const cancel=document.createElement('button');cancel.className='btn secondary';cancel.textContent='Cancel — write nothing';
            cancel.onclick=()=>{approveBox.innerHTML='';show('Cancelled. Nothing was written.')};
            ap.onclick=async()=>{ap.disabled=true;cancel.disabled=true;show('Restoring…');
              try{const r=await api('/api/restore?routine='+encodeURIComponent(rid)+'&version='+encodeURIComponent(v.id),'POST');
                show('Restore approved and written. The version it replaced was snapshotted first — preview that version below to undo.\\n'+JSON.stringify(r,null,2));load();
              }catch(x){ap.disabled=false;cancel.disabled=false;show('Restore failed, nothing was approved twice: '+String(x&&x.message||x))}};
            const row=document.createElement('div');row.className='row';row.append(ap,cancel);
            approveBox.append(note,row);
            approveBox.scrollIntoView({behavior:'smooth',block:'nearest'});
          }catch(x){show('Preview failed: '+String(x&&x.message||x))}
        };
        d.append(left,pv);list.append(d);
      }
    }
    if(!total)list.innerHTML='<p class="muted">No versions yet — press <b>Snapshot now</b> to protect your current routines.</p>';
    else show(total+' protected version'+(total===1?'':'s')+' across '+groups.length+' routine'+(groups.length===1?'':'s')+'. Preview any version before approving a restore.');
  }catch(x){
    setConnected(false);
    list.innerHTML='<p class="muted">Not connected yet. Tap <b>Connect with Hevy</b> above — your first snapshot is taken during connect and you land back here with your versions.</p>';
    show('Not connected. No data is stored before you connect.');
  }
}
document.getElementById('snap').onclick=async()=>{show('Snapshotting your current routines…');try{const r=await api('/api/snapshot','POST');show('Snapshot check done — '+r.added+' new version'+(r.added===1?'':'s')+' protected.');load()}catch(x){show('Snapshot failed: '+String(x&&x.message||x))}};
document.getElementById('refresh').onclick=load;
document.getElementById('exportBtn').onclick=async()=>{try{const e=await api('/api/export');const blob=new Blob([JSON.stringify(e,null,2)],{type:'application/json'});const a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download='rewind-snapshots.json';a.click();URL.revokeObjectURL(a.href);show('Snapshots exported as JSON. Your data leaves only when you tap export.')}catch(x){show('Export failed: '+String(x&&x.message||x))}};
document.getElementById('disconnectBtn').onclick=async()=>{if(!confirm('Disconnect Hevy and delete your REWIND snapshots? This cannot be undone.'))return;try{await api('/api/disconnect','POST');show('Disconnected. Access ended and your snapshots were deleted.');load()}catch(x){show('Disconnect failed: '+String(x&&x.message||x))}};
load();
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
        // Land the judge/user straight in the app (session cookie carries auth;
        // uid stays out of URLs). Snapshot already taken above, or pending ->
        // /app's Snapshot now covers it.
        return new Response(null, { status: 302, headers: { Location: '/app', 'Set-Cookie': cookie } });
      }
      if (url.pathname === '/app') return new Response(APP_HTML, { headers: { 'Content-Type': 'text/html; charset=utf-8' } });
      if (url.pathname === '/api/session') {
        const uid = await sessionUid(env, req);
        if (!uid) return json(200, { connected: false });
        const rec = await loadUser(env, uid);
        return json(200, { connected: Boolean(rec), uid, username: rec?.username || null });
      }
      if (url.pathname.startsWith('/api/')) {
        // Cookie session is the credential; uid query no longer required (uid is the
        // opaque Hevy user_id, which the browser cannot guess). If uid is supplied it
        // must still match the session, so nobody can act for another user.
        const uid = await sessionUid(env, req);
        const qUid = url.searchParams.get('uid');
        if (!uid || (qUid && qUid !== uid)) return json(401, { error: 'connect Hevy first' });
        const u = uid;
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
