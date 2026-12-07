// Youssef Elabyad - Social Media Intelligence Platform - Backend V31 (Competitor Tracking) = V30 (Content Plan Save) + competitors endpoints (Postgres)
// V31 ADDS ONLY: POST /api/competitors/add, GET /api/competitors/list, DELETE /api/competitors/:id, POST /api/competitors/:id/refresh. All V30 and earlier code below is unchanged.
// Previous: V30 (Content Plan Save) = V29 (Content Plan) + POST /api/instagram/content-plan/save (Postgres)
// V30 ADDS ONLY: POST /api/instagram/content-plan/save. All V29 / V28 / V27 / V26 / V23 code below is unchanged.
// Previous: V29 (Content Plan) = V28 (Impressions Fix) + Instagram Content Plan built only from real data
// V29 ADDS ONLY: GET /api/instagram/content-plan and /api/instagram/content-plan/report. All V28 / V27 / V26 / V23 code below is unchanged.
// Previous: V28 (Impressions Fix) = V27 (V26 + Instagram Insights) with ONE fix: 'impressions' is no longer requested from the Instagram Graph API
// V28 CHANGES ONLY: the Instagram 'impressions' metric is never requested (Instagram rejects it with error 100) and is always returned as UNAVAILABLE. Everything else is identical to V27.
// V27 ADDED: GET /api/instagram/insights (with startDate/endDate) and /api/instagram/insights/report. All V23 / V26 code is unchanged.
// V26 ADDS ONLY: yt-analytics.readonly scope, GET /api/youtube/analytics (with startDate/endDate) and /api/youtube/analytics/report. All V23 code below is unchanged.
// V23 Final = V22.1 base + V22.2.1 Postgres Sessions (30 days, SHA-256 hash only, fail-closed, 401 vs 503)
// + V22.2.2 Frontend contract (status endpoints return boolean connected, unknown never flips buttons)
// + V23 Intelligence: overview, content, audience, retention, trends, competitor, strategy, planner, growth
// RULES: Real data only. If a metric is not available from a real API, return {available:false, reason} - NEVER fake numbers.
// Sessions: yusef_session (TikTok), ig_session (Instagram), yt_session (YouTube) - SEPARATE, never interchangeable.
// Tokens: AES-256-GCM with TOKEN_ENCRYPTION_KEY, Postgres is source of truth, memory is cache only.
// Single-user (user_id='default') - storage designed for future multi-user upgrade.
// Secrets NEVER in frontend, NEVER in logs.
// If DATABASE_URL not set -> fail-fast in Production, memory fallback only with ALLOW_MEMORY_FALLBACK=true.
// V23 Final is the SINGLE upload at the end. Do NOT deploy V22.2.1 or V22.2.2 alone - they are included here.
const express = require('express');
const cors = require('cors');
const crypto = require('crypto');
const app = express();
app.use(express.json());

// ===== CORS - Allowlist only (V21.1 Fix) - NOT a replacement for auth =====
const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS || 'https://yusef-delta.vercel.app').split(',').map(s=>s.trim()).filter(Boolean);
app.use(cors({
  origin: (origin, cb) => {
    if (!origin) return cb(null, true); // curl / Postman / server-to-server (no Origin header) - still requires no secret in URL, endpoints are not auth-gated beyond tokens in backend
    if (ALLOWED_ORIGINS.includes(origin)) return cb(null, true);
    return cb(new Error('CORS: Origin not allowed: ' + origin));
  },
  credentials: true, // required for HttpOnly session cookie cross-site (Vercel -> Railway)
}));


// ===== COOKIES + SESSION (V21.2) - HttpOnly, Secure, SameSite=None for cross-site Vercel -> Railway =====
function parseCookies(req){
  const out = {};
  const h = req.headers.cookie || '';
  h.split(';').forEach(part => { const idx = part.indexOf('='); if (idx > -1) out[part.slice(0, idx).trim()] = decodeURIComponent(part.slice(idx+1).trim()); });
  return out;
}
function setCookie(res, name, value, opts){
  const parts = [`${name}=${encodeURIComponent(value)}`, 'Path=' + (opts.path || '/'), 'HttpOnly', 'Secure', 'SameSite=None'];
  if (opts.maxAge) parts.push('Max-Age=' + opts.maxAge);
  if (opts.expires) parts.push('Expires=' + opts.expires);
  res.append('Set-Cookie', parts.join('; '));
}
function clearCookie(res, name, path){
  setCookie(res, name, '', { path: path || '/', expires: 'Thu, 01 Jan 1970 00:00:00 GMT', maxAge: 0 });
}
// Session store: sessionId -> { createdAt, expiresAt } - in-memory session IDs only (no tokens in cookie)
// ===== SESSIONS V23 - Postgres only, SHA-256 hash only, 30 days, fail-closed =====
// V22.2.1 + V23: Sessions survive redeploy (Postgres). In-memory Map REMOVED.
// - dbSaveSession stores ONLY sha256(sessionId), never raw id. Raw id is only in HttpOnly cookie.
// - dbLoadSession returns null ONLY when session genuinely invalid: not found, revoked, expired.
// - dbLoadSession THROWS with code='storage_degraded' when pgPool missing or query fails.
// - Middleware catches throw -> 503, null -> 401. Fail-closed preserved.
// - SQL filters ONLY by session_id_hash + platform. revoked_at / expires_at checked in JS after fetch.
const SESSION_TTL_MS = 30 * 24 * 3600 * 1000;
const SESSION_TTL_SEC = 30 * 24 * 3600;
function hashSessionId(id){ return crypto.createHash('sha256').update(String(id)).digest('hex'); }
function makeStorageError(msg){ const e = new Error(msg); e.code = 'storage_degraded'; return e; }
async function dbSaveSession(platform, sessionId, expiresAt){
  if (!pgPool) throw makeStorageError('Postgres not available - cannot save session');
  const hash = hashSessionId(sessionId);
  await pgPool.query(`INSERT INTO app_sessions (session_id_hash, platform, expires_at, created_at) VALUES ($1,$2,$3,NOW()) ON CONFLICT (session_id_hash) DO UPDATE SET expires_at=$3`, [hash, platform, expiresAt]);
  return true;
}
async function dbLoadSession(platform, sessionId){
  if (!pgPool) throw makeStorageError('Postgres not available - cannot load session');
  const hash = hashSessionId(sessionId);
  const r = await pgPool.query(`SELECT session_id_hash, platform, expires_at, revoked_at FROM app_sessions WHERE session_id_hash=$1 AND platform=$2`, [hash, platform]);
  if (!r.rows.length) return null;
  return r.rows[0];
}
async function dbDeleteSession(platform, sessionId){
  if (!pgPool) return false;
  try {
    const hash = hashSessionId(sessionId);
    await pgPool.query(`UPDATE app_sessions SET revoked_at=NOW() WHERE session_id_hash=$1 AND platform=$2`, [hash, platform]);
    return true;
  } catch(e){ console.log('[DB] session revoke failed:', e.message); return false; }
}
function isSessionRowValid(row){
  if (!row) return false;
  if (row.revoked_at) return false;
  if (row.expires_at && Date.now() > Number(row.expires_at)) return false;
  return true;
}
// --- TikTok session ---
async function createSession(){
  const id = crypto.randomBytes(32).toString('hex');
  const expiresAt = Date.now() + SESSION_TTL_MS;
  const ok = await dbSaveSession('tiktok', id, expiresAt);
  if (!ok) throw makeStorageError('Failed to persist TikTok session');
  return id;
}
async function isValidSession(req){
  const cookies = parseCookies(req);
  const sid = cookies['yusef_session'];
  if (!sid) return false;
  const row = await dbLoadSession('tiktok', sid);
  return isSessionRowValid(row);
}
async function requireSession(req, res, next){
  try {
    if (!(await isValidSession(req))) return res.status(401).json({ error: 'Unauthorized - login via /api/tiktok/login first', code: 'unauthorized' });
    return next();
  } catch(e) { return res.status(503).json({ error: 'storage_degraded: Session check failed - DB unavailable', code: 'storage_degraded' }); }
}
async function destroySession(req, res){
  const cookies = parseCookies(req);
  const sid = cookies['yusef_session'];
  if (!sid) { clearCookie(res, 'yusef_session', '/'); return true; }
  let ok = false;
  try { ok = await dbDeleteSession('tiktok', sid); } catch(e){ ok = false; }
  if (!ok) return false;
  clearCookie(res, 'yusef_session', '/');
  return true;
}
// --- Instagram session ---
async function createInstagramSession(){
  const id = crypto.randomBytes(32).toString('hex');
  const expiresAt = Date.now() + SESSION_TTL_MS;
  const ok = await dbSaveSession('instagram', id, expiresAt);
  if (!ok) throw makeStorageError('Failed to persist Instagram session');
  return id;
}
async function isValidInstagramSession(req){
  const cookies = parseCookies(req);
  const sid = cookies['ig_session'];
  if (!sid) return false;
  const row = await dbLoadSession('instagram', sid);
  return isSessionRowValid(row);
}
async function requireInstagram(req, res, next){
  try {
    if (!(await isValidInstagramSession(req))) return res.status(401).json({ error: 'Unauthorized - login to Instagram dashboard via POST /api/instagram/login first', code: 'unauthorized_instagram' });
    return next();
  } catch(e) { return res.status(503).json({ error: 'storage_degraded: Session check failed - DB unavailable', code: 'storage_degraded' }); }
}
async function destroyInstagramSession(req, res){
  const cookies = parseCookies(req);
  const sid = cookies['ig_session'];
  if (!sid) { clearCookie(res, 'ig_session', '/'); return true; }
  let ok = false;
  try { ok = await dbDeleteSession('instagram', sid); } catch(e){ ok = false; }
  if (!ok) return false;
  clearCookie(res, 'ig_session', '/');
  return true;
}
// --- YouTube session ---
async function createYouTubeSession(){
  const id = crypto.randomBytes(32).toString('hex');
  const expiresAt = Date.now() + SESSION_TTL_MS;
  const ok = await dbSaveSession('youtube', id, expiresAt);
  if (!ok) throw makeStorageError('Failed to persist YouTube session');
  return id;
}
async function isValidYouTubeSession(req){
  const c = parseCookies(req);
  const sid = c['yt_session'];
  if (!sid) return false;
  const row = await dbLoadSession('youtube', sid);
  return isSessionRowValid(row);
}
async function requireYouTube(req,res,next){
  try { if(!(await isValidYouTubeSession(req))) return res.status(401).json({error:'Unauthorized - login via /api/youtube/login first',code:'unauthorized_youtube'}); return next(); } catch(e){ return res.status(503).json({error:'storage_degraded: Session check failed - DB unavailable', code:'storage_degraded'}); }
}
async function destroyYouTubeSession(req,res){
  const c = parseCookies(req);
  const sid = c['yt_session'];
  if (!sid){ clearCookie(res,'yt_session','/'); return true; }
  let ok = false;
  try { ok = await dbDeleteSession('youtube', sid); } catch(e){ ok = false; }
  if (!ok) return false;
  clearCookie(res,'yt_session','/');
  return true;
}
function createYouTubeOAuthState(res){ const st=crypto.randomBytes(32).toString('hex'); setCookie(res,'youtube_oauth_state',st,{path:'/api/youtube/callback',maxAge:600}); return st; }
function validateYouTubeOAuthState(req){ const c=parseCookies(req); const a=c['youtube_oauth_state']; const q=req.query.state; if(!a||!q) return false; try{ const x=Buffer.from(a,'utf8'); const y=Buffer.from(String(q),'utf8'); if(x.length!==y.length) return false; return crypto.timingSafeEqual(x,y); }catch{ return false; } }

// ===== RATE LIMITING for Instagram Login (V23) - Prevent guessing DASHBOARD_ADMIN_KEY =====
// Per-IP: max 5 failed attempts per 15 min window, then blocked for 15 min.
// No key is logged, no key is returned. Error messages are generic (do not reveal if key was close).
// Block applies even to correct key while blocked (prevents brute-force timing).
const LOGIN_ATTEMPTS = new Map();
const LOGIN_MAX_ATTEMPTS = 5;
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const LOGIN_BLOCK_MS = 15 * 60 * 1000;
function getClientIp(req){
  const fwd = req.headers['x-forwarded-for'];
  if (fwd) return String(fwd).split(',')[0].trim();
  return req.ip || (req.socket && req.socket.remoteAddress) || 'unknown';
}
function isLoginBlocked(ip){
  const rec = LOGIN_ATTEMPTS.get(ip);
  if (!rec) return false;
  if (rec.blockedUntil && Date.now() < rec.blockedUntil) return true;
  if (rec.blockedUntil && Date.now() >= rec.blockedUntil) { LOGIN_ATTEMPTS.delete(ip); return false; }
  if (Date.now() - rec.firstAttemptAt > LOGIN_WINDOW_MS) { LOGIN_ATTEMPTS.delete(ip); return false; }
  return false;
}
function recordLoginFailure(ip){
  const now = Date.now();
  let rec = LOGIN_ATTEMPTS.get(ip);
  if (!rec || now - rec.firstAttemptAt > LOGIN_WINDOW_MS) rec = { count: 0, firstAttemptAt: now, blockedUntil: null };
  rec.count += 1;
  if (rec.count >= LOGIN_MAX_ATTEMPTS) rec.blockedUntil = now + LOGIN_BLOCK_MS;
  LOGIN_ATTEMPTS.set(ip, rec);
  return rec;
}
function clearLoginAttempts(ip){ LOGIN_ATTEMPTS.delete(ip); }

// ===== CSRF for Session POSTs (V21.3) =====
// Attacker site cannot set X-Requested-With without a preflight, and preflight fails CORS if Origin not allowed.
// So POSTs require: (1) Origin (if present) in ALLOWED_ORIGINS, (2) X-Requested-With: XMLHttpRequest header.
// Cookies are SameSite=None; Secure for Vercel->Railway, so Origin check is the CSRF boundary (not CORS alone).
function requireCSRF(req, res, next){
  const origin = req.headers.origin;
  if (origin && !ALLOWED_ORIGINS.includes(origin)) return res.status(403).json({ error: 'CSRF: Origin not allowed', code: 'csrf_origin' });
  const referer = req.headers.referer;
  if (!origin && referer) {
    try { const refOrigin = new URL(referer).origin; if (!ALLOWED_ORIGINS.includes(refOrigin)) return res.status(403).json({ error: 'CSRF: Referer not allowed', code: 'csrf_referer' }); } catch {}
  }
  if (req.headers['x-requested-with'] !== 'XMLHttpRequest') return res.status(403).json({ error: 'CSRF: Missing X-Requested-With header - use fetch with credentials:include + X-Requested-With', code: 'csrf_header' });
  return next();
}


// ===== CSRF STATE (V21.2) =====
function createOAuthState(res){
  const state = crypto.randomBytes(32).toString('hex');
  setCookie(res, 'tiktok_oauth_state', state, { path: '/api/tiktok/callback', maxAge: 600 });
  return state;
}
function validateOAuthState(req){
  const cookies = parseCookies(req);
  const cookieState = cookies['tiktok_oauth_state'];
  const queryState = req.query.state;
  // Single-use: clear cookie immediately (even on failure, to prevent replay)
  // Note: clear is done by caller via res, but we return result first
  if (!cookieState || !queryState) return false;
  try {
    const a = Buffer.from(cookieState, 'utf8'); const c = Buffer.from(String(queryState), 'utf8');
    if (a.length !== c.length) return false;
    return crypto.timingSafeEqual(a, c);
  } catch { return false; }
}

// ===== PLATFORMS REGISTRY - Single source of truth (V21.1 Fix: no duplicate lists) =====
const PLATFORMS = {
  instagram: { id: 'instagram', name: 'Instagram', scopes: ['instagram_basic', 'instagram_manage_insights'] },
  tiktok: { id: 'tiktok', name: 'TikTok', scopes: ['user.info.profile','user.info.stats','video.list'] },
  youtube: { id: 'youtube', name: 'YouTube', scopes: ['https://www.googleapis.com/auth/youtube.readonly', 'https://www.googleapis.com/auth/yt-analytics.readonly'] },
  facebook: { id: 'facebook', name: 'Facebook', scopes: [], status: 'coming_soon' },
  linkedin: { id: 'linkedin', name: 'LinkedIn', scopes: [], status: 'coming_soon' },
  x: { id: 'x', name: 'X', scopes: [], status: 'coming_soon' },
  snapchat: { id: 'snapchat', name: 'Snapchat', scopes: [], status: 'coming_soon' },
  pinterest: { id: 'pinterest', name: 'Pinterest', scopes: [], status: 'coming_soon' },
};
function getPlatformsStatus(){
  return Object.values(PLATFORMS).map(p => {
    if (p.id === 'instagram') return { id: p.id, name: p.name, status: (process.env.INSTAGRAM_ACCESS_TOKEN ? 'connected' : 'not_connected'), scopes: p.scopes };
    if (p.id === 'tiktok') return { id: p.id, name: p.name, status: (TIKTOK_STORE.access_token ? 'connected' : 'not_connected'), scopes: p.scopes };
    if (p.id === 'youtube') return { id: p.id, name: p.name, status: (YOUTUBE_STORE.access_token ? 'connected' : 'not_connected'), scopes: p.scopes };
    return { id: p.id, name: p.name, status: p.status || 'coming_soon', scopes: p.scopes };
  });
}

// ===== ENCRYPTION - AES-256-GCM, key from TOKEN_ENCRYPTION_KEY (never logged) =====
function getEncryptionKey(){
  const k = process.env.TOKEN_ENCRYPTION_KEY;
  if (!k) return null;
  try {
    if (/^[0-9a-fA-F]{64}$/.test(k)) return Buffer.from(k, 'hex');
    const b = Buffer.from(k, 'base64');
    if (b.length === 32) return b;
    return null;
  } catch { return null; }
}
function encryptToken(plain){
  const key = getEncryptionKey();
  if (!key) throw new Error('TOKEN_ENCRYPTION_KEY missing or invalid - set 64 hex chars (32 bytes) in Railway');
  if (!plain) return null;
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const enc = Buffer.concat([cipher.update(plain, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return iv.toString('hex') + ':' + tag.toString('hex') + ':' + enc.toString('hex');
}
function decryptToken(stored){
  const key = getEncryptionKey();
  if (!key) throw new Error('TOKEN_ENCRYPTION_KEY missing or invalid');
  if (!stored) return null;
  const parts = stored.split(':');
  if (parts.length !== 3) throw new Error('Invalid encrypted token format');
  const iv = Buffer.from(parts[0], 'hex'); const tag = Buffer.from(parts[1], 'hex'); const enc = Buffer.from(parts[2], 'hex');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(enc), decipher.final()]).toString('utf8');
}

// ===== PERSISTENT TOKEN STORAGE - Railway PostgreSQL + Memory fallback (V21.1 Fix) =====
let pgPool = null;
try {
  if (process.env.DATABASE_URL) {
    const { Pool } = require('pg');
    pgPool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: { rejectUnauthorized: false } });
    pgPool.on('error', (err) => { console.log('[DB] pool error (no secrets):', err.message); });
  }
} catch (e) { console.log('[DB] pg not available, using memory fallback:', e.message); pgPool = null; }
async function dbInit(){
  if (!pgPool) return false;
  try {
    await pgPool.query(`CREATE TABLE IF NOT EXISTS tiktok_tokens (id INT PRIMARY KEY CHECK (id = 1), access_token TEXT, refresh_token TEXT, expires_at BIGINT, open_id TEXT, scope TEXT, updated_at TIMESTAMPTZ DEFAULT NOW())`);
    await pgPool.query(`CREATE TABLE IF NOT EXISTS youtube_tokens (id INT PRIMARY KEY CHECK (id = 1), access_token TEXT, refresh_token TEXT, expires_at BIGINT, channel_id TEXT, scope TEXT, updated_at TIMESTAMPTZ DEFAULT NOW())`);
    
    await pgPool.query(`CREATE TABLE IF NOT EXISTS app_sessions (session_id_hash TEXT PRIMARY KEY, platform TEXT NOT NULL, expires_at BIGINT NOT NULL, revoked_at TIMESTAMPTZ NULL, created_at TIMESTAMPTZ DEFAULT NOW())`);
    await pgPool.query(`CREATE INDEX IF NOT EXISTS idx_app_sessions_platform ON app_sessions(platform)`);
    return true;
  } catch (e) { console.log('[DB] init failed (no secrets):', e.message); return false; }
}
// Storage design: single-user now (user_id='default', row id=1). Future multi-user upgrade:
// ALTER TABLE tiktok_tokens ADD COLUMN user_id TEXT; CREATE UNIQUE INDEX ON tiktok_tokens(user_id);
// Then change queries to WHERE user_id=$1 with per-user session userId. Current calls pass userId='default' so no break.
async function dbSaveToken(store, userId = 'default'){
  if (!pgPool) return false;
  const encAccess = store.access_token ? encryptToken(store.access_token) : null;
  const encRefresh = store.refresh_token ? encryptToken(store.refresh_token) : null;
  await pgPool.query(`INSERT INTO tiktok_tokens (id, access_token, refresh_token, expires_at, open_id, scope, updated_at) VALUES (1, $1, $2, $3, $4, $5, NOW()) ON CONFLICT (id) DO UPDATE SET access_token = EXCLUDED.access_token, refresh_token = EXCLUDED.refresh_token, expires_at = EXCLUDED.expires_at, open_id = EXCLUDED.open_id, scope = EXCLUDED.scope, updated_at = NOW()`, [encAccess, encRefresh, store.expires_at, store.open_id, store.scope]);
  return true;
}
async function failFastProduction(reason){
  console.log('[FATAL] ' + reason);
  console.log('[FATAL] Server will NOT start in Production without Postgres + valid TOKEN_ENCRYPTION_KEY. Set DATABASE_URL + TOKEN_ENCRYPTION_KEY in Railway, or ALLOW_MEMORY_FALLBACK=true for local dev only.');
  process.exit(1);
}
async function validateBootConfig(){
  const allowMemory = process.env.ALLOW_MEMORY_FALLBACK === 'true';
  const hasDb = !!process.env.DATABASE_URL;
  const hasKey = !!getEncryptionKey();
  if (!hasDb && !allowMemory) {
    await failFastProduction('DATABASE_URL missing - Postgres is MANDATORY in Production for TikTok token storage.');
  }
  if (hasDb && !hasKey && !allowMemory) {
    await failFastProduction('TOKEN_ENCRYPTION_KEY missing or invalid - set 64 hex chars (32 bytes) in Railway. Server will NOT start without it when DATABASE_URL is set.');
  }
  if (hasDb) {
    const ok = await dbInit();
    if (!ok && !allowMemory) await failFastProduction('Postgres connection failed - cannot start in Production without DB.');
    if (!ok && allowMemory) console.log('[DB] init failed, ALLOW_MEMORY_FALLBACK=true - starting in local-dev memory mode (NOT production-safe).');
  } else if (allowMemory) {
    console.log('[DB] ALLOW_MEMORY_FALLBACK=true - starting in local-dev memory mode (NOT production-safe, tokens will NOT survive restart).');
  }
}
async function dbLoadToken(userId = 'default'){
  if (!pgPool) return null;
  const r = await pgPool.query(`SELECT access_token, refresh_token, expires_at, open_id, scope FROM tiktok_tokens WHERE id = 1`);
  if (!r.rows.length) return null;
  const row = r.rows[0];
  return { access_token: row.access_token ? decryptToken(row.access_token) : null, refresh_token: row.refresh_token ? decryptToken(row.refresh_token) : null, expires_at: row.expires_at ? Number(row.expires_at) : null, open_id: row.open_id, scope: row.scope };
}
async function dbClearToken(userId = 'default'){
  if (!pgPool) return false;
  await pgPool.query(`DELETE FROM tiktok_tokens WHERE id = 1`);
  return true;
}
async function dbSaveYouTubeToken(store){ if(!pgPool) return false; const a=store.access_token?encryptToken(store.access_token):null; const b=store.refresh_token?encryptToken(store.refresh_token):null; await pgPool.query(`INSERT INTO youtube_tokens (id, access_token, refresh_token, expires_at, channel_id, scope, updated_at) VALUES (1, $1, $2, $3, $4, $5, NOW()) ON CONFLICT (id) DO UPDATE SET access_token=EXCLUDED.access_token, refresh_token=EXCLUDED.refresh_token, expires_at=EXCLUDED.expires_at, channel_id=EXCLUDED.channel_id, scope=EXCLUDED.scope, updated_at=NOW()`,[a,b,store.expires_at,store.channel_id,store.scope]); return true; }
async function dbLoadYouTubeToken(){ if(!pgPool) return null; const r=await pgPool.query(`SELECT access_token, refresh_token, expires_at, channel_id, scope FROM youtube_tokens WHERE id = 1`); if(!r.rows.length) return null; const row=r.rows[0]; return { access_token: row.access_token?decryptToken(row.access_token):null, refresh_token: row.refresh_token?decryptToken(row.refresh_token):null, expires_at: row.expires_at?Number(row.expires_at):null, channel_id: row.channel_id, scope: row.scope }; }
async function dbClearYouTubeToken(){ if(!pgPool) return false; await pgPool.query(`DELETE FROM youtube_tokens WHERE id = 1`); return true; }
const YOUTUBE_STORE={access_token:null,refresh_token:null,expires_at:null,channel_id:null,scope:null};
async function persistYouTubeToken(){ if(!pgPool) return false; if(!dbReady) dbReady=await dbInit(); try{ await dbSaveYouTubeToken(YOUTUBE_STORE); return true; }catch(e){ console.log('[DB] YouTube persist failed:',e.message); return false; } }
async function loadYouTubeTokenOnBoot(){ if(!pgPool) return; try{ const l=await dbLoadYouTubeToken(); if(l&&l.access_token){ Object.assign(YOUTUBE_STORE,l); console.log('[DB] YouTube token restored.'); } else console.log('[DB] No persisted YouTube token.'); }catch(e){ console.log('[DB] YouTube load failed:',e.message); } }
// Token store in memory mirrors DB (fast read). DB is source of truth on restart.
const TIKTOK_STORE = { access_token: null, refresh_token: null, expires_at: null, open_id: null, scope: null };
let dbReady = false;
async function persistToken(){
  // Never delete old before confirming new saved: DB save first, then memory update is done by caller only on success.
  if (!pgPool) { console.log('[DB] No DATABASE_URL - using memory only (token will NOT survive restart). Set DATABASE_URL + TOKEN_ENCRYPTION_KEY in Railway.'); return false; }
  if (!dbReady) dbReady = await dbInit();
  try { await dbSaveToken(TIKTOK_STORE); return true; } catch (e) { console.log('[DB] persist failed (no secrets):', e.message); return false; }
}
async function loadTokenOnBoot(){
  if (!pgPool) { console.log('[DB] No DATABASE_URL - memory only.'); return; }
  dbReady = await dbInit();
  try {
    const loaded = await dbLoadToken();
    if (loaded && loaded.access_token) { Object.assign(TIKTOK_STORE, loaded); console.log('[DB] TikTok token restored from Postgres (no secrets logged).'); }
    else console.log('[DB] No persisted TikTok token found.');
  } catch (e) { console.log('[DB] load failed (no secrets):', e.message); }
}

// ===== INSTAGRAM (preserved exactly) =====
const IG_ID = process.env.INSTAGRAM_ID || '17841405344844788';
const TOKEN = process.env.INSTAGRAM_ACCESS_TOKEN;
const FB_API = 'https://graph.facebook.com/v21.0';
async function fbFetch(path) {
  if (!TOKEN) throw new Error('Missing INSTAGRAM_ACCESS_TOKEN env var');
  const url = `${FB_API}${path}${path.includes('?') ? '&' : '?'}access_token=${TOKEN}`;
  const r = await fetch(url);
  const data = await r.json();
  if (data.error) throw new Error(data.error.message);
  return data;
}
app.get('/api/health', (req, res) => res.json({ ok: true, version: 'V31', status: 'online', db: pgPool ? 'Postgres' : 'Memory (dev only)', db_configured: !!pgPool, encryption_configured: !!getEncryptionKey(), intelligence: 'V31 - overview/content/audience/retention/trends/competitor/strategy/planner/growth + youtube-analytics + instagram-insights + instagram-content-plan + instagram-content-plan-save + competitors (real data only, unavailable when API does not provide it)', tiktok_connected: !!TIKTOK_STORE.access_token, youtube_connected: !!YOUTUBE_STORE.access_token, instagram_configured: !!TOKEN, timestamp: new Date().toISOString() }));
app.get('/api/me', requireInstagram, async (req, res) => {
  try { const data = await fbFetch(`/me/accounts?fields=id,name,instagram_business_account{id,username}`); res.json(data); }
  catch (e) { res.status(500).json({ error: e.message }); }
});
app.get('/api/profile', requireInstagram, async (req, res) => {
  try { const data = await fbFetch(`/${IG_ID}?fields=id,username,name,biography,media_count,followers_count,follows_count,profile_picture_url,website`); res.json({ ...data, source: 'Live API' }); }
  catch (e) { res.status(500).json({ error: e.message, source: 'Live API' }); }
});
app.get('/api/media', requireInstagram, async (req, res) => {
  try { const limit = req.query.limit || 25; const data = await fbFetch(`/${IG_ID}/media?fields=id,caption,media_type,media_url,permalink,timestamp,like_count,comments_count&limit=${limit}`); res.json({ ...data, source: 'Live API' }); }
  catch (e) { res.status(500).json({ error: e.message }); }
});
app.get('/api/insights', requireInstagram, async (req, res) => {
  try { const metrics = 'reach,views,accounts_engaged,total_interactions,profile_views'; const data = await fbFetch(`/${IG_ID}/insights?metric=${metrics}&period=day&metric_type=total_value`); res.json({ ...data, source: 'Live API' }); }
  catch (e) { res.status(500).json({ error: e.message, note: 'Insights may be Unavailable if permission missing' }); }
});

// ===== TIKTOK CONNECTOR (Modular - TikTokConnector) - V21.1: persistent + rate-limit =====
const TIKTOK_KEY = process.env.TIKTOK_CLIENT_KEY;
const TIKTOK_SECRET = process.env.TIKTOK_CLIENT_SECRET;
const TIKTOK_REDIRECT = process.env.TIKTOK_REDIRECT_URI || 'https://yusef-backend-production.up.railway.app/api/tiktok/callback';
function isTikTokExpired(){ if(!TIKTOK_STORE.expires_at) return false; return Date.now() > TIKTOK_STORE.expires_at - 60000; }
let refreshPromise = null;
async function tiktokRefresh(){
  // Single-flight: concurrent callers wait for the SAME refresh, never use old refresh token twice
  if (refreshPromise) return refreshPromise;
  refreshPromise = (async () => {
    if(!TIKTOK_STORE.refresh_token) throw new Error('No refresh token - re-login required');
    const oldRefresh = TIKTOK_STORE.refresh_token;
    const r = await fetch('https://open.tiktokapis.com/v2/oauth/token/', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ client_key: TIKTOK_KEY, client_secret: TIKTOK_SECRET, grant_type: 'refresh_token', refresh_token: oldRefresh }) });
    const data = await r.json();
    if(data.error) throw new Error(data.error_description || data.error);
    const next = { access_token: data.access_token, refresh_token: data.refresh_token || oldRefresh, expires_at: data.expires_in ? Date.now() + data.expires_in*1000 : TIKTOK_STORE.expires_at, open_id: TIKTOK_STORE.open_id, scope: TIKTOK_STORE.scope };
    const prev = { ...TIKTOK_STORE };
    Object.assign(TIKTOK_STORE, next);
    const ok = await persistToken();
    if (!ok) {
      // Persist failed -> restore old, do NOT consider new token valid, return 503-style error
      Object.assign(TIKTOK_STORE, prev);
      throw new Error('Refresh succeeded but persist failed (storage_degraded) - old token kept, retry later');
    }
    return TIKTOK_STORE;
  })();
  try { return await refreshPromise; } finally { refreshPromise = null; }
}
async function getValidTikTokToken(){
  if(!TIKTOK_STORE.access_token) throw new Error('Not connected - open /api/tiktok/login first');
  if(isTikTokExpired()){ try{ await tiktokRefresh(); }catch(e){ throw new Error('Session expired - re-login required: ' + e.message); } }
  return TIKTOK_STORE.access_token;
}
function sleep(ms){ return new Promise(res=>setTimeout(res, ms)); }
// Rate Limit: 429 + Exponential Backoff + Retry-After, max 3 attempts, clear message
async function tiktokApi(path, opts={}){
  let lastErr = null;
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      const token = await getValidTikTokToken();
      const r = await fetch(path, { ...opts, headers: { ...(opts.headers||{}), Authorization: `Bearer ${token}` } });
      if (r.status === 429) {
        const retryAfter = r.headers.get('retry-after');
        const waitMs = retryAfter ? Math.min(Number(retryAfter)*1000, 10000) : Math.min(1000 * Math.pow(2, attempt), 4000);
        console.log(`[TikTok] 429 rate limit, attempt ${attempt+1}/3, waiting ${waitMs}ms`);
        if (attempt === 2) throw new Error('TikTok rate limit - please retry in a few seconds (429, 3 attempts)');
        await sleep(waitMs);
        continue;
      }
      const data = await r.json();
      if(data.error && data.error.code && data.error.code !== 'ok') {
        if (data.error.code === 'rate_limit' || String(data.error.message||'').toLowerCase().includes('rate limit')) {
          if (attempt === 2) throw new Error('TikTok rate limit - please retry in a few seconds');
          await sleep(Math.min(1000 * Math.pow(2, attempt), 4000));
          continue;
        }
        throw new Error(data.error.message || data.error.code);
      }
      return data;
    } catch (e) {
      lastErr = e;
      if (e.message && e.message.includes('rate limit')) { if (attempt === 2) throw e; await sleep(1000 * Math.pow(2, attempt)); continue; }
      throw e;
    }
  }
  throw lastErr || new Error('TikTok API failed after retries');
}
function computeTikTokAnalytics(profile, videos){
  const list = videos || [];
  const totalViews = list.reduce((s,v)=>s+(v.view_count||0),0);
  const totalLikes = list.reduce((s,v)=>s+(v.like_count||0),0);
  const totalComments = list.reduce((s,v)=>s+(v.comment_count||0),0);
  const totalShares = list.reduce((s,v)=>s+(v.share_count||0),0);
  const avgViews = list.length ? Math.round(totalViews/list.length) : 0;
  const engagementRate = totalViews ? Number((((totalLikes+totalComments+totalShares)/totalViews)*100).toFixed(2)) : null;
  const sorted = [...list].sort((a,b)=>(b.view_count||0)-(a.view_count||0));
  const now = Date.now();
  const inDays = (d)=> list.filter(v=> v.create_time && (now - v.create_time*1000) < d*86400000);
  const sumViews = (arr)=> arr.reduce((s,v)=>s+(v.view_count||0),0);
  let bestHour = null;
  if(list.length >= 3){
    const byHour = {};
    list.forEach(v=>{ const h = new Date(v.create_time*1000).getHours(); byHour[h]=(byHour[h]||0)+(v.view_count||0); });
    let bestH=0, bestV=-1; for(const h in byHour){ if(byHour[h]>bestV){bestV=byHour[h]; bestH=Number(h);} } bestHour = bestH;
  }
  return {
    source: 'Live TikTok API', computed_from: list.length + ' videos',
    account: { display_name: profile?.display_name || null, follower_count: profile?.follower_count ?? null, following_count: profile?.following_count ?? null, likes_count: profile?.likes_count ?? null, video_count: profile?.video_count ?? null, bio_description: profile?.bio_description || null, avatar_url: profile?.avatar_url || null, is_verified: profile?.is_verified ?? null },
    content: { total_videos: list.length, total_views: totalViews, total_likes: totalLikes, total_comments: totalComments, total_shares: totalShares, avg_views: avgViews, engagement_rate_pct: engagementRate, best_video: sorted[0]||null, worst_video: sorted[sorted.length-1]||null, videos: sorted },
    performance: { last_7d_views: sumViews(inDays(7)), last_30d_views: sumViews(inDays(30)), last_90d_views: sumViews(inDays(90)), last_7d_count: inDays(7).length, last_30d_count: inDays(30).length, last_90d_count: inDays(90).length, best_posting_hour: bestHour, best_posting_hour_status: bestHour===null ? 'Unavailable - need at least 3 videos' : 'Real - computed from video create_time' },
    audience: { status: 'Unavailable', reason: 'TikTok Login Kit (user.info.profile / user.info.stats / video.list) does not provide demographics or follower growth history. Requires TikTok Research API + approval.', demographics: null, follower_growth: null },
    transparency: { real: ['follower_count','following_count','likes_count','video_count','video views/likes/comments/shares','create_time'], unavailable: ['audience demographics','follower growth history','trend data','competitor data'], permission_required: ['Research API for trends/competitors/audience'] }
  };
}

app.get('/api/platforms', (req, res) => res.json({ platforms: getPlatformsStatus(), source: 'Backend V21.1 - PLATFORMS registry (single source)' }));

// ===== INSTAGRAM LOGIN (V21.3) - Separate auth, NOT TikTok session =====
// Body: { key: DASHBOARD_ADMIN_KEY } OR header x-admin-key. Key checked with timingSafeEqual, never logged, never returned.
// Frontend sends key ONCE via this endpoint, backend sets HttpOnly ig_session cookie. Frontend never stores key in localStorage.
app.post('/api/instagram/login', requireCSRF, async (req, res) => {
  const ip = getClientIp(req);
  if (isLoginBlocked(ip)) return res.status(429).json({ error: 'Too many login attempts - try again later', code: 'rate_limited' });
  const expected = process.env.DASHBOARD_ADMIN_KEY || '';
  if (!expected) return res.status(503).json({ error: 'DASHBOARD_ADMIN_KEY not configured in Railway - set it first, then retry login', code: 'admin_key_not_configured' });
  const provided = (req.body && req.body.key) || req.headers['x-admin-key'] || '';
  let ok = false;
  try {
    const a = Buffer.from(String(provided), 'utf8'); const e = Buffer.from(expected, 'utf8');
    ok = a.length === e.length && crypto.timingSafeEqual(a, e);
  } catch { ok = false; }
  if (!ok) { recordLoginFailure(ip); return res.status(401).json({ error: 'Invalid dashboard key', code: 'invalid_key' }); }
  clearLoginAttempts(ip);
  let sid; try { sid = await createInstagramSession(); } catch(e) { return res.status(503).json({ error: 'storage_degraded: Failed to persist Instagram session - DB unavailable', code: 'storage_degraded' }); }
  setCookie(res, 'ig_session', sid, { path: '/', maxAge: SESSION_TTL_SEC });
  res.json({ ok: true, instagram_connected: !!TOKEN, message: 'Instagram dashboard session created (HttpOnly cookie).' });
});
app.post('/api/instagram/logout', requireCSRF, async (req, res) => {
  const _igRevoked = await destroyInstagramSession(req, res); if (!_igRevoked) return res.status(503).json({ error: 'storage_degraded: Session revocation failed in Postgres - Logout NOT completed, session still active, please retry', code: 'storage_degraded' });
  res.json({ ok: true, message: 'Instagram session cleared.' });
});
app.get('/api/tiktok/status', requireSession, (req, res) => res.json({ ok: true, connected: !!TIKTOK_STORE.access_token, has_key: !!TIKTOK_KEY, has_secret: !!TIKTOK_SECRET, has_refresh_token: !!TIKTOK_STORE.refresh_token, expires_at: TIKTOK_STORE.expires_at, open_id: TIKTOK_STORE.open_id, redirect_uri: TIKTOK_REDIRECT, scopes: ['user.info.profile','user.info.stats','video.list'], storage: pgPool ? 'Postgres (persistent, encrypted)' : 'Memory (fallback - will NOT survive restart)' }));
app.get('/api/tiktok/login', (req, res) => {
  if (!TIKTOK_KEY) return res.status(500).json({ error: 'Missing TIKTOK_CLIENT_KEY env var' });
  const scope = 'user.info.profile,user.info.stats,video.list';
  const state = createOAuthState(res);
  const url = `https://www.tiktok.com/v2/auth/authorize?client_key=${TIKTOK_KEY}&scope=${scope}&response_type=code&redirect_uri=${encodeURIComponent(TIKTOK_REDIRECT)}&state=${state}`;
  res.redirect(url);
});
app.get('/api/tiktok/callback', async (req, res) => {
  const { code, error } = req.query;
  // CSRF: state must match cookie, single-use (clear cookie now to prevent replay)
  const stateOk = validateOAuthState(req);
  clearCookie(res, 'tiktok_oauth_state', '/api/tiktok/callback');
  if (!stateOk) return res.status(403).send('Invalid or missing OAuth state (CSRF protection) - please start login again via /api/tiktok/login');
  if (error) return res.status(400).send(`TikTok auth error: ${error}`);
  if (!code) return res.status(400).send('Missing code');
  try {
    const r = await fetch('https://open.tiktokapis.com/v2/oauth/token/', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ client_key: TIKTOK_KEY, client_secret: TIKTOK_SECRET, grant_type: 'authorization_code', code, redirect_uri: TIKTOK_REDIRECT }) });
    const data = await r.json();
    if (data.error) throw new Error(data.error_description || data.error);
    const prev = { ...TIKTOK_STORE };
    Object.assign(TIKTOK_STORE, { access_token: data.access_token, refresh_token: data.refresh_token || null, open_id: data.open_id || null, scope: data.scope || null, expires_at: data.expires_in ? Date.now() + data.expires_in*1000 : null });
    const ok = await persistToken();
    if (!ok) {
      // Persist failed -> do NOT show Connected, clear memory, return 503 storage_degraded
      Object.assign(TIKTOK_STORE, prev);
      return res.status(503).send('storage_degraded: Token received but NOT persisted in Postgres. Check DATABASE_URL + TOKEN_ENCRYPTION_KEY, then retry login. Not connected.');
    }
    // Success: create session (HttpOnly, Secure, SameSite=None) - browser will send it on subsequent API calls with credentials:include
    let sid; try { sid = await createSession(); } catch(e) { return res.status(503).send('storage_degraded: Token saved but session NOT persisted in Postgres. Check DATABASE_URL, then retry login.'); }
    setCookie(res, 'yusef_session', sid, { path: '/', maxAge: SESSION_TTL_SEC });
    res.send(`<h1>TikTok connected</h1><p>Token + Refresh Token saved in Postgres (encrypted, persistent). Session created. You can close this and open your dashboard.</p><p><a href="https://yusef-delta.vercel.app">Open Dashboard</a></p>`);
  } catch (e) { res.status(500).send(`Token exchange failed: ${e.message}`); }
});
app.get('/api/tiktok/refresh', requireSession, async (req, res) => {
  try { const s = await tiktokRefresh(); res.json({ ok: true, has_token: !!s.access_token, expires_at: s.expires_at, storage: pgPool ? 'Postgres' : 'Memory' }); }
  catch(e){ res.status(500).json({ error: e.message }); }
});
app.post('/api/tiktok/disconnect', requireSession, requireCSRF, async (req, res) => {
  // Step 1: Revoke at TikTok (official) - attempt, but report failure clearly (do not hide it)
  let revokeOk = null, revokeError = null;
  const tokenToRevoke = TIKTOK_STORE.access_token;
  if (tokenToRevoke) {
    try {
      const rr = await fetch('https://open.tiktokapis.com/v2/oauth/revoke/', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ client_key: TIKTOK_KEY, client_secret: TIKTOK_SECRET, token: tokenToRevoke }) });
      const rj = await rr.json().catch(()=>({}));
      if (rj.error && rj.error.code && rj.error.code !== 'ok') { revokeOk = false; revokeError = rj.error.message || rj.error.code; }
      else revokeOk = true;
    } catch(e){ revokeOk = false; revokeError = e.message; }
  } else { revokeOk = null; }
  // Step 2: Delete from Postgres - if fails, DO NOT clear memory, DO NOT clear session, DO NOT claim disconnected
  try {
    if (pgPool) { await dbClearToken(); }
    else { return res.status(503).json({ error: 'storage_degraded: Postgres not available, cannot safely disconnect - tokens still stored locally', code: 'storage_degraded', connected: true }); }
  } catch(e){
    console.log('[DB] clear failed (no secrets):', e.message);
    return res.status(503).json({ error: 'storage_degraded: Failed to delete tokens from Postgres - still connected. Retry later.', code: 'storage_degraded', connected: true, revoke_ok: revokeOk, revoke_error: revokeError });
  }
  // Step 3: Only after DB delete succeeded, clear memory (ALL fields incl. scope) + session
  TIKTOK_STORE.access_token = null; TIKTOK_STORE.refresh_token = null; TIKTOK_STORE.expires_at = null; TIKTOK_STORE.open_id = null; TIKTOK_STORE.scope = null;
  const _sessRevoked = await destroySession(req, res); if (!_sessRevoked) return res.status(503).json({ error: 'storage_degraded: Session revocation failed in Postgres - Disconnect NOT completed, session still active, please retry Disconnect', code: 'storage_degraded', connected: true });
  res.json({ ok: true, connected: false, message: 'TikTok disconnected. Re-login via /api/tiktok/login to reconnect.', revoke_ok: revokeOk, revoke_error: revokeError });
});
app.get('/api/tiktok/profile', requireSession, async (req, res) => {
  try {
    const data = await tiktokApi('https://open.tiktokapis.com/v2/user/info/?fields=open_id,union_id,avatar_url,display_name,bio_description,profile_deep_link,is_verified,follower_count,following_count,likes_count,video_count', {});
    res.json({ ...data.data.user, source: 'Live TikTok API', transparency: 'Real' });
  } catch (e) { res.status(500).json({ error: e.message, source: 'Live TikTok API', transparency: e.message.includes('Not connected') ? 'Not connected' : 'Error' }); }
});
app.post('/api/tiktok/videos', requireSession, requireCSRF, async (req, res) => {
  try {
    const data = await tiktokApi('https://open.tiktokapis.com/v2/video/list/?fields=id,title,cover_image_url,share_url,view_count,like_count,comment_count,share_count,create_time', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ max_count: 20 }) });
    res.json({ ...data.data, source: 'Live TikTok API', transparency: 'Real' });
  } catch (e) { res.status(500).json({ error: e.message }); }
});
app.get('/api/tiktok/analytics', requireSession, async (req, res) => {
  try {
    const p = await tiktokApi('https://open.tiktokapis.com/v2/user/info/?fields=open_id,union_id,avatar_url,display_name,bio_description,profile_deep_link,is_verified,follower_count,following_count,likes_count,video_count', {});
    const profile = p.data.user;
    let videos = [];
    try {
      const v = await tiktokApi('https://open.tiktokapis.com/v2/video/list/?fields=id,title,cover_image_url,share_url,view_count,like_count,comment_count,share_count,create_time', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ max_count: 20 }) });
      videos = v.data?.videos || [];
    } catch(e){ }
    res.json(computeTikTokAnalytics(profile, videos));
  } catch (e) { res.status(500).json({ error: e.message }); }
});


// ===== YOUTUBE CONNECTOR (V22.1) =====
const YOUTUBE_CLIENT_ID = process.env.YOUTUBE_CLIENT_ID;
const YOUTUBE_CLIENT_SECRET = process.env.YOUTUBE_CLIENT_SECRET;
const YOUTUBE_REDIRECT = process.env.YOUTUBE_REDIRECT_URI || 'https://yusef-backend-production.up.railway.app/api/youtube/callback';
// V26: read-only scopes only (no write / upload / delete). yt-analytics.readonly is the NEW scope.
const YT_ANALYTICS_SCOPE = 'https://www.googleapis.com/auth/yt-analytics.readonly';
const YOUTUBE_SCOPES = ['https://www.googleapis.com/auth/youtube.readonly', 'openid', 'email', 'profile', YT_ANALYTICS_SCOPE];
function isYouTubeExpired(){ if(!YOUTUBE_STORE.expires_at) return false; return Date.now() > YOUTUBE_STORE.expires_at - 60000; }
let youtubeRefreshPromise = null;
async function youtubeRefresh(){
  if (youtubeRefreshPromise) return youtubeRefreshPromise;
  youtubeRefreshPromise = (async () => {
    if(!YOUTUBE_STORE.refresh_token) throw new Error('No refresh token - re-login required');
    const oldRefresh = YOUTUBE_STORE.refresh_token;
    const r = await fetch('https://oauth2.googleapis.com/token', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ client_id: YOUTUBE_CLIENT_ID, client_secret: YOUTUBE_CLIENT_SECRET, grant_type: 'refresh_token', refresh_token: oldRefresh }) });
    const data = await r.json();
    if(data.error) throw new Error(data.error_description || data.error);
    const next = { access_token: data.access_token, refresh_token: data.refresh_token || oldRefresh, expires_at: data.expires_in ? Date.now() + data.expires_in*1000 : YOUTUBE_STORE.expires_at, channel_id: YOUTUBE_STORE.channel_id, scope: YOUTUBE_STORE.scope };
    const prev = { ...YOUTUBE_STORE };
    Object.assign(YOUTUBE_STORE, next);
    const ok = await persistYouTubeToken();
    if (!ok) { Object.assign(YOUTUBE_STORE, prev); throw new Error('Refresh succeeded but persist failed - old token kept'); }
    return YOUTUBE_STORE;
  })();
  try { return await youtubeRefreshPromise; } finally { youtubeRefreshPromise = null; }
}
async function getValidYouTubeToken(){
  if(!YOUTUBE_STORE.access_token) throw new Error('Not connected - open /api/youtube/login first');
  if(isYouTubeExpired()){ try{ await youtubeRefresh(); }catch(e){ throw new Error('Session expired - re-login required: ' + e.message); } }
  return YOUTUBE_STORE.access_token;
}
async function youtubeApi(path){
  let lastErr = null;
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      const token = await getValidYouTubeToken();
      const r = await fetch('https://www.googleapis.com/youtube/v3/' + path, { headers: { Authorization: 'Bearer ' + token } });
      if (r.status === 429) { if (attempt === 2) throw new Error('YouTube rate limit - please retry in a few seconds'); await sleep(Math.min(1000 * Math.pow(2, attempt), 4000)); continue; }
      const data = await r.json();
      if (data.error) throw new Error(data.error.message || 'YouTube API error');
      return data;
    } catch (e) { lastErr = e; if (e.message && e.message.includes('rate limit')) { if (attempt === 2) throw e; await sleep(1000 * Math.pow(2, attempt)); continue; } throw e; }
  }
  throw lastErr || new Error('YouTube API failed');
}
function computeYouTubeAnalytics(channel, videos){
  const list = videos || [];
  const totalViews = list.reduce((a,v)=>a+(v.viewCount||0),0);
  const totalLikes = list.reduce((a,v)=>a+(v.likeCount||0),0);
  const totalComments = list.reduce((a,v)=>a+(v.commentCount||0),0);
  const avgViews = list.length ? Math.round(totalViews/list.length) : 0;
  const engagementRate = totalViews ? Number((((totalLikes+totalComments)/totalViews)*100).toFixed(2)) : null;
  const sorted = [...list].sort((a,b)=>(b.viewCount||0)-(a.viewCount||0));
  const now = Date.now();
  const inDays = (d)=> list.filter(v=> v.publishedAt && (now - new Date(v.publishedAt).getTime()) < d*86400000);
  const sumViews = (arr)=> arr.reduce((a,v)=>a+(v.viewCount||0),0);
  let bestHour = null;
  if(list.length >= 3){ const byHour={}; list.forEach(v=>{ const h=new Date(v.publishedAt).getHours(); byHour[h]=(byHour[h]||0)+(v.viewCount||0); }); let bh=0,bv=-1; for(const h in byHour){ if(byHour[h]>bv){bv=byHour[h]; bh=Number(h);} } bestHour=bh; }
  const stats = channel?.statistics || {}; const sn = channel?.snippet || {};
  return { source:'Live YouTube API', computed_from: list.length+' videos', account:{ channel_id: channel?.id||null, title: sn.title||null, custom_url: sn.customUrl||null, description: sn.description||null, thumbnail_url: sn.thumbnails?.default?.url||sn.thumbnails?.medium?.url||null, subscriber_count: stats.subscriberCount?Number(stats.subscriberCount):null, video_count: stats.videoCount?Number(stats.videoCount):null, view_count: stats.viewCount?Number(stats.viewCount):null, hidden_subscriber_count: stats.hiddenSubscriberCount??null }, content:{ total_videos:list.length, total_views:totalViews, total_likes:totalLikes, total_comments:totalComments, avg_views:avgViews, engagement_rate_pct:engagementRate, best_video:sorted[0]||null, worst_video:sorted[sorted.length-1]||null, videos:sorted }, performance:{ last_7d_views:sumViews(inDays(7)), last_30d_views:sumViews(inDays(30)), last_90d_views:sumViews(inDays(90)), last_7d_count:inDays(7).length, last_30d_count:inDays(30).length, last_90d_count:inDays(90).length, best_posting_hour:bestHour, best_posting_hour_status: bestHour===null?'Unavailable - need at least 3 videos':'Real - computed from video publishedAt' }, audience:{ status:'Unavailable', reason:'YouTube Data API v3 (youtube.readonly) does not provide demographics or subscriber growth history. Requires YouTube Analytics API + approval.', demographics:null, subscriber_growth:null }, transparency:{ real:['subscriber_count','video_count','view_count','video views/likes/comments','publishedAt'], unavailable:['audience demographics','subscriber growth history','trend data','competitor data'], permission_required:['YouTube Analytics API for demographics/growth'] } };
}
app.get('/api/youtube/status', requireYouTube, (req, res) => res.json({ ok:true, connected: !!YOUTUBE_STORE.access_token, has_client_id: !!YOUTUBE_CLIENT_ID, has_client_secret: !!YOUTUBE_CLIENT_SECRET, has_refresh_token: !!YOUTUBE_STORE.refresh_token, expires_at: YOUTUBE_STORE.expires_at, channel_id: YOUTUBE_STORE.channel_id, redirect_uri: YOUTUBE_REDIRECT, scopes: YOUTUBE_SCOPES, analytics_scope_granted: ytHasAnalyticsScope(), storage: pgPool ? 'Postgres (persistent, encrypted)' : 'Memory (fallback)' }));
app.get('/api/youtube/login', (req, res) => {
  if (!YOUTUBE_CLIENT_ID) return res.status(500).json({ error: 'Missing YOUTUBE_CLIENT_ID env var' });
  const state = createYouTubeOAuthState(res);
  const scope = encodeURIComponent(YOUTUBE_SCOPES.join(' '));
  const url = 'https://accounts.google.com/o/oauth2/v2/auth?client_id=' + encodeURIComponent(YOUTUBE_CLIENT_ID) + '&redirect_uri=' + encodeURIComponent(YOUTUBE_REDIRECT) + '&response_type=code&scope=' + scope + '&access_type=offline&prompt=consent&state=' + state;
  res.redirect(url);
});
app.get('/api/youtube/callback', async (req, res) => {
  const { code, error } = req.query;
  const stateOk = validateYouTubeOAuthState(req);
  clearCookie(res, 'youtube_oauth_state', '/api/youtube/callback');
  if (!stateOk) return res.status(403).send('Invalid or missing OAuth state (CSRF protection) - please start login again via /api/youtube/login');
  if (error) return res.status(400).send('YouTube auth error: ' + error);
  if (!code) return res.status(400).send('Missing code');
  try {
    const r = await fetch('https://oauth2.googleapis.com/token', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ code, client_id: YOUTUBE_CLIENT_ID, client_secret: YOUTUBE_CLIENT_SECRET, redirect_uri: YOUTUBE_REDIRECT, grant_type: 'authorization_code' }) });
    const data = await r.json();
    if (data.error) throw new Error(data.error_description || data.error);
    const prev = { ...YOUTUBE_STORE };
    Object.assign(YOUTUBE_STORE, { access_token: data.access_token, refresh_token: data.refresh_token || null, channel_id: null, scope: data.scope || null, expires_at: data.expires_in ? Date.now() + data.expires_in*1000 : null });
    try { const ch = await fetch('https://www.googleapis.com/youtube/v3/channels?part=id&mine=true', { headers: { Authorization: 'Bearer ' + YOUTUBE_STORE.access_token } }); const cj = await ch.json(); if (cj.items && cj.items[0]) YOUTUBE_STORE.channel_id = cj.items[0].id; } catch {}
    const ok = await persistYouTubeToken();
    if (!ok) { Object.assign(YOUTUBE_STORE, prev); return res.status(503).send('storage_degraded: Token received but NOT persisted in Postgres. Check DATABASE_URL + TOKEN_ENCRYPTION_KEY, then retry login. Not connected.'); }
    let sid; try { sid = await createYouTubeSession(); } catch(e) { return res.status(503).send('storage_degraded: Token saved but session NOT persisted in Postgres. Check DATABASE_URL, then retry login.'); }
    setCookie(res, 'yt_session', sid, { path: '/', maxAge: SESSION_TTL_SEC });
    res.send('<h1>YouTube connected</h1>' + (ytHasAnalyticsScope() === false ? '<p><b>Warning:</b> the YouTube Analytics permission (yt-analytics.readonly) was NOT granted. /api/youtube/analytics will answer NEEDS_RECONNECT. Disconnect, connect again and tick all permissions.</p>' : '') + '<p>Token + Refresh Token saved in Postgres (encrypted, persistent). Session created. You can close this and open your dashboard.</p><p><a href="https://yusef-delta.vercel.app">Open Dashboard</a></p>');
  } catch (e) { res.status(500).send('Token exchange failed: ' + e.message); }
});
app.get('/api/youtube/refresh', requireYouTube, async (req, res) => { try { const s = await youtubeRefresh(); res.json({ ok:true, has_token: !!s.access_token, expires_at: s.expires_at, storage: pgPool ? 'Postgres' : 'Memory' }); } catch(e){ res.status(500).json({ error: e.message }); } });
app.post('/api/youtube/disconnect', requireYouTube, requireCSRF, async (req, res) => {
  let revokeOk = null, revokeError = null;
  const t = YOUTUBE_STORE.access_token;
  if (t) { try { const rr = await fetch('https://oauth2.googleapis.com/revoke', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ token: t }) }); if (rr.status === 200) revokeOk = true; else { const rj = await rr.json().catch(()=>({})); revokeOk = false; revokeError = rj.error_description || rj.error || ('HTTP ' + rr.status); } } catch(e){ revokeOk = false; revokeError = e.message; } }
  try { if (pgPool) { await dbClearYouTubeToken(); } else { return res.status(503).json({ error: 'storage_degraded: Postgres not available', code: 'storage_degraded', connected: true }); } } catch(e){ return res.status(503).json({ error: 'storage_degraded: Failed to delete tokens - still connected.', code: 'storage_degraded', connected: true, revoke_ok: revokeOk, revoke_error: revokeError }); }
  YOUTUBE_STORE.access_token = null; YOUTUBE_STORE.refresh_token = null; YOUTUBE_STORE.expires_at = null; YOUTUBE_STORE.channel_id = null; YOUTUBE_STORE.scope = null;
  const _ytRevoked = await destroyYouTubeSession(req, res); if (!_ytRevoked) return res.status(503).json({ error: 'storage_degraded: Session revocation failed in Postgres - Disconnect NOT completed, session still active, please retry Disconnect', code: 'storage_degraded', connected: true });
  res.json({ ok:true, connected:false, message:'YouTube disconnected. Re-login via /api/youtube/login to reconnect.', revoke_ok: revokeOk, revoke_error: revokeError });
});
app.get('/api/youtube/channel', requireYouTube, async (req, res) => {
  try { const data = await youtubeApi('channels?part=snippet,statistics,contentDetails&mine=true'); const ch = (data.items && data.items[0]) || null; if (!ch) return res.status(404).json({ error: 'No YouTube channel found for this account' }); if (ch.id) YOUTUBE_STORE.channel_id = ch.id; res.json({ ...ch, source: 'Live YouTube API', transparency: 'Real' }); } catch (e) { res.status(500).json({ error: e.message, source: 'Live YouTube API' }); }
});
app.get('/api/youtube/videos', requireYouTube, async (req, res) => {
  try {
    let cid = YOUTUBE_STORE.channel_id;
    if (!cid) { const ch = await youtubeApi('channels?part=id&mine=true'); cid = ch.items?.[0]?.id; if (cid) YOUTUBE_STORE.channel_id = cid; }
    if (!cid) return res.status(404).json({ error: 'No YouTube channel found' });
    const search = await youtubeApi('search?part=snippet&channelId=' + encodeURIComponent(cid) + '&maxResults=20&order=date&type=video');
    const ids = (search.items || []).map(it => it.id?.videoId).filter(Boolean);
    if (!ids.length) return res.json({ items: [], videos: [], source: 'Live YouTube API', transparency: 'Real' });
    const vids = await youtubeApi('videos?part=snippet,statistics,contentDetails&id=' + encodeURIComponent(ids.join(',')));
    const videos = (vids.items || []).map(v => ({ id: v.id, title: v.snippet?.title || null, description: v.snippet?.description || null, publishedAt: v.snippet?.publishedAt || null, thumbnail_url: v.snippet?.thumbnails?.medium?.url || v.snippet?.thumbnails?.default?.url || null, viewCount: v.statistics?.viewCount ? Number(v.statistics.viewCount) : 0, likeCount: v.statistics?.likeCount ? Number(v.statistics.likeCount) : 0, commentCount: v.statistics?.commentCount ? Number(v.statistics.commentCount) : 0, share_url: 'https://www.youtube.com/watch?v=' + v.id }));
    res.json({ items: videos, videos, source: 'Live YouTube API', transparency: 'Real' });
  } catch (e) { res.status(500).json({ error: e.message }); }
});
app.get('/api/youtube/analytics', requireYouTube, async (req, res) => {
  // V26: ?startDate / ?endDate / ?report=1 -> real YouTube Analytics API report. Without params the V23 response is unchanged (dashboard compatibility).
  if (req.query && (req.query.startDate !== undefined || req.query.endDate !== undefined || req.query.report === '1')) return handleYouTubeAnalyticsReport(req, res);
  try {
    const chData = await youtubeApi('channels?part=snippet,statistics,contentDetails&mine=true');
    const channel = (chData.items && chData.items[0]) || null;
    if (!channel) return res.status(404).json({ error: 'No YouTube channel found' });
    if (channel.id) YOUTUBE_STORE.channel_id = channel.id;
    let videos = [];
    try {
      const search = await youtubeApi('search?part=snippet&channelId=' + encodeURIComponent(channel.id) + '&maxResults=20&order=date&type=video');
      const ids = (search.items || []).map(it => it.id?.videoId).filter(Boolean);
      if (ids.length) { const vids = await youtubeApi('videos?part=snippet,statistics,contentDetails&id=' + encodeURIComponent(ids.join(','))); videos = (vids.items || []).map(v => ({ id: v.id, title: v.snippet?.title || null, publishedAt: v.snippet?.publishedAt || null, thumbnail_url: v.snippet?.thumbnails?.medium?.url || null, viewCount: v.statistics?.viewCount ? Number(v.statistics.viewCount) : 0, likeCount: v.statistics?.likeCount ? Number(v.statistics.likeCount) : 0, commentCount: v.statistics?.commentCount ? Number(v.statistics.commentCount) : 0, share_url: 'https://www.youtube.com/watch?v=' + v.id })); }
    } catch(e){}
    res.json(computeYouTubeAnalytics(channel, videos));
  } catch (e) { res.status(500).json({ error: e.message }); }
});


// ===== V26 YOUTUBE ANALYTICS (read-only, REAL data only) =====
// Official API: YouTube Analytics API v2 -> reports.query (scope: yt-analytics.readonly).
// RULES: never invent numbers, never clear the session on error, never flip to "disconnected" on 5xx/network.
//   200 = data (each item REAL or UNAVAILABLE with a reason)
//   401 = NEEDS_RECONNECT (scope missing / token revoked) - the stored token is NOT deleted
//   503 = UNAVAILABLE (upstream/network error) - the dashboard must keep its connected state
const YT_ANALYTICS_BASE = 'https://youtubeanalytics.googleapis.com/v2/reports';
const YT_ANALYTICS_MAX_DAYS = 90;
const YT_ANALYTICS_DEFAULT_DAYS = 28;
const YT_NEEDS_RECONNECT_REASON = 'yt-analytics scope not granted, please Disconnect and Connect YouTube again';
const YT_METRIC_UNAVAILABLE_REASON = 'API does not provide this metric for this channel / date range';
const YT_RETENTION_UNAVAILABLE_REASON = 'YouTube Analytics API does not provide retention for this channel yet';

// Returns true / false when the granted scopes are known, null when unknown (e.g. scope string was not stored).
function ytHasAnalyticsScope(){
  const s = YOUTUBE_STORE.scope;
  if (!s) return null;
  return String(s).split(/[\s,]+/).includes(YT_ANALYTICS_SCOPE);
}

// ----- date handling (UTC, YYYY-MM-DD) -----
function ytIsoDate(d){ return d.toISOString().slice(0, 10); }
function ytParseDate(s){
  if (typeof s !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(s)) return null;
  const d = new Date(s + 'T00:00:00Z');
  if (isNaN(d.getTime()) || ytIsoDate(d) !== s) return null;
  return d;
}
// Default = last 28 days ending yesterday (Analytics data lags by about a day). Max span = 90 days.
function ytResolveRange(q){
  const now = new Date();
  const todayUtc = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));
  const end = (q.endDate !== undefined) ? ytParseDate(String(q.endDate)) : new Date(todayUtc.getTime() - 86400000);
  if (!end) return { error: 'endDate must be a valid date in YYYY-MM-DD format' };
  const start = (q.startDate !== undefined) ? ytParseDate(String(q.startDate)) : new Date(end.getTime() - (YT_ANALYTICS_DEFAULT_DAYS - 1) * 86400000);
  if (!start) return { error: 'startDate must be a valid date in YYYY-MM-DD format' };
  if (start.getTime() > end.getTime()) return { error: 'startDate must be on or before endDate' };
  if (end.getTime() > todayUtc.getTime()) return { error: 'endDate cannot be in the future' };
  const days = Math.round((end.getTime() - start.getTime()) / 86400000) + 1;
  if (days > YT_ANALYTICS_MAX_DAYS) return { error: 'Date range too long: maximum is ' + YT_ANALYTICS_MAX_DAYS + ' days' };
  return { startDate: ytIsoDate(start), endDate: ytIsoDate(end), days: days };
}

// ----- one call to youtubeAnalytics.reports.query -----
// Throws an Error with .kind = 'reconnect' | 'unsupported' | 'transient'. Never logs tokens.
function ytAErr(kind, message, http){ const e = new Error(message); e.kind = kind; e.http = http || null; return e; }
async function ytAnalyticsQuery(params){
  let token;
  try { token = await getValidYouTubeToken(); }
  catch (e) {
    const m = String((e && e.message) || e);
    if (/invalid_grant|revoked|No refresh token|Not connected/i.test(m)) throw ytAErr('reconnect', 'YouTube token is no longer valid');
    throw ytAErr('transient', 'Token refresh failed temporarily');
  }
  const url = YT_ANALYTICS_BASE + '?' + new URLSearchParams(Object.assign({ ids: 'channel==MINE' }, params)).toString();
  let last = null;
  for (let attempt = 0; attempt < 3; attempt++) {
    const ac = new AbortController();
    const timer = setTimeout(() => ac.abort(), 15000);
    let r;
    try { r = await fetch(url, { headers: { Authorization: 'Bearer ' + token }, signal: ac.signal }); }
    catch (e) { clearTimeout(timer); last = ytAErr('transient', 'Network error calling YouTube Analytics API'); if (attempt < 2) { await sleep(Math.min(1000 * Math.pow(2, attempt), 4000)); continue; } throw last; }
    clearTimeout(timer);
    if (r.status === 429 || r.status >= 500) { last = ytAErr('transient', 'YouTube Analytics API temporary error', r.status); if (attempt < 2) { await sleep(Math.min(1000 * Math.pow(2, attempt), 4000)); continue; } throw last; }
    let body = null; try { body = await r.json(); } catch (e) { body = null; }
    if (r.ok) return { headers: ((body && body.columnHeaders) || []).map(h => h.name), rows: (body && body.rows) || [] };
    const g = (body && body.error) || {};
    const msg = String(g.message || '').slice(0, 200);
    const reasons = JSON.stringify(g.errors || []);
    if (r.status === 401) throw ytAErr('reconnect', 'Unauthorized', 401);
    if (r.status === 403 && /insufficient|scope/i.test(msg + ' ' + reasons)) throw ytAErr('reconnect', 'Insufficient scope', 403);
    // 400 / 403 / 404 = the API refuses this metric/dimension for this channel or range (not eligible, not enough data, API disabled...)
    throw ytAErr('unsupported', msg || ('HTTP ' + r.status), r.status);
  }
  throw last || ytAErr('transient', 'YouTube Analytics API failed');
}
function ytRowsToObjects(res){ return res.rows.map(row => { const o = {}; res.headers.forEach((h, i) => { o[h] = row[i]; }); return o; }); }
function ytUnavailable(e, fallbackReason){
  if (e && e.kind === 'transient') return { status: 'UNAVAILABLE', reason: 'Temporary upstream error - retry later', transient: true };
  const o = { status: 'UNAVAILABLE', reason: fallbackReason };
  if (e && e.message && e.kind === 'unsupported') o.api_message = e.message;
  return o;
}

// ----- retention: per-video audience retention curve, only when the API returns it -----
async function ytFetchRetention(range, Q){
  let ids = [];
  try {
    const ch = await youtubeApi('channels?part=contentDetails,statistics&mine=true');
    const c = ch.items && ch.items[0];
    const videoCount = Number((c && c.statistics && c.statistics.videoCount) || 0);
    const uploads = c && c.contentDetails && c.contentDetails.relatedPlaylists && c.contentDetails.relatedPlaylists.uploads;
    if (!c || videoCount === 0 || !uploads) return { status: 'UNAVAILABLE', reason: YT_RETENTION_UNAVAILABLE_REASON, detail: 'This channel has 0 public videos' };
    const pl = await youtubeApi('playlistItems?part=contentDetails&maxResults=3&playlistId=' + encodeURIComponent(uploads));
    ids = (pl.items || []).map(i => i.contentDetails && i.contentDetails.videoId).filter(Boolean);
  } catch (e) {
    return { status: 'UNAVAILABLE', reason: 'Could not read the channel videos needed to request retention - retry later', transient: true };
  }
  if (!ids.length) return { status: 'UNAVAILABLE', reason: YT_RETENTION_UNAVAILABLE_REASON, detail: 'No videos found' };
  const videos = await Promise.all(ids.map(async (id) => {
    const base = { startDate: range.startDate, endDate: range.endDate, dimensions: 'elapsedVideoTimeRatio', filters: 'video==' + id };
    let res;
    try { res = await Q(Object.assign({ metrics: 'audienceWatchRatio,relativeRetentionPerformance' }, base)); }
    catch (e1) {
      if (e1.kind !== 'unsupported') return { video_id: id, status: 'UNAVAILABLE', reason: e1.kind === 'transient' ? 'Temporary upstream error - retry later' : YT_RETENTION_UNAVAILABLE_REASON };
      try { res = await Q(Object.assign({ metrics: 'audienceWatchRatio' }, base)); }
      catch (e2) { return { video_id: id, status: 'UNAVAILABLE', reason: YT_RETENTION_UNAVAILABLE_REASON, api_message: e2.kind === 'unsupported' ? e2.message : undefined }; }
    }
    const points = ytRowsToObjects(res);
    if (!points.length) return { video_id: id, status: 'UNAVAILABLE', reason: YT_RETENTION_UNAVAILABLE_REASON, detail: 'API returned no retention points for this video / date range' };
    return { video_id: id, status: 'REAL', points: points };
  }));
  const anyReal = videos.some(v => v.status === 'REAL');
  if (!anyReal) return { status: 'UNAVAILABLE', reason: YT_RETENTION_UNAVAILABLE_REASON, videos: videos };
  return { status: 'REAL', source: 'youtubeAnalytics.reports.query (elapsedVideoTimeRatio)', videos: videos };
}

// ----- main handler: GET /api/youtube/analytics?startDate=...&endDate=... (also /api/youtube/analytics/report) -----
async function handleYouTubeAnalyticsReport(req, res){
  res.set('Cache-Control', 'no-store');
  try {
    const range = ytResolveRange(req.query || {});
    if (range.error) return res.status(400).json({ ok: false, status: 'BAD_REQUEST', error: range.error, max_days: YT_ANALYTICS_MAX_DAYS });
    if (!YOUTUBE_STORE.access_token) return res.status(401).json({ ok: false, status: 'NEEDS_RECONNECT', reason: 'YouTube is not connected, please Connect YouTube again', code: 'unauthorized_youtube' });
    // Old session without the new scope: tell the user to reconnect. NEVER clear the session, NEVER return numbers.
    if (ytHasAnalyticsScope() === false) return res.status(401).json({ ok: false, status: 'NEEDS_RECONNECT', reason: YT_NEEDS_RECONNECT_REASON, code: 'needs_reconnect_analytics_scope', scope_granted: false });

    const seen = { reconnect: false, transient: 0, total: 0 };
    const Q = async (p) => {
      seen.total++;
      try { return await ytAnalyticsQuery(p); }
      catch (e) { if (e.kind === 'reconnect') seen.reconnect = true; else if (e.kind === 'transient') seen.transient++; throw e; }
    };
    const win = { startDate: range.startDate, endDate: range.endDate };
    const METRICS = [
      { name: 'views', unit: 'views' },
      { name: 'estimatedMinutesWatched', unit: 'minutes' },
      { name: 'averageViewDuration', unit: 'seconds' },
      { name: 'averageViewPercentage', unit: 'percent' },
      { name: 'subscribersGained', unit: 'subscribers' },
      { name: 'subscribersLost', unit: 'subscribers' }
    ];

    // 1) channel totals: one combined query, falling back to one query per metric if the API refuses the combination
    const totalsTask = (async () => {
      const out = {};
      const fill = (m, v) => { out[m.name] = (typeof v === 'number' && isFinite(v)) ? { value: v, unit: m.unit, status: 'REAL' } : { value: null, status: 'UNAVAILABLE', reason: YT_METRIC_UNAVAILABLE_REASON }; };
      try {
        const r = await Q(Object.assign({ metrics: METRICS.map(m => m.name).join(',') }, win));
        const row = r.rows[0] || [];
        METRICS.forEach(m => { const i = r.headers.indexOf(m.name); fill(m, i >= 0 ? row[i] : undefined); });
      } catch (e) {
        if (e.kind === 'unsupported') {
          await Promise.all(METRICS.map(async (m) => {
            try { const r = await Q(Object.assign({ metrics: m.name }, win)); const row = r.rows[0] || []; fill(m, row[0]); }
            catch (e2) { out[m.name] = Object.assign({ value: null }, ytUnavailable(e2, YT_METRIC_UNAVAILABLE_REASON)); }
          }));
        } else {
          METRICS.forEach(m => { out[m.name] = Object.assign({ value: null }, ytUnavailable(e, YT_METRIC_UNAVAILABLE_REASON)); });
        }
      }
      return out;
    })();

    // 2) daily series for the chart
    const dailyTask = (async () => {
      try {
        const r = await Q(Object.assign({ dimensions: 'day', metrics: 'views,estimatedMinutesWatched,subscribersGained,subscribersLost', sort: 'day' }, win));
        const rows = ytRowsToObjects(r);
        if (!rows.length) return { status: 'UNAVAILABLE', reason: 'API returned no daily rows for this channel / date range' };
        return { status: 'REAL', rows: rows };
      } catch (e) { return ytUnavailable(e, 'API does not provide daily data for this channel / date range'); }
    })();

    // 3) demographics (ageGroup + gender): only what the API returns, usually empty for small channels
    const demoTask = (async () => {
      try {
        const r = await Q(Object.assign({ dimensions: 'ageGroup,gender', metrics: 'viewerPercentage', sort: 'ageGroup,gender' }, win));
        const rows = ytRowsToObjects(r);
        if (!rows.length) return { status: 'UNAVAILABLE', reason: 'API returned no age/gender data (not enough audience data for this channel / date range)' };
        return { status: 'REAL', rows: rows };
      } catch (e) { return ytUnavailable(e, 'API does not provide age/gender data for this channel / date range'); }
    })();

    // 4) top countries
    const countryTask = (async () => {
      try {
        const r = await Q(Object.assign({ dimensions: 'country', metrics: 'views,estimatedMinutesWatched', sort: '-views', maxResults: '10' }, win));
        const rows = ytRowsToObjects(r);
        if (!rows.length) return { status: 'UNAVAILABLE', reason: 'API returned no country data for this channel / date range' };
        return { status: 'REAL', rows: rows };
      } catch (e) { return ytUnavailable(e, 'API does not provide country data for this channel / date range'); }
    })();

    // 5) retention
    const retentionTask = ytFetchRetention(range, Q);

    const [metrics, daily, demographics, countries, retention] = await Promise.all([totalsTask, dailyTask, demoTask, countryTask, retentionTask]);

    if (seen.reconnect) return res.status(401).json({ ok: false, status: 'NEEDS_RECONNECT', reason: YT_NEEDS_RECONNECT_REASON, code: 'needs_reconnect_analytics_scope' });
    if (seen.total > 0 && seen.transient === seen.total) return res.status(503).json({ ok: false, status: 'UNAVAILABLE', code: 'upstream_unavailable', reason: 'YouTube Analytics API is temporarily unavailable. Your session is kept - retry later.' });

    return res.json({
      ok: true,
      source: 'YouTube Analytics API (live, read-only)',
      channel_id: YOUTUBE_STORE.channel_id || null,
      scope_granted: ytHasAnalyticsScope(),
      range: { startDate: range.startDate, endDate: range.endDate, days: range.days, max_days: YT_ANALYTICS_MAX_DAYS },
      metrics: metrics,
      daily: daily,
      demographics: demographics,
      countries: countries,
      retention: retention,
      generated_at: new Date().toISOString()
    });
  } catch (e) {
    console.log('[YT-ANALYTICS] unexpected error:', e && e.message);
    return res.status(503).json({ ok: false, status: 'UNAVAILABLE', code: 'upstream_unavailable', reason: 'YouTube Analytics is temporarily unavailable. Your session is kept - retry later.' });
  }
}
app.get('/api/youtube/analytics/report', requireYouTube, handleYouTubeAnalyticsReport);

// ===== V27 INSTAGRAM INSIGHTS (read-only, REAL data only) =====
// Official API: Instagram Graph API (graph.facebook.com) -> /{ig-user-id}/insights, /{ig-media-id}/insights, /{ig-user-id}/media.
// Permissions needed (READ-ONLY): instagram_basic (already used) + instagram_manage_insights (read insights). No write / publish / delete permission is used.
// RULES (same logic as YouTube Analytics in V26): never invent numbers, never delete the session on error.
//   200 = data (each item REAL or UNAVAILABLE with the full Instagram reason)
//   401 = NEEDS_RECONNECT (permission missing / token invalid) - the dashboard session is NOT deleted
//   503 = UNAVAILABLE (temporary Instagram / network error) - the dashboard must keep its connected state
// The token comes ONLY from process.env.INSTAGRAM_ACCESS_TOKEN (TOKEN above). It is never logged and never returned.
const IG_INSIGHTS_MAX_DAYS = 90;
const IG_INSIGHTS_DEFAULT_DAYS = 28;
const IG_CHUNK_DAYS = 30; // Instagram accepts at most ~30 days per insights query, so longer ranges are split.
const IG_NEEDS_RECONNECT_REASON = 'instagram_manage_insights permission not granted. Generate a new Instagram access token that includes this read-only permission, update it on the server, then Disconnect and Connect Instagram again';
const IG_NON_ADDITIVE_REASON = 'Instagram cannot return unique accounts for more than 30 days in one query (the value is not additive). Choose a date range of 30 days or less - daily values are still provided where available';
const IG_NO_DATA_REASON = 'Not enough data: Instagram returned no values for this account / date range';
const IG_TRANSIENT_REASON = 'Temporary Instagram API error - retry later';
const igInsightsCache = new Map(); // key "start|end" -> { t, body }; 5 minutes, only successful reports
const IG_CACHE_TTL_MS = 5 * 60 * 1000;

// ----- date handling (UTC, YYYY-MM-DD). Reuses the generic date helpers of V26 (ytParseDate / ytIsoDate). -----
function igResolveRange(q){
  const now = new Date();
  const todayUtc = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));
  const end = (q.endDate !== undefined) ? ytParseDate(String(q.endDate)) : new Date(todayUtc.getTime() - 86400000);
  if (!end) return { error: 'endDate must be a valid date in YYYY-MM-DD format' };
  const start = (q.startDate !== undefined) ? ytParseDate(String(q.startDate)) : new Date(end.getTime() - (IG_INSIGHTS_DEFAULT_DAYS - 1) * 86400000);
  if (!start) return { error: 'startDate must be a valid date in YYYY-MM-DD format' };
  if (start.getTime() > end.getTime()) return { error: 'startDate must be on or before endDate' };
  if (end.getTime() > todayUtc.getTime()) return { error: 'endDate cannot be in the future' };
  const days = Math.round((end.getTime() - start.getTime()) / 86400000) + 1;
  if (days > IG_INSIGHTS_MAX_DAYS) return { error: 'Date range too long: maximum is ' + IG_INSIGHTS_MAX_DAYS + ' days' };
  return { startDate: ytIsoDate(start), endDate: ytIsoDate(end), days: days };
}
// Splits an inclusive range into windows of at most IG_CHUNK_DAYS days. Each window carries unix since/until (until = end of the last day).
function igChunks(startDate, endDate){
  const out = [];
  let s = Date.parse(startDate + 'T00:00:00Z');
  const e = Date.parse(endDate + 'T00:00:00Z');
  while (s <= e) {
    const ce = Math.min(e, s + (IG_CHUNK_DAYS - 1) * 86400000);
    out.push({ startDate: ytIsoDate(new Date(s)), endDate: ytIsoDate(new Date(ce)), since: Math.floor(s / 1000), until: Math.floor(ce / 1000) + 86400 });
    s = ce + 86400000;
  }
  return out;
}

// ----- one call to the Instagram Graph API with structured errors (kind = reconnect | unsupported | transient) -----
function igGErr(kind, message, http, code){ const e = new Error(message); e.kind = kind; e.http = http || null; e.code = code || null; return e; }
async function igGraph(path){
  if (!TOKEN) throw igGErr('reconnect', 'INSTAGRAM_ACCESS_TOKEN is not configured on the server');
  const url = `${FB_API}${path}${path.includes('?') ? '&' : '?'}access_token=${encodeURIComponent(TOKEN)}`;
  let last = null;
  for (let attempt = 0; attempt < 3; attempt++) {
    const ac = new AbortController();
    const timer = setTimeout(() => ac.abort(), 15000);
    let r;
    try { r = await fetch(url, { signal: ac.signal }); }
    catch (e) { clearTimeout(timer); last = igGErr('transient', 'Network error calling Instagram Graph API'); if (attempt < 2) { await sleep(Math.min(1000 * Math.pow(2, attempt), 4000)); continue; } throw last; }
    clearTimeout(timer);
    let body = null; try { body = await r.json(); } catch (e) { body = null; }
    const g = (body && body.error) || null;
    if (r.ok && !g) return body || {};
    const code = g && typeof g.code === 'number' ? g.code : null;
    const msg = String((g && g.message) || ('HTTP ' + r.status)).slice(0, 400);
    // Temporary: rate limits, server-side errors, 5xx
    if (r.status === 429 || r.status >= 500 || [1, 2, 4, 17, 32, 341, 368, 613].includes(code)) { last = igGErr('transient', msg, r.status, code); if (attempt < 2) { await sleep(Math.min(1000 * Math.pow(2, attempt), 4000)); continue; } throw last; }
    // Token invalid / permission missing -> reconnect (session is NOT deleted)
    if (r.status === 401 || code === 190 || code === 10 || (code !== null && code >= 200 && code <= 299) || /instagram_manage_insights|requires .*permission/i.test(msg)) throw igGErr('reconnect', msg, r.status, code);
    // Everything else: the API refuses this metric / breakdown for this account or range (not eligible, not enough data, unsupported...)
    throw igGErr('unsupported', msg, r.status, code);
  }
  throw last || igGErr('transient', 'Instagram Graph API failed');
}
function igUnavailable(e, fallbackReason){
  if (e && e.kind === 'transient') return { status: 'UNAVAILABLE', reason: IG_TRANSIENT_REASON, transient: true };
  if (e && e.kind === 'unsupported') {
    const o = { status: 'UNAVAILABLE', reason: e.message || fallbackReason, api_code: e.code || undefined };
    if (/not enough|less than 100|insufficient|minimum|at least/i.test(e.message || '')) o.detail = 'Not enough data';
    return o;
  }
  return { status: 'UNAVAILABLE', reason: fallbackReason };
}
// Instagram labels each day by its end_time (account timezone). The calendar day is the date 12 hours before end_time.
function igDayFromEndTime(endTime){ const t = Date.parse(endTime); return isNaN(t) ? null : ytIsoDate(new Date(t - 12 * 3600 * 1000)); }

// ----- metric definitions (units) -----
// V28: 'impressions' is NOT in this list on purpose: Instagram rejects it (error 100: metric must be one of reach, follower_count, website_clicks,
// profile_views, online_followers, accounts_engaged, total_interactions, likes). It is never requested; see IG_IMPRESSIONS_UNAVAILABLE below.
const IG_METRICS = [
  { name: 'reach', unit: 'accounts', additive: false },            // unique accounts -> only valid in one query (<= 30 days)
  { name: 'views', unit: 'views', additive: true },
  { name: 'profile_views', unit: 'views', additive: true },
  { name: 'accounts_engaged', unit: 'accounts', additive: false },  // unique accounts
  { name: 'total_interactions', unit: 'interactions', additive: true }
];

// V28: fixed answer for 'impressions'. The field is kept in the response for frontend compatibility, but it is ALWAYS UNAVAILABLE:
// no Instagram API call is made for it, no value is invented, and no other metric is substituted for it.
const IG_IMPRESSIONS_UNAVAILABLE = { value: null, unit: 'impressions', status: 'UNAVAILABLE', reason: 'Metric not supported by Instagram Graph API for this account type' };
const IG_METRIC_ORDER = ['reach', 'impressions', 'views', 'profile_views', 'accounts_engaged', 'total_interactions']; // same key order as V27

// Total for one metric over the range: additive counts are the sum of the 30-day windows; unique-account metrics only when the range is one window.
async function igMetricTotal(spec, range, chunks, Q){
  if (!spec.additive && chunks.length > 1) return { value: null, unit: spec.unit, status: 'UNAVAILABLE', reason: IG_NON_ADDITIVE_REASON };
  const parts = await Promise.all(chunks.map(async (c) => {
    try {
      const d = await Q(`/${IG_ID}/insights?metric=${spec.name}&period=day&metric_type=total_value&since=${c.since}&until=${c.until}`);
      const row = (d.data || [])[0];
      const v = row && row.total_value && row.total_value.value;
      return (typeof v === 'number' && isFinite(v)) ? { ok: true, v: v } : { ok: false, e: null };
    } catch (e) { return { ok: false, e: e }; }
  }));
  const bad = parts.find(p => !p.ok);
  if (bad) { // never return a partial sum
    const u = bad.e ? igUnavailable(bad.e, 'Instagram API does not provide this metric for this account / date range') : { status: 'UNAVAILABLE', reason: IG_NO_DATA_REASON };
    return Object.assign({ value: null, unit: spec.unit }, u);
  }
  return { value: parts.reduce((a, p) => a + p.v, 0), unit: spec.unit, status: 'REAL', basis: spec.additive ? 'sum of daily windows returned by Instagram' : 'unique accounts for the whole range, as returned by Instagram' };
}

// Daily time series (reach, follower_count). Returns rows [{day, end_time, value}] or UNAVAILABLE with the Instagram reason.
async function igDailySeries(metric, chunks, Q){
  const rows = []; let firstErr = null;
  const parts = await Promise.all(chunks.map(async (c) => {
    try { return { d: await Q(`/${IG_ID}/insights?metric=${metric}&period=day&metric_type=time_series&since=${c.since}&until=${c.until}`) }; }
    catch (e) { return { e: e }; }
  }));
  for (const p of parts) {
    if (p.e) { firstErr = firstErr || p.e; continue; }
    const m = (p.d.data || [])[0];
    ((m && m.values) || []).forEach(v => { if (typeof v.value === 'number') rows.push({ day: igDayFromEndTime(v.end_time), end_time: v.end_time, value: v.value }); });
  }
  if (firstErr && !rows.length) return igUnavailable(firstErr, 'Instagram API does not provide ' + metric + ' for this account / date range');
  if (!rows.length) return { status: 'UNAVAILABLE', reason: IG_NO_DATA_REASON };
  rows.sort((a, b) => String(a.day).localeCompare(String(b.day)));
  const out = { status: 'REAL', rows: rows };
  if (firstErr) { out.partial = true; out.note = 'Some date windows were refused by Instagram; only the returned days are shown'; }
  return out;
}

// ----- demographics of followers (lifetime snapshot, needs >= 100 followers) -----
async function igDemographic(breakdown, Q){
  try {
    const d = await Q(`/${IG_ID}/insights?metric=follower_demographics&period=lifetime&metric_type=total_value&breakdown=${breakdown}`);
    const m = (d.data || [])[0];
    const br = m && m.total_value && m.total_value.breakdowns && m.total_value.breakdowns[0];
    const results = (br && br.results) || [];
    if (!results.length) return { status: 'UNAVAILABLE', reason: IG_NO_DATA_REASON };
    const total = results.reduce((a, r) => a + (typeof r.value === 'number' ? r.value : 0), 0);
    const rows = results.map(r => ({ key: (r.dimension_values || []).join(' / '), value: r.value, percent: total > 0 ? Math.round((r.value / total) * 10000) / 100 : null }))
      .sort((a, b) => b.value - a.value);
    return { status: 'REAL', unit: 'followers', total: total, rows: rows, note: 'percent = value / total of the rows returned by Instagram (derived, exact)' };
  } catch (e) { return igUnavailable(e, 'Instagram API does not provide ' + breakdown + ' demographics for this account'); }
}

// ----- top posts: ranked from real counts (media list) and real per-post insights -----
async function igTopPosts(range, Q){
  let list;
  try { list = await Q(`/${IG_ID}/media?fields=id,caption,media_type,permalink,timestamp,like_count,comments_count&limit=50`); }
  catch (e) { return igUnavailable(e, 'Instagram API does not provide the media list for this account'); }
  const startMs = Date.parse(range.startDate + 'T00:00:00Z');
  const endMs = Date.parse(range.endDate + 'T00:00:00Z') + 86400000;
  const posts = (list.data || []).filter(p => { const t = Date.parse(p.timestamp); return !isNaN(t) && t >= startMs && t < endMs; })
    .map(p => ({ id: p.id, permalink: p.permalink || null, media_type: p.media_type || null, timestamp: p.timestamp, caption: String(p.caption || '').slice(0, 120),
      like_count: typeof p.like_count === 'number' ? p.like_count : null, comments_count: typeof p.comments_count === 'number' ? p.comments_count : 0 }));
  posts.forEach(p => { p.engagement = (p.like_count || 0) + p.comments_count; });
  if (!posts.length) return { status: 'UNAVAILABLE', reason: 'Not enough data: no posts were published in this date range', posts_scanned: (list.data || []).length };
  const byEng = posts.slice().sort((a, b) => b.engagement - a.engagement);
  // per-post insights for the 10 most engaging posts of the range (reach, saves, shares, total interactions)
  const cand = byEng.slice(0, 10);
  await Promise.all(cand.map(async (p) => {
    const wanted = ['reach', 'saved', 'shares', 'total_interactions'];
    const take = (d) => { ((d && d.data) || []).forEach(m => { const v = m.values && m.values[0] && m.values[0].value; if (typeof v === 'number') p[m.name] = v; }); };
    try { take(await Q(`/${p.id}/insights?metric=${wanted.join(',')}`)); }
    catch (e1) {
      if (e1.kind !== 'unsupported') { p.insights_status = 'UNAVAILABLE'; p.insights_reason = e1.kind === 'transient' ? IG_TRANSIENT_REASON : e1.message; return; }
      for (const m of wanted) { try { take(await Q(`/${p.id}/insights?metric=${m}`)); } catch (e2) { p.insights_reason = p.insights_reason || e2.message; } }
    }
    p.insights_status = (typeof p.reach === 'number') ? 'REAL' : 'UNAVAILABLE';
    if (p.insights_status === 'UNAVAILABLE' && !p.insights_reason) p.insights_reason = IG_NO_DATA_REASON;
  }));
  const byReach = cand.filter(p => typeof p.reach === 'number').sort((a, b) => b.reach - a.reach).slice(0, 5);
  return {
    status: 'REAL',
    source: 'Instagram media list + per-post insights',
    posts_in_range: posts.length, posts_scanned: (list.data || []).length,
    by_engagement: { status: 'REAL', basis: 'like_count + comments_count (real counts from the media list)', rows: byEng.slice(0, 5) },
    by_reach: byReach.length ? { status: 'REAL', rows: byReach } : { status: 'UNAVAILABLE', reason: (cand.find(p => p.insights_reason) || {}).insights_reason || IG_NO_DATA_REASON }
  };
}

// permission check (read-only call /me/permissions). Returns 'granted' | 'missing' | null (unknown, e.g. token type does not support it).
async function igPermissionStatus(){
  try {
    const d = await igGraph('/me/permissions');
    const p = (d.data || []).find(x => x.permission === 'instagram_manage_insights');
    if (!p) return 'missing';
    return p.status === 'granted' ? 'granted' : 'missing';
  } catch (e) { return null; }
}

// ----- main handler: GET /api/instagram/insights?startDate=...&endDate=... (also /api/instagram/insights/report) -----
async function handleInstagramInsightsReport(req, res){
  res.set('Cache-Control', 'no-store');
  try {
    const range = igResolveRange(req.query || {});
    if (range.error) return res.status(400).json({ ok: false, status: 'BAD_REQUEST', error: range.error, max_days: IG_INSIGHTS_MAX_DAYS });
    if (!TOKEN) return res.status(401).json({ ok: false, status: 'NEEDS_RECONNECT', reason: 'Instagram access token is not configured on the server', code: 'unauthorized_instagram_token' });
    const cacheKey = range.startDate + '|' + range.endDate;
    const hit = igInsightsCache.get(cacheKey);
    if (hit && Date.now() - hit.t < IG_CACHE_TTL_MS) return res.json(hit.body);

    // Permission missing: tell the user to reconnect. NEVER delete the session, NEVER return numbers.
    const perm = await igPermissionStatus();
    if (perm === 'missing') return res.status(401).json({ ok: false, status: 'NEEDS_RECONNECT', reason: IG_NEEDS_RECONNECT_REASON, code: 'needs_reconnect_instagram_insights', permission_granted: false });

    const seen = { reconnect: false, transient: 0, total: 0 };
    const Q = async (p) => {
      seen.total++;
      try { return await igGraph(p); }
      catch (e) { if (e.kind === 'reconnect') seen.reconnect = true; else if (e.kind === 'transient') seen.transient++; throw e; }
    };
    const chunks = igChunks(range.startDate, range.endDate);

    // account counts (current values, real)
    const accountTask = (async () => {
      try {
        const d = await Q(`/${IG_ID}?fields=username,followers_count,follows_count,media_count`);
        return { status: 'REAL', username: d.username || null, followers_count: d.followers_count, follows_count: d.follows_count, media_count: d.media_count };
      } catch (e) { return igUnavailable(e, 'Instagram API does not provide the account counts'); }
    })();
    const totalsTask = (async () => {
      const out = {};
      // V28: pre-fill in the V27 key order; 'impressions' gets its fixed UNAVAILABLE answer and is never sent to Instagram.
      IG_METRIC_ORDER.forEach(n => { out[n] = (n === 'impressions') ? Object.assign({}, IG_IMPRESSIONS_UNAVAILABLE) : null; });
      await Promise.all(IG_METRICS.map(async (m) => { out[m.name] = await igMetricTotal(m, range, chunks, Q); }));
      return out;
    })();
    // daily reach for the whole range
    const reachDailyTask = igDailySeries('reach', chunks, Q);
    // follower_count: Instagram only returns the last 30 days (and needs >= 100 followers)
    const followerTask = (async () => {
      const limitMs = Date.parse(ytIsoDate(new Date()) + 'T00:00:00Z') - 29 * 86400000;
      const from = Math.max(Date.parse(range.startDate + 'T00:00:00Z'), limitMs);
      const to = Date.parse(range.endDate + 'T00:00:00Z');
      if (from > to) return { status: 'UNAVAILABLE', reason: 'Instagram only provides daily follower_count for the last 30 days; this date range is older' };
      const r = await igDailySeries('follower_count', igChunks(ytIsoDate(new Date(from)), ytIsoDate(new Date(to))), Q);
      if (r.status !== 'REAL') return r;
      r.unit = 'followers per day';
      r.covered_range = { startDate: ytIsoDate(new Date(from)), endDate: ytIsoDate(new Date(to)) };
      r.growth_total = r.rows.reduce((a, x) => a + x.value, 0); // exact sum of the values returned by Instagram
      r.note = 'Daily value of the follower_count metric as returned by Instagram (new followers per day). growth_total is the exact sum over covered_range.';
      if (from > Date.parse(range.startDate + 'T00:00:00Z')) r.limited_to_last_30_days = true;
      return r;
    })();
    const topTask = igTopPosts(range, Q);
    const demoTask = Promise.all(['age', 'gender', 'city', 'country'].map(b => igDemographic(b, Q))).then(a => ({ snapshot: 'lifetime (current followers, not tied to the date range)', age: a[0], gender: a[1], city: a[2], country: a[3] }));

    const [account, metrics, reachDaily, followerDaily, top, demographics] = await Promise.all([accountTask, totalsTask, reachDailyTask, followerTask, topTask, demoTask]);

    if (seen.reconnect) return res.status(401).json({ ok: false, status: 'NEEDS_RECONNECT', reason: IG_NEEDS_RECONNECT_REASON, code: 'needs_reconnect_instagram_insights' });
    if (seen.total > 0 && seen.transient === seen.total) return res.status(503).json({ ok: false, status: 'UNAVAILABLE', code: 'upstream_unavailable', reason: 'Instagram API is temporarily unavailable. Your session is kept - retry later.' });

    const body = {
      ok: true,
      source: 'Instagram Graph API (live, read-only)',
      instagram_id: IG_ID,
      permission_granted: perm === 'granted' ? true : null,
      range: { startDate: range.startDate, endDate: range.endDate, days: range.days, max_days: IG_INSIGHTS_MAX_DAYS, windows: chunks.length },
      account: account,
      metrics: metrics,
      daily: { reach: reachDaily, follower_count: followerDaily },
      top_posts: top,
      demographics: demographics,
      generated_at: new Date().toISOString()
    };
    if (igInsightsCache.size >= 20) igInsightsCache.delete(igInsightsCache.keys().next().value);
    igInsightsCache.set(cacheKey, { t: Date.now(), body: body });
    return res.json(body);
  } catch (e) {
    console.log('[IG-INSIGHTS] unexpected error:', e && e.message);
    return res.status(503).json({ ok: false, status: 'UNAVAILABLE', code: 'upstream_unavailable', reason: 'Instagram Insights are temporarily unavailable. Your session is kept - retry later.' });
  }
}
// New route. WITHOUT startDate/endDate it returns exactly the V23 /api/insights response (dashboard compatibility).
app.get('/api/instagram/insights', requireInstagram, async (req, res) => {
  if (req.query && (req.query.startDate !== undefined || req.query.endDate !== undefined || req.query.report === '1')) return handleInstagramInsightsReport(req, res);
  try { const metrics = 'reach,views,accounts_engaged,total_interactions,profile_views'; const data = await fbFetch(`/${IG_ID}/insights?metric=${metrics}&period=day&metric_type=total_value`); res.json({ ...data, source: 'Live API' }); }
  catch (e) { res.status(500).json({ error: e.message, note: 'Insights may be Unavailable if permission missing' }); }
});
// Always the new report (defaults to the last 28 days).
app.get('/api/instagram/insights/report', requireInstagram, handleInstagramInsightsReport);

// ===== V29 INSTAGRAM CONTENT PLAN (derived ONLY from real Instagram Insights data) =====
// GET /api/instagram/content-plan and GET /api/instagram/content-plan/report (same handler, same session as /api/instagram/insights/report).
// It reuses the V28 Insights report (handleInstagramInsightsReport, called internally, so its cache, permission check and error handling are reused as they are):
// top posts by engagement / by reach, metric totals, demographics (age, gender, city, country) and account counts.
// The ONLY extra read is the same /{ig-user-id}/media call that Insights already uses (same permission, no new endpoint): it supplies the posting
// timestamps, because the best hour / best weekday are not part of the Insights response.
// RULES: no number is invented or estimated. Every field is REAL (computed from real data, with its basis) or UNAVAILABLE (with a reason).
//   200 = data (the plan itself can be status UNAVAILABLE) | 401 = NEEDS_RECONNECT | 503 = UNAVAILABLE (session is never deleted)
const IG_PLAN_DEFAULT_DAYS = 90;
const IG_PLAN_MAX_DAYS = 90;
const IG_PLAN_UNAVAILABLE_REASON = 'Not enough real data to build a content plan';
const IG_PLAN_CACHE_TTL_MS = 5 * 60 * 1000;
const igPlanCache = new Map(); // key "start|end" -> { t, body }; only successful, complete plans
const IG_WEEKDAYS = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];
const IG_TYPE_LABELS = { REELS: 'Reel', IMAGE: 'image post', VIDEO: 'video', CAROUSEL_ALBUM: 'carousel' };
const IG_GENDER_LABELS = { F: 'female', M: 'male', U: 'not specified' };

// Same validation as Instagram Insights (YYYY-MM-DD, UTC, not in the future, max 90 days). Default = last 90 days ending yesterday.
function igPlanResolveRange(q){
  const now = new Date();
  const todayUtc = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));
  const end = (q.endDate !== undefined) ? ytParseDate(String(q.endDate)) : new Date(todayUtc.getTime() - 86400000);
  if (!end) return { error: 'endDate must be a valid date in YYYY-MM-DD format' };
  const start = (q.startDate !== undefined) ? ytParseDate(String(q.startDate)) : new Date(end.getTime() - (IG_PLAN_DEFAULT_DAYS - 1) * 86400000);
  if (!start) return { error: 'startDate must be a valid date in YYYY-MM-DD format' };
  if (start.getTime() > end.getTime()) return { error: 'startDate must be on or before endDate' };
  if (end.getTime() > todayUtc.getTime()) return { error: 'endDate cannot be in the future' };
  const days = Math.round((end.getTime() - start.getTime()) / 86400000) + 1;
  if (days > IG_PLAN_MAX_DAYS) return { error: 'Date range too long: maximum is ' + IG_PLAN_MAX_DAYS + ' days' };
  return { startDate: ytIsoDate(start), endDate: ytIsoDate(end), days: days };
}

// Runs the V28 Insights handler internally and captures its status code and body (nothing is sent to the client from here).
async function igRunInsights(range){
  const out = { code: 200, body: null };
  const fake = { set() { return fake; }, status(c) { out.code = c; return fake; }, json(b) { out.body = b; return fake; } };
  await handleInstagramInsightsReport({ query: { startDate: range.startDate, endDate: range.endDate } }, fake);
  return out;
}

// Real posts published inside the range (timestamp, type, caption, engagement = like_count + comments_count, same rule as Insights).
async function igPlanPosts(range){
  const d = await igGraph(`/${IG_ID}/media?fields=id,caption,media_type,permalink,timestamp,like_count,comments_count&limit=50`);
  const startMs = Date.parse(range.startDate + 'T00:00:00Z');
  const endMs = Date.parse(range.endDate + 'T00:00:00Z') + 86400000;
  return (d.data || []).filter(p => { const t = Date.parse(p.timestamp); return !isNaN(t) && t >= startMs && t < endMs; })
    .map(p => ({ id: p.id, timestamp: p.timestamp, media_type: p.media_type || null, caption: p.caption || '',
      engagement: (typeof p.like_count === 'number' ? p.like_count : 0) + (typeof p.comments_count === 'number' ? p.comments_count : 0) }));
}

// ----- small pure helpers -----
const igR1 = (x) => Math.round(x * 10) / 10;
const igPlural = (n) => (n === 1 ? 'post' : 'posts');
const igF = (value, extra) => Object.assign({ value: value, status: 'REAL' }, extra || {});
const igU = (reason) => ({ value: null, status: 'UNAVAILABLE', reason: reason });
function igCaptionSnippet(c){
  const line = String(c || '').split('\n').map(s => s.replace(/\s+/g, ' ').trim()).find(s => s.length > 0) || '';
  return line.slice(0, 90);
}
function igTypeLabel(t){ return IG_TYPE_LABELS[t] || String(t || '').toLowerCase(); }
function igRank(map, numeric){
  return Object.keys(map).map(k => ({ key: k, n: map[k].n, avg: map[k].e / map[k].n }))
    .sort((a, b) => (b.avg - a.avg) || (b.n - a.n) || (numeric ? Number(a.key) - Number(b.key) : (a.key < b.key ? -1 : a.key > b.key ? 1 : 0)));
}
// Real posting history grouped by UTC hour, UTC weekday and media type (average engagement per group).
function igPlanTiming(posts){
  const h = {}, w = {}, t = {};
  const add = (m, k, e) => { const o = m[k] = m[k] || { n: 0, e: 0 }; o.n++; o.e += e; };
  posts.forEach(p => { const d = new Date(p.timestamp); if (isNaN(d.getTime())) return; add(h, d.getUTCHours(), p.engagement); add(w, d.getUTCDay(), p.engagement); add(t, p.media_type || 'UNKNOWN', p.engagement); });
  return {
    hours: igRank(h, true).map(x => ({ hour: Number(x.key), posts: x.n, avg_engagement: igR1(x.avg) })),
    weekdays: igRank(w, true).map(x => ({ dow: Number(x.key), weekday: IG_WEEKDAYS[Number(x.key)], posts: x.n, avg_engagement: igR1(x.avg) })),
    types: igRank(t, false).map(x => ({ media_type: x.key, posts: x.n, avg_engagement: igR1(x.avg) }))
  };
}
// The 7 calendar days after today (UTC), in order.
function igPlanCalendar(nowMs){
  const n = new Date(nowMs);
  const base = Date.UTC(n.getUTCFullYear(), n.getUTCMonth(), n.getUTCDate());
  const out = [];
  for (let i = 1; i <= 7; i++) { const d = new Date(base + i * 86400000); out.push({ date: ytIsoDate(d), weekday: IG_WEEKDAYS[d.getUTCDay()], dow: d.getUTCDay() }); }
  return out;
}

// ----- the plan (pure function: Insights body + real posts -> plan) -----
function igBuildContentPlan(range, ins, posts, postsErr, nowMs){
  const tp = ins.top_posts || {};
  const rowsE = (tp.by_engagement && tp.by_engagement.status === 'REAL') ? (tp.by_engagement.rows || []) : [];
  const rowsR = (tp.by_reach && tp.by_reach.status === 'REAL') ? (tp.by_reach.rows || []) : [];
  const metrics = ins.metrics || {};
  const metricsReal = Object.keys(metrics).filter(k => metrics[k] && metrics[k].status === 'REAL');
  const demo = ins.demographics || {};
  const top = (d) => (d && d.status === 'REAL' && (d.rows || []).length) ? d.rows[0] : null;
  const demoTop = { age: top(demo.age), gender: top(demo.gender), city: top(demo.city), country: top(demo.country) };

  let postsInRange = null;
  if (tp.status === 'REAL' && typeof tp.posts_in_range === 'number') postsInRange = tp.posts_in_range;
  else if (posts) postsInRange = posts.length;
  else if (/no posts were published/i.test(tp.reason || '')) postsInRange = 0;

  // 1) is there enough real data at all?
  const missing = [];
  if (postsInRange === null || postsInRange < 2) missing.push({ source: 'posts_in_range', detail: postsInRange === null ? 'The number of posts in the range is unknown' : 'Only ' + postsInRange + ' ' + igPlural(postsInRange) + ' in the range (at least 2 are needed)' });
  if (tp.status !== 'REAL' || !rowsE.length) missing.push({ source: 'top_posts', reason: tp.reason || 'No top posts were returned for this range' });
  if (!metricsReal.length) missing.push({ source: 'metrics', reason: 'No Instagram metric returned a real value for this range' });
  const inputs = {
    timezone: 'UTC', posts_in_range: postsInRange, metrics_with_real_values: metricsReal, account: ins.account || null,
    demographics_top: { age: demoTop.age, gender: demoTop.gender, city: demoTop.city, country: demoTop.country }
  };
  if (missing.length) return { plan: { status: 'UNAVAILABLE', reason: IG_PLAN_UNAVAILABLE_REASON, missing_sources: missing, posts: [] }, inputs: inputs };

  // 2) real timing (hour, weekday, format) from the real posting history
  const timing = (posts && posts.length) ? igPlanTiming(posts) : null;
  inputs.posting_history = timing ? { posts: posts.length, hours: timing.hours, weekdays: timing.weekdays, formats: timing.types } : igU(postsErr ? 'Posting history unavailable: ' + postsErr : 'No posting history was returned for this range');
  const bestH = timing && timing.hours.length ? timing.hours[0] : null;
  const hourField = bestH ? igF(bestH.hour, { label: String(bestH.hour).padStart(2, '0') + ':00', timezone: 'UTC', basis: { posts: bestH.posts, avg_engagement: bestH.avg_engagement } })
    : igU(postsErr ? 'Posting history unavailable: ' + postsErr : 'No posting history was returned for this range');
  const hourPart = bestH ? 'Best hour ' + hourField.label + ' UTC (average ' + bestH.avg_engagement + ' engagement over ' + bestH.posts + ' ' + igPlural(bestH.posts) + ')' : null;
  const bestType = timing && timing.types.length ? timing.types[0] : null;

  // 3) the three sources, in order of importance
  const used = new Set(); const slots = [];
  const A = rowsE[0]; used.add(A.id);
  slots.push({ kind: 'top_post_by_engagement', row: A, label: 'Top post by engagement', rank: 1 });
  let B = null;
  const rB = rowsR.find(x => x.id !== A.id);
  if (rB) B = { kind: 'top_post_by_reach', row: rB, label: 'Top post by reach' };
  else { const e2 = rowsE.find(x => !used.has(x.id)); if (e2) B = { kind: 'top_post_by_engagement', row: e2, label: 'Second top post by engagement', rank: 2 }; }
  if (B) { used.add(B.row.id); slots.push(B); } else slots.push({ kind: 'missing', label: 'Top post by reach', reason: 'No second real top post is available (by reach or by engagement) for this range' });
  const demoParts = [];
  if (demoTop.age) demoParts.push({ label: 'Top age group', key: demoTop.age.key, percent: demoTop.age.percent, text: 'age group ' + demoTop.age.key });
  if (demoTop.gender) demoParts.push({ label: 'Top gender', key: demoTop.gender.key, percent: demoTop.gender.percent, text: 'gender ' + (IG_GENDER_LABELS[String(demoTop.gender.key).toUpperCase()] || demoTop.gender.key) });
  if (demoTop.city) demoParts.push({ label: 'Top city', key: demoTop.city.key, percent: demoTop.city.percent, text: 'city ' + demoTop.city.key });
  if (demoTop.country) demoParts.push({ label: 'Top country', key: demoTop.country.key, percent: demoTop.country.percent, text: 'country ' + demoTop.country.key });
  if (demoParts.length) slots.push({ kind: 'top_demographic', parts: demoParts, label: demoParts[0].label });
  else { const e3 = rowsE.find(x => !used.has(x.id)); if (e3) { used.add(e3.id); slots.push({ kind: 'top_post_by_engagement', row: e3, label: 'Third top post by engagement', rank: 3 }); } else slots.push({ kind: 'missing', label: 'Top demographic', reason: 'Age, gender, city and country demographics are all UNAVAILABLE, and no third top post exists' }); }

  // 4) days: real weekdays with posting history (best first); otherwise the next calendar days in order (flagged UNAVAILABLE = not data-backed)
  const cal = igPlanCalendar(nowMs); const usedDates = new Set(); const W = timing ? timing.weekdays : [];
  const posts3 = slots.map((s, i) => {
    let day = null; const w = W[i];
    if (w) { const c = cal.find(x => x.dow === w.dow); if (c && !usedDates.has(c.date)) { usedDates.add(c.date); day = igF(c.weekday, { date: c.date, basis: { posts: w.posts, avg_engagement: w.avg_engagement } }); } }
    if (!day) { const c = cal.find(x => !usedDates.has(x.date)); usedDates.add(c.date); day = { value: c.weekday, date: c.date, status: 'UNAVAILABLE', reason: 'No weekday with real posting history for this slot; the next free calendar day is shown (not data-backed)' }; }
    const dayPart = (day.status === 'REAL') ? day.value + ' has real posting history (average ' + day.basis.avg_engagement + ' engagement over ' + day.basis.posts + ' ' + igPlural(day.basis.posts) + ')' : null;
    const tail = [hourPart, dayPart].filter(Boolean);
    let type, topic, reason, source;
    if (s.kind === 'top_post_by_engagement' || s.kind === 'top_post_by_reach') {
      const r = s.row, snip = igCaptionSnippet(r.caption), mt = r.media_type;
      type = mt ? igF(mt, { basis: { post_id: r.id } }) : igU('The source post has no media type');
      const lead = s.kind === 'top_post_by_reach' ? 'Another angle on your top post by reach' : (s.rank === 1 ? 'Follow-up to your top post by engagement' : 'Follow-up to your ' + (s.rank === 2 ? 'second' : 'third') + ' top post by engagement');
      if (snip) topic = igF(lead + ': "' + snip + '"', { basis: { kind: s.kind, post_id: r.id, caption_snippet: snip, media_type: mt || null } });
      else if (mt) topic = igF('A new ' + igTypeLabel(mt) + ' in the format of that post (it has no caption)', { basis: { kind: s.kind, post_id: r.id, caption_snippet: null, media_type: mt } });
      else topic = igU('The source post has no caption and no media type');
      const head = s.kind === 'top_post_by_reach'
        ? s.label + ' (' + r.reach + ' accounts reached' + (r.timestamp ? ', ' + String(r.timestamp).slice(0, 10) : '') + ')'
        : s.label + ' (' + r.engagement + ' interactions' + (r.timestamp ? ', ' + String(r.timestamp).slice(0, 10) : '') + ')';
      reason = igF([head].concat(tail).join('; '), { sources: [s.label].concat(hourPart ? ['Best hour'] : [], dayPart ? ['Posting-history weekday'] : []) });
      source = igF({ kind: s.kind, label: s.label, post_id: r.id, permalink: r.permalink || null, also_used: [].concat(hourPart ? ['Best hour'] : [], dayPart ? ['Posting-history weekday'] : []) });
    } else if (s.kind === 'top_demographic') {
      topic = igF('A post for your largest follower group (' + s.parts.map(p => p.text).join(', ') + ')', { basis: { kind: 'top_demographic', age: demoTop.age ? demoTop.age.key : null, gender: demoTop.gender ? demoTop.gender.key : null, city: demoTop.city ? demoTop.city.key : null, country: demoTop.country ? demoTop.country.key : null } });
      type = bestType ? igF(bestType.media_type, { basis: { posts: bestType.posts, avg_engagement: bestType.avg_engagement, note: 'best-performing format in the real posting history' } }) : igU('No posting history to choose a format from');
      const dh = s.parts.map(p => p.label + ' ' + p.key + (typeof p.percent === 'number' ? ' (' + p.percent + '% of the follower breakdown returned by Instagram)' : '')).concat(bestType ? ['Best format ' + bestType.media_type + ' (average ' + bestType.avg_engagement + ' engagement over ' + bestType.posts + ' ' + igPlural(bestType.posts) + ')'] : []);
      reason = igF(dh.concat(tail).join('; '), { sources: s.parts.map(p => p.label).concat(bestType ? ['Best format'] : [], hourPart ? ['Best hour'] : [], dayPart ? ['Posting-history weekday'] : []) });
      source = igF({ kind: 'top_demographic', label: s.parts[0].label, demographics: s.parts.map(p => ({ label: p.label, key: p.key, percent: p.percent })), also_used: [].concat(hourPart ? ['Best hour'] : [], dayPart ? ['Posting-history weekday'] : []) });
    } else { // no real source for this slot: nothing is invented
      type = igU(s.reason); topic = igU(s.reason); reason = igU(s.reason); source = igU(s.reason);
    }
    return { day: day, hour: hourField, type: type, topic: topic, reason: reason, source: source };
  });
  posts3.sort((a, b) => String(a.day.date).localeCompare(String(b.day.date)));
  posts3.forEach((p, i) => { p.order = i + 1; });
  const out = { status: 'REAL', timezone: 'UTC', week: { startDate: cal[0].date, endDate: cal[6].date }, posts_count: posts3.length, posts: posts3,
    note: 'Built only from real Instagram data of ' + range.startDate + ' to ' + range.endDate + '. Fields marked UNAVAILABLE are not data-backed. Nothing is estimated.' };
  if (postsErr) out.partial = true;
  return { plan: out, inputs: inputs };
}

// ----- handler -----
async function handleInstagramContentPlan(req, res){
  res.set('Cache-Control', 'no-store');
  try {
    const range = igPlanResolveRange(req.query || {});
    if (range.error) return res.status(400).json({ ok: false, status: 'BAD_REQUEST', error: range.error, max_days: IG_PLAN_MAX_DAYS });
    const cacheKey = range.startDate + '|' + range.endDate;
    const hit = igPlanCache.get(cacheKey);
    if (hit && Date.now() - hit.t < IG_PLAN_CACHE_TTL_MS) return res.json(hit.body);

    // Real Insights data (V28 logic, untouched). 401 NEEDS_RECONNECT / 503 UNAVAILABLE / 400 are passed through exactly as Insights returns them.
    const ins = await igRunInsights(range);
    if (ins.code !== 200 || !ins.body || !ins.body.ok) return res.status(ins.code !== 200 ? ins.code : 503).json(ins.body || { ok: false, status: 'UNAVAILABLE', code: 'upstream_unavailable', reason: 'Instagram Insights are temporarily unavailable. Your session is kept - retry later.' });

    let posts = null, postsErr = null, transient = false;
    try { posts = await igPlanPosts(range); }
    catch (e) {
      if (e.kind === 'reconnect') return res.status(401).json({ ok: false, status: 'NEEDS_RECONNECT', reason: IG_NEEDS_RECONNECT_REASON, code: 'needs_reconnect_instagram_insights' });
      transient = (e.kind === 'transient');
      postsErr = transient ? IG_TRANSIENT_REASON : (e.message || 'Instagram API does not provide the media list for this account');
    }
    const built = igBuildContentPlan(range, ins.body, posts, postsErr, Date.now());
    const body = {
      ok: true,
      source: 'Instagram Graph API (live, read-only) - derived only from real Insights data',
      instagram_id: IG_ID,
      range: { startDate: range.startDate, endDate: range.endDate, days: range.days, max_days: IG_PLAN_MAX_DAYS },
      plan: built.plan,
      inputs: built.inputs,
      generated_at: new Date().toISOString()
    };
    if (!transient) { if (igPlanCache.size >= 20) igPlanCache.delete(igPlanCache.keys().next().value); igPlanCache.set(cacheKey, { t: Date.now(), body: body }); }
    return res.json(body);
  } catch (e) {
    console.log('[IG-CONTENT-PLAN] unexpected error:', e && e.message);
    return res.status(503).json({ ok: false, status: 'UNAVAILABLE', code: 'upstream_unavailable', reason: 'Instagram content plan is temporarily unavailable. Your session is kept - retry later.' });
  }
}
app.get('/api/instagram/content-plan', requireInstagram, handleInstagramContentPlan);
app.get('/api/instagram/content-plan/report', requireInstagram, handleInstagramContentPlan);

// ===== V30 INSTAGRAM CONTENT PLAN SAVE (Postgres) =====
// POST /api/instagram/content-plan/save saves ONLY the JSON that GET /api/instagram/content-plan returned. It generates nothing and invents nothing:
// the body is validated field by field (unknown fields are rejected), only plans with status REAL are accepted, and best_hour / best_day / best_type
// are copied from the real posting history inside that same body (NULL when it is not there).
//   200 = saved (id + generated_at) | 400 = invalid body, nothing saved | 401 NEEDS_RECONNECT = Instagram not connected
//   503 UNAVAILABLE = database unavailable (the plan is NOT saved; the session is never deleted and the connected state is never changed)
// Secrets: the database connection comes from the existing pgPool (process.env.DATABASE_URL). No secret is written in this file or in the table.
const IG_PLAN_SAVE_MAX_BYTES = 200000;
const IG_PLAN_SAVE_TOP_KEYS = ['ok', 'source', 'instagram_id', 'range', 'plan', 'inputs', 'generated_at'];
const IG_PLAN_SAVE_PLAN_KEYS = ['status', 'timezone', 'week', 'posts_count', 'posts', 'note', 'partial'];
const IG_PLAN_SAVE_POST_KEYS = ['day', 'hour', 'type', 'topic', 'reason', 'source', 'order'];
const IG_PLAN_SAVE_POST_FIELDS = ['day', 'hour', 'type', 'topic', 'reason', 'source'];
const IG_PLAN_SAVE_INPUT_KEYS = ['timezone', 'posts_in_range', 'metrics_with_real_values', 'account', 'demographics_top', 'posting_history'];
let igPlanTablePromise = null;

const igSaveIsObj = (x) => x !== null && typeof x === 'object' && !Array.isArray(x);
const igSaveUnknown = (o, allowed) => Object.keys(o).filter(k => !allowed.includes(k));

// Creates the table on first use (CREATE TABLE IF NOT EXISTS). A failure is not remembered, so the next request retries.
function igPlanEnsureTable(){
  if (!igPlanTablePromise) {
    igPlanTablePromise = (async () => {
      await pgPool.query(`CREATE TABLE IF NOT EXISTS instagram_content_plans (
        id BIGSERIAL PRIMARY KEY,
        generated_at TIMESTAMPTZ NOT NULL,
        range_start DATE NOT NULL,
        range_end DATE NOT NULL,
        best_hour SMALLINT NULL CHECK (best_hour BETWEEN 0 AND 23),
        best_day TEXT NULL,
        best_type TEXT NULL,
        plan_json JSONB NOT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      )`);
      // the same plan (same generated_at and range) is stored once: saving it again returns the existing row
      await pgPool.query(`CREATE UNIQUE INDEX IF NOT EXISTS uq_instagram_content_plans_generated_range ON instagram_content_plans (generated_at, range_start, range_end)`);
    })().catch((e) => { igPlanTablePromise = null; throw e; });
  }
  return igPlanTablePromise;
}

// Validates the body against the shape GET /api/instagram/content-plan returns. Returns { error } or { clean, meta }.
function igPlanValidateSaveBody(b){
  if (!igSaveIsObj(b)) return { error: 'Body must be the JSON object returned by GET /api/instagram/content-plan' };
  const unk = igSaveUnknown(b, IG_PLAN_SAVE_TOP_KEYS);
  if (unk.length) return { error: 'Unknown field(s) in the body: ' + unk.join(', ') + '. Only the fields returned by GET /api/instagram/content-plan are accepted' };
  if (b.ok !== true) return { error: 'Field "ok" must be true: the body must be a successful GET /api/instagram/content-plan response' };
  if (typeof b.generated_at !== 'string' || !/^\d{4}-\d{2}-\d{2}T/.test(b.generated_at) || isNaN(Date.parse(b.generated_at))) return { error: 'Field "generated_at" is missing or is not an ISO timestamp' };
  if (Date.parse(b.generated_at) > Date.now() + 5 * 60 * 1000) return { error: 'Field "generated_at" is in the future' };
  const rg = b.range;
  if (!igSaveIsObj(rg)) return { error: 'Field "range" is missing' };
  const s = ytParseDate(typeof rg.startDate === 'string' ? rg.startDate : ''), e = ytParseDate(typeof rg.endDate === 'string' ? rg.endDate : '');
  if (!s || !e) return { error: 'Field "range" needs valid startDate and endDate in YYYY-MM-DD format' };
  if (s.getTime() > e.getTime()) return { error: 'range.startDate must be on or before range.endDate' };
  const days = Math.round((e.getTime() - s.getTime()) / 86400000) + 1;
  if (days > IG_PLAN_MAX_DAYS) return { error: 'range is longer than ' + IG_PLAN_MAX_DAYS + ' days' };
  if (rg.days !== undefined && rg.days !== days) return { error: 'range.days does not match startDate and endDate' };
  const pl = b.plan;
  if (!igSaveIsObj(pl)) return { error: 'Field "plan" is missing' };
  if (pl.status !== 'REAL') return { error: 'Only a plan with status REAL can be saved. This plan is ' + String(pl.status) + ' (not enough real data), so nothing was saved' };
  const punk = igSaveUnknown(pl, IG_PLAN_SAVE_PLAN_KEYS);
  if (punk.length) return { error: 'Unknown field(s) in plan: ' + punk.join(', ') };
  if (!Array.isArray(pl.posts) || pl.posts.length < 1 || pl.posts.length > 10) return { error: 'plan.posts must be an array of 1 to 10 posts' };
  if (pl.posts_count !== undefined && pl.posts_count !== pl.posts.length) return { error: 'plan.posts_count does not match plan.posts' };
  for (let i = 0; i < pl.posts.length; i++) {
    const p = pl.posts[i];
    if (!igSaveIsObj(p)) return { error: 'plan.posts[' + i + '] must be an object' };
    const kunk = igSaveUnknown(p, IG_PLAN_SAVE_POST_KEYS);
    if (kunk.length) return { error: 'Unknown field(s) in plan.posts[' + i + ']: ' + kunk.join(', ') };
    if (!Number.isInteger(p.order)) return { error: 'plan.posts[' + i + '].order must be an integer' };
    for (const f of IG_PLAN_SAVE_POST_FIELDS) {
      const x = p[f];
      if (!igSaveIsObj(x) || (x.status !== 'REAL' && x.status !== 'UNAVAILABLE')) return { error: 'plan.posts[' + i + '].' + f + ' must be an object with status REAL or UNAVAILABLE' };
      if (x.status === 'UNAVAILABLE' && (typeof x.reason !== 'string' || !x.reason)) return { error: 'plan.posts[' + i + '].' + f + ' is UNAVAILABLE but has no reason' };
      if (x.status === 'REAL' && (x.value === null || x.value === undefined)) return { error: 'plan.posts[' + i + '].' + f + ' is REAL but has no value' };
    }
    if (p.day.date !== undefined && !ytParseDate(String(p.day.date))) return { error: 'plan.posts[' + i + '].day.date is not a valid date' };
  }
  if (b.inputs !== undefined) {
    if (!igSaveIsObj(b.inputs)) return { error: 'Field "inputs" must be an object' };
    const iunk = igSaveUnknown(b.inputs, IG_PLAN_SAVE_INPUT_KEYS);
    if (iunk.length) return { error: 'Unknown field(s) in inputs: ' + iunk.join(', ') };
  }
  if (b.source !== undefined && (typeof b.source !== 'string' || b.source.length > 300)) return { error: 'Field "source" must be a string' };
  if (b.instagram_id !== undefined && typeof b.instagram_id !== 'string' && typeof b.instagram_id !== 'number') return { error: 'Field "instagram_id" must be a string or a number' };
  let clean;
  try { clean = JSON.parse(JSON.stringify(b)); } catch (err) { return { error: 'Body cannot be serialised as JSON' }; }
  if (JSON.stringify(clean).length > IG_PLAN_SAVE_MAX_BYTES) return { error: 'Body is too large (maximum ' + IG_PLAN_SAVE_MAX_BYTES + ' characters)' };
  // best_* are copied from the real posting history of this same body; NULL when it is not there (nothing is computed or guessed)
  const ph = clean.inputs && clean.inputs.posting_history;
  const h0 = ph && Array.isArray(ph.hours) ? ph.hours[0] : null, d0 = ph && Array.isArray(ph.weekdays) ? ph.weekdays[0] : null, t0 = ph && Array.isArray(ph.formats) ? ph.formats[0] : null;
  const meta = {
    generated_at: new Date(clean.generated_at).toISOString(),
    range_start: rg.startDate, range_end: rg.endDate,
    best_hour: (h0 && Number.isInteger(h0.hour) && h0.hour >= 0 && h0.hour <= 23) ? h0.hour : null,
    best_day: (d0 && typeof d0.weekday === 'string' && IG_WEEKDAYS.includes(d0.weekday)) ? d0.weekday : null,
    best_type: (t0 && typeof t0.media_type === 'string' && t0.media_type.length > 0 && t0.media_type.length <= 40) ? t0.media_type : null
  };
  return { clean: clean, meta: meta };
}

// A database error never contains the connection string, but it is redacted anyway; the reason is returned in full (max 300 characters).
function igPlanDbReason(e){
  const m = String((e && e.message) || e || 'unknown error').replace(/postgres(?:ql)?:\/\/[^\s'"]+/gi, '[redacted]').slice(0, 300);
  return 'Postgres is unavailable: ' + m + ' - the plan was NOT saved. Your session is kept - retry later';
}

// 401 NEEDS_RECONNECT when Instagram is not connected; 503 (not 401) when the session check itself cannot reach the database. Nothing is deleted.
async function requireInstagramForPlanSave(req, res, next){
  try {
    if (!(await isValidInstagramSession(req))) return res.status(401).json({ ok: false, status: 'NEEDS_RECONNECT', reason: 'Instagram is not connected. Log in to Instagram again - nothing was saved and no session was deleted', code: 'unauthorized_instagram' });
    return next();
  } catch (e) { return res.status(503).json({ ok: false, status: 'UNAVAILABLE', code: 'storage_degraded', reason: 'Session check failed because the database is unavailable. Your session is kept - retry later. Nothing was saved' }); }
}

async function handleInstagramContentPlanSave(req, res){
  res.set('Cache-Control', 'no-store');
  try {
    const v = igPlanValidateSaveBody(req.body);
    if (v.error) return res.status(400).json({ ok: false, status: 'BAD_REQUEST', error: v.error, saved: false });
    if (!pgPool) return res.status(503).json({ ok: false, status: 'UNAVAILABLE', code: 'database_unavailable', reason: 'Postgres is not configured (DATABASE_URL is not set) - the plan was NOT saved. Your session is kept', saved: false });
    const m = v.meta;
    try {
      await igPlanEnsureTable();
      const ins = await pgPool.query(
        `INSERT INTO instagram_content_plans (generated_at, range_start, range_end, best_hour, best_day, best_type, plan_json)
         VALUES ($1::timestamptz, $2::date, $3::date, $4, $5, $6, $7::jsonb)
         ON CONFLICT (generated_at, range_start, range_end) DO NOTHING
         RETURNING id, generated_at`,
        [m.generated_at, m.range_start, m.range_end, m.best_hour, m.best_day, m.best_type, JSON.stringify(v.clean)]);
      let row = ins.rows && ins.rows[0], already = false;
      if (!row) { // the same plan was saved before: return the existing row instead of a duplicate
        const ex = await pgPool.query(`SELECT id, generated_at FROM instagram_content_plans WHERE generated_at = $1::timestamptz AND range_start = $2::date AND range_end = $3::date`, [m.generated_at, m.range_start, m.range_end]);
        row = ex.rows && ex.rows[0]; already = true;
      }
      if (!row) throw new Error('the database did not return the saved row');
      return res.json({ ok: true, status: 'SAVED', saved: true, already_saved: already, id: Number(row.id), generated_at: new Date(row.generated_at).toISOString(),
        range: { startDate: m.range_start, endDate: m.range_end }, best_hour: m.best_hour, best_day: m.best_day, best_type: m.best_type, table: 'instagram_content_plans' });
    } catch (e) {
      console.log('[IG-PLAN-SAVE] database error (no secrets):', igPlanDbReason(e));
      return res.status(503).json({ ok: false, status: 'UNAVAILABLE', code: 'database_unavailable', reason: igPlanDbReason(e), pg_code: (e && e.code) ? String(e.code) : undefined, saved: false });
    }
  } catch (e) {
    console.log('[IG-PLAN-SAVE] unexpected error:', e && e.message);
    return res.status(503).json({ ok: false, status: 'UNAVAILABLE', code: 'upstream_unavailable', reason: 'The plan could not be saved right now - it was NOT saved. Your session is kept - retry later', saved: false });
  }
}
// Invalid JSON / body too large are detected by express.json() before the route: answer 400 with the reason (nothing is saved).
function igPlanSaveBodyError(err, req, res, next){
  if (err && (err.type === 'entity.parse.failed' || err.type === 'entity.too.large')) return res.status(400).json({ ok: false, status: 'BAD_REQUEST', saved: false, error: err.type === 'entity.too.large' ? 'Body is too large (maximum 100 KB)' : 'Body is not valid JSON' });
  return next(err);
}
app.post('/api/instagram/content-plan/save', requireInstagramForPlanSave, requireCSRF, handleInstagramContentPlanSave);
app.use('/api/instagram/content-plan/save', igPlanSaveBodyError);

// ===== V31 COMPETITOR TRACKING (Postgres, REAL public data only) =====
// Endpoints (a valid dashboard session is required: Instagram, YouTube or TikTok; POST / DELETE also need the CSRF header like every other write):
//   POST   /api/competitors/add             { handle, platform }  max 3 competitors in total
//   GET    /api/competitors/list            competitors + their latest snapshot (null when none: nothing is invented)
//   DELETE /api/competitors/:id             deletes the competitor and (ON DELETE CASCADE) its snapshots
//   POST   /api/competitors/:id/refresh     fetches fresh PUBLIC data and stores one snapshot
// YouTube: Data API v3 channels.list (forHandle or id) with the existing read-only OAuth token (youtube.readonly).
// Instagram: Graph API business_discovery, only if the existing token allows it; otherwise an UNAVAILABLE snapshot "Business Discovery not available".
// RULES: never scrape, never guess, never store 0 as a guess (a number is an integer returned by the API, otherwise NULL).
//   A temporary upstream error (5xx, rate limit, network) answers 503 and stores NO snapshot; a missing connection answers 401 and stores NO snapshot.
//   No error ever deletes a session or changes the connected state. Every error is JSON: { ok:false, error, reason }.
const COMPETITORS_MAX = 3;
const COMPETITOR_PLATFORMS = ['youtube', 'instagram'];
const COMP_INT_MAX = 2147483647;
let competitorsTablesPromise = null;

// Creates both tables on first use (CREATE TABLE IF NOT EXISTS). A failure is not remembered, so the next request retries.
function competitorsEnsureTables(){
  if (!competitorsTablesPromise) {
    competitorsTablesPromise = (async () => {
      await pgPool.query(`CREATE TABLE IF NOT EXISTS competitors (
        id SERIAL PRIMARY KEY,
        handle TEXT NOT NULL,
        platform TEXT NOT NULL CHECK (platform IN ('youtube','instagram')),
        created_at TIMESTAMPTZ DEFAULT NOW(),
        UNIQUE (handle, platform)
      )`);
      await pgPool.query(`CREATE TABLE IF NOT EXISTS competitor_snapshots (
        id SERIAL PRIMARY KEY,
        competitor_id INTEGER REFERENCES competitors(id) ON DELETE CASCADE,
        followers_count INTEGER NULL,
        media_count INTEGER NULL,
        source TEXT,
        status TEXT CHECK (status IN ('REAL','UNAVAILABLE')),
        reason TEXT NULL,
        fetched_at TIMESTAMPTZ DEFAULT NOW()
      )`);
      await pgPool.query(`CREATE INDEX IF NOT EXISTS idx_competitor_snapshots_latest ON competitor_snapshots (competitor_id, fetched_at DESC, id DESC)`);
    })().catch((e) => { competitorsTablesPromise = null; throw e; });
  }
  return competitorsTablesPromise;
}

const compFail = (res, code, error, reason, extra) => res.status(code).json(Object.assign({ ok: false, error: error, reason: reason }, extra || {}));
function compDbFail(res, e, action){
  const m = String((e && e.message) || e || 'unknown error').replace(/postgres(?:ql)?:\/\/[^\s'"]+/gi, '[redacted]').slice(0, 300);
  console.log('[COMPETITORS] database error (no secrets):', m);
  return compFail(res, 503, 'database_unavailable', 'Postgres is unavailable: ' + m + ' - ' + action + '. Your session is kept - retry later', e && e.code ? { pg_code: String(e.code) } : undefined);
}
// An integer returned by the API, or NULL. Never 0 as a guess.
function compInt(v){
  const n = (typeof v === 'string' && /^\d+$/.test(v)) ? Number(v) : v;
  return (typeof n === 'number' && Number.isInteger(n) && n >= 0 && n <= COMP_INT_MAX) ? n : null;
}
// trim, remove the leading @, lowercase. A YouTube channel id (UC + 22 characters) is case-sensitive, so it keeps its case.
function compNormalizeHandle(raw){
  if (typeof raw !== 'string') return '';
  const h = raw.trim().replace(/^@+/, '').trim();
  return /^UC[0-9A-Za-z_-]{22}$/.test(h) ? h : h.toLowerCase();
}
function compHandleError(handle, platform){
  if (!handle) return 'handle is required (letters, digits, dot, underscore or hyphen, without @)';
  if (platform === 'instagram' && !/^[a-z0-9._]{1,30}$/.test(handle)) return 'Instagram handle must be 1 to 30 characters: letters, digits, dot or underscore';
  if (platform === 'youtube' && !(/^UC[0-9A-Za-z_-]{22}$/.test(handle) || /^[\p{L}\p{N}._-]{3,30}$/u.test(handle))) return 'YouTube handle must be 3 to 30 characters (letters, digits, dot, underscore, hyphen) or a channel id starting with UC';
  return null;
}
const compIdOf = (req) => { const s = String(req.params.id || ''); const n = /^\d{1,10}$/.test(s) ? Number(s) : NaN; return (Number.isInteger(n) && n >= 1 && n <= COMP_INT_MAX) ? n : null; };

// The existing CSRF check (requireCSRF, unchanged) answers { error, code }. Competitor routes must answer { ok:false, error, reason }, so its answer is converted here.
function requireCSRFForCompetitors(req, res, next){
  let blocked = false;
  const proxy = { status(c) { this._c = c; return this; }, json(b) { blocked = true; return compFail(res, this._c || 403, 'csrf_blocked', String((b && b.error) || 'CSRF check failed') + ' - nothing was changed', { code: b && b.code }); } };
  requireCSRF(req, proxy, function () { if (!blocked) next(); });
}

// Any valid dashboard session (Instagram, YouTube or TikTok). 401 = no session; 503 = the session store is unavailable (nothing is deleted).
async function requireDashboardSessionForCompetitors(req, res, next){
  try {
    const ok = (await isValidInstagramSession(req)) || (await isValidYouTubeSession(req)) || (await isValidSession(req));
    if (!ok) return compFail(res, 401, 'unauthorized', 'No dashboard session. Log in to Instagram, YouTube or TikTok first - nothing was changed', { code: 'unauthorized' });
    return next();
  } catch (e) { return compFail(res, 503, 'storage_degraded', 'Session check failed because the database is unavailable. Your session is kept - retry later. Nothing was changed'); }
}

// ----- YouTube Data API v3 (read-only): structured errors, kind = reconnect | transient | unsupported -----
function compErrObj(kind, message){ const e = new Error(message); e.kind = kind; return e; }
async function compYtGet(path){
  let token;
  try { token = await getValidYouTubeToken(); }
  catch (e) {
    const m = String((e && e.message) || e);
    if (/invalid_grant|revoked|No refresh token|Not connected/i.test(m)) throw compErrObj('reconnect', 'YouTube is not connected or its token is no longer valid - connect YouTube again');
    throw compErrObj('transient', 'YouTube token refresh failed temporarily');
  }
  let last = null;
  for (let attempt = 0; attempt < 3; attempt++) {
    const ac = new AbortController(); const timer = setTimeout(() => ac.abort(), 15000);
    let r;
    try { r = await fetch('https://www.googleapis.com/youtube/v3/' + path, { headers: { Authorization: 'Bearer ' + token }, signal: ac.signal }); }
    catch (e) { clearTimeout(timer); last = compErrObj('transient', 'Network error calling the YouTube Data API'); if (attempt < 2) { await sleep(Math.min(1000 * Math.pow(2, attempt), 4000)); continue; } throw last; }
    clearTimeout(timer);
    let body = null; try { body = await r.json(); } catch (e) { body = null; }
    if (r.ok) return body || {};
    const g = (body && body.error) || {}; const msg = String(g.message || ('HTTP ' + r.status)).slice(0, 300); const why = JSON.stringify(g.errors || []);
    if (r.status === 401) throw compErrObj('reconnect', 'YouTube token is no longer valid - connect YouTube again');
    if (r.status === 429 || r.status >= 500 || (r.status === 403 && /quotaExceeded|rateLimitExceeded|dailyLimitExceeded|userRateLimitExceeded/i.test(why))) {
      last = compErrObj('transient', r.status === 403 ? 'YouTube Data API quota exceeded' : 'YouTube Data API temporary error'); if (attempt < 2 && r.status !== 403) { await sleep(Math.min(1000 * Math.pow(2, attempt), 4000)); continue; } throw last;
    }
    throw compErrObj('unsupported', msg);
  }
  throw last || compErrObj('transient', 'YouTube Data API failed');
}
async function compYouTubeLookup(handle){
  if (!YOUTUBE_STORE.access_token) throw compErrObj('reconnect', 'YouTube is not connected - connect YouTube first');
  const isId = /^UC[0-9A-Za-z_-]{22}$/.test(handle);
  const source = 'YouTube Data API v3 channels.list';
  let d;
  try { d = await compYtGet('channels?part=snippet,statistics&' + (isId ? 'id=' + encodeURIComponent(handle) : 'forHandle=' + encodeURIComponent('@' + handle))); }
  catch (e) {
    // the API refused this lookup (for example an invalid handle): an UNAVAILABLE snapshot with the API's own reason, never a guess
    if (e.kind === 'unsupported') return { status: 'UNAVAILABLE', followers_count: null, media_count: null, source: source, reason: ('YouTube Data API did not return this channel: ' + e.message).slice(0, 400) };
    throw e;
  }
  const it = (d.items || [])[0];
  if (!it) return { status: 'UNAVAILABLE', followers_count: null, media_count: null, source: source, reason: 'YouTube channel not found for this handle' };
  const st = it.statistics || {}; const hidden = st.hiddenSubscriberCount === true;
  const followers = hidden ? null : compInt(st.subscriberCount), media = compInt(st.videoCount);
  let reason = null;
  if (hidden) reason = 'The channel owner hides the subscriber count';
  else if (followers === null) reason = 'YouTube did not return a subscriber count';
  return { status: 'REAL', followers_count: followers, media_count: media, source: source, reason: reason };
}

// ----- Instagram Business Discovery (public Business / Creator accounts, only if the token has the capability) -----
async function compInstagramLookup(handle){
  const source = 'Instagram Graph API business_discovery';
  if (!TOKEN) throw compErrObj('reconnect', 'Instagram access token is not configured on the server');
  let d;
  try { d = await igGraph(`/${IG_ID}?fields=${encodeURIComponent('business_discovery.username(' + handle + '){followers_count,media_count}')}`); }
  catch (e) {
    if (e.kind === 'transient') throw e;
    if (e.kind === 'reconnect') {
      if (e.code === 190 || e.http === 401) throw e; // invalid token -> reconnect, no snapshot
      return { status: 'UNAVAILABLE', followers_count: null, media_count: null, source: source, reason: 'Business Discovery not available' }; // permission / capability missing
    }
    const msg = String(e.message || '');
    if (/nonexisting field|capability|permission|not (available|supported|allowed)|feature/i.test(msg)) return { status: 'UNAVAILABLE', followers_count: null, media_count: null, source: source, reason: 'Business Discovery not available' };
    if (/invalid user|does not exist|not found|cannot find|unable to find|username/i.test(msg)) return { status: 'UNAVAILABLE', followers_count: null, media_count: null, source: source, reason: 'Business Discovery returned no data for this handle (the account does not exist or is not a Business / Creator account)' };
    return { status: 'UNAVAILABLE', followers_count: null, media_count: null, source: source, reason: ('Business Discovery not available: ' + msg).slice(0, 400) };
  }
  const bd = d && d.business_discovery;
  const followers = bd ? compInt(bd.followers_count) : null, media = bd ? compInt(bd.media_count) : null;
  if (!bd || (followers === null && media === null)) return { status: 'UNAVAILABLE', followers_count: null, media_count: null, source: source, reason: 'Business Discovery returned no data for this handle (the account does not exist or is not a Business / Creator account)' };
  return { status: 'REAL', followers_count: followers, media_count: media, source: source, reason: followers === null ? 'Instagram did not return followers_count' : null };
}

// ----- handlers -----
async function handleCompetitorAdd(req, res){
  res.set('Cache-Control', 'no-store');
  try {
    const b = req.body;
    if (b === null || typeof b !== 'object' || Array.isArray(b)) return compFail(res, 400, 'invalid_body', 'Body must be a JSON object: { "handle": "...", "platform": "youtube" | "instagram" }');
    const platform = typeof b.platform === 'string' ? b.platform.trim().toLowerCase() : '';
    if (!COMPETITOR_PLATFORMS.includes(platform)) return compFail(res, 400, 'invalid_platform', "platform must be 'youtube' or 'instagram'");
    const handle = compNormalizeHandle(b.handle);
    const he = compHandleError(handle, platform);
    if (he) return compFail(res, 400, 'invalid_handle', he);
    if (!pgPool) return compFail(res, 503, 'database_unavailable', 'Postgres is not configured (DATABASE_URL is not set) - the competitor was NOT saved. Your session is kept');
    try {
      await competitorsEnsureTables();
      const ex = await pgPool.query('SELECT id FROM competitors WHERE handle = $1 AND platform = $2', [handle, platform]);
      if (ex.rows.length) return compFail(res, 409, 'already_exists', 'This competitor is already tracked', { competitor_id: ex.rows[0].id });
      const cnt = await pgPool.query('SELECT COUNT(*)::int AS n FROM competitors');
      if (cnt.rows[0].n >= COMPETITORS_MAX) return compFail(res, 400, 'max_competitors_reached', 'A maximum of ' + COMPETITORS_MAX + ' competitors can be tracked. Delete one first', { max: COMPETITORS_MAX });
      // the count is checked again inside the INSERT, so two simultaneous requests cannot exceed the maximum
      const ins = await pgPool.query(`INSERT INTO competitors (handle, platform) SELECT $1::text, $2::text WHERE (SELECT COUNT(*) FROM competitors) < $3::int ON CONFLICT (handle, platform) DO NOTHING RETURNING id, handle, platform, created_at`, [handle, platform, COMPETITORS_MAX]);
      if (!ins.rows.length) {
        const again = await pgPool.query('SELECT id FROM competitors WHERE handle = $1 AND platform = $2', [handle, platform]);
        if (again.rows.length) return compFail(res, 409, 'already_exists', 'This competitor is already tracked', { competitor_id: again.rows[0].id });
        return compFail(res, 400, 'max_competitors_reached', 'A maximum of ' + COMPETITORS_MAX + ' competitors can be tracked. Delete one first', { max: COMPETITORS_MAX });
      }
      return res.json({ ok: true, competitor: ins.rows[0] });
    } catch (e) { return compDbFail(res, e, 'the competitor was NOT saved'); }
  } catch (e) { console.log('[COMPETITORS] unexpected error:', e && e.message); return compFail(res, 503, 'upstream_unavailable', 'The competitor could not be added right now. Your session is kept - retry later'); }
}

async function handleCompetitorList(req, res){
  res.set('Cache-Control', 'no-store');
  try {
    if (!pgPool) return compFail(res, 503, 'database_unavailable', 'Postgres is not configured (DATABASE_URL is not set). Your session is kept');
    try {
      await competitorsEnsureTables();
      const q = await pgPool.query(`SELECT c.id, c.handle, c.platform, c.created_at,
          s.id AS snapshot_id, s.followers_count, s.media_count, s.source, s.status, s.reason, s.fetched_at
        FROM competitors c
        LEFT JOIN LATERAL (SELECT * FROM competitor_snapshots WHERE competitor_id = c.id ORDER BY fetched_at DESC, id DESC LIMIT 1) s ON true
        ORDER BY c.id`);
      const competitors = q.rows.map(r => ({ id: r.id, handle: r.handle, platform: r.platform, created_at: r.created_at,
        latest_snapshot: r.snapshot_id === null || r.snapshot_id === undefined ? null : { id: r.snapshot_id, followers_count: r.followers_count, media_count: r.media_count, source: r.source, status: r.status, reason: r.reason, fetched_at: r.fetched_at } }));
      return res.json({ ok: true, count: competitors.length, max: COMPETITORS_MAX, competitors: competitors });
    } catch (e) { return compDbFail(res, e, 'the list could not be read'); }
  } catch (e) { console.log('[COMPETITORS] unexpected error:', e && e.message); return compFail(res, 503, 'upstream_unavailable', 'The competitors list is temporarily unavailable. Your session is kept - retry later'); }
}

async function handleCompetitorDelete(req, res){
  res.set('Cache-Control', 'no-store');
  try {
    const id = compIdOf(req);
    if (id === null) return compFail(res, 400, 'invalid_id', 'The competitor id must be a positive integer');
    if (!pgPool) return compFail(res, 503, 'database_unavailable', 'Postgres is not configured (DATABASE_URL is not set) - nothing was deleted. Your session is kept');
    try {
      await competitorsEnsureTables();
      const d = await pgPool.query('DELETE FROM competitors WHERE id = $1 RETURNING id, handle, platform', [id]); // snapshots are removed by ON DELETE CASCADE
      if (!d.rows.length) return compFail(res, 404, 'not_found', 'No competitor with this id');
      return res.json({ ok: true, deleted: d.rows[0] });
    } catch (e) { return compDbFail(res, e, 'nothing was deleted'); }
  } catch (e) { console.log('[COMPETITORS] unexpected error:', e && e.message); return compFail(res, 503, 'upstream_unavailable', 'The competitor could not be deleted right now. Your session is kept - retry later'); }
}

async function handleCompetitorRefresh(req, res){
  res.set('Cache-Control', 'no-store');
  try {
    const id = compIdOf(req);
    if (id === null) return compFail(res, 400, 'invalid_id', 'The competitor id must be a positive integer');
    if (!pgPool) return compFail(res, 503, 'database_unavailable', 'Postgres is not configured (DATABASE_URL is not set) - no snapshot was saved. Your session is kept');
    let comp;
    try {
      await competitorsEnsureTables();
      const q = await pgPool.query('SELECT id, handle, platform, created_at FROM competitors WHERE id = $1', [id]);
      comp = q.rows[0];
    } catch (e) { return compDbFail(res, e, 'no snapshot was saved'); }
    if (!comp) return compFail(res, 404, 'not_found', 'No competitor with this id');
    let snap;
    try { snap = comp.platform === 'youtube' ? await compYouTubeLookup(comp.handle) : await compInstagramLookup(comp.handle); }
    catch (e) {
      if (e.kind === 'reconnect') return compFail(res, 401, 'needs_reconnect', e.message + ' - no snapshot was saved and no session was deleted', { platform: comp.platform });
      if (e.kind === 'transient') return compFail(res, 503, 'upstream_unavailable', (e.message || 'Temporary upstream error') + ' - no snapshot was saved. Your session is kept - retry later', { platform: comp.platform });
      throw e;
    }
    try {
      const ins = await pgPool.query(`INSERT INTO competitor_snapshots (competitor_id, followers_count, media_count, source, status, reason)
        VALUES ($1, $2, $3, $4, $5, $6) RETURNING id, competitor_id, followers_count, media_count, source, status, reason, fetched_at`,
        [comp.id, snap.followers_count, snap.media_count, snap.source, snap.status, snap.reason]);
      return res.json({ ok: true, competitor: comp, snapshot: ins.rows[0] });
    } catch (e) { return compDbFail(res, e, 'the snapshot was NOT saved'); }
  } catch (e) { console.log('[COMPETITORS] unexpected error:', e && e.message); return compFail(res, 503, 'upstream_unavailable', 'The competitor could not be refreshed right now. Your session is kept - retry later'); }
}

app.post('/api/competitors/add', requireDashboardSessionForCompetitors, requireCSRFForCompetitors, handleCompetitorAdd);
app.get('/api/competitors/list', requireDashboardSessionForCompetitors, handleCompetitorList);
app.delete('/api/competitors/:id', requireDashboardSessionForCompetitors, requireCSRFForCompetitors, handleCompetitorDelete);
app.post('/api/competitors/:id/refresh', requireDashboardSessionForCompetitors, requireCSRFForCompetitors, handleCompetitorRefresh);
// invalid JSON / body too large are detected by express.json() before the routes: answer JSON { error, reason } (nothing is changed)
app.use('/api/competitors', (err, req, res, next) => {
  if (err && (err.type === 'entity.parse.failed' || err.type === 'entity.too.large')) return compFail(res, 400, 'invalid_body', err.type === 'entity.too.large' ? 'Body is too large (maximum 100 KB)' : 'Body is not valid JSON');
  return next(err);
});

// ===== V23 INTELLIGENCE - Real data only, NEVER fake numbers =====
// Helper: safe number
function v23Num(v, def=0){ const n = Number(v); return Number.isFinite(n) ? n : def; }
function v23Unavailable(platform, metric, reason){ return { available:false, platform, metric, reason, transparency:'Real API does not provide this metric - returned as Unavailable, not estimated' }; }
// Middleware: at least one valid session (any platform) - for cross-platform overview
async function requireAnySession(req, res, next){
  try {
    const c = parseCookies(req);
    let ok = false;
    if (c['yusef_session']) { try { if (await isValidSession(req)) ok = true; } catch(e){ return res.status(503).json({ error:'storage_degraded: Session check failed - DB unavailable', code:'storage_degraded' }); } }
    if (!ok && c['ig_session']) { try { if (await isValidInstagramSession(req)) ok = true; } catch(e){ return res.status(503).json({ error:'storage_degraded: Session check failed - DB unavailable', code:'storage_degraded' }); } }
    if (!ok && c['yt_session']) { try { if (await isValidYouTubeSession(req)) ok = true; } catch(e){ return res.status(503).json({ error:'storage_degraded: Session check failed - DB unavailable', code:'storage_degraded' }); } }
    if (!ok) return res.status(401).json({ error:'Unauthorized - login to at least one platform first', code:'unauthorized_any' });
    return next();
  } catch(e){ return res.status(503).json({ error:'storage_degraded: Session check failed', code:'storage_degraded' }); }
}
// --- Overview: what is happening, per platform, real data only ---
app.get('/api/intelligence/overview', requireAnySession, async (req, res) => {
  const out = { ok:true, version:'V23', generated_at: new Date().toISOString(), platforms:{}, questions:{ what:'', why:'', next:'' } };
  // Instagram
  try {
    if (TOKEN) {
      const prof = await fbFetch(`/${IG_ID}?fields=id,username,name,followers_count,follows_count,media_count,profile_picture_url`);
      out.platforms.instagram = { connected:true, username:prof.username||null, followers_count:v23Num(prof.followers_count), follows_count:v23Num(prof.follows_count), media_count:v23Num(prof.media_count), source:'Live Instagram Graph API', transparency:'Real' };
    } else out.platforms.instagram = { connected:false, reason:'INSTAGRAM_ACCESS_TOKEN not configured' };
  } catch(e){ out.platforms.instagram = { connected:null, available:false, reason:e.message, transparency:'Unavailable - API error, not estimated' }; }
  // TikTok
  try {
    if (TIKTOK_STORE.access_token) {
      const p = await tiktokApi('user/info/?fields=open_id,union_id,avatar_url,display_name,follower_count,following_count,likes_count,video_count');
      const d = p.data && p.data.user ? p.data.user : p.data || {};
      out.platforms.tiktok = { connected:true, display_name:d.display_name||null, follower_count:v23Num(d.follower_count), following_count:v23Num(d.following_count), likes_count:v23Num(d.likes_count), video_count:v23Num(d.video_count), source:'Live TikTok API', transparency:'Real' };
    } else out.platforms.tiktok = { connected:false, reason:'No TikTok token' };
  } catch(e){ out.platforms.tiktok = { connected:null, available:false, reason:e.message, transparency:'Unavailable - API error, not estimated' }; }
  // YouTube
  try {
    if (YOUTUBE_STORE.access_token) {
      const ch = await youtubeApi('channels?part=snippet,statistics&mine=true');
      const c = (ch.items && ch.items[0]) || null;
      if (c) out.platforms.youtube = { connected:true, title:c.snippet?.title||null, subscriber_count:v23Num(c.statistics?.subscriberCount), video_count:v23Num(c.statistics?.videoCount), view_count:v23Num(c.statistics?.viewCount), source:'Live YouTube Data API v3', transparency:'Real' };
      else out.platforms.youtube = { connected:false, reason:'No channel found' };
    } else out.platforms.youtube = { connected:false, reason:'No YouTube token' };
  } catch(e){ out.platforms.youtube = { connected:null, available:false, reason:e.message, transparency:'Unavailable - API error, not estimated' }; }
  out.questions.what = 'Overview built from live profile data only. No estimated numbers.';
  out.questions.why = 'Each platform shows only what its real API returned. Unavailable means API did not provide it.';
  out.questions.next = 'Check Content and Retention for per-video performance, then Strategy for next actions.';
  res.json(out);
});
// --- Content: per-video / per-media real performance ---
app.get('/api/intelligence/content', requireAnySession, async (req, res) => {
  const platform = String(req.query.platform || 'all').toLowerCase();
  const out = { ok:true, version:'V23', platform, items:[], unavailable:[] };
  if (platform==='instagram' || platform==='all') {
    try {
      if (TOKEN) { const m = await fbFetch(`/${IG_ID}/media?fields=id,caption,media_type,media_url,permalink,timestamp,like_count,comments_count&limit=25`); (m.data||[]).forEach(x=>out.items.push({ platform:'instagram', id:x.id, caption:x.caption||'', media_type:x.media_type||null, permalink:x.permalink||null, timestamp:x.timestamp||null, like_count:v23Num(x.like_count), comments_count:v23Num(x.comments_count), source:'Live Instagram' })); }
      else out.unavailable.push(v23Unavailable('instagram','media','INSTAGRAM_ACCESS_TOKEN not configured'));
    } catch(e){ out.unavailable.push(v23Unavailable('instagram','media',e.message)); }
  }
  if (platform==='youtube' || platform==='all') {
    try {
      if (YOUTUBE_STORE.access_token) {
        let cid = YOUTUBE_STORE.channel_id;
        if (!cid) { const ch = await youtubeApi('channels?part=id&mine=true'); cid = ch.items?.[0]?.id; }
        if (cid) {
          const s = await youtubeApi('search?part=snippet&channelId='+encodeURIComponent(cid)+'&maxResults=20&order=date&type=video');
          const ids = (s.items||[]).map(it=>it.id?.videoId).filter(Boolean);
          if (ids.length) { const v = await youtubeApi('videos?part=snippet,statistics&id='+encodeURIComponent(ids.join(','))); (v.items||[]).forEach(x=>out.items.push({ platform:'youtube', id:x.id, title:x.snippet?.title||'', publishedAt:x.snippet?.publishedAt||null, viewCount:v23Num(x.statistics?.viewCount), likeCount:v23Num(x.statistics?.likeCount), commentCount:v23Num(x.statistics?.commentCount), source:'Live YouTube' })); }
        }
      } else out.unavailable.push(v23Unavailable('youtube','videos','No YouTube token'));
    } catch(e){ out.unavailable.push(v23Unavailable('youtube','videos',e.message)); }
  }
  if (platform==='tiktok' || platform==='all') {
    // TikTok video.list requires POST /api/tiktok/videos in V22.1 - here we expose GET availability, not fake list
    out.unavailable.push({ available:false, platform:'tiktok', metric:'videos', reason:'TikTok video list is POST /api/tiktok/videos with pagination - use that endpoint for real list. This endpoint does not invent videos.', transparency:'Real - use POST endpoint' });
  }
  res.json(out);
});
// --- Audience: only what APIs provide ---
app.get('/api/intelligence/audience', requireAnySession, async (req, res) => {
  res.json({ ok:true, version:'V23', audience:{
    instagram: v23Unavailable('instagram','demographics','Instagram Graph API v21 does not provide demographics via this token - returned as Unavailable, not estimated'),
    tiktok: v23Unavailable('tiktok','demographics','TikTok Research API does not provide demographics via user.info - returned as Unavailable'),
    youtube: v23Unavailable('youtube','demographics','YouTube Data API v3 does not provide demographics - requires YouTube Analytics API + approval - returned as Unavailable'),
    note:'Follower counts are in /api/intelligence/overview. Demographics are intentionally Unavailable, not guessed.'
  }});
});
// --- Retention & Viral: computed from real view/like/comment only ---
app.get('/api/intelligence/retention', requireAnySession, async (req, res) => {
  const out = { ok:true, version:'V23', retention:{}, viral:{}, note:'Retention is computed from real view/like/comment ratios only. Watch-time retention requires Analytics APIs and is Unavailable.' };
  try {
    if (YOUTUBE_STORE.access_token) {
      let cid = YOUTUBE_STORE.channel_id;
      if (!cid) { const ch = await youtubeApi('channels?part=id&mine=true'); cid = ch.items?.[0]?.id; }
      if (cid) {
        const s = await youtubeApi('search?part=snippet&channelId='+encodeURIComponent(cid)+'&maxResults=20&order=date&type=video');
        const ids = (s.items||[]).map(it=>it.id?.videoId).filter(Boolean);
        if (ids.length) {
          const v = await youtubeApi('videos?part=snippet,statistics&id='+encodeURIComponent(ids.join(',')));
          const scored = (v.items||[]).map(x=>{ const views=v23Num(x.statistics?.viewCount,0); const likes=v23Num(x.statistics?.likeCount,0); const comments=v23Num(x.statistics?.commentCount,0); const engagement = views>0 ? (likes+comments)/views : 0; return { id:x.id, title:x.snippet?.title||'', views, likes, comments, engagement_rate:engagement, source:'Live YouTube' }; }).sort((a,b)=>b.engagement_rate-a.engagement_rate);
          out.viral.youtube_top_by_engagement = scored.slice(0,5);
          out.retention.youtube_engagement_rate_avg = scored.length ? scored.reduce((a,b)=>a+b.engagement_rate,0)/scored.length : 0;
        }
      }
    } else out.viral.youtube = v23Unavailable('youtube','retention','No YouTube token');
  } catch(e){ out.retention.youtube = v23Unavailable('youtube','retention',e.message); }
  out.retention.watch_time = v23Unavailable('all','watch_time_retention','Watch-time retention requires YouTube Analytics API / TikTok Analytics API - not available via current scopes - Unavailable, not estimated');
  res.json(out);
});
// --- Trends: NO fake trends. Returns Unavailable until a real trends source is configured ---
app.get('/api/intelligence/trends', requireAnySession, async (req, res) => {
  res.json({ ok:true, version:'V23', trends:[], available:false, reason:'Global Trend Radar has no real trends source configured yet. TikTok/YouTube/Instagram do not provide a public global trends API via current tokens. Returning empty + Unavailable is correct - do NOT show fake trends.', transparency:'No fake trends', next:'Configure TikTok Research API trends or YouTube mostPopular (region) to enable real trends.' });
});
// --- Competitor: NO fake competitors ---
app.get('/api/intelligence/competitor', requireAnySession, async (req, res) => {
  res.json({ ok:true, version:'V23', competitors:[], available:false, reason:'Competitor comparison requires explicit competitor handles + their public APIs. No competitor is invented. Add a competitor handle in Frontend to query its public profile.', transparency:'No fake competitors' });
});
// --- Strategy: rule-based from real overview/content, not LLM hallucination ---
app.get('/api/intelligence/strategy', requireAnySession, async (req, res) => {
  const actions = [];
  // Strategy is derived from real counts in overview - if overview unavailable, strategy says so, not invents.
  actions.push({ priority:1, action:'Publish consistently, then measure real engagement in Content tab. Strategy without real Content data is a guess.', based_on:'Real Content data', source:'V23 rule' });
  actions.push({ priority:2, action:'Double down on the top 3 videos by engagement in Retention tab - they are proven with your audience.', based_on:'Retention / engagement_rate from real YouTube data', source:'V23 rule' });
  actions.push({ priority:3, action:'Document Toorela journey: one behind-the-scenes post per week, because global audience grows on story, not only numbers.', based_on:'Toorela journey goal', source:'V23 rule' });
  res.json({ ok:true, version:'V23', strategy:{ what:'Next 3 actions from real data only', why:'No fake predictions', next:'Re-check after next 5 posts, compare engagement before/after', actions }, transparency:'Rule-based, not LLM-generated predictions' });
});
// --- Planner: weekly plan template from real strategy, user edits it ---
app.get('/api/intelligence/planner', requireAnySession, async (req, res) => {
  res.json({ ok:true, version:'V23', planner:{ week:'This week', days:[
    { day:'Mon', task:'Publish 1 main video (YouTube or TikTok)', based_on:'Consistency rule' },
    { day:'Tue', task:'1 behind-the-scenes Toorela story (Instagram)', based_on:'Toorela journey' },
    { day:'Wed', task:'Check Content tab: which post got most real engagement?', based_on:'Real data' },
    { day:'Thu', task:'Reply to all real comments from last 3 days', based_on:'Retention rule' },
    { day:'Fri', task:'Publish 1 short (TikTok / YouTube Short)', based_on:'Consistency rule' },
    { day:'Sat', task:'Review Retention tab, keep top format', based_on:'Real data' },
    { day:'Sun', task:'Plan next week from real numbers, not guesses', based_on:'Real data' },
  ], note:'Planner is a template. It does not claim AI scheduled posts. User edits it.' }});
});
// --- Growth Command Center: single summary from overview + retention ---
app.get('/api/intelligence/growth', requireAnySession, async (req, res) => {
  res.json({ ok:true, version:'V23', growth:{ command:'Check Overview for what happened, Content for what worked, Retention for what to repeat, Strategy for next 3 actions.', sections:['overview','content','retention','strategy','planner'], note:'Growth is a view over real endpoints, not a separate fake metric.' }});
});


const PORT = process.env.PORT || 3000;
// Fail-fast BEFORE listen (V21.3): validate Postgres + encryption key FIRST, only then listen.
// If validation fails in Production, server does NOT start listening at all.
(async () => {
  await validateBootConfig();
  await loadTokenOnBoot();
  await loadYouTubeTokenOnBoot();
  app.listen(PORT, () => { console.log(`Backend V31 Competitor Tracking running on ${PORT} | DB: ${pgPool ? 'Postgres (mandatory)' : 'Memory fallback (local-dev only)'} | CORS: ${ALLOWED_ORIGINS.join(', ')} | Session Auth: TikTok=yusef_session, Instagram=ig_session, YouTube=yt_session (separate)`); });
})();
