// OmegaQuiz Employee — live quiz server
// Express + WebSocket. Single in-memory game (one quiz at a time).

const path = require('path');
const fs = require('fs');

// ----------------------------------------------------------------------------
// .env loader (dependency-free).
// Loads ./.env (or $DOTENV_PATH) into process.env at startup. Existing env
// vars always win — actual environment > .env file > built-in defaults. This
// runs BEFORE any process.env read elsewhere in the file, so it must be at
// the top.
// ----------------------------------------------------------------------------
function loadDotenv(envPath) {
  envPath = envPath || process.env.DOTENV_PATH || path.join(__dirname, '.env');
  let text;
  try { text = fs.readFileSync(envPath, 'utf8'); }
  catch { return { loaded: false, path: envPath, count: 0 }; }
  let count = 0;
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    // KEY=value, allow optional "export " prefix and trailing inline # comments.
    const m = line.match(/^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/);
    if (!m) continue;
    const key = m[1];
    let val = m[2];
    // Strip surrounding single or double quotes.
    if (val.length >= 2 && ((val[0] === '"' && val[val.length-1] === '"') ||
                            (val[0] === "'" && val[val.length-1] === "'"))) {
      val = val.slice(1, -1);
    } else {
      // Strip inline comments only when unquoted (so URLs with #fragments stay intact when quoted).
      const hashAt = val.indexOf(' #');
      if (hashAt >= 0) val = val.slice(0, hashAt);
      val = val.trim();
    }
    // Process env wins — never clobber values the operator set explicitly.
    if (process.env[key] === undefined) {
      process.env[key] = val;
      count++;
    }
  }
  return { loaded: true, path: envPath, count };
}
const DOTENV_RESULT = loadDotenv();

const express = require('express');
const http = require('http');
const crypto = require('crypto');
const net = require('net');
const zlib = require('zlib');
const { WebSocketServer } = require('ws');
const QRCode = require('qrcode');
const { QUESTIONS: DEFAULT_QUESTIONS, BONUS_QUESTIONS: DEFAULT_BONUS } = require('./questions');

const app = express();
// Don't advertise the framework on every response.
app.disable('x-powered-by');
app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: false, limit: '64kb' }));
const server = http.createServer(app);
// Cap WS message size at 4 MiB. Question banks with per-question images can
// run several MB once images are inlined as data URIs; 4 MiB covers ~15
// questions at the per-image cap and leaves DoS surface small (admin-only).
const wss = new WebSocketServer({ server, maxPayload: 4 * 1024 * 1024 });
// Everyone except the admin (players, host, unauthenticated visitors) only
// ever sends tiny JSON. Anything bigger than this is dropped unparsed.
const NON_ADMIN_MAX_WS_MESSAGE_BYTES = 16 * 1024;

const PORT = process.env.PORT || 3000;

// Where config.json / questions.json / secrets.json live. Point at a mounted
// volume in production so all three survive restarts.
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');

// ----------------------------------------------------------------------------
// Operator subcommands — `node server.js remint <role>` and
// `node server.js links` — run in a *separate* process against the same
// DATA_DIR as the live server. That shared directory is how they hand the
// running process new credentials without a restart (see "Re-keying" further
// down). Detect them before anything touches disk so the module-load side
// effects that only make sense for a real boot (secret auto-provisioning,
// production fatals, pending-link import) can be skipped. parseStartupArgs
// is a hoisted function declaration, so calling it this early is fine.
// ----------------------------------------------------------------------------
const CLI = require.main === module ? parseStartupArgs(process.argv) : { command: null, commandArgs: [] };

// `fly ssh console` and `docker exec` land you as root while the server runs
// as an unprivileged user. Files a root shell creates in DATA_DIR would be
// unreadable by the server, so a subcommand first becomes whoever owns
// DATA_DIR. No-op when not root or when DATA_DIR itself is root-owned; a
// failure is reported, not fatal (writePrivateJson also chowns as a fallback).
function dropToDataDirOwner(dir) {
  if (typeof process.getuid !== 'function' || process.getuid() !== 0) return;
  try {
    const st = fs.statSync(dir);
    if (st.uid === 0) return;
    process.setgid(st.gid);
    process.setuid(st.uid);
  } catch (e) {
    console.warn(`warning: could not switch to the owner of ${dir}: ${e.message}`);
  }
}
if (CLI.command) dropToDataDirOwner(DATA_DIR);

// --- Tokens / secrets (A01-4 / A02-3) ---
// Use CSPRNG for any auto-generated default. Refuse to start in prod without
// env vars — unless AUTO_PROVISION_SECRETS is enabled, in which case missing
// values are generated once and persisted to DATA_DIR/secrets.json so they
// survive restarts (DATA_DIR must be on a mounted volume for that to hold).
// Env vars ALWAYS win over the file, and env-provided values are never
// written to disk — the file only ever holds values we generated ourselves.
function cryptoToken(prefix) {
  return prefix + '-' + crypto.randomBytes(24).toString('hex');
}
const AUTO_PROVISION_SECRETS =
  ['1', 'true', 'yes', 'on'].includes(String(process.env.AUTO_PROVISION_SECRETS || '').toLowerCase());
const SECRETS_PATH = path.join(DATA_DIR, 'secrets.json');
let storedSecrets = {};
// mtime of the secrets file as last read. reloadSecretsFromDisk() compares
// against it so a `remint` from another process is noticed without polling.
let secretsFileMtimeMs = 0;
function readSecretsFile() {
  const st = fs.statSync(SECRETS_PATH);
  const parsed = JSON.parse(fs.readFileSync(SECRETS_PATH, 'utf8'));
  return { parsed: (parsed && typeof parsed === 'object') ? parsed : {}, mtimeMs: st.mtimeMs };
}
// Private JSON write: 0600, atomic (tmp + rename, so a concurrent reader
// never sees a half-written file), and owned by whoever owns DATA_DIR when
// we happen to be root (see dropToDataDirOwner).
function writePrivateJson(file, obj) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(obj, null, 2) + '\n', { mode: 0o600 });
  try { fs.chmodSync(tmp, 0o600); } catch {}
  matchDataDirOwner(tmp);
  try { fs.renameSync(tmp, file); }
  catch (e) { try { fs.unlinkSync(tmp); } catch {} throw e; }
}
function matchDataDirOwner(file) {
  if (typeof process.getuid !== 'function' || process.getuid() !== 0) return;
  try {
    const st = fs.statSync(DATA_DIR);
    if (st.uid !== 0) fs.chownSync(file, st.uid, st.gid);
  } catch {}
}
function writeSecretsFile(obj) {
  writePrivateJson(SECRETS_PATH, obj);
  try { secretsFileMtimeMs = fs.statSync(SECRETS_PATH).mtimeMs; } catch {}
}
if (AUTO_PROVISION_SECRETS) {
  try {
    const r = readSecretsFile();
    storedSecrets = r.parsed;
    secretsFileMtimeMs = r.mtimeMs;
  } catch { /* first boot — nothing provisioned yet */ }
}

// `let`, not `const`: rotateRecoveryToken / reloadSecretsFromDisk replace
// these at runtime. COOKIE_SECRET stays fixed for the life of the process.
let HOST_TOKEN    = process.env.HOST_TOKEN    || storedSecrets.hostToken    || cryptoToken('host');
let ADMIN_TOKEN   = process.env.ADMIN_TOKEN   || storedSecrets.adminToken   || cryptoToken('admin');
const COOKIE_SECRET = process.env.COOKIE_SECRET || storedSecrets.cookieSecret || crypto.randomBytes(32).toString('hex');

// Which values did this boot invent (vs env var / secrets file)?
const SECRET_GENERATED = {
  host:   !process.env.HOST_TOKEN    && !storedSecrets.hostToken,
  admin:  !process.env.ADMIN_TOKEN   && !storedSecrets.adminToken,
  cookie: !process.env.COOKIE_SECRET && !storedSecrets.cookieSecret,
};
// Ephemeral dev tokens: regenerated every boot, banner prints them.
const TOKENS_AUTO_GENERATED =
  !AUTO_PROVISION_SECRETS && (!process.env.HOST_TOKEN || !process.env.ADMIN_TOKEN);
// Auto-provisioned tokens minted this boot: persisted below, banner prints them once.
const TOKENS_PROVISIONED_THIS_BOOT =
  AUTO_PROVISION_SECRETS && (SECRET_GENERATED.host || SECRET_GENERATED.admin);
// Tokens loaded back from a previous boot's secrets.json.
const TOKENS_FROM_SECRETS_FILE =
  AUTO_PROVISION_SECRETS && !TOKENS_PROVISIONED_THIS_BOOT &&
  (!process.env.HOST_TOKEN || !process.env.ADMIN_TOKEN);

// Subcommands never provision: a `links` / `remint` run on a fresh volume must
// not invent a whole secrets file behind the server's back.
if (AUTO_PROVISION_SECRETS && !CLI.command &&
    (SECRET_GENERATED.host || SECRET_GENERATED.admin || SECRET_GENERATED.cookie)) {
  const toStore = { ...storedSecrets };
  if (SECRET_GENERATED.host)   toStore.hostToken    = HOST_TOKEN;
  if (SECRET_GENERATED.admin)  toStore.adminToken   = ADMIN_TOKEN;
  if (SECRET_GENERATED.cookie) toStore.cookieSecret = COOKIE_SECRET;
  toStore.generatedAt = new Date().toISOString();
  try {
    writeSecretsFile(toStore);
    storedSecrets = toStore;
    console.log(`Auto-provisioned missing secrets → ${SECRETS_PATH}`);
  } catch (err) {
    // If the file can't persist, tokens rotate every restart and recovery
    // sign-in silently breaks. Refuse to run production like that.
    console.error(`FATAL: AUTO_PROVISION_SECRETS is set but ${SECRETS_PATH} is not writable: ${err.message}`);
    if (process.env.NODE_ENV === 'production') process.exit(1);
  }
}

if (process.env.NODE_ENV === 'production' && TOKENS_AUTO_GENERATED && !CLI.command) {
  console.error('FATAL: HOST_TOKEN and ADMIN_TOKEN must be set in production (or set AUTO_PROVISION_SECRETS=true to generate them once and persist under DATA_DIR).');
  process.exit(1);
}
if (process.env.NODE_ENV === 'production' && !AUTO_PROVISION_SECRETS && !process.env.COOKIE_SECRET && !CLI.command) {
  // Without a stable secret every restart invalidates every active session —
  // not catastrophic, but operators expect "deploy a fix" not "log everyone
  // out." Force the env var so the choice is intentional.
  console.error('FATAL: COOKIE_SECRET must be set in production (or set AUTO_PROVISION_SECRETS=true).');
  process.exit(1);
}

// Behind Railway / Render / Fly / nginx, trust X-Forwarded-* for protocol & IP.
//
// TRUST_PROXY env var:
//   - undefined / 'auto' (default) → trust forwarding headers when the socket
//     peer looks like a reverse proxy (loopback, RFC1918, 100.64/10
//     carrier-grade NAT, IPv6 loopback/ULA, or a known Cloudflare edge IP).
//   - '1' / 'true' / 'always' → always trust them (use behind any proxy chain).
//   - '0' / 'false' / 'never' → never trust them (CF check is also disabled).
//   - A positive integer → number of trusted proxy hops + auto behaviour.
//
// Which header wins, and which entry of it, is decided in getClientIp():
// X-Forwarded-For is read from the RIGHT by hop count (every mainstream proxy
// APPENDS the address it accepted, so the leftmost entry is whatever the
// client typed), Fly-Client-IP is preferred on Fly Machines, and
// CF-Connecting-IP only counts when the peer really is a Cloudflare edge.
const TRUST_PROXY_RAW = String(process.env.TRUST_PROXY || 'auto').toLowerCase();
const TRUST_PROXY_MODE =
  ['', 'auto'].includes(TRUST_PROXY_RAW) ? 'auto' :
  ['1', 'true', 'always', 'yes', 'on'].includes(TRUST_PROXY_RAW) ? 'always' :
  ['0', 'false', 'never', 'no', 'off'].includes(TRUST_PROXY_RAW) ? 'never' :
  /^\d+$/.test(TRUST_PROXY_RAW) ? 'auto' :  // numeric hop count → still auto-detect
  'auto';
const TRUST_PROXY_HOPS = /^\d+$/.test(TRUST_PROXY_RAW) ? parseInt(TRUST_PROXY_RAW, 10) :
  TRUST_PROXY_MODE === 'never' ? 0 : 1;
app.set('trust proxy', TRUST_PROXY_HOPS);
// Fly Proxy writes Fly-Client-IP from the connection it accepted, so on a Fly
// Machine the header is authoritative. Anywhere else it is just another
// client-supplied string that Render / Railway / nginx forward untouched, so
// it is only consulted when the process is demonstrably running on Fly.
const RUNNING_ON_FLY = !!(process.env.FLY_APP_NAME || process.env.FLY_MACHINE_ID || process.env.FLY_ALLOC_ID);
const TRUST_PROXY_POLICY = Object.freeze({ mode: TRUST_PROXY_MODE, hops: TRUST_PROXY_HOPS, onFly: RUNNING_ON_FLY });

// Where to fetch the catalogue of sample question packs from. By default this
// uses the bundled samples/manifest.json shipped with the app; set
// SAMPLE_PACKS_URL to a public https:// manifest if you want to publish your
// own catalogue.
const BUNDLED_SAMPLE_PREFIX = 'bundled:samples/';
const SAMPLE_PACKS_URL = process.env.SAMPLE_PACKS_URL
  || (BUNDLED_SAMPLE_PREFIX + 'manifest.json');
const SAMPLE_FETCH_TIMEOUT_MS = 8000;
const SAMPLE_MAX_BYTES = 1024 * 1024;          // 1 MB max payload

const BUNDLED_SAMPLES_DIR = path.join(__dirname, 'samples');

// True when the bundled catalogue is actually on disk. A container image that
// forgot to COPY samples/ boots fine and only fails the moment an admin opens
// "Browse sample packs" — the boot banner uses this to warn up front.
function bundledSamplesAvailable() {
  return fs.existsSync(path.join(BUNDLED_SAMPLES_DIR, 'manifest.json'));
}

function loadBundledSampleJson(url) {
  if (typeof url !== 'string' || !url.startsWith(BUNDLED_SAMPLE_PREFIX)) {
    throw new Error('not a bundled sample URL');
  }
  const name = url.slice(BUNDLED_SAMPLE_PREFIX.length);
  if (!/^[A-Za-z0-9._-]+\.json$/.test(name)) throw new Error('invalid bundled sample path');
  const full = path.join(BUNDLED_SAMPLES_DIR, name);
  let raw;
  try {
    raw = fs.readFileSync(full, 'utf8');
  } catch (e) {
    if (e && e.code === 'ENOENT') {
      // Almost always a deployment that shipped without samples/ (e.g. a
      // Dockerfile that never copied it). Say that plainly instead of
      // surfacing a raw ENOENT + absolute path in the admin UI.
      throw new Error(`bundled sample "${name}" is missing from this deployment — the samples/ directory was not shipped with the app`);
    }
    throw e;
  }
  return JSON.parse(raw);
}
async function fetchSampleJson(url) {
  if (typeof url === 'string' && url.startsWith(BUNDLED_SAMPLE_PREFIX)) {
    return loadBundledSampleJson(url);
  }
  return fetchJsonSafe(url);
}

// Server-side fetch with safety rails. Used only by the sample-packs flow.
//
// Refusals:
//   - non-https scheme (on the initial URL AND every redirect hop)
//   - hostnames pointing at loopback / private IPv4 ranges (basic SSRF guard)
//   - HTTP responses > SAMPLE_MAX_BYTES
//   - responses that don't decode as JSON
//   - more than SAFE_FETCH_MAX_HOPS redirects
//
// Note: admin role is required by the WS handler before this is ever called.
// We handle redirects manually (redirect: 'manual') and re-run the same
// validations on every Location — Node's default 'follow' behaviour will
// happily downgrade https://attacker.example to http://internal-host on a
// 302, which would defeat the SSRF guards above.
const SAFE_FETCH_MAX_HOPS = 3;
function assertSafeFetchUrl(rawUrl) {
  let u;
  try { u = new URL(rawUrl); } catch { throw new Error('invalid URL'); }
  if (u.protocol !== 'https:') throw new Error('only https:// URLs are allowed');
  const host = u.hostname.toLowerCase();
  if (host === 'localhost' || host.endsWith('.local') || host.endsWith('.localhost')) {
    throw new Error('private/loopback hosts are not allowed');
  }
  // Block IPv4 literals in private/loopback ranges. Public IPv4 literals are
  // technically allowed but unusual for a sample-pack source.
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) {
    if (/^(?:127\.|10\.|192\.168\.|169\.254\.|0\.)/.test(host)) {
      throw new Error('loopback / link-local IPs are not allowed');
    }
    const parts = host.split('.').map(Number);
    if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) {
      throw new Error('private IPv4 range not allowed');
    }
  }
  // IPv6 [::1] and friends
  if (host.startsWith('[')) throw new Error('IPv6 literals not allowed in sample URLs');
  return u;
}
async function fetchTextSafe(url) {
  let currentUrl = url;
  let u = assertSafeFetchUrl(currentUrl);
  for (let hop = 0; hop <= SAFE_FETCH_MAX_HOPS; hop++) {
    const ctrl = new AbortController();
    const t = setTimeout(() => ctrl.abort(), SAMPLE_FETCH_TIMEOUT_MS);
    let r;
    try {
      r = await fetch(currentUrl, {
        signal: ctrl.signal,
        redirect: 'manual',
        headers: { Accept: 'application/json, text/csv;q=0.95, text/plain;q=0.9' }
      });
    } finally {
      clearTimeout(t);
    }
    // Manual redirect handling — undici returns status 0 (opaqueredirect) when
    // redirect:'manual' sees a 3xx, but the Node fetch impl exposes 3xx + the
    // Location header. Handle both.
    if ((r.status >= 300 && r.status < 400) || r.type === 'opaqueredirect') {
      if (hop === SAFE_FETCH_MAX_HOPS) throw new Error('too many redirects');
      const loc = r.headers.get('location');
      if (!loc) throw new Error('redirect response missing Location header');
      let nextUrl;
      try { nextUrl = new URL(loc, u.href).href; }
      catch { throw new Error('redirect target is not a valid URL'); }
      // Re-run the SSRF checks before chasing the redirect.
      u = assertSafeFetchUrl(nextUrl);
      currentUrl = nextUrl;
      continue;
    }
    if (!r.ok) throw new Error('HTTP ' + r.status + ' from ' + u.host);
    // Stream-limit the response.
    const reader = r.body.getReader();
    const chunks = [];
    let size = 0;
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > SAMPLE_MAX_BYTES) throw new Error('response exceeds ' + Math.floor(SAMPLE_MAX_BYTES / 1024) + ' KB');
      chunks.push(value);
    }
    const buf = Buffer.concat(chunks.map(c => Buffer.from(c.buffer, c.byteOffset, c.byteLength)));
    return {
      text: buf.toString('utf8'),
      contentType: (r.headers.get('content-type') || '').toLowerCase(),
      url: u.href
    };
  }
  // The loop only exits via return or throw above; this is defensive.
  throw new Error('too many redirects');
}

async function fetchJsonSafe(url) {
  const { text } = await fetchTextSafe(url);
  try { return JSON.parse(text); }
  catch { throw new Error('response was not valid JSON'); }
}

// Mutable in-memory copies of the questions (admin can edit).
//
// Empty-start policy: the server boots with no questions. An admin must
// import a CSV, paste JSON, manually add questions, or click "Load sample
// questions" before a game can begin. This keeps the tool generic — the
// included `questions.js` bank is now an opt-in sample, not a default.
//
// Persistence: once questions are loaded (any path), we write them to
// data/questions.json so they survive restarts. Path is configurable via
// DATA_DIR.
let questions = [];
let bonusQuestions = [];
// Question timer bounds (declared before the bank loads at boot: the
// sanitiser reads them) 
// (branding.questionSeconds and a question's own
// `seconds`). 0 means no timer.
const QUESTION_SECONDS_MIN = 5;
const QUESTION_SECONDS_MAX = 600;
const QUESTIONS_PATH = path.join(DATA_DIR, 'questions.json');
// Read by sanitizeQuestionImage, which runs from the boot-time load below, so
// they must be declared before it. Declared further down they were still
// uninitialised at boot: any saved bank with an image threw, and the server
// came back from every restart with an empty bank.
const QUESTION_IMAGE_MAX_BYTES = 256 * 1024;
const QUESTION_IMAGE_MIME_ALLOW = ['image/png', 'image/jpeg', 'image/webp', 'image/svg+xml'];
function loadQuestionsFromDisk() {
  try {
    const raw = fs.readFileSync(QUESTIONS_PATH, 'utf8');
    const parsed = JSON.parse(raw);
    return normalizeQuestionBank(parsed, { label: 'saved question bank' });
  } catch (e) {
    // Missing or corrupt — fall back to the empty state. Admin can re-import.
    // A file that exists but will not load is worth saying so: the boot
    // banner only shows an empty bank. (Plain console: logJson is not
    // initialised yet when this runs at boot.)
    if (e.code !== 'ENOENT') console.warn(`Saved question bank ${QUESTIONS_PATH} could not be loaded (${e.message}); starting with an empty bank.`);
    return { main: [], bonus: [] };
  }
}
// Atomic UTF-8 file write (tmp + rename) with cleanup if either write or rename fails.
function writeFileAtomic(file, content) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.${process.pid}.tmp`;
  try {
    fs.writeFileSync(tmp, content, 'utf8');
    matchDataDirOwner(tmp);
    fs.renameSync(tmp, file);
  } catch (e) {
    try { fs.unlinkSync(tmp); } catch {}
    throw e;
  }
}

// Content-addressed in-memory cache of decoded question images, served via
// GET /media/q/:hash so live WebSocket snapshots carry a 40-byte URL instead
// of repeating 256 KB base64 strings across every phone and screen.
// Keyed with HMAC(COOKIE_SECRET, dataUri) so hashes are stable across restarts
// with a persistent COOKIE_SECRET while preventing unauthenticated membership probes.
let questionMediaByHash = new Map(); // hash -> { mime, raw, gzip, etag }
let questionMediaUrlByUri = new Map(); // dataUri -> '/media/q/<hash>'
function refreshQuestionMediaIndex() {
  const nextByHash = new Map();
  const nextUrlByUri = new Map();
  const indexOne = q => {
    if (!q || typeof q.image !== 'string' || !q.image) return;
    if (nextUrlByUri.has(q.image)) return;
    const prevUrl = questionMediaUrlByUri.get(q.image);
    if (prevUrl) {
      const prevHash = prevUrl.slice('/media/q/'.length);
      const prevEntry = questionMediaByHash.get(prevHash);
      if (prevEntry) {
        nextByHash.set(prevHash, prevEntry);
        nextUrlByUri.set(q.image, prevUrl);
        return;
      }
    }
    const m = q.image.match(/^data:([a-z0-9.+/-]+);base64,([A-Za-z0-9+/=]+)$/i);
    if (!m) return;
    const mime = m[1].toLowerCase();
    if (!QUESTION_IMAGE_MIME_ALLOW.includes(mime)) return;
    const hash = crypto.createHmac('sha256', COOKIE_SECRET).update(q.image).digest('hex').slice(0, 32);
    let entry = nextByHash.get(hash) || questionMediaByHash.get(hash);
    if (!entry) {
      const raw = Buffer.from(m[2], 'base64');
      const gzip = mime === 'image/svg+xml' ? zlib.gzipSync(raw, { level: 6 }) : null;
      entry = { mime, raw, gzip, etag: 'W/"' + hash + '"' };
    }
    nextByHash.set(hash, entry);
    nextUrlByUri.set(q.image, '/media/q/' + hash);
  };
  questions.forEach(indexOne);
  bonusQuestions.forEach(indexOne);
  questionMediaByHash = nextByHash;
  questionMediaUrlByUri = nextUrlByUri;
}
function questionImageUrl(q) {
  if (!q || !q.image) return '';
  return questionMediaUrlByUri.get(q.image) || q.image;
}
function saveQuestionsToDisk() {
  refreshQuestionMediaIndex();
  try {
    writeFileAtomic(QUESTIONS_PATH, JSON.stringify({ main: questions, bonus: bonusQuestions }, null, 2));
  } catch (e) {
    logJson('warn', 'failed to persist questions', { error: e.message });
  }
}
{
  const loaded = loadQuestionsFromDisk();
  questions = loaded.main;
  bonusQuestions = loaded.bonus;
  refreshQuestionMediaIndex();
}

// ----------------------------------------------------------------------------
// Pack library — saved question banks under DATA_DIR/packs/<id>.json, so a
// session can keep several sets and switch between them without losing any.
// A pack file is { id, title, tagline, category, auto, savedAt, updatedAt,
// main, bonus }. Before a load or a clear replaces the live bank, the bank
// is snapshotted as an automatic pack (the last PACK_AUTO_KEEP are kept).
// ----------------------------------------------------------------------------
const PACKS_DIR = path.join(DATA_DIR, 'packs');
const PACK_ID_RE = /^[a-z0-9][a-z0-9-]{0,59}$/;
const PACK_TITLE_MAX = 80;
const PACK_AUTO_KEEP = 5;
function packText(v, max) {
  return typeof v === 'string' ? v.replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, '').trim().slice(0, max) : '';
}
function packIdFor(title) {
  const slug = String(title || 'pack').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 40) || 'pack';
  return `${slug}-${crypto.randomBytes(3).toString('hex')}`;
}
function packPath(id) {
  if (!PACK_ID_RE.test(id)) throw new Error('bad pack id');
  return path.join(PACKS_DIR, `${id}.json`);
}
function readPack(id) {
  const file = packPath(id);
  if (!fs.existsSync(file)) return null;
  const raw = JSON.parse(fs.readFileSync(file, 'utf8'));
  const bank = normalizeQuestionBank({ main: raw.main, bonus: raw.bonus }, { label: `pack "${id}"`, requireBonusKey: false });
  return {
    id, title: packText(raw.title, PACK_TITLE_MAX) || id, tagline: packText(raw.tagline, 120), category: packText(raw.category, 40),
    auto: !!raw.auto, savedAt: raw.savedAt || null, updatedAt: raw.updatedAt || raw.savedAt || null,
    main: bank.main, bonus: bank.bonus
  };
}
// Stat-cached pack summaries (including negative-cached corrupt files by mtime+size):
// avoids re-reading and regex-validating multi-MB base64 images when nothing changed.
const packSummaryCache = new Map(); // id -> { mtimeMs, size, summary } (summary=null for unreadable)
function writePack(pack) {
  const file = packPath(pack.id);
  writeFileAtomic(file, JSON.stringify(pack, null, 2) + '\n');
  try {
    const st = fs.statSync(file);
    packSummaryCache.set(pack.id, { mtimeMs: st.mtimeMs, size: st.size, summary: packSummary(pack) });
  } catch { packSummaryCache.delete(pack.id); }
}
function packSummary(pack) {
  const all = [...pack.main, ...pack.bonus];
  return {
    id: pack.id, title: pack.title, tagline: pack.tagline, category: pack.category, auto: pack.auto,
    savedAt: pack.savedAt, updatedAt: pack.updatedAt,
    mainCount: pack.main.length, bonusCount: pack.bonus.length,
    hasImages: all.some(q => q.image), hasNotes: all.some(q => q.notes)
  };
}
function listPacks() {
  if (!fs.existsSync(PACKS_DIR)) { packSummaryCache.clear(); return []; }
  const out = [];
  const seen = new Set();
  for (const name of fs.readdirSync(PACKS_DIR)) {
    if (!name.endsWith('.json')) continue;
    const id = name.slice(0, -5);
    if (!PACK_ID_RE.test(id)) continue;
    seen.add(id);
    let st = null;
    try {
      const file = packPath(id);
      st = fs.statSync(file);
      const cached = packSummaryCache.get(id);
      if (cached && cached.mtimeMs === st.mtimeMs && cached.size === st.size) {
        if (cached.summary) out.push(cached.summary);
        continue;
      }
      const pack = readPack(id);
      if (pack) {
        const summary = packSummary(pack);
        packSummaryCache.set(id, { mtimeMs: st.mtimeMs, size: st.size, summary });
        out.push(summary);
      } else {
        packSummaryCache.set(id, { mtimeMs: st.mtimeMs, size: st.size, summary: null });
      }
    } catch (e) {
      if (st) packSummaryCache.set(id, { mtimeMs: st.mtimeMs, size: st.size, summary: null });
      else packSummaryCache.delete(id);
      logJson('warn', 'packs.unreadable', { id, error: e.message });
    }
  }
  for (const id of packSummaryCache.keys()) {
    if (!seen.has(id)) packSummaryCache.delete(id);
  }
  return out.sort((a, b) => String(b.updatedAt || '').localeCompare(String(a.updatedAt || '')));
}
function savePackFromBank({ id, title, tagline, category, auto = false } = {}) {
  const now = new Date().toISOString();
  const existing = id ? readPack(id) : null;
  const pack = {
    id: existing ? existing.id : packIdFor(title),
    title: packText(title, PACK_TITLE_MAX) || (existing && existing.title) || 'Untitled pack',
    tagline: tagline !== undefined ? packText(tagline, 120) : (existing ? existing.tagline : ''),
    category: category !== undefined ? packText(category, 40) : (existing ? existing.category : ''),
    auto: !!auto,
    savedAt: existing ? existing.savedAt : now,
    updatedAt: now,
    main: questions, bonus: bonusQuestions
  };
  writePack(pack);
  return pack;
}
// Keep what is about to be replaced. Nothing to keep if the bank is empty.
function autoSnapshotBank(reason) {
  if (!questions.length && !bonusQuestions.length) return null;
  const title = `Auto: ${reason} (${new Date().toLocaleString('en-AU', { hour12: false })})`.slice(0, PACK_TITLE_MAX);
  const pack = savePackFromBank({ title, tagline: branding.tagline, category: branding.quizCategory, auto: true });
  const autos = listPacks().filter(p => p.auto);
  autos.slice(PACK_AUTO_KEEP).forEach(p => { try { fs.unlinkSync(packPath(p.id)); packSummaryCache.delete(p.id); } catch {} });
  return pack;
}
function deletePack(id) {
  const file = packPath(id);
  if (!fs.existsSync(file)) return false;
  fs.unlinkSync(file);
  packSummaryCache.delete(id);
  return true;
}
function broadcastPacks() {
  sendToSet(adminSockets, { type: 'packs:list', packs: listPacks() });
}

// ----------------------------------------------------------------------------
// Startup CLI args — `-u <URL>` / `--seed-url <URL>` seeds the question bank
// from a JSON or CSV at first run (when the bank is empty). The same value
// can also come from the QUESTIONS_SEED_URL env var. The positional
// `remint` / `links` subcommands are recognised here too; they are handled
// by runRemintCommand / runLinksCommand near the bottom of the file.
//
// Example:
//   node server.js -u https://raw.githubusercontent.com/me/quiz/main/pack.json
//   QUESTIONS_SEED_URL=https://.../pack.csv node server.js
//
// Format detection: JSON if URL ends in .json OR Content-Type contains 'json';
// otherwise treated as CSV.
// ----------------------------------------------------------------------------
function parseStartupArgs(argv) {
  // Parse a small, focused subset — keeps the surface tiny and predictable.
  // We deliberately don't pull in a dep here.
  const out = { seedUrl: '', command: null, commandArgs: [] };
  for (let i = 2; i < argv.length; i++) {
    const a = argv[i];
    if (a === '-u' || a === '--seed-url' || a === '--url') {
      out.seedUrl = argv[i + 1] || '';
      i++;
    } else if (a.startsWith('--seed-url=') || a.startsWith('--url=')) {
      out.seedUrl = a.split('=').slice(1).join('=');
    } else if (a === '-h' || a === '--help') {
      out.help = true;
    } else if (!out.command && (a === 'remint' || a === 'links')) {
      // Operator subcommand; the bare words that follow are its arguments.
      out.command = a;
    } else if (out.command) {
      // Everything after the subcommand belongs to it, flags included
      // (`links host --hours 48 --reusable`).
      out.commandArgs.push(a);
    }
  }
  // Env var fallback (only when the flag isn't present).
  if (!out.seedUrl && process.env.QUESTIONS_SEED_URL) {
    out.seedUrl = process.env.QUESTIONS_SEED_URL.trim();
  }
  return out;
}

// Sniff the response shape and turn it into { main, bonus }. JSON wins if
// the body parses; otherwise we treat the body as CSV.
function parseSeedBody(text, contentType, urlStr) {
  const isJsonByCt   = /json/.test(contentType || '');
  const isJsonByExt  = /\.json($|\?)/i.test(urlStr || '');
  const tryJsonFirst = isJsonByCt || isJsonByExt;
  const tryJson = () => {
    const parsed = JSON.parse(text);
    const bank = normalizeQuestionBank(parsed, {
      label: 'seed JSON',
      requireMain: true,
      allowQuestionsAlias: true
    });
    return { ...bank, format: 'json' };
  };
  const tryCsv = () => {
    const bank = normalizeQuestionBank(questionsFromCsv(text), {
      label: 'seed CSV',
      requireMain: true
    });
    return { ...bank, format: 'csv' };
  };
  if (tryJsonFirst) {
    try { return tryJson(); } catch { /* fall through to CSV */ }
    return tryCsv();
  }
  try { return tryCsv(); } catch { /* fall through */ }
  return tryJson();
}

async function seedQuestionsFromUrl(url) {
  const { text, contentType, url: finalUrl } = await fetchTextSafe(url);
  const parsed = parseSeedBody(text, contentType, finalUrl);
  questions = parsed.main;
  bonusQuestions = parsed.bonus;
  saveQuestionsToDisk();
  return { mainCount: parsed.main.length, bonusCount: parsed.bonus.length, format: parsed.format };
}

// Structured operational logger (O5). Emits one JSON object per line so that
// PaaS log ingestion (Fly / Render / Railway) can index fields without regex
// scraping. The human-readable boot banner deliberately stays as plain
// console.log() — operators read it once at startup. Anything that fires
// during normal runtime (auth failures, rate-limit hits, crashes, shutdown)
// goes through logJson.
//
// Self-hosted Docker users who tail stdout still get a readable stream; JSON
// is easier to grep than free-form text.
// Disable when tests are running (keeps test output uncluttered) or when an
// operator explicitly opts out via LOG_DISABLE_JSON=1.
const LOG_DISABLE = String(process.env.LOG_DISABLE_JSON || '').toLowerCase() === '1'
  || process.env.NODE_ENV === 'test'
  || !!CLI.command; // subcommand output is for a human at a terminal
function logJson(level, msg, fields) {
  if (LOG_DISABLE) return;
  const entry = { ts: new Date().toISOString(), level, msg };
  if (fields && typeof fields === 'object') Object.assign(entry, fields);
  try {
    process.stdout.write(JSON.stringify(entry) + '\n');
  } catch {
    // Last resort if stdout is closed (rare). Fall back so we don't crash
    // the logger itself.
    try { console.log(level + ': ' + msg); } catch {}
  }
}

// Event log for admin troubleshooting
const eventLog = [];
const MAX_LOG = 200;
function logEvent(type, msg, meta) {
  const e = { ts: Date.now(), type, msg, meta: meta || null };
  eventLog.unshift(e);
  if (eventLog.length > MAX_LOG) eventLog.pop();
  sendToSet(adminSockets, { type: 'admin:event', event: e });
}

// --- Game state ---
// The join code survives a restart. It is kept in DATA_DIR/game.json and read
// back at boot, so a crash, deploy or Fly host move mid-session no longer
// leaves every phone holding a code that is suddenly wrong: their automatic
// rejoin lands them in the fresh lobby instead of tripping the join limiter
// for the whole room. Reset game still issues a new code (A01-6).
const GAME_STATE_PATH = path.join(DATA_DIR, 'game.json');
function loadPersistedJoinCode() {
  try {
    const saved = JSON.parse(fs.readFileSync(GAME_STATE_PATH, 'utf8'));
    return saved && typeof saved.joinCode === 'string' && /^\d{6}$/.test(saved.joinCode) ? saved.joinCode : null;
  } catch { return null; } // no file yet is the normal first-boot case
}
function persistJoinCode(joinCode) {
  try { writePrivateJson(GAME_STATE_PATH, { joinCode, savedAt: new Date().toISOString() }); }
  catch (e) { logJson('warn', 'game.join-code.save-failed', { error: e.message }); }
}
function newGame({ joinCode } = {}) {
  return {
    phase: 'lobby',                 // lobby | question | reveal | bonus | end
    joinCode: joinCode || String(crypto.randomInt(100000, 1000000)),
    questionIndex: 0,
    bonusIndex: 0,
    inBonus: false,
    players: new Map(),
    playersByEmail: new Map(),
    currentAnswers: new Map(),
    presenterHistoryCache: null,
    // Per-question change tracking — reset alongside currentAnswers.
    changesThisQuestion: 0,             // total change events
    playersChangedThisQuestion: new Set(), // distinct players who changed
    // Per-lifeline usage tracker. Each type can be used independently within
    // the same round (e.g. 50/50 then Ask IT on the same question), but once
    // a type is used it's gone unless the refill schedule tops it up.
    // The legacy `lifelineUsed` flag is now derived (all three used = no more lifelines).
    lifelinesUsed: { '5050': false, 'askit': false, 'skip': false },
    lifelineActive: null,
    eliminatedOptions: [],
    revealedCorrect: null,
    audienceTally: null,
    // Bumped by rewind-to so every screen treats a re-asked question as new.
    rewinds: 0,
    // Question timer: when answers lock (ms epoch) and whether they have.
    deadlineAt: null,
    timerSeconds: 0,
    answersLocked: false,
    // Session history: when Start was pressed, and whether this game has
    // already been written to DATA_DIR/sessions.
    startedAt: null,
    recorded: false
  };
}

// ----------------------------------------------------------------------------
// Session history — one JSON record per game under DATA_DIR/sessions, written
// when the game ends or is stopped part-way (outcome "abandoned"). Holds the
// standings, every player's answer per question, a text-only snapshot of the
// questions asked, and the names as entered. Kept until an admin deletes it.
// ----------------------------------------------------------------------------
const SESSIONS_DIR = path.join(DATA_DIR, 'sessions');
const SESSION_ID_RE = /^[0-9]{8}-[0-9]{6}-[a-f0-9]{6}$/;
function sessionPath(id) {
  if (!SESSION_ID_RE.test(id)) throw new Error('bad session id');
  return path.join(SESSIONS_DIR, `${id}.json`);
}
function sessionStats(players, main, bonus) {
  const buckets = new Map();
  const order = [];
  const register = (label, q) => {
    const entry = { label, q: q.q, correct: q.correct, asked: 0, answered: 0, correctCount: 0, counts: [0, 0, 0, 0] };
    buckets.set(label, entry);
    order.push(entry);
  };
  main.forEach((q, i) => register(`Q${i + 1}`, q));
  bonus.forEach((q, i) => register(`B${i + 1}`, q));
  players.forEach(p => {
    const hist = p.history;
    if (!hist || !hist.length) return;
    for (let i = 0; i < hist.length; i++) {
      const h = hist[i];
      const b = buckets.get(h.label);
      if (!b) continue;
      b.asked++;
      if (h.answer != null && h.answer >= 0 && h.answer < 4) { b.counts[h.answer]++; b.answered++; }
      if (h.correct) b.correctCount++;
    }
  });
  return order.filter(b => b.asked > 0);
}
function recordSession(outcome) {
  if (game.recorded) return null;
  if (!branding || !branding.recordSessions) return null;
  const players = [...game.players.values()];
  if (!players.length || !players.some(p => (p.history || []).length)) return null; // nothing was played
  const now = new Date();
  const stamp = now.toISOString().replace(/[-:]/g, '').replace(/\..*$/, '').replace('T', '-');
  const id = `${stamp}-${crypto.randomBytes(3).toString('hex')}`;
  const textOnly = q => ({ q: q.q, options: q.options, correct: q.correct, lesson: q.lesson || '', notes: q.notes || '', seconds: q.seconds || 0 });
  const main = questions.map(textOnly);
  const bonus = bonusQuestions.map(textOnly);
  const playersOut = players
    .map(p => ({ name: p.name, email: p.email || '', answeredScore: p.answeredScore, alive: p.alive, history: (p.history || []).map(h => ({ label: h.label, answer: h.answer, correct: !!h.correct, wasAlive: !!h.wasAlive })) }))
    .sort((a, b) => b.answeredScore - a.answeredScore || NAME_COLLATOR.compare(a.name, b.name));
  const startedAt = game.startedAt ? new Date(game.startedAt).toISOString() : null;
  const title = `${sanitizeToText(branding.quizTitle || branding.companyName || 'Omega Quiz')} — ${now.toLocaleString('en-AU', { hour12: false })}`.slice(0, 120);
  const perQuestion = sessionStats(players, main, bonus);
  const rec = {
    id, title, outcome, startedAt, endedAt: now.toISOString(),
    quizTitle: sanitizeToText(branding.quizTitle || ''), tagline: sanitizeToText(branding.tagline || ''), category: branding.quizCategory || '',
    joinCode: game.joinCode,
    questions: { main, bonus },
    players: playersOut,
    stats: { playerCount: players.length, aliveAtEnd: players.filter(p => p.alive).length, questionsAsked: perQuestion.length, perQuestion },
    lifelinesUsed: { ...game.lifelinesUsed }
  };
  try {
    const file = sessionPath(id);
    writeFileAtomic(file, JSON.stringify(rec, null, 2) + '\n');
    try {
      const st = fs.statSync(file);
      sessionSummaryCache.set(id, { mtimeMs: st.mtimeMs, size: st.size, summary: sessionSummary(rec) });
    } catch { sessionSummaryCache.delete(id); }
    game.recorded = true;
    logEvent('admin', `Session recorded (${outcome}): ${rec.title} — ${players.length} player${players.length === 1 ? '' : 's'}, ${rec.stats.questionsAsked} question${rec.stats.questionsAsked === 1 ? '' : 's'}`);
    if (adminSockets.size > 0) sendToSet(adminSockets, { type: 'sessions:list', sessions: listSessions() });
    return rec;
  } catch (e) {
    logJson('warn', 'sessions.write-failed', { error: e.message });
    return null;
  }
}
// Plain text of a sanitised branding string (entities decoded, tags dropped).
function sanitizeToText(html) {
  return String(html || '').replace(/<[^>]*>/g, '').replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'");
}
function readSession(id) {
  if (!SESSION_ID_RE.test(id)) return null;
  const file = sessionPath(id);
  if (!fs.existsSync(file)) return null;
  try {
    const rec = JSON.parse(fs.readFileSync(file, 'utf8'));
    if (!rec || rec.id !== id || !Array.isArray(rec.players) || !rec.questions) return null;
    return rec;
  } catch { return null; }
}
function sessionSummary(rec) {
  const top = rec.players.slice(0, 3).map(p => ({ name: p.name, score: p.answeredScore, alive: p.alive }));
  return { id: rec.id, title: rec.title, outcome: rec.outcome, startedAt: rec.startedAt, endedAt: rec.endedAt, quizTitle: rec.quizTitle, category: rec.category,
    playerCount: rec.stats.playerCount, aliveAtEnd: rec.stats.aliveAtEnd, questionsAsked: rec.stats.questionsAsked, totalQuestions: rec.questions.main.length, top };
}
// Stat-cached session summaries: avoids re-reading and parsing every past
// session JSON file from disk when a game ends or an admin connects.
const sessionSummaryCache = new Map(); // id -> { mtimeMs, size, summary }
function listSessions() {
  if (!fs.existsSync(SESSIONS_DIR)) { sessionSummaryCache.clear(); return []; }
  const out = [];
  const seen = new Set();
  for (const name of fs.readdirSync(SESSIONS_DIR)) {
    if (!name.endsWith('.json')) continue;
    const id = name.slice(0, -5);
    if (!SESSION_ID_RE.test(id)) continue;
    seen.add(id);
    try {
      const file = sessionPath(id);
      const st = fs.statSync(file);
      const cached = sessionSummaryCache.get(id);
      if (cached && cached.mtimeMs === st.mtimeMs && cached.size === st.size) {
        out.push(cached.summary);
        continue;
      }
      const rec = readSession(id);
      if (rec) {
        const summary = sessionSummary(rec);
        sessionSummaryCache.set(id, { mtimeMs: st.mtimeMs, size: st.size, summary });
        out.push(summary);
      } else {
        sessionSummaryCache.delete(id);
      }
    } catch {
      sessionSummaryCache.delete(id);
    }
  }
  for (const id of sessionSummaryCache.keys()) {
    if (!seen.has(id)) sessionSummaryCache.delete(id);
  }
  return out.sort((a, b) => String(b.endedAt || '').localeCompare(String(a.endedAt || '')));
}
// The one server-side timer for the open question. Every path that opens a
// question calls openQuestionTimer(); every path that leaves the question
// phase calls clearQuestionTimer(). When it fires, answers lock and the
// screens are told — the host still closes and reveals by hand.
let questionTimer = null;
function questionSecondsFor(q) {
  if (q && q.seconds > 0) return q.seconds;
  const n = branding && Number.isInteger(branding.questionSeconds) ? branding.questionSeconds : 0;
  return n > 0 ? n : 0;
}
function clearQuestionTimer() {
  if (questionTimer) { clearTimeout(questionTimer); questionTimer = null; }
  game.deadlineAt = null;
  game.timerSeconds = 0;
  game.answersLocked = false;
}
function openQuestionTimer() {
  clearQuestionTimer();
  const q = currentQuestion();
  const seconds = questionSecondsFor(q);
  if (!seconds || game.phase !== 'question') return;
  game.timerSeconds = seconds;
  game.deadlineAt = Date.now() + seconds * 1000;
  const forGame = game;
  questionTimer = setTimeout(() => {
    questionTimer = null;
    if (game !== forGame || game.phase !== 'question' || game.answersLocked) return;
    game.answersLocked = true;
    const label = game.inBonus ? `B${game.bonusIndex + 1}` : `Q${game.questionIndex + 1}`;
    logEvent('timer', `Time is up on ${label} — answers locked (${answeredAliveCount()} of ${aliveCount()} answered)`);
    pushAll();
  }, seconds * 1000);
  if (questionTimer.unref) questionTimer.unref();
}
function timerState() {
  if (game.phase !== 'question' || !game.deadlineAt) return null;
  return { deadlineAt: game.deadlineAt, seconds: game.timerSeconds, locked: game.answersLocked, serverNow: Date.now() };
}
let game = newGame({ joinCode: CLI.command ? null : loadPersistedJoinCode() });
if (!CLI.command) persistJoinCode(game.joinCode);

// A new game with a new join code (Reset game). Phones still connected to the
// old game are told so and detached from it: they go back to the join form
// and forget the old code, instead of freezing on the last screen they saw
// and later rejoining with a code that no longer works.
function startNewGame() {
  game.players.forEach(p => {
    if (p.reconnectTimer) { clearTimeout(p.reconnectTimer); p.reconnectTimer = null; }
    const s = p.ws;
    if (!s) return;
    untrackSocket(s);
    s.role = null;
    s.playerId = null;
    if (s.readyState === 1) { try { s.send(JSON.stringify({ type: 'game:reset' })); } catch {} }
  });
  game = newGame();
  persistJoinCode(game.joinCode);
  // Everyone rejoins a new game as a new player; the per-address cap is
  // about fake seats in this game, so it starts again too.
  newJoins.clear();
}

// How long Admin lists a dropped player as Disconnected (likely to be back)
// before Offline. It no longer limits rejoining: a phone that kept its saved
// seat can rejoin at any time (see handlePlayerJoin).
const DEFAULT_PLAYER_RECONNECT_WINDOW_SECONDS = 300;
const MIN_PLAYER_RECONNECT_WINDOW_SECONDS = 30;
const MAX_PLAYER_RECONNECT_WINDOW_SECONDS = 900;
function parseReconnectWindowSeconds(raw) {
  const n = Number(raw);
  if (!Number.isFinite(n)) return DEFAULT_PLAYER_RECONNECT_WINDOW_SECONDS;
  return Math.max(
    MIN_PLAYER_RECONNECT_WINDOW_SECONDS,
    Math.min(MAX_PLAYER_RECONNECT_WINDOW_SECONDS, Math.round(n))
  );
}
const PLAYER_RECONNECT_WINDOW_SECONDS = parseReconnectWindowSeconds(process.env.PLAYER_RECONNECT_WINDOW_SECONDS);
const PLAYER_RECONNECT_WINDOW_MS = PLAYER_RECONNECT_WINDOW_SECONDS * 1000;

function reconnectRemainingMs(player, now = Date.now()) {
  if (!player || !player.disconnectedAt) return 0;
  return Math.max(0, PLAYER_RECONNECT_WINDOW_MS - (now - player.disconnectedAt));
}
function isWithinReconnectWindow(player, now = Date.now()) {
  return reconnectRemainingMs(player, now) > 0;
}
function clearPlayerReconnectTimer(p) {
  if (p && p.reconnectTimer) {
    clearTimeout(p.reconnectTimer);
    p.reconnectTimer = null;
  }
}
function scheduleReconnectExpiryPush(playerId) {
  const p = game.players.get(playerId);
  if (!p) return;
  clearPlayerReconnectTimer(p);
  const forGame = game;
  const timer = setTimeout(() => {
    if (game !== forGame) return;
    const cur = game.players.get(playerId);
    if (!cur) return;
    cur.reconnectTimer = null;
    if (cur.disconnectedAt && (Date.now() - cur.disconnectedAt) >= PLAYER_RECONNECT_WINDOW_MS && !cur.ws) {
      logEvent('disconnect-final', `${cur.name} reconnect window expired`, { playerId: cur.id });
      pushRosterChange();
    }
  }, PLAYER_RECONNECT_WINDOW_MS + 500);
  timer.unref?.();
  p.reconnectTimer = timer;
}

// Reset per-question answer state — answers and the change counters that
// track how many players altered their selection on the current question.
function resetCurrentAnswerState() {
  game.currentAnswers = new Map();
  game.changesThisQuestion = 0;
  game.playersChangedThisQuestion = new Set();
}

// Lifelines: per-type accounting. Each type ('5050' | 'askit' | 'skip') can be
// used independently within the same round. lifelinesAllUsed() returns true
// once every type is spent, which is what gates the "no more lifelines" UI.
function lifelinesAllUsed() {
  const u = game.lifelinesUsed || {};
  return !!(u['5050'] && u['askit'] && u['skip']);
}
// Refill helper: called from next-question / bonus-entry depending on the
// branding-configured schedule.
function refillLifelinesIfDue({ atBonus = false, eachQuestion = false } = {}) {
  const sched = (branding && branding.lifelineRefill) || 'never';
  let refill = false;
  if (sched === 'each-question' && eachQuestion) refill = true;
  else if (sched === 'at-bonus' && atBonus) refill = true;
  if (refill) {
    game.lifelinesUsed = { '5050': false, 'askit': false, 'skip': false };
  }
}

// ----------------------------------------------------------------------------
// Security helpers
// ----------------------------------------------------------------------------

// A03-1: small allowlist HTML sanitiser for question / option / lesson text.
// Strategy: escape everything, then reintroduce a tiny allowlist of tags.
// Allowed: <em>, </em>, <br>, <span class="mono">, </span>.
function sanitizeQuestionHtml(s) {
  if (typeof s !== 'string') return '';
  // Strip control characters that don't belong in display text.
  s = s.replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, '');
  // Escape metacharacters. The `&` arm only fires when NOT already part of a
  // valid entity — this makes the function idempotent, so a value that round-
  // trips through (save → reload → edit → save) doesn't accumulate `&amp;amp;`
  // chains.
  let out = s.replace(
    /&(?!(?:amp|lt|gt|quot|apos|#\d+|#x[0-9a-fA-F]+);)|[<>"']/g,
    c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])
  );
  // Reintroduce allowlisted tags via exact-match replacements.
  out = out
    .replace(/&lt;em&gt;/g, '<em>')
    .replace(/&lt;\/em&gt;/g, '</em>')
    .replace(/&lt;br\s*\/?&gt;/g, '<br>')
    .replace(/&lt;span class=&quot;mono&quot;&gt;/g, '<span class="mono">')
    .replace(/&lt;span class=&#39;mono&#39;&gt;/g, '<span class="mono">')
    .replace(/&lt;\/span&gt;/g, '</span>');
  return out;
}
// Per-question image cap and MIME allowlist (QUESTION_IMAGE_*, declared
// above loadQuestionsFromDisk: this runs at module-load time). Empty string →
// no image.
function sanitizeQuestionImage(s) {
  if (typeof s !== 'string' || s === '') return '';
  const m = s.match(/^data:([a-z0-9.+/-]+);base64,([A-Za-z0-9+/=]+)$/i);
  if (!m) return '';
  if (!QUESTION_IMAGE_MIME_ALLOW.includes(m[1].toLowerCase())) return '';
  if (s.length > QUESTION_IMAGE_MAX_BYTES) return '';
  return s;
}
function sanitizeQuestionList(arr) {
  if (!Array.isArray(arr)) return [];
  return arr.map(q => ({
    q: sanitizeQuestionHtml(q.q),
    options: (q.options || []).map(sanitizeQuestionHtml),
    correct: q.correct,
    lesson: sanitizeQuestionHtml(q.lesson),
    image: sanitizeQuestionImage(q.image),
    // A11Y: alt text for the image. Plain text only (no HTML allowed here).
    imageAlt: typeof q.imageAlt === 'string' ? q.imageAlt.replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f<>"&]/g, '').slice(0, 200) : '',
    // Presenter notes: what the facilitator wants to say around this
    // question. Plain text, rendered with textContent on /present, and
    // never sent to the board or the phones (see pushHostState /
    // playerStateMessage / buildReview / lessons.json).
    notes: sanitizePresenterNotes(q.notes),
    // Per-question time limit in seconds; 0 / missing = the Settings default.
    seconds: sanitizeQuestionSeconds(q.seconds)
  }));
}
function sanitizeQuestionSeconds(v) {
  const n = typeof v === 'string' && v.trim() !== '' ? Number(v) : v;
  return Number.isInteger(n) && n >= QUESTION_SECONDS_MIN && n <= QUESTION_SECONDS_MAX ? n : 0;
}
const PRESENTER_NOTES_MAX_CHARS = 4000;
function sanitizePresenterNotes(s) {
  if (typeof s !== 'string') return '';
  return s.replace(/\r\n?/g, '\n').replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, '').slice(0, PRESENTER_NOTES_MAX_CHARS);
}

function sanitizeAndValidateQuestionList(arr, sectionName) {
  if (!Array.isArray(arr)) {
    throw new Error(`${sectionName} must be an array`);
  }
  arr.forEach((q, idx) => {
    const label = `${sectionName} question ${idx + 1}`;
    if (!q || typeof q !== 'object' || Array.isArray(q)) {
      throw new Error(`${label} must be an object`);
    }
    if (typeof q.q !== 'string' || q.q.trim() === '') {
      throw new Error(`${label} needs non-empty q text`);
    }
    if (!Array.isArray(q.options) || q.options.length !== 4) {
      throw new Error(`${label} needs exactly 4 options`);
    }
    q.options.forEach((option, optionIdx) => {
      if (typeof option !== 'string' || option.trim() === '') {
        throw new Error(`${label} option ${optionIdx + 1} must be non-empty text`);
      }
    });
    if (!Number.isInteger(q.correct) || q.correct < 0 || q.correct > 3) {
      throw new Error(`${label} correct must be an integer from 0 to 3`);
    }
    if (typeof q.lesson !== 'string') {
      throw new Error(`${label} needs lesson text`);
    }
    if (q.image !== undefined && q.image !== '' && sanitizeQuestionImage(q.image) === '') {
      throw new Error(`${label} image must be a PNG, JPEG, WEBP, or SVG data URI under 256 KB`);
    }
    if (q.imageAlt !== undefined && typeof q.imageAlt !== 'string') {
      throw new Error(`${label} imageAlt must be text`);
    }
    if (q.notes !== undefined && q.notes !== null && typeof q.notes !== 'string') {
      throw new Error(`${label} notes must be text`);
    }
    if (q.seconds !== undefined && q.seconds !== null && q.seconds !== '' && q.seconds !== 0 && sanitizeQuestionSeconds(q.seconds) === 0) {
      throw new Error(`${label} seconds must be 0 (use the default) or ${QUESTION_SECONDS_MIN}-${QUESTION_SECONDS_MAX}`);
    }
  });
  return sanitizeQuestionList(arr);
}

function normalizeQuestionBank(raw, {
  label = 'question bank',
  requireMain = false,
  allowQuestionsAlias = false,
  requireBonusKey = false
} = {}) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error(`${label} must be an object`);
  }

  let mainRaw = raw.main;
  if (mainRaw === undefined && allowQuestionsAlias) mainRaw = raw.questions;
  if (!Array.isArray(mainRaw)) {
    throw new Error(`${label} main must be an array`);
  }

  if (requireBonusKey && raw.bonus === undefined) {
    throw new Error(`${label} bonus must be an array`);
  }
  const bonusRaw = raw.bonus === undefined ? [] : raw.bonus;
  if (!Array.isArray(bonusRaw)) {
    throw new Error(`${label} bonus must be an array`);
  }

  const main = sanitizeAndValidateQuestionList(mainRaw, `${label} main`);
  const bonus = sanitizeAndValidateQuestionList(bonusRaw, `${label} bonus`);
  if (requireMain && main.length === 0) {
    throw new Error(`${label} must contain at least one main question`);
  }
  return { main, bonus };
}

// A03-2: CSV field escape — prevent formula injection in Excel / LibreOffice.
function csvField(v) {
  let s = v == null ? '' : String(v);
  s = s.replace(/\r?\n/g, ' ');
  if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
  return '"' + s.replace(/"/g, '""') + '"';
}

// ----------------------------------------------------------------------------
// CSV parse / stringify — RFC 4180-ish. Used by the question import/export.
// Kept inline (no new deps).
// ----------------------------------------------------------------------------
function parseCsv(text) {
  const rows = [];
  let row = [];
  let field = '';
  let inQuotes = false;
  const src = String(text || '').replace(/^﻿/, '');  // strip BOM if present
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    if (inQuotes) {
      if (c === '"') {
        if (src[i + 1] === '"') { field += '"'; i++; }
        else { inQuotes = false; }
      } else {
        field += c;
      }
    } else {
      if (c === '"') {
        inQuotes = true;
      } else if (c === ',') {
        row.push(field); field = '';
      } else if (c === '\n' || c === '\r') {
        if (c === '\r' && src[i + 1] === '\n') i++;
        row.push(field); field = '';
        // Skip blank lines
        if (row.length > 1 || (row.length === 1 && row[0] !== '')) rows.push(row);
        row = [];
      } else {
        field += c;
      }
    }
  }
  if (field !== '' || row.length > 0) {
    row.push(field);
    if (row.length > 1 || (row.length === 1 && row[0] !== '')) rows.push(row);
  }
  return rows;
}

// ----------------------------------------------------------------------------
// Minimal XLSX writer (no external deps).
// Generates a ZIP-wrapped Office Open XML spreadsheet with per-cell fills so
// the conditional colouring "bakes in" — no need for Excel to evaluate any
// CF rules at open time.
// ----------------------------------------------------------------------------
const _crcTable = (function() {
  const t = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let j = 0; j < 8; j++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    t[i] = c >>> 0;
  }
  return t;
})();
function crc32(buf) {
  if (typeof zlib.crc32 === 'function') return zlib.crc32(buf) >>> 0;
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = _crcTable[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}
function xmlText(s) {
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}
function colName(idx) {
  // 0 -> A, 25 -> Z, 26 -> AA, …
  let s = '', n = idx;
  while (n >= 0) {
    s = String.fromCharCode(65 + (n % 26)) + s;
    n = Math.floor(n / 26) - 1;
  }
  return s;
}
// Build a ZIP archive in memory. `files` is { 'path/in/zip': Buffer }.
function zipFiles(files) {
  const parts = [];
  const cdEntries = [];
  let offset = 0;
  const now = new Date();
  const dosTime = ((now.getHours() & 0x1f) << 11) | ((now.getMinutes() & 0x3f) << 5) | (Math.floor(now.getSeconds() / 2) & 0x1f);
  const dosDate = (((now.getFullYear() - 1980) & 0x7f) << 9) | (((now.getMonth() + 1) & 0xf) << 5) | (now.getDate() & 0x1f);
  for (const [name, data] of Object.entries(files)) {
    const nameBuf = Buffer.from(name, 'utf8');
    const compressed = zlib.deflateRawSync(data);
    const crc = crc32(data);
    const lfh = Buffer.alloc(30);
    lfh.writeUInt32LE(0x04034b50, 0);
    lfh.writeUInt16LE(20, 4);
    lfh.writeUInt16LE(0x0800, 6);            // UTF-8 file names
    lfh.writeUInt16LE(8, 8);                 // method = deflate
    lfh.writeUInt16LE(dosTime, 10);
    lfh.writeUInt16LE(dosDate, 12);
    lfh.writeUInt32LE(crc, 14);
    lfh.writeUInt32LE(compressed.length, 18);
    lfh.writeUInt32LE(data.length, 22);
    lfh.writeUInt16LE(nameBuf.length, 26);
    lfh.writeUInt16LE(0, 28);
    parts.push(lfh, nameBuf, compressed);
    const cd = Buffer.alloc(46);
    cd.writeUInt32LE(0x02014b50, 0);
    cd.writeUInt16LE(20, 4);                  // version made by
    cd.writeUInt16LE(20, 6);                  // version needed
    cd.writeUInt16LE(0x0800, 8);
    cd.writeUInt16LE(8, 10);
    cd.writeUInt16LE(dosTime, 12);
    cd.writeUInt16LE(dosDate, 14);
    cd.writeUInt32LE(crc, 16);
    cd.writeUInt32LE(compressed.length, 20);
    cd.writeUInt32LE(data.length, 24);
    cd.writeUInt16LE(nameBuf.length, 28);
    cd.writeUInt16LE(0, 30);
    cd.writeUInt16LE(0, 32);
    cd.writeUInt16LE(0, 34);
    cd.writeUInt16LE(0, 36);
    cd.writeUInt32LE(0, 38);
    cd.writeUInt32LE(offset, 42);
    cdEntries.push(Buffer.concat([cd, nameBuf]));
    offset += lfh.length + nameBuf.length + compressed.length;
  }
  const cdBuf = Buffer.concat(cdEntries);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(cdEntries.length, 8);
  eocd.writeUInt16LE(cdEntries.length, 10);
  eocd.writeUInt32LE(cdBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);
  return Buffer.concat([...parts, cdBuf, eocd]);
}

// Style indexes (must match the order in xl/styles.xml below).
// 0=default, 1=header, 2=correct, 3=wrong, 4=no-answer,
// 5=correct (eliminated, italic, lighter), 6=wrong (eliminated, italic, lighter), 7=numeric
const XLSX_STYLES_XML =
'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
'<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">' +
  '<fonts count="6">' +
    '<font><sz val="11"/><color rgb="FF000000"/><name val="Calibri"/></font>' +    // 0 default
    '<font><b/><sz val="11"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font>' + // 1 header bold white
    '<font><sz val="11"/><color rgb="FF006100"/><name val="Calibri"/></font>' +     // 2 green
    '<font><sz val="11"/><color rgb="FF9C0006"/><name val="Calibri"/></font>' +     // 3 red
    '<font><sz val="11"/><color rgb="FF9C5700"/><name val="Calibri"/></font>' +     // 4 amber
    '<font><i/><sz val="11"/><color rgb="FF666666"/><name val="Calibri"/></font>' + // 5 muted grey italic
  '</fonts>' +
  '<fills count="8">' +
    '<fill><patternFill patternType="none"/></fill>' +                              // 0
    '<fill><patternFill patternType="gray125"/></fill>' +                           // 1 (reserved)
    '<fill><patternFill patternType="solid"><fgColor rgb="FF1F3864"/></patternFill></fill>' + // 2 header navy
    '<fill><patternFill patternType="solid"><fgColor rgb="FFC6EFCE"/></patternFill></fill>' + // 3 light green
    '<fill><patternFill patternType="solid"><fgColor rgb="FFFFC7CE"/></patternFill></fill>' + // 4 light red
    '<fill><patternFill patternType="solid"><fgColor rgb="FFFFEB9C"/></patternFill></fill>' + // 5 light amber
    '<fill><patternFill patternType="solid"><fgColor rgb="FFE2EFDA"/></patternFill></fill>' + // 6 paler green (eliminated)
    '<fill><patternFill patternType="solid"><fgColor rgb="FFFCE4E4"/></patternFill></fill>' + // 7 paler red (eliminated)
  '</fills>' +
  '<borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>' +
  '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>' +
  '<cellXfs count="8">' +
    '<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>' +                                                     // 0 default
    '<xf numFmtId="0" fontId="1" fillId="2" borderId="0" xfId="0" applyFont="1" applyFill="1" applyAlignment="1"><alignment horizontal="center" vertical="center" wrapText="1"/></xf>' + // 1 header
    '<xf numFmtId="0" fontId="2" fillId="3" borderId="0" xfId="0" applyFont="1" applyFill="1" applyAlignment="1"><alignment horizontal="center"/></xf>' + // 2 correct
    '<xf numFmtId="0" fontId="3" fillId="4" borderId="0" xfId="0" applyFont="1" applyFill="1" applyAlignment="1"><alignment horizontal="center"/></xf>' + // 3 wrong
    '<xf numFmtId="0" fontId="4" fillId="5" borderId="0" xfId="0" applyFont="1" applyFill="1" applyAlignment="1"><alignment horizontal="center"/></xf>' + // 4 no-answer
    '<xf numFmtId="0" fontId="5" fillId="6" borderId="0" xfId="0" applyFont="1" applyFill="1" applyAlignment="1"><alignment horizontal="center"/></xf>' + // 5 correct (eliminated)
    '<xf numFmtId="0" fontId="5" fillId="7" borderId="0" xfId="0" applyFont="1" applyFill="1" applyAlignment="1"><alignment horizontal="center"/></xf>' + // 6 wrong (eliminated)
    '<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0" applyAlignment="1"><alignment horizontal="center"/></xf>' + // 7 numeric centred
  '</cellXfs>' +
  '<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles>' +
'</styleSheet>';

// Build an XLSX bytes from a 2-D array of cells. Each cell is { v, s, t? }:
//   v = value (string or number)
//   s = style index (number)
//   t = 'n' for numeric, otherwise inline string
function buildXlsx(headers, rows /* array of arrays of { v, s, t? } */, sheetName) {
  const safeName = (sheetName || 'Sheet1').replace(/[\\\/?*\[\]:]/g, '_').slice(0, 31);
  const allRows = [headers, ...rows];
  const colCount = headers.length;
  const lastCell = colName(colCount - 1) + allRows.length;

  // <sheetData>
  let body = '';
  allRows.forEach((cells, rIdx) => {
    const rNum = rIdx + 1;
    body += `<row r="${rNum}">`;
    cells.forEach((c, cIdx) => {
      const ref = colName(cIdx) + rNum;
      const styleAttr = (c.s != null) ? ` s="${c.s}"` : '';
      if (c.t === 'n' || typeof c.v === 'number') {
        body += `<c r="${ref}"${styleAttr}><v>${Number(c.v) || 0}</v></c>`;
      } else if (c.v == null || c.v === '') {
        body += `<c r="${ref}"${styleAttr}/>`;
      } else {
        body += `<c r="${ref}"${styleAttr} t="inlineStr"><is><t xml:space="preserve">${xmlText(c.v)}</t></is></c>`;
      }
    });
    body += '</row>';
  });

  // Auto-size hints: <cols> with explicit widths makes it readable on open.
  const colWidths = headers.map((h, i) => {
    const label = String((h && h.v) || '');
    // Per-question columns get fixed narrow widths.
    if (/answer$/i.test(label)) return 11;
    if (/result$/i.test(label)) return 22;
    return Math.max(12, Math.min(34, Math.ceil(label.length * 1.15) + 4));
  });
  let colsXml = '<cols>';
  colWidths.forEach((w, i) => {
    colsXml += `<col min="${i+1}" max="${i+1}" width="${w}" customWidth="1"/>`;
  });
  colsXml += '</cols>';

  const sheetXml =
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
    '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">' +
      `<dimension ref="A1:${lastCell}"/>` +
      '<sheetViews><sheetView tabSelected="1" workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews>' +
      '<sheetFormatPr defaultRowHeight="15"/>' +
      colsXml +
      `<sheetData>${body}</sheetData>` +
      '<pageMargins left="0.7" right="0.7" top="0.75" bottom="0.75" header="0.3" footer="0.3"/>' +
    '</worksheet>';

  const workbookXml =
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
    '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">' +
      `<sheets><sheet name="${xmlText(safeName)}" sheetId="1" r:id="rId1"/></sheets>` +
    '</workbook>';

  const workbookRels =
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
      '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>' +
      '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>' +
    '</Relationships>';

  const rootRels =
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
      '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>' +
    '</Relationships>';

  const contentTypes =
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
    '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">' +
      '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>' +
      '<Default Extension="xml" ContentType="application/xml"/>' +
      '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>' +
      '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>' +
      '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>' +
    '</Types>';

  return zipFiles({
    '[Content_Types].xml': Buffer.from(contentTypes, 'utf8'),
    '_rels/.rels': Buffer.from(rootRels, 'utf8'),
    'xl/workbook.xml': Buffer.from(workbookXml, 'utf8'),
    'xl/_rels/workbook.xml.rels': Buffer.from(workbookRels, 'utf8'),
    'xl/styles.xml': Buffer.from(XLSX_STYLES_XML, 'utf8'),
    'xl/worksheets/sheet1.xml': Buffer.from(sheetXml, 'utf8'),
  });
}

// CSV cell escape that PRESERVES embedded newlines (RFC 4180 quoted fields can
// contain them). Used by the question import/export where lesson text may span
// lines. The /results.csv export uses csvField() which strips newlines because
// player names should always be on a single row.
function csvCell(v) {
  let s = v == null ? '' : String(v);
  if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
  return '"' + s.replace(/"/g, '""') + '"';
}
function stringifyCsv(rows) {
  return rows.map(r => r.map(csvCell).join(',')).join('\r\n') + '\r\n';
}

// Question bank ↔ CSV. Columns: section, question, optionA-D, correct, lesson.
// Images intentionally NOT included — they live in the per-question editor as
// data URIs and would bloat the CSV. The CSV row format matches what Excel
// shows when you open it.
// `notes` (presenter notes) is exported but optional on import, so a file
// written before it existed still loads.
const CSV_REQUIRED_HEADERS = ['section', 'question', 'optionA', 'optionB', 'optionC', 'optionD', 'correct', 'lesson'];
const CSV_HEADERS = [...CSV_REQUIRED_HEADERS, 'notes', 'seconds'];

function questionsToCsv(main, bonus) {
  const rows = [CSV_HEADERS];
  const push = (section, q) => {
    rows.push([
      section,
      q.q || '',
      (q.options && q.options[0]) || '',
      (q.options && q.options[1]) || '',
      (q.options && q.options[2]) || '',
      (q.options && q.options[3]) || '',
      'ABCD'[q.correct] || '',
      q.lesson || '',
      q.notes || '',
      q.seconds ? String(q.seconds) : ''
    ]);
  };
  (main  || []).forEach(q => push('main',  q));
  (bonus || []).forEach(q => push('bonus', q));
  return stringifyCsv(rows);
}

// Returns { main: [...], bonus: [...] } or throws on malformed input.
function questionsFromCsv(text) {
  const rows = parseCsv(text);
  if (rows.length === 0) throw new Error('CSV is empty');
  // First row must be the header.
  const header = rows[0].map(h => String(h || '').trim().toLowerCase());
  const expect = CSV_REQUIRED_HEADERS.map(h => h.toLowerCase());
  for (const col of expect) {
    if (!header.includes(col)) throw new Error('Missing required CSV column: ' + col);
  }
  const idx = Object.fromEntries(CSV_HEADERS.map(h => h.toLowerCase()).map(col => [col, header.indexOf(col)]));
  const main = [];
  const bonus = [];
  for (let i = 1; i < rows.length; i++) {
    const r = rows[i];
    if (!r || r.every(v => String(v || '').trim() === '')) continue;
    const section = String(r[idx.section] || '').trim().toLowerCase();
    if (section !== 'main' && section !== 'bonus') {
      throw new Error(`Row ${i + 1}: section must be "main" or "bonus" (got "${r[idx.section]}")`);
    }
    let correctRaw = String(r[idx.correct] || '').trim().toUpperCase();
    let correct;
    if (/^[ABCD]$/.test(correctRaw)) correct = 'ABCD'.indexOf(correctRaw);
    else if (/^[0-3]$/.test(correctRaw)) correct = parseInt(correctRaw, 10);
    else throw new Error(`Row ${i + 1}: correct must be A/B/C/D or 0/1/2/3 (got "${r[idx.correct]}")`);
    const q = {
      q: String(r[idx.question] || '').trim(),
      options: [
        String(r[idx.optiona] || '').trim(),
        String(r[idx.optionb] || '').trim(),
        String(r[idx.optionc] || '').trim(),
        String(r[idx.optiond] || '').trim()
      ],
      correct,
      lesson: String(r[idx.lesson] || '').trim(),
      image: '',
      notes: idx.notes >= 0 ? String(r[idx.notes] || '').trim() : '',
      seconds: idx.seconds >= 0 && String(r[idx.seconds] || '').trim() !== '' ? Number(String(r[idx.seconds]).trim()) : 0
    };
    if (idx.seconds >= 0 && String(r[idx.seconds] || '').trim() !== '' && sanitizeQuestionSeconds(q.seconds) === 0) {
      throw new Error(`Row ${i + 1}: seconds must be blank or ${QUESTION_SECONDS_MIN}-${QUESTION_SECONDS_MAX}`);
    }
    if (!q.q) throw new Error(`Row ${i + 1}: question text is required`);
    if (q.options.some(o => !o)) throw new Error(`Row ${i + 1}: all four options are required`);
    (section === 'main' ? main : bonus).push(q);
  }
  return { main, bonus };
}

// A01-3: constant-time token comparison.
function tokensEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const ab = Buffer.from(a);
  const bb = Buffer.from(b);
  if (ab.length !== bb.length) return false;
  return crypto.timingSafeEqual(ab, bb);
}

// ----------------------------------------------------------------------------
// Branding (company name, domain, logo) — persists to data/config.json
// ----------------------------------------------------------------------------
// (DATA_DIR itself is defined near the top of the file — the secrets block needs it first.)
const CONFIG_PATH = path.join(DATA_DIR, 'config.json');

// Logo size cap. The data URI prefix is small; we cap the whole string at ~256 KB.
const LOGO_MAX_BYTES = 256 * 1024;
const LOGO_MIME_ALLOW = ['image/png', 'image/jpeg', 'image/webp', 'image/svg+xml'];

// CSS custom-property colour defaults — kept in sync with the :root blocks in
// the player / host / admin HTML files. Operators can override each via the
// Branding tab; missing keys fall back to these.
const DEFAULT_THEME = Object.freeze({
  navyDeep:    '#020625',
  navyMid:     '#050d3d',
  navyLight:   '#0a1660',
  gold:        '#f4c430',
  goldBright:  '#ffd700',
  goldDim:     '#8a6d10',
  red:         '#c41e3a',
  green:       '#1ea14a',
  white:       '#f5f3e8'
});

// Default privacy notice rendered on the player join screen. AU Privacy Act
// 1988 (APP 5) asks the collector to inform individuals at point of collection;
// this string is the boot-time default and is overridable per deployment via
// admin → Branding → Privacy notice (or the CONSENT_TEXT env var).
const DEFAULT_CONSENT_TEXT =
  'By joining you agree to share your name and work email with the session facilitator. ' +
  'Data is held in memory only, exported as a CSV at the end of the session, and cleared when the server restarts.';

const DEFAULT_BRANDING = {
  companyName: '',
  companyDomain: '',
  restrictDomain: false,
  logoDataUri: '',    // empty = no logo
  tagline: '',
  publicBaseUrl: '',  // overrides PUBLIC_BASE_URL env var at runtime
  levelStyle: 'money',  // 'money' = $100→$1M; 'levels' = "Level 1" → "Level N"
  showNamesAtEnd: true, // true = show player names + run award ceremony at game end; false = anonymise
  answerLockMode: 'quick',  // 'quick' = tap-to-commit (current); 'confirm' = tap-then-Lock-In
  eliminatedCanAnswer: false, // when true, eliminated players can still tap (no scoring, just engagement)
  quizTitle: 'Omega Quiz',    // display title on player / host (overridden by companyName when set)
  quizCategory: 'cyber',      // informational tag from the loaded sample pack
  // Privacy notice shown above the Join button on the player screen. Authored
  // by the operator so each deployment can meet its own legal obligations.
  consentText: DEFAULT_CONSENT_TEXT,
  // Lifeline refill schedule. When the host opens & applies a lifeline,
  // we mark just that lifeline type used. The remaining two can still fire
  // in the same round. This setting decides when they get topped up again:
  //   'never'         — one of each per game (default; classic WWTBAM)
  //   'each-question' — fresh set every question (party / training mode)
  //   'at-bonus'      — fresh set when the bonus / tiebreaker round starts
  lifelineRefill: 'never',
  // Seconds each question stays open before answers lock (0 = no timer).
  // A question's own `seconds` overrides it. The host still reveals by hand.
  questionSeconds: 45,
  // Speaker (mute) buttons. The board's is always there otherwise; the
  // phones' only exists in dramatic mode. Hidden buttons keep the last
  // audio state that browser chose.
  showSoundToggleBoard: true,
  showSoundTogglePhones: true,
  // Keep a record of every game (standings, every answer, the questions
  // asked, names as entered) under DATA_DIR/sessions, until deleted.
  recordSessions: true,
  // Session closed flag — when true the player and host pages show a
  // "session ended" view, new joins are rejected, but the admin can still
  // sign in and reopen. Use case: shut down the storefront between
  // training sessions without taking the process down (PaaS auto-restart
  // makes a true shutdown unreliable anyway).
  sessionClosed: false,
  // Optional CTA shown on the "session ended" screen — e.g. link to a
  // post-session survey or follow-up training. Empty disables the button.
  closedSessionCtaLabel: '',
  closedSessionCtaUrl: '',
  // Optional call to action on every player's end-of-game screen, next to
  // "Email me my results" — e.g. "Book time with IT". Empty disables it.
  endGameCtaLabel: '',
  endGameCtaUrl: '',
  // 'standard' keeps transitions quiet. 'dramatic' adds a suspense sting and
  // staged reveal when a question lands on the board, a drum-roll before the
  // answer, and tap sounds plus richer transitions on the phones.
  presentationStyle: 'standard',
  theme: { ...DEFAULT_THEME }
};

const HEX_RE = /^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6})$/;

// Normalise + validate a theme object. Unknown keys are dropped; invalid hex
// values fall back to DEFAULT_THEME (or throw in strict mode).
function validateTheme(raw, { tolerant = false } = {}) {
  raw = raw && typeof raw === 'object' ? raw : {};
  const out = { ...DEFAULT_THEME };
  for (const key of Object.keys(DEFAULT_THEME)) {
    if (raw[key] === undefined) continue;
    if (typeof raw[key] !== 'string') {
      if (tolerant) continue;
      throw new Error(`theme.${key} must be a string`);
    }
    const v = raw[key].trim().toLowerCase();
    if (!HEX_RE.test(v)) {
      if (tolerant) continue;
      throw new Error(`theme.${key} is not a valid hex colour (got "${raw[key]}")`);
    }
    // Normalise 3-digit shortform to 6-digit so the client / CSS sees consistent values.
    out[key] = v.length === 4 ? '#' + v.slice(1).split('').map(c => c + c).join('') : v;
  }
  return out;
}

// Detect host shapes that should default to http:// rather than https:// when
// the operator omits the scheme. Local IPs and "localhost"-ish hosts almost
// never have a TLS cert, and silently prepending https:// makes the page fail
// to load. Public hostnames still default to https://.
function looksLikePlainHttpHost(host) {
  if (!host) return false;
  // Strip optional :port
  const bare = host.replace(/:\d+$/, '').toLowerCase();
  if (bare === 'localhost' || bare.endsWith('.local') || bare.endsWith('.localhost')) return true;
  // IPv4
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(bare)) return true;
  // IPv6 (bracketed form): [::1], [fe80::...]
  if (bare.startsWith('[') && bare.endsWith(']')) return true;
  // IPv6 (unbracketed) — contains colon AND no letters mixed with dots like a TLD
  if (bare.includes(':') && !/\.[a-z]{2,}$/.test(bare)) return true;
  return false;
}

// Normalise/validate a public-base URL: must be http(s), trailing slash stripped,
// no userinfo, no fragments or paths beyond `/`. Returns the cleaned URL or
// throws.
//
// Scheme defaulting:
//   - "https://example.com"      → https://example.com (kept)
//   - "http://192.168.1.5:3000"  → http://...           (kept)
//   - "example.com"              → https://example.com  (assume hosted = https)
//   - "192.168.1.5:3000"         → http://...           (IP shape = plain http)
//   - "localhost:3000"           → http://localhost:3000
function parsePublicBaseUrl(raw) {
  let v = String(raw || '').trim();
  if (!v) return '';
  if (!/^https?:\/\//i.test(v)) {
    const scheme = looksLikePlainHttpHost(v) ? 'http://' : 'https://';
    v = scheme + v;
  }
  let u;
  try { u = new URL(v); } catch { throw new Error('publicBaseUrl is not a valid URL'); }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') throw new Error('publicBaseUrl must use http or https');
  if (u.username || u.password) throw new Error('publicBaseUrl must not contain credentials');
  if (u.search || u.hash) throw new Error('publicBaseUrl must not contain query or hash');
  if (u.pathname && u.pathname !== '/') throw new Error('publicBaseUrl must not include a path');
  return u.protocol + '//' + u.host;
}

// Build a "first-run defaults" branding object from environment variables.
// Used only when data/config.json is missing — once the admin saves any
// branding, the on-disk config takes over and env vars are ignored. This
// keeps the .env story simple ("starting defaults") and avoids reverting
// admin UI edits on every restart.
function brandingFromEnv() {
  const e = process.env;
  const out = { ...DEFAULT_BRANDING };
  const truthy = v => /^(?:1|true|yes|on)$/i.test(String(v || '').trim());
  const setStr = (k, v) => { if (typeof v === 'string' && v.length > 0) out[k] = v; };

  setStr('companyName',   e.COMPANY_NAME);
  setStr('companyDomain', e.COMPANY_DOMAIN);
  if (e.RESTRICT_DOMAIN !== undefined) out.restrictDomain = truthy(e.RESTRICT_DOMAIN);
  setStr('tagline',       e.TAGLINE);
  setStr('publicBaseUrl', e.PUBLIC_BASE_URL);
  setStr('quizTitle',     e.QUIZ_TITLE);
  setStr('quizCategory',  e.QUIZ_CATEGORY);
  // CONSENT_TEXT can be a privacy notice or an empty string. Empty string
  // suppresses the notice entirely (operator accepts the legal risk).
  if (typeof e.CONSENT_TEXT === 'string') out.consentText = e.CONSENT_TEXT;
  if (e.LEVEL_STYLE === 'money' || e.LEVEL_STYLE === 'levels') out.levelStyle = e.LEVEL_STYLE;
  if (e.SHOW_NAMES_AT_END !== undefined) out.showNamesAtEnd = truthy(e.SHOW_NAMES_AT_END);
  if (e.ANSWER_LOCK_MODE === 'quick' || e.ANSWER_LOCK_MODE === 'confirm') out.answerLockMode = e.ANSWER_LOCK_MODE;
  if (e.ELIMINATED_CAN_ANSWER !== undefined) out.eliminatedCanAnswer = truthy(e.ELIMINATED_CAN_ANSWER);
  if (e.LIFELINE_REFILL === 'never' || e.LIFELINE_REFILL === 'each-question' || e.LIFELINE_REFILL === 'at-bonus') {
    out.lifelineRefill = e.LIFELINE_REFILL;
  }
  if (e.RECORD_SESSIONS !== undefined) out.recordSessions = truthy(e.RECORD_SESSIONS);
  if (e.SHOW_SOUND_TOGGLE_BOARD !== undefined) out.showSoundToggleBoard = truthy(e.SHOW_SOUND_TOGGLE_BOARD);
  if (e.SHOW_SOUND_TOGGLE_PHONES !== undefined) out.showSoundTogglePhones = truthy(e.SHOW_SOUND_TOGGLE_PHONES);
  if (e.QUESTION_SECONDS !== undefined && /^\d{1,3}$/.test(String(e.QUESTION_SECONDS).trim())) {
    const n = parseInt(e.QUESTION_SECONDS, 10);
    if (n === 0 || (n >= QUESTION_SECONDS_MIN && n <= QUESTION_SECONDS_MAX)) out.questionSeconds = n;
  }
  // Session-closed CTA defaults — first-run only; admin saves win once
  // data/config.json exists, same precedence as the other branding fields.
  setStr('closedSessionCtaLabel', e.CLOSED_SESSION_CTA_LABEL);
  setStr('closedSessionCtaUrl',   e.CLOSED_SESSION_CTA_URL);
  // End-of-game CTA on every player's final screen, and the presentation style.
  setStr('endGameCtaLabel', e.END_GAME_CTA_LABEL);
  setStr('endGameCtaUrl',   e.END_GAME_CTA_URL);
  if (e.PRESENTATION_STYLE === 'standard' || e.PRESENTATION_STYLE === 'dramatic') out.presentationStyle = e.PRESENTATION_STYLE;

  // Theme overrides — one env var per CSS variable, validated against the
  // same hex regex the admin form uses so bad values fall through to defaults.
  const theme = { ...DEFAULT_THEME };
  const themeMap = {
    THEME_NAVY_DEEP:   'navyDeep',
    THEME_NAVY_MID:    'navyMid',
    THEME_NAVY_LIGHT:  'navyLight',
    THEME_GOLD:        'gold',
    THEME_GOLD_BRIGHT: 'goldBright',
    THEME_GOLD_DIM:    'goldDim',
    THEME_RED:         'red',
    THEME_GREEN:       'green',
    THEME_WHITE:       'white'
  };
  for (const [envKey, themeKey] of Object.entries(themeMap)) {
    const v = (e[envKey] || '').trim();
    if (HEX_RE.test(v)) theme[themeKey] = v.toLowerCase();
  }
  out.theme = theme;

  // Run through the same validator the admin UI uses so e.g. companyDomain
  // gets shape-checked and companyName gets HTML-sanitised before persisting.
  // Tolerant mode means an invalid env var falls back to the default rather
  // than crashing the server.
  return validateBranding(out, { tolerant: true });
}

function loadBranding() {
  try {
    const raw = fs.readFileSync(CONFIG_PATH, 'utf8');
    const parsed = JSON.parse(raw);
    return validateBranding(parsed, { tolerant: true });
  } catch (e) {
    // No / corrupt config — fall back to env-overlay defaults. First-run
    // operators can set everything via .env; once saved via the admin UI,
    // the on-disk config wins and env vars stop being consulted.
    return brandingFromEnv();
  }
}

// Validate + normalise a branding payload. In tolerant mode (loading from disk),
// invalid individual fields fall back to defaults; in strict mode (from admin),
// any invalid field throws.
function validateBranding(raw, { tolerant = false } = {}) {
  raw = raw && typeof raw === 'object' ? raw : {};
  const out = { ...DEFAULT_BRANDING };

  // companyName: plain text, max 80 chars. We sanitise as HTML to be safe when
  // the client interpolates it into the page title.
  if (typeof raw.companyName === 'string') {
    out.companyName = sanitizeQuestionHtml(raw.companyName.trim().slice(0, 80));
  } else if (!tolerant && raw.companyName !== undefined) {
    throw new Error('companyName must be a string');
  }

  // companyDomain: lowercase, regex-checked
  if (typeof raw.companyDomain === 'string') {
    const d = raw.companyDomain.trim().toLowerCase().replace(/^@/, '');
    if (d === '' || /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(d)) {
      out.companyDomain = d;
    } else if (!tolerant) {
      throw new Error('companyDomain must look like example.com');
    }
  } else if (!tolerant && raw.companyDomain !== undefined) {
    throw new Error('companyDomain must be a string');
  }

  // restrictDomain: boolean
  out.restrictDomain = !!raw.restrictDomain;

  // tagline: plain text, max 120 chars
  if (typeof raw.tagline === 'string') {
    out.tagline = sanitizeQuestionHtml(raw.tagline.trim().slice(0, 120));
  } else if (!tolerant && raw.tagline !== undefined) {
    throw new Error('tagline must be a string');
  }

  // logoDataUri: must be data:image/(png|jpeg|webp|svg+xml);base64,…  AND under cap.
  if (typeof raw.logoDataUri === 'string' && raw.logoDataUri.length > 0) {
    const m = raw.logoDataUri.match(/^data:([a-z0-9.+/-]+);base64,([A-Za-z0-9+/=]+)$/i);
    if (!m) {
      if (tolerant) { /* drop the logo */ }
      else throw new Error('logoDataUri must be a base64 data URI');
    } else if (!LOGO_MIME_ALLOW.includes(m[1].toLowerCase())) {
      if (tolerant) { /* drop */ }
      else throw new Error('logoDataUri MIME not allowed (use PNG, JPEG, WEBP, or SVG)');
    } else if (raw.logoDataUri.length > LOGO_MAX_BYTES) {
      if (tolerant) { /* drop */ }
      else throw new Error('logo is larger than ' + Math.floor(LOGO_MAX_BYTES / 1024) + ' KB');
    } else {
      out.logoDataUri = raw.logoDataUri;
    }
  } else if (!tolerant && raw.logoDataUri !== undefined && raw.logoDataUri !== '') {
    throw new Error('logoDataUri must be a string');
  }

  // publicBaseUrl: validated by parsePublicBaseUrl (drops trailing slash, no path).
  if (typeof raw.publicBaseUrl === 'string') {
    try { out.publicBaseUrl = parsePublicBaseUrl(raw.publicBaseUrl); }
    catch (e) { if (!tolerant) throw e; }
  } else if (!tolerant && raw.publicBaseUrl !== undefined && raw.publicBaseUrl !== '') {
    throw new Error('publicBaseUrl must be a string');
  }

  // levelStyle: enum
  if (raw.levelStyle !== undefined) {
    if (raw.levelStyle === 'money' || raw.levelStyle === 'levels') out.levelStyle = raw.levelStyle;
    else if (!tolerant) throw new Error('levelStyle must be "money" or "levels"');
  }

  // showNamesAtEnd: boolean (default true). Drives whether the host projector
  // reveals player names in the final podium and runs the award ceremony.
  if (raw.showNamesAtEnd !== undefined) {
    out.showNamesAtEnd = !!raw.showNamesAtEnd;
  }

  // answerLockMode: enum
  if (raw.answerLockMode !== undefined) {
    if (raw.answerLockMode === 'quick' || raw.answerLockMode === 'confirm') out.answerLockMode = raw.answerLockMode;
    else if (!tolerant) throw new Error('answerLockMode must be "quick" or "confirm"');
  }

  // eliminatedCanAnswer: boolean
  if (raw.eliminatedCanAnswer !== undefined) {
    out.eliminatedCanAnswer = !!raw.eliminatedCanAnswer;
  }

  // lifelineRefill: enum — when used lifelines come back. 'never' is the
  // classic single-set-per-game; 'each-question' refills every question;
  // 'at-bonus' refills at the bonus/tiebreaker round only.
  if (raw.lifelineRefill !== undefined) {
    if (raw.lifelineRefill === 'never' || raw.lifelineRefill === 'each-question' || raw.lifelineRefill === 'at-bonus') {
      out.lifelineRefill = raw.lifelineRefill;
    } else if (!tolerant) {
      throw new Error('lifelineRefill must be "never", "each-question", or "at-bonus"');
    }
  }

  // recordSessions: boolean (default true).
  if (raw.recordSessions !== undefined) out.recordSessions = !!raw.recordSessions;

  // showSoundToggleBoard / showSoundTogglePhones: booleans (default true).
  if (raw.showSoundToggleBoard !== undefined) out.showSoundToggleBoard = !!raw.showSoundToggleBoard;
  if (raw.showSoundTogglePhones !== undefined) out.showSoundTogglePhones = !!raw.showSoundTogglePhones;

  // questionSeconds: 0 (no timer) or QUESTION_SECONDS_MIN..MAX whole seconds.
  if (raw.questionSeconds !== undefined) {
    const n = typeof raw.questionSeconds === 'string' && raw.questionSeconds.trim() !== '' ? Number(raw.questionSeconds) : raw.questionSeconds;
    if (n === 0 || (Number.isInteger(n) && n >= QUESTION_SECONDS_MIN && n <= QUESTION_SECONDS_MAX)) {
      out.questionSeconds = n;
    } else if (!tolerant) {
      throw new Error(`questionSeconds must be 0 (off) or a whole number of seconds from ${QUESTION_SECONDS_MIN} to ${QUESTION_SECONDS_MAX}`);
    }
  }

  // sessionClosed: boolean. When true, new player joins are blocked and the
  // player/host pages show a "session ended" view. The admin can reopen.
  if (raw.sessionClosed !== undefined) {
    out.sessionClosed = !!raw.sessionClosed;
  }

  // Call-to-action pairs (label + URL): the "session ended" screen and the
  // player's end-of-game screen. Label: 0–60 chars, plain text after
  // sanitisation. URL: http(s) or mailto:, max 500 chars, empty allowed;
  // obvious XSS / control characters are rejected.
  for (const [labelKey, urlKey] of [['closedSessionCtaLabel', 'closedSessionCtaUrl'], ['endGameCtaLabel', 'endGameCtaUrl']]) {
    if (typeof raw[labelKey] === 'string') {
      out[labelKey] = sanitizeQuestionHtml(raw[labelKey].trim().slice(0, 60));
    } else if (!tolerant && raw[labelKey] !== undefined) {
      throw new Error(`${labelKey} must be a string`);
    }
    if (typeof raw[urlKey] === 'string') {
      const v = raw[urlKey].trim().slice(0, 500);
      if (v === '') {
        out[urlKey] = '';
      } else if (/^(https?:\/\/|mailto:)/i.test(v)) {
        if (/[\x00-\x1f<>"`]/.test(v)) {
          if (!tolerant) throw new Error(`${urlKey} contains invalid characters`);
        } else {
          out[urlKey] = v;
        }
      } else if (!tolerant) {
        throw new Error(`${urlKey} must start with https://, http://, or mailto:`);
      }
    } else if (!tolerant && raw[urlKey] !== undefined) {
      throw new Error(`${urlKey} must be a string`);
    }
  }

  // presentationStyle: 'standard' or 'dramatic'. Anything else keeps the
  // default when tolerant and is rejected from the admin form.
  if (typeof raw.presentationStyle === 'string') {
    if (raw.presentationStyle === 'standard' || raw.presentationStyle === 'dramatic') {
      out.presentationStyle = raw.presentationStyle;
    } else if (!tolerant) {
      throw new Error('presentationStyle must be "standard" or "dramatic"');
    }
  } else if (!tolerant && raw.presentationStyle !== undefined) {
    throw new Error('presentationStyle must be a string');
  }

  // quizTitle: trimmed string, max 80 chars, HTML-escaped via the question
  // sanitiser. Blank is allowed once a company name exists — the host board
  // and player screen then show the organisation alone. With no company name
  // either, fall back to the product name so no page renders an empty heading.
  if (typeof raw.quizTitle === 'string') {
    const title = sanitizeQuestionHtml(raw.quizTitle.trim().slice(0, 80));
    out.quizTitle = title || (out.companyName ? '' : DEFAULT_BRANDING.quizTitle);
  } else if (!tolerant && raw.quizTitle !== undefined) {
    throw new Error('quizTitle must be a string');
  }
  // consentText: 0–800 chars, HTML-sanitised through the same allowlist as
  // question content (so <em>, <br>, and <span class="mono"> can be used to
  // format the notice). Empty string opts out of showing any notice.
  if (typeof raw.consentText === 'string') {
    const trimmed = raw.consentText.trim().slice(0, 800);
    out.consentText = trimmed === '' ? '' : sanitizeQuestionHtml(trimmed);
  } else if (!tolerant && raw.consentText !== undefined) {
    throw new Error('consentText must be a string');
  }
  // quizCategory: lowercase slug, alphanumeric + hyphens, max 40
  if (typeof raw.quizCategory === 'string') {
    const slug = raw.quizCategory.trim().toLowerCase().replace(/[^a-z0-9-]+/g, '-').slice(0, 40);
    out.quizCategory = slug;
  } else if (!tolerant && raw.quizCategory !== undefined) {
    throw new Error('quizCategory must be a string');
  }

  // theme: per-key hex validation; unknown keys ignored.
  try { out.theme = validateTheme(raw.theme, { tolerant }); }
  catch (e) { if (!tolerant) throw e; out.theme = { ...DEFAULT_THEME }; }

  return out;
}

function saveBranding(next) {
  writeFileAtomic(CONFIG_PATH, JSON.stringify(next, null, 2));
}

let branding = loadBranding();

// Pre-serialised HTTP cache for /branding.json (full + lite without logoDataUri).
// Rebuilt only when branding mutates, avoiding per-request JSON.stringify,
// weak-ETag hashing, and compression during join bursts.
let brandingHttpCache = { full: null, lite: null };
function buildJsonCacheEntry(obj) {
  const raw = Buffer.from(JSON.stringify(obj), 'utf8');
  // Weak ETag is valid across br/gzip/identity encodings (RFC 9110) and matches proxies that weaken ETags.
  const etag = 'W/"' + crypto.createHash('sha256').update(raw).digest('base64url').slice(0, 16) + '"';
  const gzip = zlib.gzipSync(raw, { level: 6 });
  const br = zlib.brotliCompressSync(raw, { params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 4 } });
  return { raw, gzip, br, etag };
}
function etagMatches(ifNoneMatch, etag) {
  if (!ifNoneMatch || typeof ifNoneMatch !== 'string') return false;
  const norm = s => s.trim().replace(/^W\//, '');
  const target = norm(etag);
  return ifNoneMatch.split(',').some(part => {
    const t = part.trim();
    return t === '*' || norm(t) === target;
  });
}
function refreshBrandingCache() {
  brandingHttpCache.full = buildJsonCacheEntry(branding);
  brandingHttpCache.lite = branding.logoDataUri
    ? buildJsonCacheEntry({ ...branding, logoDataUri: '' })
    : brandingHttpCache.full;
}
refreshBrandingCache();

// Resolution order for the URL used in QR codes, magic links, and the boot banner:
//   1. runtime admin override   (branding.publicBaseUrl)
//   2. PUBLIC_BASE_URL env var  (parsed/cleaned the same way)
//   3. incoming request's Host  (so /qr still works when neither is configured)
//   4. http://localhost:PORT    (boot-time fallback)
function envPublicBaseUrl() {
  if (!process.env.PUBLIC_BASE_URL) return '';
  try { return parsePublicBaseUrl(process.env.PUBLIC_BASE_URL); }
  catch (e) {
    logJson('warn', 'PUBLIC_BASE_URL env var ignored', { error: e.message });
    return '';
  }
}
const ENV_PUBLIC_BASE_URL = envPublicBaseUrl();

function getPublicBaseUrl(req) {
  if (branding.publicBaseUrl) return branding.publicBaseUrl;
  if (ENV_PUBLIC_BASE_URL)    return ENV_PUBLIC_BASE_URL;
  if (req) {
    const proto = isHttps(req) ? 'https' : 'http';
    return proto + '://' + req.get('host');
  }
  return 'http://localhost:' + PORT;
}

// --- Sessions (A01-1 / A07-1) ---
// Sign-ins last SESSION_TTL_HOURS (default 7 days) and slide: every request
// or WebSocket message from a session pushes its expiry out again, so a
// facilitator who uses the admin page every week is never signed out. They
// used to be a fixed 4 hours. Sessions are also kept in
// DATA_DIR/auth-sessions.json (0600) so a deploy or restart does not sign
// everyone out — provided COOKIE_SECRET is stable (env, or secrets.json
// with AUTO_PROVISION_SECRETS), or the cookies cannot be verified anyway.
const SESSION_TTL_HOURS_DEFAULT = 24 * 7;
function parseSessionTtlHours(v) {
  const n = Number(String(v === undefined || v === null ? '' : v).trim());
  if (!Number.isFinite(n) || n <= 0) return SESSION_TTL_HOURS_DEFAULT;
  return Math.min(24 * 365, Math.max(1, Math.round(n)));
}
const SESSION_TTL_MS = parseSessionTtlHours(process.env.SESSION_TTL_HOURS) * 60 * 60 * 1000;
// Renew at most once per step, so a busy admin page does not rewrite the
// file on every request.
const SESSION_RENEW_STEP_MS = Math.max(60 * 1000, Math.floor(SESSION_TTL_MS / 24));
const sessions = new Map(); // sessionId -> { id, role, expiresAt, createdAt, ip }
const AUTH_SESSIONS_PATH = path.join(DATA_DIR, 'auth-sessions.json');
let authSessionsSaveTimer = null;
function flushAuthSessions() {
  if (authSessionsSaveTimer) { clearTimeout(authSessionsSaveTimer); authSessionsSaveTimer = null; }
  if (CLI.command) return;
  const out = {};
  for (const [id, s] of sessions) out[id] = { role: s.role, expiresAt: s.expiresAt, createdAt: s.createdAt, ip: s.ip };
  try { writePrivateJson(AUTH_SESSIONS_PATH, { savedAt: new Date().toISOString(), sessions: out }); }
  catch (e) { logJson('warn', 'auth.sessions.save-failed', { error: e.message }); }
}
function scheduleAuthSessionsSave() {
  if (authSessionsSaveTimer || CLI.command) return;
  authSessionsSaveTimer = setTimeout(() => { authSessionsSaveTimer = null; flushAuthSessions(); }, 500);
  if (authSessionsSaveTimer.unref) authSessionsSaveTimer.unref();
}
function loadAuthSessions() {
  let raw;
  try { raw = JSON.parse(fs.readFileSync(AUTH_SESSIONS_PATH, 'utf8')); } catch { return 0; }
  const now = Date.now();
  let n = 0;
  for (const [id, s] of Object.entries((raw && raw.sessions) || {})) {
    if (!/^[a-f0-9]{64}$/.test(id) || !s || (s.role !== 'host' && s.role !== 'admin')) continue;
    if (!Number.isFinite(s.expiresAt) || s.expiresAt < now) continue;
    sessions.set(id, { id, role: s.role, expiresAt: s.expiresAt, createdAt: s.createdAt || now, ip: s.ip || null });
    n++;
  }
  if (n) logJson('info', 'auth.sessions.restored', { count: n });
  return n;
}
if (!CLI.command) loadAuthSessions();

function createSession(role, ip) {
  const id = crypto.randomBytes(32).toString('hex');
  sessions.set(id, { id, role, expiresAt: Date.now() + SESSION_TTL_MS, createdAt: Date.now(), ip });
  scheduleAuthSessionsSave();
  return id;
}
function deleteSession(id) { if (id && sessions.delete(id)) scheduleAuthSessionsSave(); }
// Reading a session is activity: the expiry slides forward (at most once
// per SESSION_RENEW_STEP_MS). `cookieRefreshDue` tells the next HTTP
// response to send a fresh cookie so the browser's copy slides too.
function getSession(id, { touch = true } = {}) {
  if (!id) return null;
  const s = sessions.get(id);
  if (!s) return null;
  const now = Date.now();
  if (s.expiresAt < now) { sessions.delete(id); scheduleAuthSessionsSave(); return null; }
  if (touch && s.expiresAt < now + SESSION_TTL_MS - SESSION_RENEW_STEP_MS) {
    s.expiresAt = now + SESSION_TTL_MS;
    s.cookieRefreshDue = true;
    scheduleAuthSessionsSave();
  }
  return s;
}
function signValue(value) {
  return crypto.createHmac('sha256', COOKIE_SECRET).update(value).digest('hex');
}
function packCookie(sessionId) {
  return sessionId + '.' + signValue(sessionId);
}
function unpackCookie(raw) {
  if (!raw || typeof raw !== 'string') return null;
  const idx = raw.lastIndexOf('.');
  if (idx < 0) return null;
  const id = raw.slice(0, idx);
  const sig = raw.slice(idx + 1);
  if (!tokensEqual(sig, signValue(id))) return null;
  return id;
}
function parseCookies(header) {
  const out = {};
  if (!header) return out;
  header.split(/;\s*/).forEach(part => {
    const eq = part.indexOf('=');
    if (eq < 0) return;
    const k = part.slice(0, eq).trim();
    const v = part.slice(eq + 1).trim();
    // decodeURIComponent throws URIError on malformed `%` sequences. Treat the
    // raw value as-is in that case — the downstream cookie verifier will
    // simply reject it. Without this catch a single bad cookie would crash
    // the WS upgrade handler and (via uncaughtException) the whole process.
    try { out[k] = decodeURIComponent(v); }
    catch { out[k] = v; }
  });
  return out;
}
function sessionFromReq(req) {
  const cookies = parseCookies(req.headers.cookie || '');
  const id = unpackCookie(cookies.omegaquiz_sess);
  return getSession(id);
}
function isHttps(req) {
  return req.secure || req.headers['x-forwarded-proto'] === 'https';
}
function setSessionCookie(req, res, sessionId) {
  const parts = [
    'omegaquiz_sess=' + encodeURIComponent(packCookie(sessionId)),
    'HttpOnly',
    'SameSite=Strict',
    'Path=/',
    'Max-Age=' + Math.floor(SESSION_TTL_MS / 1000)
  ];
  if (isHttps(req) || process.env.NODE_ENV === 'production') parts.push('Secure');
  res.setHeader('Set-Cookie', parts.join('; '));
}
function clearSessionCookie(res) {
  res.setHeader('Set-Cookie', 'omegaquiz_sess=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0');
}

// --- Magic-link tokens (one-shot, time-limited URL login) ---
// These are short-lived, single-use tokens used as a UX shortcut. The static
// HOST_TOKEN / ADMIN_TOKEN env vars remain the durable credentials behind the
// form login. Because each magic token is consumed on first use AND expires
// after MAGIC_TTL_MS, its appearance in browser history / server logs has no
// lasting security value — the cost of leaking it falls off a cliff at first click.
// Magic links last MAGIC_TTL_MS by default (an hour; they were ten
// minutes) and can be minted with any lifetime between MAGIC_TTL_MIN_MS and
// MAGIC_TTL_MAX_MS, single-use or reusable until they expire (to share with
// a co-presenter). Opening a link shows a page with a Sign in button; only
// that button's POST consumes the token, so mail scanners (Safelinks,
// Sophos) and chat previews that fetch the URL no longer burn it.
const MAGIC_TTL_MS = 60 * 60 * 1000;
const MAGIC_TTL_MIN_MS = 5 * 60 * 1000;
const MAGIC_TTL_MAX_MS = 7 * 24 * 60 * 60 * 1000;
const magicLinks = new Map(); // token -> { role, expiresAt, reusable, uses, createdAt }
function clampMagicTtl(ms) {
  const n = Number(ms);
  if (!Number.isFinite(n) || n <= 0) return MAGIC_TTL_MS;
  return Math.min(MAGIC_TTL_MAX_MS, Math.max(MAGIC_TTL_MIN_MS, Math.round(n)));
}
function mintMagicToken(role, { ttlMs, reusable = false } = {}) {
  const token = crypto.randomBytes(32).toString('base64url');
  const now = Date.now();
  magicLinks.set(token, { role, expiresAt: now + clampMagicTtl(ttlMs === undefined ? MAGIC_TTL_MS : ttlMs), reusable: !!reusable, uses: 0, createdAt: now });
  return token;
}
// Look without consuming: the interstitial page uses this, so a fetch by a
// link scanner changes nothing.
function peekMagicToken(token) {
  if (typeof token !== 'string' || !token) return null;
  const entry = magicLinks.get(token);
  if (!entry) return null;
  if (entry.expiresAt < Date.now()) { magicLinks.delete(token); return null; }
  return entry;
}
function consumeMagicToken(token) {
  if (typeof token !== 'string' || !token) return null;
  const entry = magicLinks.get(token);
  if (!entry) return null;
  // Single-use links go on first read — even if expired. Reusable links
  // stay until they expire.
  if (!entry.reusable) magicLinks.delete(token);
  if (entry.expiresAt < Date.now()) { magicLinks.delete(token); return null; }
  entry.uses = (entry.uses || 0) + 1;
  return entry;
}
function revokeMagicTokens() {
  const n = magicLinks.size;
  magicLinks.clear();
  return n;
}
function pruneExpiredMagic(now = Date.now()) {
  for (const [t, e] of magicLinks.entries()) if (e.expiresAt < now) magicLinks.delete(t);
  for (const [t, exp] of importedSignInTokens.entries()) if (exp < now) importedSignInTokens.delete(t);
}
// The 60 s sweep that used to live here now runs from pruneExpiredState(),
// defined after the rate-limit maps below, so one timer covers everything.

// Initial magic tokens minted at module load so the test harness can read them
// before server.listen fires the boot banner.
let HOST_MAGIC  = mintMagicToken('host');
let ADMIN_MAGIC = mintMagicToken('admin');

// --- Pending sign-in links (written by `node server.js links`) ---
// That subcommand runs in its own process and can't reach the magicLinks
// Map, so it drops freshly minted tokens into DATA_DIR/signin-links.json.
// We import the file at boot and again the moment /auth/magic sees a token
// it doesn't know — i.e. when the operator clicks the link. Imported tokens
// are remembered until they expire so a stale (or undeletable) file can
// never resurrect one that has already been consumed.
const SIGNIN_LINKS_PATH = path.join(DATA_DIR, 'signin-links.json');
const importedSignInTokens = new Map(); // token -> expiresAt
function importPendingSignInLinks() {
  let raw;
  try { raw = fs.readFileSync(SIGNIN_LINKS_PATH, 'utf8'); }
  catch { return 0; } // ENOENT is the normal case
  let list = null;
  try { list = JSON.parse(raw); } catch {}
  if (!Array.isArray(list)) list = [];
  const now = Date.now();
  let imported = 0;
  for (const e of list) {
    if (!e || typeof e.token !== 'string' || !e.token || e.token.length > 128) continue;
    if (e.role !== 'host' && e.role !== 'admin') continue;
    const expiresAt = Number(e.expiresAt);
    if (!Number.isFinite(expiresAt) || expiresAt <= now) continue;
    if (importedSignInTokens.has(e.token)) continue;
    magicLinks.set(e.token, { role: e.role, expiresAt, reusable: !!e.reusable, uses: 0, createdAt: now });
    importedSignInTokens.set(e.token, expiresAt);
    imported++;
  }
  // The tokens now live in memory; the file has done its job. Best-effort
  // delete — if it fails, the importedSignInTokens guard keeps re-reads harmless.
  try { fs.unlinkSync(SIGNIN_LINKS_PATH); } catch {}
  if (imported) logJson('info', 'auth.signin-links.imported', { count: imported });
  return imported;
}
if (!CLI.command) importPendingSignInLinks();

// --- Re-keying without a restart ---
// Where a role's recovery token comes from decides whether we may rotate it:
//   env       — HOST_TOKEN / ADMIN_TOKEN in the environment (Fly secrets,
//               Render env vars, docker -e). Always wins; rotate it there.
//   file      — AUTO_PROVISION_SECRETS is on and the value lives in
//               DATA_DIR/secrets.json. Rotatable in place, picked up live.
//   ephemeral — dev mode: generated per boot and printed on the banner.
function recoveryTokenSource(role) {
  if (process.env[role === 'admin' ? 'ADMIN_TOKEN' : 'HOST_TOKEN']) return 'env';
  return AUTO_PROVISION_SECRETS ? 'file' : 'ephemeral';
}
function recoveryTokenFor(role) { return role === 'admin' ? ADMIN_TOKEN : HOST_TOKEN; }
function setRecoveryToken(role, value) { if (role === 'admin') ADMIN_TOKEN = value; else HOST_TOKEN = value; }

// What the admin UI shows in Settings → Sign-in & keys. Never carries values.
function keysStatus() {
  const one = role => ({
    source: recoveryTokenSource(role),
    rotatedAt: recoveryTokenSource(role) === 'file'
      ? ((storedSecrets.rotatedAt && storedSecrets.rotatedAt[role]) || storedSecrets.generatedAt || null)
      : null
  });
  return {
    host: one('host'),
    admin: one('admin'),
    autoProvision: AUTO_PROVISION_SECRETS,
    secretsPath: AUTO_PROVISION_SECRETS ? SECRETS_PATH : null,
    magicTtlMs: MAGIC_TTL_MS,
    magicTtlMinMs: MAGIC_TTL_MIN_MS,
    magicTtlMaxMs: MAGIC_TTL_MAX_MS,
    outstandingLinks: [...magicLinks.values()].filter(e => e.expiresAt > Date.now()).length
  };
}

// Notice a secrets.json rewritten by `node server.js remint` (or by hand)
// without polling: one stat per recovery sign-in attempt, on a path that is
// already rate-limited. Env-managed roles are never touched. Returns the
// roles whose token changed.
const MIN_RECOVERY_TOKEN_LENGTH = 16;
function reloadSecretsFromDisk() {
  if (!AUTO_PROVISION_SECRETS) return [];
  let st;
  try { st = fs.statSync(SECRETS_PATH); }
  catch (e) {
    if (e.code !== 'ENOENT') logJson('warn', 'auth.secrets.reload-failed', { error: e.message });
    return [];
  }
  if (st.mtimeMs === secretsFileMtimeMs) return [];
  let parsed;
  try {
    const raw = JSON.parse(fs.readFileSync(SECRETS_PATH, 'utf8'));
    parsed = (raw && typeof raw === 'object') ? raw : {};
  } catch (e) {
    if (e.code !== 'ENOENT') logJson('warn', 'auth.secrets.reload-failed', { error: e.message });
    return [];
  }
  secretsFileMtimeMs = st.mtimeMs;
  storedSecrets = parsed;
  const changed = [];
  for (const role of ['host', 'admin']) {
    if (recoveryTokenSource(role) !== 'file') continue;
    const next = parsed[role + 'Token'];
    if (typeof next !== 'string' || next === recoveryTokenFor(role)) continue;
    if (next.length < MIN_RECOVERY_TOKEN_LENGTH) {
      logJson('warn', 'auth.recovery-token.ignored', { role, reason: `shorter than ${MIN_RECOVERY_TOKEN_LENGTH} chars` });
      continue;
    }
    setRecoveryToken(role, next);
    changed.push(role);
  }
  if (changed.length) {
    logJson('warn', 'auth.recovery-token.reloaded', { roles: changed });
    logEvent('auth', `Recovery token reloaded from ${path.basename(SECRETS_PATH)} for ${changed.join(', ')}`);
  }
  return changed;
}

// Mint a new recovery token for `role`, persist it, and make it live at once.
// Deliberately does NOT sign anyone out: the usual reason to rotate is a
// lost token, and the admin doing it from the UI holds a session cookie,
// not the token. Sessions live in memory, so a restart is the "everyone
// out" switch. Refuses env-managed and dev-ephemeral tokens (rotating those
// in memory would silently un-rotate on the next boot) and hands back a
// fresh suggested value instead.
function rotateRecoveryToken(role, { via = 'unknown' } = {}) {
  if (role !== 'host' && role !== 'admin') return { ok: false, role, reason: 'unknown-role' };
  const envName = role === 'admin' ? 'ADMIN_TOKEN' : 'HOST_TOKEN';
  const source = recoveryTokenSource(role);
  if (source !== 'file') {
    return {
      ok: false, role, source,
      reason: source === 'env'
        ? `${envName} is set in the server environment, which always wins over the secrets file. Change it there and restart.`
        : 'Recovery tokens are regenerated on every boot in dev mode. Set AUTO_PROVISION_SECRETS=true (or the env var) to make them durable.',
      suggested: cryptoToken(role)
    };
  }
  // Re-read first so a rotation from the CLI and one from the admin UI
  // can't clobber each other's writes.
  reloadSecretsFromDisk();
  const token = cryptoToken(role);
  const rotatedAt = new Date().toISOString();
  const next = {
    ...storedSecrets,
    [role + 'Token']: token,
    rotatedAt: { ...(storedSecrets.rotatedAt && typeof storedSecrets.rotatedAt === 'object' ? storedSecrets.rotatedAt : {}), [role]: rotatedAt }
  };
  writeSecretsFile(next); // throws if DATA_DIR isn't writable — callers report it
  storedSecrets = next;
  setRecoveryToken(role, token);
  logJson('warn', 'auth.recovery-token.rotated', { role, via });
  logEvent('auth', `Recovery token rotated for role=${role} via ${via}. The previous token no longer works.`);
  return { ok: true, role, source, token, rotatedAt };
}

// --- Login rate limiter (A04-2 / A07-3) ---
// 5 failures inside LOGIN_WINDOW_MS triggers a LOGIN_BLOCK_MS cooldown. The
// firstAt field gates the window-reset: without it, a freshly-created entry
// (blockedUntil=0, which is always < now) would be reset on every failure
// and the limiter would never bite. See the matching shape on recordJoinFailure.
const LOGIN_FAILURE_MAX = 5;
const LOGIN_BLOCK_MS    = 5 * 60 * 1000;
const LOGIN_WINDOW_MS   = 15 * 60 * 1000;
const loginFailures = new Map(); // ip -> { count, firstAt, blockedUntil }
function recordLoginFailure(ip) {
  const now = Date.now();
  let entry = loginFailures.get(ip);
  // Reset only when there's no entry, OR the block expired AND the failure
  // window has elapsed since firstAt. Without the firstAt guard, blockedUntil=0
  // is always < now and we'd zero the counter on every call.
  if (!entry || (entry.blockedUntil < now && (now - entry.firstAt) > LOGIN_WINDOW_MS)) {
    entry = { count: 0, firstAt: now, blockedUntil: 0 };
  }
  entry.count++;
  if (entry.count >= LOGIN_FAILURE_MAX) entry.blockedUntil = now + LOGIN_BLOCK_MS;
  loginFailures.set(ip, entry);
}
function isBlocked(ip) {
  const e = loginFailures.get(ip);
  return !!(e && e.blockedUntil > Date.now());
}
function clearLoginFailures(ip) { loginFailures.delete(ip); }

// --- WebSocket player:join rate limiter (A01-6 follow-up) ---
// Six-digit join code + per-client throttling keeps public joining practical
// without trusting spoofable proxy headers from direct-to-origin traffic.
// The limit counts wrong codes per public address, and an office on one
// Wi-Fi shares a single address: at 8, a handful of typos or stale saved
// codes shut every phone in the room out for five minutes. 30 a minute
// (JOIN_FAILURE_MAX to change it) still holds a brute-forcer to a few hundred
// of the 900,000 codes per address per hour, and a phone rejoining with its
// saved seat never reaches this check.
function parseJoinFailureMax(raw) {
  if (raw === undefined || raw === null || String(raw).trim() === '') return 30;
  const n = Number(raw);
  if (!Number.isFinite(n)) return 30;
  return Math.max(3, Math.min(500, Math.round(n)));
}
const JOIN_FAILURE_MAX = parseJoinFailureMax(process.env.JOIN_FAILURE_MAX);
const JOIN_BLOCK_MS    = 5 * 60 * 1000;
const JOIN_WINDOW_MS   = 60 * 1000;
const joinFailures = new Map(); // ip -> { count, firstAt, blockedUntil }
function recordJoinFailure(ip) {
  const now = Date.now();
  let entry = joinFailures.get(ip);
  // Reset the window when previous failures aged out, so a slow scan doesn't
  // accumulate strikes over the course of an hour.
  if (!entry || entry.blockedUntil < now && (now - entry.firstAt) > JOIN_WINDOW_MS) {
    entry = { count: 0, firstAt: now, blockedUntil: 0 };
  }
  entry.count++;
  if (entry.count >= JOIN_FAILURE_MAX) entry.blockedUntil = now + JOIN_BLOCK_MS;
  joinFailures.set(ip, entry);
}
function isJoinBlocked(ip) {
  const e = joinFailures.get(ip);
  return !!(e && e.blockedUntil > Date.now());
}
function clearJoinFailures(ip) { joinFailures.delete(ip); }

// --- New seats per public address ---
// Anyone who can read the join code off the projector could script a single
// connection into hundreds of fake players, each needing its own Kick. One
// seat per connection (see handlePlayerJoin) stops that per connection; this
// caps new players per address in a 10-minute window. An office on one Wi-Fi
// shares one address, so the default (150, JOINS_PER_ADDRESS_MAX) is sized
// for the whole room. Rejoins and lobby takeovers don't count.
function parseJoinsPerAddressMax(raw) {
  if (raw === undefined || raw === null || String(raw).trim() === '') return 150;
  const n = Number(raw);
  if (!Number.isFinite(n)) return 150;
  return Math.max(10, Math.min(5000, Math.round(n)));
}
const JOINS_PER_ADDRESS_MAX = parseJoinsPerAddressMax(process.env.JOINS_PER_ADDRESS_MAX);
const JOINS_PER_ADDRESS_WINDOW_MS = 10 * 60 * 1000;
const newJoins = new Map(); // ip -> { count, firstAt }
function newJoinsExhausted(ip, now = Date.now()) {
  const e = newJoins.get(ip);
  return !!(e && now - e.firstAt <= JOINS_PER_ADDRESS_WINDOW_MS && e.count >= JOINS_PER_ADDRESS_MAX);
}
function recordNewJoin(ip, now = Date.now()) {
  let e = newJoins.get(ip);
  if (!e || now - e.firstAt > JOINS_PER_ADDRESS_WINDOW_MS) { e = { count: 0, firstAt: now }; newJoins.set(ip, e); }
  e.count++;
}
function clearNewJoins(ip) { newJoins.delete(ip); }

// --- Periodic sweep of expiring in-memory state ---
// Failure buckets used to be removed only on a successful sign-in / join, and
// sessions only when their cookie was next presented. A client who could mint
// a fresh "IP" per request (the pre-v1.1.2 X-Forwarded-For bug, or simply a
// hand on an IPv6 /64) therefore grew these Maps without bound. The sweep
// drops exactly what the hot paths already treat as expired — the predicate
// below is the reset branch of recordLoginFailure / recordJoinFailure — so it
// never changes a decision, only memory. `now` is a parameter so tests can
// fast-forward without faking the clock.
function pruneFailureMap(map, windowMs, now) {
  for (const [key, e] of map) {
    if (e.blockedUntil < now && (now - e.firstAt) > windowMs) map.delete(key);
  }
}
function pruneExpiredState(now = Date.now()) {
  pruneExpiredMagic(now);
  pruneFailureMap(loginFailures, LOGIN_WINDOW_MS, now);
  pruneFailureMap(joinFailures, JOIN_WINDOW_MS, now);
  for (const [ip, e] of newJoins) if (now - e.firstAt > JOINS_PER_ADDRESS_WINDOW_MS) newJoins.delete(ip);
  let expired = 0;
  for (const [id, s] of sessions) if (s.expiresAt < now) { sessions.delete(id); expired++; }
  if (expired) scheduleAuthSessionsSave();
}
setInterval(pruneExpiredState, 60_000).unref?.();
// Sizes only — never the contents — so the test harness can prove the sweep
// bounds memory without being handed live session ids.
function inMemoryStateSizes() {
  return { sessions: sessions.size, magicLinks: magicLinks.size, loginFailures: loginFailures.size, joinFailures: joinFailures.size };
}

const CLOUDFLARE_EDGE_CIDRS = [
  '173.245.48.0/20',
  '103.21.244.0/22',
  '103.22.200.0/22',
  '103.31.4.0/22',
  '141.101.64.0/18',
  '108.162.192.0/18',
  '190.93.240.0/20',
  '188.114.96.0/20',
  '197.234.240.0/22',
  '198.41.128.0/17',
  '162.158.0.0/15',
  '104.16.0.0/13',
  '104.24.0.0/14',
  '172.64.0.0/13',
  '131.0.72.0/22',
  '2400:cb00::/32',
  '2606:4700::/32',
  '2803:f800::/32',
  '2405:b500::/32',
  '2405:8100::/32',
  '2a06:98c0::/29',
  '2c0f:f248::/32'
];

function normalizeIp(ip) {
  let out = String(ip || '').trim();
  if (!out) return '';
  if (out.startsWith('[') && out.endsWith(']')) out = out.slice(1, -1);
  const zoneAt = out.indexOf('%');
  if (zoneAt >= 0) out = out.slice(0, zoneAt);
  if (out.toLowerCase().startsWith('::ffff:')) {
    const mapped = out.slice(7);
    if (net.isIP(mapped) === 4) return mapped;
  }
  return out;
}

function ipv4ToBytes(ip) {
  const parts = String(ip || '').split('.');
  if (parts.length !== 4) return null;
  const bytes = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (!Number.isInteger(n) || n < 0 || n > 255) return null;
    bytes.push(n);
  }
  return Buffer.from(bytes);
}

function ipv6ToBytes(ip) {
  let src = String(ip || '').toLowerCase();
  if (src.includes('.')) {
    const lastColon = src.lastIndexOf(':');
    if (lastColon < 0) return null;
    const v4Bytes = ipv4ToBytes(src.slice(lastColon + 1));
    if (!v4Bytes) return null;
    src = src.slice(0, lastColon)
      + ':' + ((v4Bytes[0] << 8) | v4Bytes[1]).toString(16)
      + ':' + ((v4Bytes[2] << 8) | v4Bytes[3]).toString(16);
  }
  const halves = src.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  if (left.includes('') || right.includes('')) return null;
  const zeroCount = 8 - left.length - right.length;
  if (halves.length === 1 && zeroCount !== 0) return null;
  if (halves.length === 2 && zeroCount < 1) return null;
  const groups = [...left, ...Array(Math.max(0, zeroCount)).fill('0'), ...right];
  if (groups.length !== 8) return null;
  const out = Buffer.alloc(16);
  for (let i = 0; i < groups.length; i++) {
    if (!/^[0-9a-f]{1,4}$/.test(groups[i])) return null;
    out.writeUInt16BE(parseInt(groups[i], 16), i * 2);
  }
  return out;
}

function ipToBytes(ip) {
  const normalized = normalizeIp(ip);
  const version = net.isIP(normalized);
  if (version === 4) return ipv4ToBytes(normalized);
  if (version === 6) return ipv6ToBytes(normalized);
  return null;
}

function bytesMatchPrefix(ipBytes, rangeBytes, prefix) {
  if (ipBytes.length !== rangeBytes.length) return false;
  let bitsLeft = prefix;
  for (let i = 0; i < ipBytes.length && bitsLeft > 0; i++) {
    const bits = Math.min(8, bitsLeft);
    const mask = (0xff << (8 - bits)) & 0xff;
    if ((ipBytes[i] & mask) !== (rangeBytes[i] & mask)) return false;
    bitsLeft -= bits;
  }
  return true;
}

function ipMatchesCidr(ip, cidr) {
  const [range, prefixRaw] = String(cidr || '').split('/');
  const ipBytes = ipToBytes(ip);
  const rangeBytes = ipToBytes(range);
  const prefix = Number(prefixRaw);
  if (!ipBytes || !rangeBytes || ipBytes.length !== rangeBytes.length) return false;
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > ipBytes.length * 8) return false;
  return bytesMatchPrefix(ipBytes, rangeBytes, prefix);
}

// Pre-parse static Cloudflare edge CIDRs once at startup into IPv4 / IPv6 tables.
const CLOUDFLARE_V4_CIDRS = [];
const CLOUDFLARE_V6_CIDRS = [];
for (const cidr of CLOUDFLARE_EDGE_CIDRS) {
  const [range, prefixRaw] = cidr.split('/');
  const bytes = ipToBytes(range);
  const prefix = Number(prefixRaw);
  if (bytes && Number.isInteger(prefix)) {
    (bytes.length === 4 ? CLOUDFLARE_V4_CIDRS : CLOUDFLARE_V6_CIDRS).push({ bytes, prefix });
  }
}

function isCloudflareEdgeBytes(ipBytes) {
  if (!ipBytes) return false;
  const list = ipBytes.length === 4 ? CLOUDFLARE_V4_CIDRS : CLOUDFLARE_V6_CIDRS;
  for (let i = 0; i < list.length; i++) {
    if (bytesMatchPrefix(ipBytes, list[i].bytes, list[i].prefix)) return true;
  }
  return false;
}

function isCloudflareEdgeIp(ip) {
  return isCloudflareEdgeBytes(ipToBytes(ip));
}

function isPrivateOrLoopbackBytes(bytes) {
  if (!bytes) return false;
  if (bytes.length === 4) {
    if (bytes[0] === 10) return true;                                      // 10.0.0.0/8
    if (bytes[0] === 127) return true;                                     // 127.0.0.0/8 (loopback)
    if (bytes[0] === 172 && bytes[1] >= 16 && bytes[1] <= 31) return true; // 172.16.0.0/12
    if (bytes[0] === 192 && bytes[1] === 168) return true;                 // 192.168.0.0/16
    if (bytes[0] === 169 && bytes[1] === 254) return true;                 // 169.254.0.0/16 (link-local)
    if (bytes[0] === 100 && bytes[1] >= 64 && bytes[1] <= 127) return true; // 100.64.0.0/10 (CGN, Railway-ish)
    return false;
  }
  // IPv6: loopback ::1, ULA fc00::/7, link-local fe80::/10
  let allZero = true;
  for (let i = 0; i < 15; i++) { if (bytes[i] !== 0) { allZero = false; break; } }
  if (allZero && (bytes[15] === 0 || bytes[15] === 1)) return true; // :: or ::1
  if ((bytes[0] & 0xfe) === 0xfc) return true; // fc00::/7
  if (bytes[0] === 0xfe && (bytes[1] & 0xc0) === 0x80) return true; // fe80::/10
  return false;
}

function isPrivateOrLoopbackIp(ip) {
  return isPrivateOrLoopbackBytes(ipToBytes(ip));
}

// Reads a comma-separated forwarding header from the RIGHT. Every honest proxy
// appends the peer address it accepted the connection from, so the rightmost
// entry was written by the proxy that connected to us, the one before it by
// the proxy in front of that, and so on; anything further left is whatever
// the original client chose to send. `hops` is the number of trusted proxies
// between us and the client, so the entry `hops` positions from the right is
// the client as the outermost trusted proxy saw it. A list shorter than
// `hops` yields its leftmost entry (Express / proxy-addr behaviour). Returns
// '' unless the chosen entry is an IP — we never skip along the list looking
// for one, because the next candidate is client territory.
function forwardedIpFromRight(value, hops = 1) {
  if (value == null) return '';
  const raw = Array.isArray(value) ? value.join(',') : String(value);
  const parts = raw.split(',').map(s => s.trim()).filter(Boolean);
  if (!parts.length) return '';
  const n = Number.isInteger(hops) && hops > 1 ? hops : 1;
  const ip = normalizeIp(parts[Math.max(0, parts.length - n)]);
  return net.isIP(ip) ? ip : '';
}

// Returns the client IP we'll use for rate-limit / audit-log purposes. The
// trust decision is per-request, driven by TRUST_PROXY (see the block at the
// top of this file). `policy` defaults to the env-derived TRUST_PROXY_POLICY
// and exists so tests can exercise Fly / multi-hop deployments in-process.
//
// Precedence once the socket peer is trusted:
//   1. CF-Connecting-IP — only when the peer IS a Cloudflare edge (or
//      TRUST_PROXY=always). Behind any other proxy the header is client-
//      supplied and forwarded untouched.
//   2. Fly-Client-IP — only on a Fly Machine (RUNNING_ON_FLY) and only when Fly
//      Proxy is the single trusted hop; with more hops the header names the
//      proxy in front of Fly, not the client.
//   3. X-Forwarded-For, walked from the right by hop count. Never the first
//      entry: Fly, nginx, Cloudflare, Render and Railway all APPEND, so a
//      client could otherwise present a fresh "IP" on every request and
//      sidestep every per-IP limiter (the v1.1.1 → v1.1.2 fix).
//   4. The socket peer.
function getClientIp(req, policy = TRUST_PROXY_POLICY) {
  const remote = normalizeIp(req && req.socket && req.socket.remoteAddress);
  if (policy.mode === 'never') return remote || 'unknown';
  const headers = (req && req.headers) || {};
  const always = policy.mode === 'always';
  let fromCloudflare = false;
  if (!always) {
    const remoteBytes = ipToBytes(remote);
    const isPrivate = isPrivateOrLoopbackBytes(remoteBytes);
    if (!isPrivate) {
      fromCloudflare = isCloudflareEdgeBytes(remoteBytes);
      if (!fromCloudflare) return remote || 'unknown';
    }
  }
  const hops = Number.isInteger(policy.hops) && policy.hops > 1 ? policy.hops : 1;
  if (always || fromCloudflare) {
    const cf = forwardedIpFromRight(headers['cf-connecting-ip'], 1);
    if (cf) return cf;
  }
  if (policy.onFly && hops === 1) {
    const fly = forwardedIpFromRight(headers['fly-client-ip'], 1);
    if (fly) return fly;
  }
  return forwardedIpFromRight(headers['x-forwarded-for'], hops) || remote || 'unknown';
}

// --- Security headers (A05-1) ---
// S3: CSP migrated to per-response nonces for script-src. `'unsafe-inline'` is
// gone from script-src — every inline <script> in our pages carries a
// nonce="..." attribute that matches the CSP header. style-src keeps
// `'unsafe-inline'` because we use plenty of inline style="..." attributes
// (CSS-based exfiltration is a far narrower attack class than JS injection).
// Default static CSP for non-HTML routes. Routes that emit inline <script nonce="...">
// overwrite this header via applyNonceCsp() so Express path variants (trailing slashes,
// uppercase) can never miss their nonce or framability headers.
const STATIC_CSP_DENY = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' ws: wss:; font-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'";
function applyNonceCsp(res, { framable = false } = {}) {
  const nonce = crypto.randomBytes(16).toString('base64');
  res.locals.cspNonce = nonce;
  if (framable) res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  res.setHeader('Content-Security-Policy',
    `default-src 'self'; script-src 'self' 'nonce-${nonce}'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' ws: wss:; font-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors ${framable ? "'self'" : "'none'"}; form-action 'self'`
  );
  return nonce;
}
app.use((req, res, next) => {
  // /health is exempt from HTTPS enforcement: platform health checkers
  // (Fly, Render, load balancers) probe the internal port over plain HTTP
  // with no X-Forwarded-Proto, and a 301/400 there fails the check.
  if (process.env.NODE_ENV === 'production' && !isHttps(req) && req.path !== '/health') {
    // Build the redirect target from a *trusted* canonical base, never from
    // req.headers.host. An attacker who can deliver a forged Host header (or
    // bypass the proxy on a misconfigured deploy) would otherwise get a
    // 301-to-evil.com redirect for free.
    const base = (branding && branding.publicBaseUrl) || ENV_PUBLIC_BASE_URL;
    if (!base) {
      return res.status(400).type('text/plain').send(
        'HTTPS required. Configure PUBLIC_BASE_URL (or set it via the admin Branding tab) so the redirect target is unambiguous.'
      );
    }
    return res.redirect(301, base + req.url);
  }
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  if (process.env.NODE_ENV === 'production') {
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }
  res.setHeader('Content-Security-Policy', STATIC_CSP_DENY);
  next();
});

// Cache the HTML pages pre-split around __CSP_NONCE__ at boot so per-request
// nonce substitution is an O(1) string concat instead of scanning 70–180 KB.
const HTML_PARTS = {};
function loadHtml(name) {
  HTML_PARTS[name] = fs.readFileSync(path.join(__dirname, 'public', name), 'utf8').split('__CSP_NONCE__');
}
['index.html', 'host.html', 'admin.html', 'present.html'].forEach(loadHtml);
function parseAcceptEncoding(req) {
  const ae = req && req.headers && req.headers['accept-encoding'];
  let brQ = 0, gzipQ = 0;
  if (!ae || typeof ae !== 'string') return { brQ, gzipQ };
  for (const part of ae.split(',')) {
    const segs = part.trim().split(';');
    const enc = segs[0].trim().toLowerCase();
    if (enc !== 'br' && enc !== 'gzip') continue;
    let q = 1;
    for (let i = 1; i < segs.length; i++) {
      const m = segs[i].trim().match(/^q\s*=\s*([0-9.]+)$/i);
      if (m) { q = parseFloat(m[1]); break; }
    }
    if (!Number.isFinite(q) || q <= 0) continue;
    if (enc === 'br' && q > brQ) brQ = q;
    if (enc === 'gzip' && q > gzipQ) gzipQ = q;
  }
  return { brQ, gzipQ };
}
function preferredEncoding(req) {
  const { brQ, gzipQ } = parseAcceptEncoding(req);
  if (brQ > 0 && brQ >= gzipQ) return 'br';
  if (gzipQ > 0) return 'gzip';
  return '';
}
function acceptsGzip(req) {
  return parseAcceptEncoding(req).gzipQ > 0;
}
function serveHtmlWithNonce(name, req, res, { framable = false } = {}) {
  const parts = HTML_PARTS[name];
  if (!parts) { res.status(500).send('html cache miss: ' + name); return; }
  const nonce = applyNonceCsp(res, { framable });
  const html = parts.length === 2 ? (parts[0] + nonce + parts[1]) : parts.join(nonce);
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.setHeader('Vary', 'Accept-Encoding');
  const enc = preferredEncoding(req);
  if (enc === 'br') {
    zlib.brotliCompress(html, { params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 4 } }, (err, buf) => {
      if (res.headersSent || res.destroyed) return;
      try {
        if (err) { res.send(html); return; }
        res.setHeader('Content-Encoding', 'br');
        res.send(buf);
      } catch {}
    });
    return;
  }
  if (enc === 'gzip') {
    zlib.gzip(html, { level: 4 }, (err, buf) => {
      if (res.headersSent || res.destroyed) return;
      try {
        if (err) { res.send(html); return; }
        res.setHeader('Content-Encoding', 'gzip');
        res.send(buf);
      } catch {}
    });
    return;
  }
  res.send(html);
}

// --- Auth middleware ---
function requireRole(...roles) {
  return (req, res, next) => {
    const s = sessionFromReq(req);
    if (!s || !roles.includes(s.role)) {
      if (req.method === 'GET') {
        const role = roles[0];
        return res.redirect(302, '/auth/login?role=' + encodeURIComponent(role) + '&next=' + encodeURIComponent(req.originalUrl));
      }
      return res.status(401).json({ error: 'auth required' });
    }
    // The session slid forward: send the cookie again so the browser's
    // Max-Age slides with it.
    if (s.cookieRefreshDue && s.id) { s.cookieRefreshDue = false; setSessionCookie(req, res, s.id); }
    req.session = s;
    next();
  };
}

// --- Helpers ---
const NAME_COLLATOR = new Intl.Collator();
const hostSockets = new Set();
const presentSockets = new Set();
const adminSockets = new Set();
function untrackSocket(ws) {
  hostSockets.delete(ws);
  presentSockets.delete(ws);
  adminSockets.delete(ws);
}
function makeLiveAnswerTally(counts, answeredAlive, aliveTotal, eliminatedCounts, answeredEliminated, eliminatedTotal) {
  if (game.phase !== 'question') return null;
  return {
    counts,
    answeredAlive,
    aliveTotal,
    eliminatedCounts,
    answeredEliminated,
    eliminatedTotal,
    eliminatedOptions: [...game.eliminatedOptions],
    changeEvents: game.changesThisQuestion,
    playersWhoChanged: game.playersChangedThisQuestion.size
  };
}

function survivors() {
  const out = [];
  game.players.forEach(p => { if (p.alive) out.push(p); });
  return out;
}
function aliveCount() {
  let n = 0;
  game.players.forEach(p => { if (p.alive) n++; });
  return n;
}
function answeredAliveCount() {
  let n = 0;
  game.currentAnswers.forEach((a, id) => { const p = game.players.get(id); if (p && p.alive) n++; });
  return n;
}
function topSurvivorsByScore(n = 5, aliveList = null) {
  const list = aliveList ? [...aliveList] : survivors();
  return list
    .sort((a, b) => b.answeredScore - a.answeredScore || NAME_COLLATOR.compare(a.name, b.name))
    .slice(0, n)
    .map(p => ({ name: p.name, score: p.answeredScore }));
}
// State pushes are complete snapshots, so a connection that can't keep up
// only needs the newest one. Once a socket has more than
// WS_MAX_BUFFERED_BYTES queued, the newest snapshot of each type is held
// instead of queued and sent when the socket drains. Without this a slow
// admin laptop, or a phone flooding answers, queued updates until the server
// ran out of memory (measured: ~8,700 answers a second from one phone took a
// 256 MB server down in under 20 s).
const SNAPSHOT_TYPES = new Set(['host:state', 'admin:state', 'player:state', 'present:state']);
const WS_MAX_BUFFERED_BYTES = 1024 * 1024;
function sendSnapshot(ws, type, data) {
  if (ws.readyState !== 1) return;
  if (!ws.heldSnapshots && ws.bufferedAmount <= WS_MAX_BUFFERED_BYTES) { ws.send(data); return; }
  (ws.heldSnapshots || (ws.heldSnapshots = new Map())).set(type, data);
  if (!ws.drainTimer) {
    ws.drainTimer = setInterval(() => flushHeldSnapshots(ws), 250);
    if (ws.drainTimer.unref) ws.drainTimer.unref();
  }
}
function flushHeldSnapshots(ws) {
  if (ws.readyState === 1 && ws.bufferedAmount > WS_MAX_BUFFERED_BYTES) return;
  clearInterval(ws.drainTimer);
  ws.drainTimer = null;
  const held = ws.heldSnapshots;
  ws.heldSnapshots = null;
  if (held && ws.readyState === 1) held.forEach(d => ws.send(d));
}
function sendToSet(socketSet, obj) {
  if (!socketSet.size) return;
  let msg = null;
  const snapshot = SNAPSHOT_TYPES.has(obj.type);
  socketSet.forEach(client => {
    if (client.readyState !== 1) return;
    if (msg === null) msg = JSON.stringify(obj);
    if (snapshot) sendSnapshot(client, obj.type, msg);
    else client.send(msg);
  });
}
function broadcast(obj, filterFn = null) {
  if (!wss.clients.size) return;
  let msg = null;
  const snapshot = SNAPSHOT_TYPES.has(obj.type);
  wss.clients.forEach(client => {
    if (client.readyState !== 1) return;
    if (filterFn && !filterFn(client)) return;
    if (msg === null) msg = JSON.stringify(obj);
    if (snapshot) sendSnapshot(client, obj.type, msg);
    else client.send(msg);
  });
}

function pushHostState() {
  if (!hostSockets.size) return;
  const q = currentQuestion();
  const players = [];
  const aliveList = [];
  let answeredAlive = 0;
  game.players.forEach(p => {
    players.push({ id: p.id, name: p.name, alive: p.alive, score: p.answeredScore });
    if (p.alive) {
      aliveList.push(p);
      if (game.currentAnswers.has(p.id)) answeredAlive++;
    }
  });
  sendToSet(hostSockets, {
    type: 'host:state',
    state: {
      phase: game.phase,
      joinCode: game.joinCode,
      // The board prints the address the QR encodes (see getPublicBaseUrl):
      // the admin override from /branding.json, else this, else its own origin.
      envPublicBaseUrl: ENV_PUBLIC_BASE_URL,
      questionIndex: game.questionIndex,
      bonusIndex: game.bonusIndex,
      inBonus: game.inBonus,
      rewinds: game.rewinds,
      timer: timerState(),
      totalQuestions: questions.length,
      playerCount: game.players.size,
      aliveCount: aliveList.length,
      // Out of aliveCount, so eliminated players answering along (or those
      // just knocked out, at the reveal) never make it read "33 / 23".
      answeredCount: answeredAlive,
      topSurvivors: topSurvivorsByScore(5, aliveList),
      players,
      // Legacy boolean (true only when all three are used) — kept for back-compat
      // with older test harnesses. New clients use lifelinesUsed (per-type map).
      lifelineUsed: lifelinesAllUsed(),
      lifelinesUsed: { ...game.lifelinesUsed },
      lifelineActive: game.lifelineActive ? {
        type: game.lifelineActive.type,
        voteCounts: tallyLifelineVotes()
      } : null,
      eliminatedOptions: game.eliminatedOptions,
      revealedCorrect: game.revealedCorrect,
      audienceTally: game.audienceTally,
      currentQuestion: q ? {
        q: q.q, options: q.options,
        image: questionImageUrl(q),
        imageAlt: q.imageAlt || '',
        correct: game.phase === 'reveal' ? q.correct : null,
        lesson: game.phase === 'reveal' ? q.lesson : null
      } : null
    }
  });
}

// The presenter view (/present): the facilitator's laptop while the board is
// on the projector. It gets what the board gets plus what the board must
// never show — the correct answer and lesson before the reveal, the
// presenter notes, what comes next and who is still to answer.
function presenterQuestionCard(q, label, { includeImage = true } = {}) {
  if (!q) return null;
  const card = { label, q: q.q, options: q.options, correct: q.correct, lesson: q.lesson || '', notes: q.notes || '', seconds: questionSecondsFor(q) };
  if (includeImage) {
    card.image = questionImageUrl(q);
    card.imageAlt = q.imageAlt || '';
  }
  return card;
}
// What Next will bring up, as best we can tell before the reveal: the next
// main question, the tiebreaker round (only if more than one player is
// still in), the next tiebreaker, or the end of the game.
function presenterNextUp(aliveTotal = aliveCount()) {
  if (game.phase === 'end') return null;
  if (game.phase === 'lobby') return questions.length ? presenterQuestionCard(questions[0], 'Question 1', { includeImage: false }) : null;
  if (!game.inBonus) {
    const i = game.questionIndex + 1;
    if (i < questions.length) return presenterQuestionCard(questions[i], `Question ${i + 1}`, { includeImage: false });
    if (bonusQuestions.length && aliveTotal > 1) {
      return { ...presenterQuestionCard(bonusQuestions[0], 'Tiebreaker 1', { includeImage: false }), conditional: 'if more than one player is still in' };
    }
    return { label: 'End of game', end: true };
  }
  const i = game.bonusIndex + 1;
  if (i < bonusQuestions.length && aliveTotal > 1) return presenterQuestionCard(bonusQuestions[i], `Tiebreaker ${i + 1}`, { includeImage: false });
  return { label: 'End of game', end: true };
}
function invalidatePresenterHistory() {
  game.presenterHistoryCache = null;
}
// Every question already closed this game, oldest first, with how the room
// answered it: the presenter's Back key shows these again without touching
// the board. Images are left out to keep the snapshot small.
function presenterHistory() {
  if (game.phase === 'lobby') return [];
  if (game.presenterHistoryCache) return game.presenterHistoryCache;
  const closed = [];
  const mainCount = game.inBonus ? questions.length : game.questionIndex + (game.phase === 'reveal' ? 1 : 0);
  for (let i = 0; i < Math.min(mainCount, questions.length); i++) closed.push({ q: questions[i], label: `Question ${i + 1}`, key: `Q${i + 1}` });
  if (game.inBonus) {
    const bonusCount = game.bonusIndex + (game.phase === 'reveal' ? 1 : 0);
    for (let i = 0; i < Math.min(bonusCount, bonusQuestions.length); i++) closed.push({ q: bonusQuestions[i], label: `Tiebreaker ${i + 1}`, key: `B${i + 1}` });
  }
  if (game.phase === 'reveal') closed.pop(); // the current reveal is the live card, not history
  if (!closed.length) {
    game.presenterHistoryCache = [];
    return game.presenterHistoryCache;
  }
  const buckets = new Map();
  const out = closed.map(({ q, label, key }) => {
    const tally = { counts: [0, 0, 0, 0], answered: 0, wasAlive: 0, correct: 0 };
    buckets.set(key, tally);
    return { label, q: q.q, options: q.options, correct: q.correct, lesson: q.lesson || '', notes: q.notes || '', tally };
  });
  game.players.forEach(p => {
    const hist = p.history;
    if (!hist || !hist.length) return;
    for (let i = 0; i < hist.length; i++) {
      const h = hist[i];
      const t = buckets.get(h.label);
      if (!t) continue;
      if (h.wasAlive) t.wasAlive++;
      if (h.answer != null && h.answer >= 0 && h.answer < 4) { t.counts[h.answer]++; t.answered++; }
      if (h.correct && h.wasAlive) t.correct++;
    }
  });
  game.presenterHistoryCache = out;
  return out;
}
function presenterStillToAnswer(aliveList = null) {
  if (game.phase !== 'question') return [];
  const src = aliveList || survivors();
  const out = [];
  for (let i = 0; i < src.length; i++) {
    const p = src[i];
    if (!game.currentAnswers.has(p.id)) {
      out.push({ name: p.name, online: !!(p.ws && p.ws.readyState === 1) });
    }
  }
  return out.sort((a, b) => (a.online === b.online ? NAME_COLLATOR.compare(a.name, b.name) : a.online ? -1 : 1));
}
function pushPresentState() {
  if (!presentSockets.size) return;
  const q = currentQuestion();
  const label = game.inBonus ? `Tiebreaker ${game.bonusIndex + 1}` : `Question ${game.questionIndex + 1}`;
  const players = [];
  const aliveList = [];
  const counts = [0, 0, 0, 0];
  const eliminatedCounts = [0, 0, 0, 0];
  let answeredAlive = 0, answeredEliminated = 0, eliminatedTotal = 0;
  const isQuestion = game.phase === 'question';
  game.players.forEach(p => {
    players.push({ id: p.id, name: p.name, alive: p.alive, score: p.answeredScore });
    if (p.alive) aliveList.push(p);
    else eliminatedTotal++;
    const a = game.currentAnswers.get(p.id);
    if (a != null && a >= 0 && a < 4) {
      if (p.alive) { counts[a]++; answeredAlive++; }
      else { eliminatedCounts[a]++; answeredEliminated++; }
    }
  });
  const aliveTotal = aliveList.length;
  const liveAnswerTally = makeLiveAnswerTally(counts, answeredAlive, aliveTotal, eliminatedCounts, answeredEliminated, eliminatedTotal);
  sendToSet(presentSockets, {
    type: 'present:state',
    state: {
      phase: game.phase,
      joinCode: game.joinCode,
      envPublicBaseUrl: ENV_PUBLIC_BASE_URL,
      questionIndex: game.questionIndex,
      bonusIndex: game.bonusIndex,
      inBonus: game.inBonus,
      rewinds: game.rewinds,
      timer: timerState(),
      totalQuestions: questions.length,
      totalBonus: bonusQuestions.length,
      playerCount: game.players.size,
      aliveCount: aliveTotal,
      answeredCount: answeredAlive,
      topSurvivors: topSurvivorsByScore(5, aliveList),
      players,
      lifelinesUsed: { ...game.lifelinesUsed },
      lifelineActive: game.lifelineActive ? { type: game.lifelineActive.type, voteCounts: tallyLifelineVotes() } : null,
      eliminatedOptions: game.eliminatedOptions,
      revealedCorrect: game.revealedCorrect,
      audienceTally: game.audienceTally,
      liveAnswerTally,
      currentQuestion: presenterQuestionCard(q, label),
      nextUp: presenterNextUp(aliveTotal),
      stillToAnswer: presenterStillToAnswer(aliveList),
      history: presenterHistory()
    }
  });
}

// The post-game review (every question with its answer). Only sent once the
// game has ended, so it never bloats a mid-game push. Images are omitted:
// the player review screen and email export only render text.
function buildReview() {
  return {
    main:  questions.map(qq => ({ q: qq.q, options: qq.options, correct: qq.correct, lesson: qq.lesson })),
    bonus: bonusQuestions.map(qq => ({ q: qq.q, options: qq.options, correct: qq.correct, lesson: qq.lesson }))
  };
}
function playerSharedStateTail(review) {
  const q = currentQuestion();
  const shared = {
    phase: game.phase,
    joinCode: game.joinCode,
    questionIndex: game.questionIndex,
    inBonus: game.inBonus,
    rewinds: game.rewinds,
    timer: timerState(),
    totalQuestions: questions.length,
    question: q ? {
      q: q.q,
      options: q.options,
      image: questionImageUrl(q),
      imageAlt: q.imageAlt || '',
      eliminatedOptions: game.eliminatedOptions,
      revealedCorrect: game.phase === 'reveal' ? q.correct : null,
      audienceTally: game.phase === 'reveal' ? game.audienceTally : null,
      // The "why" behind the answer, shown on the phone with the reveal.
      lesson: game.phase === 'reveal' ? (q.lesson || '') : null
    } : null,
    lifelineUsed: lifelinesAllUsed(),
    lifelinesUsed: { ...game.lifelinesUsed },
    review
  };
  return JSON.stringify(shared).slice(1); // drops leading '{', retains trailing '}'
}
function playerStateMessageWithTail(p, sharedTail) {
  const myAnswer = game.currentAnswers.get(p.id);
  const history = p.history || [];
  let correctCount = 0, answeredCount = 0;
  for (let i = 0; i < history.length; i++) {
    if (history[i].correct) correctCount++;
    if (history[i].answer != null) answeredCount++;
  }
  const you = {
    name: p.name, alive: p.alive,
    score: p.answeredScore,
    // Total questions the player got right across the whole game,
    // including ones they answered after being eliminated (engagement mode).
    correctCount,
    answeredCount,
    // Per-question record so the player can review at the end.
    history,
    answered: myAnswer != null,
    myAnswer: myAnswer != null ? myAnswer : null
  };
  const lifelineActive = game.lifelineActive ? {
    type: game.lifelineActive.type,
    alreadyVoted: game.lifelineActive.votes.has(p.id)
  } : null;
  return '{"type":"player:state","state":{"you":' + JSON.stringify(you) + ',"lifelineActive":' + JSON.stringify(lifelineActive) + ',' + sharedTail + '}';
}
function playerStateMessage(p, review) {
  return playerStateMessageWithTail(p, playerSharedStateTail(review));
}
function pushPlayerStates() {
  if (!game.players.size) return;
  // Build and serialise the shared state once per push, not per player.
  const review = game.phase === 'end' ? buildReview() : null;
  let sharedTail = null;
  game.players.forEach(p => {
    if (!p.ws || p.ws.readyState !== 1) return;
    if (sharedTail === null) sharedTail = playerSharedStateTail(review);
    sendSnapshot(p.ws, 'player:state', playerStateMessageWithTail(p, sharedTail));
  });
}
function pushPlayerState(p) {
  if (!p || !p.ws || p.ws.readyState !== 1) return;
  sendSnapshot(p.ws, 'player:state', playerStateMessage(p, game.phase === 'end' ? buildReview() : null));
}

function pushAdminState() {
  if (!adminSockets.size) return;
  const q = currentQuestion();
  const playersDetailed = [];
  const counts = [0, 0, 0, 0];
  const eliminatedCounts = [0, 0, 0, 0];
  let aliveTotal = 0, answeredAlive = 0, answeredEliminated = 0, eliminatedTotal = 0;
  game.players.forEach(p => {
    const curAns = game.currentAnswers.has(p.id) ? game.currentAnswers.get(p.id) : null;
    playersDetailed.push({
      id: p.id, name: p.name, email: p.email,
      alive: p.alive, score: p.answeredScore,
      online: !!(p.ws && p.ws.readyState === 1),
      disconnectedAt: p.disconnectedAt,
      reconnectExpiresAt: p.disconnectedAt ? p.disconnectedAt + PLAYER_RECONNECT_WINDOW_MS : null,
      joinedAt: p.joinedAt, lastSeen: p.lastSeen,
      history: p.history,
      currentAnswer: curAns
    });
    if (p.alive) aliveTotal++;
    else eliminatedTotal++;
    if (curAns != null && curAns >= 0 && curAns < 4) {
      if (p.alive) { counts[curAns]++; answeredAlive++; }
      else { eliminatedCounts[curAns]++; answeredEliminated++; }
    }
  });
  const liveAnswerTally = makeLiveAnswerTally(counts, answeredAlive, aliveTotal, eliminatedCounts, answeredEliminated, eliminatedTotal);
  sendToSet(adminSockets, {
    type: 'admin:state',
    state: {
      phase: game.phase,
      joinCode: game.joinCode,
      questionIndex: game.questionIndex,
      bonusIndex: game.bonusIndex,
      inBonus: game.inBonus,
      rewinds: game.rewinds,
      timer: timerState(),
      totalQuestions: questions.length,
      totalBonus: bonusQuestions.length,
      reconnectWindowMs: PLAYER_RECONNECT_WINDOW_MS,
      playerCount: game.players.size,
      aliveCount: aliveTotal,
      answeredCount: answeredAlive,
      lifelineUsed: lifelinesAllUsed(),
      lifelinesUsed: { ...game.lifelinesUsed },
      lifelineActive: game.lifelineActive ? { type: game.lifelineActive.type, voteCounts: tallyLifelineVotes() } : null,
      eliminatedOptions: game.eliminatedOptions,
      revealedCorrect: game.revealedCorrect,
      audienceTally: game.audienceTally,
      liveAnswerTally,
      currentQuestionRef: q ? {
        q: q.q, options: q.options, correct: q.correct, lesson: q.lesson, image: questionImageUrl(q), notes: q.notes || ''
      } : null,
      players: playersDetailed
    }
  });
}

// Coalesce high-frequency dashboard pushes (joins, answers, votes, disconnects)
// using a leading + trailing throttle so single events have 0 ms latency while
// 150-player bursts push ~10–20 snapshots instead of 150+. Phase transitions
// (pushAll) cancel any pending timer and flush immediately.
const DASHBOARD_PUSH_INTERVAL_MS = 50;
let dashboardPushTimer = null;
let lastDashboardPushAt = 0;
function flushDashboardPush() {
  if (dashboardPushTimer) { clearTimeout(dashboardPushTimer); dashboardPushTimer = null; }
  lastDashboardPushAt = Date.now();
  pushHostState();
  pushAdminState();
  pushPresentState();
}
function scheduleDashboardPush() {
  const now = Date.now();
  const elapsed = now - lastDashboardPushAt;
  if (!dashboardPushTimer && elapsed >= DASHBOARD_PUSH_INTERVAL_MS) {
    flushDashboardPush();
    return;
  }
  if (dashboardPushTimer) return;
  dashboardPushTimer = setTimeout(flushDashboardPush, Math.max(10, DASHBOARD_PUSH_INTERVAL_MS - elapsed));
  if (dashboardPushTimer.unref) dashboardPushTimer.unref();
}

function pushAll() {
  if (dashboardPushTimer) { clearTimeout(dashboardPushTimer); dashboardPushTimer = null; }
  lastDashboardPushAt = Date.now();
  invalidatePresenterHistory();
  pushHostState();
  pushPlayerStates();
  pushAdminState();
  pushPresentState();
}
// One player's own view changed (their answer, vote, join or return). The
// phone gets its updated state immediately; board, admin and presenter are
// coalesced across bursts.
function pushPlayerChange(p) { pushPlayerState(p); scheduleDashboardPush(); }
// Someone left: only the board, admin and presenter show it.
function pushRosterChange() { scheduleDashboardPush(); }

function currentQuestion() {
  if (game.phase !== 'question' && game.phase !== 'reveal') return null;
  if (game.inBonus) return bonusQuestions[game.bonusIndex] || null;
  return questions[game.questionIndex] || null;
}

function tallyLifelineVotes() {
  const counts = { '5050': 0, 'askit': 0, 'skip': 0 };
  if (!game.lifelineActive) return counts;
  game.lifelineActive.votes.forEach(v => { if (counts[v] != null) counts[v]++; });
  return counts;
}

// The Ask IT pop-up shows the lesson's first sentence. Cutting at the first
// full stop broke hints like "Look-alike domains (paypa1.com) swap…" into
// "Look-alike domains (paypa1." — a sentence ends at . ! or ? followed by a
// space or the end of the text, not after a common abbreviation, and not
// before it has said something ("No. Banks never…" keeps going).
const ASK_IT_ABBREVIATION = /(?:^|[\s(])(?:e\.g|i\.e|etc|vs|approx|incl|Mr|Mrs|Ms|Dr|St)\.$/i;
function askItHint(lesson) {
  const text = String(lesson || '').trim();
  const end = /[.!?]+["'”’)\]]*(?=\s|$)/g;
  let m;
  while ((m = end.exec(text))) {
    if (ASK_IT_ABBREVIATION.test(text.slice(0, m.index + 1))) continue;
    const sentence = text.slice(0, m.index + m[0].length);
    if (sentence.replace(/<[^>]*>/g, '').trim().length < 15) continue;
    return sentence;
  }
  return text;
}

// --- Host actions ---
function hostAction(action, payload = {}) {
  switch (action) {
    case 'start-game': {
      if (game.phase !== 'lobby') return;
      if (questions.length === 0) {
        // Empty bank — admin must import or load samples first.
        logEvent('warn', 'start-game refused — no questions loaded');
        return;
      }
      game.phase = 'question';
      game.questionIndex = 0;
      game.startedAt = Date.now();
      game.recorded = false;
      resetCurrentAnswerState();
      game.eliminatedOptions = []; game.audienceTally = null;
      game.revealedCorrect = null;
      openQuestionTimer();
      pushAll();
      break;
    }
    case 'open-lifeline-vote': {
      // Vote panel is only useful if at least one lifeline type is still available.
      if (lifelinesAllUsed()) return;
      if (game.phase !== 'question') return;
      game.lifelineActive = { type: 'vote', votes: new Map() };
      pushAll();
      break;
    }
    case 'apply-lifeline': {
      const type = payload.type;
      if (!['5050','askit','skip'].includes(type)) return;
      // Only block this specific type if it's already been spent — the other
      // two are still fair game on the same question.
      if (game.lifelinesUsed && game.lifelinesUsed[type]) return;
      if (game.phase !== 'question') return;
      const q = currentQuestion();
      if (!q) return;

      game.lifelinesUsed[type] = true;
      game.lifelineActive = null;

      if (type === '5050') {
        const wrongs = [0,1,2,3].filter(i => i !== q.correct);
        const remove = wrongs.sort(()=>Math.random()-0.5).slice(0,2);
        game.eliminatedOptions = remove;
      } else if (type === 'askit') {
        // The board shows the hint; phones have no use for it. Sending it to
        // player sockets (or unauthenticated ones, before 1.1.1) put the
        // correct letter in reach of anyone with browser developer tools.
        broadcast(
          { type: 'lifeline:askit', correctLetter: 'ABCD'[q.correct], hint: askItHint(q.lesson) },
          c => c.role === 'host' || c.role === 'admin'
        );
      } else if (type === 'skip') {
        game.phase = 'reveal';
        game.revealedCorrect = q.correct;
        clearQuestionTimer();
        broadcast({ type: 'lifeline:skip' });
      }
      pushAll();
      break;
    }
    case 'cancel-lifeline-vote': {
      game.lifelineActive = null;
      pushAll();
      break;
    }
    case 'close-question': {
      if (game.phase !== 'question') return;
      const q = currentQuestion();
      if (!q) return;
      const qLabel = game.inBonus ? `B${game.bonusIndex + 1}` : `Q${game.questionIndex + 1}`;

      let wasAliveCount = 0;
      let survivorsAfter = 0;
      const aliveBars = [0, 0, 0, 0];
      const elimBars  = [0, 0, 0, 0];
      let aliveTotal = 0, elimTotal = 0;

      game.players.forEach(p => {
        const wasAlive = p.alive;
        if (wasAlive) wasAliveCount++;
        const a = game.currentAnswers.get(p.id);
        const correct = a === q.correct;
        p.history.push({
          label: qLabel,
          answer: a == null ? null : a,
          correct: a == null ? false : correct,
          wasAlive
        });
        if (wasAlive) {
          if (a == null || a !== q.correct) {
            p.alive = false;
            if (a == null) logEvent('timeout', `${p.name} eliminated — no answer on ${qLabel}`, { playerId: p.id });
          } else {
            p.answeredScore += 1;
            survivorsAfter++;
          }
        }
        if (a != null) {
          if (p.alive) { aliveBars[a]++; aliveTotal++; }
          else { elimBars[a]++; elimTotal++; }
        }
      });
      game.audienceTally = { aliveBars, elimBars, aliveTotal, elimTotal, wasAliveCount };

      game.phase = 'reveal';
      game.revealedCorrect = q.correct;
      invalidatePresenterHistory();
      clearQuestionTimer();
      logEvent('reveal', `${qLabel} closed — ${survivorsAfter} survivors`);
      pushAll();
      break;
    }
    case 'next-question': {
      if (game.phase !== 'reveal') return;
      if (game.inBonus) {
        const aliveAfterCount = aliveCount();
        if (aliveAfterCount <= 1) {
          game.phase = 'end';
        } else {
          game.bonusIndex++;
          // BUG FIX: was BONUS_questions.length (undefined identifier).
          if (game.bonusIndex >= bonusQuestions.length) {
            game.phase = 'end';
          } else {
            game.phase = 'question';
            resetCurrentAnswerState();
            game.eliminatedOptions = []; game.audienceTally = null;
            game.revealedCorrect = null;
            // Bonus → bonus is still "each new question", but no separate at-bonus trigger.
            refillLifelinesIfDue({ eachQuestion: true });
          }
        }
      } else {
        game.questionIndex++;
        if (game.questionIndex >= questions.length) {
          if (aliveCount() > 1) {
            game.inBonus = true;
            game.bonusIndex = 0;
            game.phase = 'question';
            resetCurrentAnswerState();
            game.eliminatedOptions = []; game.audienceTally = null;
            game.revealedCorrect = null;
            // Entering the bonus / tiebreaker round — fires both each-question
            // and at-bonus triggers (whichever the branding selected).
            refillLifelinesIfDue({ atBonus: true, eachQuestion: true });
          } else {
            game.phase = 'end';
          }
        } else {
          game.phase = 'question';
          resetCurrentAnswerState();
          game.eliminatedOptions = []; game.audienceTally = null;
          game.revealedCorrect = null;
          refillLifelinesIfDue({ eachQuestion: true });
        }
      }
      invalidatePresenterHistory();
      openQuestionTimer(); // no-op unless a question just opened
      try { pushAll(); }
      finally { if (game.phase === 'end') recordSession('ended'); }
      break;
    }
    case 'reset-game': {
      // A01-6: rotate the join code on reset so old links don't carry over.
      if (game.phase === 'question' || game.phase === 'reveal') recordSession('abandoned');
      clearQuestionTimer();
      startNewGame();
      pushAll();
      break;
    }
    case 'return-to-lobby': {
      // Stop the game but keep the room: everyone goes back to the lobby
      // with the same join code, alive again and on zero, so the quiz can
      // start over (or a different pack can be loaded) without 60 phones
      // re-scanning the QR. Used to be limited to Q1 with nobody out.
      if (game.phase === 'lobby') return;
      if (game.phase === 'question' || game.phase === 'reveal') recordSession('abandoned');
      const from = game.inBonus ? `tiebreaker ${game.bonusIndex + 1}` : game.phase === 'end' ? 'the results' : `question ${game.questionIndex + 1}`;
      game.phase = 'lobby';
      game.questionIndex = 0;
      game.bonusIndex = 0;
      game.inBonus = false;
      resetCurrentAnswerState();
      game.eliminatedOptions = [];
      game.audienceTally = null;
      game.revealedCorrect = null;
      game.lifelineActive = null;
      game.lifelinesUsed = { '5050': false, 'askit': false, 'skip': false };
      clearQuestionTimer();
      game.recorded = false;
      game.startedAt = null;
      invalidatePresenterHistory();
      game.players.forEach(p => { p.history = []; p.answeredScore = 0; p.alive = true; });
      broadcast({ type: 'game:lobby-return' }, c => c.role === 'player');
      logEvent('admin', `Back to the lobby from ${from} (players kept, scores cleared)`);
      pushAll();
      break;
    }
    case 'rewind-to': {
      // Re-ask main question N (0-based `index`): scores and eliminations
      // from that question on are undone by replaying each player's kept
      // history, exactly as close-question scored it. Lifelines already
      // spent stay spent — nobody can say which question they were for.
      if (game.phase === 'lobby') return;
      const index = payload.index;
      if (!Number.isInteger(index) || index < 0 || index >= questions.length) {
        logEvent('warn', `rewind refused — no main question ${Number.isInteger(index) ? index + 1 : String(index)}`);
        return;
      }
      const highest = game.inBonus || game.phase === 'end' ? questions.length - 1 : game.questionIndex;
      if (index > highest) {
        logEvent('warn', `rewind refused — question ${index + 1} has not been asked yet`);
        return;
      }
      game.players.forEach(p => {
        p.history = (p.history || []).filter(h => /^Q\d+$/.test(h.label) && parseInt(h.label.slice(1), 10) <= index);
        p.alive = true;
        p.answeredScore = 0;
        for (const h of p.history) {
          if (!p.alive) break;
          if (h.correct) p.answeredScore += 1; else p.alive = false;
        }
      });
      game.phase = 'question';
      game.questionIndex = index;
      game.bonusIndex = 0;
      game.inBonus = false;
      game.rewinds += 1;
      resetCurrentAnswerState();
      game.eliminatedOptions = [];
      game.audienceTally = null;
      game.revealedCorrect = null;
      game.lifelineActive = null;
      invalidatePresenterHistory();
      openQuestionTimer();
      logEvent('admin', `Rewound to question ${index + 1} — ${aliveCount()} back in the running`);
      pushAll();
      break;
    }
    case 'kick-player': {
      const pid = payload.playerId;
      const p = game.players.get(pid);
      if (p) {
        clearPlayerReconnectTimer(p);
        if (p.ws && p.ws.readyState === 1) p.ws.close();
        game.players.delete(pid);
        if (game.playersByEmail.get(p.email) === p) game.playersByEmail.delete(p.email);
        game.currentAnswers.delete(pid);
        invalidatePresenterHistory();
        flushDashboardPush();
      }
      break;
    }
  }
}

// Apply a question pack's optional metadata (title / category / tagline) to
// branding. Shared by sample-pack loads and JSON imports so that importing a
// pack downloaded from GitHub behaves exactly like loading it from the
// browser. Returns true when at least one field was applied and saved.
function applyPackBranding(data) {
  if (!data || typeof data !== 'object' || Array.isArray(data)) return false;
  const next = { ...branding };
  let touched = false;
  if (typeof data.title === 'string')    { next.quizTitle    = data.title;    touched = true; }
  if (typeof data.category === 'string') { next.quizCategory = data.category; touched = true; }
  if (typeof data.tagline === 'string')  { next.tagline      = data.tagline;  touched = true; }
  if (!touched) return false;
  try {
    const validated = validateBranding(next, { tolerant: true });
    saveBranding(validated);
    branding = validated;
    refreshBrandingCache();
    broadcast({ type: 'branding:updated' });
    return true;
  } catch (e) {
    // Branding failures never block a question load.
    return false;
  }
}

// --- Admin actions ---
function adminAction(action, payload = {}, adminWs = null) {
  switch (action) {
    case 'questions:update': {
      if (game.phase !== 'lobby' && game.phase !== 'end') {
        if (adminWs) adminWs.send(JSON.stringify({ type: 'error', error: 'Questions can only be edited in lobby or after game end.' }));
        return;
      }
      let bank;
      try {
        bank = normalizeQuestionBank(
          { main: payload.main, bonus: payload.bonus },
          { label: 'question bank', requireBonusKey: true }
        );
      } catch (e) {
        if (adminWs) adminWs.send(JSON.stringify({ type: 'error', error: 'Question validation failed: ' + e.message }));
        return;
      }
      questions = bank.main;
      bonusQuestions = bank.bonus;
      saveQuestionsToDisk();
      logEvent('admin', `Questions updated (${questions.length} main, ${bonusQuestions.length} bonus)`);
      sendToSet(adminSockets, { type: 'admin:questions', questions, bonusQuestions });
      pushAll();
      break;
    }
    case 'questions:import-csv': {
      if (game.phase !== 'lobby' && game.phase !== 'end') {
        if (adminWs) adminWs.send(JSON.stringify({ type: 'error', error: 'CSV import only allowed in lobby or after game end.' }));
        return;
      }
      try {
        const bank = normalizeQuestionBank(questionsFromCsv(payload.csv || ''), {
          label: 'CSV import',
          requireMain: true
        });
        questions = bank.main;
        bonusQuestions = bank.bonus;
        saveQuestionsToDisk();
        logEvent('admin', `Questions imported from CSV (${questions.length} main, ${bonusQuestions.length} bonus)`);
        sendToSet(adminSockets, { type: 'admin:questions', questions, bonusQuestions });
        pushAll();
        if (adminWs) adminWs.send(JSON.stringify({ type: 'questions:imported', format: 'csv', mainCount: questions.length, bonusCount: bonusQuestions.length, brandingUpdated: false }));
      } catch (e) {
        if (adminWs) adminWs.send(JSON.stringify({ type: 'error', error: 'CSV import failed: ' + e.message }));
      }
      break;
    }
    case 'questions:import-json': {
      // Same flow as the CSV import, for the JSON pack format used by
      // samples/*.json and Export JSON: { title?, category?, tagline?, main,
      // bonus }. A pack downloaded from GitHub therefore imports as-is, and
      // its metadata is applied to branding exactly like a sample-pack load.
      if (game.phase !== 'lobby' && game.phase !== 'end') {
        if (adminWs) adminWs.send(JSON.stringify({ type: 'error', error: 'JSON import only allowed in lobby or after game end.' }));
        return;
      }
      try {
        let parsed;
        try { parsed = JSON.parse(String(payload.json || '')); }
        catch { throw new Error('file is not valid JSON'); }
        const bank = normalizeQuestionBank(parsed, {
          label: 'JSON import',
          requireMain: true,
          allowQuestionsAlias: true
        });
        questions = bank.main;
        bonusQuestions = bank.bonus;
        saveQuestionsToDisk();
        const brandingUpdated = applyPackBranding(parsed);
        logEvent('admin', `Questions imported from JSON (${questions.length} main, ${bonusQuestions.length} bonus)`);
        sendToSet(adminSockets, { type: 'admin:questions', questions, bonusQuestions });
        pushAll();
        if (adminWs) adminWs.send(JSON.stringify({ type: 'questions:imported', format: 'json', mainCount: questions.length, bonusCount: bonusQuestions.length, brandingUpdated }));
      } catch (e) {
        if (adminWs) adminWs.send(JSON.stringify({ type: 'error', error: 'JSON import failed: ' + e.message }));
      }
      break;
    }
    case 'samples:list': {
      // Fetch the manifest from SAMPLE_PACKS_URL and return a slim catalogue.
      // Async — runs on the same tick as the admin action.
      (async () => {
        try {
          const manifest = await fetchSampleJson(SAMPLE_PACKS_URL);
          if (!manifest || !Array.isArray(manifest.packs)) {
            throw new Error('manifest missing "packs" array');
          }
          const packs = manifest.packs
            .filter(p => p && typeof p.id === 'string' && typeof p.url === 'string')
            .map(p => ({
              id: String(p.id).slice(0, 80),
              title: String(p.title || p.id).slice(0, 120),
              category: String(p.category || '').toLowerCase().slice(0, 40),
              description: String(p.description || '').slice(0, 400),
              url: String(p.url),
              mainCount: Number(p.questions || p.main || 0) || null,
              bonusCount: Number(p.bonus || 0) || null,
            }));
          if (adminWs) adminWs.send(JSON.stringify({ type: 'samples:list', sourceUrl: SAMPLE_PACKS_URL, packs }));
        } catch (e) {
          // scope lets the admin UI render this inside the packs modal — the
          // generic banner area sits underneath the modal overlay.
          if (adminWs) adminWs.send(JSON.stringify({ type: 'error', scope: 'samples', error: 'Sample browse failed: ' + e.message }));
        }
      })();
      break;
    }

    case 'samples:load': {
      if (game.phase !== 'lobby' && game.phase !== 'end') {
        if (adminWs) adminWs.send(JSON.stringify({ type: 'error', error: 'Sample load only allowed in lobby or after game end.' }));
        return;
      }
      const packId = String((payload && payload.packId) || '').slice(0, 80);
      if (!packId) {
        if (adminWs) adminWs.send(JSON.stringify({ type: 'error', error: 'Missing packId.' }));
        return;
      }
      (async () => {
        try {
          // Always re-fetch the manifest to resolve the pack's URL. This
          // means an admin can't be tricked into fetching arbitrary URLs —
          // only those that the manifest currently exposes.
          const manifest = await fetchSampleJson(SAMPLE_PACKS_URL);
          const pack = (manifest && Array.isArray(manifest.packs))
            ? manifest.packs.find(p => p && p.id === packId)
            : null;
          if (!pack) throw new Error('pack id not found in manifest');
          const data = await fetchSampleJson(pack.url);
          const bank = normalizeQuestionBank(data, {
            label: `sample pack "${packId}"`,
            requireMain: true
          });
          questions       = bank.main;
          bonusQuestions  = bank.bonus;
          saveQuestionsToDisk();
          // Update branding category/title/tagline from the pack metadata —
          // gives operators a one-click "load nature quiz" experience.
          applyPackBranding(data);
          logEvent('admin', `Loaded sample pack "${pack.title}" (${questions.length} main, ${bonusQuestions.length} bonus)`);
          sendToSet(adminSockets, { type: 'admin:questions', questions, bonusQuestions });
          pushAll();
          if (adminWs) adminWs.send(JSON.stringify({
            type: 'samples:loaded',
            pack: { id: pack.id, title: data.title || pack.title, category: data.category || pack.category || '' },
            mainCount: questions.length,
            bonusCount: bonusQuestions.length,
          }));
        } catch (e) {
          if (adminWs) adminWs.send(JSON.stringify({ type: 'error', scope: 'samples', error: 'Pack load failed: ' + e.message }));
        }
      })();
      break;
    }

    case 'sessions:list': {
      if (adminWs) adminWs.send(JSON.stringify({ type: 'sessions:list', sessions: listSessions() }));
      break;
    }
    case 'sessions:get': {
      const rec = readSession(String(payload.sessionId || ''));
      if (adminWs) adminWs.send(JSON.stringify(rec ? { type: 'sessions:record', session: rec } : { type: 'error', scope: 'sessions', error: 'No such session.' }));
      break;
    }
    case 'sessions:rename': {
      try {
        const rec = readSession(String(payload.sessionId || ''));
        if (!rec) throw new Error('no such session');
        const title = packText(payload.title, 120);
        if (!title) throw new Error('a title is needed');
        rec.title = title;
        const file = sessionPath(rec.id);
        writeFileAtomic(file, JSON.stringify(rec, null, 2) + '\n');
        try {
          const st = fs.statSync(file);
          sessionSummaryCache.set(rec.id, { mtimeMs: st.mtimeMs, size: st.size, summary: sessionSummary(rec) });
        } catch { sessionSummaryCache.delete(rec.id); }
        if (adminSockets.size > 0) sendToSet(adminSockets, { type: 'sessions:list', sessions: listSessions() });
      } catch (e) {
        if (adminWs) adminWs.send(JSON.stringify({ type: 'error', scope: 'sessions', error: 'Rename failed: ' + e.message }));
      }
      break;
    }
    case 'sessions:delete': {
      try {
        const id = String(payload.sessionId || '');
        if (!SESSION_ID_RE.test(id) || !fs.existsSync(sessionPath(id))) throw new Error('no such session');
        fs.unlinkSync(sessionPath(id));
        sessionSummaryCache.delete(id);
        logEvent('admin', `Deleted session record ${id}`);
        if (adminSockets.size > 0) sendToSet(adminSockets, { type: 'sessions:list', sessions: listSessions() });
      } catch (e) {
        if (adminWs) adminWs.send(JSON.stringify({ type: 'error', scope: 'sessions', error: 'Delete failed: ' + e.message }));
      }
      break;
    }
    case 'sessions:load-questions': {
      // Play again with the questions a session used. The record is text
      // only, so images are not restored.
      if (game.phase !== 'lobby' && game.phase !== 'end') {
        if (adminWs) adminWs.send(JSON.stringify({ type: 'error', scope: 'sessions', error: 'Questions can only be loaded in the lobby or after the game ends.' }));
        return;
      }
      try {
        const rec = readSession(String(payload.sessionId || ''));
        if (!rec) throw new Error('no such session');
        const bank = normalizeQuestionBank({ main: rec.questions.main, bonus: rec.questions.bonus }, { label: 'session questions', requireMain: true });
        autoSnapshotBank('before loading a past session');
        questions = bank.main;
        bonusQuestions = bank.bonus;
        saveQuestionsToDisk();
        logEvent('admin', `Loaded the questions from session "${rec.title}" (${questions.length} main, ${bonusQuestions.length} bonus)`);
        sendToSet(adminSockets, { type: 'admin:questions', questions, bonusQuestions });
        pushAll();
        broadcastPacks();
        if (adminWs) adminWs.send(JSON.stringify({ type: 'sessions:questions-loaded', session: sessionSummary(rec), mainCount: questions.length, bonusCount: bonusQuestions.length }));
      } catch (e) {
        if (adminWs) adminWs.send(JSON.stringify({ type: 'error', scope: 'sessions', error: 'Load failed: ' + e.message }));
      }
      break;
    }
    case 'packs:list': {
      if (adminWs) adminWs.send(JSON.stringify({ type: 'packs:list', packs: listPacks() }));
      break;
    }
    case 'packs:save': {
      // The live bank (as saved on disk — unsaved editor drafts are not
      // part of it) becomes a pack, new or overwriting `packId`.
      try {
        const packId = payload.packId ? String(payload.packId) : '';
        if (packId && !PACK_ID_RE.test(packId)) throw new Error('bad pack id');
        if (packId && !readPack(packId)) throw new Error('no such pack');
        if (!questions.length && !bonusQuestions.length) throw new Error('the question bank is empty');
        const pack = savePackFromBank({
          id: packId || undefined,
          title: payload.title !== undefined ? payload.title : (packId ? undefined : branding.quizTitle),
          tagline: payload.tagline !== undefined ? payload.tagline : (packId ? undefined : branding.tagline),
          category: payload.category !== undefined ? payload.category : (packId ? undefined : branding.quizCategory)
        });
        logEvent('admin', `${packId ? 'Updated' : 'Saved'} pack "${pack.title}" (${pack.main.length} main, ${pack.bonus.length} bonus)`);
        if (adminWs) adminWs.send(JSON.stringify({ type: 'packs:saved', pack: packSummary(pack) }));
        broadcastPacks();
      } catch (e) {
        if (adminWs) adminWs.send(JSON.stringify({ type: 'error', scope: 'packs', error: 'Save pack failed: ' + e.message }));
      }
      break;
    }
    case 'packs:load': {
      if (game.phase !== 'lobby' && game.phase !== 'end') {
        if (adminWs) adminWs.send(JSON.stringify({ type: 'error', scope: 'packs', error: 'Packs can only be loaded in the lobby or after the game ends.' }));
        return;
      }
      try {
        const pack = readPack(String(payload.packId || ''));
        if (!pack) throw new Error('no such pack');
        const snapshot = autoSnapshotBank('before loading ' + pack.title);
        questions = pack.main;
        bonusQuestions = pack.bonus;
        saveQuestionsToDisk();
        let brandingUpdated = false;
        if (payload.applyBranding) brandingUpdated = applyPackBranding({ title: pack.title, tagline: pack.tagline, category: pack.category });
        logEvent('admin', `Loaded pack "${pack.title}" (${questions.length} main, ${bonusQuestions.length} bonus)${brandingUpdated ? ', quiz title updated' : ''}`);
        sendToSet(adminSockets, { type: 'admin:questions', questions, bonusQuestions });
        pushAll();
        if (adminWs) adminWs.send(JSON.stringify({ type: 'packs:loaded', pack: packSummary(pack), brandingUpdated, snapshotId: snapshot ? snapshot.id : null }));
        broadcastPacks();
      } catch (e) {
        if (adminWs) adminWs.send(JSON.stringify({ type: 'error', scope: 'packs', error: 'Load pack failed: ' + e.message }));
      }
      break;
    }
    case 'packs:rename': {
      try {
        const pack = readPack(String(payload.packId || ''));
        if (!pack) throw new Error('no such pack');
        const title = packText(payload.title, PACK_TITLE_MAX);
        if (!title) throw new Error('a title is needed');
        pack.title = title;
        if (payload.tagline !== undefined) pack.tagline = packText(payload.tagline, 120);
        if (payload.category !== undefined) pack.category = packText(payload.category, 40);
        pack.auto = false; // a renamed snapshot is one the operator wants to keep
        pack.updatedAt = new Date().toISOString();
        writePack(pack);
        broadcastPacks();
      } catch (e) {
        if (adminWs) adminWs.send(JSON.stringify({ type: 'error', scope: 'packs', error: 'Rename failed: ' + e.message }));
      }
      break;
    }
    case 'packs:duplicate': {
      try {
        const pack = readPack(String(payload.packId || ''));
        if (!pack) throw new Error('no such pack');
        const now = new Date().toISOString();
        const copy = { ...pack, id: packIdFor(pack.title), title: packText(`${pack.title} (copy)`, PACK_TITLE_MAX), auto: false, savedAt: now, updatedAt: now };
        writePack(copy);
        broadcastPacks();
      } catch (e) {
        if (adminWs) adminWs.send(JSON.stringify({ type: 'error', scope: 'packs', error: 'Duplicate failed: ' + e.message }));
      }
      break;
    }
    case 'packs:delete': {
      try {
        const id = String(payload.packId || '');
        if (!PACK_ID_RE.test(id) || !deletePack(id)) throw new Error('no such pack');
        logEvent('admin', `Deleted pack ${id}`);
        broadcastPacks();
      } catch (e) {
        if (adminWs) adminWs.send(JSON.stringify({ type: 'error', scope: 'packs', error: 'Delete failed: ' + e.message }));
      }
      break;
    }
    case 'questions:clear': {
      if (game.phase !== 'lobby' && game.phase !== 'end') {
        if (adminWs) adminWs.send(JSON.stringify({ type: 'error', error: 'Questions can only be cleared in the lobby or after the game ends.' }));
        return;
      }
      const snapshot = autoSnapshotBank('before clearing');
      const had = questions.length + bonusQuestions.length;
      questions = [];
      bonusQuestions = [];
      saveQuestionsToDisk();
      logEvent('admin', `Question bank cleared (${had} question${had === 1 ? '' : 's'} removed${snapshot ? ', snapshot kept in the pack library' : ''})`);
      sendToSet(adminSockets, { type: 'admin:questions', questions, bonusQuestions });
      pushAll();
      if (adminWs) adminWs.send(JSON.stringify({ type: 'questions:cleared', removed: had, snapshotId: snapshot ? snapshot.id : null }));
      broadcastPacks();
      break;
    }
    case 'questions:reset-defaults': {
      if (game.phase !== 'lobby' && game.phase !== 'end') {
        if (adminWs) adminWs.send(JSON.stringify({ type: 'error', error: 'Reset only allowed in lobby or after game end.' }));
        return;
      }
      const bank = normalizeQuestionBank({
        main: JSON.parse(JSON.stringify(DEFAULT_QUESTIONS)),
        bonus: JSON.parse(JSON.stringify(DEFAULT_BONUS))
      }, { label: 'bundled question bank', requireMain: true });
      questions = bank.main;
      bonusQuestions = bank.bonus;
      saveQuestionsToDisk();
      logEvent('admin', `Sample questions loaded (${questions.length} main, ${bonusQuestions.length} bonus)`);
      sendToSet(adminSockets, { type: 'admin:questions', questions, bonusQuestions });
      pushAll();
      break;
    }
    case 'player:kick': {
      const p = game.players.get(payload.playerId);
      if (!p) return;
      clearPlayerReconnectTimer(p);
      if (p.ws && p.ws.readyState === 1) {
        try { p.ws.send(JSON.stringify({ type: 'kicked', reason: payload.reason || 'Removed by admin' })); } catch {}
        p.ws.close();
      }
      const name = p.name;
      game.players.delete(p.id);
      if (game.playersByEmail.get(p.email) === p) game.playersByEmail.delete(p.email);
      game.currentAnswers.delete(p.id);
      invalidatePresenterHistory();
      logEvent('admin', `Kicked: ${name}`, { playerId: p.id });
      flushDashboardPush();
      break;
    }
    case 'player:set-alive': {
      const p = game.players.get(payload.playerId);
      if (!p) return;
      p.alive = !!payload.alive;
      invalidatePresenterHistory();
      logEvent('admin', `${p.name} marked ${p.alive ? 'ALIVE' : 'ELIMINATED'} (manual)`, { playerId: p.id });
      pushPlayerState(p);
      flushDashboardPush();
      break;
    }
    case 'player:set-score': {
      const p = game.players.get(payload.playerId);
      if (!p) return;
      const s = parseInt(payload.score, 10);
      if (isNaN(s) || s < 0) return;
      p.answeredScore = s;
      logEvent('admin', `${p.name} score set to ${s}`, { playerId: p.id });
      pushPlayerState(p);
      flushDashboardPush();
      break;
    }
    case 'player:force-reconnect-window': {
      const p = game.players.get(payload.playerId);
      if (!p) return;
      p.disconnectedAt = Date.now();
      scheduleReconnectExpiryPush(p.id);
      logEvent('admin', `Reconnect window extended for ${p.name}`, { playerId: p.id });
      flushDashboardPush();
      break;
    }
    case 'player:clear-disconnect': {
      const p = game.players.get(payload.playerId);
      if (!p) return;
      clearPlayerReconnectTimer(p);
      p.disconnectedAt = null;
      logEvent('admin', `Disconnect flag cleared for ${p.name}`, { playerId: p.id });
      flushDashboardPush();
      break;
    }
    case 'game:host-action': {
      hostAction(payload.hostAction, payload.hostPayload || {});
      logEvent('admin', `Admin fired host action: ${payload.hostAction}`);
      break;
    }

    case 'auth:mint-magic-link': {
      // Issue a magic-link URL for the requested role, with a lifetime
      // (clamped) and single-use or reusable, as the admin chose.
      const wantRole = payload && payload.role === 'admin' ? 'admin' : 'host';
      const ttlMs = clampMagicTtl(payload && payload.ttlMs !== undefined ? payload.ttlMs : MAGIC_TTL_MS);
      const reusable = !!(payload && payload.reusable);
      const token = mintMagicToken(wantRole, { ttlMs, reusable });
      if (wantRole === 'admin') ADMIN_MAGIC = token; else HOST_MAGIC = token;
      const url = getPublicBaseUrl(null) + '/auth/magic?t=' + token;
      logEvent('admin', `Magic link issued for role=${wantRole} (${Math.round(ttlMs / 60000)} min, ${reusable ? 'reusable' : 'single use'})`);
      if (adminWs) adminWs.send(JSON.stringify({ type: 'auth:magic-link', role: wantRole, token, url, ttlMs, reusable, expiresAt: Date.now() + ttlMs, qrPath: '/keys/link-qr?t=' + encodeURIComponent(token), keys: keysStatus() }));
      break;
    }
    case 'auth:revoke-magic-links': {
      const n = revokeMagicTokens();
      logEvent('admin', `Revoked ${n} outstanding magic link${n === 1 ? '' : 's'}`);
      if (adminWs) adminWs.send(JSON.stringify({ type: 'auth:links-revoked', count: n, keys: keysStatus() }));
      break;
    }

    case 'auth:keys-status': {
      if (adminWs) adminWs.send(JSON.stringify({ type: 'auth:keys-status', keys: keysStatus() }));
      break;
    }

    case 'auth:rotate-recovery-token': {
      // Settings → Sign-in & keys → Rotate. The new value goes to the
      // requesting socket only — never broadcast, never logged.
      const wantRole = payload && payload.role === 'admin' ? 'admin' : 'host';
      let result;
      try { result = rotateRecoveryToken(wantRole, { via: 'admin-ui' }); }
      catch (e) {
        logJson('error', 'auth.recovery-token.rotate-failed', { role: wantRole, error: e.message });
        result = { ok: false, role: wantRole, source: 'file', reason: 'Could not write the secrets file: ' + e.message };
      }
      if (adminWs) adminWs.send(JSON.stringify({ type: 'auth:recovery-token', ...result, keys: keysStatus() }));
      break;
    }

    case 'branding:update': {
      try {
        const prevPublicBase = branding.publicBaseUrl;
        const incoming = payload.branding && typeof payload.branding === 'object' ? payload.branding : {};
        const next = validateBranding({ ...branding, ...incoming }, { tolerant: false });
        saveBranding(next);
        branding = next;
        refreshBrandingCache();
        logEvent('admin', `Branding updated (company="${branding.companyName}", domain="${branding.companyDomain}", restrict=${branding.restrictDomain}, publicBaseUrl="${branding.publicBaseUrl}")`);
        // Broadcast to every connected client; they re-fetch /branding.json.
        broadcast({ type: 'branding:updated' });
        if (adminWs) adminWs.send(JSON.stringify({ type: 'branding:saved', branding }));
        // If the public URL changed, log a fresh banner so operations / deploy
        // logs show the new clickable URLs.
        if (prevPublicBase !== branding.publicBaseUrl) {
          printBanner('publicBaseUrl changed via admin');
        }
      } catch (e) {
        if (adminWs) adminWs.send(JSON.stringify({ type: 'error', error: 'Branding update rejected: ' + e.message }));
      }
      break;
    }

    // Session close / reopen — flips branding.sessionClosed and broadcasts so
    // every connected client re-fetches /branding.json and shows the right view.
    // Closing rejects new player joins; existing players (still in game.players)
    // can keep their WS connection alive to view their results.
    case 'session:close':
    case 'session:reopen': {
      const wantClosed = (action === 'session:close');
      try {
        const next = validateBranding({ ...branding, sessionClosed: wantClosed }, { tolerant: false });
        saveBranding(next);
        branding = next;
        refreshBrandingCache();
        logEvent('admin', wantClosed
          ? `Session closed by admin — new player joins blocked`
          : `Session reopened by admin`);
        broadcast({ type: 'branding:updated' });
        if (adminWs) adminWs.send(JSON.stringify({ type: 'branding:saved', branding }));
      } catch (e) {
        if (adminWs) adminWs.send(JSON.stringify({ type: 'error', error: 'Session ' + (wantClosed ? 'close' : 'reopen') + ' failed: ' + e.message }));
      }
      break;
    }

    // Admin-initiated process shutdown / restart. Both go through
    // gracefulShutdown(), but with different `final` flags so the client banner
    // and reconnect behaviour differ:
    //   admin:shutdown  → final=true  (clients show "session ended", stop reconnect loop)
    //   admin:restart   → final=false (clients show "reconnecting…", keep retrying)
    //
    // Rate-limited: at most one shutdown/restart per 30s per admin session,
    // so a compromised cookie can't trivially DoS the service.
    case 'admin:shutdown':
    case 'admin:restart': {
      const now = Date.now();
      const sid = adminWs && adminWs.sessionId || 'unknown';
      const last = lastShutdownAt.get(sid) || 0;
      if (now - last < SHUTDOWN_COOLDOWN_MS) {
        if (adminWs) adminWs.send(JSON.stringify({
          type: 'error',
          error: `Please wait ${Math.ceil((SHUTDOWN_COOLDOWN_MS - (now - last)) / 1000)}s before triggering another shutdown.`
        }));
        break;
      }
      lastShutdownAt.set(sid, now);
      const isShutdown = (action === 'admin:shutdown');
      const reason = typeof payload.reason === 'string' && payload.reason.trim().slice(0, 200);
      logEvent('admin', `${isShutdown ? 'Shutdown' : 'Restart'} requested by admin (session=${sid})`);
      if (adminWs) adminWs.send(JSON.stringify({ type: 'admin:shutdown-ack', mode: isShutdown ? 'shutdown' : 'restart' }));
      // Defer slightly so the ack flushes before we tear down the WS.
      setTimeout(() => {
        gracefulShutdown(isShutdown ? 'ADMIN_SHUTDOWN' : 'ADMIN_RESTART', {
          final: isShutdown,
          reason: reason || undefined
        });
      }, 100);
      break;
    }
  }
}

// Rate-limit cache for admin:shutdown / admin:restart — keyed by admin session
// id. Stale entries are pruned in-place when the map grows past 16, which is
// way more headroom than the realistic number of concurrent admin sessions.
const lastShutdownAt = new Map();
const SHUTDOWN_COOLDOWN_MS = 30_000;

// --- WebSocket handlers ---
// On upgrade, read the role from the signed session cookie. Players are unauthenticated.
wss.on('connection', (ws, req) => {
  const session = sessionFromReq(req);
  ws.role = session ? session.role : null;
  ws.sessionId = session ? session.id : null;
  // Register role socket sets for O(1) dashboard fan-out. Host sockets stay
  // in hostSockets by default until they announce present:hello (preserving
  // legacy harnesses that never send host:hello).
  if (ws.role === 'admin') adminSockets.add(ws);
  else if (ws.role === 'host') hostSockets.add(ws);
  // Cache the IP at upgrade time — req.headers / req.socket stay stable for
  // the lifetime of the WS, so we don't need to recompute per message.
  ws.clientIp = getClientIp(req);

  // ws re-emits protocol errors (frame over maxPayload, invalid UTF-8) as an
  // 'error' event on the socket. With no listener, EventEmitter throws it —
  // straight into uncaughtException and a full graceful shutdown: one 5 MiB
  // frame from an unauthenticated visitor restarted the server and dropped
  // every player. ws already closes the offending socket (1009 / 1007); we
  // only need to log and carry on.
  ws.on('error', err => {
    logJson('warn', 'ws.socket-error', { ip: ws.clientIp, role: ws.role || null, error: err && err.message ? err.message : String(err) });
  });

  ws.isAlive = true;
  ws.on('pong', () => { ws.isAlive = true; });

  ws.on('message', raw => {
    ws.isAlive = true;
    if (ws.sessionId && ws.role && ws.role !== 'player') getSession(ws.sessionId); // activity slides the sign-in
    if (!takeMessageToken(ws)) return;
    // One malformed or unexpected message must never end the game. An
    // exception in here used to reach uncaughtException, which shuts the
    // server down and drops every phone. Log it and keep going.
    try {
      handleWsMessage(ws, raw);
    } catch (err) {
      logJson('error', 'ws.handler-error', { ip: ws.clientIp, role: ws.role || null, error: err && err.message ? err.message : String(err) });
    }
  });

  ws.on('close', () => {
    untrackSocket(ws);
    if (ws.drainTimer) { clearInterval(ws.drainTimer); ws.drainTimer = null; }
    ws.heldSnapshots = null;
    if (ws.role !== 'player' || !ws.playerId) return;
    const p = game.players.get(ws.playerId);
    // Only the seat's current connection counts. An older one that closes
    // late, after the phone already came back on a new connection, must not
    // mark the player offline and cut that phone off from updates.
    if (!p || p.ws !== ws) return;
    p.ws = null;
    p.disconnectedAt = Date.now();
    logEvent('disconnect', `${p.name} disconnected`, { playerId: p.id });
    scheduleReconnectExpiryPush(p.id);
    pushRosterChange();
  });
});

function handleWsMessage(ws, raw) {
  // maxPayload is sized for admin question-bank uploads; nobody else has a
  // legitimate message anywhere near it, so don't even parse one.
  if (ws.role !== 'admin' && raw.length > NON_ADMIN_MAX_WS_MESSAGE_BYTES) {
    logJson('warn', 'ws.message-too-large', { ip: ws.clientIp, role: ws.role || null, bytes: raw.length });
    try { ws.close(1009, 'Message too large'); } catch {}
    return;
  }
  let msg;
  try { msg = JSON.parse(raw); } catch { return; }
  // Valid JSON is not necessarily an object: `null` used to throw on msg.type.
  if (!msg || typeof msg !== 'object') return;

  if (msg.type === 'host:hello') {
    if (ws.role !== 'host' && ws.role !== 'admin') {
      ws.send(JSON.stringify({ type: 'error', error: 'Not signed in as host' }));
      ws.close();
      return;
    }
    // Subscribe this socket to host-state pushes by the screen it announced,
    // not by its role: an admin session may open /host too (requireRole and
    // /qr already allow it), and previously it loaded the page and the QR
    // but never received host:state — dashes for the join code, a Start
    // button that never enabled.
    ws.screen = 'host';
    untrackSocket(ws);
    hostSockets.add(ws);
    pushHostState();
    return;
  }

  if (msg.type === 'present:hello') {
    if (ws.role !== 'host' && ws.role !== 'admin') {
      ws.send(JSON.stringify({ type: 'error', error: 'Not signed in as host' }));
      ws.close();
      return;
    }
    ws.screen = 'present';
    untrackSocket(ws);
    presentSockets.add(ws);
    pushPresentState();
    return;
  }

  if (msg.type === 'admin:hello') {
    if (ws.role !== 'admin') {
      ws.send(JSON.stringify({ type: 'error', error: 'Not signed in as admin' }));
      ws.close();
      return;
    }
    ws.screen = 'admin';
    untrackSocket(ws);
    adminSockets.add(ws);
    const own = ws.sessionId ? getSession(ws.sessionId) : null;
    ws.send(JSON.stringify({ type: 'admin:init', questions, bonusQuestions, eventLog, keys: keysStatus(), session: own ? { role: own.role, expiresAt: own.expiresAt, ttlMs: SESSION_TTL_MS, sliding: true } : null }));
    pushAdminState();
    return;
  }

  if (msg.type === 'admin:action' && ws.role === 'admin') {
    adminAction(msg.action, msg.payload || {}, ws);
    return;
  }

  if (msg.type === 'host:action' && (ws.role === 'host' || ws.role === 'admin')) {
    hostAction(msg.action, msg.payload || {});
    return;
  }

  if (msg.type === 'player:join') {
    handlePlayerJoin(ws, msg);
    return;
  }

  if (msg.type === 'player:answer' && ws.role === 'player') {
    const p = game.players.get(ws.playerId);
    // Eliminated players can submit only when the admin has enabled
    // engagement mode. They never score or revive — their picks just
    // appear in the audience tally.
    if (!p || (!p.alive && !branding.eliminatedCanAnswer)) return;
    if (game.phase !== 'question') return;
    if (game.answersLocked) return; // time is up; the host reveals when ready
    const idx = msg.answerIndex;
    if (![0,1,2,3].includes(idx)) return;
    if (game.eliminatedOptions.includes(idx)) return;
    // The same option again changes nothing, so there is nothing to push.
    if (game.currentAnswers.get(p.id) === idx) return;
    // Track "changes" — when the player overrides a previous answer with a
    // different option on the same question.
    if (game.currentAnswers.has(p.id) && game.currentAnswers.get(p.id) !== idx) {
      game.changesThisQuestion++;
      game.playersChangedThisQuestion.add(p.id);
    }
    game.currentAnswers.set(p.id, idx);
    p.lastSeen = Date.now();
    pushPlayerChange(p);
    return;
  }

  if (msg.type === 'player:lifeline-vote' && ws.role === 'player') {
    if (!game.lifelineActive) return;
    const p = game.players.get(ws.playerId);
    if (!p || !p.alive) return;
    const t = msg.lifelineType;
    if (!['5050','askit','skip'].includes(t)) return;
    // Reject votes for lifelines that have already been spent this round —
    // shouldn't happen if the client is well-behaved, but a malicious client
    // could try to push a vote for an unavailable type to skew the tally.
    if (game.lifelinesUsed && game.lifelinesUsed[t]) return;
    game.lifelineActive.votes.set(p.id, t);
    pushPlayerChange(p);
    return;
  }
}

function sendJoinError(ws, code, error) {
  try { ws.send(JSON.stringify({ type: 'error', code, error })); } catch {}
}
function sameIdentity(p, name, email) {
  return typeof name === 'string' && typeof email === 'string' &&
    p.email === email.trim().toLowerCase() && p.name === name.trim().slice(0, 40);
}
function isPlayerOnline(p) { return !!(p.ws && p.ws.readyState === 1); }

// Put a player's seat on this connection. Whatever connection held it before
// is detached first, so its late 'close' and any message still in flight
// from it can no longer touch the seat. If that connection is still open (a
// second tab on the same phone) it is told why before it is closed, so that
// tab stops reconnecting instead of taking the seat straight back.
function seatPlayer(p, ws) {
  clearPlayerReconnectTimer(p);
  const prev = p.ws;
  if (prev && prev !== ws) {
    untrackSocket(prev);
    prev.role = null;
    prev.playerId = null;
    if (prev.readyState === 1) {
      try { prev.send(JSON.stringify({ type: 'player:replaced' })); } catch {}
      try { prev.close(4001, 'Rejoined from another connection'); } catch {}
    }
  }
  untrackSocket(ws);
  p.ws = ws;
  p.disconnectedAt = null;
  p.lastSeen = Date.now();
  ws.role = 'player';
  ws.playerId = p.id;
  ws.send(JSON.stringify({ type: 'player:joined', playerId: p.id, name: p.name }));
}

// Join and rejoin, in the order that keeps a room full of phones playing.
function handlePlayerJoin(ws, msg) {
  const { name, email, joinCode, reconnectId } = msg;
  const ip = ws.clientIp || 'unknown';

  // 0. One seat per connection. A phone joins once per connection and rejoins
  //    on a new one, so a connection that already holds a seat and asks for
  //    another is scripting fake players (one socket could add hundreds). Its
  //    own seat is simply confirmed again.
  if (ws.role === 'player' && ws.playerId && game.players.has(ws.playerId) && game.players.get(ws.playerId).ws === ws) {
    const mine = game.players.get(ws.playerId);
    if (reconnectId === mine.id) {
      ws.send(JSON.stringify({ type: 'player:joined', playerId: mine.id, name: mine.name }));
      pushPlayerState(mine);
      return;
    }
    sendJoinError(ws, 'already-joined', 'This device is already in the game.');
    return;
  }

  // 1. A phone presenting its saved seat (the player ID handed out at join: a
  //    96-bit secret no other phone ever sees) with the same name and email
  //    gets it back in any phase and at any time, even while the server still
  //    holds its previous connection. Phones that drop off Wi-Fi or are
  //    suspended by iOS usually return before that connection is known to be
  //    dead, and used to be refused ("joining is closed") and left frozen.
  //    This runs before the join limiter, so rejoining phones never trip it.
  //    A closed session still lets players back in to see their results.
  if (typeof reconnectId === 'string' && game.players.has(reconnectId)) {
    const p = game.players.get(reconnectId);
    if (sameIdentity(p, name, email)) {
      seatPlayer(p, ws);
      logEvent('reconnect', `${p.name} reconnected`, { playerId: p.id });
      pushPlayerChange(p);
      return;
    }
  }

  // 2. Everything else is a join, throttled per address (S2). Reject before
  //    doing any work: the 6-digit code space is brute-forceable without it.
  if (isJoinBlocked(ip)) {
    logJson('warn', 'player.join.rate-limited', { ip });
    sendJoinError(ws, 'rate-limited', 'Too many join attempts from this network. Please wait a few minutes and try again.');
    return;
  }
  if (branding.sessionClosed) {
    sendJoinError(ws, 'session-closed', 'This session has ended. Reach out to the facilitator if this is unexpected.');
    return;
  }
  if (joinCode !== game.joinCode) {
    recordJoinFailure(ip);
    logEvent('auth-fail', `player:join rejected — wrong join code from ${ip}`);
    logJson('warn', 'player.join.wrong-code', { ip });
    sendJoinError(ws, 'wrong-code', 'Wrong join code');
    return;
  }
  // Strings only. A number or an array here used to throw further down and
  // take the whole server with it, and anyone in the room knows the code.
  // 254 characters is the longest address SMTP allows; the admin screen gets
  // every email on every update, so nothing longer is worth storing.
  if (typeof name !== 'string' || typeof email !== 'string' || !name.trim() ||
      email.trim().length > 254 || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email.trim())) {
    sendJoinError(ws, 'invalid-details', 'Name and a valid email are required');
    return;
  }
  const cleanName = name.trim().slice(0, 40);
  const cleanEmail = email.trim().toLowerCase();
  // Branding: optionally restrict joins to the configured company domain.
  if (branding.restrictDomain && branding.companyDomain) {
    const emailDomain = cleanEmail.split('@')[1] || '';
    if (emailDomain !== branding.companyDomain) {
      sendJoinError(ws, 'domain', `Please use your ${branding.companyDomain} email address.`);
      return;
    }
  }

  const existing = game.playersByEmail.get(cleanEmail);
  if (existing && game.phase === 'lobby') {
    // 3. The same email in the lobby from a phone that lost its saved seat
    //    (another browser, cleared storage) takes the seat over when the
    //    seat's own phone is offline. Nothing is scored in the lobby, so
    //    nothing is lost; mid-game only the saved seat (step 1) gets back in.
    if (!isPlayerOnline(existing)) {
      existing.name = cleanName;
      seatPlayer(existing, ws);
      clearJoinFailures(ip);
      logEvent('reconnect', `${existing.name} rejoined the lobby`, { playerId: existing.id });
      pushPlayerChange(existing);
      return;
    }
    sendJoinError(ws, 'email-taken', 'That email is already playing on another device. If that is you, close the quiz there, wait a minute and try again.');
    return;
  }
  if (game.phase !== 'lobby') {
    sendJoinError(ws, 'game-started', 'The game has already started — joining is closed.');
    return;
  }

  if (newJoinsExhausted(ip)) {
    logJson('warn', 'player.join.address-cap', { ip });
    sendJoinError(ws, 'join-cap', 'This network has reached its limit of new players for now. Ask the facilitator.');
    return;
  }

  // A02-3: CSPRNG player id.
  const id = 'p_' + crypto.randomBytes(12).toString('hex');
  const player = {
    id, name: cleanName, email: cleanEmail,
    alive: true, answeredScore: 0, history: [], ws: null, disconnectedAt: null,
    reconnectTimer: null,
    joinedAt: Date.now(), lastSeen: Date.now()
  };
  game.players.set(id, player);
  game.playersByEmail.set(cleanEmail, player);
  seatPlayer(player, ws);
  recordNewJoin(ip);
  // Successful join clears any prior rate-limit strikes for this IP.
  clearJoinFailures(ip);
  logEvent('join', `${player.name} (${player.email}) joined`, { playerId: id });
  pushPlayerChange(player);
}

// --- Per-connection message budget ---
// Phones and anonymous sockets get a message budget; signed-in host and admin
// sockets are exempt. A phone sends a handful of messages a question (join, a
// tap or two, a lifeline vote), so bursts of 20 and 5 a second sustained never
// touch a real player. Messages over budget are dropped before they are
// parsed, and a socket that keeps flooding is closed with 1008.
const WS_MSG_BURST = 20;
const WS_MSG_PER_SEC = 5;
const WS_FLOOD_CLOSE_AFTER = 200;
function takeMessageToken(ws, now = Date.now()) {
  if (ws.role === 'admin' || ws.role === 'host') return true;
  const b = ws.msgBudget || (ws.msgBudget = { tokens: WS_MSG_BURST, at: now, dropped: 0 });
  b.tokens = Math.min(WS_MSG_BURST, b.tokens + ((now - b.at) / 1000) * WS_MSG_PER_SEC);
  b.at = now;
  if (b.tokens >= 1) { b.tokens -= 1; return true; }
  b.dropped++;
  if (b.dropped === 1) logJson('warn', 'ws.rate-limited', { ip: ws.clientIp, role: ws.role || null });
  if (b.dropped === WS_FLOOD_CLOSE_AFTER) {
    logJson('warn', 'ws.flood-closed', { ip: ws.clientIp, role: ws.role || null, dropped: b.dropped });
    try { ws.close(1008, 'Too many messages'); } catch {}
  }
  return false;
}

// --- WebSocket heartbeat ---
// Every 30 s each socket is pinged, and one that did not answer the previous
// ping is terminated. Browsers answer pings on their own, so only dead
// connections go: a phone that lost Wi-Fi or was suspended without a goodbye
// is noticed within a minute instead of whenever TCP gives up. That keeps
// Admin's online count honest. Exported so the tests can run two sweeps.
const WS_HEARTBEAT_MS = 30_000;
function heartbeatSweep() {
  wss.clients.forEach(c => {
    if (c.isAlive === false) {
      logJson('info', 'ws.heartbeat-timeout', { ip: c.clientIp, role: c.role || null });
      try { c.terminate(); } catch {}
      return;
    }
    c.isAlive = false;
    try { c.ping(); } catch {}
  });
}
if (!CLI.command) setInterval(heartbeatSweep, WS_HEARTBEAT_MS).unref();

// ----------------------------------------------------------------------------
// Routes
// ----------------------------------------------------------------------------

// --- Auth flow (A01-1, A07-1) ---
// `next` is a post-login redirect target. We constrain it to same-origin paths
// only — rejecting `//evil.com` (scheme-relative URL → open redirect), `\\evil`
// (UNC paths some browsers normalise), and anything that doesn't start with a
// single `/` followed by URL-safe characters.
function isSafeNext(s) {
  if (typeof s !== 'string' || s.length === 0 || s.length > 512) return false;
  if (!s.startsWith('/')) return false;
  if (s.startsWith('//') || s.startsWith('/\\')) return false;
  return /^\/[A-Za-z0-9_\-./?=&%]*$/.test(s);
}
app.get('/auth/login', (req, res) => {
  const nonce = applyNonceCsp(res);
  const role = req.query.role === 'admin' ? 'admin' : 'host';
  const nextRaw = typeof req.query.next === 'string' ? req.query.next : ('/' + role);
  const safeNext = isSafeNext(nextRaw) ? nextRaw : ('/' + role);
  const error = req.query.error ? '<p class="err">Invalid token. Try again.</p>' : '';
  // Brand the sign-in page like every other screen: "Company — Quiz title",
  // or whichever of the two is set. Both values are sanitised HTML from
  // validateBranding (allowlisted tags only), so they can go straight into
  // the <h1>; <title> takes the text without tags.
  const brandHtml = [branding.companyName, branding.quizTitle].filter(Boolean).join(' — ') || DEFAULT_BRANDING.quizTitle;
  const brandText = brandHtml.replace(/<[^>]*>/g, '');
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.send(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Sign in — ${brandText}</title>
<style>
  body{margin:0;font-family:Georgia,serif;background:#020625;color:#f5f3e8;min-height:100vh;display:flex;align-items:center;justify-content:center}
  .card{background:rgba(13,26,110,.6);border:2px solid #f4c430;border-radius:16px;padding:28px 30px;width:min(460px,92vw);box-shadow:0 0 24px rgba(244,196,48,.25)}
  h1{color:#f4c430;font-size:18px;letter-spacing:.2em;text-transform:uppercase;margin:0 0 6px;text-align:center}
  .sub{color:#bdc4eb;font-size:12px;letter-spacing:.2em;text-transform:uppercase;text-align:center;margin-bottom:18px}
  :focus-visible{outline:2px solid #ffd700;outline-offset:2px}
  label{display:block;color:#bdc4eb;font-size:12px;letter-spacing:.15em;text-transform:uppercase;margin:12px 0 6px}
  .token-row{display:flex;gap:6px;align-items:stretch}
  .token-row input{flex:1;padding:12px 14px;background:rgba(0,0,0,.4);border:1px solid #8a6d10;border-radius:10px;color:#f5f3e8;font-family:'Courier New',monospace;font-size:14px;letter-spacing:.05em;box-sizing:border-box;min-width:0}
  .token-row input:focus{border-color:#f4c430;box-shadow:0 0 12px rgba(244,196,48,.25)}
  .icon-btn{flex:0 0 auto;padding:0 12px;background:transparent;border:1px solid #8a6d10;border-radius:10px;color:#f4c430;font-family:Georgia,serif;font-size:12px;letter-spacing:.1em;text-transform:uppercase;cursor:pointer}
  .icon-btn:hover{border-color:#f4c430;background:rgba(244,196,48,.08)}
  .submit-btn{width:100%;padding:13px;margin-top:18px;background:linear-gradient(180deg,#ffd700,#8a6d10);color:#020625;font-weight:bold;font-size:14px;letter-spacing:.2em;text-transform:uppercase;border:none;border-radius:10px;cursor:pointer;font-family:Georgia,serif}
  .hint{color:#9aa3d4;font-size:11px;text-align:center;margin-top:10px;letter-spacing:.05em}
  .err{color:#fca5a5;font-size:13px;text-align:center;margin:10px 0 0}
  .recovery-note{background:rgba(244,196,48,.08);border:1px solid #8a6d10;border-radius:8px;padding:9px 12px;color:#d8c684;font-size:12px;line-height:1.45;margin-bottom:8px}
  .muted-inline{color:#9aa3d4;font-size:11px;font-weight:normal;letter-spacing:0;text-transform:none}
</style></head><body>
<form class="card" id="loginForm" method="POST" action="/auth/login" autocomplete="off">
  <h1>${brandHtml}</h1><div class="sub">${role === 'admin' ? 'Admin recovery sign-in' : 'Host recovery sign-in'}</div>
  <div class="recovery-note">Use this form when your magic-link URL has expired. Most of the time you should just click the magic link from the server logs.</div>
  <input type="hidden" name="role" value="${role}">
  <input type="hidden" name="next" value="${safeNext.replace(/"/g, '&quot;')}">
  <label for="token">${role === 'admin' ? 'ADMIN_TOKEN' : 'HOST_TOKEN'} <span class="muted-inline">(recovery token)</span></label>
  <div class="token-row">
    <input id="token" name="token" type="password" autofocus
           autocomplete="one-time-code" inputmode="text"
           spellcheck="false" autocapitalize="off" autocorrect="off">
    <button type="button" class="icon-btn" id="toggleBtn" title="Show / hide token" aria-label="Show token">Show</button>
    <button type="button" class="icon-btn" id="pasteBtn"  title="Paste from clipboard">Paste</button>
  </div>
  <div class="hint">Paste with ⌘V / Ctrl+V, or click <strong>Paste</strong>. Spaces and newlines are stripped automatically.</div>
  <button class="submit-btn" type="submit">Sign in</button>
  ${error}
</form>
<script nonce="${nonce}">
  // Defensive: trim whitespace/newlines so a stray copy from the terminal still works.
  const tokenEl = document.getElementById('token');
  tokenEl.addEventListener('input', () => {
    const trimmed = tokenEl.value.replace(/[\\s\\r\\n]+/g, '');
    if (trimmed !== tokenEl.value) tokenEl.value = trimmed;
  });
  // Form submit safety net (covers paste-then-Enter without an intermediate input event).
  document.getElementById('loginForm').addEventListener('submit', () => {
    tokenEl.value = tokenEl.value.replace(/[\\s\\r\\n]+/g, '');
  });
  // Show / hide toggle — useful for verifying a paste worked.
  const toggleBtn = document.getElementById('toggleBtn');
  toggleBtn.addEventListener('click', () => {
    const showing = tokenEl.type === 'text';
    tokenEl.type = showing ? 'password' : 'text';
    toggleBtn.textContent = showing ? 'Show' : 'Hide';
    tokenEl.focus();
  });
  // Paste button — sidesteps password manager / extension interference.
  document.getElementById('pasteBtn').addEventListener('click', async () => {
    try {
      const t = await navigator.clipboard.readText();
      tokenEl.value = t.replace(/[\\s\\r\\n]+/g, '');
      tokenEl.focus();
    } catch (e) {
      alert('Clipboard read was blocked by the browser. Click into the token field and press ⌘V / Ctrl+V instead.');
    }
  });
</script>
</body></html>`);
});

app.post('/auth/login', (req, res) => {
  const ip = getClientIp(req);
  if (isBlocked(ip)) {
    logJson('warn', 'auth.login.rate-limited', { ip, role: req.body && req.body.role });
    return res.status(429).type('text/plain').send('Too many failed sign-in attempts. Try again later.');
  }
  const role = req.body && req.body.role === 'admin' ? 'admin' : 'host';
  // Trim incidental whitespace/newlines (e.g. from terminal copy-paste).
  const token = String((req.body && req.body.token) || '').replace(/[\s\r\n]+/g, '');
  // A `remint` from another process may have rewritten the secrets file
  // since we last looked — adopt it before comparing.
  reloadSecretsFromDisk();
  const expected = role === 'admin' ? ADMIN_TOKEN : HOST_TOKEN;
  if (!tokensEqual(token, expected)) {
    recordLoginFailure(ip);
    logEvent('auth-fail', `Login failed for role=${role} from ${ip}`);
    logJson('warn', 'auth.login.fail', { ip, role });
    return res.redirect(302, '/auth/login?role=' + role + '&error=1');
  }
  clearLoginFailures(ip);
  const sid = createSession(role, ip);
  setSessionCookie(req, res, sid);
  logEvent('auth-ok', `Signed in as ${role} from ${ip}`);
  logJson('info', 'auth.login.ok', { ip, role });
  const next = isSafeNext(req.body && req.body.next) ? req.body.next : ('/' + role);
  res.redirect(302, next);
});

// Magic-link login: GET /auth/magic?t=XYZ
// Consumes the token (single-use), sets a session cookie, redirects to the role's page.
// The sign-in page for a magic link. GET only looks at the token: it shows a
// Sign in button (or says the link is dead) and changes nothing, so a link
// scanner or chat preview fetching the URL cannot use it up. Only the POST
// consumes the token.
function magicPage(res, { brandHtml, brandText, role, token, entry, error }) {
  const roleLabel = role === 'admin' ? 'admin' : 'host';
  const expires = entry ? new Date(entry.expiresAt) : null;
  const expiresText = expires ? expires.toLocaleString('en-AU', { hour12: false }) : '';
  const body = entry
    ? `<form method="POST" action="/auth/magic" autocomplete="off">
  <input type="hidden" name="t" value="${token.replace(/"/g, '&quot;')}">
  <input type="hidden" name="role" value="${roleLabel}">
  <p class="lead">This link signs this device in as <strong>${roleLabel}</strong>.</p>
  <button class="submit-btn" type="submit">Sign in as ${roleLabel}</button>
  <p class="hint">${entry.reusable ? 'Can be used again until' : 'Single use · valid until'} ${expiresText}. Only press the button on a device that should be signed in.</p>
</form>`
    : `<p class="err">${error || 'This sign-in link has expired or has already been used.'}</p>
  <p class="hint">Ask the admin for a new link (Settings → Sign-in &amp; keys), or use the recovery form.</p>
  <a class="submit-btn link" href="/auth/login?role=${roleLabel}">Recovery sign-in</a>`;
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.status(200).send(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex">
<title>Sign in — ${brandText}</title>
<style>
  body{margin:0;font-family:Georgia,serif;background:#020625;color:#f5f3e8;min-height:100vh;display:flex;align-items:center;justify-content:center}
  .card{background:rgba(13,26,110,.6);border:2px solid #f4c430;border-radius:16px;padding:28px 30px;width:min(460px,92vw);box-shadow:0 0 24px rgba(244,196,48,.25);text-align:center}
  h1{color:#f4c430;font-size:18px;letter-spacing:.2em;text-transform:uppercase;margin:0 0 6px}
  .sub{color:#bdc4eb;font-size:12px;letter-spacing:.2em;text-transform:uppercase;margin-bottom:18px}
  .lead{font-size:15px;line-height:1.5;margin:0 0 6px}
  :focus-visible{outline:2px solid #ffd700;outline-offset:2px}
  .submit-btn{display:block;width:100%;box-sizing:border-box;padding:13px;margin-top:18px;background:linear-gradient(180deg,#ffd700,#8a6d10);color:#020625;font-weight:bold;font-size:14px;letter-spacing:.2em;text-transform:uppercase;border:none;border-radius:10px;cursor:pointer;font-family:Georgia,serif;text-decoration:none}
  .hint{color:#9aa3d4;font-size:11px;margin-top:12px;letter-spacing:.05em;line-height:1.5}
  .err{color:#fca5a5;font-size:14px;line-height:1.5;margin:0}
</style></head><body>
<div class="card">
  <h1>${brandHtml}</h1><div class="sub">${roleLabel} sign-in</div>
  ${body}
</div>
</body></html>`);
}
app.get('/auth/magic', (req, res) => {
  const t = typeof req.query.t === 'string' ? req.query.t.slice(0, 200) : '';
  let entry = peekMagicToken(t);
  // Unknown token? `node server.js links` may have minted it since the last
  // import — pull the file in and look once more.
  if (!entry && t && importPendingSignInLinks() > 0) entry = peekMagicToken(t);
  const brandHtml = [branding.companyName, branding.quizTitle].filter(Boolean).join(' — ') || DEFAULT_BRANDING.quizTitle;
  const roleHint = req.query.role === 'admin' ? 'admin' : 'host';
  magicPage(res, { brandHtml, brandText: brandHtml.replace(/<[^>]*>/g, ''), role: entry ? entry.role : roleHint, token: t, entry });
});
app.post('/auth/magic', (req, res) => {
  const ip = getClientIp(req);
  if (isBlocked(ip)) {
    return res.status(429).type('text/plain').send('Too many failed sign-in attempts. Try again later.');
  }
  const t = req.body && typeof req.body.t === 'string' ? req.body.t.slice(0, 200) : '';
  const roleHint = req.body && req.body.role === 'admin' ? 'admin' : 'host';
  let entry = consumeMagicToken(t);
  if (!entry && t && importPendingSignInLinks() > 0) entry = consumeMagicToken(t);
  if (!entry) {
    recordLoginFailure(ip);
    logEvent('auth-fail', `Magic-link login failed (expired/invalid/used) from ${ip}`);
    return res.redirect(302, '/auth/login?role=' + roleHint + '&error=1');
  }
  clearLoginFailures(ip);
  const sid = createSession(entry.role, ip);
  setSessionCookie(req, res, sid);
  logEvent('auth-ok', `Signed in via magic-link as ${entry.role} from ${ip}${entry.reusable ? ` (reusable link, use ${entry.uses})` : ''}`);
  res.redirect(302, '/' + entry.role);
});
// QR of a live magic link, for a co-presenter to scan off the admin's screen.
app.get('/keys/link-qr', requireRole('admin'), async (req, res) => {
  const t = typeof req.query.t === 'string' ? req.query.t.slice(0, 200) : '';
  if (!peekMagicToken(t)) { res.status(404).type('text/plain').send('No such link'); return; }
  try {
    const svg = await QRCode.toString(getPublicBaseUrl(req) + '/auth/magic?t=' + t, { type: 'svg', margin: 1, color: { dark: '#f4c430', light: '#020625' } });
    res.set('Cache-Control', 'no-store');
    res.set('Content-Type', 'image/svg+xml');
    res.send(svg);
  } catch (e) {
    res.status(500).send('QR error');
  }
});

app.post('/auth/logout', (req, res) => {
  const cookies = parseCookies(req.headers.cookie || '');
  const id = unpackCookie(cookies.omegaquiz_sess);
  deleteSession(id);
  clearSessionCookie(res);
  res.redirect(302, '/');
});
app.get('/auth/logout', (req, res) => {
  const cookies = parseCookies(req.headers.cookie || '');
  const id = unpackCookie(cookies.omegaquiz_sess);
  deleteSession(id);
  clearSessionCookie(res);
  res.redirect(302, '/');
});

// Player join page (public). Served through the nonce helper so the CSP
// stays tight without `'unsafe-inline'` on script-src.
app.get('/', (req, res) => serveHtmlWithNonce('index.html', req, res));

// Protected pages
app.get('/host',  requireRole('host', 'admin'), (req, res) => {
  serveHtmlWithNonce('host.html', req, res, { framable: !!(req.query && req.query.preview === '1') });
});
app.get('/admin', requireRole('admin'), (req, res) => {
  serveHtmlWithNonce('admin.html', req, res);
});
// Presenter view: the facilitator's screen while /host is on the projector.
app.get('/present', requireRole('host', 'admin'), (req, res) => {
  serveHtmlWithNonce('present.html', req, res, { framable: !!(req.query && req.query.preview === '1') });
});

// Health check — PaaS providers (Fly, Render, Railway) poll this to decide
// whether the instance is ready for traffic. Returns 200 when the server is
// fully initialised; 503 if startup state is incomplete (e.g. shutting down).
// Deliberately lightweight: no auth, no rate limit, no allocations beyond
// the JSON serialise. Question-bank emptiness is NOT a failure — a fresh
// deploy is expected to boot with no questions until the admin imports.
const BOOT_TIME = Date.now();
app.get('/health', (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  if (shuttingDown) {
    return res.status(503).json({ ok: false, reason: 'shutting down' });
  }
  // Health checks only need the 200. Game details (phase, player count,
  // uptime) are for a signed-in admin; anyone could read them before.
  const session = sessionFromReq(req);
  if (!session || session.role !== 'admin') return res.status(200).json({ ok: true });
  res.status(200).json({
    ok: true,
    uptimeSec: Math.floor((Date.now() - BOOT_TIME) / 1000),
    questionsLoaded: questions.length,
    bonusLoaded: bonusQuestions.length,
    phase: game.phase,
    players: game.players.size
  });
});

// Public branding info — needed by the unauthenticated player join screen.
// We do NOT expose any secrets here. companyName / domain / logo are all meant
// to be public-facing brand assets. `?lite=1` omits logoDataUri for screens
// that never display the logo (player phones, presenter view).
app.get('/branding.json', (req, res) => {
  const entry = (req.query && req.query.lite === '1') ? brandingHttpCache.lite : brandingHttpCache.full;
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('Vary', 'Accept-Encoding');
  res.setHeader('ETag', entry.etag);
  if (etagMatches(req.headers['if-none-match'], entry.etag)) {
    return res.status(304).end();
  }
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  const enc = preferredEncoding(req);
  if (enc === 'br') { res.setHeader('Content-Encoding', 'br'); return res.send(entry.br); }
  if (enc === 'gzip') { res.setHeader('Content-Encoding', 'gzip'); return res.send(entry.gzip); }
  res.send(entry.raw);
});

// Content-addressed question images decoded once on bank load. Served with
// immutable caching and a sandboxed CSP so even direct top-level navigation to
// an uploaded SVG cannot execute script on this origin.
app.get('/media/q/:hash', (req, res) => {
  const hash = String(req.params.hash || '');
  if (!/^[a-f0-9]{32}$/.test(hash)) return res.status(404).type('text/plain').send('Not Found');
  const entry = questionMediaByHash.get(hash);
  if (!entry) return res.status(404).type('text/plain').send('Not Found');
  res.setHeader('Content-Security-Policy', "default-src 'none'; sandbox; style-src 'unsafe-inline'; frame-ancestors 'none'");
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  res.setHeader('Cache-Control', 'public, max-age=31536000, immutable');
  if (entry.gzip) res.setHeader('Vary', 'Accept-Encoding');
  res.setHeader('ETag', entry.etag);
  if (etagMatches(req.headers['if-none-match'], entry.etag)) {
    return res.status(304).end();
  }
  res.setHeader('Content-Type', entry.mime);
  if (entry.gzip && acceptsGzip(req)) {
    res.setHeader('Content-Encoding', 'gzip');
    return res.send(entry.gzip);
  }
  res.send(entry.raw);
});

// QR encodes the live join code, so keep it behind host/admin auth.
// The hosted display has the session cookie and can still load it normally.
let cachedQr = { url: '', svg: '' };
app.get('/qr', requireRole('host', 'admin'), async (req, res) => {
  const base = getPublicBaseUrl(req);
  const url = `${base}/?code=${game.joinCode}`;
  try {
    let svg;
    if (cachedQr.url === url && cachedQr.svg) {
      svg = cachedQr.svg;
    } else {
      svg = await QRCode.toString(url, { type: 'svg', margin: 1, color: { dark: '#f4c430', light: '#020625' } });
      cachedQr = { url, svg };
    }
    // The board reloads this whenever the join code changes; a cached copy
    // would put the old code back on the screen.
    res.set('Cache-Control', 'no-store');
    res.set('Content-Type', 'image/svg+xml');
    res.send(svg);
  } catch (e) {
    res.status(500).send('QR error');
  }
});

// CSV export (PII!) — admin only, with formula-injection guard.
// Wide format: one row per player, with summary columns plus an (Answer, Result)
// pair per main and per bonus question. Result is one of:
//   "correct" / "wrong" / "no answer"  — with "(eliminated)" appended if the
//   player was already out at the time (engagement mode).
function formatHistoryResult(h) {
  if (!h || h.answer == null) return 'no answer';
  const tag = h.wasAlive ? '' : ' (eliminated)';
  return (h.correct ? 'correct' : 'wrong') + tag;
}
// Results as rows. `players` are { name, email, answeredScore, alive,
// history } (live player records or a saved session's copies); `ended`
// decides whether an alive player is a WINNER / FINALIST or still alive.
function resultsHeaderLabels(mainCount, bonusCount) {
  const header = ['Name', 'Email', 'Score (in-race correct)', 'Total correct (all answers)', 'Total answered', 'Survived to End', 'Status'];
  for (let i = 1; i <= mainCount;  i++) { header.push('Q' + i + ' answer'); header.push('Q' + i + ' result'); }
  for (let i = 1; i <= bonusCount; i++) { header.push('B' + i + ' answer'); header.push('B' + i + ' result'); }
  return header;
}
function resultsPlayerRows(players, mainCount, bonusCount, ended) {
  return [...players]
    .sort((a, b) => b.answeredScore - a.answeredScore)
    .map(p => {
      const status = p.alive ? (ended ? 'WINNER / FINALIST' : 'still alive') : 'eliminated';
      const history = p.history || [];
      const totalCorrect  = history.reduce((n, h) => n + (h.correct ? 1 : 0), 0);
      const totalAnswered = history.reduce((n, h) => n + (h.answer != null ? 1 : 0), 0);
      const byLabel = {};
      history.forEach(h => { byLabel[h.label] = h; });
      const cells = [];
      for (let i = 1; i <= mainCount;  i++) cells.push(byLabel['Q' + i] || null);
      for (let i = 1; i <= bonusCount; i++) cells.push(byLabel['B' + i] || null);
      return { p, status, totalCorrect, totalAnswered, cells };
    });
}
function resultsCsvFor(players, mainCount, bonusCount, ended) {
  const rows = [resultsHeaderLabels(mainCount, bonusCount).map(csvField)];
  resultsPlayerRows(players, mainCount, bonusCount, ended).forEach(({ p, status, totalCorrect, totalAnswered, cells }) => {
    const row = [csvField(p.name), csvField(p.email), csvField(p.answeredScore), csvField(totalCorrect), csvField(totalAnswered), csvField(p.alive ? 'Yes' : 'No'), csvField(status)];
    cells.forEach(h => { row.push(csvField(h && h.answer != null ? 'ABCD'[h.answer] : '—')); row.push(csvField(formatHistoryResult(h))); });
    rows.push(row);
  });
  return rows.map(r => r.join(',')).join('\r\n');
}
// Excel — same shape as the CSV but with cell-level fills:
//   green = correct, red = wrong, amber = no answer, muted + italic =
//   "(eliminated)" variants. Built inline (no deps).
function resultsXlsxFor(players, mainCount, bonusCount, ended) {
  const headers = resultsHeaderLabels(mainCount, bonusCount).map(label => ({ v: label, s: 1 }));
  // Style indexes: 0=plain, 2=correct, 3=wrong, 4=no-answer,
  //                5=correct(elim), 6=wrong(elim), 7=numeric.
  function styleFor(h) {
    if (!h || h.answer == null) return 4;
    if (h.correct)              return h.wasAlive ? 2 : 5;
    return h.wasAlive ? 3 : 6;
  }
  const rows = resultsPlayerRows(players, mainCount, bonusCount, ended).map(({ p, status, totalCorrect, totalAnswered, cells }) => {
    const row = [
      { v: p.name, s: 0 }, { v: p.email, s: 0 },
      { v: p.answeredScore, s: 7, t: 'n' }, { v: totalCorrect, s: 7, t: 'n' }, { v: totalAnswered, s: 7, t: 'n' },
      { v: p.alive ? 'Yes' : 'No', s: 0 }, { v: status, s: 0 },
    ];
    cells.forEach(h => { const style = styleFor(h); row.push({ v: h && h.answer != null ? 'ABCD'[h.answer] : '—', s: style }); row.push({ v: formatHistoryResult(h), s: style }); });
    return row;
  });
  return buildXlsx(headers, rows, 'Quiz Results');
}
app.get('/results.csv', requireRole('admin'), (req, res) => {
  const csv = resultsCsvFor(game.players.values(), questions.length, bonusQuestions.length, game.phase === 'end');
  res.set('Content-Type', 'text/csv; charset=utf-8');
  res.set('Content-Disposition', `attachment; filename="quiz-results-${new Date().toISOString().slice(0,10)}.csv"`);
  res.send(csv);
});
app.get('/results.xlsx', requireRole('admin'), (req, res) => {
  const xlsx = resultsXlsxFor(game.players.values(), questions.length, bonusQuestions.length, game.phase === 'end');
  res.set('Content-Type', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet');
  res.set('Content-Disposition', `attachment; filename="quiz-results-${new Date().toISOString().slice(0,10)}.xlsx"`);
  res.send(xlsx);
});

// Saved sessions: results and record downloads (admin only).
app.get('/sessions/:id/results.:fmt', requireRole('admin'), (req, res) => {
  const rec = readSession(String(req.params.id || ''));
  if (!rec) { res.status(404).type('text/plain').send('No such session'); return; }
  const stamp = String(rec.startedAt || rec.endedAt || '').slice(0, 10) || 'session';
  if (req.params.fmt === 'csv') {
    res.set('Content-Type', 'text/csv; charset=utf-8');
    res.set('Content-Disposition', `attachment; filename="quiz-results-${stamp}.csv"`);
    res.send(resultsCsvFor(rec.players, rec.questions.main.length, rec.questions.bonus.length, rec.outcome === 'ended'));
  } else if (req.params.fmt === 'xlsx') {
    res.set('Content-Type', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet');
    res.set('Content-Disposition', `attachment; filename="quiz-results-${stamp}.xlsx"`);
    res.send(resultsXlsxFor(rec.players, rec.questions.main.length, rec.questions.bonus.length, rec.outcome === 'ended'));
  } else {
    res.status(404).type('text/plain').send('Unknown format');
  }
});
app.get('/sessions/:id.json', requireRole('admin'), (req, res) => {
  const rec = readSession(String(req.params.id || ''));
  if (!rec) { res.status(404).type('text/plain').send('No such session'); return; }
  res.set('Content-Type', 'application/json; charset=utf-8');
  res.set('Content-Disposition', `attachment; filename="omegaquiz-session-${rec.id}.json"`);
  res.send(JSON.stringify(rec, null, 2));
});

// Export & Wipe — one-click "we're done with this event" action. The response
// is the XLSX (so the operator must download a snapshot before the wipe lands)
// and the side-effects are: in-memory state reset, on-disk data/config.json and
// data/questions.json deleted, every connected client told to reload.
//
// Refuses mid-game (only lobby or end phases) so an accidental click can't
// wipe a session in progress.
app.post('/admin/data:wipe', requireRole('admin'), (req, res) => {
  if (game.phase !== 'lobby' && game.phase !== 'end') {
    return res.status(409).type('text/plain').send('Wipe refused — a game is in progress. End the game or return to lobby first.');
  }
  const confirm = String((req.body && req.body.confirm) || '').trim();
  if (confirm !== 'WIPE DATA') {
    return res.status(400).type('text/plain').send('Wipe refused — confirmation string did not match. Type WIPE DATA (in capitals) to confirm.');
  }

  // Build the XLSX snapshot before mutating any state. If serialisation
  // throws, we never delete anything.
  const mainCount  = questions.length;
  const bonusCount = bonusQuestions.length;
  const headerLabels = [
    'Name', 'Email',
    'Score (in-race correct)',
    'Total correct (all answers)',
    'Total answered',
    'Survived to End',
    'Status',
  ];
  for (let i = 1; i <= mainCount;  i++) { headerLabels.push('Q' + i + ' answer'); headerLabels.push('Q' + i + ' result'); }
  for (let i = 1; i <= bonusCount; i++) { headerLabels.push('B' + i + ' answer'); headerLabels.push('B' + i + ' result'); }
  const headers = headerLabels.map(label => ({ v: label, s: 1 }));
  function styleFor(h) {
    if (!h || h.answer == null) return 4;
    if (h.correct)              return h.wasAlive ? 2 : 5;
    return h.wasAlive ? 3 : 6;
  }
  function resultText(h) {
    if (!h || h.answer == null) return 'no answer';
    const tag = h.wasAlive ? '' : ' (eliminated)';
    return (h.correct ? 'correct' : 'wrong') + tag;
  }
  const rows = [];
  [...game.players.values()]
    .sort((a, b) => b.answeredScore - a.answeredScore)
    .forEach(p => {
      const status = p.alive ? (game.phase === 'end' ? 'WINNER / FINALIST' : 'still alive') : 'eliminated';
      const history = p.history || [];
      const totalCorrect  = history.reduce((n, h) => n + (h.correct ? 1 : 0), 0);
      const totalAnswered = history.reduce((n, h) => n + (h.answer != null ? 1 : 0), 0);
      const byLabel = {};
      history.forEach(h => { byLabel[h.label] = h; });
      const row = [
        { v: p.name, s: 0 },
        { v: p.email, s: 0 },
        { v: p.answeredScore, s: 7, t: 'n' },
        { v: totalCorrect,    s: 7, t: 'n' },
        { v: totalAnswered,   s: 7, t: 'n' },
        { v: p.alive ? 'Yes' : 'No', s: 0 },
        { v: status, s: 0 },
      ];
      for (let i = 1; i <= mainCount; i++) {
        const h = byLabel['Q' + i];
        const style = styleFor(h);
        row.push({ v: h && h.answer != null ? 'ABCD'[h.answer] : '—', s: style });
        row.push({ v: resultText(h),                                  s: style });
      }
      for (let i = 1; i <= bonusCount; i++) {
        const h = byLabel['B' + i];
        const style = styleFor(h);
        row.push({ v: h && h.answer != null ? 'ABCD'[h.answer] : '—', s: style });
        row.push({ v: resultText(h),                                  s: style });
      }
      rows.push(row);
    });
  let xlsx;
  try {
    xlsx = buildXlsx(headers, rows, 'Final Results');
  } catch (e) {
    return res.status(500).type('text/plain').send('Wipe aborted — could not build XLSX snapshot: ' + e.message);
  }

  // Delete on-disk files (plus any stale tmp files from an interrupted write).
  for (const p of [CONFIG_PATH, QUESTIONS_PATH, `${CONFIG_PATH}.${process.pid}.tmp`, `${QUESTIONS_PATH}.${process.pid}.tmp`]) {
    try { fs.unlinkSync(p); } catch (e) { /* ENOENT is fine */ }
  }

  // Reset in-memory state. New game (new join code, empty players), default
  // branding, empty question bank.
  game = newGame();
  persistJoinCode(game.joinCode);
  newJoins.clear();
  branding = brandingFromEnv();    // env-driven defaults; respects CONSENT_TEXT etc.
  refreshBrandingCache();
  questions = [];
  bonusQuestions = [];
  refreshQuestionMediaIndex();

  // Kick all live player sockets; the dashboard reload (triggered via WS)
  // will pull a fresh state push for the operator.
  wss.clients.forEach(c => {
    if (c.role === 'player') {
      try { c.send(JSON.stringify({ type: 'kicked', reason: 'Session ended — data wiped' })); } catch {}
      try { c.close(); } catch {}
    }
  });

  logEvent('admin', 'Data wiped — config.json + questions.json removed, state reset');
  broadcast({ type: 'data-wipe:done' }, c => c.role === 'admin' || c.role === 'host');
  broadcast({ type: 'branding:updated' });

  res.set('Content-Type', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet');
  res.set('Content-Disposition', `attachment; filename="omegaquiz-final-${new Date().toISOString().slice(0,10)}.xlsx"`);
  res.send(xlsx);
});

// Question bank as CSV — admin only.
app.get('/questions.csv', requireRole('admin'), (req, res) => {
  const csv = questionsToCsv(questions, bonusQuestions);
  res.set('Content-Type', 'text/csv; charset=utf-8');
  res.set('Content-Disposition', 'attachment; filename="omegaquiz-questions.csv"');
  res.send(csv);
});

// A saved pack as a JSON file (admin only): the same format Import takes.
app.get('/packs/:id.json', requireRole('admin'), (req, res) => {
  const id = String(req.params.id || '');
  let pack = null;
  try { pack = PACK_ID_RE.test(id) ? readPack(id) : null; } catch { pack = null; }
  if (!pack) { res.status(404).type('text/plain').send('No such pack'); return; }
  res.set('Content-Type', 'application/json; charset=utf-8');
  res.set('Content-Disposition', `attachment; filename="omegaquiz-${id}.json"`);
  res.send(JSON.stringify({ title: pack.title, tagline: pack.tagline, category: pack.category, main: pack.main, bonus: pack.bonus }, null, 2));
});

// Blank template (admin only — keeps the file behind auth so it's the same
// flow as the export, but the content is non-sensitive).
app.get('/questions-template.csv', requireRole('admin'), (req, res) => {
  const csv = stringifyCsv([
    CSV_HEADERS,
    [
      'main',
      'Sample question — replace this row with your own.',
      'First option', 'Second option', 'Third option', 'Fourth option',
      'B',
      'Lesson / explanation shown to players after the reveal.',
      'Presenter notes — only the presenter view shows these.',
      ''
    ],
    [
      'bonus',
      'Sample tiebreaker — used only if multiple players survive all 10.',
      'Option A', 'Option B', 'Option C', 'Option D',
      'A',
      'Tiebreaker lesson.',
      '',
      '30'
    ]
  ]);
  res.set('Content-Type', 'text/csv; charset=utf-8');
  res.set('Content-Disposition', 'attachment; filename="omegaquiz-template.csv"');
  res.send(csv);
});

// Lesson recap — host or admin (host uses this for the post-game review screen).
app.get('/lessons.json', requireRole('host', 'admin'), (req, res) => {
  res.json({
    main:  questions.map(q => ({ q: q.q, options: q.options, correct: q.correct, lesson: q.lesson })),
    // BUG FIX: was BONUS_questions.map (undefined identifier).
    bonus: bonusQuestions.map(q => ({ q: q.q, options: q.options, correct: q.correct, lesson: q.lesson }))
  });
});

// All HTML pages are served through the nonce helper above. The
// static middleware would otherwise leak the un-templated `__CSP_NONCE__`
// placeholder via direct paths, so we block it explicitly. There are no
// other static assets in public/ today; this stays a 404 net.
app.use((req, res, next) => {
  if (req.path === '/host.html' || req.path === '/admin.html' || req.path === '/index.html') {
    return res.status(404).send('Not Found');
  }
  next();
});

// Tail error handler. Catches any synchronous throw from middleware/routes —
// notably the URIError that older parseCookies() would emit on malformed
// cookies. Returns a generic 500 in every NODE_ENV so we don't leak stacks via
// the Express default error page.
// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  if (res.headersSent) return next(err);
  try {
    logJson('error', 'request error', {
      method: req && req.method,
      path: req && req.path,
      error: err && err.message ? err.message : String(err)
    });
  } catch {}
  res.status(500).type('text/plain').send('Server error');
});

// ----------------------------------------------------------------------------
// Start (only when invoked directly — the test harness imports this file)
// ----------------------------------------------------------------------------
// ----------------------------------------------------------------------------
// Operator subcommands. Run them ON the server so they share DATA_DIR with
// the live process:
//
//   fly ssh console -C "node /app/server.js links"          # Fly.io
//   docker exec omegaquiz node server.js remint admin        # Docker
//   node server.js links                                     # bare metal
//
//   remint <admin|host|all>   rotate a recovery token in place
//   links  [admin|host|all]   mint fresh single-use magic sign-in links
//
// Neither restarts the server nor signs anyone out. The live process adopts
// the new values lazily: on the next recovery sign-in (remint) or the first
// click of the link (links). Output is for a human at a terminal.
// ----------------------------------------------------------------------------
function parseRoleArg(arg, fallback) {
  const v = String(arg || fallback).toLowerCase();
  if (v === 'all' || v === 'both') return ['host', 'admin'];
  if (v === 'host' || v === 'admin') return [v];
  return null;
}
function runRemintCommand(args) {
  const roles = parseRoleArg(args[0], '');
  if (!roles) {
    console.error('Usage: node server.js remint <admin|host|all>');
    return 2;
  }
  const base = getPublicBaseUrl(null);
  let refused = 0;
  for (const role of roles) {
    const envName = role === 'admin' ? 'ADMIN_TOKEN' : 'HOST_TOKEN';
    let r;
    try { r = rotateRecoveryToken(role, { via: 'cli' }); }
    catch (e) { r = { ok: false, role, source: 'file', reason: `could not write ${SECRETS_PATH}: ${e.message}` }; }
    console.log('');
    if (r.ok) {
      console.log(` ${envName} rotated and saved to ${SECRETS_PATH}.`);
      console.log(' The previous token stops working immediately. Signed-in devices are unaffected.');
      console.log('');
      console.log(`    ${envName} = ${r.token}`);
      console.log(`    Sign in at ${base}/auth/login?role=${role}`);
      continue;
    }
    refused++;
    console.log(` ${envName} NOT rotated: ${r.reason}`);
    if (r.source === 'env') {
      console.log(' Rotate it where it is set, for example:');
      console.log(`    fly secrets set ${envName}=${r.suggested}     # Fly.io — restarts the app`);
      console.log(`    docker run ... -e ${envName}=${r.suggested}  # Docker`);
    } else if (r.source === 'ephemeral') {
      console.log(' Restart the server for a fresh token, or set AUTO_PROVISION_SECRETS=true to make tokens durable.');
    }
  }
  console.log('');
  return refused ? 1 : 0;
}
function runLinksCommand(args) {
  const opts = { hours: null, reusable: false };
  const rest = [];
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--reusable') opts.reusable = true;
    else if (args[i] === '--hours') opts.hours = Number(args[++i]);
    else if (/^--hours=/.test(args[i])) opts.hours = Number(args[i].slice(8));
    else rest.push(args[i]);
  }
  const roles = parseRoleArg(rest[0], 'all');
  if (!roles || (opts.hours !== null && !(opts.hours > 0))) {
    console.error('Usage: node server.js links [admin|host|all] [--hours N] [--reusable]');
    return 2;
  }
  const ttlMs = clampMagicTtl(opts.hours !== null ? opts.hours * 3600 * 1000 : MAGIC_TTL_MS);
  // Append to anything still pending so two invocations in a row both work.
  let pending = [];
  try {
    const cur = JSON.parse(fs.readFileSync(SIGNIN_LINKS_PATH, 'utf8'));
    if (Array.isArray(cur)) pending = cur;
  } catch {}
  const now = Date.now();
  pending = pending.filter(e => e && Number(e.expiresAt) > now);
  const minted = roles.map(role => ({ role, token: crypto.randomBytes(32).toString('base64url'), expiresAt: now + ttlMs, reusable: opts.reusable }));
  try { writePrivateJson(SIGNIN_LINKS_PATH, pending.concat(minted)); }
  catch (e) {
    console.error(`Could not write ${SIGNIN_LINKS_PATH}: ${e.message}`);
    return 1;
  }
  const base = getPublicBaseUrl(null);
  const ttlMin = Math.round(ttlMs / 60_000);
  console.log('');
  console.log(` Fresh sign-in links — ${opts.reusable ? 'reusable until they expire' : 'single-use'}, valid ${ttlMin} min, honoured by the running server when the Sign in button is pressed:`);
  for (const m of minted) console.log(`    ${m.role === 'admin' ? 'Admin' : 'Host '} →  ${base}/auth/magic?t=${m.token}`);
  if (!branding.publicBaseUrl && !ENV_PUBLIC_BASE_URL) {
    console.log('');
    console.log(' (Links use localhost — set PUBLIC_BASE_URL or the admin "Public server URL" for a clickable host.)');
  }
  console.log('');
  return 0;
}

// Re-usable: print the operator banner with the current public-base URL.
// Called once at startup and again whenever the admin changes publicBaseUrl
// (so deploy logs always reflect the URLs operators should click).
function printBanner(reason) {
  const base = getPublicBaseUrl(null);
  const ttlMin = Math.round(MAGIC_TTL_MS / 60_000);
  const urlSource =
    branding.publicBaseUrl ? 'admin override' :
    ENV_PUBLIC_BASE_URL    ? 'PUBLIC_BASE_URL env var' :
                             'localhost (set PUBLIC_BASE_URL or use the admin URL field)';
  console.log('========================================');
  if (reason) console.log(` [${reason}]`);
  console.log(` Omega Quiz running on port ${PORT}`);
  console.log(` Public URL:  ${base}    (source: ${urlSource})`);
  console.log(` Player URL:  ${base}/`);
  console.log(` Join code:   ${game.joinCode}`);
  console.log(` Questions:   ${questions.length} main + ${bonusQuestions.length} bonus${questions.length === 0 ? '   (empty — import a CSV / JSON file or load a sample pack from the admin Questions tab)' : ''}`);
  if (SAMPLE_PACKS_URL.startsWith(BUNDLED_SAMPLE_PREFIX) && !bundledSamplesAvailable()) {
    console.log(` Samples:     NOT FOUND — ${BUNDLED_SAMPLES_DIR} is missing, so "Browse sample packs" will fail. Ship samples/ with the app (the Dockerfile must COPY it) or set SAMPLE_PACKS_URL.`);
  }
  console.log('');
  console.log(` ──  Sign in  ─────────────────────────`);
  console.log(` Open one of these magic links and press Sign in (single-use, ${ttlMin} min):`);
  console.log(`    Host  →  ${base}/auth/magic?t=${HOST_MAGIC}`);
  console.log(`    Admin →  ${base}/auth/magic?t=${ADMIN_MAGIC}`);
  console.log('');
  console.log(` Recovery sign-in (only needed if all magic links have expired):`);
  console.log(`    ${base}/auth/login?role=host    — enter HOST_TOKEN`);
  console.log(`    ${base}/auth/login?role=admin   — enter ADMIN_TOKEN`);
  console.log('');
  console.log(' Locked out? Run on the server — no restart needed (docs/DEPLOYMENT.md → Keys):');
  console.log('    node server.js links           — fresh magic links');
  console.log('    node server.js remint <role>   — rotate a recovery token');
  if (TOKENS_AUTO_GENERATED && !reason) {
    console.log('');
    console.log(' (Dev mode — recovery tokens were auto-generated this boot. Save them somewhere safe:)');
    console.log(' HOST_TOKEN  = ' + HOST_TOKEN);
    console.log(' ADMIN_TOKEN = ' + ADMIN_TOKEN);
  } else if (TOKENS_PROVISIONED_THIS_BOOT && !reason) {
    // First boot with AUTO_PROVISION_SECRETS: print ONLY the values we
    // generated (env-provided ones stay unlogged), then never print again —
    // later boots load them from the secrets file and take the branch below.
    console.log('');
    console.log(` (Auto-provisioned this boot and saved to ${SECRETS_PATH} — record them somewhere safe:)`);
    if (SECRET_GENERATED.host)  console.log(' HOST_TOKEN  = ' + HOST_TOKEN);
    if (SECRET_GENERATED.admin) console.log(' ADMIN_TOKEN = ' + ADMIN_TOKEN);
  } else if (TOKENS_FROM_SECRETS_FILE && !reason) {
    console.log(` (Recovery tokens loaded from ${SECRETS_PATH} — not logged.)`);
  } else if (!reason) {
    console.log(' (Recovery tokens configured via HOST_TOKEN / ADMIN_TOKEN env vars — not logged.)');
  }
  console.log('========================================');
}

// ----------------------------------------------------------------------------
// Graceful shutdown.
//
// PaaS providers (Railway, Fly, Render, Cloudflare Pages/Workers in front of
// our origin) send SIGTERM ~10–30 seconds before they kill the process during
// deploys, restarts, or scale-down events. Without a handler, every connected
// player's WebSocket gets dropped mid-question with no notice and the host
// projector goes blank.
//
// What we do here:
//   1. Mark shuttingDown so duplicate signals are no-ops.
//   2. Tell all connected clients via a "server:shutdown" WS broadcast so
//      they can show a "reconnecting…" banner instead of guessing.
//   3. Stop accepting new HTTP/WS connections.
//   4. Give clients ~1.5s to actually receive the message, then terminate
//      any remaining sockets.
//   5. Force-exit at 5s if the close handshake stalls.
//
// We only register the handlers when running as the entry-point — test
// harnesses that require() server.js shouldn't have the process exit out
// from under them.
// ----------------------------------------------------------------------------
let shuttingDown = false;
// `opts.exit = false` is for tests — keeps the process alive so the harness
// can verify behaviour without the runner dying. Real signal paths leave
// opts at default and exit normally.
// opts.exit   — false in tests; default true.
// opts.final  — true tells clients "session ended" (stop auto-reconnect).
//               false (default) means "rolling restart" (clients keep retrying).
// opts.reason — short string surfaced on the client banner.
function gracefulShutdown(signal, opts = {}) {
  if (shuttingDown) return null;
  shuttingDown = true;
  const shouldExit = opts.exit !== false;
  const final = opts.final === true;
  const reason = (typeof opts.reason === 'string' && opts.reason.trim())
    || (final ? 'Session ended — thanks for playing!'
              : 'Server is restarting — please reconnect in a moment.');
  logJson('info', 'graceful shutdown', { signal, final, reason });
  try { logEvent('shutdown', `received ${signal} (final=${final})`); } catch {}
  try { flushAuthSessions(); } catch {}
  // Best-effort notify — broadcast() iterates wss.clients and is safe to call
  // even if some sockets are mid-handshake.
  try {
    broadcast({ type: 'server:shutdown', message: reason, final, reason });
  } catch (e) { /* nothing we can do */ }

  // Stop accepting new connections (only when actually exiting — tests want
  // to leave the listener up for subsequent assertions).
  if (shouldExit) {
    try { server.close(() => { logJson('info', 'http server closed'); }); } catch {}
  }

  // Drain WebSocket clients. 1.5s lets the broadcast frame actually flush in
  // production; a short delay is enough in tests.
  setTimeout(() => {
    if (shouldExit) {
      wss.clients.forEach(c => { try { c.terminate(); } catch {} });
      try {
        wss.close(() => {
          logJson('info', 'ws server closed');
          process.exit(0);
        });
      } catch { process.exit(0); }
    }
  }, shouldExit ? 1500 : 50);

  // Last-resort kill switch in case wss.close() hangs (e.g. lingering CLOSE_WAIT).
  if (shouldExit) {
    setTimeout(() => {
      logJson('warn', 'shutdown timeout exceeded, forcing exit', { afterMs: 5000 });
      process.exit(1);
    }, 5000).unref();
  }
  // Reset hook for tests so the same require()'d module can be exercised twice.
  return { reset() { shuttingDown = false; } };
}

if (require.main === module) {
  process.on('SIGTERM', () => gracefulShutdown('SIGTERM'));
  process.on('SIGINT',  () => gracefulShutdown('SIGINT'));
  // Last-resort safety net: an exception or rejected promise that escaped
  // every try/catch in the request paths would otherwise crash the process
  // with no graceful drain. Log the context, then run the same shutdown
  // sequence so connected clients see the "reconnecting" banner instead of a
  // silent drop.
  process.on('uncaughtException', err => {
    try {
      logJson('error', 'uncaughtException', {
        error: err && err.message ? err.message : String(err),
        stack: err && err.stack ? err.stack : null
      });
      logEvent('crash', 'uncaughtException: ' + (err && err.message ? err.message : String(err)));
    } catch {}
    gracefulShutdown('uncaughtException');
  });
  process.on('unhandledRejection', reason => {
    try {
      logJson('error', 'unhandledRejection', {
        error: reason && reason.message ? reason.message : String(reason),
        stack: reason && reason.stack ? reason.stack : null
      });
      logEvent('crash', 'unhandledRejection: ' + (reason && reason.message ? reason.message : String(reason)));
    } catch {}
    gracefulShutdown('unhandledRejection');
  });
}

if (require.main === module) {
  const cli = parseStartupArgs(process.argv);
  if (cli.help) {
    console.log('Usage: node server.js [options]');
    console.log('');
    console.log('Options:');
    console.log('  -u, --seed-url <URL>   Bootstrap the question bank from a JSON or CSV at this URL.');
    console.log('                         Only runs when the on-disk bank is empty. https:// only.');
    console.log('  -h, --help             Show this help text.');
    console.log('');
    console.log('Subcommands (run on the server — they share DATA_DIR with the live process):');
    console.log('  remint <admin|host|all>  Rotate a recovery token in place. No restart: the');
    console.log('                           running server adopts it on the next recovery sign-in.');
    console.log('  links [admin|host|all]   Mint fresh magic sign-in links (1 h, single-use;');
    console.log('                           --hours N and --reusable change that).');
    console.log('');
    console.log('Environment variables:');
    console.log('  QUESTIONS_SEED_URL     Same as --seed-url. CLI flag takes precedence.');
    console.log('  PORT, DATA_DIR, HOST_TOKEN, ADMIN_TOKEN, PUBLIC_BASE_URL, SAMPLE_PACKS_URL');
    process.exit(0);
  }
  if (cli.command === 'remint') process.exit(runRemintCommand(cli.commandArgs));
  if (cli.command === 'links')  process.exit(runLinksCommand(cli.commandArgs));
  server.listen(PORT, async () => {
    // Seed-on-first-run. We do this after listen() so the server is already
    // accepting traffic — slow fetches don't block the boot, and a failure
    // here doesn't crash the process (admin can always import via UI).
    if (cli.seedUrl && questions.length === 0 && bonusQuestions.length === 0) {
      console.log(`Seeding question bank from ${cli.seedUrl} …`);
      try {
        const r = await seedQuestionsFromUrl(cli.seedUrl);
        console.log(`✓ Seeded ${r.mainCount} main + ${r.bonusCount} bonus questions (${r.format}) from CLI seed URL.`);
        logEvent('seed', `loaded ${r.mainCount}+${r.bonusCount} questions from CLI seed URL`, { source: cli.seedUrl, format: r.format });
        // Re-broadcast so any already-connected admins see the new bank.
        pushAll();
      } catch (e) {
        console.warn('Seed-URL fetch failed:', e.message);
        console.warn('Continuing with empty question bank — load via admin UI.');
        logEvent('warn', 'CLI seed URL failed: ' + e.message, { source: cli.seedUrl });
      }
    } else if (cli.seedUrl) {
      console.log(`Note: --seed-url ignored — disk bank already has ${questions.length}+${bonusQuestions.length} questions.`);
    }
    printBanner();
  });
}

// Export internals for the test harness.
module.exports = {
  app, server, wss,
  sanitizeQuestionHtml, sanitizeQuestionList, sanitizeQuestionImage,
  sanitizeAndValidateQuestionList, normalizeQuestionBank,
  csvField, tokensEqual,
  parseCsv, stringifyCsv, questionsToCsv, questionsFromCsv,
  CSV_HEADERS, CSV_REQUIRED_HEADERS, sanitizePresenterNotes, PRESENTER_NOTES_MAX_CHARS,
  sanitizeQuestionSeconds, questionSecondsFor, QUESTION_SECONDS_MIN, QUESTION_SECONDS_MAX,
  loadQuestionsFromDisk, saveQuestionsToDisk,
  QUESTIONS_PATH,
  get questions() { return questions; },
  PACKS_DIR, PACK_ID_RE, PACK_AUTO_KEEP, listPacks, readPack,
  SESSIONS_DIR, SESSION_ID_RE, listSessions, readSession, resultsCsvFor, resultsXlsxFor,
  get bonusQuestions() { return bonusQuestions; },
  createSession, deleteSession, getSession, packCookie, unpackCookie,
  parseSessionTtlHours, SESSION_TTL_HOURS_DEFAULT, SESSION_RENEW_STEP_MS, AUTH_SESSIONS_PATH, flushAuthSessions, loadAuthSessions,
  loadBranding, saveBranding, validateBranding,
  parsePublicBaseUrl, getPublicBaseUrl, printBanner,
  fetchJsonSafe, fetchTextSafe, fetchSampleJson, loadBundledSampleJson, bundledSamplesAvailable,
  parseStartupArgs, parseSeedBody, seedQuestionsFromUrl,
  loadDotenv, brandingFromEnv,
  gracefulShutdown,
  validateTheme, DEFAULT_THEME,
  DEFAULT_CONSENT_TEXT,
  mintMagicToken, consumeMagicToken, peekMagicToken, revokeMagicTokens, clampMagicTtl, MAGIC_TTL_MIN_MS, MAGIC_TTL_MAX_MS,
  rotateRecoveryToken, reloadSecretsFromDisk, recoveryTokenSource, keysStatus,
  importPendingSignInLinks, SIGNIN_LINKS_PATH, SECRETS_PATH,
  recordJoinFailure, isJoinBlocked, clearJoinFailures,
  recordLoginFailure, isBlocked, clearLoginFailures,
  LOGIN_FAILURE_MAX, LOGIN_BLOCK_MS, LOGIN_WINDOW_MS,
  getClientIp, forwardedIpFromRight, isCloudflareEdgeIp, isPrivateOrLoopbackIp, ipMatchesCidr, normalizeIp,
  parseCookies, isSafeNext,
  TRUST_PROXY_MODE, TRUST_PROXY_HOPS, TRUST_PROXY_POLICY, RUNNING_ON_FLY,
  pruneExpiredState, inMemoryStateSizes, SESSION_TTL_MS,
  parseReconnectWindowSeconds, reconnectRemainingMs, isWithinReconnectWindow,
  PLAYER_RECONNECT_WINDOW_MS,
  JOIN_FAILURE_MAX, JOIN_BLOCK_MS, JOIN_WINDOW_MS, parseJoinFailureMax,
  heartbeatSweep, WS_HEARTBEAT_MS, GAME_STATE_PATH, loadPersistedJoinCode,
  takeMessageToken, WS_MSG_BURST, WS_MSG_PER_SEC, WS_FLOOD_CLOSE_AFTER,
  sendSnapshot, WS_MAX_BUFFERED_BYTES,
  askItHint,
  parseJoinsPerAddressMax, JOINS_PER_ADDRESS_MAX, recordNewJoin, newJoinsExhausted, clearNewJoins,
  get game() { return game; },
  CONFIG_PATH, DATA_DIR, MAGIC_TTL_MS,
  get ENV_PUBLIC_BASE_URL() { return ENV_PUBLIC_BASE_URL; },
  get branding()    { return branding; },
  get HOST_MAGIC()  { return HOST_MAGIC; },
  get ADMIN_MAGIC() { return ADMIN_MAGIC; },
  get HOST_TOKEN()  { return HOST_TOKEN; },
  get ADMIN_TOKEN() { return ADMIN_TOKEN; }
};
