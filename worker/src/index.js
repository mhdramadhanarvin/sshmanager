const ID_RE = /^[0-9a-f]{32}$/;
const B64_RE = /^[A-Za-z0-9+\/]+={0,2}$/;
const MAX_BODY = 16 * 1024;
const HEADERS = {
  'Cache-Control': 'no-store',
  'Referrer-Policy': 'no-referrer',
  'X-Content-Type-Options': 'nosniff',
};

const send = (status, body, headers = {}) =>
  new Response(body, { status, headers: { ...HEADERS, ...headers } });
const json = (status, obj) => send(status, JSON.stringify(obj), { 'Content-Type': 'application/json' });

const digest = async (s) => new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s)));

async function authorized(request, env) {
  if (!env.OWNER_TOKEN) return false;
  const m = /^Bearer (.+)$/.exec(request.headers.get('Authorization') || '');
  if (!m) return false;
  const [a, b] = await Promise.all([digest(m[1]), digest(env.OWNER_TOKEN)]);
  return crypto.subtle.timingSafeEqual(a, b);
}

// Returns null when the body exceeds MAX_BODY. Counts real bytes, not just Content-Length.
async function readBody(request) {
  if (Number(request.headers.get('Content-Length')) > MAX_BODY) return null;
  if (!request.body) return '';
  const reader = request.body.getReader();
  const chunks = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > MAX_BODY) {
      await reader.cancel();
      return null;
    }
    chunks.push(value);
  }
  return new Blob(chunks).text();
}

// Forwards to the share's Durable Object, which owns all storage and expiry.
async function forward(env, id, msg) {
  const stub = env.SHARES.get(env.SHARES.idFromName(id));
  const r = await stub.fetch('https://share/', { method: 'POST', body: JSON.stringify(msg) });
  const text = await r.text();
  return send(r.status, text || null, text ? { 'Content-Type': 'application/json' } : {});
}

async function putShare(request, env, id) {
  if (!(await authorized(request, env))) return json(401, { error: 'unauthorized' });
  const text = await readBody(request);
  if (text === null) return json(413, { error: 'too large' });
  let body;
  try {
    body = JSON.parse(text);
  } catch {
    return json(400, { error: 'bad json' });
  }
  const { blob, ttlSeconds } = body ?? {};
  if (typeof blob !== 'string' || !blob || !B64_RE.test(blob) || blob.length % 4 !== 0)
    return json(400, { error: 'bad blob' });
  if (!Number.isInteger(ttlSeconds) || ttlSeconds < 60 || ttlSeconds > 3600)
    return json(400, { error: 'bad ttlSeconds' });
  return forward(env, id, { op: 'create', blob, ttlSeconds });
}

async function deleteShare(request, env, id) {
  if (!(await authorized(request, env))) return json(401, { error: 'unauthorized' });
  return forward(env, id, { op: 'delete' });
}

function page() {
  const nonce = btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(16))));
  const csp = `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'`;
  return send(200, HTML.split('__NONCE__').join(nonce), {
    'Content-Type': 'text/html; charset=utf-8',
    'X-Robots-Tag': 'noindex',
    'Content-Security-Policy': csp,
  });
}

export default {
  async fetch(request, env) {
    const { pathname } = new URL(request.url);
    const isGet = request.method === 'GET';
    let m = /^\/s\/([^/]+)$/.exec(pathname);
    if (m) {
      if (!isGet || !ID_RE.test(m[1])) return json(404, { error: 'not found' });
      return page();
    }
    m = /^\/api\/shares\/([^/]+)(\/redeem)?$/.exec(pathname);
    if (m) {
      const [, id, redeem] = m;
      if (!ID_RE.test(id)) return json(400, { error: 'bad id' });
      if (redeem) return request.method === 'POST' ? forward(env, id, { op: 'redeem' }) : json(405, { error: 'method' });
      if (request.method === 'PUT') return putShare(request, env, id);
      if (request.method === 'DELETE') return deleteShare(request, env, id);
      return json(405, { error: 'method' });
    }
    return json(404, { error: 'not found' });
  },
};

export class Share {
  constructor(state) {
    this.state = state;
  }

  async fetch(request) {
    const msg = await request.json();
    const s = this.state.storage;
    const rec = await s.get('rec');
    const live = !!rec && rec.exp > Date.now();

    if (msg.op === 'create') {
      if (live) return new Response('{"error":"exists"}', { status: 409 });
      const exp = Date.now() + msg.ttlSeconds * 1000;
      await s.put('rec', { blob: msg.blob, exp });
      await s.setAlarm(exp);
      return new Response(null, { status: 201 });
    }
    if (msg.op === 'redeem') {
      if (!rec) return new Response(null, { status: 404 });
      await s.deleteAll();
      if (!live) return new Response(null, { status: 404 });
      return new Response(JSON.stringify({ blob: rec.blob }));
    }
    await s.deleteAll();
    return new Response(null, { status: 204 });
  }

  async alarm() {
    await this.state.storage.deleteAll();
  }
}

const HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>Temporary SSH access</title>
<style nonce="__NONCE__">
:root { color-scheme: light dark; --bg: #f6f6f7; --fg: #1d1d1f; --card: #fff; --muted: #5f6368; --accent: #2563eb; --on-accent: #fff; --warn: #b45309; --border: #d0d4da; }
@media (prefers-color-scheme: dark) {
  :root:not([data-theme="light"]) { --bg: #121316; --fg: #e8eaed; --card: #1c1e22; --muted: #9aa0a6; --accent: #6ea8fe; --on-accent: #0b0d10; --warn: #fbbf24; --border: #33363d; }
}
:root[data-theme="dark"] { --bg: #121316; --fg: #e8eaed; --card: #1c1e22; --muted: #9aa0a6; --accent: #6ea8fe; --on-accent: #0b0d10; --warn: #fbbf24; --border: #33363d; }
body { margin: 0; background: var(--bg); color: var(--fg); font: 16px/1.5 system-ui, sans-serif; }
main { max-width: 640px; margin: 0 auto; padding: 16px; }
h1 { font-size: 1.4rem; }
.card { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 16px; margin-top: 12px; }
button { font: inherit; padding: 10px 14px; margin: 4px 4px 4px 0; border-radius: 8px; border: 1px solid var(--accent); background: var(--accent); color: var(--on-accent); cursor: pointer; }
button.secondary { background: transparent; color: var(--accent); }
button:disabled { opacity: .5; cursor: default; }
dl { display: grid; grid-template-columns: auto 1fr; gap: 4px 12px; margin: 0 0 12px; }
dt { color: var(--muted); }
dd { margin: 0; word-break: break-all; }
pre { white-space: pre-wrap; word-break: break-all; background: var(--bg); border: 1px solid var(--border); border-radius: 8px; padding: 10px; font: 14px ui-monospace, monospace; }
.warn { color: var(--warn); }
</style>
</head>
<body>
<main>
<h1>Temporary SSH access</h1>
<section class="card">
<p>You were given temporary SSH access to a server. This link works once.</p>
<button id="get" type="button">Get access</button>
</section>
<p id="status" aria-live="polite" role="status"></p>
<section class="card" id="result" hidden>
<dl>
<dt>Host</dt><dd id="host"></dd>
<dt>User</dt><dd id="user"></dd>
<dt>Port</dt><dd id="port"></dd>
<dt>Expires</dt><dd id="exp"></dd>
</dl>
<p class="warn"><strong>The link is now used up.</strong> Save both files before you close this page.</p>
<p>
<button id="dl-key" type="button">Download private key</button>
<button id="dl-cert" type="button" class="secondary">Download certificate</button>
</p>
<p>Then run in a terminal:</p>
<pre id="cmd"></pre>
</section>
</main>
<script nonce="__NONCE__">
(function () {
  var ID_RE = /^[0-9a-f]{32}$/;
  var KEY_RE = /^[A-Za-z0-9_-]{43}$/;
  var HOST_RE = /^[A-Za-z0-9][A-Za-z0-9.:_-]*$/;
  var USER_RE = /^[A-Za-z_][A-Za-z0-9._-]*$/;
  var enc = new TextEncoder();
  var id = location.pathname.split('/')[2] || '';
  var btn = document.getElementById('get');
  var statusEl = document.getElementById('status');
  var result = document.getElementById('result');

  function say(msg) { statusEl.textContent = msg; }

  function b64urlToBytes(s) {
    var b = s.replace(/-/g, '+').replace(/_/g, '/');
    b += '===='.slice(0, (4 - b.length % 4) % 4);
    return Uint8Array.from(atob(b), function (c) { return c.charCodeAt(0); });
  }

  function decrypt(keyStr, blob) {
    var raw = b64urlToBytes(keyStr);
    if (raw.length !== 32) throw new Error('Link key is invalid.');
    var data = Uint8Array.from(atob(blob), function (c) { return c.charCodeAt(0); });
    return crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt'])
      .then(function (k) {
        return crypto.subtle.decrypt({ name: 'AES-GCM', iv: data.slice(0, 12), additionalData: enc.encode(id), tagLength: 128 }, k, data.slice(12));
      })
      .then(function (buf) { return JSON.parse(new TextDecoder().decode(buf)); });
  }

  function valid(s) {
    return !!s && typeof s.host === 'string' && HOST_RE.test(s.host) &&
      typeof s.username === 'string' && USER_RE.test(s.username) &&
      Number.isInteger(s.port) && s.port >= 1 && s.port <= 65535 &&
      typeof s.private_key === 'string' && typeof s.certificate === 'string' &&
      typeof s.expires_at === 'string';
  }

  function download(name, text) {
    var url = URL.createObjectURL(new Blob([text], { type: 'application/octet-stream' }));
    var a = document.createElement('a');
    a.href = url;
    a.download = name;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(function () { URL.revokeObjectURL(url); }, 60000);
  }

  function show(s) {
    var keyName = 'sshmanager-' + id.slice(0, 8);
    var certName = keyName + '-cert.pub';
    document.getElementById('host').textContent = s.host;
    document.getElementById('user').textContent = s.username;
    document.getElementById('port').textContent = String(s.port);
    document.getElementById('exp').textContent = s.expires_at;
    document.getElementById('cmd').textContent =
      'chmod 600 ' + keyName + '\\n' +
      'ssh -i ' + keyName + ' -o CertificateFile=' + certName + ' -o IdentitiesOnly=yes -p ' + s.port + ' ' + s.username + '@' + s.host;
    document.getElementById('dl-key').onclick = function () { download(keyName, s.private_key); };
    document.getElementById('dl-cert').onclick = function () { download(certName, s.certificate); };
    result.hidden = false;
    say('Access ready. Save both files now.');
  }

  btn.onclick = function () {
    var key = location.hash.slice(1);
    if (!ID_RE.test(id) || !KEY_RE.test(key)) {
      say('This link is incomplete or damaged. Ask the sender for a new link.');
      return;
    }
    btn.disabled = true;
    say('Getting access...');
    fetch('/api/shares/' + id + '/redeem', { method: 'POST', cache: 'no-store', credentials: 'omit', referrerPolicy: 'no-referrer' })
      .then(function (r) {
        if (r.status === 404) throw new Error('This link is invalid, expired, already used, or revoked.');
        if (!r.ok) throw new Error('Request failed (' + r.status + '). Try again later.');
        return r.json();
      })
      .then(function (j) {
        history.replaceState(null, '', location.pathname);
        say('Decrypting...');
        return decrypt(key, j.blob);
      })
      .then(function (s) {
        if (!valid(s)) throw new Error('Share data failed validation. Do not use it.');
        show(s);
      })
      .catch(function (e) {
        say(e.message || 'Something went wrong.');
        btn.disabled = false;
      });
  };
})();
</script>
</body>
</html>
`;
