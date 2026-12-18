const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');
const https = require('node:https');
const { execFileSync } = require('node:child_process');
const { once } = require('node:events');

// Exercise the real IPC entry point without starting Electron or using a user's profile.
function connect(dir, origin) {
  const mod = {};
  const src = fs.readFileSync(path.join(__dirname, '..', 'navidrome-main.js'), 'utf8');
  new Function('require', 'module', src)(id => id === 'electron' ? { safeStorage: {} } : require(id), mod);
  let invoke;
  mod.exports.register({ handle(name, fn) { invoke = (op, ...args) => fn(null, op, args); } },
    { getPath: () => dir }, origin);
  return { ...mod.exports, invoke };
}

test('Subsonic private trust follows the verified login and covers media', async t => {
  const dir = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'soranix-cert-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const openssl = (...args) => execFileSync('openssl', args, { cwd: dir, stdio: 'ignore' });
  try { openssl('version'); } catch { return t.skip('OpenSSL is required for the disposable HTTPS server'); }
  openssl('req', '-newkey', 'rsa:2048', '-nodes', '-x509', '-days', '1', '-subj', '/CN=Test',
    '-addext', 'subjectAltName=IP:127.0.0.1', '-keyout', 'test.key', '-out', 'test.crt');
  const read = name => fs.readFileSync(path.join(dir, name));
  const cert = read('test.crt');
  const server = https.createServer({ key: read('test.key'), cert }, (req, res) => {
    if (req.method === 'POST') {
      req.resume();
      res.end(JSON.stringify({ 'subsonic-response': { status: 'ok', song: { id: '1', title: 'Song', coverArt: '2' } } }));
    } else if (req.headers.range) {
      res.writeHead(206, { 'Content-Range': 'bytes 0-1/3' });
      res.end('ab');
    } else res.end(req.url.split('?')[0]);
  });
  let nd;
  const proxy = http.createServer((req, res) => nd.serveMedia(req, res, req.url.slice(1)));
  for (const s of [server, proxy]) {
    t.after(() => { s.close(); s.closeAllConnections(); });
    s.listen(0, '127.0.0.1');
    await once(s, 'listening');
  }
  const origin = 'http://127.0.0.1:' + proxy.address().port;
  const base = 'https://127.0.0.1:' + server.address().port;
  nd = connect(dir, origin);
  const login = (bytes, url = base) => nd.invoke('setLogin', url, 'tester', 'example', bytes);
  await assert.rejects(login(), /certificate rejected/);
  await assert.rejects(login([...read('test.key')]), /public certificate/);
  await assert.rejects(login([...cert], origin), /https:/);
  await assert.rejects(login([1, 2, 3]), /Invalid certificate/);
  assert.equal(await nd.invoke('signedIn'), false);
  await login([...cert]);
  nd = connect(dir, origin);
  assert.equal(await nd.invoke('ping'), true);
  const { url, track } = await nd.invoke('stream', '1');
  assert.equal(new URL(url).origin, origin);
  assert.equal(await (await fetch(track.img)).text(), '/rest/getCoverArt');
  assert.equal(await (await fetch((await nd.fileFor('1')).url)).text(), '/rest/download');
  const part = await fetch(url, { headers: { Range: 'bytes=0-1' } });
  assert.equal(part.status, 206);
  assert.equal(part.headers.get('content-range'), 'bytes 0-1/3');
  assert.equal(await part.text(), 'ab');
  assert.equal((await fetch(url + 'x')).status, 404);
  await assert.rejects(login(), /certificate rejected/);
  assert.equal(await nd.invoke('ping'), true);
  await nd.invoke('logout');
  assert.equal((await fetch(url)).status, 404);
  assert.equal(await connect(dir, origin).invoke('signedIn'), false);
});
