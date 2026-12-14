'use strict';

// Test-only loopback HTTPS gateway. Preserve header cardinality and raw target
// and body; never send protected headers through Rails' ordinary header parser.
const fs = require('node:fs');
const https = require('node:https');
const readline = require('node:readline');
const metadata = JSON.parse(fs.readFileSync(process.argv[4], 'utf8'));
const hosts = new Set(['members.example', 'ps.example', 'ap.example']);
const singleton = new Set(['host', 'signature-key', 'signature-input', 'signature',
  'content-type', 'content-length', 'content-digest', 'authorization']);
const denied = new Set(['transfer-encoding', 'trailer', 'content-encoding', 'expect',
  'x-http-method-override', 'x-method-override', 'forwarded', 'x-forwarded-host',
  'x-forwarded-proto']);
let active;

function reply(res, status, headers = {}, body = '{}') {
  res.writeHead(status, {'content-type': 'application/json',
    'cache-control': 'no-store', 'x-content-type-options': 'nosniff',
    connection: 'close', ...headers});
  res.end(body);
}

readline.createInterface({input: process.stdin}).on('line', line => {
  if (!active) throw new Error('unexpected application reply');
  const response = JSON.parse(line);
  const res = active;
  active = undefined;
  reply(res, response.status, response.headers, response.body);
}).on('close', () => process.exit(0));

const server = https.createServer({
  key: fs.readFileSync(process.argv[2]), cert: fs.readFileSync(process.argv[3]),
  minVersion: 'TLSv1.2', requestTimeout: 5000, headersTimeout: 4000, maxHeaderSize: 24576
}, (req, res) => {
  const authority = req.socket.servername;
  if (!hosts.has(authority) || req.httpVersion !== '1.1' ||
      req.rawHeaders.length > 512 || req.url.length > 1024) return reply(res, 400);

  const headers = Object.create(null);
  for (let i = 0; i < req.rawHeaders.length; i += 2) {
    const key = req.rawHeaders[i].toLowerCase();
    if (denied.has(key)) return reply(res, 400);
    if (!singleton.has(key)) continue;
    if (Object.hasOwn(headers, key)) return reply(res, 400);
    headers[key] = req.rawHeaders[i + 1];
  }
  if (headers.host !== authority) return reply(res, 400);

  const rawLength = headers['content-length'] ?? '0';
  if (!/^[0-9]{1,5}$/.test(rawLength)) return reply(res, 400);
  const length = Number(rawLength);
  if (length > 18000) return reply(res, 413);
  if (req.method === 'GET' && length !== 0) return reply(res, 400);

  // Public documents require no Ruby dispatch. A Rails handler or the fixture
  // PS can do its own HTTPS metadata lookup without deadlocking on the pipe.
  const url = `https://${authority}${req.url}`;
  if (Object.hasOwn(metadata, url)) {
    if (req.method !== 'GET' || ['authorization', 'signature-key', 'signature-input', 'signature']
        .some(name => Object.hasOwn(headers, name))) return reply(res, 400);
    return reply(res, 200, {'cache-control': 'public, max-age=300'}, JSON.stringify(metadata[url]));
  }
  const ps = authority === 'ps.example' && ['/person', '/auth'].includes(req.url);
  const psPoll = authority === 'ps.example' && /^\/auth_pending\/[0-9a-f]{48}$/.test(req.url);
  const resource = authority === 'members.example' && (req.url === '/orders' || /^\/pending\/[0-9a-f]{48}$/.test(req.url));
  if (!ps && !psPoll && !resource) return reply(res, 404);
  if (!(req.method === 'POST' && !psPoll || (resource || psPoll) && req.method === 'GET')) return reply(res, 405);
  if (req.method === 'POST' && (!length || headers['content-type'] !== 'application/json'))
    return reply(res, 415);

  const blocks = [];
  let bytes = 0;
  req.on('data', block => {
    bytes += block.length;
    if (bytes > length) req.destroy();
    else blocks.push(block);
  });
  req.on('end', () => {
    if (bytes !== length || req.rawTrailers.length) return reply(res, 400);
    if (active) return reply(res, 503);
    active = res;
    process.stdout.write(JSON.stringify({authority, method: req.method, target: req.url,
      headers, body: Buffer.concat(blocks, bytes).toString('base64')}) + '\n');
  });
});
server.maxHeadersCount = 0;
server.maxRequestsPerSocket = 1;
server.on('checkContinue', (_req, res) => reply(res, 400));
server.on('checkExpectation', (_req, res) => reply(res, 400));
server.listen(0, '127.0.0.1', () => {
  process.stdout.write(JSON.stringify({port: server.address().port}) + '\n');
});
