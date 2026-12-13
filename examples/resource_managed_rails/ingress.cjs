'use strict';

// Local HTTPS/HTTP1.1 only. Inspect raw cardinality before Rails sees a Hash.
const fs = require('node:fs');
const https = require('node:https');
const readline = require('node:readline');
const host = 'shop.example';
const single = new Set(['host', 'content-type', 'content-length', 'authorization',
  'aauth-capabilities', 'signature-key', 'signature-input', 'signature']);
const rejected = new Set(['transfer-encoding', 'trailer', 'expect', 'content-encoding',
  'x-http-method-override', 'x-method-override']);
const maxBody = 512;
let active;

function respond(res, status, headers = {}, body = '{}') {
  res.writeHead(status, {'content-type': 'application/json', 'Cache-Control': 'no-store',
    'Referrer-Policy': 'no-referrer', 'X-Content-Type-Options': 'nosniff',
    'Content-Security-Policy': "default-src 'none'; form-action 'self'; frame-ancestors 'none'",
    Connection: 'close', ...headers});
  res.end(body);
}

readline.createInterface({input: process.stdin}).on('line', line => {
  if (!active) throw new Error('unexpected Rails response');
  const res = active;
  active = undefined;
  const reply = JSON.parse(line);
  respond(res, reply.status, reply.headers, reply.body);
}).on('close', () => process.exit(0));

const server = https.createServer({
  key: fs.readFileSync(process.argv[2]), cert: fs.readFileSync(process.argv[3]),
  minVersion: 'TLSv1.2', requestTimeout: 5000, headersTimeout: 4000, maxHeaderSize: 24576
}, (req, res) => {
  if (req.httpVersion !== '1.1' || req.socket.servername !== host ||
      req.rawHeaders.length > 512 || req.url.length > 1024) return respond(res, 400);
  const agent = /^\/(?:access(?:\/direct)?|pending\/[a-f0-9]{48}|orders\/(?:tea|other))$/.test(req.url);
  const browser = /^\/interaction\/[a-f0-9]{48}(?:\?code=[A-Za-z0-9-]{1,64})?$/.test(req.url);
  if (!agent && !browser) return respond(res, 404);
  if (req.method !== 'GET' && !(browser && req.method === 'POST')) return respond(res, 405);
  const headers = Object.create(null);
  for (let i = 0; i < req.rawHeaders.length; i += 2) {
    const key = req.rawHeaders[i].toLowerCase();
    if (rejected.has(key)) return respond(res, 400);
    if (!single.has(key)) continue;
    if (Object.hasOwn(headers, key)) return respond(res, 400);
    headers[key] = req.rawHeaders[i + 1];
  }
  if (headers.host !== host) return respond(res, 400);
  if (browser && ['signature-key', 'signature-input', 'signature', 'aauth-capabilities']
      .some(k => Object.hasOwn(headers, k))) return respond(res, 400);
  const rawLength = headers['content-length'] ?? '0';
  if (!/^[0-9]{1,4}$/.test(rawLength)) return respond(res, 400);
  const length = Number(rawLength);
  if (length > maxBody) return respond(res, 413);
  if (req.method === 'GET' ? length !== 0 :
      length === 0 || headers['content-type'] !== 'application/x-www-form-urlencoded')
    return respond(res, 400);
  const blocks = [];
  let bytes = 0;
  req.on('data', chunk => {
    bytes += chunk.length;
    if (bytes > length) req.destroy();
    else blocks.push(chunk);
  });
  req.on('end', () => {
    if (bytes !== length || req.rawTrailers.length) return respond(res, 400);
    if (active) return respond(res, 503);
    const body = Buffer.concat(blocks, bytes);
    if (body.some(byte => byte < 0x20 || byte > 0x7E)) return respond(res, 400);
    active = res;
    process.stdout.write(JSON.stringify({method: req.method, target: req.url, headers,
      body: Buffer.concat(blocks).toString('ascii')}) + '\n');
  });
});
server.maxHeadersCount = 0;
server.maxRequestPerSocket = 1;
server.on('checkContinue', (_req, res) => respond(res, 400));
server.on('checkExpectation', (_req, res) => respond(res, 400));
server.listen(0, '127.0.0.1', () => {
  process.stdout.write(JSON.stringify({port: server.address().port}) + '\n');
});
