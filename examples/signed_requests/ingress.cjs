'use strict';

// Demo-only end-to-end HTTP/1.1 ingress and byte-transparent TCP relay.
// Neither listener leaves loopback. A real deployment needs separate review.
const fs = require('node:fs');
const https = require('node:https');
const net = require('node:net');
const readline = require('node:readline');

const host = 'shop.example';
const mode = process.argv[4];
const a2a = mode === 'rails-a2a';
const maxBytes = 65536;
const singleton = new Set(['host', 'content-length', 'content-type', 'content-digest',
  'signature-key', 'signature-input', 'signature']);
if (a2a) singleton.add('a2a-version');
const forbidden = new Set(['transfer-encoding', 'trailer', 'content-encoding',
  'expect', 'x-http-method-override', 'x-method-override']);
function admissionFields(raw) {
  // Do not let Node silently truncate headers before this raw duplicate scan.
  if (raw.length > 512) return null;
  const fields = Object.create(null);
  for (let i = 0; i < raw.length; i += 2) {
    const key = raw[i].toLowerCase();
    if (forbidden.has(key)) return null;
    if (!singleton.has(key)) continue;
    if (Object.hasOwn(fields, key)) return null;
    fields[key] = raw[i + 1];
  }
  return fields;
}

module.exports = { admissionFields };
if (require.main !== module) return;

let pending;
function answer(res, status, fields = {}, object = {}) {
  res.writeHead(status, {...fields, 'Content-Type': 'application/json', Connection: 'close'});
  res.end(JSON.stringify(object));
}
readline.createInterface({input: process.stdin}).on('line', (line) => {
  if (!pending) throw new Error('unexpected worker response');
  const res = pending;
  pending = undefined;
  const reply = JSON.parse(line);
  answer(res, reply.status, reply.headers, reply.body);
}).on('close', () => process.exit(0));

const origin = https.createServer({
  key: fs.readFileSync(process.argv[2]),
  cert: fs.readFileSync(process.argv[3]),
  minVersion: 'TLSv1.2',
  requestTimeout: 5000,
  headersTimeout: 4000,
  maxHeaderSize: 24576
}, (req, res) => {
  if (req.httpVersion !== '1.1' || req.socket.servername !== host) return answer(res, 400);
  if (a2a ? req.url !== '/a2a' : !/^\/prices\/tea(?:\?[^#]*)?$/.test(req.url)) return answer(res, 400);
  if (req.url.length > 8192) return answer(res, 414);
  if ((a2a || mode === 'rails-post') && req.method !== 'POST') return answer(res, 405);
  if (mode === 'rails-get' && req.method !== 'GET') return answer(res, 405);
  if (!['GET', 'POST'].includes(req.method)) return answer(res, 405);

  const fields = admissionFields(req.rawHeaders);
  if (!fields) return answer(res, 400);
  if (fields.host !== host) return answer(res, 400);
  const declared = fields['content-length'];
  if (declared !== undefined && !/^\d{1,10}$/.test(declared)) return answer(res, 400);
  const length = Number(declared ?? 0);
  if (length > maxBytes) return answer(res, 413);
  if (req.method === 'GET' ? length !== 0 : length === 0) return answer(res, 400);
  const blocks = [];
  let bytes = 0;
  req.on('data', (block) => {
    bytes += block.length;
    if (bytes > maxBytes || bytes > length) req.destroy();
    else blocks.push(block);
  });
  req.on('end', () => {
    if (bytes !== length || req.rawTrailers.length !== 0) return answer(res, 400);
    if (pending) return answer(res, 503);
    pending = res;
    process.stdout.write(JSON.stringify({method: req.method, target: req.url, headers: fields,
      body: Buffer.concat(blocks, bytes).toString('base64')}) + '\n');
  });
});
origin.maxHeadersCount = 0;
origin.on('checkContinue', (_req, res) => answer(res, 400));
origin.on('checkExpectation', (_req, res) => answer(res, 400));
origin.listen(0, '127.0.0.1', () => {
  const relay = net.createServer((client) => {
    const server = net.connect(origin.address().port, '127.0.0.1');
    client.on('error', () => server.destroy());
    server.on('error', () => client.destroy());
    client.setTimeout(6000, () => client.destroy());
    server.setTimeout(6000, () => server.destroy());
    client.pipe(server).pipe(client);
  });
  relay.listen(0, '127.0.0.1', () => {
    process.stdout.write(JSON.stringify({port: relay.address().port}) + '\n');
  });
});
