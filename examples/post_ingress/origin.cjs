'use strict';

// Narrow, disposable ingress for HTTP/1.1 over end-to-end TLS only.
const fs = require('node:fs');
const https = require('node:https');
const {spawn} = require('node:child_process');
const readline = require('node:readline');
const authority = 'shop.example';
const cap = 65_536;
const names = new Set(['host', 'content-length', 'content-type', 'content-digest',
  'signature-key', 'signature-input', 'signature']);
const forbidden = new Set(['transfer-encoding', 'trailer', 'content-encoding',
  'expect', 'x-http-method-override', 'x-method-override']);
const worker = spawn('ruby', ['examples/post_ingress/bridge.rb'], {stdio: ['pipe', 'pipe', 'inherit']});
const out = readline.createInterface({input: worker.stdout});
let pending = null;
out.on('line', (line) => {
  if (!pending) process.exit(1);
  const complete = pending;
  pending = null;
  complete(JSON.parse(line));
});
worker.on('exit', () => process.exit(1));

const server = https.createServer({
  key: fs.readFileSync('/tmp/fixture.key'),
  cert: fs.readFileSync('/tmp/fixture.crt'),
  requestTimeout: 5000,
  headersTimeout: 4000,
  maxHeaderSize: 24_576,
  insecureHTTPParser: false
}, (req, res) => {
  const deny = (code) => { res.writeHead(code, {Connection: 'close'}); res.end(); };
  if (req.method !== 'POST') return deny(405);
  if (req.httpVersion !== '1.1' || req.socket.servername !== authority ||
      !/^\/orders(?:\/%E8%8C%B6)?(?:\?[^#]*)?$/.test(req.url)) return deny(400);

  const fields = Object.create(null);
  const seen = new Set();
  // The normalized headers object can already have discarded/coalesced values.
  for (let i = 0; i < req.rawHeaders.length; i += 2) {
    const name = req.rawHeaders[i].toLowerCase();
    if (forbidden.has(name)) return deny(400);
    if (!names.has(name)) continue;
    if (seen.has(name)) return deny(400);
    seen.add(name);
    fields[name] = req.rawHeaders[i + 1];
  }
  if (fields.host !== authority || !/^[0-9]{1,10}$/.test(fields['content-length'] || '')) return deny(400);
  const length = Number(fields['content-length']);
  if (length > cap) return deny(413);
  const blocks = [];
  let bytes = 0;
  req.on('data', (chunk) => {
    bytes += chunk.length;
    if (bytes > cap) { req.destroy(); return; }
    blocks.push(chunk);
  });
  req.on('end', () => {
    if (bytes !== length || req.rawTrailers.length !== 0) return deny(400);
    if (pending) return deny(503);
    pending = (decision) => {
      res.writeHead(decision.status, {...decision.headers, Connection: 'close', 'Content-Type': 'application/json'});
      res.end(JSON.stringify(decision.response));
    };
    worker.stdin.write(JSON.stringify({
      method: req.method, authority, target: req.url, headers: fields,
      body: Buffer.concat(blocks, bytes).toString('base64')
    }) + '\n');
  });
});
server.on('checkContinue', (_req, res) => { res.writeHead(400); res.end(); });
server.on('checkExpectation', (_req, res) => { res.writeHead(400); res.end(); });
server.listen(8443, '0.0.0.0');
