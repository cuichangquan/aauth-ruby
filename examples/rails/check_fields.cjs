'use strict';

const assert = require('node:assert/strict');
const { admissionFields } = require('../signed_requests/ingress.cjs');

const host = ['Host', 'shop.example'];
assert.equal(admissionFields(host).host, 'shop.example');
assert.equal(admissionFields([...host, ...host]), null);
for (const name of ['signature', 'signature-input', 'signature-key', 'content-type', 'content-digest']) {
  const pair = [name, 'test', name.toUpperCase(), 'test'];
  assert.equal(admissionFields([...host, ...pair]), null);
}
console.log('PASS ingress: duplicate host and protected fields rejected before Rails');
