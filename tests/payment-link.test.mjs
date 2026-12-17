import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const L = require('../payment-link.js');
const Pay = require('../pay-address.js');

const BASE = 'https://wwh001217.github.io/shieldlens-anomapay/';

test('payment link round-trips address, amount and unicode memo', async () => {
  const addr = await Pay.generatePayAddress();
  const link = L.buildPaymentLink({
    baseUrl: BASE, payAddress: addr, amount: '2,500 USDT', memo: '12月工资 & bonus #1'
  });
  // Fragment, not query: request details never reach server logs.
  assert.ok(link.startsWith(BASE + '#pay='));
  assert.ok(!link.includes('?pay='));
  const parsed = L.parsePaymentLink(link);
  assert.equal(parsed.payAddress, addr);
  assert.equal(parsed.amount, '2500 USDT');
  assert.equal(parsed.memo, '12月工资 & bonus #1');
  assert.equal(parsed.addressStrict, true);
});

test('amount-only and address-only links parse', async () => {
  const addr = await Pay.generatePayAddress();
  const bare = L.parsePaymentLink(L.buildPaymentLink({ baseUrl: BASE, payAddress: addr }));
  assert.equal(bare.amount, '');
  assert.equal(bare.memo, '');
  assert.equal(L.normalizeAmount('0.10 USDT'), '0.10 USDT'); // text preserved
  assert.equal(L.normalizeAmount('0 USDT'), null);
  assert.equal(L.normalizeAmount('-5'), null);
  assert.equal(L.normalizeAmount('1e3 USDT'), null);
});

test('building a link to an invalid or off-curve address is refused', async () => {
  assert.throws(() => L.buildPaymentLink({ baseUrl: BASE, payAddress: 'garbage' }),
    /not strictly valid/);
  // Crafted: format-valid (CRC ok) but keys are not curve points.
  const seg = n => new Uint8Array(n).fill(7);
  const crafted = Pay.encodePayAddress({
    authorityPublicKey: seg(33), discoveryPublicKey: seg(33),
    encryptionPublicKey: seg(33), nullifierKeyCommitment: seg(32)
  });
  assert.equal(Pay.isValidPayAddress(crafted), true);        // SDK accepts
  assert.equal(Pay.isStrictlyValidPayAddress(crafted), false); // we do not
  assert.throws(() => L.buildPaymentLink({ baseUrl: BASE, payAddress: crafted }),
    /not strictly valid/);
  // …but parsing such a link still works so the UI can warn, not pay.
  const parsed = L.parsePaymentLink(BASE + '#pay=' + crafted + '&amount=5%20USDT');
  assert.equal(parsed.addressStrict, false);
  assert.equal(parsed.amount, '5 USDT');
});

test('hostile links are rejected, never throw', async () => {
  const addr = await Pay.generatePayAddress();
  for (const bad of [null, 42, '', BASE, BASE + '#', BASE + '#amount=5',
    BASE + '#pay=' + addr + '&pay=' + addr,               // duplicate key smuggling
    BASE + '#pay=' + addr + '&amount=-1',
    BASE + '#pay=' + addr + '&amount=0',
    BASE + '#pay=' + addr + '&memo=' + 'x'.repeat(201),
    BASE + '#pay=' + 'A'.repeat(301),
    'x'.repeat(2001)]) {
    assert.equal(L.parsePaymentLink(bad), null, String(bad).slice(0, 60));
  }
  assert.throws(() => L.buildPaymentLink(
    { baseUrl: 'javascript:alert(1)', payAddress: addr }), /http/);
  assert.throws(() => L.buildPaymentLink(
    { baseUrl: BASE, payAddress: addr, amount: 'lots' }), /amount/);
});

test('bad grouping / unknown params / lone surrogate memo rejected', async () => {
  const addr = await Pay.generatePayAddress();
  assert.equal(L.normalizeAmount('2,50 USDT'), null);
  assert.equal(L.normalizeAmount('1,2,3 USDT'), null);
  const link = L.buildPaymentLink({ baseUrl: BASE, payAddress: addr, amount: '5 USDT' });
  assert.equal(L.parsePaymentLink(link + '&redirect=evil'), null);
  assert.throws(() => L.buildPaymentLink(
    { baseUrl: BASE, payAddress: addr, memo: 'bad \uD800 memo' }), /cannot be encoded/);
});
