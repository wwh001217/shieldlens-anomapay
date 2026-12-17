// Edge-path tests for branches the main suites cannot reach in-process:
//  - payment-link validator resolution (Node require fallback, and the
//    browser-without-validator refusal via a vm sandbox)
//  - generatePayAddress failure paths (key derivation / digest rejection)
//  - generateIssuerKey ECDSA fallback when Ed25519 is unavailable
//
// Deliberately NOT covered: pay-address.js pointAddAffine H===0 branch.
// It is unreachable through secp256k1PublicKey for any valid scalar:
// before each add the accumulator is 2m*G (m = already-processed prefix),
// and H===0 needs 2m = +/-1 (mod N). 2m=1 is impossible (even), and
// 2m=N-1 needs m=(N-1)/2, i.e. k=N-1 at bit 0 — whose bit 0 is 0, so
// the add never runs. The branch stays as defence-in-depth.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

const require = createRequire(import.meta.url);

// Strictly-valid sample (same fixture as pay-address.test.mjs). Hardcoded
// so this file can exercise payment-link BEFORE pay-address is loaded.
const SAMPLE =
  '4aG9FM2bHVwj7p41Q8Q8iZhDCZqxkWAgWrDLfMFM75hpw96VAT2cZ9BsWrCJ9fpiKevFLDE2TgkcF1J4BXbjSpKcwg122XtiDLgvFj4sPpBoVPtg7LRVSXX7QuaQmfBZRoWqGar4PXZV3N9b8izk8bz6sFqWWkoeS2h4UVnYFwpFhZJxCVokKzNf';

test('payment-link resolves validator via require when no browser global', () => {
  // Fresh process per test file: nothing has loaded pay-address yet.
  assert.equal(globalThis.ShieldLensPay, undefined);
  const L = require('../payment-link.js');
  const link = L.buildPaymentLink({
    baseUrl: 'https://example.test/shieldlens/',
    payAddress: SAMPLE,
    amount: '100 USDT',
    memo: 'rent'
  });
  const parsed = L.parsePaymentLink(link);
  assert.equal(parsed.payAddress, SAMPLE);
  assert.equal(parsed.amount, '100 USDT');
  assert.equal(parsed.addressStrict, true);
});

test('payment-link without any validator refuses to mint links (browser, script order wrong)', () => {
  // Simulate a browser page that loaded payment-link.js but not
  // pay-address.js: no require, no ShieldLensPay global.
  const filename = fileURLToPath(new URL('../payment-link.js', import.meta.url));
  const sandbox = { console, URL, URLSearchParams };
  sandbox.globalThis = sandbox;
  sandbox.window = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(readFileSync(filename, 'utf8'), sandbox, { filename });
  assert.throws(
    () => sandbox.ShieldLensPayLink.buildPaymentLink({ payAddress: SAMPLE }),
    /not strictly valid/);
  // Parsing still works but must report the address as not strict.
  const parsed = sandbox.ShieldLensPayLink.parsePaymentLink('#pay=' + SAMPLE);
  assert.equal(parsed.payAddress, SAMPLE);
  assert.equal(parsed.addressStrict, false);
});

// Swap globalThis.crypto for a delegating wrapper with one failing
// operation, restoring the exact original descriptor afterwards.
async function withCrypto(overrides, fn) {
  const desc = Object.getOwnPropertyDescriptor(globalThis, 'crypto');
  const real = globalThis.crypto;
  const subtle = {};
  for (const m of ['importKey', 'sign', 'verify', 'digest', 'generateKey', 'exportKey']) {
    subtle[m] = overrides[m] || ((...a) => real.subtle[m](...a));
  }
  Object.defineProperty(globalThis, 'crypto', {
    value: { subtle, getRandomValues: (b) => real.getRandomValues(b) },
    configurable: true, writable: true
  });
  try { return await fn(); }
  finally { Object.defineProperty(globalThis, 'crypto', desc); }
}

test('generatePayAddress rejects cleanly when key derivation fails', async () => {
  const pay = require('../pay-address.js');
  const real = globalThis.crypto;
  let calls = 0;
  await withCrypto({
    // Two derivations succeed, then the platform starts failing:
    // Promise.all must reject (and wipe what it already derived).
    importKey: (...a) => (++calls > 2
      ? Promise.reject(new Error('importKey boom'))
      : real.subtle.importKey(...a))
  }, async () => {
    await assert.rejects(pay.generatePayAddress(), /importKey boom/);
  });
});

test('generatePayAddress rejects cleanly when the commitment digest fails', async () => {
  const pay = require('../pay-address.js');
  await withCrypto({
    digest: () => Promise.reject(new Error('digest boom'))
  }, async () => {
    await assert.rejects(pay.generatePayAddress(), /digest boom/);
  });
  // Platform restored: generation works again.
  const addr = await pay.generatePayAddress();
  assert.equal(pay.isStrictlyValidPayAddress(addr), true);
});

test('generateIssuerKey falls back to ECDSA P-256 when Ed25519 is unavailable', async () => {
  const R = require('../signed-receipt.js');
  const real = globalThis.crypto;
  const issuer = await withCrypto({
    generateKey: (alg, ...rest) => (alg && alg.name === 'Ed25519'
      ? Promise.reject(new Error('Ed25519 unsupported'))
      : real.subtle.generateKey(alg, ...rest))
  }, () => R.generateIssuerKey());
  assert.equal(issuer.alg, 'ECDSA-P256-SHA256');
  // The fallback issuer is fully usable end to end.
  const fields = {
    recipient: 'alice.pay', amount: '100 USDT', memo: 'rent',
    salt: '0123456789abcdef0123456789abcdef'
  };
  fields.commitment = '0x' + await R.commitmentOf(fields);
  const receipt = await R.signReceipt(fields, issuer, 'Fallback Issuer');
  assert.equal(receipt.issuer.alg, 'ECDSA-P256-SHA256');
  const v = await R.verifyReceipt(receipt);
  assert.equal(v.ok, true);
  assert.equal(v.alg, 'ECDSA-P256-SHA256');
});
