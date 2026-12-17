// ShieldLens Pay Address tests — node --test tests/
// The SDK cross-validation test runs when sdk/node_modules is installed
// (cd sdk && npm install --ignore-scripts); otherwise it is skipped, and
// the pure-format tests still cover generation/validation end to end.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { createECDH, randomBytes } from 'node:crypto';

const require = createRequire(import.meta.url);
const pay = require('../pay-address.js');

const SAMPLE =
  '4aG9FM2bHVwj7p41Q8Q8iZhDCZqxkWAgWrDLfMFM75hpw96VAT2cZ9BsWrCJ9fpiKevFLDE2TgkcF1J4BXbjSpKcwg122XtiDLgvFj4sPpBoVPtg7LRVSXX7QuaQmfBZRoWqGar4PXZV3N9b8izk8bz6sFqWWkoeS2h4UVnYFwpFhZJxCVokKzNf';

test('secp256k1: private key 1 -> generator point (known vector)', () => {
  const one = new Uint8Array(32);
  one[31] = 1;
  assert.equal(
    Buffer.from(pay.secp256k1PublicKey(one)).toString('hex'),
    '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798'
  );
});

test('secp256k1: rejects out-of-range private keys', () => {
  assert.throws(() => pay.secp256k1PublicKey(new Uint8Array(32)));
  const n = Buffer.from('fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141', 'hex');
  assert.throws(() => pay.secp256k1PublicKey(n));
  assert.throws(() => pay.secp256k1PublicKey(new Uint8Array([1]))); // must be 32 bytes
});

// Regression: a wrong Z3 in mixed Jacobian addition passed k=1 (and k=2,
// doubling only) but broke every scalar >= 3. SDK isValidPayAddress only
// checks length+CRC32, so cross-validation alone cannot catch bad points.
test('secp256k1: known vectors k=2, k=3, k=N-1', () => {
  const vec = (hex, want) => assert.equal(
    Buffer.from(pay.secp256k1PublicKey(Buffer.from(hex.padStart(64, '0'), 'hex'))).toString('hex'), want);
  vec('02', '02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5');
  vec('03', '02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9');
  vec('fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140',
    '0379be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798');
});

test('secp256k1: matches Node ECDH for random keys', () => {
  const N = BigInt('0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141');
  for (let i = 0; i < 25; i++) {
    let k;
    do { k = randomBytes(32); } while (BigInt('0x' + k.toString('hex')) >= N || k.every((b) => !b));
    const e = createECDH('secp256k1');
    e.setPrivateKey(k);
    assert.deepEqual(Buffer.from(pay.secp256k1PublicKey(k)), e.getPublicKey(null, 'compressed'));
  }
});

// Compressed point is on secp256k1 iff prefix is 02/03, x < p, and
// x^3+7 is a quadratic residue mod p (Euler criterion).
function isOnCurve(pub) {
  if (pub.length !== 33 || (pub[0] !== 2 && pub[0] !== 3)) return false;
  const p = BigInt('0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f');
  const x = BigInt('0x' + Buffer.from(pub.slice(1)).toString('hex'));
  if (x >= p) return false;
  const rhs = (x * x * x + 7n) % p;
  let e = (p - 1n) / 2n, base = rhs, r = 1n;
  while (e > 0n) { if (e & 1n) r = (r * base) % p; base = (base * base) % p; e >>= 1n; }
  return r === 1n;
}

test('generated addresses carry real on-curve public keys', async () => {
  for (let i = 0; i < 10; i++) {
    const d = pay.decodePayAddress(await pay.generatePayAddress());
    for (const k of ['authorityPublicKey', 'discoveryPublicKey', 'encryptionPublicKey']) {
      assert.equal(isOnCurve(d[k]), true, k);
    }
  }
});

test('crc32 + base58 known vectors and leading-zero roundtrip', () => {
  assert.equal(pay.crc32([...Buffer.from('123456789')]), 0xcbf43926);
  for (const a of [[0], [0, 0], [0, 1], [0, 0, 255, 0, 7], [255, 255]]) {
    assert.deepEqual(pay.base58Decode(pay.base58Encode(a)), a);
  }
});

test('encodePayAddress rejects wrong segment lengths (even if total is 131)', () => {
  assert.throws(() => pay.encodePayAddress({
    authorityPublicKey: new Uint8Array(34), discoveryPublicKey: new Uint8Array(32),
    encryptionPublicKey: new Uint8Array(33), nullifierKeyCommitment: new Uint8Array(32),
  }));
});

test('oversized input is rejected fast (no O(n^2) decode)', () => {
  const t = Date.now();
  assert.equal(pay.isValidPayAddress('z'.repeat(200000)), false);
  assert.ok(Date.now() - t < 100, 'must not run base58 decode on huge input');
  assert.equal(pay.isValidPayAddress(' ' + SAMPLE + ' '), false); // SDK parity: no trim
});

test('SDK sample address validates and decodes to 33/33/33/32 segments', () => {
  assert.equal(SAMPLE.length, 184);
  assert.equal(pay.isValidPayAddress(SAMPLE), true);
  const d = pay.decodePayAddress(SAMPLE);
  assert.equal(d.authorityPublicKey.length, 33);
  assert.equal(d.discoveryPublicKey.length, 33);
  assert.equal(d.encryptionPublicKey.length, 33);
  assert.equal(d.nullifierKeyCommitment.length, 32);
  assert.equal(pay.encodePayAddress(d), SAMPLE);
});

test('tampering any single character is rejected', () => {
  for (const i of [0, 1, 40, 90, 150, SAMPLE.length - 1]) {
    const bad = SAMPLE.slice(0, i) + (SAMPLE[i] === '1' ? '2' : '1') + SAMPLE.slice(i + 1);
    assert.equal(pay.isValidPayAddress(bad), false, `tamper at ${i}`);
  }
});

test('garbage input is rejected', () => {
  for (const s of ['', 'alice.pay', '0x1234', '!!!!', SAMPLE.slice(0, 100), null, undefined, 42]) {
    assert.equal(pay.isValidPayAddress(s), false, String(s));
  }
});

test('generated addresses: 184 chars, valid, unique, roundtrip', async () => {
  const seen = new Set();
  for (let i = 0; i < 25; i++) {
    const addr = await pay.generatePayAddress();
    assert.equal(addr.length, 184);
    assert.equal(pay.isValidPayAddress(addr), true);
    assert.equal(pay.encodePayAddress(pay.decodePayAddress(addr)), addr);
    seen.add(addr);
  }
  assert.equal(seen.size, 25);
});

test('strict validation rejects crafted off-curve keys the SDK check accepts', async () => {
  // Garbage keys with a correct CRC32: format-valid, cryptographically fake.
  const garbage = pay.encodePayAddress({
    authorityPublicKey: new Uint8Array(33).fill(0xff),
    discoveryPublicKey: new Uint8Array(33).fill(0xff),
    encryptionPublicKey: new Uint8Array(33).fill(0xff),
    nullifierKeyCommitment: new Uint8Array(32).fill(7),
  });
  assert.equal(pay.isValidPayAddress(garbage), true); // length+CRC only, like SDK
  assert.equal(pay.isStrictlyValidPayAddress(garbage), false);
  assert.equal(pay.isStrictlyValidPayAddress(SAMPLE), true);
  assert.equal(pay.isStrictlyValidPayAddress(await pay.generatePayAddress()), true);
  assert.equal(pay.isStrictlyValidPayAddress('alice.pay'), false);
});

test('cross-validation against official @anomaorg/anoma-app-sdk', async (t) => {
  let sdk;
  try {
    sdk = await import('../sdk/node_modules/@anomaorg/anoma-app-sdk/dist/index.js');
  } catch {
    t.skip('SDK not installed (cd sdk && npm install --ignore-scripts)');
    return;
  }
  // Our browser-generated address must satisfy the SDK itself.
  const ours = await pay.generatePayAddress();
  assert.equal(sdk.isValidPayAddress(ours), true);
  const sdkDecoded = sdk.decodePayAddress(ours);
  const ourDecoded = pay.decodePayAddress(ours);
  for (const k of ['authorityPublicKey', 'discoveryPublicKey', 'encryptionPublicKey', 'nullifierKeyCommitment']) {
    assert.deepEqual(Buffer.from(sdkDecoded[k]), Buffer.from(ourDecoded[k]), k);
  }
  assert.equal(sdk.encodePayAddress(sdkDecoded), ours);
  // And an SDK-generated address must satisfy us.
  const theirs = sdk.getPayAddressFromKeyring(sdk.createUserKeyring());
  assert.equal(pay.isValidPayAddress(theirs), true);
  assert.equal(pay.encodePayAddress(pay.decodePayAddress(theirs)), theirs);
  // Length+CRC acceptance is not enough: both sides' keys must be real points.
  for (const d of [ourDecoded, pay.decodePayAddress(theirs)]) {
    for (const k of ['authorityPublicKey', 'discoveryPublicKey', 'encryptionPublicKey']) {
      assert.equal(isOnCurve(d[k]), true, k);
    }
  }
});

test('encodePayAddress rejects non-Uint8Array segments; base58Decode capped', () => {
  const seg = new Uint8Array(33); seg[0] = 2;
  const keys = {
    authorityPublicKey: seg, discoveryPublicKey: seg,
    encryptionPublicKey: seg, nullifierKeyCommitment: new Uint8Array(32)
  };
  assert.equal(typeof pay.encodePayAddress(keys), 'string');
  assert.throws(() => pay.encodePayAddress(
    { ...keys, authorityPublicKey: 'A'.repeat(33) }), /Uint8Array/);
  assert.throws(() => pay.encodePayAddress(
    { ...keys, authorityPublicKey: Array(33).fill(258) }), /Uint8Array/);
  assert.equal(pay.base58Decode('1'.repeat(5000)), null);
});
