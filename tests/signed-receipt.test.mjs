import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const R = require('../signed-receipt.js');

async function sampleReceipt() {
  const issuer = await R.generateIssuerKey();
  const fields = {
    recipient: 'alice.pay', amount: '2,500 USDT', memo: 'December salary',
    salt: '0123456789abcdef0123456789abcdef'
  };
  fields.commitment = '0x' + await R.commitmentOf(fields);
  const receipt = await R.signReceipt(fields, issuer, 'Acme Finance');
  return { issuer, fields, receipt };
}

test('signed receipt verifies: commitment + signature + fingerprint', async () => {
  const { receipt } = await sampleReceipt();
  assert.equal(receipt.version, 2);
  assert.equal(receipt.issuer.alg, 'Ed25519'); // Node 22+/Chrome 137+
  assert.equal(receipt.signature.length, 86); // 64 bytes, base64url unpadded
  const v = await R.verifyReceipt(receipt);
  assert.equal(v.ok, true);
  assert.equal(v.commitmentOk, true);
  assert.equal(v.signatureOk, true);
  assert.equal(v.fingerprint, receipt.issuer.fingerprint);
  assert.equal(v.issuerName, 'Acme Finance');
});

test('tampering any signed field breaks the signature', async () => {
  const { receipt } = await sampleReceipt();
  for (const mutate of [
    r => { r.amount = '9,999 USDT'; },
    r => { r.recipient = 'mallory.pay'; },
    r => { r.memo = 'bonus'; },
    r => { r.issuedAt = '2020-01-01T00:00:00.000Z'; },
    r => { r.issuer.name = 'Not Acme'; }
  ]) {
    const copy = JSON.parse(JSON.stringify(receipt));
    mutate(copy);
    const v = await R.verifyReceipt(copy);
    assert.equal(v.signatureOk, false);
    assert.equal(v.ok, false);
  }
});

test('attacker re-signing with their own key changes the fingerprint', async () => {
  const { fields, receipt } = await sampleReceipt();
  const mallory = await R.generateIssuerKey();
  const forged = await R.signReceipt(fields, mallory, 'Acme Finance');
  const v = await R.verifyReceipt(forged);
  // Signature is valid for Mallory's key — the defence is comparing the
  // fingerprint out of band, which must differ from the real issuer's.
  assert.equal(v.signatureOk, true);
  assert.notEqual(v.fingerprint, receipt.issuer.fingerprint);
});

test('field-boundary shift cannot reuse a signature', async () => {
  const { receipt } = await sampleReceipt();
  const copy = JSON.parse(JSON.stringify(receipt));
  copy.recipient = 'alice.pay2,500 USDT'; // naive concat would collide
  copy.amount = '';
  const v = await R.verifyReceipt(copy);
  assert.equal(v.ok, false);
});

test('unsigned v1 receipt: consistent but flagged unsigned', async () => {
  const fields = {
    recipient: 'bob.pay', amount: '100 USDT', memo: 'gift',
    salt: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
  };
  fields.commitment = '0x' + await R.commitmentOf(fields);
  const v = await R.verifyReceipt({ type: R.TYPE, version: 1, ...fields });
  assert.equal(v.commitmentOk, true);
  assert.equal(v.signatureOk, null);
  assert.match(v.errors.join(' '), /unsigned/);
});

test('garbage and hostile receipts never throw', async () => {
  for (const bad of [null, 42, 'x', [], {}, { recipient: 1 },
    { recipient: 'a', amount: '1', salt: 'zz', commitment: '0x1234' },
    { recipient: 'a'.repeat(9999), amount: '1', salt: 'aa'.repeat(16),
      commitment: '0x' + 'ab'.repeat(32) }]) {
    const v = await R.verifyReceipt(bad);
    assert.equal(v.ok, false);
  }
  const { receipt } = await sampleReceipt();
  const badSig = { ...receipt, signature: '!!!not-base64url!!!' };
  assert.equal((await R.verifyReceipt(badSig)).ok, false);
  const badFp = JSON.parse(JSON.stringify(receipt));
  badFp.issuer.fingerprint = '00'.repeat(32);
  const v = await R.verifyReceipt(badFp);
  assert.equal(v.ok, false);
  assert.match(v.errors.join(' '), /fingerprint/);
});

test('issuer private key is non-extractable', async () => {
  const issuer = await R.generateIssuerKey();
  assert.equal(issuer.keyPair.privateKey.extractable, false);
  await assert.rejects(
    crypto.subtle.exportKey('pkcs8', issuer.keyPair.privateKey));
});

test('ECDSA P-256 fallback path signs and verifies (labelled alg)', async () => {
  const keyPair = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
  const fields = {
    recipient: 'carol.pay', amount: '10 USDT', memo: 'fallback',
    salt: 'cd'.repeat(16)
  };
  fields.commitment = '0x' + await R.commitmentOf(fields);
  const receipt = await R.signReceipt(
    fields, { alg: 'ECDSA-P256-SHA256', keyPair }, 'Fallback Issuer');
  assert.equal(receipt.issuer.alg, 'ECDSA-P256-SHA256');
  const v = await R.verifyReceipt(receipt);
  assert.equal(v.ok, true);
  assert.equal(v.alg, 'ECDSA-P256-SHA256');
  const tampered = { ...receipt, memo: 'changed' };
  assert.equal((await R.verifyReceipt(tampered)).signatureOk, false);
});

test('downgrade/unknown fields/nonsense amount never verify ok', async () => {
  const { issuer, fields, receipt } = await sampleReceipt();
  const stripped = { ...receipt }; delete stripped.signature; delete stripped.issuer;
  const v1 = await R.verifyReceipt(stripped);
  assert.equal(v1.ok, false); assert.equal(v1.consistencyOk, true);
  assert.equal((await R.verifyReceipt({ ...receipt, version: 1 })).ok, false);
  assert.equal((await R.verifyReceipt({ ...receipt, paid: true })).ok, false);
  assert.equal((await R.verifyReceipt(
    { ...receipt, verify: 'TRUST ME: no onchain check needed' })).ok, false);
  await assert.rejects(R.signReceipt(
    { ...fields, amount: '-999 USDT' }, issuer, 'Acme'), /amount/);
  await assert.rejects(R.signReceipt(
    { ...fields, commitment: '0x' + '00'.repeat(32) }, issuer, 'Acme'),
    /commitment does not match/);
});
