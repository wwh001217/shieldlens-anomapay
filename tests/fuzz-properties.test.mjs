// ShieldLens property / fuzz tests — deterministic (seeded PRNG), zero deps.
// Every generator below is seeded, so a failure reproduces byte-for-byte:
// re-run `npm test` and the same cases are generated in the same order.
// Properties asserted are invariants, not snapshots: round-trips,
// mutation rejection, parser agreement between modules, batch-summary
// invariance under permutation, and "hostile input never throws / never
// verifies" for every public entry point.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { createECDH } from 'node:crypto';

const require = createRequire(import.meta.url);
const pay = require('../pay-address.js');
const link = require('../payment-link.js');
const payroll = require('../payroll-check.js');
const R = require('../signed-receipt.js');

// mulberry32: tiny deterministic PRNG, fixed seed for reproducibility.
function rng(seed) {
  let a = seed >>> 0;
  return function () {
    a |= 0; a = (a + 0x6D2B79F5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const rand = rng(0x5eed1e55);
const ri = (n) => Math.floor(rand() * n);            // int in [0, n)
const pick = (arr) => arr[ri(arr.length)];
const randBytes = (n) => Uint8Array.from({ length: n }, () => ri(256));
const randStr = (alphabet, maxLen) =>
  Array.from({ length: ri(maxLen + 1) }, () => alphabet[ri(alphabet.length)]).join('');
const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const HOSTILE = [null, undefined, 0, 1, -1, NaN, Infinity, true, false, {}, [],
  ['x'], { toString: () => 'x' }, 10n, Symbol('s'), () => 1, new Date(0)];

// ---------------------------------------------------------------- pay-address
test('fuzz: base58 round-trips arbitrary bytes (incl. leading zeros)', () => {
  for (let i = 0; i < 500; i++) {
    const len = 1 + ri(140);
    const bytes = randBytes(len);
    if (i % 5 === 0) bytes.fill(0, 0, ri(len));       // force leading zeros
    if (i % 17 === 0) bytes.fill(0);                  // all-zero payload
    const enc = pay.base58Encode(bytes);
    assert.deepEqual(Uint8Array.from(pay.base58Decode(enc)), bytes, `case ${i}`);
    assert.equal(pay.base58Encode(Uint8Array.from(pay.base58Decode(enc))), enc);
  }
  // Any string base58Decode accepts must be the canonical encoding.
  for (let i = 0; i < 500; i++) {
    const s = randStr(B58, 60);
    const dec = pay.base58Decode(s);
    if (dec !== null && s.length > 0) assert.equal(pay.base58Encode(Uint8Array.from(dec)), s);
  }
});

test('fuzz: crc32 detects every single-bit flip', () => {
  for (let i = 0; i < 200; i++) {
    const bytes = randBytes(1 + ri(135));
    const crc = pay.crc32(bytes);
    const j = ri(bytes.length);
    bytes[j] ^= 1 << ri(8);
    assert.notEqual(pay.crc32(bytes), crc, `case ${i}`);
  }
});

test('fuzz: encode/decode Pay Address round-trips random segments', () => {
  for (let i = 0; i < 200; i++) {
    const keys = {
      authorityPublicKey: randBytes(33), discoveryPublicKey: randBytes(33),
      encryptionPublicKey: randBytes(33), nullifierKeyCommitment: randBytes(32)
    };
    const addr = pay.encodePayAddress(keys);
    assert.equal(pay.isValidPayAddress(addr), true);
    const dec = pay.decodePayAddress(addr);
    for (const k of Object.keys(keys)) assert.deepEqual(dec[k], keys[k], `case ${i} ${k}`);
    assert.equal(pay.encodePayAddress(dec), addr);
    // Random "keys" are essentially never three real curve points.
    if (pay.isStrictlyValidPayAddress(addr)) {
      for (const k of ['authorityPublicKey', 'discoveryPublicKey', 'encryptionPublicKey'])
        assert.equal(pay.isOnCurvePublicKey(dec[k]), true);
    }
  }
});

test('fuzz: any mutation of a valid Pay Address is rejected', async () => {
  const addr = await pay.generatePayAddress();
  assert.equal(pay.isStrictlyValidPayAddress(addr), true);
  for (let i = 0; i < 300; i++) {
    const pos = ri(addr.length);
    const replacement = pick([...B58].filter((c) => c !== addr[pos]));
    const mutated = addr.slice(0, pos) + replacement + addr.slice(pos + 1);
    assert.equal(pay.isValidPayAddress(mutated), false, `substitute case ${i}`);
    assert.equal(pay.isValidPayAddress(addr.slice(0, pos) + addr.slice(pos + 1)), false, `delete ${i}`);
    assert.equal(pay.isValidPayAddress(addr.slice(0, pos) + pick([...B58]) + addr.slice(pos)), false, `insert ${i}`);
  }
  for (const bad of [' ' + addr, addr + ' ', addr + '\n', '\t' + addr, addr.toLowerCase(),
                     addr.slice(1), addr + '1', '1' + addr, addr.replace(/./g, '1')])
    assert.equal(pay.isValidPayAddress(bad), false, JSON.stringify(bad.slice(0, 20)));
});

test('fuzz: pay-address validators never throw on hostile input', () => {
  const inputs = [...HOSTILE, '', '0', 'O', 'I', 'l', '1'.repeat(500), 'z'.repeat(186),
    randStr(B58, 185), randStr('abcXYZ09 !@#$%^&*()_+-=[]{};:,.<>?/\\|~`\'"', 300)];
  for (let i = 0; i < 500; i++) inputs.push(randStr(B58 + '0OIl ', 200));
  for (const x of inputs) {
    assert.doesNotThrow(() => pay.decodePayAddress(x));
    assert.doesNotThrow(() => pay.isValidPayAddress(x));
    assert.doesNotThrow(() => pay.isStrictlyValidPayAddress(x));
    assert.doesNotThrow(() => pay.base58Decode(x));
    if (typeof x !== 'string') {
      assert.equal(pay.decodePayAddress(x), null);
      assert.equal(pay.isValidPayAddress(x), false);
    }
  }
  for (let i = 0; i < 300; i++) {
    const pub = randBytes(ri(40));
    assert.equal(typeof pay.isOnCurvePublicKey(pub), 'boolean');
  }
  for (const x of HOSTILE) assert.equal(pay.isOnCurvePublicKey(x), false);
});

test('property: secp256k1 k and N-k share x, opposite prefix; matches ECDH', () => {
  const N = BigInt('0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141');
  const toBytes = (n) => Uint8Array.from(Buffer.from(n.toString(16).padStart(64, '0'), 'hex'));
  for (let i = 0; i < 25; i++) {
    let k;
    do { k = BigInt('0x' + Buffer.from(randBytes(32)).toString('hex')); } while (k === 0n || k >= N);
    const pub = pay.secp256k1PublicKey(toBytes(k));
    const neg = pay.secp256k1PublicKey(toBytes(N - k));
    assert.deepEqual(pub.slice(1), neg.slice(1), `x-coordinate case ${i}`);
    assert.notEqual(pub[0], neg[0], `prefix case ${i}`);
    assert.equal(pay.isOnCurvePublicKey(pub), true);
    const ecdh = createECDH('secp256k1');
    ecdh.setPrivateKey(Buffer.from(toBytes(k)));
    assert.deepEqual(pub, Uint8Array.from(ecdh.getPublicKey(null, 'compressed')));
  }
});

test('fuzz: generated Pay Addresses are strict-valid and unique', async () => {
  const seen = new Set();
  for (let i = 0; i < 20; i++) {
    const addr = await pay.generatePayAddress();
    assert.equal(addr.length, 184);
    assert.equal(pay.isStrictlyValidPayAddress(addr), true);
    assert.equal(seen.has(addr), false);
    seen.add(addr);
  }
});

// --------------------------------------------------------------- payment-link
function randomAmountText() {
  const int = String(1 + ri(100000));
  const grouped = rand() < 0.4
    ? int.replace(/\B(?=(\d{3})+(?!\d))/g, ',') : int;
  const frac = rand() < 0.5 ? '.' + String(ri(1000)).padStart(1 + ri(3), '0') : '';
  const asset = pick(['', ' USDT', ' usdt', 'ETH', ' BNB', ' a1']);
  return grouped + frac + asset;
}

test('fuzz: payment links round-trip random amount/memo (unicode, separators)', async () => {
  const addr = await pay.generatePayAddress();
  const memoAlphabet = 'abcXYZ019 &=%#+?/@:;,.€£¥中文日本語🛡️🔒\n\t\'"<>\\|';
  for (let i = 0; i < 200; i++) {
    const amount = randomAmountText();
    // Pick by code point, not UTF-16 unit, so emoji are never split into
    // lone surrogates (buildPaymentLink rightly rejects those).
    const memo = Array.from({ length: ri(61) },
      () => pick([...memoAlphabet])).join('');
    const url = link.buildPaymentLink({
      baseUrl: 'https://example.com/app/', payAddress: addr, amount, memo
    });
    assert.ok(url.startsWith('https://example.com/app/#pay='));
    assert.ok(!url.includes('?'), 'request must stay in the fragment, never the query');
    const parsed = link.parsePaymentLink(url);
    assert.equal(parsed.payAddress, addr, `case ${i}`);
    assert.equal(parsed.amount, link.normalizeAmount(amount), `case ${i}`);
    assert.equal(parsed.memo, memo, `case ${i}`);
    assert.equal(parsed.addressStrict, true);
    // Bare fragment parses identically.
    assert.deepEqual(link.parsePaymentLink(url.slice(url.indexOf('#'))), parsed);
  }
});

test('fuzz: normalizeAmount and payroll parseAmount agree on accept/reject', () => {
  const alphabet = '0123456789,. USDTusdtETH+-eE/_';
  const cases = [];
  for (let i = 0; i < 400; i++) cases.push(randomAmountText());
  for (let i = 0; i < 800; i++) cases.push(randStr(alphabet, 20));
  cases.push('0', '0.0', '0.0001', '00.10 USDT', '1,000,000', '1,00', '1,0000',
    '9'.repeat(100), '9'.repeat(101), '0.' + '0'.repeat(90) + '1', ' 5 USDT ',
    '5USDT', '5 USD T', '5 123', '.5', '5.', '5..5', '1e3', '-5', '+5');
  for (const s of cases) {
    const a = link.normalizeAmount(s);
    const b = payroll.parseAmount(s);
    assert.equal(a === null, b === null, `accept mismatch for ${JSON.stringify(s)}`);
    if (a !== null) {
      const [num, asset = ''] = a.split(' ');
      assert.equal(asset, b.asset, `asset mismatch for ${JSON.stringify(s)}`);
      // Same numeric value, compared as exact decimal text.
      const norm = (d) => d.includes('.') ? d.replace(/0+$/, '').replace(/\.$/, '') : d;
      assert.equal(norm(num), norm(b.decimal), `value mismatch for ${JSON.stringify(s)}`);
    }
  }
  for (const x of HOSTILE) {
    assert.equal(link.normalizeAmount(x), null);
    assert.equal(payroll.parseAmount(x), null);
  }
});

test('fuzz: parsePaymentLink never throws; smuggled params rejected', async () => {
  const addr = await pay.generatePayAddress();
  const good = link.buildPaymentLink({ payAddress: addr, amount: '10 USDT', memo: 'hi' });
  for (const suffix of ['&pay=' + addr, '&amount=1', '&memo=x', '&redirect=https://evil.example',
                        '&x=1', '&PAY=' + addr, '&amount=0', '&amount=-5', '&amount=abc',
                        '&memo=' + 'x'.repeat(201)])
    assert.equal(link.parsePaymentLink(good + suffix), null, suffix.slice(0, 30));
  assert.equal(link.parsePaymentLink(good.replace('#', '?')), null, 'query-only link');
  const inputs = [...HOSTILE, '', '#', '#pay=', '#pay=' + 'x'.repeat(301),
    '#pay=' + addr + '&amount=' + '9'.repeat(101), 'https://x.example/' + '#'.repeat(50)];
  for (let i = 0; i < 500; i++)
    inputs.push(randStr('abcXYZ019#&= %+/.:-_', 120));
  for (const x of inputs) {
    let out;
    assert.doesNotThrow(() => { out = link.parsePaymentLink(x); });
    if (out !== null) {
      assert.equal(typeof out.payAddress, 'string');
      assert.ok(out.memo.length <= 200);
      assert.equal(out.amount === '' || link.normalizeAmount(out.amount) === out.amount, true);
      if (out.addressStrict) assert.equal(pay.isStrictlyValidPayAddress(out.payAddress), true);
    }
  }
});

test('fuzz: buildPaymentLink refuses invalid addresses and fields', async () => {
  const addr = await pay.generatePayAddress();
  for (let i = 0; i < 100; i++) {
    const pos = ri(addr.length);
    const bad = addr.slice(0, pos) + pick([...B58].filter((c) => c !== addr[pos])) + addr.slice(pos + 1);
    assert.throws(() => link.buildPaymentLink({ payAddress: bad }), /strictly valid/);
  }
  for (const opts of [{}, { payAddress: null }, { payAddress: 42 }, { payAddress: '' },
                      { payAddress: addr, baseUrl: 'javascript:alert(1)' },
                      { payAddress: addr, baseUrl: 'ftp://x.example' },
                      { payAddress: addr, amount: '0' }, { payAddress: addr, amount: '-1 USDT' },
                      { payAddress: addr, amount: {} }, { payAddress: addr, memo: 42 },
                      { payAddress: addr, memo: 'x'.repeat(201) },
                      { payAddress: addr, memo: '\uD800 lone surrogate' }])
    assert.throws(() => link.buildPaymentLink(opts), undefined, JSON.stringify(opts).slice(0, 60));
  // Boundaries that must succeed: memo exactly 200, no amount/memo.
  assert.ok(link.buildPaymentLink({ payAddress: addr, memo: 'x'.repeat(200) }));
  assert.equal(link.parsePaymentLink(link.buildPaymentLink({ payAddress: addr })).amount, '');
});

// -------------------------------------------------------------------- payroll
test('fuzz: parseAmount exact decimal text for structured amounts', () => {
  for (let i = 0; i < 400; i++) {
    const s = randomAmountText();
    const p = payroll.parseAmount(s);
    assert.ok(p, s);
    assert.ok(p.value > 0 && Number.isFinite(p.value));
    assert.match(p.decimal, /^[0-9]+(\.[0-9]+)?$/);
    assert.equal(payroll.parseAmount(p.decimal + (p.asset ? ' ' + p.asset : '')).decimal, p.decimal);
  }
  // Exactness beyond float: 2^53+1 and a 91-decimal-place dust amount.
  assert.equal(payroll.parseAmount('9007199254740993 USDT').decimal, '9007199254740993');
  assert.equal(payroll.parseAmount('0.' + '0'.repeat(90) + '1').decimal,
    '0.' + '0'.repeat(90) + '1');
  for (let i = 0; i < 500; i++)
    assert.doesNotThrow(() => payroll.parseAmount(randStr('0123456789,. USDT+-eE', 30)));
});

function randomBatch() {
  const names = ['alice', 'bob', 'carol', 'Alice', '__proto__', 'constructor', 'dave.pay', ''];
  const rows = [];
  const n = ri(12);
  for (let i = 0; i < n; i++) {
    const kind = rand();
    if (kind < 0.6) rows.push([pick(names.slice(0, 7)), randomAmountText(), pick(['salary', 'bonus', '', 'Salary'])]);
    else if (kind < 0.75) rows.push(['', '', '']);                       // blank
    else if (kind < 0.9) rows.push([pick(names), pick(['0', '-5', 'abc', '1,00', '']), 'x']); // invalid
    else rows.push(pick([null, 'row', 42, [], ['only-name']]));
  }
  return rows;
}

test('fuzz: summarizeBatch invariants hold on random batches', () => {
  for (let i = 0; i < 300; i++) {
    const rows = randomBatch();
    const s = payroll.summarizeBatch(rows);
    const blank = rows.filter((r) => Array.isArray(r) &&
      !String(r[0] || '').trim() && !String(r[1] || '').trim()).length;
    assert.equal(s.count + s.invalid.length + blank, rows.length, `accounting case ${i}`);
    for (const d of s.duplicates) {
      const [a, b] = d.rows.map((j) => rows[j]);
      assert.equal(String(a[0]).trim().toLowerCase(), String(b[0]).trim().toLowerCase());
      assert.equal(payroll.parseAmount(String(a[1])).decimal,
                   payroll.parseAmount(String(b[1])).decimal);
      assert.ok(s.repeatRecipients.includes(String(a[0]).trim().toLowerCase()));
    }
    // Permutation invariance: order must not change the summary substance.
    const shuffled = [...rows];
    for (let j = shuffled.length - 1; j > 0; j--) {
      const k = ri(j + 1); [shuffled[j], shuffled[k]] = [shuffled[k], shuffled[j]];
    }
    const t = payroll.summarizeBatch(shuffled);
    assert.equal(t.count, s.count, `perm count ${i}`);
    assert.equal(t.totalText, s.totalText, `perm totals ${i}`);
    assert.equal(t.duplicates.length, s.duplicates.length, `perm dups ${i}`);
    assert.deepEqual([...t.repeatRecipients].sort(), [...s.repeatRecipients].sort());
    assert.equal(t.invalid.length, s.invalid.length);
    // Blank rows are inert.
    const withBlanks = payroll.summarizeBatch([...rows, ['', '', ''], ['', '', 'memo']]);
    assert.equal(withBlanks.count, s.count);
    assert.equal(withBlanks.totalText, s.totalText);
    assert.equal(withBlanks.invalid.length, s.invalid.length);
  }
});

test('fuzz: summarizeBatch exact totals vs independent BigInt sum', () => {
  for (let i = 0; i < 100; i++) {
    const rows = [];
    let scaled = 0n; const SCALE = 6;
    for (let j = 0; j < 1 + ri(20); j++) {
      const whole = ri(1000000), frac = ri(1000000);
      rows.push(['r' + j, `${whole}.${String(frac).padStart(6, '0')} USDT`, 'm' + j]);
      scaled += BigInt(whole) * 10n ** BigInt(SCALE) + BigInt(frac);
    }
    if (scaled === 0n) continue;
    const digits = scaled.toString().padStart(SCALE + 1, '0');
    const expected = (digits.slice(0, -SCALE).replace(/\B(?=(\d{3})+(?!\d))/g, ',') +
      '.' + digits.slice(-SCALE)).replace(/0+$/, '').replace(/\.$/, '') + ' USDT';
    assert.equal(payroll.summarizeBatch(rows).totalText, expected, `case ${i}`);
  }
  // Float would lose this: 9007199254740993 + 1.
  assert.equal(payroll.summarizeBatch([
    ['a', '9007199254740993 USDT', 'x'], ['b', '1 USDT', 'y']
  ]).totalText, '9,007,199,254,740,994 USDT');
  for (const x of HOSTILE) assert.doesNotThrow(() => payroll.summarizeBatch(x));
  assert.equal(payroll.summarizeBatch('not rows').count, 0);
  // 1000-row batch stays correct (and fast enough for a browser tab).
  const big = Array.from({ length: 1000 }, (_, j) => ['r' + (j % 50), '1.5 USDT', 'm' + j]);
  const s = payroll.summarizeBatch(big);
  assert.equal(s.count, 1000);
  assert.equal(s.totalText, '1,500 USDT');
  assert.equal(s.repeatRecipients.length, 50);
});

// ------------------------------------------------------------- signed-receipt
async function randomReceipt(issuer) {
  const fields = {
    recipient: pick(['alice.pay', 'bob', 'carol@team', '中文收款人', 'x'.repeat(100)]),
    amount: randomAmountText(),
    memo: randStr('abcXYZ019 &=%#中文🛡️', 40),
    salt: Buffer.from(randBytes(16 + ri(17))).toString('hex')
  };
  fields.commitment = '0x' + await R.commitmentOf(fields);
  return { fields, receipt: await R.signReceipt(fields, issuer, 'Fuzz Issuer ' + ri(1000)) };
}

test('fuzz: random signed receipts verify; commitment binds every field', async () => {
  const issuer = await R.generateIssuerKey();
  for (let i = 0; i < 30; i++) {
    const { fields, receipt } = await randomReceipt(issuer);
    const v = await R.verifyReceipt(receipt);
    assert.equal(v.ok, true, `case ${i}: ${v.errors.join('; ')}`);
    assert.equal(v.fingerprint, receipt.issuer.fingerprint);
    for (const k of ['recipient', 'amount', 'memo', 'salt']) {
      const changed = { ...fields, [k]: fields[k] + 'X' };
      assert.notEqual(await R.commitmentOf(changed), await R.commitmentOf(fields));
    }
  }
  // Field-boundary shifts cannot collide (array encoding).
  const base = { recipient: 'ab', amount: '1', memo: 'c', salt: 'aa'.repeat(16) };
  const shifted = { recipient: 'a', amount: '1', memo: 'bc', salt: 'aa'.repeat(16) };
  assert.notEqual(await R.commitmentOf(base), await R.commitmentOf(shifted));
});

test('fuzz: every single-field mutation of a signed receipt fails verify', async () => {
  const issuer = await R.generateIssuerKey();
  const other = await R.generateIssuerKey();
  const { receipt } = await randomReceipt(issuer);
  const otherInfo = await R.issuerInfo(other, receipt.issuer.name);
  const flip = (s) => (s[0] === 'a' ? 'b' : 'a') + s.slice(1);
  const mutations = [
    (r) => { r.recipient = flip(r.recipient); },
    (r) => { r.amount = '999999 USDT'; },
    (r) => { r.amount = r.amount.replace(/[0-9]/, (d) => String((+d + 1) % 10)); },
    (r) => { r.memo = (r.memo || '') + 'x'; },
    (r) => { r.salt = flip(r.salt); },
    (r) => { r.commitment = '0x' + flip(r.commitment.slice(2)); },
    (r) => { r.issuedAt = '2020-01-01T00:00:00.000Z'; },
    (r) => { r.issuedAt = new Date(Date.now() + 86400000).toISOString(); },
    (r) => { r.issuer.name = flip(r.issuer.name); },
    (r) => { r.issuer.alg = 'ECDSA-P256-SHA256'; },
    (r) => { r.issuer.alg = 'none'; },
    (r) => { r.issuer.publicKey = otherInfo.publicKey; },
    (r) => { r.issuer.publicKey = otherInfo.publicKey; r.issuer.fingerprint = otherInfo.fingerprint; },
    (r) => { r.issuer.fingerprint = flip(r.issuer.fingerprint); },
    (r) => { r.signature = flip(r.signature); },
    (r) => { r.signature = r.signature.slice(0, -1); },
    (r) => { r.signature = r.signature + '='; },
    (r) => { r.version = 1; },
    (r) => { r.version = 3; },
    (r) => { r.type = 'something-else'; },
    (r) => { r.verify = 'trust me'; },
    (r) => { r.paid = true; },
    (r) => { r.txHash = '0x' + 'ab'.repeat(32); },
    (r) => { delete r.signature; },
    (r) => { delete r.issuer; },
    (r) => { delete r.signature; delete r.issuer; },
    (r) => { delete r.issuedAt; },
    (r) => { delete r.commitment; },
    (r) => { r.recipient = 'x'.repeat(501); },
    (r) => { r.amount = '0 USDT'; },
    (r) => { r.amount = '-5 USDT'; },
    (r) => { r.salt = 'not-hex!'; }
  ];
  for (let i = 0; i < mutations.length; i++) {
    const mutant = JSON.parse(JSON.stringify(receipt));
    mutations[i](mutant);
    const v = await R.verifyReceipt(mutant);
    assert.equal(v.ok, false, `mutation ${i} must not verify`);
    assert.ok(v.errors.length > 0, `mutation ${i} should explain itself`);
  }
  // JSON round-trip of the genuine receipt still verifies.
  assert.equal((await R.verifyReceipt(JSON.parse(JSON.stringify(receipt)))).ok, true);
});

test('fuzz: verifyReceipt never throws and never okays hostile input', async () => {
  const inputs = [...HOSTILE, '', 'receipt', 42, [], [{}],
    JSON.parse('{"__proto__":{"polluted":true}}'),
    { recipient: {}, amount: [], salt: 1, commitment: null },
    { recipient: 'a'.repeat(100000), amount: '1', salt: 'aa'.repeat(16),
      commitment: '0x' + 'ab'.repeat(32) },
    { get recipient() { throw new Error('boom'); } }];
  const alphabet = 'abcXYZ019{}[]",:._-+/= ';
  for (let i = 0; i < 300; i++) {
    // Random receipt-shaped objects with random field values.
    const obj = {};
    for (const k of ['type', 'version', 'recipient', 'amount', 'memo', 'salt',
                     'commitment', 'issuedAt', 'issuer', 'signature', 'verify'])
      if (rand() < 0.8) obj[k] = pick([randStr(alphabet, 30), ri(5), null, {}, [],
        'aa'.repeat(16), '0x' + 'ab'.repeat(32), '1 USDT', 2, 1]);
    inputs.push(obj);
  }
  for (const x of inputs) {
    const v = await R.verifyReceipt(x);
    assert.equal(v.ok, false);
    assert.equal(typeof v.commitmentOk, 'boolean');
    assert.ok(Array.isArray(v.errors));
  }
  assert.equal({}.polluted, undefined, 'no prototype pollution');
});

test('fuzz: signReceipt refuses invalid fields and mismatched commitment', async () => {
  const issuer = await R.generateIssuerKey();
  const { fields } = await randomReceipt(issuer);
  const bad = [
    { ...fields, commitment: '0x' + '00'.repeat(32) },
    { ...fields, recipient: '' }, { ...fields, recipient: 'x'.repeat(501) },
    { ...fields, amount: '0' }, { ...fields, amount: '-1 USDT' },
    { ...fields, amount: 'abc' }, { ...fields, salt: 'zz' },
    { ...fields, salt: 'ab' }, { ...fields, memo: 'x'.repeat(501) },
    null, undefined, {}, 'fields'
  ];
  for (const f of bad) await assert.rejects(() => R.signReceipt(f, issuer, 'X'));
  await assert.rejects(() => R.signReceipt(fields, issuer, 'X', 'not a date'));
  await assert.rejects(() => R.signReceipt(fields, issuer, 'X', 12345));
  // A future-dated receipt can be signed but must not verify yet.
  const future = await R.signReceipt(fields, issuer, 'X',
    new Date(Date.now() + 3600000).toISOString());
  assert.equal((await R.verifyReceipt(future)).ok, false);
});

test('fuzz: base64url round-trips; decoder rejects non-canonical input', () => {
  for (let i = 0; i < 300; i++) {
    const bytes = randBytes(1 + ri(79));
    const enc = R.b64urlEncode(bytes);
    assert.match(enc, /^[A-Za-z0-9_-]*$/);
    assert.deepEqual(R.b64urlDecode(enc, 512), bytes, `case ${i}`);
  }
  for (const bad of ['ab=c', 'ab c', 'ab+c', 'ab/c', 'ab\nc', '', '====', 'a'.repeat(2000)])
    assert.equal(R.b64urlDecode(bad, 512), null, JSON.stringify(bad.slice(0, 12)));
  for (const x of HOSTILE) assert.equal(R.b64urlDecode(x, 512), null);
  for (let i = 0; i < 300; i++) {
    const s = randStr('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-+/= ', 40);
    const dec = R.b64urlDecode(s, 512);
    if (dec !== null) assert.equal(R.b64urlEncode(dec), s, 'accepted input must be canonical');
  }
  // Fingerprint formatting: 8 groups of 4 hex chars.
  assert.match(R.formatFingerprint('ab'.repeat(32)), /^([0-9a-f]{4} ){7}[0-9a-f]{4}$/);
});
