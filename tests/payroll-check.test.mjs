// ShieldLens payroll batch-check tests — node --test tests/
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const pc = require('../payroll-check.js');

test('parseAmount: grouped, decimal, asset, bare number', () => {
  assert.deepEqual(pc.parseAmount('2,500 USDT'), { value: 2500, asset: 'USDT' });
  assert.deepEqual(pc.parseAmount('12.5 usdc'), { value: 12.5, asset: 'USDC' });
  assert.deepEqual(pc.parseAmount('100'), { value: 100, asset: '' });
});

test('parseAmount: rejects zero, negative, garbage, non-string', () => {
  for (const s of ['0 USDT', '-5 USDT', 'abc', '', 'USDT 5', '1e3 USDT', null, 42]) {
    assert.equal(pc.parseAmount(s), null, String(s));
  }
});

test('summarizeBatch: per-asset totals + count', () => {
  const s = pc.summarizeBatch([
    ['alice.pay', '2,500 USDT', 'salary'],
    ['bob.pay', '1,800 USDT', 'salary'],
    ['carol.pay', '3,200 USDT', 'salary + bonus'],
    ['dave.pay', '0.5 ETH', 'gas'],
  ]);
  assert.equal(s.count, 4);
  assert.equal(s.totals.USDT, 7500);
  assert.equal(s.totals.ETH, 0.5);
  assert.match(s.totalText, /7,500 USDT/);
  assert.deepEqual(s.duplicates, []);
});

test('summarizeBatch: exact duplicate rows flagged (double-pay guard)', () => {
  const s = pc.summarizeBatch([
    ['alice.pay', '2,500 USDT', 'December salary'],
    ['bob.pay', '1,800 USDT', 'December salary'],
    ['Alice.pay', '2500 USDT', 'december salary'], // same by value/case
  ]);
  assert.equal(s.duplicates.length, 1);
  assert.deepEqual(s.duplicates[0].rows, [0, 2]);
  assert.deepEqual(s.repeatRecipients, ['alice.pay']);
});

test('summarizeBatch: same recipient, different amount/memo is not a duplicate', () => {
  const s = pc.summarizeBatch([
    ['alice.pay', '2,500 USDT', 'salary'],
    ['alice.pay', '500 USDT', 'bonus'],
  ]);
  assert.deepEqual(s.duplicates, []);
  assert.deepEqual(s.repeatRecipients, ['alice.pay']); // still surfaced
});

test('summarizeBatch: invalid and blank rows', () => {
  const s = pc.summarizeBatch([
    ['', '', ''],
    ['alice.pay', 'oops', 'salary'],
    ['', '100 USDT', 'no recipient'],
    ['bob.pay', '100 USDT', 'ok'],
  ]);
  assert.deepEqual(s.invalid, [1, 2]);
  assert.equal(s.count, 1);
  assert.equal(s.totals.USDT, 100);
});
