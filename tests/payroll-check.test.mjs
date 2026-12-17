// ShieldLens payroll batch-check tests — node --test tests/
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const pc = require('../payroll-check.js');

test('parseAmount: grouped, decimal, asset, bare number', () => {
  assert.deepEqual(pc.parseAmount('2,500 USDT'), { value: 2500, asset: 'USDT', decimal: '2500' });
  assert.deepEqual(pc.parseAmount('12.5 usdc'), { value: 12.5, asset: 'USDC', decimal: '12.5' });
  assert.deepEqual(pc.parseAmount('100'), { value: 100, asset: '', decimal: '100' });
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

test('parseAmount: bad comma grouping rejected, not misread 100x', () => {
  for (const s of ['2,50 USDT', '1,2,3 USDT', '100, USDT', ',500 USDT']) {
    assert.equal(pc.parseAmount(s), null, s);
  }
  assert.equal(pc.parseAmount('1,234,567.89 USDT').decimal, '1234567.89');
});

test('summarizeBatch: __proto__/constructor recipients, exact totals, hostile input', () => {
  const s = pc.summarizeBatch([
    ['__proto__', '0.0000001 ETH', 'x'], ['__proto__', '0.0000001 ETH', 'x'],
    ['constructor', '9007199254740993', ''], ['constructor', '9007199254740992', '']
  ]);
  assert.deepEqual(s.repeatRecipients.sort(), ['__proto__', 'constructor']);
  assert.equal(s.duplicates.length, 1); // only the __proto__ pair; big ints differ
  assert.match(s.totalText, /0\.0000002 ETH/);
  assert.match(s.totalText, /18,014,398,509,481,985/);
  assert.equal(pc.summarizeBatch([null]).invalid.length, 1);
  assert.equal(pc.summarizeBatch('abc').count, 0);
});
