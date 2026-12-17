/*
 * ShieldLens payroll batch checks — browser-native, zero dependencies.
 *
 * Enterprise payroll hygiene before a batch is shielded/signed:
 * duplicate-row detection (double-pay is the #1 payroll accident),
 * per-asset totals for budget reconciliation, and amount parsing that
 * rejects zero/negative/garbage instead of silently shielding it.
 * Pure functions; unit-tested in tests/payroll-check.test.mjs.
 */
(function (global) {
  'use strict';

  // "2,500 USDT" -> {value:2500, asset:'USDT'}; "100" -> asset ''.
  // Returns null for anything without a positive number.
  // Commas only as proper thousands grouping: "2,500" ok, "2,50" (a
  // European decimal) and "1,2,3" are rejected instead of being read
  // as 250 / 123 — a 100x misread in a payroll or payment request.
  var AMOUNT_RE = /^([0-9]{1,3}(?:,[0-9]{3})+|[0-9]+)(?:\.([0-9]+))?\s*([A-Za-z][A-Za-z0-9]{0,11})?$/;
  function parseAmount(s) {
    if (typeof s !== 'string' || s.length > 100) return null;
    var m = s.trim().match(AMOUNT_RE);
    if (!m) return null;
    var intPart = m[1].replace(/,/g, '').replace(/^0+(?=\d)/, '');
    var fracPart = (m[2] || '').replace(/0+$/, '');
    if (intPart === '0' && !fracPart) return null; // zero
    return {
      value: parseFloat(intPart + (fracPart ? '.' + fracPart : '')),
      asset: (m[3] || '').toUpperCase(),
      // Exact decimal text for duplicate keys and totals: float would
      // collapse 9007199254740993 into ...992 and round 0.0000001 to 0.
      decimal: intPart + (fracPart ? '.' + fracPart : '')
    };
  }

  // Exact per-asset totals via BigInt scaling (no float, no Infinity).
  function addDecimal(acc, decimal) {
    var parts = decimal.split('.');
    var scale = (parts[1] || '').length;
    var scaled = BigInt(parts[0] + (parts[1] || ''));
    if (!acc) return { scaled: scaled, scale: scale };
    if (scale > acc.scale) {
      acc.scaled *= 10n ** BigInt(scale - acc.scale); acc.scale = scale;
    } else if (acc.scale > scale) {
      scaled *= 10n ** BigInt(acc.scale - scale);
    }
    acc.scaled += scaled;
    return acc;
  }
  function formatDecimal(acc) {
    var digits = acc.scaled.toString().padStart(acc.scale + 1, '0');
    var intPart = acc.scale ? digits.slice(0, -acc.scale) : digits;
    var fracPart = acc.scale ? digits.slice(-acc.scale).replace(/0+$/, '') : '';
    intPart = intPart.replace(/\B(?=(\d{3})+(?!\d))/g, ',');
    return intPart + (fracPart ? '.' + fracPart : '');
  }

  // rows: [[recipient, amount, memo], ...]
  // -> {count, totals:{ASSET:sum}, duplicates:[{key,rows:[i,j]}],
  //     repeatRecipients:[name], invalid:[i]}
  function summarizeBatch(rows) {
    // Null-prototype maps: a recipient literally named "__proto__" or
    // "constructor" must not vanish into Object.prototype.
    var totals = Object.create(null), seen = Object.create(null),
        duplicates = [], invalid = [];
    var recipientCount = Object.create(null);
    var exactTotals = Object.create(null);
    if (!Array.isArray(rows)) rows = [];
    rows.forEach(function (r, i) {
      if (!Array.isArray(r)) { invalid.push(i); return; }
      var to = String(r[0] || '').trim(), amt = String(r[1] || '').trim(),
          memo = String(r[2] || '').trim();
      if (!to && !amt) return; // blank row: not counted, not invalid
      var parsed = parseAmount(amt);
      if (!to || !parsed) { invalid.push(i); return; }
      totals[parsed.asset] = (totals[parsed.asset] || 0) + parsed.value;
      exactTotals[parsed.asset] = addDecimal(exactTotals[parsed.asset], parsed.decimal);
      recipientCount[to.toLowerCase()] = (recipientCount[to.toLowerCase()] || 0) + 1;
      // Exact duplicate = same recipient + same value/asset + same memo.
      // Amount compared by value so "2,500 USDT" == "2500 USDT".
      var key = JSON.stringify([to.toLowerCase(), parsed.decimal, parsed.asset, memo.toLowerCase()]);
      if (seen[key]) duplicates.push({ key: key, rows: [seen[key].row, i], recipient: to, amount: amt });
      else seen[key] = { row: i };
    });
    var repeatRecipients = Object.keys(recipientCount).filter(function (k) {
      return recipientCount[k] > 1;
    });
    var count = rows.filter(function (r, i) {
      return Array.isArray(r) && String(r[0] || '').trim() &&
        parseAmount(String(r[1] || '')) && invalid.indexOf(i) < 0;
    }).length;
    return {
      count: count, totals: totals, duplicates: duplicates,
      repeatRecipients: repeatRecipients, invalid: invalid,
      totalText: Object.keys(exactTotals).sort().map(function (a) {
        return formatDecimal(exactTotals[a]) + (a ? ' ' + a : '');
      }).join(' + ')
    };
  }

  var api = { parseAmount: parseAmount, summarizeBatch: summarizeBatch };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  global.ShieldLensPayroll = api;
})(typeof window !== 'undefined' ? window : globalThis);
