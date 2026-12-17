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
  function parseAmount(s) {
    if (typeof s !== 'string') return null;
    var m = s.trim().match(/^([0-9][0-9,]*(?:\.[0-9]+)?)\s*([A-Za-z][A-Za-z0-9]*)?$/);
    if (!m) return null;
    var value = parseFloat(m[1].replace(/,/g, ''));
    if (!isFinite(value) || value <= 0) return null;
    return { value: value, asset: (m[2] || '').toUpperCase() };
  }

  function fmt(n) {
    return n.toLocaleString('en-US', { maximumFractionDigits: 6 });
  }

  // rows: [[recipient, amount, memo], ...]
  // -> {count, totals:{ASSET:sum}, duplicates:[{key,rows:[i,j]}],
  //     repeatRecipients:[name], invalid:[i]}
  function summarizeBatch(rows) {
    var totals = {}, seen = {}, duplicates = [], invalid = [];
    var recipientCount = {};
    (rows || []).forEach(function (r, i) {
      var to = String(r[0] || '').trim(), amt = String(r[1] || '').trim(),
          memo = String(r[2] || '').trim();
      if (!to && !amt) return; // blank row: not counted, not invalid
      var parsed = parseAmount(amt);
      if (!to || !parsed) { invalid.push(i); return; }
      totals[parsed.asset] = (totals[parsed.asset] || 0) + parsed.value;
      recipientCount[to.toLowerCase()] = (recipientCount[to.toLowerCase()] || 0) + 1;
      // Exact duplicate = same recipient + same value/asset + same memo.
      // Amount compared by value so "2,500 USDT" == "2500 USDT".
      var key = [to.toLowerCase(), parsed.value, parsed.asset, memo.toLowerCase()].join('|');
      if (seen[key]) duplicates.push({ key: key, rows: [seen[key].row, i], recipient: to, amount: amt });
      else seen[key] = { row: i };
    });
    var repeatRecipients = Object.keys(recipientCount).filter(function (k) {
      return recipientCount[k] > 1;
    });
    var count = Object.keys(totals).length
      ? (rows || []).filter(function (r, i) {
          return String(r[0] || '').trim() && parseAmount(String(r[1] || '')) && invalid.indexOf(i) < 0;
        }).length
      : 0;
    return {
      count: count, totals: totals, duplicates: duplicates,
      repeatRecipients: repeatRecipients, invalid: invalid,
      totalText: Object.keys(totals).sort().map(function (a) {
        return fmt(totals[a]) + (a ? ' ' + a : '');
      }).join(' + ')
    };
  }

  var api = { parseAmount: parseAmount, summarizeBatch: summarizeBatch };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  global.ShieldLensPayroll = api;
})(typeof window !== 'undefined' ? window : globalThis);
