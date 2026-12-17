/*
 * ShieldLens payment-request links — zero dependencies, browser + Node.
 *
 * Turns a *strictly validated* AnomaPay Pay Address into a shareable
 * request link:
 *   https://…/shieldlens-anomapay/#pay=<PayAddress>&amount=100%20USDT&memo=…
 *
 * The request lives in the URL *fragment* (#…), not the query string:
 * fragments are never sent to the server, so amount/memo/address stay
 * out of server and CDN logs. Anyone holding the link can still read
 * it, though — a payment link is a disclosure to its holder, so share
 * it privately, exactly like the Pay Address itself.
 *
 * A link only *requests*; opening one never moves funds and this page
 * cannot pay. Paying happens in AnomaPay with the recipient address.
 */
(function (global) {
  'use strict';

  var MAX_AMOUNT = 100, MAX_MEMO = 200, MAX_LINK = 2000;

  // Strict validator: browser global, or sibling module in Node.
  function payModule() {
    if (global.ShieldLensPay) return global.ShieldLensPay;
    if (typeof require !== 'undefined') {
      try { return require('./pay-address.js'); } catch (e) { /* fall through */ }
    }
    return null;
  }
  function isStrict(addr) {
    var m = payModule();
    return !!(m && typeof addr === 'string' && m.isStrictlyValidPayAddress(addr.trim()));
  }

  // "2,500 USDT" / "100" -> normalized "2500 USDT" / "100", else null.
  // Same acceptance shape as payroll-check parseAmount, kept standalone
  // so this module has no load-order dependency in the browser.
  function normalizeAmount(s) {
    if (typeof s !== 'string' || s.length > MAX_AMOUNT) return null;
    // Proper thousands grouping only: "2,50" must not become 250.
    var m = s.trim().match(/^([0-9]{1,3}(?:,[0-9]{3})+|[0-9]+)(?:\.([0-9]+))?\s*([A-Za-z][A-Za-z0-9]{0,11})?$/);
    if (!m) return null;
    var intPart = m[1].replace(/,/g, '').replace(/^0+(?=\d)/, '');
    if (intPart === '0' && !(m[2] || '').replace(/0+$/, '')) return null;
    // Keep the user's decimal text (minus grouping commas) instead of
    // reformatting through float, so "0.10" does not become "0.1" in a
    // request the payer is asked to match exactly.
    var num = intPart + (m[2] ? '.' + m[2] : '');
    return num + (m[3] ? ' ' + m[3].toUpperCase() : '');
  }

  // {baseUrl, payAddress, amount?, memo?} -> link string.
  // Throws on an address that is not strictly valid: a request link to
  // a crafted off-curve address must never be minted by this tool.
  function buildPaymentLink(opts) {
    opts = opts || {};
    var addr = typeof opts.payAddress === 'string' ? opts.payAddress.trim() : '';
    if (!isStrict(addr)) {
      throw new Error('Pay Address is not strictly valid (format + CRC32 + real secp256k1 keys) — refusing to build a payment link');
    }
    var base = typeof opts.baseUrl === 'string' && opts.baseUrl
      ? opts.baseUrl.split('#')[0] : '';
    if (base && !/^https?:\/\/[^\s]+$/i.test(base)) throw new Error('baseUrl must be http(s)');
    var parts = ['pay=' + encodeURIComponent(addr)];
    if (opts.amount !== undefined && opts.amount !== '') {
      var amt = normalizeAmount(opts.amount);
      if (!amt) throw new Error('amount must be a positive number, optionally with an asset (e.g. "100 USDT")');
      parts.push('amount=' + encodeURIComponent(amt));
    }
    if (opts.memo !== undefined && opts.memo !== '') {
      if (typeof opts.memo !== 'string' || opts.memo.length > MAX_MEMO) {
        throw new Error('memo must be a string of at most ' + MAX_MEMO + ' characters');
      }
      try { parts.push('memo=' + encodeURIComponent(opts.memo)); }
      catch (e) { // lone surrogates make encodeURIComponent throw URIError
        throw new Error('memo contains characters that cannot be encoded in a link');
      }
    }
    var link = base + '#' + parts.join('&');
    if (link.length > MAX_LINK) throw new Error('payment link too long');
    return link;
  }

  // Accepts a full URL or a bare "#pay=…" fragment. Never throws.
  // -> {payAddress, amount, memo, addressStrict} | null
  // A well-formed request to a non-strict address still parses (so the
  // UI can warn "do not pay"), with addressStrict=false.
  function parsePaymentLink(input) {
    try {
      if (typeof input !== 'string' || input.length > MAX_LINK) return null;
      var hash = input.indexOf('#');
      if (hash < 0) return null;
      var frag = input.slice(hash + 1);
      if (!frag) return null;
      var params = new URLSearchParams(frag);
      var addr = params.get('pay');
      if (!addr || addr.length > 300) return null;
      addr = addr.trim();
      // Duplicate keys: URLSearchParams.get takes the first; a second
      // pay=/amount= is a smuggling attempt, reject the whole link.
      if (params.getAll('pay').length > 1 ||
          params.getAll('amount').length > 1 ||
          params.getAll('memo').length > 1) return null;
      // Unknown parameters (e.g. &redirect=…) are not part of the
      // format; reject instead of silently ignoring smuggled fields.
      for (var k of params.keys()) {
        if (k !== 'pay' && k !== 'amount' && k !== 'memo') return null;
      }
      var amount = params.get('amount');
      if (amount !== null) {
        amount = normalizeAmount(amount);
        if (!amount) return null;
      }
      var memo = params.get('memo');
      if (memo !== null && memo.length > MAX_MEMO) return null;
      return {
        payAddress: addr,
        amount: amount || '',
        memo: memo || '',
        addressStrict: isStrict(addr)
      };
    } catch (e) { return null; }
  }

  var api = {
    buildPaymentLink: buildPaymentLink,
    parsePaymentLink: parsePaymentLink,
    normalizeAmount: normalizeAmount
  };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  global.ShieldLensPayLink = api;
})(typeof window !== 'undefined' ? window : globalThis);
