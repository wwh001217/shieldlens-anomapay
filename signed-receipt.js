/*
 * ShieldLens signed selective-disclosure receipts — zero dependencies,
 * browser + Node (WebCrypto).
 *
 * A v1 receipt only proved internal consistency: anyone can fabricate
 * one. A v2 receipt is additionally signed by an issuer key
 * (Ed25519 via WebCrypto; ECDSA P-256 fallback where Ed25519 is
 * unavailable), so an auditor can tell *who issued it* — provided the
 * issuer fingerprint was verified out of band. A signature does NOT
 * prove the payment happened onchain or was delivered; the commitment
 * still has to be compared against the onchain record.
 *
 * Signing input is domain-separated and array-encoded, so field
 * boundaries cannot be shifted to forge a different receipt with the
 * same signed bytes:
 *   "shieldlens/receipt/v2|" + JSON.stringify([type, version,
 *     recipient, amount, memo, salt, commitment, issuedAt,
 *     issuerName, issuerAlg, issuerPublicKey])
 */
(function (global) {
  'use strict';

  var TYPE = 'shieldlens-selective-disclosure';
  var MAX_FIELD = 500;      // recipient/amount/memo/salt/commitment caps
  var MAX_NAME = 100;
  var enc = new TextEncoder();

  function subtle() {
    var c = global.crypto;
    if (!c || !c.subtle) throw new Error('WebCrypto unavailable (needs a secure context)');
    return c.subtle;
  }

  function b64urlEncode(bytes) {
    var bin = '';
    bytes.forEach(function (b) { bin += String.fromCharCode(b); });
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }
  // Strict base64url: rejects padding, whitespace and foreign alphabets
  // instead of silently ignoring them (atob is lenient about some).
  function b64urlDecode(s, maxLen) {
    if (typeof s !== 'string' || !/^[A-Za-z0-9_-]+$/.test(s)) return null;
    if (s.length > Math.ceil((maxLen || 512) * 4 / 3) + 4) return null;
    try {
      var b64 = s.replace(/-/g, '+').replace(/_/g, '/');
      while (b64.length % 4) b64 += '=';
      var bin = atob(b64);
      var out = new Uint8Array(bin.length);
      for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
      // Re-encode must round-trip, else the input had non-canonical bits.
      if (b64urlEncode(out) !== s) return null;
      return out;
    } catch (e) { return null; }
  }

  function hex(bytes) {
    return Array.prototype.map.call(bytes, function (b) {
      return b.toString(16).padStart(2, '0');
    }).join('');
  }

  async function sha256Hex(s) {
    var h = await subtle().digest('SHA-256', enc.encode(s));
    return hex(new Uint8Array(h));
  }

  // Same commitment construction as the demo page (v1 receipts included).
  function commitmentOf(r) {
    return sha256Hex('shieldlens/v1|' +
      JSON.stringify([r.recipient, r.amount, r.memo || '', r.salt]));
  }

  async function fingerprint(publicKeyBytes) {
    var h = await subtle().digest('SHA-256', publicKeyBytes);
    return hex(new Uint8Array(h));
  }
  // "ab12 cd34 …" grouping for out-of-band comparison by humans.
  function formatFingerprint(fp) {
    return String(fp).slice(0, 32).replace(/(.{4})/g, '$1 ').trim();
  }

  var ALGS = {
    'Ed25519': {
      gen: { name: 'Ed25519' }, sign: { name: 'Ed25519' },
      importPub: { name: 'Ed25519' }, pubLen: 32, sigLen: 64
    },
    'ECDSA-P256-SHA256': {
      gen: { name: 'ECDSA', namedCurve: 'P-256' },
      sign: { name: 'ECDSA', hash: 'SHA-256' },
      importPub: { name: 'ECDSA', namedCurve: 'P-256' }, pubLen: 65, sigLen: 64
    }
  };

  // Issuer keypair. Private key is non-extractable: it can sign in this
  // page/process but cannot be exported, stored or exfiltrated as bytes.
  // That also means it dies with the session — a production issuer needs
  // a backed-up key whose fingerprint is published out of band.
  async function generateIssuerKey() {
    try {
      var kp = await subtle().generateKey(ALGS['Ed25519'].gen, false, ['sign', 'verify']);
      return { alg: 'Ed25519', keyPair: kp };
    } catch (e) { /* older browser without Ed25519: fall back, labelled */ }
    var kp2 = await subtle().generateKey(
      ALGS['ECDSA-P256-SHA256'].gen, false, ['sign', 'verify']);
    return { alg: 'ECDSA-P256-SHA256', keyPair: kp2 };
  }

  async function issuerInfo(issuer, name) {
    var raw = new Uint8Array(await subtle().exportKey('raw', issuer.keyPair.publicKey));
    return {
      name: String(name || '').slice(0, MAX_NAME),
      alg: issuer.alg,
      publicKey: b64urlEncode(raw),
      fingerprint: await fingerprint(raw)
    };
  }

  function signingBytes(r) {
    return enc.encode('shieldlens/receipt/v2|' + JSON.stringify([
      r.type, r.version, r.recipient, r.amount, r.memo || '', r.salt,
      r.commitment, r.issuedAt, r.issuer.name, r.issuer.alg, r.issuer.publicKey
    ]));
  }

  function checkFields(r) {
    if (!r || typeof r !== 'object' || Array.isArray(r)) return 'not an object';
    var fields = ['recipient', 'amount', 'salt', 'commitment'];
    for (var i = 0; i < fields.length; i++) {
      var v = r[fields[i]];
      if (typeof v !== 'string' || !v || v.length > MAX_FIELD) {
        return 'missing/oversized ' + fields[i];
      }
    }
    if (r.memo !== undefined &&
        (typeof r.memo !== 'string' || r.memo.length > MAX_FIELD)) return 'bad memo';
    // Amount must be a positive decimal (proper grouping only), not
    // "-999 USDT" / "abc1": a signed receipt for a nonsense amount
    // must never verify as ok.
    var am = r.amount.trim().match(
      /^([0-9]{1,3}(?:,[0-9]{3})+|[0-9]+)(?:\.([0-9]+))?\s*([A-Za-z][A-Za-z0-9]{0,11})?$/);
    if (!am || (am[1].replace(/,/g, '').replace(/^0+(?=\d)/, '') === '0' &&
        !(am[2] || '').replace(/0+$/, ''))) return 'amount is not a positive number';
    if (!/^[0-9a-f]{32,128}$/i.test(r.salt)) return 'salt is not hex';
    if (!/^0x[0-9a-f]{64}$/i.test(r.commitment.trim())) return 'commitment is not 0x + sha256 hex';
    return null;
  }

  // fields: {recipient, amount, memo, salt, commitment}
  // issuer: result of generateIssuerKey(); name: human label (untrusted
  // until the fingerprint is checked out of band).
  var VERIFY_TEXT = 'commitment == 0x+sha256("shieldlens/v1|"+JSON.stringify([recipient,amount,memo,salt])); ' +
    'signature is issuer.alg over "shieldlens/receipt/v2|"+JSON.stringify([type,version,recipient,amount,memo,salt,commitment,issuedAt,issuer.name,issuer.alg,issuer.publicKey]); ' +
    'trust the issuer only if issuer.fingerprint matches a fingerprint obtained out of band; ' +
    'a signed receipt proves who issued it, not that payment was delivered — compare commitment against the onchain record';

  async function signReceipt(fields, issuer, name, issuedAt) {
    var err = checkFields(fields);
    if (err) throw new Error('cannot sign receipt: ' + err);
    if (issuedAt !== undefined &&
        (typeof issuedAt !== 'string' || issuedAt.length > 64 ||
         isNaN(Date.parse(issuedAt)))) {
      throw new Error('cannot sign receipt: issuedAt must be an ISO date string');
    }
    // Never sign a commitment that does not match the fields: the
    // resulting receipt could only ever fail verification.
    var expect = '0x' + await commitmentOf(fields);
    if (expect !== fields.commitment.trim().toLowerCase()) {
      throw new Error('cannot sign receipt: commitment does not match fields');
    }
    var info = await issuerInfo(issuer, name);
    var receipt = {
      type: TYPE, version: 2,
      recipient: fields.recipient, amount: fields.amount,
      memo: fields.memo || '', salt: fields.salt,
      commitment: fields.commitment.trim().toLowerCase(),
      issuedAt: issuedAt || new Date().toISOString(),
      issuer: info,
      verify: VERIFY_TEXT
    };
    var sig = await subtle().sign(
      ALGS[issuer.alg].sign, issuer.keyPair.privateKey, signingBytes(receipt));
    receipt.signature = b64urlEncode(new Uint8Array(sig));
    return receipt;
  }

  // Never throws on hostile input. Returns:
  // {ok, commitmentOk, signatureOk (true|false|null=unsigned v1),
  //  fingerprint, issuerName, alg, errors[]}
  async function verifyReceipt(r) {
    var out = { ok: false, commitmentOk: false, consistencyOk: false,
                signatureOk: null,
                fingerprint: null, issuerName: null, alg: null, errors: [] };
    try {
      var err = checkFields(r);
      if (err) { out.errors.push(err); return out; }
      if (r.type !== undefined && r.type !== TYPE) {
        out.errors.push('unknown receipt type'); return out;
      }
      // Unknown fields are rejected, not ignored: a genuine receipt
      // must not be dressable with paid:true / txHash / a rewritten
      // verify note that the signature never covered.
      var allowed = ['type', 'version', 'recipient', 'amount', 'memo',
        'salt', 'commitment', 'issuedAt', 'issuer', 'verify', 'signature'];
      for (var key in r) {
        if (allowed.indexOf(key) < 0) {
          out.errors.push('unknown field: ' + key); return out;
        }
      }
      if (r.verify !== undefined && r.verify !== VERIFY_TEXT) {
        out.errors.push('verify note was altered'); return out;
      }
      var again = '0x' + await commitmentOf(r);
      out.commitmentOk = again === r.commitment.trim().toLowerCase();
      out.consistencyOk = out.commitmentOk;
      if (!out.commitmentOk) out.errors.push('commitment mismatch (altered receipt)');

      if (r.version === 1 || (r.signature === undefined && r.issuer === undefined)) {
        out.errors.push('unsigned v1 receipt: anyone can fabricate a self-consistent one');
        // ok stays false: consistency is not authenticity. API
        // consumers checking only .ok must not accept a downgrade.
        out.ok = false;
        return out;
      }
      if (r.version !== 2) { out.errors.push('unsupported receipt version'); return out; }
      var iss = r.issuer;
      if (!iss || typeof iss !== 'object' ||
          typeof iss.name !== 'string' || iss.name.length > MAX_NAME ||
          !ALGS[iss.alg] || typeof r.issuedAt !== 'string' ||
          !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/.test(r.issuedAt) ||
          isNaN(Date.parse(r.issuedAt)) || r.issuedAt.length > 64 ||
          Date.parse(r.issuedAt) > Date.now() + 300000) {
        out.errors.push('missing/malformed issuer or issuedAt'); return out;
      }
      var spec = ALGS[iss.alg];
      var pub = b64urlDecode(iss.publicKey, spec.pubLen);
      var sig = b64urlDecode(r.signature, spec.sigLen);
      if (!pub || pub.length !== spec.pubLen) { out.errors.push('bad issuer public key'); return out; }
      if (!sig || sig.length !== spec.sigLen) { out.errors.push('bad signature encoding'); return out; }
      out.alg = iss.alg; out.issuerName = iss.name;
      out.fingerprint = await fingerprint(pub);
      if (iss.fingerprint !== undefined && iss.fingerprint !== out.fingerprint) {
        out.errors.push('issuer fingerprint field does not match public key');
        out.signatureOk = false; return out;
      }
      var key = await subtle().importKey('raw', pub, spec.importPub, false, ['verify']);
      out.signatureOk = await subtle().verify(spec.sign, key, sig, signingBytes(r));
      if (!out.signatureOk) out.errors.push('signature invalid (altered after signing, or wrong issuer key)');
      out.ok = out.commitmentOk && out.signatureOk === true;
      return out;
    } catch (e) {
      out.errors.push('verification error: ' + (e && e.message ? e.message : 'unknown'));
      return out;
    }
  }

  var api = {
    TYPE: TYPE,
    generateIssuerKey: generateIssuerKey,
    issuerInfo: issuerInfo,
    signReceipt: signReceipt,
    verifyReceipt: verifyReceipt,
    commitmentOf: commitmentOf,
    fingerprint: fingerprint,
    formatFingerprint: formatFingerprint,
    b64urlEncode: b64urlEncode,
    b64urlDecode: b64urlDecode
  };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  global.ShieldLensReceipt = api;
})(typeof window !== 'undefined' ? window : globalThis);
