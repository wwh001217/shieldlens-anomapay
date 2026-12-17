/*
 * ShieldLens Pay Address module — browser-native, zero dependencies.
 *
 * Generates and validates REAL AnomaPay Pay Addresses (135 bytes, base58,
 * CRC32) using the same key derivation as @anomaorg/anoma-app-sdk 2.0.1
 * `createUserKeyring()` with no seed:
 *   privateKey = HMAC-SHA256(key = 32 random bytes, message = "")
 *   authority/discovery/encryption public keys = compressed secp256k1
 *   nullifierKeyCommitment = SHA-256(nullifier private key)
 * Cross-validated against the official SDK in tests/pay-address.test.mjs
 * (SDK isValidPayAddress + decodePayAddress must accept our output and
 * recover identical public keys). Private keys are ephemeral: generated
 * in-memory, never stored, never sent anywhere, overwritten after use
 * (best-effort: JS/WebCrypto copies cannot be guaranteed erased).
 * The secp256k1 implementation is not constant-time and not audited —
 * demo key generation only, never for production keys.
 * Do NOT use a generated address to receive real funds — there is no
 * backup of the keys, by design.
 */
(function (global) {
  'use strict';

  var B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
  var PAY_ADDRESS_BYTE_LENGTH = 135;

  var CRC_TABLE = (function () {
    var t = [];
    for (var n = 0; n < 256; n++) {
      var c = n;
      for (var k = 0; k < 8; k++) c = c & 1 ? 0xEDB88320 ^ (c >>> 1) : c >>> 1;
      t[n] = c >>> 0;
    }
    return t;
  })();

  function crc32(bytes) {
    var c = 0xFFFFFFFF;
    for (var i = 0; i < bytes.length; i++) c = CRC_TABLE[(c ^ bytes[i]) & 0xFF] ^ (c >>> 8);
    return (c ^ 0xFFFFFFFF) >>> 0;
  }

  function base58Encode(bytes) {
    var zeros = 0;
    while (zeros < bytes.length && bytes[zeros] === 0) zeros++;
    var digits = [0];
    for (var i = zeros; i < bytes.length; i++) {
      var carry = bytes[i];
      for (var j = 0; j < digits.length; j++) {
        carry += digits[j] << 8;
        digits[j] = carry % 58;
        carry = (carry / 58) | 0;
      }
      while (carry) { digits.push(carry % 58); carry = (carry / 58) | 0; }
    }
    var out = '';
    for (var z = 0; z < zeros; z++) out += '1';
    if (!(bytes.length === zeros)) {
      for (var d = digits.length - 1; d >= 0; d--) out += B58[digits[d]];
    }
    return out;
  }

  function base58Decode(str) {
    // Cap: decoding is O(n^2); an uncapped exported primitive is a
    // tab-freeze waiting for a hostile paste.
    if (typeof str !== 'string' || str.length === 0 || str.length > 1000) return null;
    var zeros = 0;
    while (zeros < str.length && str[zeros] === '1') zeros++;
    var bytes = [0];
    for (var i = zeros; i < str.length; i++) {
      var v = B58.indexOf(str[i]);
      if (v < 0) return null;
      var carry = v;
      for (var j = 0; j < bytes.length; j++) {
        carry += bytes[j] * 58;
        bytes[j] = carry & 0xFF;
        carry >>= 8;
      }
      while (carry) { bytes.push(carry & 0xFF); carry >>= 8; }
    }
    var out = [];
    for (var z = 0; z < zeros; z++) out.push(0);
    if (!(str.length === zeros)) {
      for (var b = bytes.length - 1; b >= 0; b--) out.push(bytes[b]);
    }
    return out;
  }

  // ---- secp256k1 (Jacobian coordinates, BigInt) ----
  var P = BigInt('0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F');
  var N = BigInt('0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141');
  var GX = BigInt('0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798');
  var GY = BigInt('0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8');

  function mod(a) { var r = a % P; return r >= 0n ? r : r + P; }
  function modInv(a) {
    var base = mod(a);
    if (base === 0n) throw new Error('modInv(0)');
    var e = P - 2n, result = 1n;
    while (e > 0n) {
      if (e & 1n) result = (result * base) % P;
      base = (base * base) % P;
      e >>= 1n;
    }
    return result;
  }
  // Jacobian point [X, Y, Z]; Z = 0 is infinity.
  function pointDouble(pt) {
    var X = pt[0], Y = pt[1], Z = pt[2];
    if (Z === 0n || Y === 0n) return [0n, 1n, 0n];
    var YY = mod(Y * Y), S = mod(4n * X * YY), M = mod(3n * X * X);
    var X2 = mod(M * M - 2n * S);
    var Y2 = mod(M * mod(S - X2) - 8n * YY * YY);
    return [X2, Y2, mod(2n * Y * Z)];
  }
  function pointAddAffine(pt, ax, ay) {
    var X1 = pt[0], Y1 = pt[1], Z1 = pt[2];
    if (Z1 === 0n) return [ax, ay, 1n];
    var Z1Z1 = mod(Z1 * Z1);
    var U2 = mod(ax * Z1Z1), S2 = mod(ay * Z1 * Z1Z1);
    var H = mod(U2 - X1);
    if (H === 0n) {
      if (mod(S2 - Y1) === 0n) return pointDouble(pt);
      return [0n, 1n, 0n];
    }
    var HH = mod(H * H), I = mod(4n * HH), J = mod(H * I);
    var r = mod(2n * mod(S2 - Y1)), V = mod(X1 * I);
    var X3 = mod(r * r - J - 2n * V);
    var Y3 = mod(r * mod(V - X3) - 2n * Y1 * J);
    // add-2007-bl with Z2 = 1: Z3 = ((Z1+1)^2 - Z1Z1 - 1) * H = 2*Z1*H.
    // (An earlier revision had ((Z1+H)^2 - Z1Z1 - HH) * Z1 here, which is
    // wrong for every scalar >= 3; caught by known-vector tests k=2,3,N-1.)
    var Z3 = mod(2n * Z1 * H);
    return [X3, Y3, Z3];
  }
  function bytesToBigInt(bytes) {
    var n = 0n;
    for (var i = 0; i < bytes.length; i++) n = (n << 8n) | BigInt(bytes[i]);
    return n;
  }
  function bigIntTo32Bytes(n) {
    var out = new Uint8Array(32);
    for (var i = 31; i >= 0; i--) { out[i] = Number(n & 0xFFn); n >>= 8n; }
    return out;
  }
  /** Compressed secp256k1 public key (33 bytes) for a 32-byte private key. */
  function secp256k1PublicKey(privateKey) {
    if (!privateKey || privateKey.length !== 32) throw new Error('private key must be 32 bytes');
    var k = bytesToBigInt(privateKey);
    if (k === 0n || k >= N) throw new Error('private key out of range');
    var result = [0n, 1n, 0n];
    for (var bit = 255; bit >= 0; bit--) {
      result = pointDouble(result);
      if ((k >> BigInt(bit)) & 1n) result = pointAddAffine(result, GX, GY);
    }
    var zInv = modInv(result[2]);
    var zInv2 = mod(zInv * zInv);
    var x = mod(result[0] * zInv2);
    var y = mod(result[1] * zInv2 * zInv);
    var out = new Uint8Array(33);
    out[0] = (y & 1n) ? 0x03 : 0x02;
    out.set(bigIntTo32Bytes(x), 1);
    return out;
  }

  function concatBytes(parts) {
    var len = 0, i;
    for (i = 0; i < parts.length; i++) len += parts[i].length;
    var out = new Uint8Array(len), off = 0;
    for (i = 0; i < parts.length; i++) { out.set(parts[i], off); off += parts[i].length; }
    return out;
  }

  /** Encode public keys into a Pay Address string (same layout as the SDK). */
  function encodePayAddress(keys) {
    // Validate each segment, not just the total: 34+32+33+32 also sums to
    // 131 but shifts every field boundary.
    var want = [['authorityPublicKey', 33], ['discoveryPublicKey', 33],
      ['encryptionPublicKey', 33], ['nullifierKeyCommitment', 32]];
    for (var i = 0; i < want.length; i++) {
      var seg = keys && keys[want[i][0]];
      // Require real bytes: a 33-char string or [258,-1,2.9] would
      // otherwise silently encode as wrapped/truncated garbage.
      if (!(seg instanceof Uint8Array) || seg.length !== want[i][1]) {
        throw new Error(want[i][0] + ' must be a ' + want[i][1] + '-byte Uint8Array');
      }
    }
    var body = concatBytes([
      keys.authorityPublicKey, keys.discoveryPublicKey,
      keys.encryptionPublicKey, keys.nullifierKeyCommitment
    ]);
    var crc = crc32(body);
    var full = new Uint8Array(135);
    full.set(body, 0);
    full[131] = (crc >>> 24) & 0xFF; full[132] = (crc >>> 16) & 0xFF;
    full[133] = (crc >>> 8) & 0xFF; full[134] = crc & 0xFF;
    return base58Encode(full);
  }

  /** Decode + integrity-check a Pay Address. Returns null when invalid. */
  function decodePayAddress(str) {
    // No trim: SDK decodePayAddress rejects surrounding whitespace too
    // (the UI trims before calling). Length cap first: 135 bytes encode to
    // at most 185 base58 chars, and base58Decode is O(n^2) — an uncapped
    // paste of ~200k chars freezes the tab for >10s.
    if (typeof str !== 'string' || str.length > 185) return null;
    var bytes = base58Decode(str);
    if (!bytes || bytes.length !== PAY_ADDRESS_BYTE_LENGTH) return null;
    var stored = ((bytes[131] << 24) | (bytes[132] << 16) | (bytes[133] << 8) | bytes[134]) >>> 0;
    if (crc32(bytes.slice(0, 131)) !== stored) return null;
    var u8 = function (a, b) { return new Uint8Array(bytes.slice(a, b)); };
    return {
      authorityPublicKey: u8(0, 33),
      discoveryPublicKey: u8(33, 66),
      encryptionPublicKey: u8(66, 99),
      nullifierKeyCommitment: u8(99, 131),
      crc32: stored
    };
  }

  function isValidPayAddress(str) { return decodePayAddress(str) !== null; }

  // SDK isValidPayAddress checks only length + CRC32. A crafted address
  // with garbage "public keys" passes it. Strict validation additionally
  // requires each compressed key to be a real secp256k1 point:
  // prefix 02/03, x < p, and x^3+7 a quadratic residue mod p.
  function isOnCurvePublicKey(pub) {
    if (!pub || pub.length !== 33 || (pub[0] !== 2 && pub[0] !== 3)) return false;
    var x = bytesToBigInt(pub.slice(1));
    if (x >= P) return false;
    var rhs = mod(mod(x * x) * x + 7n);
    var e = (P - 1n) / 2n, base = rhs, r = 1n;
    while (e > 0n) {
      if (e & 1n) r = mod(r * base);
      base = mod(base * base);
      e >>= 1n;
    }
    return r === 1n;
  }

  /** Format-valid AND all three public keys are real curve points. */
  function isStrictlyValidPayAddress(str) {
    var d = decodePayAddress(str);
    return !!d && isOnCurvePublicKey(d.authorityPublicKey)
      && isOnCurvePublicKey(d.discoveryPublicKey)
      && isOnCurvePublicKey(d.encryptionPublicKey);
  }

  function randomBytes32() {
    var b = new Uint8Array(32);
    global.crypto.getRandomValues(b);
    return b;
  }

  // SDK createUserKeyring() with no seed: HMAC-SHA256(random32, "") per key.
  function derivePrivateKey() {
    var seed = randomBytes32();
    return global.crypto.subtle.importKey(
      'raw', seed, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']
    ).then(function (key) {
      seed.fill(0);
      return global.crypto.subtle.sign('HMAC', key, new Uint8Array(0));
    }, function (err) { seed.fill(0); throw err; }).then(function (sig) {
      var priv = new Uint8Array(sig);
      var k = bytesToBigInt(priv);
      if (k === 0n || k >= N) { priv.fill(0); return derivePrivateKey(); }
      return priv;
    });
  }

  /**
   * Generate a fresh, real-format Pay Address in the browser.
   * Returns only the public address; private keys never leave this function.
   */
  function generatePayAddress() {
    var derived = [];
    var track = function (p) {
      return p.then(function (k) { derived.push(k); return k; });
    };
    return Promise.all([track(derivePrivateKey()), track(derivePrivateKey()),
                        track(derivePrivateKey()), track(derivePrivateKey())])
      .catch(function (err) {
        derived.forEach(function (p) { p.fill(0); }); throw err;
      })
      .then(function (privs) {
        // Wipe on every path, including secp256k1PublicKey throwing.
        return global.crypto.subtle.digest('SHA-256', privs[3]).then(function (cnk) {
          try {
            return encodePayAddress({
              authorityPublicKey: secp256k1PublicKey(privs[0]),
              discoveryPublicKey: secp256k1PublicKey(privs[1]),
              encryptionPublicKey: secp256k1PublicKey(privs[2]),
              nullifierKeyCommitment: new Uint8Array(cnk)
            });
          } finally {
            privs.forEach(function (p) { p.fill(0); });
          }
        }, function (err) {
          privs.forEach(function (p) { p.fill(0); });
          throw err;
        });
      });
  }

  var api = {
    PAY_ADDRESS_BYTE_LENGTH: PAY_ADDRESS_BYTE_LENGTH,
    crc32: crc32,
    base58Encode: base58Encode,
    base58Decode: base58Decode,
    secp256k1PublicKey: secp256k1PublicKey,
    encodePayAddress: encodePayAddress,
    decodePayAddress: decodePayAddress,
    isValidPayAddress: isValidPayAddress,
    isOnCurvePublicKey: isOnCurvePublicKey,
    isStrictlyValidPayAddress: isStrictlyValidPayAddress,
    generatePayAddress: generatePayAddress
  };

  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  global.ShieldLensPay = api;
})(typeof window !== 'undefined' ? window : globalThis);
