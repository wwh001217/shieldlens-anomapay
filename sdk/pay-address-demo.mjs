// ShieldLens B-level integration: real AnomaPay Pay Address via @anomaorg/anoma-app-sdk.
// Zero funds, no signing, no network. Private keys never printed or persisted.
import {
  createUserKeyring,
  getPayAddressFromKeyring,
  isValidPayAddress,
  decodePayAddress,
  encodePayAddress,
  PAY_ADDRESS_BYTE_LENGTH,
} from "@anomaorg/anoma-app-sdk";

// Note: initSdk() (WASM ARM bindings) is only needed for proving/resource
// operations; keyring + Pay Address derivation is pure JS and runs offline.
// Ephemeral keyring (random seed inside SDK). Discarded at process exit.
const keyring = createUserKeyring();
const payAddress = getPayAddressFromKeyring(keyring);

const decoded = decodePayAddress(payAddress);
// 33+33+33+32 key bytes + 4 CRC32 = 135 raw bytes (base58-encoded string).
const rawByteLength =
  Object.values(decoded).reduce((n, b) => n + b.length, 0) + 4;
const roundtrip = encodePayAddress(decoded);

// Tamper one character in the middle: checksum/validation must reject it.
const i = Math.floor(payAddress.length / 2);
const tampered =
  payAddress.slice(0, i) + (payAddress[i] === "A" ? "B" : "A") + payAddress.slice(i + 1);

const checks = {
  payAddress,
  encodedLength: payAddress.length,
  rawByteLength,
  expectedByteLength: PAY_ADDRESS_BYTE_LENGTH,
  isValid: isValidPayAddress(payAddress),
  roundtripMatches: roundtrip === payAddress,
  tamperedIsValid: isValidPayAddress(tampered),
  garbageIsValid: isValidPayAddress("alice.pay"),
};

console.log(JSON.stringify(checks, null, 2));

const ok =
  checks.rawByteLength === PAY_ADDRESS_BYTE_LENGTH &&
  checks.isValid &&
  checks.roundtripMatches &&
  !checks.tamperedIsValid &&
  !checks.garbageIsValid;
if (!ok) process.exit(1);
console.log("OK: real Pay Address generated and validated locally, zero funds.");
