/** ShieldLens Pay Address module (see docs/API.md). Demo keys only. */
export interface DecodedPayAddress {
  authorityPublicKey: Uint8Array;
  discoveryPublicKey: Uint8Array;
  encryptionPublicKey: Uint8Array;
  nullifierKeyCommitment: Uint8Array;
  crc32: number;
}
export declare const PAY_ADDRESS_BYTE_LENGTH: 135;
export declare function crc32(bytes: ArrayLike<number>): number;
export declare function base58Encode(bytes: ArrayLike<number>): string;
export declare function base58Decode(str: string): number[] | null;
export declare function secp256k1PublicKey(privateKey: Uint8Array): Uint8Array;
export declare function encodePayAddress(keys: Omit<DecodedPayAddress, 'crc32'>): string;
export declare function decodePayAddress(str: string): DecodedPayAddress | null;
/** SDK-parity check: length + CRC32 only. */
export declare function isValidPayAddress(str: string): boolean;
export declare function isOnCurvePublicKey(pub: Uint8Array): boolean;
/** Format-valid and all public keys are real secp256k1 points. */
export declare function isStrictlyValidPayAddress(str: string): boolean;
/** Fresh ephemeral address; private keys never returned. Demo only. */
export declare function generatePayAddress(): Promise<string>;
