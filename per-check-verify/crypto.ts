import { getPublicKey, getSharedSecret } from "@noble/secp256k1";
// @ts-ignore - noble v2 uses subpath exports with .js extension
import { gcm } from "@noble/ciphers/aes.js";
// @ts-ignore - noble v2 uses subpath exports with .js extension
import { sha256 } from "@noble/hashes/sha2.js";

/**
 * ECIES decrypt for the CRE oracle — ported VERBATIM from the SDK's
 * `immunity-sdk/src/storage/crypto.ts` (`decryptContext`), renamed to
 * `decryptAsOracle` to match the CRE-side role. Pure noble primitives only
 * (no `node:crypto`) so it runs unchanged in the CRE WASM/QuickJS sandbox.
 *
 * This is the exact inverse of the SDK's `encryptContext`. The wire format is
 * the one piece of code shared across the SDK↔CRE boundary, so it MUST stay
 * byte-identical — `test/roundtrip.test.ts` proves it against the real SDK.
 *
 * Decryption flow (inverse of encrypt):
 *   1. Unpack 0x || ephemeralPublic(33) || nonce(12) || ciphertext(tag included)
 *   2. ECDH(oraclePrivate, ephemeralPublic) → shared secret
 *   3. SHA-256(shared secret) → AES-256-GCM key  (plain SHA-256, NOT HKDF)
 *   4. AES-256-GCM decrypt → plaintext
 */

function hexToBytes(hex: string): Uint8Array {
  const clean = hex.replace("0x", "");
  const bytes = new Uint8Array(clean.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(clean.substring(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/**
 * Decrypt an ECIES-encrypted payload with the oracle's secp256k1 private key.
 * In production only the CRE oracle inside the TEE holds the privkey (it lives
 * in the Chainlink Vault DON, fetched via `getSecret`).
 */
export function decryptAsOracle(encryptedHex: string, privateKeyHex: string): string {
  const packed = hexToBytes(encryptedHex);

  const ephemeralPublic = packed.slice(0, 33);
  const nonce = packed.slice(33, 45);
  const ciphertext = packed.slice(45);

  const sharedSecret = getSharedSecret(hexToBytes(privateKeyHex), ephemeralPublic);
  const aesKey = sha256(sharedSecret);

  const decipher = gcm(aesKey, nonce);
  const decrypted = decipher.decrypt(ciphertext);

  return new TextDecoder().decode(decrypted);
}

/**
 * Derive the compressed (33-byte) public key from a private key. Used to report
 * the oracle pubkey for the SDK's `creOraclePublicKey` preset.
 */
export function getPublicKeyFromPrivate(privateKeyHex: string): string {
  const pub = getPublicKey(hexToBytes(privateKeyHex), true);
  return bytesToHex(pub);
}
