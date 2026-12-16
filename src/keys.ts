import crypto from "node:crypto";

/**
 * Normalizes a secret into a 32-byte AES-256 key.
 * Accepts:
 * - 32-byte Buffer
 * - 64-character hex string
 * - 44-character base64 string decoding to 32 bytes
 * - Arbitrary string secret of at least 32 characters (hashed via SHA-256)
 */
export function normalizeKey(raw: string | Buffer): Buffer {
  if (Buffer.isBuffer(raw)) {
    if (raw.length < 32) {
      throw new Error("Encryption key buffer must be at least 32 bytes.");
    }
    return raw.length === 32 ? Buffer.from(raw) : crypto.createHash("sha256").update(raw).digest();
  }

  const trimmed = raw.trim();
  if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
    return Buffer.from(trimmed, "hex");
  }

  if (/^[A-Za-z0-9+/=]{43,44}$/.test(trimmed)) {
    const decoded = Buffer.from(trimmed, "base64");
    if (decoded.length === 32) {
      return decoded;
    }
  }

  if (trimmed.length < 32) {
    throw new Error("Encryption key must be at least 32 characters long.");
  }

  return crypto.createHash("sha256").update(trimmed, "utf8").digest();
}

/**
 * Derives an isolated 32-byte cryptographic subkey from a master key using HKDF-SHA256.
 */
export function deriveSubKey(masterKey: string | Buffer, purpose: string): Buffer {
  const ikm = normalizeKey(masterKey);
  const info = Buffer.from(`kvkk-crypto-kit:${purpose}`, "utf8");
  const salt = Buffer.from("doksansekiz-hkdf-v1", "utf8");
  return Buffer.from(crypto.hkdfSync("sha256", ikm, salt, info, 32));
}
