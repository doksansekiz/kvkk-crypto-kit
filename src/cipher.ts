import crypto from "node:crypto";
import { normalizeKey } from "./keys.js";
import type { DecryptOptions, EncryptOptions, KeyRing } from "./types.js";

const ALGORITHM = "aes-256-gcm";
const IV_LENGTH = 12;
const FORMAT_VERSION = "v1";

function toAadBuffer(aad?: string | Buffer): Buffer | undefined {
  if (aad === undefined) return undefined;
  return Buffer.isBuffer(aad) ? aad : Buffer.from(aad, "utf8");
}

/**
 * Encrypts a single field with AES-256-GCM using a 32-byte key.
 * Output format: `v1:<keyId>:<ivHex>:<authTagHex>:<cipherHex>`
 */
export function encryptField(
  plaintext: string,
  keyOrSecret: string | Buffer,
  options: EncryptOptions & { keyId?: string } = {}
): string {
  const keyId = (options.keyId ?? "k1").replace(/[^a-zA-Z0-9_-]/g, "");
  if (!keyId) {
    throw new Error("keyId must be non-empty.");
  }
  const key = normalizeKey(keyOrSecret);
  const iv = crypto.randomBytes(IV_LENGTH);
  const cipher = crypto.createCipheriv(ALGORITHM, key, iv);
  const aad = toAadBuffer(options.associatedData);
  if (aad) cipher.setAAD(aad);

  const encrypted = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return `${FORMAT_VERSION}:${keyId}:${iv.toString("hex")}:${authTag.toString("hex")}:${encrypted.toString("hex")}`;
}

/**
 * Decrypts a versioned AES-256-GCM field payload.
 */
export function decryptField(
  payload: string,
  keyResolver: string | Buffer | ((keyId: string) => string | Buffer | undefined),
  options: DecryptOptions = {}
): string {
  const parts = payload.split(":");
  if (parts.length !== 5 || parts[0] !== FORMAT_VERSION) {
    throw new Error("Invalid encrypted field payload format.");
  }

  const [, keyId, ivHex, tagHex, dataHex] = parts;
  const resolved = typeof keyResolver === "function" ? keyResolver(keyId) : keyResolver;
  if (!resolved) {
    throw new Error(`No decryption key registered for keyId "${keyId}".`);
  }

  const key = normalizeKey(resolved);
  const iv = Buffer.from(ivHex, "hex");
  const authTag = Buffer.from(tagHex, "hex");
  const encrypted = Buffer.from(dataHex, "hex");

  const decipher = crypto.createDecipheriv(ALGORITHM, key, iv);
  decipher.setAuthTag(authTag);
  const aad = toAadBuffer(options.associatedData);
  if (aad) decipher.setAAD(aad);

  const decrypted = Buffer.concat([decipher.update(encrypted), decipher.final()]);
  return decrypted.toString("utf8");
}

/**
 * Stateful field cipher supporting seamless multi-key rotation.
 */
export class FieldCipher {
  private readonly activeKeyId: string;
  private readonly keys = new Map<string, Buffer>();

  constructor(ring: KeyRing) {
    const activeId = ring.activeKeyId.trim();
    if (!activeId || !ring.keys[activeId]) {
      throw new Error("KeyRing must define an activeKeyId present in keys.");
    }
    for (const [id, secret] of Object.entries(ring.keys)) {
      const cleanId = id.replace(/[^a-zA-Z0-9_-]/g, "");
      if (!cleanId) {
        throw new Error(`Invalid keyId "${id}".`);
      }
      this.keys.set(cleanId, normalizeKey(secret));
    }
    this.activeKeyId = activeId;
  }

  encrypt(plaintext: string, options: EncryptOptions = {}): string {
    const key = this.keys.get(this.activeKeyId)!;
    return encryptField(plaintext, key, { ...options, keyId: this.activeKeyId });
  }

  decrypt(payload: string, options: DecryptOptions = {}): string {
    return decryptField(payload, (keyId) => this.keys.get(keyId), options);
  }

  /**
   * Re-encrypts an existing ciphertext under the current activeKeyId.
   */
  rotate(payload: string, options: EncryptOptions & DecryptOptions = {}): string {
    const plaintext = this.decrypt(payload, options);
    return this.encrypt(plaintext, options);
  }
}
