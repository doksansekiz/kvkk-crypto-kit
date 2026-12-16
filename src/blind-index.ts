import crypto from "node:crypto";
import { deriveSubKey } from "./keys.js";
import type { BlindIndexOptions } from "./types.js";

/**
 * Creates a deterministic HMAC-SHA256 blind index for searchable encrypted columns
 * using an HKDF-isolated subkey.
 */
export function createBlindIndex(
  value: string,
  masterKey: string | Buffer,
  options: BlindIndexOptions = {}
): string {
  const {
    purpose = "blind-index",
    stripWhitespace = true,
    uppercase = true,
    trim = true,
    bytes = 32,
  } = options;

  if (!Number.isInteger(bytes) || bytes < 16 || bytes > 32) {
    throw new RangeError("Blind index truncation bytes must be an integer between 16 and 32.");
  }

  let normalized = value;
  if (trim) normalized = normalized.trim();
  if (stripWhitespace) normalized = normalized.replace(/\s+/g, "");
  if (uppercase) normalized = normalized.toUpperCase();

  const subKey = deriveSubKey(masterKey, purpose);
  const digest = crypto.createHmac("sha256", subKey).update(normalized, "utf8").digest();
  return digest.subarray(0, bytes).toString("hex");
}
