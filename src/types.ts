export interface KeyRing {
  activeKeyId: string;
  keys: Record<string, string | Buffer>;
}

export interface EncryptOptions {
  associatedData?: string | Buffer;
}

export interface DecryptOptions {
  associatedData?: string | Buffer;
}

export interface BlindIndexOptions {
  /** Purpose string passed into HKDF key derivation (e.g. "imei", "tckn", "email"). */
  purpose?: string;
  /** Strip all whitespace before hashing (default: true). */
  stripWhitespace?: boolean;
  /** Normalize ASCII letters to uppercase before hashing (default: true). */
  uppercase?: boolean;
  /** Trim leading/trailing whitespace before hashing (default: true). */
  trim?: boolean;
  /** Optional output truncation in bytes (16..32, default: 32 = full 64-char hex). */
  bytes?: number;
}
