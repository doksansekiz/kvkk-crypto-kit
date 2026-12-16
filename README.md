# @doksansekiz/kvkk-crypto-kit

[![CI](https://github.com/doksansekiz/kvkk-crypto-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/doksansekiz/kvkk-crypto-kit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![TypeScript](https://img.shields.io/badge/TypeScript-Strict-3178C6.svg)](https://www.typescriptlang.org/)

KVKK-compliant zero-dependency TypeScript cryptography toolkit: **AES-256-GCM** field encryption, multi-key rotation, **HKDF-SHA256** blind indexing, and **PII / IMEI / TCKN / IBAN** masking.

## Features

- **Authenticated Field Encryption:** AES-256-GCM with 96-bit random IVs, versioned payloads (`v1:<keyId>:<iv>:<tag>:<cipher>`), and optional Associated Authenticated Data (`AAD`) binding (e.g. tenant ID).
- **Zero-Downtime Key Rotation:** `FieldCipher` decrypts historical `k1` records while encrypting and rotating to `k2`.
- **Searchable Blind Indexing:** HKDF-SHA256 subkey derivation + HMAC-SHA256 normalization for indexed database lookups over encrypted fields.
- **Audit-Safe Masking:** Deterministic redaction helpers for IMEI, TCKN, email, phone, and TR IBAN values.

## Installation

```bash
npm install @doksansekiz/kvkk-crypto-kit
```

## Usage

### Field Encryption & Key Rotation

```ts
import { FieldCipher, createBlindIndex, maskImei } from "@doksansekiz/kvkk-crypto-kit";

const cipher = new FieldCipher({
  activeKeyId: "k2",
  keys: {
    k1: process.env.PREVIOUS_ENCRYPTION_KEY!,
    k2: process.env.ACTIVE_ENCRYPTION_KEY!,
  },
});

const encrypted = cipher.encrypt("356789123456789", {
  associatedData: "org:tenant-123",
});

const blindIndex = createBlindIndex("356789123456789", process.env.ACTIVE_ENCRYPTION_KEY!, {
  purpose: "imei",
});

const decrypted = cipher.decrypt(encrypted, { associatedData: "org:tenant-123" });
console.log(maskImei(decrypted)); // ***********6789
```

## API Reference

| Export | Description |
| :--- | :--- |
| `FieldCipher` | Key-ring aware AES-256-GCM cipher (`encrypt`, `decrypt`, `rotate`) |
| `encryptField` / `decryptField` | Stateless AES-256-GCM field helpers with optional `associatedData` |
| `createBlindIndex` | Normalized HKDF-SHA256 + HMAC-SHA256 searchable index generator |
| `normalizeKey` / `deriveSubKey` | Key validation (hex/base64/passphrase) and HKDF-SHA256 derivation |
| `maskImei`, `maskTckn`, `maskEmail`, `maskPhone`, `maskIban` | PII masking utilities for logs and UI |

---

Built by **[DoksanSekiz Yazılım Hizmetleri](https://www.doksansekiz.net.tr)** · MIT License
