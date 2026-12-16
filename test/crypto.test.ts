import crypto from "node:crypto";
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  FieldCipher,
  createBlindIndex,
  decryptField,
  encryptField,
  maskEmail,
  maskIban,
  maskImei,
  maskPhone,
  maskTckn,
  normalizeKey,
} from "../src/index.js";

const KEY_1 = crypto.randomBytes(32).toString("hex");
const KEY_2 = crypto.randomBytes(32).toString("hex");

describe("@doksansekiz/kvkk-crypto-kit", () => {
  it("encrypts and decrypts fields with AES-256-GCM and rejects weak keys", () => {
    assert.throws(() => normalizeKey("too-short"), /at least 32/);

    const cipher = encryptField("356789123456789", KEY_1, {
      associatedData: "org:abc",
    });
    assert.ok(cipher.startsWith("v1:k1:"));
    assert.equal(
      decryptField(cipher, KEY_1, { associatedData: "org:abc" }),
      "356789123456789"
    );
    assert.throws(() => decryptField(cipher, KEY_1, { associatedData: "org:other" }));
  });

  it("supports seamless key rotation via FieldCipher", () => {
    const oldCipher = new FieldCipher({
      activeKeyId: "k1",
      keys: { k1: KEY_1 },
    });
    const encryptedV1 = oldCipher.encrypt("10000000146");

    const rotatedCipher = new FieldCipher({
      activeKeyId: "k2",
      keys: { k1: KEY_1, k2: KEY_2 },
    });
    assert.equal(rotatedCipher.decrypt(encryptedV1), "10000000146");

    const reEncrypted = rotatedCipher.rotate(encryptedV1);
    assert.ok(reEncrypted.startsWith("v1:k2:"));
    assert.equal(rotatedCipher.decrypt(reEncrypted), "10000000146");
  });

  it("rejects tampered ciphertext or auth tags", () => {
    const encrypted = encryptField("secret-imei", KEY_1);
    const parts = encrypted.split(":");
    parts[4] = parts[4].slice(0, -2) + (parts[4].endsWith("00") ? "ff" : "00");
    assert.throws(() => decryptField(parts.join(":"), KEY_1));
  });

  it("computes deterministic normalized HKDF blind indexes", () => {
    const idx1 = createBlindIndex(" 356 789 123 456 789 ", KEY_1, { purpose: "imei" });
    const idx2 = createBlindIndex("356789123456789", KEY_1, { purpose: "imei" });
    const idxOtherPurpose = createBlindIndex("356789123456789", KEY_1, { purpose: "tckn" });

    assert.equal(idx1.length, 64);
    assert.equal(idx1, idx2);
    assert.notEqual(idx1, idxOtherPurpose);
  });

  it("masks IMEI, TCKN, email, phone, and IBAN safely", () => {
    assert.equal(maskImei("356789123456789"), "***********6789");
    assert.equal(maskTckn("10000000146"), "10*******46");
    assert.equal(maskEmail("atilla@doksansekiz.net.tr"), "a*****@doksansekiz.net.tr");
    assert.equal(maskPhone("05551234567"), "05*******67");
    assert.equal(maskIban("TR33 0006 1005 1978 6457 8413 26"), "TR33******************1326");
  });
});
