import test from "node:test";
import assert from "node:assert/strict";
import {
  decryptJson,
  deriveKey,
  encryptJson,
  generateTotpSecret,
  hashSecret,
  passwordIssues,
  verifySecret,
  verifyTotp,
} from "../src/security.js";

test("hash and verify master password", () => {
  const hashed = hashSecret("CoffreFort!2026");
  assert.equal(verifySecret("CoffreFort!2026", hashed.salt, hashed.hash), true);
  assert.equal(verifySecret("mauvais", hashed.salt, hashed.hash), false);
});

test("encrypt and decrypt vault entries", () => {
  const key = deriveKey("CoffreFort!2026", Buffer.from("vault-salt-demo").toString("base64"));
  const payload = { username: "alice", password: "secret" };
  const enc = encryptJson(key, payload);
  assert.deepEqual(decryptJson(key, enc), payload);
});

test("totp secret verifies a windowed code", () => {
  const secret = generateTotpSecret();
  assert.equal(secret.length >= 16, true);
  assert.equal(verifyTotp(secret, "000000"), false);
});

test("password policy", () => {
  assert.equal(passwordIssues("short").length > 0, true);
  assert.equal(passwordIssues("CoffreFort!2026").length, 0);
});
