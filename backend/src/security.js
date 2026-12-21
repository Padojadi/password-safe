import crypto from "node:crypto";

const SCRYPT = { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };

export function randomBytes(size = 32) {
  return crypto.randomBytes(size);
}

export function randomId() {
  return crypto.randomBytes(16).toString("hex");
}

export function hashSecret(secret, salt = randomBytes(16)) {
  const derived = crypto.scryptSync(String(secret), salt, 32, SCRYPT);
  return {
    salt: salt.toString("base64"),
    hash: derived.toString("base64"),
  };
}

export function verifySecret(secret, saltB64, hashB64) {
  const salt = Buffer.from(saltB64, "base64");
  const expected = Buffer.from(hashB64, "base64");
  const actual = crypto.scryptSync(String(secret), salt, expected.length, SCRYPT);
  if (actual.length !== expected.length) return false;
  return crypto.timingSafeEqual(actual, expected);
}

export function deriveKey(password, saltB64) {
  const salt = Buffer.from(saltB64, "base64");
  return crypto.scryptSync(String(password), salt, 32, SCRYPT);
}

export function encryptJson(key, value) {
  const iv = randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const plaintext = Buffer.from(JSON.stringify(value), "utf8");
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    iv: iv.toString("base64"),
    tag: tag.toString("base64"),
    ciphertext: ciphertext.toString("base64"),
  };
}

export function decryptJson(key, payload) {
  const decipher = crypto.createDecipheriv(
    "aes-256-gcm",
    key,
    Buffer.from(payload.iv, "base64"),
  );
  decipher.setAuthTag(Buffer.from(payload.tag, "base64"));
  const plaintext = Buffer.concat([
    decipher.update(Buffer.from(payload.ciphertext, "base64")),
    decipher.final(),
  ]);
  return JSON.parse(plaintext.toString("utf8"));
}

export function encryptText(key, text) {
  return encryptJson(key, { text: String(text) }).ciphertext
    ? encryptJson(key, { text: String(text) })
    : encryptJson(key, { text: String(text) });
}

export function sha256(value) {
  return crypto.createHash("sha256").update(String(value)).digest("hex");
}

export function normalizeAnswer(answer) {
  return String(answer || "")
    .trim()
    .toLowerCase()
    .normalize("NFD")
    .replace(/\p{M}/gu, "");
}

const BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function generateTotpSecret() {
  const bytes = randomBytes(20);
  let bits = "";
  for (const byte of bytes) bits += byte.toString(2).padStart(8, "0");
  let secret = "";
  for (let i = 0; i + 5 <= bits.length; i += 5) {
    secret += BASE32[parseInt(bits.slice(i, i + 5), 2)];
  }
  return secret;
}

function base32Decode(secret) {
  const clean = String(secret).toUpperCase().replace(/=+$/g, "").replace(/\s+/g, "");
  let bits = "";
  for (const char of clean) {
    const index = BASE32.indexOf(char);
    if (index === -1) throw new Error("Secret MFA invalide");
    bits += index.toString(2).padStart(5, "0");
  }
  const bytes = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) {
    bytes.push(parseInt(bits.slice(i, i + 8), 2));
  }
  return Buffer.from(bytes);
}

function hotp(secret, counter) {
  const key = base32Decode(secret);
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(BigInt(counter));
  const hmac = crypto.createHmac("sha1", key).update(buf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);
  return String(code % 1_000_000).padStart(6, "0");
}

export function totpNow(secret) {
  const timestep = Math.floor(Date.now() / 1000 / 30);
  return hotp(secret, timestep);
}

export function verifyTotp(secret, token, window = 1) {
  const code = String(token || "").replace(/\s+/g, "");
  if (!/^\d{6}$/.test(code)) return false;
  const timestep = Math.floor(Date.now() / 1000 / 30);
  for (let i = -window; i <= window; i += 1) {
    const expected = hotp(secret, timestep + i);
    const a = Buffer.from(expected);
    const b = Buffer.from(code);
    if (a.length === b.length && crypto.timingSafeEqual(a, b)) return true;
  }
  return false;
}

export function totpUri(secret, account = "coffre") {
  const label = encodeURIComponent(`password-safe:${account}`);
  return `otpauth://totp/${label}?secret=${secret}&issuer=password-safe&algorithm=SHA1&digits=6&period=30`;
}

export function generateRecoveryCodes(count = 8) {
  return Array.from({ length: count }, () =>
    crypto.randomBytes(5).toString("hex").slice(0, 10).toUpperCase(),
  );
}

export function passwordIssues(password) {
  const value = String(password || "");
  const issues = [];
  if (value.length < 12) issues.push("Au moins 12 caractères");
  if (!/[a-z]/.test(value)) issues.push("Une minuscule");
  if (!/[A-Z]/.test(value)) issues.push("Une majuscule");
  if (!/\d/.test(value)) issues.push("Un chiffre");
  if (!/[^A-Za-z0-9]/.test(value)) issues.push("Un caractère spécial");
  return issues;
}
