import cookieParser from "cookie-parser";
import express from "express";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import QRCode from "qrcode";
import { audit, openDatabase } from "./db.js";
import {
  clearFailures,
  createChallenge,
  createSession,
  destroySession,
  lockAllSessions,
  peekChallenge,
  recordFailure,
  takeChallenge,
  tooManyAttempts,
  touchSession,
} from "./sessions.js";
import {
  decryptJson,
  deriveKey,
  encryptJson,
  generateRecoveryCodes,
  generateTotpSecret,
  hashSecret,
  normalizeAnswer,
  passwordIssues,
  randomBytes,
  randomId,
  sha256,
  totpUri,
  verifySecret,
  verifyTotp,
} from "./security.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const DATA_DIR = process.env.PASSWORD_SAFE_DATA || path.join(ROOT, "data");
const PORT = Number(process.env.PORT || 8787);
const HOST = process.env.HOST || "127.0.0.1";
const FRONTEND_DIST = path.resolve(ROOT, "..", "frontend", "dist");
const COOKIE = "password_safe_session";
const CAPTURE_COOKIE_PATH = path.join(DATA_DIR, "capture.token");

fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });
const db = openDatabase(DATA_DIR);

function captureToken() {
  if (!fs.existsSync(CAPTURE_COOKIE_PATH)) {
    fs.writeFileSync(CAPTURE_COOKIE_PATH, randomBytes(32).toString("hex"), {
      mode: 0o600,
    });
  }
  return fs.readFileSync(CAPTURE_COOKIE_PATH, "utf8").trim();
}

const LOCAL_CAPTURE_TOKEN = captureToken();

const app = express();
app.disable("x-powered-by");
app.use(express.json({ limit: "256kb" }));
app.use(cookieParser());
app.use((req, res, next) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Cache-Control", "no-store");
  next();
});

function clientIp(req) {
  return req.headers["x-forwarded-for"]?.toString().split(",")[0].trim() || req.ip;
}

function vaultRow() {
  return db.prepare("SELECT * FROM vault_meta WHERE id = 1").get();
}

function wrapDek(key, dek) {
  return encryptJson(key, { dek: dek.toString("base64") });
}

function unwrapDek(key, wrap) {
  return Buffer.from(decryptJson(key, wrap).dek, "base64");
}

function requireSession(req, res, next) {
  const session = touchSession(req.cookies[COOKIE]);
  if (!session) {
    res.status(401).json({ error: "Coffre verrouillé" });
    return;
  }
  req.session = session;
  next();
}

function setSessionCookie(res, id) {
  res.cookie(COOKIE, id, {
    httpOnly: true,
    sameSite: "strict",
    secure: process.env.COOKIE_SECURE === "1",
    path: "/",
    maxAge: 15 * 60 * 1000,
  });
}

function publicEntry(row, key) {
  const data = decryptJson(key, row);
  return {
    id: row.id,
    source: row.source,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    ...data,
  };
}

function sanitizeEntry(body, { auto = false } = {}) {
  const now = new Date();
  const recordedAt = body.recordedAt ? new Date(body.recordedAt) : now;
  if (Number.isNaN(recordedAt.getTime())) {
    throw new Error("Date et heure d'enregistrement invalides");
  }
  const entry = {
    label: String(body.label || "").trim(),
    title: String(body.title || "").trim(),
    recordedAt: recordedAt.toISOString(),
    appName: String(body.appName || "").trim(),
    appUrl: String(body.appUrl || "").trim(),
    username: String(body.username || "").trim(),
    password: String(body.password || ""),
    comments: String(body.comments || "").trim(),
  };
  if (!entry.label) entry.label = entry.title || entry.appName || "Compte";
  if (!entry.title) entry.title = entry.label;
  if (!entry.username && !entry.password) {
    throw new Error("Le nom d'utilisateur ou le mot de passe est requis");
  }
  if (entry.appUrl) {
    let parsed;
    try {
      parsed = new URL(entry.appUrl);
    } catch {
      throw new Error("Lien de l'application invalide");
    }
    if (!["http:", "https:"].includes(parsed.protocol)) {
      throw new Error("Le lien doit commencer par http:// ou https://");
    }
  }
  if (auto && !entry.comments) {
    entry.comments = "Enregistré automatiquement par password-safe";
  }
  return entry;
}

function findDuplicate(session, candidate) {
  const rows = db.prepare("SELECT * FROM entries").all();
  for (const row of rows) {
    const current = decryptJson(session.vaultKey, row);
    const sameUser =
      current.username &&
      candidate.username &&
      current.username.toLowerCase() === candidate.username.toLowerCase();
    const sameApp =
      (current.appUrl && candidate.appUrl && current.appUrl === candidate.appUrl) ||
      (current.appName &&
        candidate.appName &&
        current.appName.toLowerCase() === candidate.appName.toLowerCase());
    if (sameUser && sameApp) return { row, current };
  }
  return null;
}

function upsertEntry(session, body, source) {
  const entry = sanitizeEntry(body, { auto: source === "auto" });
  const duplicate = source === "auto" ? findDuplicate(session, entry) : null;
  const now = new Date().toISOString();
  if (duplicate) {
    const merged = {
      ...duplicate.current,
      ...entry,
      comments: entry.comments || duplicate.current.comments,
      recordedAt: duplicate.current.recordedAt,
    };
    const enc = encryptJson(session.vaultKey, merged);
    db.prepare(
      "UPDATE entries SET ciphertext = ?, iv = ?, tag = ?, source = ?, updated_at = ? WHERE id = ?",
    ).run(enc.ciphertext, enc.iv, enc.tag, source, now, duplicate.row.id);
    audit(db, "autosave_update", merged.label);
    return publicEntry(
      db.prepare("SELECT * FROM entries WHERE id = ?").get(duplicate.row.id),
      session.vaultKey,
    );
  }
  const id = randomId();
  const enc = encryptJson(session.vaultKey, entry);
  db.prepare(
    "INSERT INTO entries (id, ciphertext, iv, tag, source, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
  ).run(id, enc.ciphertext, enc.iv, enc.tag, source, now, now);
  audit(db, source === "auto" ? "autosave_create" : "manual_create", entry.label);
  return publicEntry(db.prepare("SELECT * FROM entries WHERE id = ?").get(id), session.vaultKey);
}

app.get("/api/health", (_req, res) => {
  res.json({ ok: true, name: "password-safe" });
});

app.get("/api/status", (req, res) => {
  const meta = vaultRow();
  const session = touchSession(req.cookies[COOKIE]);
  res.json({
    initialized: Boolean(meta),
    unlocked: Boolean(session),
    autoSave: meta ? Boolean(meta.auto_save) : true,
  });
});

app.post("/api/setup/start", async (req, res) => {
  try {
    if (vaultRow()) {
      res.status(409).json({ error: "Le coffre est déjà initialisé" });
      return;
    }
    const password = String(req.body.password || "");
    const issues = passwordIssues(password);
    if (issues.length) {
      res.status(400).json({ error: "Mot de passe trop faible", issues });
      return;
    }
    const hints = Array.isArray(req.body.hints) ? req.body.hints : [];
    if (hints.length !== 3) {
      res.status(400).json({ error: "Trois questions de hint sont obligatoires" });
      return;
    }
    const cleanedHints = hints.map((hint, index) => {
      const question = String(hint.question || "").trim();
      const answer = normalizeAnswer(hint.answer);
      if (question.length < 5 || answer.length < 2) {
        throw new Error(`Question ${index + 1} incomplète`);
      }
      return { question, answer };
    });
    const questions = new Set(cleanedHints.map((h) => h.question.toLowerCase()));
    if (questions.size !== 3) {
      res.status(400).json({ error: "Les trois questions doivent être distinctes" });
      return;
    }
    const totpSecret = generateTotpSecret();
    const uri = totpUri(totpSecret);
    const qrDataUrl = await QRCode.toDataURL(uri, { margin: 1, width: 240 });
    const pendingId = createChallenge({
      type: "setup",
      password,
      hints: cleanedHints,
      totpSecret,
    });
    res.json({ pendingId, qrDataUrl, secret: totpSecret, otpauth: uri });
  } catch (error) {
    res.status(400).json({ error: error.message || "Initialisation impossible" });
  }
});

app.post("/api/setup/confirm", (req, res) => {
  try {
    if (vaultRow()) {
      res.status(409).json({ error: "Le coffre est déjà initialisé" });
      return;
    }
    const pending = peekChallenge(String(req.body.pendingId || ""));
    if (!pending || pending.type !== "setup") {
      res.status(400).json({ error: "Session d'initialisation expirée" });
      return;
    }
    if (!verifyTotp(pending.totpSecret, req.body.totp)) {
      res.status(400).json({ error: "Code MFA invalide" });
      return;
    }
    takeChallenge(String(req.body.pendingId || ""));
    const passwordHash = hashSecret(pending.password);
    const vaultSalt = randomBytes(16).toString("base64");
    const dek = randomBytes(32);
    const passwordKey = deriveKey(pending.password, vaultSalt);
    const totpEnc = encryptJson(dek, { secret: pending.totpSecret });
    const hints = pending.hints.map((hint) => {
      const hashed = hashSecret(hint.answer);
      return { question: hint.question, salt: hashed.salt, hash: hashed.hash };
    });
    const recoveryCodes = generateRecoveryCodes();
    const recovery = recoveryCodes.map((code) => {
      const hashed = hashSecret(code);
      return { salt: hashed.salt, hash: hashed.hash, used: false };
    });
    const hintMaterial = pending.hints.map((hint) => hint.answer).join("|");
    const recoverySalt = randomBytes(16).toString("base64");
    const recoveryKey = deriveKey(hintMaterial, recoverySalt);
    const recoveryWrap = {
      salt: recoverySalt,
      ...wrapDek(recoveryKey, dek),
    };
    const now = new Date().toISOString();
    db.prepare(
      `INSERT INTO vault_meta (
        id, password_hash, password_salt, vault_salt, totp_secret_enc,
        hints_json, recovery_json, auto_save, recovery_wrap, dek_password_wrap,
        created_at, updated_at
      ) VALUES (1, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?)`,
    ).run(
      passwordHash.hash,
      passwordHash.salt,
      vaultSalt,
      JSON.stringify(totpEnc),
      JSON.stringify(hints),
      JSON.stringify(recovery),
      JSON.stringify(recoveryWrap),
      JSON.stringify(wrapDek(passwordKey, dek)),
      now,
      now,
    );
    audit(db, "vault_initialized", "Coffre créé");
    const sessionId = createSession(dek);
    setSessionCookie(res, sessionId);
    res.json({ ok: true, recoveryCodes });
  } catch (error) {
    res.status(400).json({ error: error.message || "Confirmation impossible" });
  }
});

app.post("/api/unlock/password", (req, res) => {
  const ip = clientIp(req);
  if (tooManyAttempts(ip)) {
    res.status(429).json({ error: "Trop de tentatives. Réessayez plus tard." });
    return;
  }
  const meta = vaultRow();
  if (!meta) {
    res.status(400).json({ error: "Le coffre n'est pas encore initialisé" });
    return;
  }
  const password = String(req.body.password || "");
  if (!verifySecret(password, meta.password_salt, meta.password_hash)) {
    recordFailure(ip);
    audit(db, "unlock_failed", "Mot de passe incorrect");
    res.status(401).json({ error: "Mot de passe incorrect" });
    return;
  }
  let vaultKey;
  try {
    const passwordKey = deriveKey(password, meta.vault_salt);
    vaultKey = unwrapDek(passwordKey, JSON.parse(meta.dek_password_wrap));
    decryptJson(vaultKey, JSON.parse(meta.totp_secret_enc));
  } catch {
    recordFailure(ip);
    res.status(401).json({ error: "Mot de passe incorrect" });
    return;
  }
  const challengeId = createChallenge({ type: "mfa", vaultKey, passwordOk: true });
  res.json({ challengeId, mfaRequired: true });
});

app.post("/api/unlock/mfa", (req, res) => {
  const ip = clientIp(req);
  if (tooManyAttempts(ip)) {
    res.status(429).json({ error: "Trop de tentatives. Réessayez plus tard." });
    return;
  }
  const meta = vaultRow();
  const challenge = peekChallenge(String(req.body.challengeId || ""));
  if (!meta || !challenge || challenge.type !== "mfa") {
    res.status(400).json({ error: "Défi MFA expiré" });
    return;
  }
  const totp = decryptJson(challenge.vaultKey, JSON.parse(meta.totp_secret_enc));
  const recoveryCodes = JSON.parse(meta.recovery_json);
  const token = String(req.body.totp || "").trim();
  let ok = verifyTotp(totp.secret, token);
  if (!ok) {
    const normalized = token.replace(/\s+/g, "").toUpperCase();
    const index = recoveryCodes.findIndex(
      (item) => !item.used && verifySecret(normalized, item.salt, item.hash),
    );
    if (index >= 0) {
      recoveryCodes[index].used = true;
      db.prepare("UPDATE vault_meta SET recovery_json = ?, updated_at = ? WHERE id = 1").run(
        JSON.stringify(recoveryCodes),
        new Date().toISOString(),
      );
      ok = true;
      audit(db, "recovery_code_used", "Code de secours consommé");
    }
  }
  if (!ok) {
    recordFailure(ip);
    audit(db, "mfa_failed", "Code MFA incorrect");
    res.status(401).json({ error: "Code MFA incorrect" });
    return;
  }
  takeChallenge(String(req.body.challengeId || ""));
  clearFailures(ip);
  const sessionId = createSession(challenge.vaultKey);
  setSessionCookie(res, sessionId);
  audit(db, "unlock_success", "Coffre ouvert");
  res.json({ ok: true });
});

app.post("/api/lock", (req, res) => {
  destroySession(req.cookies[COOKIE]);
  res.clearCookie(COOKIE, { path: "/" });
  audit(db, "lock", "Coffre verrouillé");
  res.json({ ok: true });
});

app.get("/api/hints", (_req, res) => {
  const meta = vaultRow();
  if (!meta) {
    res.status(400).json({ error: "Le coffre n'est pas encore initialisé" });
    return;
  }
  const hints = JSON.parse(meta.hints_json).map((hint) => hint.question);
  res.json({ questions: hints });
});

app.post("/api/recover", (req, res) => {
  const ip = clientIp(req);
  if (tooManyAttempts(ip)) {
    res.status(429).json({ error: "Trop de tentatives. Réessayez plus tard." });
    return;
  }
  const meta = vaultRow();
  if (!meta) {
    res.status(400).json({ error: "Le coffre n'est pas encore initialisé" });
    return;
  }
  const answers = Array.isArray(req.body.answers) ? req.body.answers : [];
  const hints = JSON.parse(meta.hints_json);
  if (answers.length !== 3) {
    res.status(400).json({ error: "Les trois réponses sont requises" });
    return;
  }
  const allOk = hints.every((hint, index) =>
    verifySecret(normalizeAnswer(answers[index]), hint.salt, hint.hash),
  );
  if (!allOk) {
    recordFailure(ip);
    audit(db, "recover_failed", "Réponses hint incorrectes");
    res.status(401).json({ error: "Les réponses de hint sont incorrectes" });
    return;
  }
  const newPassword = String(req.body.newPassword || "");
  const issues = passwordIssues(newPassword);
  if (issues.length) {
    res.status(400).json({ error: "Nouveau mot de passe trop faible", issues });
    return;
  }
  if (!meta.recovery_wrap) {
    res.status(400).json({ error: "La récupération par questions n'est pas disponible pour ce coffre" });
    return;
  }
  const wrap = JSON.parse(meta.recovery_wrap);
  const hintMaterial = answers.map((answer) => normalizeAnswer(answer)).join("|");
  let dek;
  try {
    const recoveryKey = deriveKey(hintMaterial, wrap.salt);
    dek = unwrapDek(recoveryKey, wrap);
  } catch {
    recordFailure(ip);
    res.status(401).json({ error: "Les réponses de hint sont incorrectes" });
    return;
  }
  const totp = decryptJson(dek, JSON.parse(meta.totp_secret_enc));
  if (!String(req.body.totp || "").trim()) {
    res.status(400).json({ error: "Le code MFA est requis pour réinitialiser le mot de passe" });
    return;
  }
  if (!verifyTotp(totp.secret, req.body.totp)) {
    const recoveryCodes = JSON.parse(meta.recovery_json);
    const token = String(req.body.totp || "").replace(/\s+/g, "").toUpperCase();
    const match = recoveryCodes.some(
      (item) => !item.used && verifySecret(token, item.salt, item.hash),
    );
    if (!match) {
      recordFailure(ip);
      res.status(401).json({ error: "Code MFA incorrect" });
      return;
    }
  }
  const passwordHash = hashSecret(newPassword);
  const vaultSalt = randomBytes(16).toString("base64");
  const passwordKey = deriveKey(newPassword, vaultSalt);
  const now = new Date().toISOString();
  db.prepare(
    `UPDATE vault_meta SET password_hash = ?, password_salt = ?, vault_salt = ?,
     dek_password_wrap = ?, updated_at = ? WHERE id = 1`,
  ).run(
    passwordHash.hash,
    passwordHash.salt,
    vaultSalt,
    JSON.stringify(wrapDek(passwordKey, dek)),
    now,
  );
  lockAllSessions();
  clearFailures(ip);
  audit(db, "password_reset", "Mot de passe maître réinitialisé");
  res.json({ ok: true });
});

app.get("/api/entries", requireSession, (req, res) => {
  const rows = db
    .prepare("SELECT * FROM entries ORDER BY updated_at DESC")
    .all()
    .map((row) => publicEntry(row, req.session.vaultKey));
  res.json({ entries: rows });
});

app.post("/api/entries", requireSession, (req, res) => {
  try {
    const saved = upsertEntry(req.session, req.body, "manual");
    res.status(201).json({ entry: saved });
  } catch (error) {
    res.status(400).json({ error: error.message });
  }
});

app.put("/api/entries/:id", requireSession, (req, res) => {
  try {
    const row = db.prepare("SELECT * FROM entries WHERE id = ?").get(req.params.id);
    if (!row) {
      res.status(404).json({ error: "Compte introuvable" });
      return;
    }
    const current = decryptJson(req.session.vaultKey, row);
    const next = sanitizeEntry({ ...current, ...req.body, recordedAt: req.body.recordedAt || current.recordedAt });
    const enc = encryptJson(req.session.vaultKey, next);
    const now = new Date().toISOString();
    db.prepare(
      "UPDATE entries SET ciphertext = ?, iv = ?, tag = ?, updated_at = ? WHERE id = ?",
    ).run(enc.ciphertext, enc.iv, enc.tag, now, row.id);
    audit(db, "manual_update", next.label);
    res.json({
      entry: publicEntry(db.prepare("SELECT * FROM entries WHERE id = ?").get(row.id), req.session.vaultKey),
    });
  } catch (error) {
    res.status(400).json({ error: error.message });
  }
});

app.delete("/api/entries/:id", requireSession, (req, res) => {
  const row = db.prepare("SELECT * FROM entries WHERE id = ?").get(req.params.id);
  if (!row) {
    res.status(404).json({ error: "Compte introuvable" });
    return;
  }
  db.prepare("DELETE FROM entries WHERE id = ?").run(row.id);
  audit(db, "delete", row.id);
  res.json({ ok: true });
});

app.post("/api/entries/:id/use", requireSession, (req, res) => {
  const meta = vaultRow();
  const row = db.prepare("SELECT * FROM entries WHERE id = ?").get(req.params.id);
  if (!row) {
    res.status(404).json({ error: "Compte introuvable" });
    return;
  }
  const entry = publicEntry(row, req.session.vaultKey);
  if (meta?.auto_save) {
    const now = new Date().toISOString();
    db.prepare("UPDATE entries SET updated_at = ? WHERE id = ?").run(now, row.id);
    audit(db, "credential_used", entry.label);
  }
  res.json({ entry });
});

app.post("/api/autosave", requireSession, (req, res) => {
  try {
    const meta = vaultRow();
    if (!meta?.auto_save) {
      res.status(409).json({ error: "L'enregistrement automatique est désactivé" });
      return;
    }
    const saved = upsertEntry(req.session, req.body, "auto");
    res.json({ entry: saved });
  } catch (error) {
    res.status(400).json({ error: error.message });
  }
});

function localOnly(req, res, next) {
  const ip = clientIp(req);
  const local = ip === "127.0.0.1" || ip === "::1" || ip === ":ffff:127.0.0.1";
  if (!local) {
    res.status(403).json({ error: "Capture locale uniquement" });
    return;
  }
  next();
}

app.post("/api/local/autosave", localOnly, (req, res) => {
  try {
    const token = String(req.headers["x-password-safe-capture"] || "");
    if (token !== LOCAL_CAPTURE_TOKEN) {
      res.status(401).json({ error: "Jeton de capture invalide" });
      return;
    }
    const session = touchSession(req.cookies[COOKIE]);
    if (!session) {
      res.status(423).json({ error: "Ouvrez le coffre pour enregistrer automatiquement ce compte" });
      return;
    }
    const meta = vaultRow();
    if (!meta?.auto_save) {
      res.status(409).json({ error: "L'enregistrement automatique est désactivé" });
      return;
    }
    const saved = upsertEntry(session, req.body, "auto");
    res.json({ entry: saved });
  } catch (error) {
    res.status(400).json({ error: error.message });
  }
});

app.get("/api/local/capture-token", localOnly, requireSession, (_req, res) => {
  res.json({ token: LOCAL_CAPTURE_TOKEN });
});

app.post("/api/settings/autosave", requireSession, (req, res) => {
  const enabled = req.body.enabled ? 1 : 0;
  db.prepare("UPDATE vault_meta SET auto_save = ?, updated_at = ? WHERE id = 1").run(
    enabled,
    new Date().toISOString(),
  );
  audit(db, "autosave_toggle", enabled ? "activé" : "désactivé");
  res.json({ autoSave: Boolean(enabled) });
});

app.post("/api/settings/password", requireSession, (req, res) => {
  try {
    const meta = vaultRow();
    const currentPassword = String(req.body.currentPassword || "");
    const newPassword = String(req.body.newPassword || "");
    if (!verifySecret(currentPassword, meta.password_salt, meta.password_hash)) {
      res.status(401).json({ error: "Mot de passe actuel incorrect" });
      return;
    }
    if (!verifyTotp(decryptJson(req.session.vaultKey, JSON.parse(meta.totp_secret_enc)).secret, req.body.totp)) {
      res.status(401).json({ error: "Code MFA incorrect" });
      return;
    }
    const issues = passwordIssues(newPassword);
    if (issues.length) {
      res.status(400).json({ error: "Nouveau mot de passe trop faible", issues });
      return;
    }
    const passwordHash = hashSecret(newPassword);
    const vaultSalt = randomBytes(16).toString("base64");
    const passwordKey = deriveKey(newPassword, vaultSalt);
    const now = new Date().toISOString();
    db.prepare(
      `UPDATE vault_meta SET password_hash = ?, password_salt = ?, vault_salt = ?,
       dek_password_wrap = ?, updated_at = ? WHERE id = 1`,
    ).run(
      passwordHash.hash,
      passwordHash.salt,
      vaultSalt,
      JSON.stringify(wrapDek(passwordKey, req.session.vaultKey)),
      now,
    );
    audit(db, "password_changed", "Mot de passe maître modifié");
    res.json({ ok: true });
  } catch (error) {
    res.status(400).json({ error: error.message || "Changement impossible" });
  }
});

app.get("/api/audit", requireSession, (_req, res) => {
  const rows = db
    .prepare("SELECT action, detail, created_at FROM audit_log ORDER BY id DESC LIMIT 100")
    .all();
  res.json({ events: rows });
});

app.get("/api/generate-password", requireSession, (req, res) => {
  const length = Math.min(64, Math.max(12, Number(req.query.length) || 20));
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%*?-_";
  const bytes = randomBytes(length);
  let password = "";
  for (const byte of bytes) password += alphabet[byte % alphabet.length];
  res.json({ password });
});

if (fs.existsSync(FRONTEND_DIST)) {
  app.use(express.static(FRONTEND_DIST, { index: false, maxAge: 0 }));
  app.get("*", (req, res, next) => {
    if (req.path.startsWith("/api/")) return next();
    res.sendFile(path.join(FRONTEND_DIST, "index.html"));
  });
}

app.use((err, _req, res, _next) => {
  console.error(err);
  res.status(500).json({ error: "Erreur interne" });
});

app.listen(PORT, HOST, () => {
  console.log(`password-safe backend listening on http://${HOST}:${PORT}`);
});

export { sha256 };
