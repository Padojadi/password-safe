import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

export function openDatabase(dataDir) {
  fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  const dbPath = path.join(dataDir, "vault.sqlite");
  const db = new DatabaseSync(dbPath);
  db.exec("PRAGMA journal_mode = WAL");
  db.exec("PRAGMA foreign_keys = ON");
  db.exec(`
    CREATE TABLE IF NOT EXISTS vault_meta (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      password_hash TEXT NOT NULL,
      password_salt TEXT NOT NULL,
      vault_salt TEXT NOT NULL,
      totp_secret_enc TEXT NOT NULL,
      hints_json TEXT NOT NULL,
      recovery_json TEXT NOT NULL,
      auto_save INTEGER NOT NULL DEFAULT 1,
      recovery_wrap TEXT,
      dek_password_wrap TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS entries (
      id TEXT PRIMARY KEY,
      ciphertext TEXT NOT NULL,
      iv TEXT NOT NULL,
      tag TEXT NOT NULL,
      source TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS audit_log (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      action TEXT NOT NULL,
      detail TEXT,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS pending_setup (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      payload TEXT NOT NULL,
      created_at TEXT NOT NULL
    );
  `);
  const columns = db.prepare("PRAGMA table_info(vault_meta)").all().map((col) => col.name);
  if (!columns.includes("recovery_wrap")) {
    db.exec("ALTER TABLE vault_meta ADD COLUMN recovery_wrap TEXT");
  }
  if (!columns.includes("dek_password_wrap")) {
    db.exec("ALTER TABLE vault_meta ADD COLUMN dek_password_wrap TEXT");
  }
  try {
    fs.chmodSync(dbPath, 0o600);
  } catch {
    // Best-effort on filesystems that ignore chmod.
  }
  return db;
}

export function audit(db, action, detail = "") {
  db.prepare(
    "INSERT INTO audit_log (action, detail, created_at) VALUES (?, ?, ?)",
  ).run(action, detail, new Date().toISOString());
}
