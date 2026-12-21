import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { totpNow } from "../src/security.js";

function wait(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitForHealth(port) {
  for (let i = 0; i < 40; i += 1) {
    try {
      const res = await fetch(`http://127.0.0.1:${port}/api/health`);
      if (res.ok) return;
    } catch {
      // retry
    }
    await wait(100);
  }
  throw new Error("server did not start");
}

test("vault setup, unlock, manual and automatic entries", async () => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "password-safe-"));
  const port = 18000 + Math.floor(Math.random() * 1000);
  const child = spawn(process.execPath, ["src/index.js"], {
    cwd: path.resolve("."),
    env: { ...process.env, PORT: String(port), HOST: "127.0.0.1", PASSWORD_SAFE_DATA: dataDir },
    stdio: "ignore",
  });
  try {
    await waitForHealth(port);
    const password = "CoffreFort!2026";
    const hints = [
      { question: "Animal préféré ?", answer: "chat" },
      { question: "Ville de naissance ?", answer: "dakar" },
      { question: "École primaire ?", answer: "soleil" },
    ];
    const start = await fetch(`http://127.0.0.1:${port}/api/setup/start`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password, hints }),
    }).then((r) => r.json());
    assert.ok(start.pendingId);
    const confirmRes = await fetch(`http://127.0.0.1:${port}/api/setup/confirm`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ pendingId: start.pendingId, totp: totpNow(start.secret) }),
    });
    const cookie = confirmRes.headers.get("set-cookie").split(";")[0];
    const confirm = await confirmRes.json();
    assert.equal(confirm.ok, true);

    const created = await fetch(`http://127.0.0.1:${port}/api/entries`, {
      method: "POST",
      headers: { "Content-Type": "application/json", cookie },
      body: JSON.stringify({
        label: "Banque",
        title: "Compte principal",
        recordedAt: new Date().toISOString(),
        appName: "Banque Demo",
        appUrl: "https://example.com",
        username: "alice",
        password: "Secret!123",
        comments: "Compte externe",
      }),
    }).then((r) => r.json());
    assert.equal(created.entry.username, "alice");

    const autosave = await fetch(`http://127.0.0.1:${port}/api/autosave`, {
      method: "POST",
      headers: { "Content-Type": "application/json", cookie },
      body: JSON.stringify({
        label: "Messagerie",
        title: "Boîte mail",
        appName: "Mail",
        appUrl: "https://mail.example.com",
        username: "alice@example.com",
        password: "Mail!12345",
      }),
    }).then((r) => r.json());
    assert.equal(autosave.entry.source, "auto");

    await fetch(`http://127.0.0.1:${port}/api/lock`, {
      method: "POST",
      headers: { cookie },
    });
    const locked = await fetch(`http://127.0.0.1:${port}/api/entries`, { headers: { cookie } });
    assert.equal(locked.status, 401);

    const challenge = await fetch(`http://127.0.0.1:${port}/api/unlock/password`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password }),
    }).then((r) => r.json());
    const unlocked = await fetch(`http://127.0.0.1:${port}/api/unlock/mfa`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ challengeId: challenge.challengeId, totp: totpNow(start.secret) }),
    });
    assert.equal(unlocked.status, 200);
  } finally {
    child.kill("SIGTERM");
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});
