import { randomBytes } from "./security.js";

const sessions = new Map();
const challenges = new Map();
const attempts = new Map();

const SESSION_TTL_MS = 15 * 60 * 1000;
const CHALLENGE_TTL_MS = 5 * 60 * 1000;
const MAX_ATTEMPTS = 8;
const LOCK_MS = 10 * 60 * 1000;

export function createSession(vaultKey) {
  const id = randomBytes(32).toString("hex");
  sessions.set(id, {
    vaultKey,
    createdAt: Date.now(),
    lastSeen: Date.now(),
  });
  return id;
}

export function touchSession(id) {
  const session = sessions.get(id);
  if (!session) return null;
  if (Date.now() - session.lastSeen > SESSION_TTL_MS) {
    sessions.delete(id);
    return null;
  }
  session.lastSeen = Date.now();
  return session;
}

export function destroySession(id) {
  if (id) sessions.delete(id);
}

export function createChallenge(payload) {
  const id = randomBytes(24).toString("hex");
  challenges.set(id, { ...payload, createdAt: Date.now() });
  return id;
}

export function takeChallenge(id) {
  const challenge = challenges.get(id);
  if (!challenge) return null;
  challenges.delete(id);
  if (Date.now() - challenge.createdAt > CHALLENGE_TTL_MS) return null;
  return challenge;
}

export function peekChallenge(id) {
  const challenge = challenges.get(id);
  if (!challenge) return null;
  if (Date.now() - challenge.createdAt > CHALLENGE_TTL_MS) {
    challenges.delete(id);
    return null;
  }
  return challenge;
}

export function tooManyAttempts(ip) {
  const row = attempts.get(ip);
  if (!row) return false;
  if (row.lockedUntil && Date.now() < row.lockedUntil) return true;
  if (row.lockedUntil && Date.now() >= row.lockedUntil) {
    attempts.delete(ip);
    return false;
  }
  return false;
}

export function recordFailure(ip) {
  const row = attempts.get(ip) || { count: 0, lockedUntil: 0 };
  row.count += 1;
  if (row.count >= MAX_ATTEMPTS) {
    row.lockedUntil = Date.now() + LOCK_MS;
    row.count = 0;
  }
  attempts.set(ip, row);
}

export function clearFailures(ip) {
  attempts.delete(ip);
}

export function lockAllSessions() {
  sessions.clear();
}
