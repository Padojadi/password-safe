async function request(path, options = {}) {
  const response = await fetch(path, {
    credentials: "include",
    headers: {
      "Content-Type": "application/json",
      ...(options.headers || {}),
    },
    ...options,
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const error = new Error(data.error || "Erreur réseau");
    error.details = data;
    error.status = response.status;
    throw error;
  }
  return data;
}

export const api = {
  status: () => request("/api/status"),
  setupStart: (payload) =>
    request("/api/setup/start", { method: "POST", body: JSON.stringify(payload) }),
  setupConfirm: (payload) =>
    request("/api/setup/confirm", { method: "POST", body: JSON.stringify(payload) }),
  unlockPassword: (password) =>
    request("/api/unlock/password", { method: "POST", body: JSON.stringify({ password }) }),
  unlockMfa: (payload) =>
    request("/api/unlock/mfa", { method: "POST", body: JSON.stringify(payload) }),
  lock: () => request("/api/lock", { method: "POST", body: "{}" }),
  hints: () => request("/api/hints"),
  recover: (payload) =>
    request("/api/recover", { method: "POST", body: JSON.stringify(payload) }),
  entries: () => request("/api/entries"),
  createEntry: (payload) =>
    request("/api/entries", { method: "POST", body: JSON.stringify(payload) }),
  updateEntry: (id, payload) =>
    request(`/api/entries/${id}`, { method: "PUT", body: JSON.stringify(payload) }),
  deleteEntry: (id) => request(`/api/entries/${id}`, { method: "DELETE" }),
  useEntry: (id) => request(`/api/entries/${id}/use`, { method: "POST", body: "{}" }),
  autosave: (payload) =>
    request("/api/autosave", { method: "POST", body: JSON.stringify(payload) }),
  setAutosave: (enabled) =>
    request("/api/settings/autosave", { method: "POST", body: JSON.stringify({ enabled }) }),
  changePassword: (payload) =>
    request("/api/settings/password", { method: "POST", body: JSON.stringify(payload) }),
  audit: () => request("/api/audit"),
  generatePassword: (length = 20) => request(`/api/generate-password?length=${length}`),
};
