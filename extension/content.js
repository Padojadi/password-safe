(() => {
  const ENDPOINT = "http://127.0.0.1:8787/api/autosave";

  function fieldValue(form, selectors) {
    for (const selector of selectors) {
      const field = form.querySelector(selector);
      if (field && field.value) return field.value;
    }
    return "";
  }

  document.addEventListener(
    "submit",
    (event) => {
      const form = event.target;
      if (!(form instanceof HTMLFormElement)) return;
      const password = fieldValue(form, ['input[type="password"]']);
      if (!password) return;
      const username = fieldValue(form, [
        'input[type="email"]',
        'input[autocomplete="username"]',
        'input[name*="user" i]',
        'input[name*="login" i]',
        'input[type="text"]',
      ]);
      const accepted = window.confirm(
        "password-safe : enregistrer automatiquement ce compte dans le coffre ?",
      );
      if (!accepted) return;
      fetch(ENDPOINT, {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          label: document.title || location.hostname,
          title: document.title || location.hostname,
          recordedAt: new Date().toISOString(),
          appName: location.hostname,
          appUrl: location.origin,
          username,
          password,
          comments: "Capturé depuis le navigateur après confirmation",
        }),
      }).catch(() => {
        // The vault must be open on this machine for the capture to succeed.
      });
    },
    true,
  );
})();
