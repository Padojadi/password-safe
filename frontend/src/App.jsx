import { useEffect, useMemo, useState } from "react";
import { api } from "./api.js";

const HINT_PRESETS = [
  "Quel est le nom de votre premier animal ?",
  "Quelle est votre ville de naissance ?",
  "Quel est le nom de votre école primaire ?",
  "Quel est le modèle de votre première voiture ?",
  "Quel est le prénom de votre meilleur ami d'enfance ?",
  "Quel est votre plat préféré ?",
];

const emptyForm = () => ({
  label: "",
  title: "",
  recordedAt: toLocalInput(new Date()),
  appName: "",
  appUrl: "",
  username: "",
  password: "",
  comments: "",
});

function toLocalInput(date) {
  const value = new Date(date);
  const pad = (n) => String(n).padStart(2, "0");
  return `${value.getFullYear()}-${pad(value.getMonth() + 1)}-${pad(value.getDate())}T${pad(value.getHours())}:${pad(value.getMinutes())}`;
}

function formatWhen(iso) {
  if (!iso) return "—";
  return new Date(iso).toLocaleString("fr-FR");
}

export default function App() {
  const [status, setStatus] = useState(null);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  useEffect(() => {
    if (!notice) return undefined;
    const timer = setTimeout(() => setNotice(""), 3500);
    return () => clearTimeout(timer);
  }, [notice]);

  useEffect(() => {
    if (!error) return undefined;
    const timer = setTimeout(() => setError(""), 6000);
    return () => clearTimeout(timer);
  }, [error]);

  async function refresh() {
    const next = await api.status();
    setStatus(next);
    return next;
  }

  useEffect(() => {
    refresh().catch((err) => setError(err.message));
  }, []);

  if (!status) {
    return (
      <main className="shell">
        <p className="muted">Ouverture de password-safe…</p>
      </main>
    );
  }

  return (
    <div className="app">
      <header className="topbar">
        <div className="brand">
          <span className="logo">PS</span>
          <div>
            <strong>password-safe</strong>
            <p>Coffre-fort de mots de passe</p>
          </div>
        </div>
        {status.unlocked ? (
          <button
            className="ghost"
            onClick={async () => {
              await api.lock();
              await refresh();
            }}
          >
            Verrouiller
          </button>
        ) : null}
      </header>
      {error ? <div className="banner error">{error}</div> : null}
      {notice ? <div className="banner ok">{notice}</div> : null}
      {!status.initialized ? (
        <Setup
          onDone={async () => {
            setNotice("Coffre créé. Conservez vos codes de secours.");
            await refresh();
          }}
          onError={setError}
        />
      ) : !status.unlocked ? (
        <Unlock
          onUnlocked={async () => {
            setError("");
            await refresh();
          }}
          onError={setError}
        />
      ) : (
        <Vault
          autoSave={status.autoSave}
          onChanged={refresh}
          onError={setError}
          onNotice={setNotice}
        />
      )}
    </div>
  );
}

function Setup({ onDone, onError }) {
  const [step, setStep] = useState(1);
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [hints, setHints] = useState([
    { question: HINT_PRESETS[0], answer: "" },
    { question: HINT_PRESETS[1], answer: "" },
    { question: HINT_PRESETS[2], answer: "" },
  ]);
  const [setup, setSetup] = useState(null);
  const [totp, setTotp] = useState("");
  const [recoveryCodes, setRecoveryCodes] = useState([]);

  async function startSetup(event) {
    event.preventDefault();
    onError("");
    if (password !== confirm) {
      onError("Les deux mots de passe ne correspondent pas");
      return;
    }
    try {
      const result = await api.setupStart({ password, hints });
      setSetup(result);
      setStep(3);
    } catch (err) {
      onError(err.details?.issues ? `${err.message}: ${err.details.issues.join(", ")}` : err.message);
    }
  }

  async function confirmSetup(event) {
    event.preventDefault();
    onError("");
    try {
      const result = await api.setupConfirm({ pendingId: setup.pendingId, totp });
      setRecoveryCodes(result.recoveryCodes);
      setStep(4);
    } catch (err) {
      onError(err.message);
    }
  }

  return (
    <main className="shell narrow">
      <section className="card">
        <p className="eyebrow">Première ouverture</p>
        <h1>Protéger le coffre</h1>
        <ol className="steps">
          <li className={step === 1 ? "active" : ""}>Mot de passe</li>
          <li className={step === 2 ? "active" : ""}>3 questions</li>
          <li className={step === 3 ? "active" : ""}>MFA</li>
          <li className={step === 4 ? "active" : ""}>Secours</li>
        </ol>

        {step === 1 ? (
          <form onSubmit={(e) => { e.preventDefault(); setStep(2); }}>
            <label>Mot de passe maître
              <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} required minLength={12} />
            </label>
            <label>Confirmation
              <input type="password" value={confirm} onChange={(e) => setConfirm(e.target.value)} required minLength={12} />
            </label>
            <p className="muted">12 caractères minimum, avec majuscule, minuscule, chiffre et symbole.</p>
            <button type="submit">Continuer</button>
          </form>
        ) : null}

        {step === 2 ? (
          <form onSubmit={startSetup}>
            {hints.map((hint, index) => (
              <fieldset key={index}>
                <legend>Question {index + 1}</legend>
                <input
                  list="hint-presets"
                  value={hint.question}
                  onChange={(e) => {
                    const next = [...hints];
                    next[index] = { ...next[index], question: e.target.value };
                    setHints(next);
                  }}
                  required
                />
                <input
                  placeholder="Réponse"
                  value={hint.answer}
                  onChange={(e) => {
                    const next = [...hints];
                    next[index] = { ...next[index], answer: e.target.value };
                    setHints(next);
                  }}
                  required
                />
              </fieldset>
            ))}
            <datalist id="hint-presets">
              {HINT_PRESETS.map((item) => <option key={item} value={item} />)}
            </datalist>
            <div className="row">
              <button type="button" className="ghost" onClick={() => setStep(1)}>Retour</button>
              <button type="submit">Activer le MFA</button>
            </div>
          </form>
        ) : null}

        {step === 3 && setup ? (
          <form onSubmit={confirmSetup}>
            <p>Scannez ce QR code avec votre application MFA, puis saisissez le code à 6 chiffres.</p>
            <img className="qr" src={setup.qrDataUrl} alt="QR code MFA password-safe" />
            <p className="mono">{setup.secret}</p>
            <label>Code MFA
              <input value={totp} onChange={(e) => setTotp(e.target.value)} inputMode="numeric" required />
            </label>
            <button type="submit">Créer le coffre</button>
          </form>
        ) : null}

        {step === 4 ? (
          <div>
            <p>Conservez ces codes de secours hors ligne. Chaque code ne sert qu'une fois.</p>
            <ul className="codes">
              {recoveryCodes.map((code) => <li key={code}>{code}</li>)}
            </ul>
            <button onClick={onDone}>Ouvrir le coffre</button>
          </div>
        ) : null}
      </section>
    </main>
  );
}

function Unlock({ onUnlocked, onError }) {
  const [password, setPassword] = useState("");
  const [challengeId, setChallengeId] = useState("");
  const [totp, setTotp] = useState("");
  const [recover, setRecover] = useState(false);
  const [questions, setQuestions] = useState([]);
  const [answers, setAnswers] = useState(["", "", ""]);
  const [newPassword, setNewPassword] = useState("");

  async function submitPassword(event) {
    event.preventDefault();
    onError("");
    try {
      const result = await api.unlockPassword(password);
      setChallengeId(result.challengeId);
    } catch (err) {
      onError(err.message);
    }
  }

  async function submitMfa(event) {
    event.preventDefault();
    onError("");
    try {
      await api.unlockMfa({ challengeId, totp });
      await onUnlocked();
    } catch (err) {
      onError(err.message);
    }
  }

  async function startRecover() {
    onError("");
    try {
      const result = await api.hints();
      setQuestions(result.questions);
      setRecover(true);
    } catch (err) {
      onError(err.message);
    }
  }

  async function submitRecover(event) {
    event.preventDefault();
    onError("");
    try {
      await api.recover({ answers, newPassword, totp });
      setRecover(false);
      setChallengeId("");
      onError("");
      alert("Mot de passe réinitialisé. Ouvrez le coffre avec le nouveau mot de passe et le MFA.");
    } catch (err) {
      onError(err.details?.issues ? `${err.message}: ${err.details.issues.join(", ")}` : err.message);
    }
  }

  return (
    <main className="shell narrow">
      <section className="card">
        <p className="eyebrow">Coffre verrouillé</p>
        <h1>{recover ? "Récupération" : "Ouvrir password-safe"}</h1>
        {!recover && !challengeId ? (
          <form onSubmit={submitPassword}>
            <label>Mot de passe maître
              <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} required />
            </label>
            <button type="submit">Continuer</button>
            <button type="button" className="link" onClick={startRecover}>Mot de passe oublié</button>
          </form>
        ) : null}
        {!recover && challengeId ? (
          <form onSubmit={submitMfa}>
            <label>Code MFA ou code de secours
              <input value={totp} onChange={(e) => setTotp(e.target.value)} required autoFocus />
            </label>
            <button type="submit">Déverrouiller</button>
          </form>
        ) : null}
        {recover ? (
          <form onSubmit={submitRecover}>
            {questions.map((question, index) => (
              <label key={question}>{question}
                <input
                  value={answers[index]}
                  onChange={(e) => {
                    const next = [...answers];
                    next[index] = e.target.value;
                    setAnswers(next);
                  }}
                  required
                />
              </label>
            ))}
            <label>Nouveau mot de passe
              <input type="password" value={newPassword} onChange={(e) => setNewPassword(e.target.value)} required />
            </label>
            <label>Code MFA
              <input value={totp} onChange={(e) => setTotp(e.target.value)} required />
            </label>
            <button type="submit">Réinitialiser</button>
            <button type="button" className="ghost" onClick={() => setRecover(false)}>Retour</button>
          </form>
        ) : null}
      </section>
    </main>
  );
}

function Vault({ autoSave, onChanged, onError, onNotice }) {
  const [entries, setEntries] = useState([]);
  const [query, setQuery] = useState("");
  const [form, setForm] = useState(emptyForm());
  const [editingId, setEditingId] = useState(null);
  const [showForm, setShowForm] = useState(false);
  const [revealed, setRevealed] = useState({});
  const [tab, setTab] = useState("coffre");
  const [events, setEvents] = useState([]);
  const [autosaveForm, setAutosaveForm] = useState(emptyForm());
  const [settings, setSettings] = useState({ currentPassword: "", newPassword: "", totp: "" });

  async function load() {
    const result = await api.entries();
    setEntries(result.entries);
  }

  useEffect(() => {
    load().catch((err) => onError(err.message));
  }, []);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return entries;
    return entries.filter((entry) =>
      [entry.label, entry.title, entry.appName, entry.username, entry.appUrl, entry.comments]
        .join(" ")
        .toLowerCase()
        .includes(q),
    );
  }, [entries, query]);

  function edit(entry) {
    setEditingId(entry.id);
    setForm({
      ...entry,
      recordedAt: toLocalInput(entry.recordedAt),
    });
    setShowForm(true);
    setTab("coffre");
  }

  async function save(event) {
    event.preventDefault();
    onError("");
    try {
      const payload = { ...form, recordedAt: new Date(form.recordedAt).toISOString() };
      if (editingId) await api.updateEntry(editingId, payload);
      else await api.createEntry(payload);
      setShowForm(false);
      setEditingId(null);
      setForm(emptyForm());
      await load();
      onNotice(editingId ? "Compte mis à jour" : "Compte enregistré");
      window.scrollTo({ top: 0, behavior: "smooth" });
    } catch (err) {
      onError(err.message);
    }
  }

  async function saveAuto(event) {
    event.preventDefault();
    onError("");
    try {
      await api.autosave({
        ...autosaveForm,
        recordedAt: new Date(autosaveForm.recordedAt).toISOString(),
      });
      setAutosaveForm(emptyForm());
      await load();
      onNotice("Compte utilisé enregistré automatiquement");
      window.scrollTo({ top: 0, behavior: "smooth" });
    } catch (err) {
      onError(err.message);
    }
  }

  return (
    <main className="shell">
      <nav className="tabs">
        {[
          ["coffre", "Coffre"],
          ["auto", "Enregistrement auto"],
          ["journal", "Journal"],
          ["reglages", "Réglages"],
        ].map(([id, label]) => (
          <button key={id} className={tab === id ? "active" : ""} onClick={() => setTab(id)}>
            {label}
          </button>
        ))}
      </nav>

      {tab === "coffre" ? (
        <>
          <div className="toolbar">
            <input
              placeholder="Rechercher un compte"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
            <button
              onClick={() => {
                setEditingId(null);
                setForm(emptyForm());
                setShowForm(true);
              }}
            >
              Ajouter un compte
            </button>
          </div>
          {showForm ? (
            <EntryForm
              form={form}
              setForm={setForm}
              onSubmit={save}
              onCancel={() => setShowForm(false)}
              onGenerate={async () => {
                const result = await api.generatePassword();
                setForm((current) => ({ ...current, password: result.password }));
              }}
              submitLabel={editingId ? "Mettre à jour" : "Enregistrer"}
            />
          ) : null}
          <section className="grid">
            {filtered.length === 0 ? <p className="muted">Aucun compte dans le coffre.</p> : null}
            {filtered.map((entry) => (
              <article className="card entry" key={entry.id}>
                <div className="entry-head">
                  <div>
                    <p className="eyebrow">{entry.source === "auto" ? "Automatique" : "Manuel"}</p>
                    <h2>{entry.title}</h2>
                    <p className="muted">{entry.label}</p>
                  </div>
                  <span className="pill">{entry.appName || "Application"}</span>
                </div>
                <dl>
                  <div><dt>Enregistré le</dt><dd>{formatWhen(entry.recordedAt)}</dd></div>
                  <div><dt>Lien</dt><dd>{entry.appUrl ? <a href={entry.appUrl} target="_blank" rel="noreferrer">{entry.appUrl}</a> : "—"}</dd></div>
                  <div><dt>Utilisateur</dt><dd>{entry.username || "—"}</dd></div>
                  <div>
                    <dt>Mot de passe</dt>
                    <dd className="mono">{revealed[entry.id] ? entry.password : "••••••••••••"}</dd>
                  </div>
                  <div><dt>Commentaires</dt><dd>{entry.comments || "—"}</dd></div>
                </dl>
                <div className="row wrap">
                  <button className="ghost" onClick={() => setRevealed((c) => ({ ...c, [entry.id]: !c[entry.id] }))}>
                    {revealed[entry.id] ? "Masquer" : "Afficher"}
                  </button>
                  <button
                    className="ghost"
                    onClick={async () => {
                      await navigator.clipboard.writeText(entry.username || "");
                      await api.useEntry(entry.id);
                      onNotice("Nom d'utilisateur copié");
                    }}
                  >
                    Copier l'utilisateur
                  </button>
                  <button
                    className="ghost"
                    onClick={async () => {
                      await navigator.clipboard.writeText(entry.password || "");
                      await api.useEntry(entry.id);
                      onNotice("Mot de passe copié");
                    }}
                  >
                    Copier le mot de passe
                  </button>
                  <button className="ghost" onClick={() => edit(entry)}>Modifier</button>
                  <button
                    className="danger"
                    onClick={async () => {
                      if (!confirm("Supprimer ce compte ?")) return;
                      await api.deleteEntry(entry.id);
                      await load();
                    }}
                  >
                    Supprimer
                  </button>
                </div>
              </article>
            ))}
          </section>
        </>
      ) : null}

      {tab === "auto" ? (
        <section className="card">
          <h1>Enregistrement automatique</h1>
          <p>
            Lorsque le coffre est ouvert, password-safe peut enregistrer tout compte utilisé
            dans cette application : connexion, copie d'identifiants, ou capture confirmée
            depuis le navigateur. Les autres logiciels de la machine ne sont pas lus en secret.
          </p>
          <label className="switch">
            <input
              type="checkbox"
              checked={autoSave}
              onChange={async (e) => {
                await api.setAutosave(e.target.checked);
                await onChanged();
              }}
            />
            Activer l'enregistrement automatique
          </label>
          <EntryForm
            form={autosaveForm}
            setForm={setAutosaveForm}
            onSubmit={saveAuto}
            submitLabel="Enregistrer le compte utilisé"
            onGenerate={async () => {
              const result = await api.generatePassword();
              setAutosaveForm((current) => ({ ...current, password: result.password }));
            }}
          />
        </section>
      ) : null}

      {tab === "journal" ? (
        <section className="card">
          <h1>Journal du coffre</h1>
          <button
            className="ghost"
            onClick={async () => {
              const result = await api.audit();
              setEvents(result.events);
            }}
          >
            Actualiser
          </button>
          <ul className="audit">
            {events.map((event, index) => (
              <li key={`${event.created_at}-${index}`}>
                <strong>{event.action}</strong>
                <span>{event.detail}</span>
                <time>{formatWhen(event.created_at)}</time>
              </li>
            ))}
          </ul>
        </section>
      ) : null}

      {tab === "reglages" ? (
        <section className="card">
          <h1>Réglages</h1>
          <form
            onSubmit={async (event) => {
              event.preventDefault();
              try {
                await api.changePassword(settings);
                setSettings({ currentPassword: "", newPassword: "", totp: "" });
                onNotice("Mot de passe maître modifié");
              } catch (err) {
                onError(err.message);
              }
            }}
          >
            <label>Mot de passe actuel
              <input type="password" value={settings.currentPassword} onChange={(e) => setSettings({ ...settings, currentPassword: e.target.value })} required />
            </label>
            <label>Nouveau mot de passe
              <input type="password" value={settings.newPassword} onChange={(e) => setSettings({ ...settings, newPassword: e.target.value })} required />
            </label>
            <label>Code MFA
              <input value={settings.totp} onChange={(e) => setSettings({ ...settings, totp: e.target.value })} required />
            </label>
            <button type="submit">Changer le mot de passe</button>
          </form>
        </section>
      ) : null}
    </main>
  );
}

function EntryForm({ form, setForm, onSubmit, onCancel, onGenerate, submitLabel }) {
  function update(field, value) {
    setForm((current) => ({ ...current, [field]: value }));
  }
  return (
    <form className="card form-grid" onSubmit={onSubmit}>
      <label>Libellé<input value={form.label} onChange={(e) => update("label", e.target.value)} required /></label>
      <label>Titre<input value={form.title} onChange={(e) => update("title", e.target.value)} required /></label>
      <label>Date et heure d'enregistrement
        <input type="datetime-local" value={form.recordedAt} onChange={(e) => update("recordedAt", e.target.value)} required />
      </label>
      <label>Nom de l'application<input value={form.appName} onChange={(e) => update("appName", e.target.value)} /></label>
      <label>Lien de l'application ou du système
        <input type="url" value={form.appUrl} onChange={(e) => update("appUrl", e.target.value)} placeholder="https://" />
      </label>
      <label>Nom d'utilisateur<input value={form.username} onChange={(e) => update("username", e.target.value)} /></label>
      <label>Mot de passe
        <div className="row">
          <input type="text" value={form.password} onChange={(e) => update("password", e.target.value)} />
          <button type="button" className="ghost" onClick={onGenerate}>Générer</button>
        </div>
      </label>
      <label className="full">Commentaires
        <textarea value={form.comments} onChange={(e) => update("comments", e.target.value)} rows={3} />
      </label>
      <div className="row full">
        {onCancel ? <button type="button" className="ghost" onClick={onCancel}>Annuler</button> : null}
        <button type="submit">{submitLabel}</button>
      </div>
    </form>
  );
}
