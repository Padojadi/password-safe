# password-safe

Coffre-fort de mots de passe, avec frontend et backend séparés.

## Contenu

- `frontend/` : interface web
- `backend/` : API, chiffrement, MFA, questions de hint
- `desktop/` : application cliquable locale
- `extension/` : capture navigateur avec confirmation

## Protection

- Mot de passe maître
- MFA TOTP
- 3 questions de hint
- Codes de secours
- Chiffrement AES-256-GCM des comptes

## Lancement local

```bash
npm run install:all
npm run build
PASSWORD_SAFE_DATA="$HOME/.password-safe" npm start
```

L'application écoute sur `http://127.0.0.1:8787`.

## Enregistrement automatique

Quand le coffre est ouvert, password-safe enregistre les comptes utilisés dans l'application et ceux confirmés par l'extension navigateur. Il ne lit pas en secret les autres logiciels de la machine.
