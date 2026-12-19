# Aegis Vault

A local Flask workspace for screening prompts, masking recognized sensitive values before any model request, and recording a verifiable audit trail. It includes a demo response mode and an optional Gemini integration.

> **Security note:** The redactor and prompt-injection scanner use heuristics. They are useful guardrails, not a guarantee that every secret or unsafe instruction will be detected. Users review and explicitly confirm the sanitized payload before it is sent. Wrap arbitrary private content in `[[sensitive:...]]` to force local masking (for example, `[[sensitive:Project Cedar]]`). New audit entries store only sanitized prompt/response text and do not retain the original-value map. Existing encrypted vault values in older databases are not modified. Model output is displayed as text and is never executed; no tools are connected to the model. This prototype is not a substitute for a reviewed production security design.

## Requirements

- Python 3.11 or newer
- A terminal in the project directory

## Set up on Windows

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
Copy-Item .env.example .env
```

Generate three independent keys:

```powershell
python -c "import secrets; print('SECRET_KEY=' + secrets.token_urlsafe(48)); print('HMAC_KEY=' + secrets.token_urlsafe(48)); print('VAULT_KEY=' + secrets.token_hex(32))"
```

Put each generated value on its matching line in `.env`. Keep `.env` private; it is excluded from Git. Leave `GEMINI_API_KEY` blank to use demo responses, or add an API key from your own Google AI account for model-backed responses.

## Start the application

Create one account for each built-in role:

```powershell
python seed.py
```

The command creates any missing built-in accounts, including the first administrator, and prints new passwords once. Save them in a password manager. Then start the local development server:

```powershell
python app.py
```

Open <http://127.0.0.1:5000>. The health endpoint is <http://127.0.0.1:5000/healthz>.

For a Windows-friendly WSGI server behind a TLS-terminating reverse proxy:

```powershell
$env:APP_ENV = "production"
waitress-serve --listen=127.0.0.1:5000 app:app
```

## Roles

| Role | Prompt access | Audit dashboard |
| --- | --- | --- |
| `intern` | Send prompts | No |
| `junior` | Send prompts | Yes |
| `developer` | Send prompts | Yes |
| `auditor` | Read-only | Yes |
| `security_officer` | Send prompts and run simulations | Yes |
| `admin` | Send prompts | Yes, plus user management |

Anyone can register through the sign-up page. New accounts are assigned the `intern` role and can submit prompts immediately. Each prompt must pass a sanitized pre-send review and explicit confirmation before the model is called. Every signed-in user has a **My History** page containing only prompts submitted from their account. Users with dashboard access also have an **Audit Log** link to the shared, integrity-checked activity view. Auditors remain read-only so they can independently review activity without submitting prompts. Signed-in users can update their username, display name, and password; password changes and administrator resets invalidate other active sessions for that account. Administrators can submit prompts, change roles, disable or re-enable accounts, and reset passwords; the app prevents removal or disabling of the last active administrator.

## Tests

```powershell
python -m pytest -q
```

## Configuration and deployment

- `SECRET_KEY` signs Flask sessions. `HMAC_KEY` signs response, review-confirmation, and audit data. `VAULT_KEY` is retained to read prior encrypted audit values; new prompt entries do not store original-value maps.
- Keep these keys stable and backed up. Losing or rotating `HMAC_KEY` prevents validation of existing audit entries; losing or rotating `VAULT_KEY` makes prior encrypted vault values unreadable.
- Set `APP_ENV=production` behind HTTPS to enable secure session cookies and template caching. Keep the WSGI server bound to localhost behind a TLS-terminating reverse proxy; `python app.py` is for local development only.
- The application creates missing tables and applies account and audit-owner migrations automatically for SQLite databases. Other database engines require migrations before startup. Add a managed migration workflow before further schema changes in a deployed database.
- Sign-up throttling is in-memory and per process. For a multi-instance deployment, enforce registration limits at a shared reverse proxy or rate-limit service.
- The outbound filter recognizes common credentials and identifiers, including email addresses, formatted phone numbers, SSNs, dates of birth, payment cards, IBANs, CNICs, IPv4 addresses, and private-key blocks. It cannot reliably infer every name, address, or confidential fact from free text.
