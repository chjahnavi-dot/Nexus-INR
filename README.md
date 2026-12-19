# Nexus IR · Incident Response Agent

A human-led SOC dashboard built with Flask, SQLite, Gemini, and the actual Hindsight persistent-memory service. Gemini analysis is advisory, Hindsight is queried and written through the official `hindsight-client`, and incident outcomes are only described as successful after an analyst explicitly verifies them.

## What it does

- Creates uniquely identified incidents, tracks severity/status, and records an audit timeline.
- Parses UTF-8 `.log`, `.txt`, and `.csv` uploads (2 MiB max) for common error, authentication-failure, HTTP 5xx, rate-limit, and permission-denial patterns. Uploaded contents are parsed as text only and are not persisted.
- Calls Hindsight **recall** and **reflect** before investigation, then calls Gemini with the retrieved context. Facts and hypotheses are shown separately.
- Retains an incident summary in Hindsight when configured. Retaining a verified outcome is a separate action: an analyst must supply the root cause, resolution, and verification evidence and explicitly confirm verification. Hindsight must accept the retain operation before the incident is marked resolved.
- Offers local incident history, real-time database metrics, severity charts, and CSV export.
- Never executes log content or automatically remediates systems.

Hindsight is not emulated with SQLite. The dashboard's Hindsight history and recommendations require a reachable Hindsight service and are returned from its API. SQLite stores incident workflow, human-entered resolution data, and an audit trail; it is not used as a substitute for Hindsight retrieval.

## Run locally

Requirements: Python 3.10+ and network access to the configured AI services.

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
```

Create a Gemini API key in [Google AI Studio](https://aistudio.google.com/apikey). Create a Hindsight Cloud account, create a memory bank, and keep its bank ID and API key. The app loads `.env` locally; Render should use its environment-variable settings.

```powershell
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

Copy `.env.example` to `.env`. Set these required server-side security values in `.env`:

```dotenv
INTEGRATION_ENCRYPTION_KEY=paste-the-generated-fernet-key
INTEGRATION_SETTINGS_PASSWORD=choose-a-long-unique-settings-password
```

Keep both values private. The encryption key protects saved provider credentials; the settings password authorizes settings and connection-test operations. Then start the app:

```powershell
py app.py
```

Open <http://127.0.0.1:5000>, select **Integration Settings** (or click **Integration setup** in the warning banner), enter the settings password, and configure:

1. **Gemini:** paste your Google AI Studio API key and leave the model as `gemini-2.5-flash`.
2. **Hindsight:** set the service URL to `https://api.hindsight.ai`, enter your existing bank ID, and paste the Hindsight API key. The key is optional for an unauthenticated self-hosted Hindsight instance.
3. Click **Save configuration**, then click **Test Gemini connection** and **Test Hindsight connection**. A provider only shows **Connected** after its real API test succeeds. Errors include safe diagnostic messages; keys are never returned by settings or health APIs. After tests succeed, the dashboard status updates automatically.

Blank API key fields preserve a key already saved; use the explicit “Clear saved ... API key” checkboxes to remove keys. Saved values are encrypted in `data/incidents.integrations.enc`, not stored in browser local storage. Do not lose `INTEGRATION_ENCRYPTION_KEY`: it is needed to decrypt saved credentials after restart. Never commit `.env` or encryption keys.

For the Hindsight URL and bank ID, non-empty values saved in Integration Settings take precedence. If either saved value is blank, the app falls back to `HINDSIGHT_BASE_URL` or `HINDSIGHT_BANK_ID` from `.env`; restart the app after editing `.env`.

Gemini keys are sent only from the Python server to Google's Gemini API. Hindsight credentials are sent only from the Python server to the configured Hindsight API. The browser sends new credentials once over the app connection when saving; serve the app over HTTPS when it is accessed beyond localhost.

### Configure Hindsight

Create a Hindsight Cloud account and memory bank, or run a compatible self-hosted Hindsight API. Configure its service URL, API key (optional for unauthenticated self-hosted servers), and bank ID in Integration Settings. The connection test performs a real Hindsight recall against that bank using the official `hindsight-client`; the Python service also uses the client for retain, recall, and reflect. Hindsight network/API errors are surfaced in the UI and do not create a false memory-success indicator.

### Demonstrate learning across three cases

1. Configure both Gemini and Hindsight and run both real connection tests until each dashboard status reports Connected.
2. In **New Incident**, use the guided sample sequence to load case 1, investigate it, validate a root cause and resolution using your own evidence, and submit the human-verification form. The case is retained in Hindsight as verified only after the external retain succeeds.
3. Repeat with the distinct service case and again record only a verified outcome.
4. Load the related authentication case. The application calls Hindsight recall and reflect before Gemini's investigation; inspect the returned memory evidence and recommendation context on the investigation page.

This workflow deliberately does not pre-seed fabricated “verified” fixes. The analyst must validate each outcome. Hindsight memories persist in the configured external bank across application restarts; SQLite persistence is configured separately.

## API

- `GET /api/health` — last successful live-connection status (never returns keys).
- `GET /api/integrations/config` — safe integration metadata and statuses (never returns keys).
- `PUT /api/integrations/config` — validate and save encrypted configuration; requires `X-Settings-Password`.
- `POST /api/integrations/test/gemini` — live Gemini generation check; requires `X-Settings-Password`.
- `POST /api/integrations/test/hindsight` — live Hindsight recall check; requires `X-Settings-Password`.
- `GET /api/dashboard` — counts, severity distribution, and recent incidents.
- `POST /api/incidents` — create an incident; performs available real integrations and reports any errors.
- `POST /api/incidents/<incident_id>/investigate` — rerun the real Gemini/Hindsight investigation after setup or a provider issue.
- `GET /api/incidents/<incident_id>` — incident fields and audit timeline.
- `PATCH /api/incidents/<incident_id>` — update status to Open/Investigating or change severity.
- `POST /api/incidents/<incident_id>/resolve` — analyst-verified resolution; requires Hindsight.
- `POST /api/logs/analyze` — multipart upload (`file`) and text-only parsing.
- `GET /api/hindsight/history` — live Hindsight recall results.

The JSON response for a newly created incident clearly indicates if Gemini or Hindsight was not configured or returned an error. No fake AI answer or local memory fallback is returned.

## Tests

```powershell
python -m unittest discover -s tests -v
```

Tests cover incident creation and validation, dashboard counts, log parsing and invalid encoding, status transition protections, Hindsight retain-before-resolution, encrypted settings/no-secret responses, configuration validation, and successful/failed provider test behavior.

## Render deployment

1. Push this project to GitHub and create a Render Blueprint using `render.yaml`.
2. Set `INTEGRATION_ENCRYPTION_KEY` to a generated Fernet key and `INTEGRATION_SETTINGS_PASSWORD` to a long unique password in the Render dashboard. Do not rotate the encryption key unless you first migrate or re-enter saved provider credentials.
3. Configure the Gemini key and Hindsight URL, API key, and bank ID in Integration Settings, then run both provider tests. Alternatively, set provider environment variables in Render and still run the tests before expecting Connected status.
4. The blueprint mounts a persistent disk at `/var/data`; SQLite uses `/var/data/incidents.db` and encrypted provider settings are stored beside it. Hindsight memories remain in the external Hindsight bank.
5. Keep credentials private and restrict dashboard access through your deployment/network policy before exposing it to a wider audience.

Render's persistent disk requires a paid web-service plan. Do not remove the disk if local SQLite incident history must survive deploys and restarts.
