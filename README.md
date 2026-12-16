# VoiceCall Automation — AI-Powered Outbound Calling Platform

A React + TypeScript + Express SaaS dashboard for initiating automated outbound phone calls via a configurable **n8n webhook** connected to the **Exotel Calling API**.

## Project Structure

```text
├── server.ts                          # Express + Vite server, n8n relay & Exotel callbacks
├── server/db.ts                       # SQLite persistence for calls & deduplicated callbacks
├── index.html                         # HTML entry point & Google Fonts
├── package.json                       # Dependencies and npm scripts
├── .env.example                       # Environment variable template (no secrets)
├── src/
│   ├── main.tsx                       # React entry point
│   ├── App.tsx                        # Main application state & view router
│   ├── index.css                      # Tailwind CSS v4 theme & typography tokens
│   ├── types/voicecall.ts             # Shared TypeScript interfaces
│   ├── services/n8nWebhook.ts         # Reusable n8n webhook client & API helpers
│   ├── utils/
│   │   ├── phone.ts                   # Country code & mobile number validation
│   │   ├── csv.ts                     # CSV contact import/export with validation
│   │   └── storage.ts                 # Non-sensitive localStorage preference helpers
│   └── components/
│       ├── Layout.tsx                 # Dark navy sidebar & top navigation bar
│       ├── DashboardView.tsx          # KPI overview, charts & recent activity
│       ├── OutboundCallView.tsx       # Outbound calling form & payload preview
│       ├── CallHistoryView.tsx        # Searchable, filterable & paginated logs
│       ├── ContactsView.tsx           # Contacts CRUD, consent verification & CSV
│       ├── AnalyticsView.tsx          # Recharts volume, distribution & language charts
│       ├── SettingsView.tsx           # Webhook URL, defaults & connection test
│       └── ui/StatusIndicator.tsx     # Accessible status & record source indicators
```

## Running Locally

1. Install dependencies:
   ```bash
   npm install
   ```

2. Create a `.env` file from `.env.example`:
   ```bash
   cp .env.example .env
   ```
   Optional environment variables:
   - `N8N_WEBHOOK_URL`: Server-side default webhook URL used when Server Relay mode is active.
   - `DATABASE_PATH`: Path to SQLite database file (defaults to `./data/voicecalls.sqlite`).
   - `EXOTEL_CALLBACK_BASIC_USER` and `EXOTEL_CALLBACK_BASIC_PASS`: HTTP Basic Authentication credentials for `POST /api/exotel/status-callback` (when embedded in the Exotel `StatusCallback` URL as `https://user:pass@your-host/api/exotel/status-callback`).
   - `EXOTEL_CALLBACK_TOKEN`: Application-managed shared token validated on `POST /api/exotel/status-callback` (`?token=...`, `X-Callback-Token`, or `Authorization: Bearer ...`).
   - `EXOTEL_WEBHOOK_SECRET`: Optional application-managed shared token (`?secret=...`, `?token=...`, `X-Webhook-Secret`, or `Authorization: Bearer ...`) when explicitly included in the callback configuration (Exotel does not send this automatically; unauthenticated callbacks are rejected).
   - `EXOTEL_ACCOUNT_SID`, `EXOTEL_API_KEY`, `EXOTEL_API_TOKEN`, `EXOTEL_SUBDOMAIN`: Optional server-only credentials for manual `POST /api/exotel/sync` refresh.
   - `VITE_N8N_WEBHOOK_URL`: Optional client-side default webhook URL.
   - `ALLOWED_ORIGIN`: Allowed CORS origins (defaults to `http://localhost:3000`).

3. Start the development server on port `3000`:
   ```bash
   npm run dev
   ```
   Open [http://localhost:3000](http://localhost:3000).

4. Production build & run:
   ```bash
   npm run build
   NODE_ENV=production npm start
   ```

## Connecting Your n8n + Exotel Workflow

1. Create an n8n workflow starting with a **Webhook** node (`POST`).
2. Add an **HTTP Request** node configured with your Exotel Account SID and API Key/Token (stored securely in n8n Credentials—never in frontend code) to trigger Exotel's Calls Connect API using `{{$json.phone}}`, `{{$json.message}}`, `{{$json.language}}`, and `{{$json.voice}}`.
3. Pass `CustomField={{$json.callId}}` and configure an authenticated `StatusCallback` URL (`https://<EXOTEL_CALLBACK_BASIC_USER>:<EXOTEL_CALLBACK_BASIC_PASS>@<YOUR_PUBLIC_APP_URL>/api/exotel/status-callback` for Exotel HTTP Basic Auth, or `<YOUR_PUBLIC_APP_URL>/api/exotel/status-callback?token=<EXOTEL_CALLBACK_TOKEN>`) with `StatusCallbackEvents[0]=terminal` or ringing/answered/terminal events so asynchronous status & duration updates match the initiated call record. Unauthenticated callbacks are rejected.
4. Add a **Respond to Webhook** node returning JSON confirmation, for example:
   ```json
   {
     "status": "initiated",
     "callSid": "{{$json.Call.Sid}}"
   }
   ```
5. For Direct Browser POST mode, configure CORS headers in your n8n Webhook/Respond node to allow your frontend origin (`http://localhost:3000` or your deployed URL), or switch to **Server Relay** mode in **Settings** for hosted public n8n instances.
