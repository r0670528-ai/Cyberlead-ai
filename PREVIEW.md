# CyberLead AI v2.5 preview

Run `npm run preview` and open http://127.0.0.1:4185. No packages or API keys are required for the local tools. The 3D scene loads a pinned Three.js module from a CDN and renders a static fallback when WebGL is unavailable. Public DNS checks contact Cloudflare only when requested.

- `/` contains the Ember Sentinel scene, a three-row interactive audit, pricing requests and the lead offer.
- `/auditor` contains CSV Audit, Inbox & Spam, and Agency Tools. Use “Load Sample Prospeo CSV” to try the v2 tools. The preview can download this sample but never transmits it to a webhook.
- `core/auditorEngine.js` exports CSV parsing, segmentation, exports, Clay estimation and DNS evaluation. The existing Telegram and Slack function adapter uses the same DNS evaluation with its native Node resolver and legacy SPF policy.

## Interpreting diagnostics

The ROI calculation is `(excluded rows × credits per row × value per credit − audit cost) / audit cost`. The HTML and print-ready agency report contains aggregate counts. Save it as PDF from the print dialog.

Launch Approval requires Ready leads, an MX/SPF/DMARC pass, low copy risk, a target within the conservative warmup guidance, and three Inbox observations. Google Workspace and Microsoft 365 outlooks show the local heuristic alongside manually recorded Gmail and Outlook results. Retest if the sender or copy changes.

## Integrations

- For n8n, use an HTTPS Webhook node in POST mode and allow the site origin in its CORS setup, including the Authorization header if used. The payload is `{ "leads": [...] }`. Configure your workflow to deduplicate or update by email/contact ID before enabling any downstream send.
- Clay receives one Ready lead per request, with a stable idempotency key. Paste the Webhook source URL and optionally its authentication token. If direct CORS requests fail, set a branch-scoped `CLAY_PREVIEW_ACCESS_KEY` of at least 24 characters and enter it in the Preview relay access key field. The relay only forwards to Clay webhook paths and disallows redirects. The preview caps Clay transfers at 100 leads. Use the reviewed Clay CSV for larger lists.
- Card and USDT selections generate email requests to CyberLead AI. This preview has no live payment credentials or payment collection.
