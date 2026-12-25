# CyberLead AI v3.2 preview

Run `npm run preview` and open http://127.0.0.1:4185. The 3D scene uses local Three.js 0.179.1 modules with a static fallback when WebGL is unavailable. Only explicit DNS checks contact Cloudflare. The static site uses no bundler.

Run `npm run build` to copy the public files listed in `static-files.js` into `dist/`. Netlify publishes only this directory. API handlers stay in `netlify/functions`. Keep the Netlify CSP header and HTML policies in sync. The auditor allows the exact stylesheet hash of the printable agency report. If an injected Netlify badge triggers an inline script warning, check the project's badge setting before changing CSP.

- `/` contains the Ember Sentinel scene, a three-row interactive audit, pricing requests and the lead offer.
- `/auditor` contains CSV Audit, Inbox & Spam, and Agency Tools. Use “Load Sample Prospeo CSV” to try the v2 tools. The preview can download this sample but never transmits it to a webhook.
- `core/auditorEngine.js` exports CSV parsing, segmentation, exports, Clay estimation and DNS evaluation. The existing Telegram and Slack function adapter uses the same DNS evaluation with its native Node resolver and legacy SPF policy.

## Release checks

Run `npm test` and then `npm run test:release`. The latter rebuilds the static directory, compares the published files against the allowlist, checks both campaign exports and times a 50,000-row audit. Run it separately on an idle machine. Its ten-second timeout test deliberately stalls a simulated DNS resolver and verifies that a subsequent audit can finish. No production messages are sent.

For a full Netlify deployment use the repository root with `netlify.toml`. Uploading only the static output omits the bot functions. Keep the CSV worker in `netlify/lib/csv-worker.js` so it follows the module format of its packaged directory. Verify the packaged Telegram and Slack background functions with a CSV whenever the packaging configuration changes.

## Interpreting diagnostics

The ROI calculation is `(excluded rows × credits per row × value per credit − audit cost) / audit cost`. The HTML and print-ready agency report contains aggregate counts. Save it as PDF from the print dialog.

Launch Approval requires Ready leads, an MX/SPF/DMARC pass, low copy risk, a target within the conservative warmup guidance, and three Inbox observations. Google Workspace and Microsoft 365 outlooks show the local heuristic alongside manually recorded Gmail and Outlook results. Retest if the sender or copy changes.

## Integrations

- For n8n, use an HTTPS Webhook node in POST mode and allow the site origin in its CORS setup, including the Authorization header if used. The payload is `{ "leads": [...] }`. Configure your workflow to deduplicate or update by email/contact ID before enabling any downstream send.
- Clay receives one Ready lead per request, with a stable idempotency key. Paste the Webhook source URL and optionally its authentication token. If direct CORS requests fail, set a branch-scoped `CLAY_PREVIEW_ACCESS_KEY` of at least 24 characters and enter it in the Preview relay access key field. The relay only forwards to Clay webhook paths and disallows redirects. The preview caps Clay transfers at 100 leads. Use the reviewed Clay CSV for larger lists.
- Card and USDT selections generate email requests to CyberLead AI. This preview has no live payment credentials or payment collection.
