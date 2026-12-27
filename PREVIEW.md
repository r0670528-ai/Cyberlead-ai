# CyberLead AI v3.2.4 · DNS Syntax & Opt-Out Coverage

Run `npm run preview` and open http://127.0.0.1:4185. The 3D scene uses local Three.js 0.179.1 modules with a static fallback when WebGL is unavailable. Only explicit DNS checks contact Cloudflare. The static site uses no bundler.

Run `npm run build` to copy the public files listed in `static-files.js` into `dist/`. Netlify publishes only this directory. API handlers stay in `netlify/functions`. Keep the Netlify CSP header and HTML policies in sync. The public HUD iframe inherits CSP. Its current script is pinned by SHA-256. Its CSS embeds the viewport dimensions, so inline style elements are permitted. Inline event handlers and style attributes remain blocked. If the HUD script changes, review the new code and update the pin and tests together. The local preview server sends a noindex header. The public home page is indexable.

- `/` contains the Ember Sentinel scene, a three-row interactive audit, pricing requests and the lead offer.
- `/auditor` contains CSV Audit, Inbox & Spam, and Agency Tools. Use “Load Sample CSV” to try Pro tools with fictional leads. Uploading another file restores your actual access level.
- `core/auditorEngine.js` exports CSV parsing, segmentation, exports, Clay estimation and DNS evaluation. The existing Telegram and Slack function adapter uses the same DNS evaluation with its native Node resolver and legacy SPF policy.

## Consent and verification

The browser and both bot workers use the same CSV rules. A CRM opt-out, unsubscribe reason or withdrawn subscription overrides a valid mailbox. Ignoring a contact ID or personal LinkedIn profile only changes the visible mapping. The audit still checks those source identifiers for opt-outs. An alternate address listed for an opted-out contact is excluded wherever it appears as a primary address in that import. This exact match does not merge separate people. Consent columns with CRM scope words (Has Opted Out, Global Unsubscribe, Marketing Consent) are recognized. FALSE in an opt-in column counts as an opt-out, and an empty cell is neutral.

A blocked domain includes its subdomains. Alternate addresses are checked against the blocklist by address and by company domain. For free and disposable providers only the exact alternate address counts.

Unknown, risky or unrecognized values in a catch-all column require manual review. Catch-all flags, domain labels and composite verification results send the domain to quarantine. A missing verification date is optional. Invalid calendar dates, dates more than one day in the future and verification older than 180 days require manual review. Use YYYY-MM-DD or an ISO timestamp for portable date parsing.

Tags, list names, lifecycle stages and reply outcomes exclude a contact only when they contain an explicit opt-out, complaint or invalid status. Other labels are neutral. FALSE in an email permission column counts as an opt-out.

An SPF record with a malformed term (for example a space inside `include:`) or a DMARC record with an unusable `rua` or `ruf` address needs review and does not pass sender approval. The check covers syntax only. It does not resolve nested includes or count SPF lookups.

## Web access

Starter allows 500 records per CSV, audit, review and quarantine downloads. Pro allows 50,000, campaign CSV/JSON, the launch pack, Clay exports and Claygent. The display density setting is independent of the plan. The Pro request opens an email order form.

Set `CYBERLEAD_WEB_PRO_KEYS` in the function environment to comma-separated, individually issued high-entropy keys with prefix `CL-PRO-` or `CL-AGENCY-` and 24–128 letters, digits, underscores or hyphens. Keep these separate from bot keys. The same-origin `/api/web-access` endpoint accepts only a key. The page retains a successful decision in memory until reload. Without configured keys Starter remains active. This client-side feature gate cannot prevent modification of downloaded JS. It provides no billing or server-side entitlement enforcement for local CSV operations.

Client and agency blocklist imports merge by default. Replace requires confirmation. Fix an invalid edit before export. Unfinished drafts may contain sensitive text and are saved in this browser alongside the last valid list. Use a private device and clear site data when retiring it.

## Release checks

Run `npm test`, `npm run test:diagnostics` (145 checks with synthetic data on Node 22.15+), and `npm run test:release`. The latter rebuilds the static directory, compares the published files against the allowlist, checks both campaign exports and times a 50,000-row audit. Run it separately on an idle machine. Its ten-second timeout test deliberately stalls a simulated DNS resolver and verifies that a subsequent audit can finish. No production messages are sent.

For `npm run test:browser`, provide Playwright locally or set `PLAYWRIGHT_MODULE` to its file URL. The default browser is Edge on Windows and Chromium elsewhere. Set `BROWSER_CHANNEL` to override. Optionally point `CYBERLEAD_HUD_PATH` at a trusted local copy of the public HUD script to exercise the CSP against that release. The suite uses loopback, a temporary key and synthetic CSVs. External browser requests fail the test.

For a full Netlify deployment use the repository root with `netlify.toml`. Uploading only the static output omits the bot functions. Keep the CSV worker in `netlify/lib/csv-worker.js` so it follows the module format of its packaged directory. Verify the packaged Telegram and Slack background functions with a CSV whenever the packaging configuration changes.

## Interpreting diagnostics

The ROI calculation is `(excluded rows × credits per row × value per credit − audit cost) / audit cost`. The HTML and print-ready agency report contains aggregate counts. Save it as PDF from the print dialog.

Launch Approval requires Ready leads, an MX/SPF/DMARC pass, low copy risk, a target within the conservative warmup guidance, and three Inbox observations. Google Workspace and Microsoft 365 outlooks show the local heuristic alongside manually recorded Gmail and Outlook results. Retest if the sender or copy changes.

## Integrations

- Use Download Ready JSON for n8n or the enrichment CSV for Clay. Transfer the reviewed files separately. The browser does not post leads to a webhook. The legacy Clay relay remains a separate function.
- Card and USDT selections generate email requests to CyberLead AI. This preview has no live payment credentials or payment collection.
