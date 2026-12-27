# CyberLead bot configuration

Use Node.js 22.12+ and install from the root lockfile. Keep secrets in function environment variables, outside the public site and Git. The browser auditor does not depend on these settings.

## Accounts

- Set `CYBERLEAD_PRO_KEYS` and `CYBERLEAD_AGENCY_KEYS` to comma-separated keys. Use the prefix `CL-PRO-` or `CL-AGENCY-` followed by at least four letters, digits, underscores or hyphens. Use a long random suffix for real customers. No built-in keys are accepted.
- Activate with `/auth KEY` in a private Telegram chat or `/cyberlead auth KEY` in Slack. Activations are per Telegram user or per Slack workspace and user. A configured key can activate multiple users. Removing a key revokes the corresponding activations when the new configuration takes effect.
- The site-scoped Blobs store `cyberlead-bot-accounts` holds keyed hashes for activations, quota windows and delivery deduplication. Rotating the bot token or Slack signing secret changes that service's account hashes. Keep preview credentials separate from production. Storage must be available for quota, file and license operations.
- Free allows 100 nonblank data rows per file, three text checks per UTC day and a verification footer on reports. Paid accounts have no plan-based row or text quota. The technical ceiling for all plans is 15 MiB (15,728,640 bytes) and 100,000 nonblank CSV data records, excluding the header. Download, parsing, MX checks and export share a 10-second budget. Delivery of the reply is separate. Split large or complex files into smaller batches on timeout or memory pressure.

## Telegram

The `/api/telegram` webhook requires `TELEGRAM_BOT_TOKEN`, `TELEGRAM_WEBHOOK_SECRET` and `ADMIN_CHAT_ID`. Configure the same secret as Telegram's webhook `secret_token`. POST requests return 503 when configuration is incomplete and 403 when the supplied secret is missing or incorrect. Rotate any credentials shared in plain text before deployment.

Start a private draft check with `/check`. Only a private `/order description` sends the description, username and chat ID to the configured administrator. An ordinary message or service button never submits an order.

## Slack

Set `SLACK_SIGNING_SECRET` and `SLACK_BOT_TOKEN` for one workspace. Point both the `/cyberlead` slash command and Event Subscriptions at `/api/slack`. Enable app direct messages and subscribe to the bot event `message.im`. Grant `commands`, `im:history`, `chat:write`, `files:read` and `files:write`. Reinstall the app if its scopes change.

Upload one CSV directly in a bot DM. Files in public channels are ignored. The signed event is queued to the same deployment's `slack-files-background` function. If automatic URL detection is unavailable, set `CYBERLEAD_BOT_ORIGIN` to that deployment's HTTPS netlify.app origin. Both endpoints must be reachable by their callers. Keep the app token and signing secret private.

## Audits

- Telegram accepts `/dns example.com [selector]` and `/check draft text`. Slack accepts `/cyberlead dns example.com [selector]` and `/cyberlead check draft text`. DNS reports are shared in the Slack channel. Text and activation responses are ephemeral. DKIM probes report published keys only. Supply the selector from a signed message when the default probes miss it.
- Send a UTF-8 CSV with Email, First Name, Company Name and Email Status. Include the original verification and opt-out fields. Strict mode holds missing evidence for review. Add Instantly or Smartlead to the caption to select one export, or omit it for both. Only Ready contacts are exported, with the default one-contact-per-company rule. Zero eligible rows produce a report without files.
- The bot processes files in memory. The messaging service holds the original and returned files. Browser-only settings and suppression lists are unavailable to the bots. Apply opt-outs before sending files. Use the web auditor for local-only audits. Opt-outs and explicit role-based or do-not-mail results block linked records, even through multiple merges. An address verified only in a different email slot stays in review.
- Flight Score is the percentage routed, capped at 99 for a partial list. Bounce risk is modeled. The bot checks up to 500 eligible domains per file. Unconfirmed MX, including timeouts and domains beyond that limit, requires review. Retry with smaller batches.
- The browser and both bots apply the shared public disposable-domain list in core/rules/complianceRules.json. For additional server-only exclusions set CYBERLEAD_BOT_SUPPRESSION to comma, whitespace or semicolon separated emails and domains in the function environment. Domains also cover their subdomains. An invalid entry is skipped, the valid entries still apply, and the report and function log show a warning (positions only). Fix it promptly, since the skipped contact is not blocked. This list applies to all bot users. Never store private contacts in the public rules file.
