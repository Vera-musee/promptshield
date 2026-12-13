# PromptShield

Screen text before your AI agent reads it.

Teams now feed tickets, emails, logs and documents straight into AI agents. That makes every pasted document an untrusted input: a planted instruction can steer the agent, and a leaked key in the text ends up in prompts, logs and third-party systems. PromptShield is the checkpoint before the agent acts — paste the text, get a verdict, and copy a cleaned version that is safe to hand over.

## What it does

- **Scans** pasted text or a dropped `.txt` / `.md` / `.json` / `.log` file for:
  - indirect prompt injection (instruction overrides, system-prompt probing, persona overrides, jailbreaks, hidden text, base64 payloads)
  - agent manipulation (tool invocation, command execution, exfiltration instructions and callback URLs)
  - leaked secrets (AWS keys, GitHub/Slack tokens, private keys, JWTs, credential assignments)
  - sensitive data (payment cards with Luhn check, emails, phone numbers, ID-like numbers)
- **Verdict**: Safe / Caution / Block with a 0–100 risk score and findings grouped by category, each with severity, line number and a redacted snippet.
- **Cleaned text**: injection lines removed, secrets and sensitive data redacted inline — copy or download, ready to paste into your agent.
- **History**: recent scans kept in `localStorage` with verdict chips; click to re-open.
- **Samples**: clean ticket, injection, and leaked-secret payloads built in.
- Keyboard: `Ctrl`/`Cmd` + `Enter` to scan.

Everything runs in the browser. No text is uploaded, no account, no tracking — which matters when the text you are screening contains the very secrets you are looking for.

## Run locally

No build step, no dependencies.

```bash
cd site
python3 -m http.server 8000
# open http://localhost:8000
```

Any static file server works. Try `?sample=injection` for a pre-loaded demo state.

## Tests

```bash
node test/scanner.test.mjs
```

Covers the three built-in samples end to end: verdicts, scores, line numbers, cleaned output, and that no secret survives cleaning.

## Architecture

```
site/
  index.html   page structure
  styles.css   dark UI, responsive two-panel layout
  app.js       UI wiring: input, file drop, history, rendering
  scanner.js   pure scanning + cleaning logic, no I/O
amplify.jsonc  Amplify deployment config (static, no build)
test/          Node tests against the shipped samples
```

`scanner.js` is a set of weighted detection rules. Each rule contributes its score once per scan, so repetition does not inflate the verdict: under 25 is Safe, 25–59 Caution, 60+ Block. Cleaning drops whole lines that carry injection or manipulation findings and redacts secret/sensitive matches inline, preserving the rest of the document.

## Deploy on AWS Amplify

PromptShield is a no-build static site, so it deploys on the Amplify free (Basic) plan: $0/month, no expiry, and usage over the included limits pauses the site instead of billing. Included limits cover far more traffic than a tool like this will see (100 GB transfer and 1M CDN requests per month at time of writing).

With the AWS CLI and the Amplify skill from the AWS Agent Toolkit installed:

```bash
aws login                          # temporary credentials from console login
aws amplifygen3 local init         # writes amplify.jsonc
aws amplifygen3 deploy             # preview environment
aws amplifygen3 deploy --env production
```

`amplify.jsonc` points `output_directory` at `site/` with no install or build step. Alternatively, connect the GitHub repository in the Amplify console for push-to-deploy, or upload a zip of `site/` manually. Full research notes, free-tier limits and credential options are in [NOTES.md](NOTES.md).

## Cost

$0 on the Amplify Basic plan. The app has no backend, no database and no per-request compute; hosting is static files on a CDN.

## License

MIT — see [LICENSE](LICENSE).
