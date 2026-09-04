# pii-redact

Scrub PII from text before pasting it into ChatGPT/Claude/Gemini, then restore
the real values in the AI's reply afterwards. Single-file Python script, no
dependencies beyond the optional `cryptography` package for at-rest encryption.

```
Get-Clipboard | python redact.py scrub   | Set-Clipboard   # before pasting into an AI tool
Get-Clipboard | python redact.py unscrub | Set-Clipboard   # after pasting the reply back
```

Or with files:

```
python redact.py scrub   < prompt.txt   > scrubbed.txt
python redact.py unscrub < ai_reply.txt > reply.txt
```

## What it catches

Regex-based, no ML, no network calls — everything happens locally:

- Emails, IP addresses, monetary amounts (`ANY` region)
- UK National Insurance numbers, postcodes, mobile/landline numbers (`UK`)
- US phone numbers, SSNs (`US`)
- Your own custom terms (business/client names) — one per line in `terms.txt`

Regions are `US` and `UK` by default; restrict with the `regions` argument to
`scrub()` if you only need one.

## How it works

`scrub()` replaces each match with a stable placeholder like `[EMAIL_1]`,
building up a mapping (`pii_map.json`) as it goes. The same real value always
maps to the same placeholder within that mapping, so an AI reply that echoes
a redacted email back still lines up correctly. `unscrub()` reverses it.

Set `PII_REDACT_PASSWORD` before running to encrypt `pii_map.json` at rest
(AES via `cryptography`, PBKDF2-derived key, random salt per machine):

```
$env:PII_REDACT_PASSWORD = 'your passphrase'
```

Without it, the map is stored as plain JSON.

## Test

```
python redact.py selftest
```

## This vs. the desktop app

This script is the redaction engine, free and MIT-licensed. If you want a
GUI, one-click scrub/unscrub without touching a terminal, and saved custom
terms across sessions, there's a packaged Windows app built around this same
logic: **[Payroll Data Shield](https://evmaniac7.gumroad.com/l/yzsdzz)**
(£12.99 one-time, no subscription). There's also a free
**[browser-based demo](https://claude.ai/code/artifact/56ed83b8-9327-4ef1-9de2-42167137e406)**
if you just want to try the redaction before installing anything.

## License

MIT — see [LICENSE](LICENSE).
