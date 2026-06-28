# SecretHunterX v3

A passive secret-detection scanner for bug bounty and security review workflows. It crawls pages and JavaScript bundles, applies 175+ credential/token patterns plus entropy analysis, scores each match for confidence, and produces a filterable HTML report.

> **This tool performs passive detection only.** It never uses a discovered credential to call any live API (no AWS STS, no Slack `auth.test`, etc). Every finding is labeled `UNVERIFIED — pattern/context match only` and must be manually confirmed before you report it.

---

## What it does

- Crawls a page, follows links (`--depth`), and fetches every linked JS file
- De-minifies JS (if `jsbeautifier` is installed) for better pattern matches
- Follows webpack chunk references and source maps to scan the original code
- Optionally pulls historical JS from the Wayback Machine (`--wayback`)
- Optionally probes common exposed paths like `.env`, `.git/config`, backup SQL dumps (`--probe`)
- Scores every match for confidence (0–100) based on context — not just the regex that matched
- Outputs JSON, CSV, and/or an interactive HTML report
- Supports incremental scans: save a checkpoint, rerun later, see only what's new (`--diff`)

## What it does **not** do

- It does not verify that a found key/token actually works
- It does not call out to AWS, Slack, Stripe, GitHub, or any other provider using a discovered credential
- It does not exploit anything it finds — it only flags it for a human to confirm

If you need to confirm a finding is live, do that manually and carefully, ideally only against assets you're authorized to test, and only via the provider's own intended auth flow.

---

## Requirements

```bash
pip install requests
```

Optional, for better results:

```bash
pip install jsbeautifier beautifulsoup4 pyyaml colorama
```

| Package | What it adds | Without it |
|---|---|---|
| `jsbeautifier` | De-minifies JS before scanning | Scans raw minified JS (still works, slightly lower hit rate) |
| `beautifulsoup4` | Robust HTML parsing for links/scripts | Falls back to regex-based extraction |
| `pyyaml` | Lets `--patterns` accept `.yaml`/`.yml` | JSON-only custom patterns |
| `colorama` | Colored terminal output | Plain text output |

---

## Quick start

```bash
# Scan a single page + its JS, write an HTML report
python secret_hunter_v3.py -u https://target.com -oh report.html

# Also check for exposed .env/.git/config files and search Wayback Machine history
python secret_hunter_v3.py -u https://target.com --probe --wayback -oh report.html

# Scan a list of in-scope URLs, 20 threads, JSON output
python secret_hunter_v3.py -l scope.txt -t 20 -oj findings.json

# Scan a single local JS file (e.g. a downloaded bundle)
python secret_hunter_v3.py -f bundle.js -oh report.html

# Re-scan the same target later and only show NEW findings since last run
python secret_hunter_v3.py -u https://target.com --checkpoint state.json
python secret_hunter_v3.py -u https://target.com --checkpoint state.json --diff

# CI/CD mode — exit code equals the number of critical findings
python secret_hunter_v3.py -u https://target.com --ci
```

---

## CLI reference

### Input (pick at least one)

| Flag | Description |
|---|---|
| `-u, --url URL [URL ...]` | Page URL(s) to crawl |
| `-j, --js URL [URL ...]` | Direct JS file URL(s), skip page crawling |
| `-f, --file FILE [FILE ...]` | Local file(s) to scan |
| `-l, --list FILE` | File containing one URL per line |
| `--wayback-domain DOMAIN` | Scan Wayback Machine archive for a domain directly |

### Output

| Flag | Description |
|---|---|
| `-oj, --output-json FILE` | Write findings as JSON |
| `-oc, --output-csv FILE` | Write findings as CSV |
| `-oh, --output-html FILE` | Write interactive HTML report |

### Scan behavior

| Flag | Default | Description |
|---|---|---|
| `-t, --threads N` | 10 | Concurrent worker threads |
| `--depth N` | 1 | Spidering depth (1 = page + its JS only) |
| `--entropy N` | 3.5 | Shannon entropy threshold for generic high-entropy strings |
| `--no-entropy` | off | Disable entropy scanning, patterns only |
| `--no-sourcemaps` | off | Skip fetching `.js.map` files |
| `--no-chunks` | off | Skip following webpack chunk references |
| `--probe` | off | Probe common sensitive file paths (`.env`, `.git/config`, etc.) |
| `--wayback` | off | Pull historical JS for each `-u` target's domain |
| `--patterns FILE` | — | Load additional custom regex patterns from JSON/YAML |
| `--scope DOMAIN [...]` | — | Restrict crawling to these domains |
| `--exclude-scope DOMAIN [...]` | — | Exclude these domains from crawling |
| `--checkpoint FILE` | — | Save/load scan state for incremental runs |
| `--diff` | off | With `--checkpoint`, only report findings new since the last save |
| `--verbose-score` | off | Print the reasoning behind each confidence score |
| `--ci` | off | Exit with a status code equal to the critical-finding count |

### HTTP

| Flag | Description |
|---|---|
| `-H, --headers K:V [...]` | Custom request headers |
| `-C, --cookies K:V [...]` | Custom cookies |
| `--proxy URL` | Route requests through a proxy |
| `--rotate-ua` | Rotate User-Agent per request |

### Notifications

| Flag | Description |
|---|---|
| `--slack WEBHOOK_URL` | Post a summary of critical findings to Slack |
| `--discord WEBHOOK_URL` | Post a summary of critical findings to Discord |

---

## Understanding the output

Each finding includes:

- **Severity** — `critical` / `high` / `medium` / `low`, adjusted by context (see below)
- **Confidence (0–100)** — how likely this is a real, live, in-scope secret rather than a false positive
- **Score reasons** (`--verbose-score`) — the specific signals that pushed the score up or down
- **Verification status** — always `UNVERIFIED — pattern/context match only`

### How confidence scoring works

Starting from a baseline of 50, the score is adjusted by:

| Signal | Effect |
|---|---|
| Found in `/node_modules/`, `/vendor/`, `.min.js`, etc. | −10 to −25 |
| Found in a path containing `.example`, `/test/`, `/fixtures/`, `/docs/`, etc. | −30 |
| Pattern is a "public by design" key type (e.g. Stripe publishable key) | −15 |
| High entropy value (≥ 4.5) | +20 |
| Moderate entropy value (≥ 3.5) | +10 |
| Matched a vendor-specific token format (not a generic catch-all) | +20 |
| Found inside a live, directly reachable sensitive file (`--probe` hit) | +25, severity escalated to critical |
| Source URL returned HTTP 200 | +5 |
| Source URL returned HTTP 401/403 | −10 |

Low-confidence `high`/`medium` findings are automatically downgraded one severity notch. This is meant to reduce review fatigue — it does not replace manually checking each finding before you act on it.

### Known false-positive suppression

The scanner automatically ignores:
- Common placeholder strings (`your_api_key_here`, `changeme`, all-same-character strings, etc.)
- Officially published vendor demo/documentation keys (e.g. Stripe's own test key from their docs, Google's public Maps demo key)
- Low-entropy strings too short or too uniform to plausibly be a real secret

---

## Custom patterns

Add your own detection rules without editing the script:

```json
{
  "patterns": [
    {
      "name": "Internal Service Token",
      "regex": "internal_tok_[A-Za-z0-9]{32}",
      "severity": "high"
    }
  ]
}
```

```bash
python secret_hunter_v3.py -u https://target.com --patterns custom_patterns.json
```

YAML is supported too if `pyyaml` is installed.

---

## HTML report features

- Severity breakdown chart
- Live search/filter by type, URL, value, or severity
- Confidence bar shown per finding
- **Copy as Markdown** button per finding — formatted for pasting directly into a bug bounty report (HackerOne, Bugcrowd, etc.), with the unverified disclaimer included
- **Copy JSON** button for the currently filtered view

---

## Responsible use

- Only scan domains and assets you are authorized to test (your own infrastructure, or in-scope targets under an active bug bounty program).
- This tool does not validate that a found credential is live. Treat every finding as a lead, not a confirmed vulnerability, until you've manually verified it through legitimate means.
- Respect the scope and rules of engagement of any program you're testing under, including `--scope`/`--exclude-scope` to stay within bounds.
- The `--probe` feature only requests paths that would already be publicly served by the target's own web server — it does not attempt to bypass authentication or access controls.

---

## Version history

**v3** — Context-aware confidence scoring, known-demo-key suppression, 25 new patterns, diff/checkpoint mode, Markdown export per finding.

**v2** — JS de-minification, Wayback Machine scanning, sensitive-file probing, custom patterns, Slack/Discord notifications, scope management, CI/CD mode.
