#!/usr/bin/env python3
"""
╔═══════════════════════════════════════════════════════════════╗
║        SecretHunterX v3  —  Pro Bug Bounty Secret Scanner     ║
║         Detection • Context Scoring • Diff • Reporting        ║
╠═══════════════════════════════════════════════════════════════╣
║  NEW IN V3 (vs v2):                                            ║
║  • Context-aware severity engine (not just per-pattern)        ║
║    - downgrades hits found in .example/.sample/test fixtures   ║
║    - downgrades hits inside node_modules / vendor / min.js     ║
║      bundles of known public SDKs                              ║
║    - upgrades hits found in a *live*, in-scope HTTP response    ║
║  • Known-SDK placeholder/demo-key suppression list              ║
║    (Stripe, Firebase, Algolia, Mapbox, Google demo keys, etc.)  ║
║  • Vendor/build-path suppression (node_modules, vendor/,        ║
║    dist/, .min.js, sourcemaps for 3rd-party libs)               ║
║  • 25 new patterns: Vercel, Supabase, Resend, Linear, Notion,   ║
║    Railway, Fly.io, Upstash, Neon, Clerk (publishable),         ║
║    Sentry DSN, Algolia Admin Key, LaunchDarkly, PostHog,        ║
║    Segment, Statsig, Unleash, Plaid, Brevo/Sendinblue,          ║
║    Twilio API Key (new format), Shopify Admin/Storefront,       ║
║    Contentful, Airtable PAT, Asana PAT, Linear API, Vault       ║
║    AppRole secret                                               ║
║  • Diff / incremental mode — second run on same target shows    ║
║    only NEW findings since last checkpoint                       ║
║  • Per-finding "Copy as bug-bounty Markdown" in HTML report     ║
║  • Verified-status column always shows "UNVERIFIED — pattern    ║
║    match only" (this tool never calls out using found creds)    ║
║  • Severity legend + confidence score (0-100) per finding       ║
║  • Cleaner CLI summary table                                    ║
║                                                                   ║
║  NOTE: This tool performs PASSIVE DETECTION ONLY.                ║
║  It never uses a discovered credential to call any API.          ║
║  "Live/Dead" key validity is NOT determined — only pattern,      ║
║  entropy, and context confidence are reported.                   ║
╚═══════════════════════════════════════════════════════════════╝
"""

import re, sys, os, json, math, time, base64, hashlib, functools
import argparse, threading, csv, random
from pathlib import Path
from datetime import datetime
from collections import defaultdict, Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List, Dict, Set, Tuple, Optional, Any
from urllib.parse import urljoin, urlparse

# ── dependency check ─────────────────────────────────────────────
MISSING = []
try:
    import requests
    from requests.packages.urllib3.exceptions import InsecureRequestWarning
    requests.packages.urllib3.disable_warnings(InsecureRequestWarning)
except ImportError:
    MISSING.append("requests")

HAS_JSBEAUTIFIER = False
try:
    import jsbeautifier
    HAS_JSBEAUTIFIER = True
except ImportError:
    pass

HAS_BS4 = False
try:
    from bs4 import BeautifulSoup
    HAS_BS4 = True
except ImportError:
    pass

HAS_YAML = False
try:
    import yaml
    HAS_YAML = True
except ImportError:
    pass

try:
    from colorama import Fore, Style, init as cinit
    cinit(autoreset=True)
    def col(t, c):
        m = {"red":Fore.RED,"green":Fore.GREEN,"yellow":Fore.YELLOW,
             "cyan":Fore.CYAN,"magenta":Fore.MAGENTA,"blue":Fore.BLUE,
             "white":Fore.WHITE,"bold":Style.BRIGHT}
        return m.get(c,"") + str(t) + Style.RESET_ALL
except ImportError:
    def col(t, c): return str(t)

if MISSING:
    print(f"[!] pip install {' '.join(MISSING)}")
    sys.exit(1)

VERSION = "3.0.0"

BANNER = rf"""
  ___  ___  ___  ___  ___  ___  _   _ _   _ _   _ _____ _____ ____  __  __
 / __|| __|| __|| _ \| __||_  || | | | | | | \ | |_   _|| __||  _ \ \ \/ /
 \__ \| _| | _| |   /| _|  / / | |_| | | | |  \| | | |  | _| | |_) | >  <
 |___/|___||___||_|\_\|___||_|  \___/|_|_|_| |\  | |_|  |___||____/ /_/\_\

          Pro Bug Bounty Secret Scanner  v{VERSION}  — Passive Detection Engine
          (No live credential verification — pattern/entropy/context only)
"""

# ╔══════════════════════════════════════════════════════════════════╗
# ║                   FALSE-POSITIVE FILTER LIST                     ║
# ╚══════════════════════════════════════════════════════════════════╝
FP_VALUES = {
    "your_api_key_here","your-api-key","YOUR_API_KEY","api_key_here",
    "insert_api_key","replace_with_key","add_your_key","<api_key>",
    "ENTER_API_KEY","my_api_key","sample_api_key","test_api_key",
    "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx","xxxxxxxxxxxxxxxxxxxx",
    "000000000000000000000000","111111111111111111111111",
    "aaaaaaaaaaaaaaaaaaaaaaaa","AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    "sk-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
    "sk_test_xxxxxxxxxxxxxxxxxxxxxxxxxxxx",
    "pk_test_xxxxxxxxxxxxxxxxxxxxxxxxxxxx",
    "changeme","change_me","change-me","placeholder","PLACEHOLDER",
    "example","EXAMPLE","dummy","DUMMY","fake","FAKE",
    "abcdefghijklmnopqrstuvwxyz","12345678901234567890",
    "password123","P@ssw0rd","qwerty","letmein",
    "test","Test","TEST","testing","TESTING",
    "none","None","NONE","null","NULL","undefined","UNDEFINED",
    "n/a","N/A","na","NA","empty","EMPTY",
}

FP_PATTERNS = [
    re.compile(r'^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$', re.I),
    re.compile(r'^0{8,}$'),
    re.compile(r'^1{8,}$'),
    re.compile(r'^x{8,}$', re.I),
    re.compile(r'^[*]{5,}$'),
]

# ── KNOWN PUBLIC SDK DEMO / DOCUMENTATION KEYS ───────────────────────
# These are real-looking strings that vendors publish in their own
# public docs/demos. Matching them is a guaranteed false positive.
KNOWN_DEMO_KEYS = {
    "AIzaSyAa8yy0GdcGPHdtD083HiGGx_S0vMPScDM",      # Google Maps public demo key (docs)
    "pk_test_TYooMQauvdEDq54NiTphI7jx",              # Stripe official test publishable key
    "sk_test_4eC39HqLyjWDarjtT1zdp7dc",              # Stripe official test secret (docs example)
    "AAAAAAAAAAAAAAAAAAAAAMLheAAAAAAAMnNwACfTQ1KOA1lWnNb3DDeYg7t0=",  # Twitter docs sample
    "glpat-XXXXXXXXXXXXXXXXXXXX",                    # GitLab docs placeholder
}

def is_false_positive(value: str, context: str = "", source_url: str = "") -> Tuple[bool, str]:
    """Returns (is_fp, reason). Reason is used for audit/debug."""
    v = value.strip().strip("'\"")
    if v in FP_VALUES:
        return True, "known_placeholder_value"
    if v in KNOWN_DEMO_KEYS:
        return True, "known_vendor_demo_key"
    if len(v) < 6:
        return True, "too_short"
    for p in FP_PATTERNS:
        if p.match(v):
            return True, "low_signal_pattern"
    if len(v) > 10 and shannon_entropy(v) < 1.5:
        return True, "low_entropy"

    # Path-based suppression: vendor/build artifacts of THIRD-PARTY code
    # rarely contain the target's own real secrets — they contain the
    # SDK's own internal tokens/demo strings repeated across the web.
    lower_url = source_url.lower()
    vendor_markers = ("/node_modules/", "/vendor/", "/bower_components/",
                       "/jquery", "/bootstrap.min.js", "/lodash.min.js")
    if any(m in lower_url for m in vendor_markers):
        # still flag private keys / generic high-severity hard matches,
        # just deprioritize the soft/generic ones — handled in scoring,
        # not full suppression, so we return False here and let the
        # severity engine downgrade it instead.
        pass

    return False, ""

# ╔══════════════════════════════════════════════════════════════════╗
# ║                    ENTROPY + CHARSET HELPERS                     ║
# ╚══════════════════════════════════════════════════════════════════╝
@functools.lru_cache(maxsize=8192)
def shannon_entropy(s: str) -> float:
    if not s: return 0.0
    n = len(s)
    counts = Counter(s).values()
    log2 = math.log2
    return round(-sum((c / n) * log2(c / n) for c in counts), 3)

@functools.lru_cache(maxsize=16)
def _get_token_re(min_len: int, max_len: int):
    return re.compile(
        r"""(?:['"`=:\s])\s*([A-Za-z0-9+/=_\-!@#$%^&*]{""" +
        str(min_len) + r""",""" + str(max_len) + r"""})\s*(?:['"`\s,;)\n])""")

def find_high_entropy_strings(text: str, threshold: float = 3.5,
                               min_len: int = 20, max_len: int = 100):
    results = []
    token_re = _get_token_re(min_len, max_len)
    seen = set()
    for m in token_re.finditer(text):
        s = m.group(1)
        if s in seen: continue
        fp, _ = is_false_positive(s)
        if fp: continue
        seen.add(s)
        ent = shannon_entropy(s)
        if ent >= threshold:
            results.append({"value": s, "entropy": ent, "start": m.start()})
    return results

# ╔══════════════════════════════════════════════════════════════════╗
# ║               MASTER PATTERN DATABASE  (175+)                    ║
# ╚══════════════════════════════════════════════════════════════════╝
PATTERNS: List[Tuple[str,str,str]] = [
    # ── AWS ──────────────────────────────────────────────────────────
    ("AWS Access Key ID",
     r"(?<![A-Z0-9])(AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])",
     "critical"),
    ("AWS Secret Access Key",
     r"(?i)aws.{0,30}?secret.{0,20}?['\"]([A-Za-z0-9/+=]{40})['\"]",
     "critical"),
    ("AWS Session Token",
     r"(?i)(x-amz-security-token|aws.session.token).{0,30}?['\"]([A-Za-z0-9/+=]{100,})['\"]",
     "critical"),
    ("AWS MWS Key",
     r"amzn\.mws\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
     "critical"),
    ("AWS ARN with Account ID",
     r"arn:aws:[a-z0-9\-]+:[a-z0-9\-]*:(\d{12}):[^\s\"'>]+",
     "medium"),
    ("S3 Presigned URL",
     r"https://[A-Za-z0-9.\-_]+\.s3[.\-][A-Za-z0-9\-]+\.amazonaws\.com/[^\s\"'<>]+X-Amz-Signature=[A-Za-z0-9%]+",
     "high"),
    # ── Google / GCP ─────────────────────────────────────────────────
    ("Google API Key",                r"AIza[0-9A-Za-z\-_]{35}",            "critical"),
    ("Google OAuth Client ID",        r"[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com", "high"),
    ("Google OAuth Client Secret",    r"GOCSPX-[A-Za-z0-9\-_]{28}",         "critical"),
    ("GCP Service Account JSON",      r"\"private_key_id\":\s*\"[A-Za-z0-9]{40}\"", "critical"),
    ("Firebase API Key",              r"AIza[0-9A-Za-z\-_]{35}(?=[^\n]*firebase)", "high"),
    # ── Azure ────────────────────────────────────────────────────────
    ("Azure Storage Key",             r"DefaultEndpointsProtocol=https?;AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]{88}", "critical"),
    ("Azure Client Secret",           r"(?i)(AZURE_CLIENT_SECRET|azure.client.secret).{0,30}?['\"]([A-Za-z0-9~._\-]{34,40})['\"]", "critical"),
    ("Azure SAS Token",               r"sig=[A-Za-z0-9%+/=]{43,}(?:&|\s|$)", "high"),
    ("Azure AD Token",                r"eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiIsImtpZCI6[A-Za-z0-9._\-]+", "high"),
    # ── GitHub / GitLab ──────────────────────────────────────────────
    ("GitHub PAT (classic)",          r"ghp_[A-Za-z0-9]{36}",               "critical"),
    ("GitHub Fine-Grained PAT",       r"github_pat_[A-Za-z0-9_]{82}",       "critical"),
    ("GitHub OAuth Token",            r"gho_[A-Za-z0-9]{36}",               "critical"),
    ("GitHub Actions Token",          r"ghs_[A-Za-z0-9]{36}",               "critical"),
    ("GitHub Refresh Token",          r"ghr_[A-Za-z0-9]{76}",               "critical"),
    ("GitLab PAT",                    r"glpat-[A-Za-z0-9\-]{20}",           "critical"),
    ("GitLab Runner Token",           r"glrt-[A-Za-z0-9\-]{20}",            "high"),
    ("GitLab Deploy Token",           r"gldt-[A-Za-z0-9\-]{20}",            "high"),
    # ── Slack ────────────────────────────────────────────────────────
    ("Slack Bot Token",               r"xoxb-[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9]{23,25}", "critical"),
    ("Slack User Token",              r"xoxp-[0-9]{10,13}-[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9]{31,35}", "critical"),
    ("Slack App Token",               r"xapp-\d-[A-Z0-9]+-\d+-[a-f0-9]+",   "critical"),
    ("Slack Webhook",                 r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+", "critical"),
    # ── Stripe ───────────────────────────────────────────────────────
    ("Stripe Secret (Live)",          r"sk_live_[A-Za-z0-9]{24,}",          "critical"),
    ("Stripe Secret (Test)",          r"sk_test_[A-Za-z0-9]{24,}",          "high"),
    ("Stripe Restricted Key",         r"rk_live_[A-Za-z0-9]{24,}",          "critical"),
    ("Stripe Webhook Secret",         r"whsec_[A-Za-z0-9]{32,}",            "high"),
    # ── AI ───────────────────────────────────────────────────────────
    ("OpenAI API Key (old)",          r"sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}", "critical"),
    ("OpenAI API Key (new)",          r"sk-proj-[A-Za-z0-9_\-]{50,200}",    "critical"),
    ("Anthropic API Key",             r"sk-ant-[A-Za-z0-9\-_]{93}",         "critical"),
    ("HuggingFace Token",             r"hf_[A-Za-z0-9]{34,}",               "high"),
    ("Cohere API Key",                r"(?i)(cohere|CO_API_KEY).{0,30}?['\"]([A-Za-z0-9]{40})['\"]", "critical"),
    ("Replicate Token",               r"r8_[A-Za-z0-9]{37}",                "high"),
    ("Mistral API Key",               r"(?i)(mistral.api.key|MISTRAL_API_KEY).{0,30}?['\"]([A-Za-z0-9]{32})['\"]", "critical"),
    ("Groq API Key",                  r"gsk_[A-Za-z0-9]{52}",               "critical"),
    # ── Communication ────────────────────────────────────────────────
    ("Twilio Auth Token",             r"(?i)twilio.{0,30}?(auth.token|TWILIO_AUTH_TOKEN).{0,30}?['\"]([a-f0-9]{32})['\"]", "critical"),
    ("Twilio Account SID",            r"AC[a-zA-Z0-9]{32}(?=.*twilio)",     "high"),
    ("Twilio API Key (new)",          r"SK[a-f0-9]{32}",                    "high"),
    ("SendGrid API Key",              r"SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}", "critical"),
    ("Mailgun API Key",               r"key-[a-zA-Z0-9]{32}",               "high"),
    ("Mailchimp API Key",             r"[0-9a-f]{32}-us[0-9]{1,2}",         "high"),
    ("Postmark Token",                r"(?i)postmark.{0,30}?['\"]([A-Za-z0-9\-]{36})['\"]", "high"),
    ("Brevo (Sendinblue) API Key",    r"xkeysib-[a-f0-9]{64}-[A-Za-z0-9]{16}", "critical"),
    ("Resend API Key",                r"re_[A-Za-z0-9]{16,}",               "critical"),
    # ── Payment ──────────────────────────────────────────────────────
    ("PayPal Braintree Token",        r"access_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32}", "critical"),
    ("Square Access Token",           r"sq0atp-[A-Za-z0-9\-_]{22}",         "critical"),
    ("Square OAuth Secret",           r"sq0csp-[A-Za-z0-9\-_]{43}",         "critical"),
    ("Adyen API Key",                 r"AQE[a-zA-Z0-9]{40,}",               "critical"),
    ("Plaid Secret",                  r"(?i)plaid.{0,20}?secret.{0,20}?['\"]([a-f0-9]{30,})['\"]", "critical"),
    # ── Social ───────────────────────────────────────────────────────
    ("Facebook Access Token",         r"EAACEdEose0cBA[0-9A-Za-z]+",        "high"),
    ("Twitter Bearer Token",          r"AAAAAAAAAAAAAAAAAAAAAA[A-Za-z0-9%/+]{30,}", "high"),
    ("Discord Bot Token",             r"[MN][A-Za-z0-9]{23}\.[A-Za-z0-9\-_]{6}\.[A-Za-z0-9\-_]{27}", "critical"),
    ("Discord Webhook",               r"https://discord(?:app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9\-_]+", "high"),
    ("Telegram Bot Token",            r"[0-9]{8,10}:[A-Za-z0-9_\-]{35}",    "critical"),
    # ── Cloud / Infra ────────────────────────────────────────────────
    ("DigitalOcean Token",            r"dop_v1_[a-f0-9]{64}",               "critical"),
    ("Heroku API Key",                r"(?i)heroku.{0,30}?['\"]([0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12})['\"]", "critical"),
    ("Cloudflare API Token",          r"(?i)(CF_API_TOKEN|cloudflare.api.token).{0,30}?['\"]([A-Za-z0-9_\-]{40})['\"]", "critical"),
    ("Terraform Cloud Token",         r"[A-Za-z0-9\.]{14}\.atlasv1\.[A-Za-z0-9]{67}", "critical"),
    ("HashiCorp Vault Token",         r"(?:hvs|hvb|hvr)\.[A-Za-z0-9._\-]{20,}", "critical"),
    ("HashiCorp Vault AppRole Secret",r"(?i)(secret_id|role_id).{0,20}?['\"]([a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})['\"]", "high"),
    ("Kubernetes SA Token",           r"eyJhbGciOiJSUzI1NiIsImtpZCI6[A-Za-z0-9._\-]+\.[A-Za-z0-9._\-]+\.[A-Za-z0-9._\-]+", "critical"),
    ("Doppler Token",                 r"dp\.pt\.[A-Za-z0-9]{43}",           "critical"),
    ("1Password Token",               r"ops_[A-Za-z0-9]{43}",               "critical"),
    ("Infisical Token",               r"inf\.[A-Za-z0-9_\-\.]{20,}",        "critical"),
    ("Vercel Token",                  r"(?i)(VERCEL_TOKEN|vercel.token).{0,20}?['\"]([A-Za-z0-9]{24})['\"]", "critical"),
    ("Railway API Token",             r"(?i)(RAILWAY_TOKEN|railway.api.token).{0,20}?['\"]([A-Za-z0-9\-]{32,})['\"]", "critical"),
    ("Fly.io API Token",              r"FlyV1\s+fm2_[A-Za-z0-9_\-]{60,}",   "critical"),
    ("Upstash Redis Token",           r"(?i)upstash.{0,20}?token.{0,20}?['\"]([A-Za-z0-9_\-]{40,})['\"]", "critical"),
    ("Neon DB Connection String",     r"postgres(?:ql)?://[^\s\"'<>]*neon\.tech[^\s\"'<>]*", "critical"),
    # ── DevOps / CI ──────────────────────────────────────────────────
    ("CircleCI Token",                r"(?i)(circleci|CIRCLE_TOKEN).{0,30}?['\"]([A-Za-z0-9]{40})['\"]", "high"),
    ("Jenkins API Token",             r"(?i)(jenkins|JENKINS_TOKEN).{0,30}?['\"]([A-Za-z0-9]{34})['\"]", "high"),
    ("SonarQube Token",               r"squ_[A-Za-z0-9]{40}",               "high"),
    # ── Package Registries ───────────────────────────────────────────
    ("npm Auth Token",                r"npm_[A-Za-z0-9]{36}",               "critical"),
    ("PyPI Token",                    r"pypi-AgEIcHlwaS5vcmcC[A-Za-z0-9\-_=]+", "critical"),
    ("JFrog API Key",                 r"(?i)(jfrog|JFROG_API_KEY).{0,30}?['\"]([A-Za-z0-9]{73})['\"]", "high"),
    # ── Databases ────────────────────────────────────────────────────
    ("MongoDB URI",                   r"mongodb(?:\+srv)?://[^\s\"'<>]{10,}", "critical"),
    ("PostgreSQL URI",                r"postgresql://[^\s\"'<>]{10,}",      "critical"),
    ("MySQL URI",                     r"mysql://[^\s\"'<>]{10,}",           "critical"),
    ("Redis URI",                     r"redis://[^\s\"'<>]{10,}",           "critical"),
    ("MSSQL URI",                     r"mssql://[^\s\"'<>]{10,}",           "critical"),
    ("CockroachDB URI",               r"cockroachdb://[^\s\"'<>]{10,}",     "critical"),
    ("Supabase Service Role Key",     r"eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}(?=[^\n]{0,200}supabase)", "critical"),
    ("Supabase URL",                  r"https://[A-Za-z0-9]+\.supabase\.(?:co|com)/[^\s\"']*(?=.*anon|.*service_role)", "high"),
    ("PlanetScale Token",             r"pscale_tkn_[A-Za-z0-9_]{43}",       "critical"),
    # ── Auth / Identity ──────────────────────────────────────────────
    ("Auth0 Client Secret",           r"(?i)(AUTH0_CLIENT_SECRET|auth0.client.secret).{0,30}?['\"]([A-Za-z0-9_\-]{43,87})['\"]", "critical"),
    ("Okta API Token",                r"00[A-Za-z0-9\-_]{40}",             "critical"),
    ("JWT Token",                     r"eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}", "medium"),
    ("JWT Secret",                    r"(?i)(JWT_SECRET|jwt_signing_key|jwt.secret).{0,30}?['\"]([A-Za-z0-9_\-!@#$%^&*]{16,})['\"]", "critical"),
    ("Clerk Secret Key",              r"sk_live_[A-Za-z0-9]{40,}",          "critical"),
    ("Clerk Publishable Key",         r"pk_live_[A-Za-z0-9]{40,}",          "low"),
    ("NextAuth Secret",               r"(?i)(NEXTAUTH_SECRET|nextauth.secret).{0,30}?['\"]([A-Za-z0-9_\-=+]{32,})['\"]", "critical"),
    # ── Crypto / Blockchain ──────────────────────────────────────────
    ("Ethereum Private Key",          r"(?:0x)?[0-9a-fA-F]{64}(?=.*(?:private|eth|wallet|metamask))", "critical"),
    ("Infura API Key",                r"(?i)(INFURA_API_KEY|infura.api.key).{0,30}?['\"]([a-f0-9]{32})['\"]", "high"),
    ("Alchemy API Key",               r"(?i)(ALCHEMY_API_KEY|alchemy.api.key).{0,30}?['\"]([A-Za-z0-9_\-]{32,})['\"]", "high"),
    # ── Monitoring / Analytics ───────────────────────────────────────
    ("Datadog API Key",               r"(?i)(DD_API_KEY|datadog.api.key).{0,30}?['\"]([a-f0-9]{32})['\"]", "high"),
    ("New Relic License Key",         r"NRAK-[A-Z0-9]{27}",                 "high"),
    ("Sentry Auth Token",             r"(?i)(SENTRY_AUTH_TOKEN|sentry.auth.token).{0,30}?['\"]([a-f0-9]{64})['\"]", "high"),
    ("Sentry DSN (project)",          r"https://[a-f0-9]{32}@[a-z0-9\.\-]*sentry\.io/[0-9]+", "medium"),
    ("LogRocket App ID",              r"(?i)(logrocket.app.id|LOGROCKET_ID).{0,30}?['\"]([A-Za-z0-9/]{36})['\"]", "medium"),
    ("LaunchDarkly SDK Key",          r"sdk-[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}", "high"),
    ("PostHog Project API Key",       r"phc_[A-Za-z0-9]{40,}",              "medium"),
    ("Segment Write Key",             r"(?i)segment.{0,20}?(write.?key).{0,20}?['\"]([A-Za-z0-9]{32})['\"]", "medium"),
    ("Statsig Server Secret",         r"secret-[A-Za-z0-9]{37}",            "critical"),
    ("Unleash API Token",             r"\*:[A-Za-z0-9]+\.[a-f0-9]{64}",     "high"),
    # ── Maps / Location ──────────────────────────────────────────────
    ("Mapbox Public Token",           r"pk\.[A-Za-z0-9_\-\.]{60,}",         "medium"),
    ("Mapbox Secret Token",           r"sk\.[A-Za-z0-9_\-\.]{60,}",         "critical"),
    # ── Media / Storage ──────────────────────────────────────────────
    ("Cloudinary URL",                r"cloudinary://[A-Za-z0-9_:\-]+@[A-Za-z0-9_\-]+", "critical"),
    ("Cloudinary API Secret",         r"(?i)(cloudinary.api.secret|CLOUDINARY_API_SECRET).{0,30}?['\"]([A-Za-z0-9_\-]{27})['\"]", "critical"),
    ("Bunny CDN API Key",             r"(?i)(bunny.api.key|BUNNY_API_KEY).{0,30}?['\"]([A-Za-z0-9\-]{36})['\"]", "high"),
    ("Algolia Admin API Key",         r"(?i)algolia.{0,30}?(admin.?key).{0,20}?['\"]([A-Za-z0-9]{32})['\"]", "critical"),
    ("Algolia Search-Only Key",       r"(?i)algolia.{0,30}?(search.?key).{0,20}?['\"]([A-Za-z0-9]{32})['\"]", "low"),
    # ── Productivity / SaaS ──────────────────────────────────────────
    ("Notion Integration Token",      r"secret_[A-Za-z0-9]{43}",            "critical"),
    ("Linear API Key",                r"lin_api_[A-Za-z0-9]{40}",           "critical"),
    ("Airtable Personal Access Token",r"pat[A-Za-z0-9]{14}\.[a-f0-9]{64}",  "critical"),
    ("Asana Personal Access Token",   r"\d{16,17}/\d{16,17}:[a-f0-9]{32}",  "critical"),
    ("Contentful Access Token",       r"(?i)contentful.{0,30}?(access.?token).{0,20}?['\"]([A-Za-z0-9_\-]{43})['\"]", "critical"),
    ("Shopify Admin API Token",       r"shpat_[a-f0-9]{32}",                "critical"),
    ("Shopify Storefront Token",      r"shpss_[a-f0-9]{32}",                "high"),
    ("Shopify Custom App Token",      r"shpca_[a-f0-9]{32}",                "critical"),
    # ── Private Keys ─────────────────────────────────────────────────
    ("RSA Private Key",               r"-----BEGIN RSA PRIVATE KEY-----",    "critical"),
    ("EC Private Key",                r"-----BEGIN EC PRIVATE KEY-----",     "critical"),
    ("Generic Private Key",          r"-----BEGIN (?:OPENSSH |PGP )?PRIVATE KEY-----", "critical"),
    # ── Generic Catch-all ────────────────────────────────────────────
    ("Generic Secret Assignment",
     r"(?i)(?:secret|api_key|apikey|access_token|auth_token|client_secret|app_secret|"
     r"private_key|signing_key|session_secret|master_key|encryption_key|webhook_secret)"
     r"\s*[=:]\s*['\"]([A-Za-z0-9!@#$%^&*_\-+=]{16,})['\"]",
     "high"),
    ("Generic Password",
     r"(?i)(?:password|passwd|pwd)\s*[=:]\s*['\"]([A-Za-z0-9!@#$%^&*_\-+=./]{8,})['\"]",
     "high"),
    ("Basic Auth in URL",
     r"https?://[A-Za-z0-9_\-]+:[A-Za-z0-9_\-!@#$%^&*]{6,}@[A-Za-z0-9.\-]+",
     "critical"),
    ("Bearer Token",
     r"(?i)Authorization['\"]?\s*:\s*['\"]?Bearer\s+([A-Za-z0-9._\-/+]{20,})",
     "high"),
    ("SMTP Credentials",
     r"(?i)smtp.{0,30}?(?:password|pass)\s*[=:]\s*['\"]([A-Za-z0-9!@#$%^&*_\-+=]{6,})['\"]",
     "high"),
    ("Connection String",
     r"(?i)(?:connection.string|connectionstring|conn_str|DATABASE_URL)\s*[=:]\s*['\"]([^'\"]{20,})['\"]",
     "critical"),
    ("Generic Token",
     r"(?i)(?:token|api_token|access_token|id_token)\s*[=:]\s*['\"]([A-Za-z0-9._\-+/]{24,})['\"]",
     "medium"),
]

COMPILED_PATTERNS = []
for name, pat, sev in PATTERNS:
    flags = re.IGNORECASE if "(?i)" in pat else 0
    try:
        COMPILED_PATTERNS.append((name, re.compile(pat, flags), sev))
    except re.error:
        pass

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
SEVERITY_COLS  = {"critical": "red", "high": "magenta", "medium": "yellow", "low": "cyan"}

# Patterns whose name implies they're already low-signal/public by design
LOW_SIGNAL_PATTERN_NAMES = {
    "Clerk Publishable Key", "Algolia Search-Only Key", "Mapbox Public Token",
    "JWT Token",
}

# ╔══════════════════════════════════════════════════════════════════╗
# ║                EXPOSED SENSITIVE FILE PATHS                      ║
# ╚══════════════════════════════════════════════════════════════════╝
SENSITIVE_PATHS = [
    "/.env", "/.env.local", "/.env.production", "/.env.development",
    "/.env.staging", "/.env.backup", "/.env.bak", "/.env.example",
    "/.env.test", "/.env.prod", "/.env.dev", "/.env.old", "/.env.save",
    "/.git/config", "/.git/HEAD", "/.git/FETCH_HEAD", "/.git/index",
    "/.git/packed-refs", "/.git/logs/HEAD",
    "/config.js", "/config.json", "/config.yaml", "/config.yml",
    "/settings.json", "/settings.py", "/settings.php",
    "/application.yml", "/application.properties", "/application.json",
    "/appsettings.json", "/appsettings.Development.json",
    "/web.config", "/database.yml", "/secrets.yaml", "/secrets.json",
    "/.aws/credentials", "/.aws/config",
    "/credentials.json", "/serviceaccount.json", "/service_account.json",
    "/gcp-credentials.json", "/google-credentials.json",
    "/backup.sql", "/database.sql", "/dump.sql",
    "/backup.tar.gz", "/backup.zip",
    "/.htpasswd", "/.htaccess",
    "/composer.json", "/package.json", "/yarn.lock",
    "/Gemfile", "/Pipfile",
    "/.travis.yml", "/.circleci/config.yml",
    "/Jenkinsfile", "/.gitlab-ci.yml", "/.github/workflows/main.yml",
    "/robots.txt", "/sitemap.xml",
    "/server-status", "/phpinfo.php", "/info.php",
    "/wp-config.php", "/wp-config.php.bak",
    "/laravel/.env", "/storage/logs/laravel.log",
    "/debug.log", "/error.log", "/app.log",
]

# Paths/extensions that hint a hit is in fixture/example/test data, not prod
LOW_CONTEXT_MARKERS = (
    ".example", ".sample", ".template", ".dist", "/test/", "/tests/",
    "/__tests__/", "/__mocks__/", "/fixtures/", "/mock/", "/mocks/",
    "/docs/", "/documentation/", ".spec.js", ".test.js",
)
VENDOR_PATH_MARKERS = (
    "/node_modules/", "/vendor/", "/bower_components/", "/dist/",
    ".min.js",
)

# ╔══════════════════════════════════════════════════════════════════╗
# ║                         FINDING CLASS                            ║
# ╚══════════════════════════════════════════════════════════════════╝
class Finding:
    __slots__ = ("name","value","severity","orig_severity","source_url","context",
                 "entropy","is_entropy","fingerprint","timestamp","fp_type",
                 "confidence","score_reasons")

    def __init__(self, name, value, severity, source_url,
                 context="", entropy=0.0, is_entropy=False, fp_type=""):
        self.name          = name
        self.value         = value[:300]
        self.severity      = severity
        self.orig_severity = severity
        self.source_url    = source_url
        self.context       = context[:200]
        self.entropy       = entropy
        self.is_entropy    = is_entropy
        self.fp_type       = fp_type
        self.confidence     = 50
        self.score_reasons  = []
        self.fingerprint = hashlib.sha256(
            f"{name}|{value[:80]}|{source_url}".encode()).hexdigest()[:20]
        self.timestamp   = datetime.now().isoformat()

    def to_dict(self):
        d = {k: getattr(self,k) for k in self.__slots__ if k != "score_reasons"}
        d["score_reasons"] = "; ".join(self.score_reasons)
        d["verification_status"] = "UNVERIFIED — pattern/context match only"
        return d

def get_context(text, pos, chars=100):
    s = max(0, pos - chars)
    e = min(len(text), pos + chars)
    return re.sub(r"\s+", " ", text[s:e].replace("\n"," ")).strip()

# ╔══════════════════════════════════════════════════════════════════╗
# ║              CONTEXT-AWARE SEVERITY / CONFIDENCE ENGINE          ║
# ╚══════════════════════════════════════════════════════════════════╝
def score_finding(f: Finding, http_status: Optional[int] = None):
    """
    Adjusts f.severity and sets f.confidence (0-100) based on context
    signals — NOT on whether the credential actually works (we never
    test that). This just separates "probably a real leaked secret in
    live code" from "probably a fixture/vendor/demo string".
    """
    score = 50
    reasons = []
    url_l = f.source_url.lower()

    # Vendor / third-party bundle context → downgrade generic/medium hits
    if any(m in url_l for m in VENDOR_PATH_MARKERS):
        if f.severity in ("medium", "low") or f.name.startswith("Generic"):
            score -= 25
            reasons.append("found in vendor/minified bundle path (-25)")
        else:
            score -= 10
            reasons.append("found in vendor/build path (-10)")

    # Fixture / example / test / docs context → downgrade
    if any(m in url_l for m in LOW_CONTEXT_MARKERS):
        score -= 30
        reasons.append("path suggests example/test/fixture/doc content (-30)")

    # Known low-signal-by-design pattern types
    if f.name in LOW_SIGNAL_PATTERN_NAMES:
        score -= 15
        reasons.append(f"'{f.name}' is a public-by-design key type (-15)")

    # High entropy = more likely a real random secret
    if f.entropy >= 4.5:
        score += 20
        reasons.append(f"high entropy {f.entropy} (+20)")
    elif f.entropy >= 3.5:
        score += 10
        reasons.append(f"moderate entropy {f.entropy} (+10)")

    # Strong structural match (not a generic catch-all pattern) = more confident
    if not f.name.startswith("Generic") and f.name != "High Entropy String":
        score += 20
        reasons.append("matched vendor-specific token format (+20)")

    # Found via live exposed-file probe (200 OK on a sensitive path) = upgrade
    if f.fp_type == "file_probe":
        score += 25
        reasons.append("found in a live, directly-reachable sensitive file (+25)")
        if f.severity != "critical":
            f.severity = "critical"
            reasons.append("severity escalated to CRITICAL — live exposed file")

    # Reachable HTTP 200 vs 403/404 context (if known)
    if http_status == 200:
        score += 5
        reasons.append("source URL returned HTTP 200 (+5)")
    elif http_status in (403, 401):
        score -= 10
        reasons.append(f"source URL returned HTTP {http_status} — may not be publicly reachable (-10)")

    score = max(5, min(100, score))
    f.confidence = score
    f.score_reasons = reasons

    # Confidence-driven severity nudge (only ever downgrade by one notch,
    # never auto-upgrade beyond what file_probe already set above —
    # keeps this conservative).
    if score < 25 and f.severity == "high":
        f.severity = "medium"
        f.score_reasons.append("severity downgraded HIGH→MEDIUM (low confidence)")
    elif score < 15 and f.severity == "medium":
        f.severity = "low"
        f.score_reasons.append("severity downgraded MEDIUM→LOW (low confidence)")

# ╔══════════════════════════════════════════════════════════════════╗
# ║                         SCAN ENGINE                              ║
# ╚══════════════════════════════════════════════════════════════════╝
def scan_text(text: str, source_url: str,
              entropy_threshold: float = 3.5,
              extra_patterns: list = None,
              http_status: Optional[int] = None) -> List[Finding]:
    findings = []
    seen: Set[str] = set()

    all_patterns = list(COMPILED_PATTERNS)
    if extra_patterns:
        all_patterns += extra_patterns

    for name, pattern, severity in all_patterns:
        for m in pattern.finditer(text):
            value = m.group(m.lastindex) if m.lastindex else m.group(0)
            value = value.strip().strip("'\"` \t\n\r")
            if not value:
                continue
            fp_flag, fp_reason = is_false_positive(value, source_url=source_url)
            if fp_flag:
                continue
            fp = hashlib.sha256(f"{name}|{value[:80]}|{source_url}".encode()).hexdigest()[:20]
            if fp in seen: continue
            seen.add(fp)
            ctx = get_context(text, m.start())
            ent = shannon_entropy(value)
            f = Finding(name=name, value=value, severity=severity,
                        source_url=source_url, context=ctx, entropy=ent)
            score_finding(f, http_status)
            findings.append(f)

    if entropy_threshold < 9.0:
        for hit in find_high_entropy_strings(text, threshold=entropy_threshold):
            val = hit["value"]
            fp = hashlib.sha256(f"entropy|{val[:80]}|{source_url}".encode()).hexdigest()[:20]
            if fp in seen: continue
            seen.add(fp)
            ctx = get_context(text, hit["start"])
            f = Finding(name="High Entropy String", value=val,
                        severity="medium", source_url=source_url,
                        context=ctx, entropy=hit["entropy"], is_entropy=True)
            score_finding(f, http_status)
            findings.append(f)

    return findings

def decode_b64_and_scan(text: str, source_url: str,
                         entropy_threshold: float) -> List[Finding]:
    decoded_chunks = []
    for m in re.finditer(
        r'(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/=])', text):
        blob = m.group(0)
        padded = blob + "=" * (-len(blob) % 4)
        try:
            dec = base64.b64decode(padded).decode("utf-8", errors="ignore")
            if any(kw in dec.lower() for kw in
                   ["key","secret","token","password","aws","api","auth"]):
                decoded_chunks.append(dec)
        except Exception:
            pass
    if decoded_chunks:
        return scan_text("\n".join(decoded_chunks),
                         source_url + " [BASE64-DECODED]", entropy_threshold)
    return []

# ╔══════════════════════════════════════════════════════════════════╗
# ║                        HTTP SESSION                              ║
# ╚══════════════════════════════════════════════════════════════════╝
UA_POOL = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/125.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:126.0) Gecko/20100101 Firefox/126.0",
]

def make_session(proxy=None, headers=None, cookies=None, rotate_ua=False):
    s = requests.Session()
    s.headers["User-Agent"] = random.choice(UA_POOL) if rotate_ua else UA_POOL[0]
    s.headers["Accept-Language"] = "en-US,en;q=0.9"
    if headers: s.headers.update(headers)
    if cookies: s.cookies.update(cookies)
    if proxy: s.proxies = {"http": proxy, "https": proxy}
    s.verify = False
    return s

def safe_get(session, url, timeout=15, retries=2):
    for attempt in range(retries + 1):
        try:
            r = session.get(url, timeout=timeout, allow_redirects=True)
            return r
        except Exception:
            if attempt < retries: time.sleep(1.5)
    return None

# ╔══════════════════════════════════════════════════════════════════╗
# ║                     JS DISCOVERY HELPERS                         ║
# ╚══════════════════════════════════════════════════════════════════╝
def extract_js_urls(html: str, base_url: str) -> List[str]:
    urls = []
    if HAS_BS4:
        soup = BeautifulSoup(html, "html.parser")
        for tag in soup.find_all("script", src=True):
            src = tag.get("src","")
            if src and not src.startswith("data:"):
                urls.append(urljoin(base_url, src))
    else:
        for m in re.finditer(r'<script[^>]+src=["\']([^"\']+)["\']', html, re.I):
            urls.append(urljoin(base_url, m.group(1)))
    for m in re.finditer(r'["\']([^"\']*\.js(?:\?[^"\']*)?)["\']', html):
        cand = m.group(1)
        if cand and (cand.startswith(("http","//","/")) or ".js" in cand):
            full = urljoin(base_url, cand)
            if full not in urls:
                urls.append(full)
    return list(dict.fromkeys(urls))

def extract_links(html: str, base_url: str) -> List[str]:
    links = []
    base_host = urlparse(base_url).netloc
    if HAS_BS4:
        soup = BeautifulSoup(html, "html.parser")
        for tag in soup.find_all("a", href=True):
            href = tag["href"]
            full = urljoin(base_url, href)
            if urlparse(full).netloc == base_host:
                links.append(full)
    else:
        for m in re.finditer(r'href=["\']([^"\']+)["\']', html, re.I):
            full = urljoin(base_url, m.group(1))
            if urlparse(full).netloc == base_host:
                links.append(full)
    return list(dict.fromkeys(links))

def discover_chunks(js_content: str, base_url: str) -> List[str]:
    chunks = []
    parsed = urlparse(base_url)
    base_path = "/".join(parsed.path.split("/")[:-1]) + "/"
    base = f"{parsed.scheme}://{parsed.netloc}{base_path}"
    for m in re.finditer(
        r'["\']([^"\']*(?:chunk|vendor|app|main|runtime|common)[^"\']*\.js(?:\?[^"\']*)?)["\']',
        js_content, re.I):
        url = urljoin(base, m.group(1))
        if url not in chunks: chunks.append(url)
    for m in re.finditer(r'["\']([0-9a-f]{8,20}\.chunk\.js)["\']', js_content):
        url = urljoin(base, m.group(1))
        if url not in chunks: chunks.append(url)
    return chunks

def try_source_map(session, js_url: str) -> Optional[str]:
    for map_url in [js_url + ".map", js_url.replace(".js", ".js.map")]:
        try:
            r = session.get(map_url, timeout=10)
            if r.status_code == 200:
                data = r.json()
                content = data.get("sourcesContent", [])
                if content:
                    return "\n".join(c for c in content if c)
        except Exception:
            pass
    return None

def beautify_js(js_code: str) -> str:
    if HAS_JSBEAUTIFIER:
        try:
            return jsbeautifier.beautify(js_code)
        except Exception:
            pass
    return js_code

# ╔══════════════════════════════════════════════════════════════════╗
# ║               WAYBACK MACHINE HISTORICAL SCAN                    ║
# ╚══════════════════════════════════════════════════════════════════╝
def get_wayback_js_urls(domain: str, session) -> List[str]:
    cdx_url = (
        f"https://web.archive.org/cdx/search/cdx"
        f"?url={domain}/*.js"
        f"&output=json&fl=original,timestamp&collapse=original&limit=100"
    )
    try:
        r = session.get(cdx_url, timeout=20)
        if r.status_code != 200: return []
        rows = r.json()
        urls = []
        for row in rows[1:]:
            orig, ts = row[0], row[1]
            archived = f"https://web.archive.org/web/{ts}/{orig}"
            urls.append(archived)
        return urls
    except Exception:
        return []

# ╔══════════════════════════════════════════════════════════════════╗
# ║               EXPOSED SENSITIVE FILE PROBER                      ║
# ╚══════════════════════════════════════════════════════════════════╝
def probe_sensitive_files(session, base_url: str, threads: int = 10) -> List[Finding]:
    parsed = urlparse(base_url)
    base = f"{parsed.scheme}://{parsed.netloc}"
    findings = []
    hit_lock = threading.Lock()

    def probe(path):
        url = base + path
        try:
            r = session.get(url, timeout=8, allow_redirects=False)
            if r.status_code == 200 and len(r.text) > 30:
                if any(kw in r.text.lower() for kw in
                       ["key","secret","token","password","aws","api","auth",
                        "credential","private","db_","database"]):
                    f = Finding(
                        name=f"Exposed Sensitive File: {path}",
                        value=r.text[:500],
                        severity="critical",
                        source_url=url,
                        context=f"HTTP 200 — {len(r.text)} bytes — sensitive content",
                        fp_type="file_probe"
                    )
                    score_finding(f, http_status=r.status_code)
                    with hit_lock:
                        findings.append(f)
                    sub = scan_text(r.text, url, entropy_threshold=3.5, http_status=r.status_code)
                    with hit_lock:
                        findings.extend(sub)
        except Exception:
            pass

    with ThreadPoolExecutor(max_workers=threads) as ex:
        list(as_completed({ex.submit(probe, p): p for p in SENSITIVE_PATHS}))
    return findings

# ╔══════════════════════════════════════════════════════════════════╗
# ║                    NOTIFICATIONS                                 ║
# ╚══════════════════════════════════════════════════════════════════╝
def notify_slack(webhook_url: str, findings: List[Finding]):
    critical = [f for f in findings if f.severity == "critical"]
    if not critical: return
    text = f"🚨 *SecretHunterX — {len(critical)} CRITICAL findings (unverified — pattern match only)*\n"
    for f in critical[:5]:
        text += f"• `{f.name}` in `{f.source_url[:80]}` (confidence {f.confidence})\n"
    if len(critical) > 5:
        text += f"_...and {len(critical)-5} more_"
    try:
        requests.post(webhook_url, json={"text": text}, timeout=10)
    except Exception as e:
        print(col(f"[!] Slack notify failed: {e}", "yellow"))

def notify_discord(webhook_url: str, findings: List[Finding]):
    critical = [f for f in findings if f.severity == "critical"]
    if not critical: return
    embeds = []
    for f in critical[:10]:
        embeds.append({
            "title": f"🔴 {f.name} (confidence {f.confidence}/100, unverified)",
            "description": f"**URL:** `{f.source_url[:200]}`\n**Value:** ||`{f.value[:100]}`||",
            "color": 0xFF0000,
        })
    try:
        requests.post(webhook_url, json={
            "content": f"⚠️ **SecretHunterX found {len(critical)} critical pattern matches (unverified)!**",
            "embeds": embeds
        }, timeout=10)
    except Exception as e:
        print(col(f"[!] Discord notify failed: {e}", "yellow"))

# ╔══════════════════════════════════════════════════════════════════╗
# ║                   CUSTOM PATTERN LOADER                          ║
# ╚══════════════════════════════════════════════════════════════════╝
def load_custom_patterns(path: str) -> list:
    extra = []
    try:
        text = Path(path).read_text()
        if path.endswith((".yaml", ".yml")) and HAS_YAML:
            data = yaml.safe_load(text)
        else:
            data = json.loads(text)
        for p in data.get("patterns", []):
            name = p.get("name","Custom")
            regex = p.get("regex","")
            sev   = p.get("severity","medium")
            try:
                extra.append((name, re.compile(regex, re.I), sev))
            except re.error as e:
                print(col(f"[!] Bad custom pattern '{name}': {e}", "yellow"))
    except Exception as e:
        print(col(f"[!] Could not load custom patterns: {e}", "yellow"))
    return extra

# ╔══════════════════════════════════════════════════════════════════╗
# ║          CHECKPOINT (INCREMENTAL SCAN) + DIFF MODE               ║
# ╚══════════════════════════════════════════════════════════════════╝
class Checkpoint:
    def __init__(self, path: str):
        self.path = Path(path)
        self.scanned: Set[str] = set()
        self.prev_fingerprints: Set[str] = set()
        self._load()

    def _load(self):
        if self.path.exists():
            try:
                data = json.loads(self.path.read_text())
                self.scanned = set(data.get("scanned",[]))
                self.prev_fingerprints = set(data.get("fingerprints", []))
                print(col(f"[*] Checkpoint: {len(self.scanned)} URLs / "
                          f"{len(self.prev_fingerprints)} findings from last run", "cyan"))
            except Exception:
                pass

    def save(self, scanned_urls: Set[str], findings: List[Finding]):
        data = {
            "scanned": list(scanned_urls),
            "fingerprints": [f.fingerprint for f in findings],
            "findings_count": len(findings),
            "timestamp": datetime.now().isoformat()
        }
        self.path.write_text(json.dumps(data, indent=2))

    def already_done(self, url: str) -> bool:
        return url in self.scanned

    def is_new(self, f: Finding) -> bool:
        return f.fingerprint not in self.prev_fingerprints

# ╔══════════════════════════════════════════════════════════════════╗
# ║                       MAIN SCANNER CLASS                         ║
# ╚══════════════════════════════════════════════════════════════════╝
class SecretHunterX:
    def __init__(self, args):
        self.args   = args
        self.session = make_session(
            proxy=getattr(args,"proxy",None),
            headers=self._parse_kv(getattr(args,"headers",None) or []),
            cookies=self._parse_kv(getattr(args,"cookies",None) or []),
            rotate_ua=getattr(args,"rotate_ua",False),
        )
        self.findings: List[Finding] = []
        self.seen_fp:  Set[str]      = set()
        self.scanned:  Set[str]      = set()
        self.lock      = threading.Lock()
        self.checkpoint = (Checkpoint(args.checkpoint)
                           if getattr(args,"checkpoint",None) else None)
        self.extra_patterns = []
        if getattr(args,"patterns",None):
            self.extra_patterns = load_custom_patterns(args.patterns)
            print(col(f"[+] Loaded {len(self.extra_patterns)} custom patterns", "green"))
        self.include_domains: Set[str] = set()
        self.exclude_domains: Set[str] = set()
        if getattr(args,"scope",None):
            self.include_domains = set(args.scope)
        if getattr(args,"exclude_scope",None):
            self.exclude_domains = set(args.exclude_scope)

    @staticmethod
    def _parse_kv(items) -> Dict:
        d = {}
        for item in (items or []):
            if ":" in item:
                k, v = item.split(":", 1)
                d[k.strip()] = v.strip()
        return d

    def _in_scope(self, url: str) -> bool:
        host = urlparse(url).netloc
        if self.exclude_domains and any(host.endswith(d) for d in self.exclude_domains):
            return False
        if self.include_domains and not any(host.endswith(d) for d in self.include_domains):
            return False
        return True

    def _add(self, new_findings: List[Finding]):
        with self.lock:
            for f in new_findings:
                if f.fingerprint not in self.seen_fp:
                    self.seen_fp.add(f.fingerprint)
                    self.findings.append(f)
                    self._print_finding(f)

    def _print_finding(self, f: Finding):
        sev_c = SEVERITY_COLS.get(f.severity,"white")
        label = col(f"[{f.severity.upper()}]", sev_c)
        new_tag = ""
        if self.checkpoint and self.checkpoint.is_new(f):
            new_tag = col(" [NEW]", "green")
        print(f"  {label}{new_tag} {col(f.name,'bold')}  "
              f"{col(f'(confidence {f.confidence}/100)','cyan')}")
        print(f"    {col('→','cyan')} {col(f.source_url,'cyan')}")
        val = f.value[:100] + ("…" if len(f.value)>100 else "")
        if f.is_entropy:
            print(f"    Value(entropy={f.entropy}): {col(val,'yellow')}")
        else:
            print(f"    Value: {col(val,'yellow')}")
        if f.context:
            print(f"    Context: {f.context[:130]}")
        if getattr(self.args, "verbose_score", False) and f.score_reasons:
            print(f"    Score: {'; '.join(f.score_reasons)}")
        print()

    # ── JS file scanner ──────────────────────────────────────────────
    def scan_js_url(self, url: str):
        if url in self.scanned or not self._in_scope(url): return
        if self.checkpoint and self.checkpoint.already_done(url): return
        self.scanned.add(url)

        r = safe_get(self.session, url)
        if not r or r.status_code != 200: return

        body = r.text
        print(col(f"  ↳ JS: {url} ({len(body):,} chars)", "blue"))

        pretty = beautify_js(body)

        self._add(scan_text(pretty, url, self.args.entropy_threshold,
                             self.extra_patterns, http_status=r.status_code))
        self._add(decode_b64_and_scan(pretty, url, self.args.entropy_threshold))

        if not getattr(self.args,"no_sourcemaps",False):
            sm = try_source_map(self.session, url)
            if sm:
                print(col(f"    ↳ Source map found!", "green"))
                self._add(scan_text(sm, url + " [SOURCE_MAP]",
                                    self.args.entropy_threshold, self.extra_patterns))

        if not getattr(self.args,"no_chunks",False):
            for chunk_url in discover_chunks(body, url)[:25]:
                self.scan_js_url(chunk_url)

    # ── Page scanner ─────────────────────────────────────────────────
    def scan_page(self, url: str, depth: int = 0):
        if url in self.scanned or not self._in_scope(url): return
        if self.checkpoint and self.checkpoint.already_done(url): return
        self.scanned.add(url)

        print(col(f"\n[PAGE] {url}", "green"))
        r = safe_get(self.session, url)
        if not r or r.status_code != 200: return

        body = r.text

        for inline in re.findall(r'<script[^>]*>(.*?)</script>', body, re.S|re.I):
            if inline.strip():
                self._add(scan_text(beautify_js(inline),
                                    url + " [INLINE]",
                                    self.args.entropy_threshold,
                                    self.extra_patterns, http_status=r.status_code))

        self._add(scan_text(body, url, self.args.entropy_threshold,
                             self.extra_patterns, http_status=r.status_code))

        js_urls = extract_js_urls(body, url)
        print(col(f"  Found {len(js_urls)} JS files", "cyan"))
        with ThreadPoolExecutor(max_workers=self.args.threads) as ex:
            list(as_completed({ex.submit(self.scan_js_url, u): u for u in js_urls}))

        max_depth = getattr(self.args, "depth", 1)
        if depth < max_depth:
            links = extract_links(body, url)
            links = [l for l in links if l not in self.scanned and self._in_scope(l)]
            print(col(f"  Spidering {len(links)} links (depth {depth+1}/{max_depth})", "cyan"))
            with ThreadPoolExecutor(max_workers=self.args.threads) as ex:
                list(as_completed({ex.submit(self.scan_page, l, depth+1): l
                                   for l in links[:200]}))

    def scan_wayback(self, domain: str):
        print(col(f"\n[WAYBACK] Querying archive for {domain}…", "magenta"))
        wb_urls = get_wayback_js_urls(domain, self.session)
        print(col(f"  Found {len(wb_urls)} archived JS files", "cyan"))
        with ThreadPoolExecutor(max_workers=self.args.threads) as ex:
            list(as_completed({ex.submit(self.scan_js_url, u): u for u in wb_urls}))

    def probe_files(self, base_url: str):
        print(col(f"\n[PROBE] Checking {len(SENSITIVE_PATHS)} sensitive paths…", "magenta"))
        new = probe_sensitive_files(self.session, base_url, self.args.threads)
        self._add(new)

    # ── Main entry ───────────────────────────────────────────────────
    def run(self):
        print(col(BANNER, "cyan"))
        stats_line = (
            f"  Patterns: {col(len(COMPILED_PATTERNS)+len(self.extra_patterns),'green')} "
            f"| Entropy: {col(self.args.entropy_threshold,'green')} "
            f"| Threads: {col(self.args.threads,'green')} "
            f"| Beautify: {col('✓' if HAS_JSBEAUTIFIER else '✗','green' if HAS_JSBEAUTIFIER else 'yellow')}"
        )
        print(stats_line)
        print(col("  Mode: PASSIVE DETECTION ONLY — no credentials are ever used to call any API\n", "yellow"))

        try:
            if getattr(self.args,"file",None):
                for fp in self.args.file:
                    content = Path(fp).read_text(errors="ignore")
                    print(col(f"\n[FILE] {fp}", "green"))
                    self._add(scan_text(beautify_js(content), f"file://{fp}",
                                        self.args.entropy_threshold, self.extra_patterns))
                    self._add(decode_b64_and_scan(content, f"file://{fp}",
                                                   self.args.entropy_threshold))

            if getattr(self.args,"url",None):
                for u in self.args.url:
                    self.scan_page(u)
                    if getattr(self.args,"probe",False):
                        self.probe_files(u)
                    if getattr(self.args,"wayback",False):
                        domain = urlparse(u).netloc
                        self.scan_wayback(domain)

            if getattr(self.args,"js",None):
                with ThreadPoolExecutor(max_workers=self.args.threads) as ex:
                    list(as_completed({ex.submit(self.scan_js_url, u): u
                                       for u in self.args.js}))

            if getattr(self.args,"list",None):
                urls = [l.strip() for l in
                        Path(self.args.list).read_text().splitlines() if l.strip()]
                print(col(f"[*] {len(urls)} URLs from list", "green"))
                with ThreadPoolExecutor(max_workers=self.args.threads) as ex:
                    list(as_completed({ex.submit(self.scan_page, u): u for u in urls}))

            if getattr(self.args,"wayback_domain",None):
                self.scan_wayback(self.args.wayback_domain)

        except KeyboardInterrupt:
            print(col("\n[!] Interrupted — saving partial results…", "yellow"))

        if getattr(self.args,"diff",False) and self.checkpoint:
            before = len(self.findings)
            self.findings = [f for f in self.findings if self.checkpoint.is_new(f)]
            print(col(f"\n[DIFF MODE] Showing {len(self.findings)} new findings "
                      f"(of {before} total this run)", "magenta"))

        if self.checkpoint:
            self.checkpoint.save(self.scanned, self.findings)

        if getattr(self.args,"slack",None):
            notify_slack(self.args.slack, self.findings)
        if getattr(self.args,"discord",None):
            notify_discord(self.args.discord, self.findings)

        self._report()

        if getattr(self.args,"ci",False):
            critical = sum(1 for f in self.findings if f.severity=="critical")
            sys.exit(min(critical, 255))

    def _report(self):
        findings = sorted(self.findings,
                          key=lambda x: (SEVERITY_ORDER.get(x.severity,99), -x.confidence))
        counts = defaultdict(int)
        for f in findings: counts[f.severity] += 1
        avg_conf = round(sum(f.confidence for f in findings)/len(findings), 1) if findings else 0

        print(col("\n" + "═"*70, "white"))
        print(col(f"  COMPLETE — {len(findings)} unique findings across {len(self.scanned)} URLs", "bold"))
        print(col(f"  Average confidence score: {avg_conf}/100", "white"))
        for sev in ("critical","high","medium","low"):
            if counts[sev]:
                print(col(f"    {sev.upper()}: {counts[sev]}", SEVERITY_COLS[sev]))
        print(col("  All findings are UNVERIFIED pattern/entropy/context matches.", "yellow"))
        print(col("  No discovered credential was used to call any external API.", "yellow"))
        print(col("═"*70, "white"))

        if not findings:
            print("  No secrets found.\n")
            return

        if getattr(self.args,"output_json",None):
            Path(self.args.output_json).write_text(
                json.dumps([f.to_dict() for f in findings], indent=2))
            print(col(f"\n  [+] JSON  → {self.args.output_json}", "green"))

        if getattr(self.args,"output_csv",None):
            with open(self.args.output_csv,"w",newline="") as cf:
                w = csv.DictWriter(cf, fieldnames=findings[0].to_dict().keys())
                w.writeheader()
                w.writerows(f.to_dict() for f in findings)
            print(col(f"  [+] CSV   → {self.args.output_csv}", "green"))

        if getattr(self.args,"output_html",None):
            Path(self.args.output_html).write_text(_html_report(findings, counts, avg_conf))
            print(col(f"  [+] HTML  → {self.args.output_html}", "green"))
        print()

# ╔══════════════════════════════════════════════════════════════════╗
# ║                  HTML REPORT (with Charts)                       ║
# ╚══════════════════════════════════════════════════════════════════╝
def _md_escape(s: str) -> str:
    return s.replace("`", "\\`").replace("|", "\\|")

def _html_report(findings: List[Finding], counts: dict, avg_conf: float) -> str:
    rows = ""
    findings_json = []
    for i, f in enumerate(findings):
        new_badge = ""
        rows += f"""<tr class="sev-{f.severity}" data-idx="{i}">
<td><span class="badge {f.severity}">{f.severity.upper()}</span></td>
<td>{f.name}</td>
<td class="mono break">{f.value[:120]}</td>
<td class="mono sm break">{f.source_url}</td>
<td><div class="conf-bar"><div class="conf-fill" style="width:{f.confidence}%"></div></div><span class="conf-n">{f.confidence}</span></td>
<td class="mono sm">{round(f.entropy,2)}</td>
<td class="mono sm break">{f.context[:100]}</td>
<td><button class="copy-btn" onclick="copyFindingMd({i})">📋 MD</button></td>
</tr>"""
        md = (
            f"### {f.name}\n\n"
            f"- **Severity:** {f.severity.upper()} (confidence {f.confidence}/100, UNVERIFIED — pattern match only)\n"
            f"- **Source URL:** `{f.source_url}`\n"
            f"- **Value (truncated):** `{f.value[:80]}...`\n"
            f"- **Entropy:** {round(f.entropy,2)}\n"
            f"- **Context:** {f.context[:150]}\n"
            f"- **Scoring notes:** {'; '.join(f.score_reasons) if f.score_reasons else 'n/a'}\n\n"
            f"_Note: this finding was NOT verified against any live API. Confirm manually before reporting._\n"
        )
        findings_json.append(md)

    chart_data = json.dumps([
        counts.get("critical",0), counts.get("high",0),
        counts.get("medium",0),  counts.get("low",0)
    ])
    md_json = json.dumps(findings_json)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>SecretHunterX v3 Report</title>
<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.0/dist/chart.umd.min.js"></script>
<style>
:root{{--bg:#0d1117;--card:#161b22;--border:#30363d;--text:#c9d1d9;
      --accent:#7c3aed;--crit:#f85149;--high:#e3b341;--med:#3fb950;--low:#388bfd;}}
*{{box-sizing:border-box;margin:0;padding:0;}}
body{{background:var(--bg);color:var(--text);font:14px/1.6 "Segoe UI",system-ui,sans-serif;}}
header{{background:linear-gradient(135deg,#1a1d2e,#0d1117);padding:2rem 2.5rem;
        border-bottom:1px solid var(--border);display:flex;align-items:center;gap:2rem;flex-wrap:wrap;}}
.logo{{font-size:1.6rem;font-weight:700;color:var(--accent);letter-spacing:-0.5px;}}
.subtitle{{color:#8b949e;font-size:.9rem;margin-top:.3rem;}}
.disclaimer{{background:#2d2400;color:#e3b341;border:1px solid #5c4a00;border-radius:8px;
  padding:.6rem 1rem;font-size:.78rem;margin-top:.6rem;max-width:600px;}}
.stats{{display:flex;gap:1rem;padding:1.5rem 2.5rem;flex-wrap:wrap;align-items:flex-start;}}
.stat{{background:var(--card);border:1px solid var(--border);border-radius:10px;
       padding:1rem 1.4rem;min-width:110px;text-align:center;}}
.stat .n{{font-size:2rem;font-weight:700;line-height:1;}}
.stat .l{{color:#8b949e;font-size:.8rem;margin-top:.3rem;text-transform:uppercase;}}
.crit{{color:var(--crit);}} .high{{color:var(--high);}}
.med{{color:var(--med);}}  .low{{color:var(--low);}}
.chart-wrap{{background:var(--card);border:1px solid var(--border);
             border-radius:10px;padding:1.2rem;max-width:260px;margin-left:auto;}}
.chart-wrap h3{{font-size:.85rem;color:#8b949e;margin-bottom:.8rem;}}
.controls{{padding:.5rem 2.5rem 1rem;display:flex;gap:.8rem;align-items:center;flex-wrap:wrap;}}
input[type=text]{{background:var(--card);border:1px solid var(--border);color:var(--text);
  padding:.5rem 1rem;border-radius:8px;width:280px;outline:none;}}
input[type=text]:focus{{border-color:var(--accent);}}
select{{background:var(--card);border:1px solid var(--border);color:var(--text);
        padding:.5rem .8rem;border-radius:8px;outline:none;}}
.container{{padding:0 2.5rem 3rem;overflow-x:auto;}}
table{{width:100%;border-collapse:collapse;font-size:.82rem;}}
th{{background:var(--card);padding:.65rem .75rem;text-align:left;
    border-bottom:2px solid var(--border);color:#8b949e;
    text-transform:uppercase;font-size:.72rem;letter-spacing:.06em;white-space:nowrap;}}
td{{padding:.6rem .75rem;border-bottom:1px solid var(--border);vertical-align:top;}}
tr:hover td{{background:#1c2128;}}
.badge{{display:inline-block;padding:.2em .55em;border-radius:5px;
        font-weight:700;font-size:.72rem;white-space:nowrap;}}
.badge.critical{{background:#3d0f0f;color:var(--crit);border:1px solid #7a2020;}}
.badge.high{{background:#3d2e0d;color:var(--high);border:1px solid #7a6020;}}
.badge.medium{{background:#0f2d18;color:var(--med);border:1px solid #1f6b3a;}}
.badge.low{{background:#0d2040;color:var(--low);border:1px solid #1a4a8a;}}
.mono{{font-family:"Cascadia Code","Fira Code",Consolas,monospace;}}
.sm{{font-size:.75rem;}} .break{{word-break:break-all;}}
.copy-btn{{cursor:pointer;background:var(--card);border:1px solid var(--border);
           color:var(--text);padding:.25em .6em;border-radius:4px;font-size:.7rem;}}
.copy-btn:hover{{background:#21262d;border-color:var(--accent);}}
.conf-bar{{display:inline-block;width:60px;height:6px;background:#21262d;border-radius:4px;overflow:hidden;vertical-align:middle;margin-right:6px;}}
.conf-fill{{height:100%;background:linear-gradient(90deg,#388bfd,#7c3aed);}}
.conf-n{{font-size:.7rem;color:#8b949e;}}
</style>
</head>
<body>
<header>
  <div>
    <div class="logo">🔍 SecretHunterX v3</div>
    <div class="subtitle">Bug Bounty Secret Scanner Report • {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} • Avg confidence {avg_conf}/100</div>
    <div class="disclaimer">⚠️ All findings below are <strong>UNVERIFIED</strong> pattern/entropy/context matches. No discovered credential was used to call any external API. Manually confirm exploitability before submitting a report.</div>
  </div>
</header>
<div class="stats">
  <div class="stat"><div class="n crit">{counts.get("critical",0)}</div><div class="l">Critical</div></div>
  <div class="stat"><div class="n high">{counts.get("high",0)}</div><div class="l">High</div></div>
  <div class="stat"><div class="n med">{counts.get("medium",0)}</div><div class="l">Medium</div></div>
  <div class="stat"><div class="n low">{counts.get("low",0)}</div><div class="l">Low</div></div>
  <div class="stat"><div class="n" style="color:var(--accent)">{len(findings)}</div><div class="l">Total</div></div>
  <div class="chart-wrap" style="margin-left:auto">
    <h3>Severity Distribution</h3>
    <canvas id="pie" width="220" height="220"></canvas>
  </div>
</div>
<div class="controls">
  <input type="text" id="search" placeholder="Filter by type, URL, value…" oninput="doFilter()">
  <select id="sev-filter" onchange="doFilter()">
    <option value="">All severities</option>
    <option value="critical">Critical</option>
    <option value="high">High</option>
    <option value="medium">Medium</option>
    <option value="low">Low</option>
  </select>
  <button class="copy-btn" onclick="copyJson()">⬇ Copy JSON</button>
</div>
<div class="container">
<table id="tbl">
<thead><tr>
  <th>Severity</th><th>Secret Type</th><th>Value (masked)</th>
  <th>Source URL</th><th>Confidence</th><th>Entropy</th><th>Context</th><th>Export</th>
</tr></thead>
<tbody>{rows}</tbody>
</table>
</div>
<script>
const data={chart_data};
const findingMd={md_json};
new Chart(document.getElementById("pie"),{{
  type:"doughnut",
  data:{{
    labels:["Critical","High","Medium","Low"],
    datasets:[{{data,
      backgroundColor:["#f85149","#e3b341","#3fb950","#388bfd"],
      borderWidth:0,hoverOffset:4}}]
  }},
  options:{{plugins:{{legend:{{labels:{{color:"#c9d1d9",font:{{size:11}}}}}}}}}}
}});
function doFilter(){{
  const q=document.getElementById("search").value.toLowerCase();
  const s=document.getElementById("sev-filter").value;
  document.querySelectorAll("#tbl tbody tr").forEach(r=>{{
    const txt=r.textContent.toLowerCase();
    const sc=r.className.replace("sev-","");
    r.style.display=((!q||txt.includes(q))&&(!s||sc===s))?"":"none";
  }});
}}
function copyFindingMd(i){{
  navigator.clipboard.writeText(findingMd[i]);
  alert("Copied finding as Markdown — paste into your bug bounty report.");
}}
function copyJson(){{
  const findings=[...document.querySelectorAll("#tbl tbody tr")]
    .filter(r=>r.style.display!=="none")
    .map(r=>{{const c=[...r.cells];return{{
      severity:c[0].innerText,type:c[1].innerText,
      value:c[2].innerText,url:c[3].innerText,confidence:c[4].innerText
    }}}});
  navigator.clipboard.writeText(JSON.stringify(findings,null,2));
  alert("Copied "+findings.length+" findings to clipboard!");
}}
</script>
</body>
</html>"""

# ╔══════════════════════════════════════════════════════════════════╗
# ║                              CLI                                 ║
# ╚══════════════════════════════════════════════════════════════════╝
def main():
    p = argparse.ArgumentParser(
        description="SecretHunterX v3 — Pro Bug Bounty Secret Scanner (passive detection only)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python secret_hunter_v3.py -u https://target.com -oh report.html --probe --wayback
  python secret_hunter_v3.py -l scope.txt -t 20 -oj out.json --depth 2
  python secret_hunter_v3.py -u https://app.com -H "Cookie: sess=x" --slack https://hooks.slack.com/...
  python secret_hunter_v3.py -u https://target.com --checkpoint state.json --diff   # only show NEW findings
  python secret_hunter_v3.py -f bundle.js --no-entropy
  python secret_hunter_v3.py --wayback-domain target.com
  python secret_hunter_v3.py -u https://target.com --ci
  python secret_hunter_v3.py -u https://target.com --patterns custom_patterns.json

NOTE: This tool never uses a found credential to call any live API.
All findings are unverified pattern/entropy/context matches — confirm manually.
        """)

    inp = p.add_argument_group("Input")
    inp.add_argument("-u","--url",     nargs="+", help="Page URL(s) to crawl")
    inp.add_argument("-j","--js",      nargs="+", help="Direct JS URL(s)")
    inp.add_argument("-f","--file",    nargs="+", help="Local file(s)")
    inp.add_argument("-l","--list",    metavar="FILE", help="File with one URL per line")
    inp.add_argument("--wayback-domain", metavar="DOMAIN", help="Scan Wayback Machine for domain")

    out = p.add_argument_group("Output")
    out.add_argument("-oj","--output-json", metavar="FILE")
    out.add_argument("-oc","--output-csv",  metavar="FILE")
    out.add_argument("-oh","--output-html", metavar="FILE")

    scan = p.add_argument_group("Scan")
    scan.add_argument("-t","--threads",    type=int, default=10)
    scan.add_argument("--depth",           type=int, default=1)
    scan.add_argument("--entropy",         dest="entropy_threshold", type=float, default=3.5)
    scan.add_argument("--no-entropy",      action="store_true")
    scan.add_argument("--no-sourcemaps",   action="store_true")
    scan.add_argument("--no-chunks",       action="store_true")
    scan.add_argument("--probe",           action="store_true")
    scan.add_argument("--wayback",         action="store_true")
    scan.add_argument("--patterns",        metavar="FILE")
    scan.add_argument("--scope",           nargs="+", metavar="DOMAIN")
    scan.add_argument("--exclude-scope",   nargs="+", metavar="DOMAIN")
    scan.add_argument("--checkpoint",      metavar="FILE", help="Save/resume scan state")
    scan.add_argument("--diff",            action="store_true",
                      help="Only report findings NEW since last checkpoint save")
    scan.add_argument("--verbose-score",   action="store_true",
                      help="Print confidence scoring reasons for each finding")
    scan.add_argument("--ci",             action="store_true")

    http = p.add_argument_group("HTTP")
    http.add_argument("-H","--headers",     nargs="+", metavar="K:V")
    http.add_argument("-C","--cookies",     nargs="+", metavar="K:V")
    http.add_argument("--proxy",            metavar="URL")
    http.add_argument("--rotate-ua",        action="store_true")

    notif = p.add_argument_group("Notifications")
    notif.add_argument("--slack",   metavar="WEBHOOK_URL")
    notif.add_argument("--discord", metavar="WEBHOOK_URL")

    args = p.parse_args()
    if args.no_entropy:
        args.entropy_threshold = 99.9

    if not any([args.url, args.js, args.file, args.list, args.wayback_domain]):
        p.print_help()
        sys.exit(0)

    SecretHunterX(args).run()

if __name__ == "__main__":
    main()
