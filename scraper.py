"""
scraper.py — OSINT Scraping & Threat Intelligence Module
==========================================================
Automated Cyber Fraud Threat Intel System
IIT Bhilai Cybersecurity Hackathon

SCRAPING SOURCES:
  1. Reddit JSON API          — crowd-sourced scam/fraud reports (no API key)
  2. Telegram Public Channels — preview pages scraped via t.me (no API key)
  3. Manual URL input         — analyst-supplied targets

OSINT ENRICHMENT (per suspicious URL/domain):
  4. Python socket            — live DNS resolution (domain → IP)
  5. ip-api.com               — IP Geolocation (country, ISP, ASN)
  6. HackerTarget             — passive DNS records (subdomains, A records)
  7. URLScan.io               — historical scan verdicts (malicious/clean, tags)
  8. ThreatFox (abuse.ch)     — confirmed malware/fraud IOC database
  9. Wayback Machine          — archive history (new domain = phishing flag)
 10. whois.vu                 — WHOIS domain registration data

TELEGRAM-SPECIFIC OSINT:
 11. Channel profiler         — title, description, member count from preview page
 12. Post scraper             — recent post text from public preview (no login)
 13. t.me link extractor      — pull all Telegram invite/channel links from text
 14. Fraud keyword scorer     — detect fraud-related keywords in channel bio/posts
 15. Cross-source correlation — t.me links found on Reddit tied back to channels
"""

import requests
import re
import time
import json
import socket
from datetime import datetime


# ===========================================================================
# CONFIGURATION
# ===========================================================================

# Reddit subreddits to scrape
SUBREDDITS   = ["scams", "india", "cybersecurity", "Fraud", "phishing"]
REDDIT_LIMIT = 100

# Public Telegram channels to scrape preview pages of (no login needed)
# These are known public fraud-reporting / fraud-activity channels
TELEGRAM_CHANNELS = [
    "scamwarningsindia",
    "cybercrimeindia",
    "fraudalertindia",
    "phishingdb",
    "darkwebinformer",
]

REQUEST_DELAY = 1.5  # seconds between requests — avoids rate limits

# Domains always considered safe — filtered out of results
SAFE_DOMAINS = [
    "google.com", "youtube.com", "facebook.com", "twitter.com",
    "amazon.com", "microsoft.com", "github.com", "wikipedia.org",
    "reddit.com", "instagram.com", "linkedin.com", "apple.com",
    "cloudflare.com", "stackoverflow.com", "x.com", "t.me",
]

# Regex: general HTTP/HTTPS URLs
URL_PATTERN = r'https?://[^\s<>"{}|\\^`\[\]]+'

# Regex: Telegram-specific patterns
# Matches t.me/channel, t.me/+HASH, t.me/joinchat/HASH, and @usernames
TELEGRAM_URL_PATTERN = r'(?:https?://)?t\.me/[^\s<>"{}|\\^`\[\]]+'
TELEGRAM_AT_PATTERN  = r'(?<!\w)@([A-Za-z0-9_]{5,32})(?!\w)'

# Keywords that indicate fraud activity in a Telegram channel
FRAUD_KEYWORDS = [
    "scam", "fraud", "phish", "hack", "carding", "dumps", "cvv",
    "cashout", "invest", "profit", "crypto", "forex", "signal",
    "recovery", "loan", "earn", "leaked", "database", "combo",
    "logs", "stealer", "rat", "darkweb", "free money", "job offer",
]

HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/122.0.0.0 Safari/537.36"
    )
}

# FREE OSINT API endpoints — no API key needed
URLSCAN_SEARCH   = "https://urlscan.io/api/v1/search/?q=domain:{domain}&size=5"
HACKERTARGET_DNS = "https://api.hackertarget.com/hostsearch/?q={domain}"
THREATFOX_API    = "https://threatfox-api.abuse.ch/api/v1/"
IP_GEO_API       = "http://ip-api.com/json/{ip}?fields=status,country,regionName,city,isp,org,as,query"
WAYBACK_API      = "https://archive.org/wayback/available?url={url}"
WHOIS_API        = "https://api.whois.vu/?q={domain}"


# ===========================================================================
# HELPERS
# ===========================================================================

def extract_domain(url):
    """Pull the bare domain name out of a full URL string."""
    try:
        domain = re.sub(r'^https?://', '', url)
        domain = domain.split('/')[0].split('?')[0].split('#')[0].split(':')[0]
        return domain.lower().strip()
    except Exception:
        return ""


def resolve_ip(domain):
    """DNS-resolve a domain to its IPv4 address using Python socket."""
    try:
        return socket.gethostbyname(domain)
    except Exception:
        return None


def normalize_tme(raw):
    """Normalize any Telegram reference into a full https://t.me/... URL."""
    try:
        raw = raw.strip().lstrip("@")
        if raw.startswith("https://t.me/") or raw.startswith("http://t.me/"):
            return raw
        if raw.startswith("t.me/"):
            return "https://" + raw
        return f"https://t.me/{raw}"
    except Exception:
        return raw


# ===========================================================================
# CORE: URL + Telegram link extraction
# ===========================================================================

def extract_urls(text):
    """
    Extract all HTTP/HTTPS URLs from any raw text using regex.

    Args:
        text (str): Any raw text (post body, paste, HTML, etc.)
    Returns:
        list[str]: All URLs found.
    """
    try:
        if not text or not isinstance(text, str):
            return []
        return re.findall(URL_PATTERN, text)
    except Exception as e:
        print(f"  [ERROR] extract_urls(): {e}")
        return []


def extract_telegram_links(text):
    """
    Extract all Telegram channel/group/invite references from raw text.

    Catches all of:
      - https://t.me/channelname
      - t.me/joinchat/HASH
      - t.me/+HASH           (new private invite format)
      - @username mentions

    OSINT value:
        Fraud actors heavily use Telegram to communicate with victims.
        Finding t.me links inside Reddit posts, phishing pages, or pastes
        directly ties the fraud campaign to a Telegram presence we can
        then profile and investigate further.

    Args:
        text (str): Any raw text.
    Returns:
        list[str]: Deduplicated, normalized t.me URLs.
    """
    try:
        if not text or not isinstance(text, str):
            return []

        found = set()

        # Match full t.me URLs (with or without https://)
        for m in re.findall(TELEGRAM_URL_PATTERN, text):
            found.add(normalize_tme(m))

        # Match @username mentions not already captured
        for name in re.findall(TELEGRAM_AT_PATTERN, text):
            found.add(f"https://t.me/{name}")

        return list(found)

    except Exception as e:
        print(f"  [ERROR] extract_telegram_links(): {e}")
        return []


# ===========================================================================
# CORE: Safe domain filter
# ===========================================================================

def filter_safe_domains(urls):
    """
    Remove URLs belonging to known safe/trusted domains.

    Note: t.me links are filtered here because they are handled
    separately by the Telegram OSINT pipeline, not the URL pipeline.

    Args:
        urls (list[str]): Raw list of URLs.
    Returns:
        list[str]: Only URLs from potentially suspicious domains.
    """
    try:
        suspicious = [
            u for u in urls
            if not any(s in u.lower() for s in SAFE_DOMAINS)
        ]
        print(f"  [FILTER] {len(urls)} → {len(suspicious)} after removing safe domains")
        return suspicious
    except Exception as e:
        print(f"  [ERROR] filter_safe_domains(): {e}")
        return urls


# ===========================================================================
# SCRAPER 1: Reddit
# ===========================================================================

def scrape_reddit():
    """
    Scrape recent posts from fraud/scam subreddits via Reddit's free JSON API.
    No API key needed — just a descriptive User-Agent header.

    Extracts BOTH:
      - Regular URLs (phishing sites, fraud domains linked in posts)
      - Telegram links (t.me channels/groups mentioned by victims or fraudsters)

    OSINT value:
        Reddit is the best crowd-sourced fraud reporting platform.
        Victims post live phishing links and t.me handles in real time.
        Correlating Reddit reports with Telegram channels reveals the
        full infrastructure of a fraud operation.

    Returns:
        tuple(list[str], list[str]): (web_urls, telegram_links)
    """
    all_urls  = []
    all_tme   = []

    print("\n[REDDIT] Scraping fraud/scam subreddits...")
    print(f"  Subreddits: {', '.join('r/'+s for s in SUBREDDITS)}\n")

    for sub in SUBREDDITS:
        try:
            endpoint = f"https://www.reddit.com/r/{sub}/new.json?limit={REDDIT_LIMIT}"
            print(f"  → r/{sub} ...", end=" ", flush=True)

            resp = requests.get(endpoint, headers=HEADERS, timeout=10)

            # Handle Reddit rate limit
            if resp.status_code == 429:
                print("rate-limited — waiting 10s...", end=" ", flush=True)
                time.sleep(10)
                resp = requests.get(endpoint, headers=HEADERS, timeout=10)

            if resp.status_code != 200:
                print(f"HTTP {resp.status_code}, skipping")
                continue

            posts = resp.json().get("data", {}).get("children", [])
            sub_urls = []
            sub_tme  = []

            for post in posts:
                d    = post.get("data", {})
                # Combine title + body for scanning
                text = d.get("title", "") + " " + d.get("selftext", "")

                sub_urls += extract_urls(text)
                sub_tme  += extract_telegram_links(text)

                # Also grab the direct post URL if it's an external link
                if d.get("url", "").startswith("http"):
                    sub_urls.append(d["url"])

            print(f"{len(posts)} posts → {len(sub_urls)} URLs | {len(sub_tme)} Telegram links")
            all_urls += sub_urls
            all_tme  += sub_tme
            time.sleep(REQUEST_DELAY)

        except requests.exceptions.ConnectionError:
            print(f"\n  [ERROR] Cannot connect — check internet")
        except requests.exceptions.Timeout:
            print(f"\n  [ERROR] Timeout on r/{sub}")
        except Exception as e:
            print(f"\n  [ERROR] Reddit r/{sub}: {e}")

    print(f"\n  [REDDIT TOTAL] {len(all_urls)} URLs | {len(all_tme)} Telegram links")
    return all_urls, all_tme


# ===========================================================================
# SCRAPER 2: Telegram Public Channel Preview
# ===========================================================================

def scrape_telegram_channel(channel_name):
    """
    Scrape the public HTML preview page of a Telegram channel.
    Telegram generates a preview page at https://t.me/s/CHANNELNAME
    that is publicly accessible — no Telegram account or API key needed.

    What the preview page contains:
      - Channel title and description/bio
      - Subscriber count
      - Up to ~20 most recent public posts (text content)
      - Images/media descriptions
      - Any links posted in the channel

    OSINT value:
        Telegram is the #1 platform for organized cyber fraud in India.
        Public channels openly advertise phishing kits, UPI fraud tools,
        fake job offers, and leaked databases. Scraping the preview gives:
          → URLs of fraud infrastructure advertised in posts
          → Cross-links to other Telegram channels (maps the fraud network)
          → Keywords confirming fraudulent purpose
          → Member count showing the scale of the operation
          → Post timestamps showing how active the channel is

    Args:
        channel_name (str): The Telegram channel username (without @).
    Returns:
        dict: {
            channel, title, description, members,
            post_count, posts[], urls_found[], tme_crosslinks[],
            fraud_keywords_found[], fraud_score, error
        }
    """
    result = {
        "channel"             : channel_name,
        "title"               : None,
        "description"         : None,
        "members"             : None,
        "post_count"          : 0,
        "posts"               : [],
        "urls_found"          : [],
        "tme_crosslinks"      : [],
        "fraud_keywords_found": [],
        "fraud_score"         : 0,
        "error"               : None,
    }

    try:
        # /s/ gives the full preview page with posts; plain /channel gives only bio
        preview_url = f"https://t.me/s/{channel_name}"
        print(f"  → t.me/s/{channel_name} ...", end=" ", flush=True)

        resp = requests.get(preview_url, headers=HEADERS, timeout=12)

        if resp.status_code == 404:
            result["error"] = "Channel not found or private"
            print("404 — not found / private")
            return result

        if resp.status_code != 200:
            result["error"] = f"HTTP {resp.status_code}"
            print(f"HTTP {resp.status_code}")
            return result

        html = resp.text

        # ── Extract channel title ──────────────────────────────────────────
        title_match = re.search(
            r'<div class="tgme_channel_info_header_title"[^>]*>\s*<span[^>]*>(.*?)</span>',
            html, re.DOTALL
        )
        if title_match:
            result["title"] = re.sub(r'<[^>]+>', '', title_match.group(1)).strip()

        # ── Extract channel description / bio ──────────────────────────────
        desc_match = re.search(
            r'<div class="tgme_channel_info_description"[^>]*>(.*?)</div>',
            html, re.DOTALL
        )
        if desc_match:
            result["description"] = re.sub(r'<[^>]+>', '', desc_match.group(1)).strip()

        # ── Extract subscriber / member count ──────────────────────────────
        # Telegram shows "1.2K members", "45.8K subscribers", etc.
        members_match = re.search(
            r'<div class="tgme_channel_info_counter"[^>]*>.*?'
            r'<span class="counter_value">([\d\s\.,KMB]+)</span>'
            r'.*?<span class="counter_type">(members?|subscribers?|online)</span>',
            html, re.DOTALL | re.IGNORECASE
        )
        if members_match:
            result["members"] = (
                members_match.group(1).strip() + " " +
                members_match.group(2).strip()
            )

        # ── Extract post text content ──────────────────────────────────────
        # Each post is wrapped in <div class="tgme_widget_message_text ...">
        post_texts = re.findall(
            r'<div class="tgme_widget_message_text[^"]*"[^>]*>(.*?)</div>',
            html, re.DOTALL
        )

        for raw_post in post_texts:
            # Strip HTML tags to get plain text
            clean = re.sub(r'<[^>]+>', ' ', raw_post).strip()
            clean = re.sub(r'\s+', ' ', clean)
            if clean:
                result["posts"].append(clean)
                result["urls_found"]   += extract_urls(raw_post)
                result["tme_crosslinks"] += extract_telegram_links(raw_post)

        result["post_count"] = len(result["posts"])

        # Also scan the full HTML for any URLs/t.me links we may have missed
        result["urls_found"]    = list(set(result["urls_found"] + extract_urls(html)))
        result["tme_crosslinks"] = list(set(result["tme_crosslinks"] + extract_telegram_links(html)))

        # Remove self-reference from cross-links
        self_ref = normalize_tme(channel_name)
        result["tme_crosslinks"] = [
            l for l in result["tme_crosslinks"]
            if channel_name.lower() not in l.lower()
        ]

        # ── Fraud keyword detection ────────────────────────────────────────
        full_text = (
            (result["title"]       or "") + " " +
            (result["description"] or "") + " " +
            " ".join(result["posts"])
        ).lower()

        found_kw = [kw for kw in FRAUD_KEYWORDS if kw in full_text]
        result["fraud_keywords_found"] = found_kw
        # Simple fraud score: 10 points per keyword, capped at 100
        result["fraud_score"] = min(len(found_kw) * 10, 100)

        print(
            f"✓  title='{result['title']}' | "
            f"members={result['members']} | "
            f"{result['post_count']} posts | "
            f"{len(result['urls_found'])} URLs | "
            f"fraud_score={result['fraud_score']}"
        )

        time.sleep(REQUEST_DELAY)

    except requests.exceptions.ConnectionError:
        result["error"] = "Connection error"
        print("Connection error")
    except requests.exceptions.Timeout:
        result["error"] = "Timeout"
        print("Timeout")
    except Exception as e:
        result["error"] = str(e)
        print(f"Error: {e}")

    return result


def scrape_telegram(extra_channels=None):
    """
    Scrape all configured Telegram public channels and any additional
    channels passed in (e.g. discovered from Reddit/Pastebin).

    Args:
        extra_channels (list[str]): Additional channel names to scrape,
                                    e.g. discovered from Reddit posts.
    Returns:
        tuple(list[str], list[dict]): (all_urls_found, channel_profiles)
            - all_urls_found  : flat list of every URL found across all channels
            - channel_profiles: list of per-channel dicts from scrape_telegram_channel()
    """
    channels = list(TELEGRAM_CHANNELS)

    # Add any extra channels discovered from other sources
    if extra_channels:
        for ch in extra_channels:
            # Normalize: strip https://t.me/ prefix to get bare username
            ch_clean = re.sub(r'^https?://t\.me/', '', ch).strip("/")
            if ch_clean and ch_clean not in channels:
                channels.append(ch_clean)

    all_urls  = []
    profiles  = []

    print(f"\n[TELEGRAM] Scraping {len(channels)} public channels...")
    print(f"  Channels: {', '.join('@'+c for c in channels)}\n")

    for ch in channels:
        try:
            profile = scrape_telegram_channel(ch)
            profiles.append(profile)

            # Collect all URLs found in this channel
            all_urls += profile.get("urls_found", [])

            # Also add the cross-linked t.me channels for potential follow-up
            # (these are channels this channel links to — the fraud network graph)
            crosslinks = profile.get("tme_crosslinks", [])
            if crosslinks:
                print(f"    ↳ Cross-links found: {crosslinks}")

        except Exception as e:
            print(f"  [ERROR] Telegram channel @{ch}: {e}")

    print(f"\n  [TELEGRAM TOTAL] {len(all_urls)} URLs from {len(profiles)} channels")
    return all_urls, profiles


# ===========================================================================
# OSINT ENRICHMENT FUNCTIONS
# ===========================================================================

def osint_ip_geolocation(ip):
    """
    [OSINT] Geolocate an IP via ip-api.com (FREE, no key).

    OSINT value:
        Fraud infrastructure clusters in specific countries/ASNs.
        Bulletproof hosting providers in Russia, Ukraine, or certain
        offshore providers ignore abuse takedown requests.
        Knowing the ASN helps identify shared fraud infrastructure.
    """
    try:
        resp = requests.get(IP_GEO_API.format(ip=ip), headers=HEADERS, timeout=8)
        if resp.status_code == 200:
            d = resp.json()
            if d.get("status") == "success":
                return {
                    "ip"     : d.get("query"),
                    "country": d.get("country"),
                    "region" : d.get("regionName"),
                    "city"   : d.get("city"),
                    "isp"    : d.get("isp"),
                    "org"    : d.get("org"),
                    "asn"    : d.get("as"),
                }
    except Exception as e:
        print(f"    [GEO] Error: {e}")
    return {}


def osint_dns_lookup(domain):
    """
    [OSINT] Passive DNS via HackerTarget (FREE, no key).

    OSINT value:
        Reveals subdomains and shared IPs. Fraud campaigns reuse
        infrastructure — two suspicious domains on the same IP
        likely belong to the same threat actor.
    """
    try:
        resp = requests.get(HACKERTARGET_DNS.format(domain=domain), headers=HEADERS, timeout=8)
        if resp.status_code == 200 and "error" not in resp.text.lower():
            records = []
            for line in resp.text.strip().splitlines():
                parts = line.split(",")
                if len(parts) == 2:
                    records.append({"host": parts[0], "ip": parts[1]})
            return {"domain": domain, "records": records, "count": len(records)}
    except Exception as e:
        print(f"    [DNS] Error: {e}")
    return {}


def osint_urlscan(domain):
    """
    [OSINT] URLScan.io historical verdicts (FREE public API).

    OSINT value:
        Stores passive DNS, page screenshots, outgoing network calls,
        and security verdicts for millions of URLs. A prior 'malicious'
        verdict is a confirmed threat signal. Tags like 'phishing' or
        'typosquat' are strong indicators even without a malicious verdict.
    """
    try:
        resp = requests.get(URLSCAN_SEARCH.format(domain=domain), headers=HEADERS, timeout=10)
        if resp.status_code == 200:
            results = resp.json().get("results", [])
            if results:
                latest  = results[0]
                verdict = latest.get("verdicts", {}).get("overall", {})
                return {
                    "found"    : True,
                    "url"      : latest.get("page", {}).get("url"),
                    "country"  : latest.get("page", {}).get("country"),
                    "server"   : latest.get("page", {}).get("server"),
                    "malicious": verdict.get("malicious", False),
                    "score"    : verdict.get("score", 0),
                    "tags"     : verdict.get("tags", []),
                    "scanDate" : latest.get("task", {}).get("time"),
                }
            return {"found": False}
    except Exception as e:
        print(f"    [URLSCAN] Error: {e}")
    return {}


def osint_threatfox(ioc):
    """
    [OSINT] ThreatFox (abuse.ch) IOC database (FREE, no key).

    OSINT value:
        Community-driven platform with hundreds of thousands of confirmed
        malware IOCs. A hit here means the URL is CONFIRMED malicious
        by the global security community. Also reveals the malware family
        (AgentTesla, Emotet, AsyncRAT, etc.) and threat type.
    """
    try:
        payload = {"query": "search_ioc", "search_term": ioc}
        resp    = requests.post(THREATFOX_API, json=payload, headers=HEADERS, timeout=10)
        if resp.status_code == 200:
            data = resp.json()
            if data.get("query_status") == "ok" and data.get("data"):
                d = data["data"][0]
                return {
                    "found"         : True,
                    "ioc_type"      : d.get("ioc_type"),
                    "threat_type"   : d.get("threat_type"),
                    "malware_family": d.get("malware_printable"),
                    "confidence"    : d.get("confidence_level"),
                    "first_seen"    : d.get("first_seen"),
                    "last_seen"     : d.get("last_seen"),
                    "reporter"      : d.get("reporter"),
                    "tags"          : d.get("tags", []),
                }
            return {"found": False}
    except Exception as e:
        print(f"    [THREATFOX] Error: {e}")
    return {}


def osint_wayback(url):
    """
    [OSINT] Wayback Machine archive check (FREE, no key).

    OSINT value:
        Two key signals:
          1. Domain archived years ago = persistent threat actor infrastructure.
          2. NEVER archived = brand-new domain = classic phishing site.
        Most legitimate sites have years of archive history.
    """
    try:
        endpoint = WAYBACK_API.format(url=requests.utils.quote(url, safe=''))
        resp     = requests.get(endpoint, headers=HEADERS, timeout=8)
        if resp.status_code == 200:
            snap = resp.json().get("archived_snapshots", {}).get("closest", {})
            if snap:
                return {
                    "archived"   : True,
                    "timestamp"  : snap.get("timestamp"),
                    "archive_url": snap.get("url"),
                }
            return {"archived": False}
    except Exception as e:
        print(f"    [WAYBACK] Error: {e}")
    return {}


def osint_whois(domain):
    """
    [OSINT] WHOIS domain registration data via whois.vu (FREE, no key).

    OSINT value:
        Key fraud signals:
          - Domain < 30 days old = very likely phishing.
          - Privacy-protected registrant = common in fraud infrastructure.
          - Registrar with permissive abuse policies = red flag.
    """
    try:
        resp = requests.get(WHOIS_API.format(domain=domain), headers=HEADERS, timeout=10)
        if resp.status_code == 200:
            d = resp.json()
            return {
                "registrar"   : d.get("registrar"),
                "created"     : d.get("creation_date"),
                "updated"     : d.get("updated_date"),
                "expires"     : d.get("expiration_date"),
                "name_servers": d.get("name_servers"),
                "status"      : d.get("status"),
            }
    except Exception as e:
        print(f"    [WHOIS] Error: {e}")
    return {}


# ===========================================================================
# THREAT SCORING
# ===========================================================================

def compute_threat_score(report):
    """
    Compute a 0–100 threat score from all OSINT signals.

    Scoring:
      +40 — ThreatFox confirmed IOC  (community-confirmed malicious)
      +25 — URLScan.io malicious verdict
      +15 — Hosted in known high-risk country / bulletproof ASN
      +10 — No Wayback archive history (brand-new domain)
      +10 — DNS resolution failed (dead/parked/typosquatted)
    """
    score = 0

    if report.get("threatfox", {}).get("found"):
        score += 40

    if report.get("urlscan", {}).get("malicious"):
        score += 25

    HIGH_RISK_COUNTRIES = {
        "Russia", "China", "Nigeria", "Romania", "Ukraine",
        "North Korea", "Iran", "Belarus",
    }
    if report.get("geolocation", {}).get("country") in HIGH_RISK_COUNTRIES:
        score += 15

    if not report.get("wayback", {}).get("archived"):
        score += 10

    if not report.get("resolved_ip"):
        score += 10

    return min(score, 100)


# ===========================================================================
# FULL OSINT ENRICHMENT: one URL
# ===========================================================================

def enrich_url(url):
    """
    Run the full 7-step OSINT pipeline on one suspicious URL.

    Pipeline:
        URL → domain extract → DNS resolve → GeoIP → passive DNS
            → URLScan.io → ThreatFox → Wayback → WHOIS → threat score

    Args:
        url (str): Suspicious URL to investigate.
    Returns:
        dict: Complete OSINT enrichment report.
    """
    domain = extract_domain(url)
    if not domain:
        return {"url": url, "error": "Could not extract domain"}

    print(f"\n  ┌─ Investigating: {domain}")

    report = {
        "url"      : url,
        "domain"   : domain,
        "timestamp": datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source"   : "url_pipeline",
    }

    # Step 1 — DNS resolution
    print(f"  ├─ [1/7] DNS resolve ...", end=" ", flush=True)
    ip = resolve_ip(domain)
    report["resolved_ip"] = ip
    print(ip or "FAILED")

    # Step 2 — IP Geolocation
    if ip:
        print(f"  ├─ [2/7] IP Geolocation ...", end=" ", flush=True)
        geo = osint_ip_geolocation(ip)
        report["geolocation"] = geo
        print(f"{geo.get('country','?')} / {geo.get('isp','?')}")
        time.sleep(0.5)

    # Step 3 — Passive DNS
    print(f"  ├─ [3/7] Passive DNS ...", end=" ", flush=True)
    dns = osint_dns_lookup(domain)
    report["dns_records"] = dns
    print(f"{dns.get('count', 0)} records found")
    time.sleep(0.5)

    # Step 4 — URLScan.io
    print(f"  ├─ [4/7] URLScan.io ...", end=" ", flush=True)
    scan = osint_urlscan(domain)
    report["urlscan"] = scan
    if scan.get("found"):
        verdict = "MALICIOUS" if scan.get("malicious") else "clean"
        print(f"verdict={verdict} | score={scan.get('score')} | tags={scan.get('tags')}")
    else:
        print("no prior scans")
    time.sleep(0.5)

    # Step 5 — ThreatFox
    print(f"  ├─ [5/7] ThreatFox IOC ...", end=" ", flush=True)
    tfox = osint_threatfox(url)
    report["threatfox"] = tfox
    if tfox.get("found"):
        print(f"⚠ IOC CONFIRMED! {tfox.get('malware_family')} / {tfox.get('threat_type')}")
    else:
        print("not in IOC database")
    time.sleep(0.5)

    # Step 6 — Wayback Machine
    print(f"  ├─ [6/7] Wayback Machine ...", end=" ", flush=True)
    wb = osint_wayback(url)
    report["wayback"] = wb
    print(f"archived={wb.get('archived')} since={wb.get('timestamp','N/A')}")
    time.sleep(0.5)

    # Step 7 — WHOIS
    print(f"  ├─ [7/7] WHOIS ...", end=" ", flush=True)
    whois = osint_whois(domain)
    report["whois"] = whois
    print(f"registrar={whois.get('registrar','?')} | created={whois.get('created','?')}")

    # Final threat score
    report["threat_score"] = compute_threat_score(report)
    risk = "🔴 HIGH" if report["threat_score"] >= 60 else (
           "🟠 MEDIUM" if report["threat_score"] >= 30 else "🟢 LOW")
    print(f"  └─ THREAT SCORE: {report['threat_score']}/100  [{risk}]")

    return report


# ===========================================================================
# MASTER ORCHESTRATOR
# ===========================================================================

def get_all_suspicious_urls(manual_url=None, enrich=True, enrich_limit=5):
    """
    Master pipeline — scrape Reddit + Telegram → filter → OSINT enrich → report.

    Full flow:
      1.  Scrape Reddit (fraud subreddits) → web URLs + t.me links
      2.  Scrape Telegram public channels  → web URLs + channel profiles
      3.  Feed t.me links found on Reddit  → into Telegram scraper (correlation)
      4.  Accept optional manual URL
      5.  Deduplicate + filter safe domains
      6.  OSINT-enrich top suspicious URLs (7 sources each)
      7.  Print ranked threat report
      8.  Save full JSON to threat_report.json

    Args:
        manual_url   (str):  Optional URL to add directly.
        enrich       (bool): Whether to run OSINT enrichment.
        enrich_limit (int):  Max URLs to enrich (API rate safety).

    Returns:
        dict: {
            "suspicious_urls"    : list of suspicious URLs,
            "threat_reports"     : OSINT-enriched URL reports,
            "telegram_profiles"  : per-channel Telegram OSINT profiles,
        }
    """
    print("=" * 65)
    print("   CYBER FRAUD THREAT INTEL — OSINT MODULE v3.0")
    print("   IIT Bhilai Cybersecurity Hackathon")
    print("=" * 65)

    combined_urls = []
    tme_links     = []   # Telegram links discovered across all sources

    # ── PHASE 1: Reddit ──────────────────────────────────────────────────
    try:
        r_urls, r_tme = scrape_reddit()
        combined_urls += r_urls
        tme_links     += r_tme
    except Exception as e:
        print(f"[ERROR] Reddit scraper: {e}")

    # ── PHASE 2: Telegram ────────────────────────────────────────────────
    # Pass Reddit-discovered t.me links as extra channels to scrape
    extra_channels = list(set(tme_links))
    try:
        tg_urls, tg_profiles = scrape_telegram(extra_channels=extra_channels)
        combined_urls += tg_urls
    except Exception as e:
        print(f"[ERROR] Telegram scraper: {e}")
        tg_profiles = []

    # ── PHASE 3: Manual URL ──────────────────────────────────────────────
    if manual_url:
        print(f"\n[MANUAL] Adding analyst URL: {manual_url}")
        combined_urls.append(manual_url if manual_url.startswith("http") else "https://" + manual_url)

    # ── PHASE 4: Dedup + Filter ──────────────────────────────────────────
    print(f"\n[DEDUPE] Total raw URLs: {len(combined_urls)}")
    unique     = list(set(combined_urls))
    print(f"[DEDUPE] After dedup  : {len(unique)}")
    suspicious = filter_safe_domains(unique)

    # ── PHASE 5: OSINT Enrichment ─────────────────────────────────────────
    print(f"\n{'='*65}")
    print(f"  {len(suspicious)} suspicious URLs → enriching top {min(enrich_limit, len(suspicious))}")
    print(f"{'='*65}")

    threat_reports = []

    if enrich and suspicious:
        for url in suspicious[:enrich_limit]:
            try:
                report = enrich_url(url)
                threat_reports.append(report)
                time.sleep(REQUEST_DELAY)
            except Exception as e:
                print(f"  [ERROR] Enrichment failed for {url}: {e}")

    # ── PHASE 6: Final Report ─────────────────────────────────────────────
    print(f"\n{'='*65}")
    print("  FINAL THREAT REPORT")
    print(f"{'='*65}")

    # --- URL Threat Report ---
    if threat_reports:
        threat_reports.sort(key=lambda r: r.get("threat_score", 0), reverse=True)
        print("\n  ── SUSPICIOUS URLs (ranked by threat score) ──")

        for r in threat_reports:
            score = r.get("threat_score", 0)
            risk  = "🔴 HIGH" if score >= 60 else ("🟠 MEDIUM" if score >= 30 else "🟢 LOW")
            geo   = r.get("geolocation", {})
            ioc   = " ← CONFIRMED IOC" if r.get("threatfox", {}).get("found") else ""

            print(f"\n  [{risk}] Score: {score}/100{ioc}")
            print(f"  URL      : {r.get('url')}")
            print(f"  Domain   : {r.get('domain')}  →  IP: {r.get('resolved_ip', 'unresolved')}")
            print(f"  Hosted   : {geo.get('country','?')} / {geo.get('isp','?')} / {geo.get('asn','?')}")

            if r.get("urlscan", {}).get("found"):
                s = r["urlscan"]
                print(f"  URLScan  : malicious={s.get('malicious')} | score={s.get('score')} | tags={s.get('tags')}")

            if r.get("threatfox", {}).get("found"):
                t = r["threatfox"]
                print(f"  ThreatFox: {t.get('malware_family')} | type={t.get('threat_type')} | confidence={t.get('confidence')}")

            wb = r.get("wayback", {})
            print(f"  Wayback  : {'Since ' + str(wb.get('timestamp')) if wb.get('archived') else 'Never archived ← NEW DOMAIN'}")

            wh = r.get("whois", {})
            print(f"  WHOIS    : registrar={wh.get('registrar','?')} | created={wh.get('created','?')}")

    # --- Telegram Channel Report ---
    if tg_profiles:
        print(f"\n  ── TELEGRAM CHANNEL PROFILES ──")
        # Sort by fraud score descending
        tg_profiles.sort(key=lambda p: p.get("fraud_score", 0), reverse=True)

        for p in tg_profiles:
            if p.get("error"):
                print(f"\n  @{p['channel']} — {p['error']}")
                continue

            fscore = p.get("fraud_score", 0)
            risk   = "🔴 HIGH" if fscore >= 60 else ("🟠 MEDIUM" if fscore >= 30 else "🟢 LOW")

            print(f"\n  [{risk}] Fraud Score: {fscore}/100")
            print(f"  Channel  : @{p.get('channel')}")
            print(f"  Title    : {p.get('title', 'N/A')}")
            print(f"  Members  : {p.get('members', 'N/A')}")
            print(f"  Bio      : {str(p.get('description', ''))[:120]}")
            print(f"  Posts    : {p.get('post_count', 0)} scraped")
            print(f"  URLs     : {len(p.get('urls_found', []))} found in posts")
            print(f"  Keywords : {p.get('fraud_keywords_found', [])}")
            if p.get("tme_crosslinks"):
                print(f"  Network  : {p['tme_crosslinks'][:5]}")  # linked channels

    print(f"\n{'='*65}\n")

    return {
        "suspicious_urls"  : suspicious,
        "threat_reports"   : threat_reports,
        "telegram_profiles": tg_profiles,
    }


# ===========================================================================
# ENTRY POINT
# ===========================================================================

if __name__ == "__main__":
    results = get_all_suspicious_urls()

    # Save full enriched report as JSON
    report_file = "threat_report.json"
    try:
        with open(report_file, "w") as f:
            json.dump(
                {
                    "threat_reports"   : results["threat_reports"],
                    "telegram_profiles": results["telegram_profiles"],
                },
                f, indent=2, default=str
            )
        print(f"[SAVED] Full report → {report_file}")
    except Exception as e:
        print(f"[ERROR] Could not save report: {e}")

    print(f"\n[DONE]")
    print(f"  Suspicious URLs found : {len(results['suspicious_urls'])}")
    print(f"  URLs OSINT-enriched   : {len(results['threat_reports'])}")
    print(f"  Telegram channels     : {len(results['telegram_profiles'])}")
