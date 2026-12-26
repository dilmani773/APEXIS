"""
Round 4 attack traffic for the APEXIS testbed.

ONLY for your own local testbed_api.py. The script refuses any target
that is not localhost / 127.0.0.1.

What is different from run_attacks.sh (Round 3):
  - several campaigns per attack type per run, at random times, so the
    numbers are not based on one campaign each
  - every campaign has its own source IP (X-Forwarded-For) and country,
    so attacks do not all share the WSL gateway IP
  - token abuse: a stolen token (tok_userN) reused from ONE foreign IP and
    a foreign country for 30-60 requests (Round 3: 4 requests, 4 IPs, "XX")
  - token abuse and data exfiltration send a browser user agent, as an
    attacker holding a valid token would; scanners and scripts keep their
    usual tool agents
  - session id "atk-<type>-s<seed>-<k>" labels each campaign, and a manifest
    CSV records what was sent
  - runs from Windows; no WSL, ffuf or hydra needed

Run (PowerShell, from the testbed folder), in a second window, right after
starting Locust:
    python attack_runner.py --seed 1
    python attack_runner.py --seed 1 --dry-run     (show the schedule only)
"""
import argparse
import csv
import random
import threading
import time
from datetime import datetime, timezone
from urllib.parse import urlparse

import requests

ATTACK_TYPES = ["credential_stuffing", "bot_scraping", "rate_limit_abuse",
                "endpoint_scanning", "data_exfiltration", "token_abuse"]

BROWSERS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/124.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4) AppleWebKit/605.1.15 Safari/17.4",
    "Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0",
]
COUNTRIES = ["US", "IN", "GB", "DE", "SG", "LK", "AU", "CA", "BR", "NL", "RU", "CN", "VN", "NG"]
OTHER_COUNTRIES = ["IN", "GB", "DE", "SG", "LK", "AU", "CA"]   # same list as locustfile_v3

SCAN_PATHS = [
    ".env", ".env.local", ".env.backup", ".git/config", ".git/HEAD", ".svn/entries",
    ".aws/credentials", ".ssh/id_rsa", ".htaccess", ".DS_Store", "admin", "admin/config",
    "admin/login", "administrator", "wp-admin", "wp-login.php", "wp-config.php",
    "phpmyadmin", "pma", "config.php", "config.json", "config.yaml", "settings.py",
    "backup", "backup.zip", "backup.sql", "db.sql", "dump.sql", "database.sql",
    "api/v1/users", "api/v1/admin", "api/v2/users", "api/internal", "api/debug",
    "debug", "console", "actuator", "actuator/env", "actuator/health", "server-status",
    "metrics", "swagger.json", "swagger-ui.html", "openapi.json", "graphql",
    "v1/status", "status", "test", "tmp", "logs", "log.txt", "error.log",
    "uploads", "files", "private", "secret", "keys", "credentials.json", "token",
    "health", "products",
]


def _rand_public_ip(rng):
    """Identical to locustfile_v3._rand_public_ip (same random-number order)."""
    return (f"{rng.choice([24, 37, 62, 78, 82, 95, 112, 124, 175, 203])}."
            f"{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}")


def account_profile(n):
    """Identical to locustfile_v3.account_profile: a victim's home country."""
    rng = random.Random(n)
    ips = [_rand_public_ip(rng) for _ in range(rng.choice([1, 2]))]
    country = "US" if rng.random() > 0.05 else rng.choice(OTHER_COUNTRIES)
    return country


def rand_attacker_ip(rng):
    return f"{rng.randint(1, 223)}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"


# ── Campaigns ────────────────────────────────────────────────────────────────
# Each returns the number of requests sent. `s` is a requests.Session that
# already carries the campaign's session id, IP, country and user agent.

def credential_stuffing(s, base, rng, plan):
    emails = [f"user{rng.randint(1, 200)}@example.com" for _ in range(30)] + \
             [f"{w}{rng.randint(1, 999)}@example.com" for w in ("admin", "info", "test", "sales")]
    n = 0
    for _ in range(plan["n"]):
        pw = "correcthorsebatterystaple" if rng.random() < 0.02 else \
            rng.choice(["123456", "password", "qwerty", "letmein", "Summer2024!", "welcome1", "admin"])
        s.post(f"{base}/auth/login", json={"email": rng.choice(emails), "password": pw}, timeout=10)
        n += 1
        time.sleep(rng.uniform(0.05, 0.3))
    return n


def bot_scraping(s, base, rng, plan):
    for _ in range(plan["n"]):
        s.get(f"{base}/products", timeout=10)
        time.sleep(rng.uniform(0.08, 0.15))
    return plan["n"]


def rate_limit_abuse(s, base, rng, plan):
    for _ in range(plan["n"]):
        s.get(f"{base}/products", timeout=10)    # as fast as possible
    return plan["n"]


def endpoint_scanning(s, base, rng, plan):
    paths = SCAN_PATHS[:]
    rng.shuffle(paths)
    for p in paths:
        s.get(f"{base}/{p}", timeout=10)
        time.sleep(rng.uniform(0.02, 0.1))
    return len(paths)


def data_exfiltration(s, base, rng, plan):
    s.headers["Authorization"] = f"Bearer tok_user{plan['victim']}"
    for _ in range(plan["n"]):
        s.get(f"{base}/users/export", timeout=30)
        time.sleep(rng.uniform(1.0, 5.0))
    return plan["n"]


def token_abuse(s, base, rng, plan):
    s.headers["Authorization"] = f"Bearer tok_user{plan['victim']}"
    targets = ["/auth/me", "/users/export", "/admin/users", "/auth/me", "/users/export"]
    for i in range(plan["n"]):
        s.get(f"{base}{targets[i % len(targets)]}", timeout=30)
        time.sleep(rng.uniform(1.0, 8.0))
    return plan["n"]


RUNNERS = {
    "credential_stuffing": credential_stuffing, "bot_scraping": bot_scraping,
    "rate_limit_abuse": rate_limit_abuse, "endpoint_scanning": endpoint_scanning,
    "data_exfiltration": data_exfiltration, "token_abuse": token_abuse,
}
SIZES = {   # requests per campaign
    "credential_stuffing": (100, 300), "bot_scraping": (150, 400),
    "rate_limit_abuse": (200, 400), "endpoint_scanning": (len(SCAN_PATHS), len(SCAN_PATHS)),
    "data_exfiltration": (15, 30), "token_abuse": (30, 60),
}
MAX_LEN_S = {   # rough upper bound on how long a campaign takes
    "credential_stuffing": 300 * 0.45, "bot_scraping": 400 * 0.3, "rate_limit_abuse": 400 * 0.3,
    "endpoint_scanning": len(SCAN_PATHS) * 0.2, "data_exfiltration": 30 * 5.5, "token_abuse": 60 * 8.5,
}


def make_plan(seed, duration_min, warmup_min, min_c, max_c):
    rng = random.Random(seed)
    plans = []
    for atype in ATTACK_TYPES:
        for k in range(rng.randint(min_c, max_c)):
            lo, hi = SIZES[atype]
            latest = duration_min * 60 - MAX_LEN_S[atype] - 60
            start = rng.uniform(warmup_min * 60, max(warmup_min * 60 + 1, latest))
            victim = rng.randint(1, 100) if atype in ("token_abuse", "data_exfiltration") else None
            if rng.random() < 0.10:
                country = "XX"
            elif atype == "token_abuse":
                home = account_profile(victim)
                country = rng.choice([c for c in COUNTRIES if c != home])
            else:
                country = rng.choice(COUNTRIES)
            if atype in ("token_abuse", "data_exfiltration"):
                ua = rng.choice(BROWSERS)
            elif atype == "endpoint_scanning":
                ua = "Fuzz Faster U Fool v2.1.0-dev"
            elif atype == "rate_limit_abuse":
                ua = "curl/8.4.0"
            else:
                ua = rng.choice(["python-requests/2.31.0", "Scrapy/2.11.0 (+https://scrapy.org)"])
            plans.append(dict(
                campaign_id=f"atk-{atype}-s{seed}-{k}", attack_type=atype,
                start_s=round(start, 1), n=rng.randint(lo, hi), victim=victim,
                ip=rand_attacker_ip(rng), country=country, ua=ua,
                rng_seed=rng.randint(0, 10**9),
            ))
    return sorted(plans, key=lambda p: p["start_s"])


def run_campaign(base, plan, t0, results, lock):
    delay = t0 + plan["start_s"] - time.time()
    if delay > 0:
        time.sleep(delay)
    s = requests.Session()
    s.headers.update({"X-Session-Id": plan["campaign_id"], "X-Forwarded-For": plan["ip"],
                      "X-Country-Code": plan["country"], "User-Agent": plan["ua"]})
    started = datetime.now(timezone.utc).isoformat()
    try:
        sent = RUNNERS[plan["attack_type"]](s, base, random.Random(plan["rng_seed"]), plan)
        err = ""
    except requests.RequestException as e:
        sent, err = -1, str(e)[:120]
    with lock:
        results.append({**plan, "started_utc": started,
                        "ended_utc": datetime.now(timezone.utc).isoformat(),
                        "sent": sent, "error": err})
        print(f"  done {plan['campaign_id']:<32} sent={sent} {err}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", default="http://localhost:9000")
    ap.add_argument("--seed", type=int, required=True)
    ap.add_argument("--duration", type=float, default=30, help="minutes (match Locust -t)")
    ap.add_argument("--warmup", type=float, default=8,
                    help="minutes of normal-only traffic before the first attack")
    ap.add_argument("--min-campaigns", type=int, default=2)
    ap.add_argument("--max-campaigns", type=int, default=3)
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()

    host = urlparse(a.target).hostname
    if host not in ("localhost", "127.0.0.1"):
        raise SystemExit(f"Refusing target {a.target}: this script is only for your own local testbed.")

    plans = make_plan(a.seed, a.duration, a.warmup, a.min_campaigns, a.max_campaigns)
    print(f"[attack_runner] seed={a.seed}  {len(plans)} campaigns over {a.duration:.0f} min")
    for p in plans:
        print(f"  t+{p['start_s'] / 60:5.1f} min  {p['campaign_id']:<32} n={p['n']:<4} "
              f"ip={p['ip']:<16} country={p['country']} victim={p['victim']}")
    if a.dry_run:
        return
    try:
        requests.get(f"{a.target}/health", timeout=5)
    except requests.RequestException:
        raise SystemExit(f"Cannot reach {a.target}. Is testbed_api running?")

    t0, results, lock = time.time(), [], threading.Lock()
    threads = [threading.Thread(target=run_campaign, args=(a.target, p, t0, results, lock))
               for p in plans]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    out = f"attack_manifest_s{a.seed}.csv"
    with open(out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(results[0].keys()))
        w.writeheader()
        w.writerows(sorted(results, key=lambda r: r["start_s"]))
    print(f"\n[attack_runner] All campaigns finished. Manifest -> {out}")


if __name__ == "__main__":
    main()
