# Generating Real Attack Traffic Against the Testbed

Run these AFTER `testbed_api.py` is running (`uvicorn testbed_api:app --port 9000`)
and you've let Locust generate some normal traffic first.

**Important: only run these against your own local testbed_api.py. Never run
these tools against systems you don't own or don't have explicit permission
to test — that is illegal.**

For each attack below, WRITE DOWN the start time, end time, and any IP you
used (real UTC time — `date -u`). You'll need this to label the log rows
afterward using `label_attacks.py`.

---

## 1. Credential Stuffing (Hydra)

Install: `sudo apt install hydra` (or `brew install hydra` on Mac)

Create `passwords.txt` with a mix of wrong and a couple of right passwords,
and `emails.txt` with the fake user emails (user1@example.com ... user20@example.com).

```bash
hydra -L emails.txt -P passwords.txt localhost -s 9000 \
  http-post-form "/auth/login:email=^USER^&password=^PASS^:401" -t 4
```

This will hammer `/auth/login` with many wrong credentials from your IP —
realistic credential stuffing behavior.

## 2. Endpoint Scanning (ffuf)

Install: `sudo apt install ffuf` (or `go install github.com/ffuf/ffuf@latest`)

Create a small wordlist `paths.txt` with common sensitive paths:
```
.env
.git/config
admin
admin/config
backup
config.php
wp-admin
api/v1/users
.aws/credentials
```

```bash
ffuf -w paths.txt -u http://localhost:9000/FUZZ -mc all
```

This produces real 404-bursts against sensitive-sounding paths — exactly
the endpoint-scanning pattern your feature set is designed to catch.

## 3. Rate-Limit Abuse (simple bash loop)

```bash
for i in $(seq 1 200); do
  curl -s -o /dev/null http://localhost:9000/products \
    -H "X-Session-Id: sess_burst_attacker"
done
```

Run this as fast as possible (remove any sleep) to create a genuine burst.

## 4. Data Exfiltration (real large-payload request)

```bash
# First get a valid token
TOKEN=$(curl -s -X POST http://localhost:9000/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email":"user1@example.com","password":"correcthorsebatterystaple"}' \
  | python3 -c "import sys,json; print(json.load(sys.stdin)['token'])")

# Repeatedly pull the large export endpoint -- real large-payload access pattern
for i in $(seq 1 15); do
  curl -s -o /dev/null http://localhost:9000/users/export \
    -H "Authorization: Bearer $TOKEN" \
    -H "X-Session-Id: sess_exfil_attacker"
done
```

## 5. Token Abuse (same token, spoofed different IPs/geo)

```bash
TOKEN=$(curl -s -X POST http://localhost:9000/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email":"user2@example.com","password":"correcthorsebatterystaple"}' \
  | python3 -c "import sys,json; print(json.load(sys.stdin)['token'])")

for ip in 45.33.12.5 91.203.66.10 103.87.44.2 189.20.11.9; do
  curl -s -o /dev/null http://localhost:9000/auth/me \
    -H "Authorization: Bearer $TOKEN" \
    -H "X-Forwarded-For: $ip" \
    -H "X-Country-Code: XX" \
    -H "X-Session-Id: sess_token_abuse"
  sleep 1
done
```

This uses ONE real token from FOUR different spoofed IPs in quick
succession — the exact signal your user-level rolling-window features
(unique IPs per user) are built to catch.

## 6. Bot Scraping (simple sequential Python script)

```bash
python3 -c "
import requests, time
for i in range(150):
    requests.get('http://localhost:9000/products',
                  headers={'User-Agent': 'python-requests/2.31.0',
                           'X-Session-Id': 'sess_scraper_bot'})
    time.sleep(0.05)
"
```

Consistent, fast, bot-flagged user-agent — real scraping behavior.

---

After running these, you should have a mix of real normal traffic (from
Locust) and real attack traffic (from the commands above) in
`testbed_logs.csv`. Next, run `label_attacks.py` to mark the attack rows,
then `evaluate_real_testbed.py` to see how your already-trained models
perform on this real data.