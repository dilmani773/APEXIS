#!/usr/bin/env bash
# Run from WSL2 while Locust is running. Uses the Windows gateway IP.
#   bash run_attacks.sh            (finds the gateway IP itself)
#   bash run_attacks.sh 172.19.16.1
# Only run against your own local testbed.
GW=${1:-$(ip route | awk '/default/ {print $3}')}
BASE="http://$GW:9000"
echo "Target: $BASE"
curl -s -m 5 "$BASE/health" || { echo; echo "Cannot reach $BASE. Is testbed_api running with --host 0.0.0.0 ?"; exit 1; }
echo

echo "[1/5] endpoint scanning (ffuf)"
printf '.env\n.git/config\nadmin\nadmin/config\nbackup\nconfig.php\nwp-admin\napi/v1/users\n.aws/credentials\n' > /tmp/paths.txt
ffuf -w /tmp/paths.txt -u "$BASE/FUZZ" -mc all -s > /dev/null

echo "[2/5] rate limit burst (200 requests)"
for i in $(seq 1 200); do
  curl -s -o /dev/null "$BASE/products" -H "X-Session-Id: sess_burst_attacker"
done

echo "[3/5] data exfiltration (15 requests)"
TOKEN=$(curl -s -X POST "$BASE/auth/login" -H "Content-Type: application/json" \
  -d '{"email":"user1@example.com","password":"correcthorsebatterystaple"}' \
  | python3 -c "import sys,json; print(json.load(sys.stdin)['token'])")
for i in $(seq 1 15); do
  curl -s -o /dev/null "$BASE/users/export" -H "Authorization: Bearer $TOKEN" -H "X-Session-Id: sess_exfil_attacker"
done

echo "[4/5] token abuse (4 spoofed IPs)"
TOKEN=$(curl -s -X POST "$BASE/auth/login" -H "Content-Type: application/json" \
  -d '{"email":"user2@example.com","password":"correcthorsebatterystaple"}' \
  | python3 -c "import sys,json; print(json.load(sys.stdin)['token'])")
for ip in 45.33.12.5 91.203.66.10 103.87.44.2 189.20.11.9; do
  curl -s -o /dev/null "$BASE/auth/me" -H "Authorization: Bearer $TOKEN" \
    -H "X-Forwarded-For: $ip" -H "X-Country-Code: XX" -H "X-Session-Id: sess_token_abuse"
  sleep 1
done

echo "[5/5] bot scraping (150 requests)"
for i in $(seq 1 150); do
  curl -s -o /dev/null "$BASE/products" -A "python-requests/2.31.0" -H "X-Session-Id: sess_scraper_bot"
  sleep 0.05
done
echo "Done. Now run credential_stuffing_real.py from Windows, then stop Locust when its 30 minutes end."
