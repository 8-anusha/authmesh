#!/usr/bin/env bash
# Proves a rolling update does not log anyone out or drop requests.
#
# 1. Log in in your browser, then copy the value of the `am_session` cookie
#    (devtools > Application > Cookies).
# 2. AM_SESSION=<value> scripts/rolling-demo.sh 60
# 3. While it runs, in another terminal:
#      kubectl -n authmesh rollout restart deployment/authmesh-api
#
# Expected: every request is 200 (before this phase, sessions lived in memory
# and a restart turned them all into 401s).
set -u
: "${AM_SESSION:?set AM_SESSION to your am_session cookie value}"
URL=${URL:-http://authmesh.localtest.me:8000/api/me}
DURATION=${1:-60}
end=$((SECONDS + DURATION))
tmp=$(mktemp)
echo "Requesting $URL for ${DURATION}s ..."
while [ "$SECONDS" -lt "$end" ]; do
  curl -s -o /dev/null -m 2 -w "%{http_code}\n" -b "am_session=$AM_SESSION" "$URL" >> "$tmp"
  sleep 0.1
done
echo "status code counts:"
sort "$tmp" | uniq -c
rm -f "$tmp"
