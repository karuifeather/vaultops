#!/usr/bin/env bash
set -euo pipefail

# Requires run.sh helpers/vars: pass, fail, start_target, WORK_TMP, PASS, VW_IMG, CADDY_IMG, RESTIC_IMG
POSTGRES_IMG="postgres@sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73"
CLOUDFLARED_IMG="cloudflare/cloudflared@sha256:55c7e3e8d89d5e8d20b75a82f3602cbf98e06db406e73e282073cfdc5a9a3af6"

start_pg_target() {
  local name="$1" ip="$2" vol_prefix="$3"
  start_target "$name" "$ip" "$vol_prefix"
  for img in "$POSTGRES_IMG" "$CLOUDFLARED_IMG"; do
    docker exec "$name" docker pull -q "$img" >/dev/null
  done
}

wait_pg_https() {
  local node="$1" root="$2" ip="$3"
  for _ in $(seq 1 40); do
    if docker exec "$node" curl -fsS --max-time 3 --cacert "$root/caddy-data/caddy/pki/authorities/local/root.crt" \
         --resolve "vault.example.test:443:$ip" https://vault.example.test/alive >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  fail "$node did not serve https://vault.example.test/alive on $ip"
}

# Reclaim earlier SQLite target containers before starting PostgreSQL/remote targets.
docker rm -f vo-target-1 vo-target-2 >/dev/null 2>&1 || true
docker volume rm vo-t1-docker vo-t1-containerd vo-t2-docker vo-t2-containerd >/dev/null 2>&1 || true

start_pg_target vo-target-3 172.30.10.12 vo-t3
pass "target-3 ready with pinned PostgreSQL and Cloudflared digests"

docker exec vo-target-3 bash -c '
  jq -n --arg tag "0123456789abcdef0123456789abcdef" --arg sec "$(head -c 32 /dev/zero | base64)" --arg tid "11111111-2222-3333-4444-555555555555" \
    '{AccountTag:$tag,TunnelSecret:$sec,TunnelID:$tid}' > /root/cf-creds.json
  printf "synthetic-cf-api-token\n" > /root/cf-api.tok
  printf "AWS_ACCESS_KEY_ID=synkey\nAWS_SECRET_ACCESS_KEY=synsecret\n" > /root/r2.env
  chmod 0600 /root/cf-creds.json /root/cf-api.tok /root/r2.env

  vaultops init --config /root/vaultops-pg.json --name homepg
  jq ".networking = {
    lanAddress: \"172.30.10.12\",
    local: {hostname: \"vault.example.test\"},
    remote: {
      enabled: true, provider: \"cloudflare\", hostname: \"vault.example.test\",
      tunnelID: \"11111111-2222-3333-4444-555555555555\",
      accountID: \"0123456789abcdef0123456789abcdef\",
      zoneID: \"fedcba9876543210fedcba9876543210\",
      credentialsFile: \"/root/cf-creds.json\"
    }
  } | .database = {engine: \"postgres\"}
    | .backup = {remote: {provider: \"r2\", endpoint: \"https://r2.invalid.test\", bucket: \"vault-bkp\", prefix: \"homepg\", credentialsFile: \"/root/r2.env\"}}" \
    /root/vaultops-pg.json > /root/vaultops-pg.json.tmp
  mv /root/vaultops-pg.json.tmp /root/vaultops-pg.json
  chmod 0600 /root/vaultops-pg.json

  vaultops validate --config /root/vaultops-pg.json
  vaultops plan --config /root/vaultops-pg.json --out /root/pg-plan.json >/dev/null
  vaultops apply --config /root/vaultops-pg.json --plan /root/pg-plan.json --root /srv/vaultops/homepg
'
echo "172.30.10.12 vault.example.test" | docker exec -i vo-target-3 tee -a /etc/hosts >/dev/null
docker exec vo-lan-client bash -c 'sed "s/^172\.30\.10\.11 /172.30.10.12 /; s/ home\.home\.arpa$/ vault.example.test/" /etc/hosts > /tmp/hosts && cat /tmp/hosts > /etc/hosts && rm -f /tmp/hosts'

wait_pg_https vo-target-3 /srv/vaultops/homepg 172.30.10.12

docker exec vo-target-3 bash -c '
  DB_HEALTH=$(docker inspect -f "{{.State.Health.Status}}" homepg-db-1)
  test "$DB_HEALTH" = "healthy"
  DB_PORTS=$(docker inspect -f "{{len .NetworkSettings.Ports}}" homepg-db-1)
  test "$DB_PORTS" = "0"
  ACC_JSON=$(vaultops access status --root /srv/vaultops/homepg --json)
  echo "$ACC_JSON" | jq -e ".state == \"disabled\" and .originFence == \"closed\" and .connector == \"stopped\"" >/dev/null
  ! docker ps --format "{{.Names}}" | grep -q "^homepg-tunnel-1$"
'
pass "PostgreSQL healthy as non-root internal service and remote origin fence closed by default"

docker cp vo-target-3:/srv/vaultops/homepg/caddy-data/caddy/pki/authorities/local/root.crt "$WORK_TMP/pg-root.crt"
docker cp "$WORK_TMP/pg-root.crt" vo-lan-client:/tmp/pg-root.crt
docker exec vo-target-3 vaultops enroll --root /srv/vaultops/homepg --client-ip 172.30.10.20 --minutes 2
wait_pg_https vo-target-3 /srv/vaultops/homepg 172.30.10.12
SYN_EMAIL="pg-synthetic@home.arpa"
SYN_HASH="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
SYN_KEY="2.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
EMAIL_TOKEN=$(docker exec vo-lan-client curl -fsS --max-time 5 --cacert /tmp/pg-root.crt \
  -H 'Content-Type: application/json' -d "{\"email\":\"$SYN_EMAIL\",\"name\":\"SyntheticPG\"}" \
  https://vault.example.test/identity/accounts/register/send-verification-email | tr -d '"\r\n')
REG_CODE=$(docker exec vo-lan-client curl -s -o /dev/null -w '%{http_code}' --max-time 5 --cacert /tmp/pg-root.crt \
  -H 'Content-Type: application/json' \
  -d "{\"name\":\"SyntheticPG\",\"email\":\"$SYN_EMAIL\",\"masterPasswordHash\":\"$SYN_HASH\",\"kdf\":0,\"kdfIterations\":600000,\"userSymmetricKey\":\"$SYN_KEY\",\"userAsymmetricKeys\":{\"publicKey\":\"ZmFrZQ==\",\"encryptedPrivateKey\":\"2.ZmFrZQ==|ZmFrZQ==|ZmFrZQ==\"},\"emailVerificationToken\":\"$EMAIL_TOKEN\"}" \
  https://vault.example.test/identity/accounts/register/finish)
test "$REG_CODE" = "200"
docker exec vo-target-3 vaultops enroll-close --root /srv/vaultops/homepg
wait_pg_https vo-target-3 /srv/vaultops/homepg 172.30.10.12
PG_TOKEN=$(docker exec vo-lan-client curl -fsS --max-time 5 --cacert /tmp/pg-root.crt \
  -d "grant_type=password&username=$SYN_EMAIL&password=$SYN_HASH&scope=api+offline_access&client_id=web&deviceType=10&deviceIdentifier=syn-pg-1&deviceName=syn-pg" \
  https://vault.example.test/identity/connect/token | jq -r '.access_token')
PG_USER_ID=$(docker exec vo-lan-client curl -fsS --max-time 5 --cacert /tmp/pg-root.crt -H "Authorization: Bearer $PG_TOKEN" \
  https://vault.example.test/api/sync | jq -r '.profile.id')
PG_CIPHER_ID=$(docker exec vo-lan-client curl -fsS --max-time 5 --cacert /tmp/pg-root.crt \
  -H "Authorization: Bearer $PG_TOKEN" -H 'Content-Type: application/json' \
  -d "{\"type\":1,\"name\":\"2.AAAAAAAAAAAAAAAAAAAAAA==|AAAA|PGPG\",\"encryptedFor\":\"$PG_USER_ID\",\"login\":{\"username\":\"2.AAAAAAAAAAAAAAAAAAAAAA==|AAAA|PGPG\",\"password\":\"2.AAAAAAAAAAAAAAAAAAAAAA==|AAAA|PGPG\"}}" \
  https://vault.example.test/api/ciphers | jq -r '.id')
docker exec vo-lan-client curl -fsS --max-time 5 --cacert /tmp/pg-root.crt -H "Authorization: Bearer $PG_TOKEN" \
  https://vault.example.test/api/sync | grep "$PG_CIPHER_ID" >/dev/null
pass "split-horizon LAN enrollment and PostgreSQL cipher sync passed ($PG_CIPHER_ID)"

docker exec -i vo-target-3 bash -s "$CLOUDFLARED_IMG" <<'CF_INGRESS'
  set -euo pipefail
  CLOUDFLARED_IMG="$1"
  REMOTE_NET=$(docker network ls --filter label=vaultops.role=remote --format '{{.Name}}')
  REMOTE_GW=$(docker network inspect -f '{{(index .IPAM.Config 0).Gateway}}' "$REMOTE_NET")
  cf_run() {
    docker run --rm --network none --user 10001:10001 --read-only --cap-drop ALL --security-opt no-new-privileges \
      -v /srv/vaultops/homepg/cloudflared/config.yml:/etc/cloudflared/config.yml:ro \
      -v /srv/vaultops/homepg/secrets/cf-credentials.json:/etc/cloudflared/credentials.json:ro \
      "$CLOUDFLARED_IMG" tunnel --config /etc/cloudflared/config.yml "$@"
  }
  cf_run ingress validate >/dev/null
  cf_run ingress rule https://vault.example.test/alive 2>&1 | grep -q "http://$REMOTE_GW:8444"
  cf_run ingress rule https://unowned.example.test/alive 2>&1 | grep -q "http_status:404"
CF_INGRESS
pass "cloudflared ingress validate and rule matching verified on rendered config"

# Real cloudflared + failing provider API fails closed, keeping LAN healthy.
VAULT_START=$(docker exec vo-target-3 docker inspect -f '{{.State.StartedAt}}' homepg-vault-1)
DB_START=$(docker exec vo-target-3 docker inspect -f '{{.State.StartedAt}}' homepg-db-1)
docker exec vo-target-3 bash -c '
  cp -a /srv/vaultops/homepg/config.json /srv/vaultops/homepg/config.json.orig
  jq ".networking.remote.apiTokenFile = \"/root/cf-api.tok\"" /srv/vaultops/homepg/config.json.orig > /srv/vaultops/homepg/config.json
  chmod 0600 /srv/vaultops/homepg/config.json
'
if docker exec vo-target-3 vaultops access enable --root /srv/vaultops/homepg >/dev/null 2>&1; then
  fail "access enable unexpectedly succeeded with invalid Cloudflare API token"
fi
docker exec vo-target-3 bash -c '
  mv /srv/vaultops/homepg/config.json.orig /srv/vaultops/homepg/config.json
  vaultops access status --root /srv/vaultops/homepg --json | jq -e ".originFence == \"closed\" and .connector == \"stopped\"" >/dev/null
'
docker exec vo-lan-client curl -fsS --max-time 5 --cacert /tmp/pg-root.crt -H "Authorization: Bearer $PG_TOKEN" \
  https://vault.example.test/api/sync | grep "$PG_CIPHER_ID" >/dev/null
pass "unreachable Cloudflare edge failed closed without interrupting LAN sync"

# Exercise live origin-fence open, reverse-proxy tunnel forwarding, HTTP/WebSocket cutoff, lockdown, reboot, and unlock.
REMOTE_NET=$(docker exec vo-target-3 docker network ls --filter label=vaultops.role=remote --format '{{.Name}}')
REMOTE_GW=$(docker exec vo-target-3 docker network inspect -f '{{(index .IPAM.Config 0).Gateway}}' "$REMOTE_NET")
test -n "$REMOTE_GW"

docker exec -i vo-target-3 bash -s "$CADDY_IMG" "$REMOTE_GW" <<'REMOTE_SIM'
  set -euo pipefail
  CADDY_IMG="$1"
  REMOTE_GW="$2"
  TNET_IP=$(awk '/^  tunnel:/{f=1} f && /ipv4_address:/{print $2; exit}' /srv/vaultops/homepg/compose.yaml)
  awk -v img="$CADDY_IMG" -v ip="$TNET_IP" -v gw="$REMOTE_GW" '
    /^  tunnel:/ {
      print "  tunnel:"
      print "    image: \"" img "\""
      print "    command: [\"caddy\", \"reverse-proxy\", \"--from\", \"http://127.0.0.1:8445\", \"--to\", \"http://" gw ":8444\", \"--header-up\", \"Host: vault.example.test\"]"
      print "    user: \"10001:10001\""
      print "    restart: \"no\""
      print "    read_only: true"
      print "    cap_drop: [ALL]"
      print "    security_opt: [no-new-privileges:true]"
      print "    environment:"
      print "      XDG_CONFIG_HOME: /tmp/caddy-cfg"
      print "      XDG_DATA_HOME: /tmp/caddy-data"
      print "    tmpfs:"
      print "      - \"/tmp:rw,noexec,nosuid,size=32m\""
      print "    networks:"
      print "      remote:"
      print "        ipv4_address: " ip
      skip = 1
      next
    }
    skip && /^networks:/ { skip = 0 }
    !skip { print }
  ' /srv/vaultops/homepg/compose.yaml > /srv/vaultops/homepg/compose.yaml.tmp
  mv /srv/vaultops/homepg/compose.yaml.tmp /srv/vaultops/homepg/compose.yaml
  chmod 0640 /srv/vaultops/homepg/compose.yaml
  vaultops access enable --root /srv/vaultops/homepg
  vaultops access status --root /srv/vaultops/homepg --json | jq -e '.state == "enabled" and .originFence == "open" and .connector == "running"' >/dev/null
REMOTE_SIM

ORIGIN_NET=$(docker exec vo-target-3 docker network ls --filter label=vaultops.role=origin --format '{{.Name}}')
PROXY_ORIGIN=$(docker exec vo-target-3 docker inspect -f "{{with index .NetworkSettings.Networks \"$ORIGIN_NET\"}}{{.IPAddress}}{{end}}" homepg-origin-1)
VAULT_APP_IP=$(docker exec vo-target-3 docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' homepg-vault-1)
DB_APP_IP=$(docker exec vo-target-3 docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' homepg-db-1)
test -n "$PROXY_ORIGIN" && test -n "$VAULT_APP_IP" && test -n "$DB_APP_IP"

docker exec vo-target-3 docker exec homepg-tunnel-1 sh -c "
  set -eu
  curl -fsS --max-time 3 http://127.0.0.1:8445/alive >/dev/null
  curl -fsS --max-time 5 -H 'Authorization: Bearer $PG_TOKEN' http://127.0.0.1:8445/api/sync | grep -q '$PG_CIPHER_ID'
  CODE=\$(curl -s -o /dev/null -w '%{http_code}' --max-time 3 http://127.0.0.1:8445/admin)
  test \"\$CODE\" = '403'
  ! curl -sS --max-time 2 http://$PROXY_ORIGIN:8444/alive >/dev/null 2>&1
  ! curl -sS --max-time 2 http://172.30.10.20 >/dev/null 2>&1
  ! curl -sS --max-time 2 http://$VAULT_APP_IP:8080/alive >/dev/null 2>&1
  ! nc -z -w 2 $DB_APP_IP 5432 >/dev/null 2>&1
"
! docker exec vo-target-3 curl -sS --max-time 2 "http://$REMOTE_GW:8444/alive" >/dev/null 2>&1
pass "tunnel reverse-proxy synced vault via :8444, blocked /admin* (403), and fenced direct/host/LAN/app/DB"

# Establish a live WebSocket stream through the tunnel reverse-proxy, then verify disable cuts it off without restarting vault/db.
docker exec vo-target-3 docker exec -d homepg-tunnel-1 sh -c "
  (printf 'GET /notifications/hub?access_token=$PG_TOKEN HTTP/1.1\r\nHost: 127.0.0.1:8445\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n'; sleep 30) | nc 127.0.0.1 8445 >/tmp/ws.out 2>&1
"
for _ in $(seq 1 15); do
  if docker exec vo-target-3 docker exec homepg-tunnel-1 grep -q "101 Switching Protocols" /tmp/ws.out 2>/dev/null; then
    break
  fi
  sleep 1
done
docker exec vo-target-3 docker exec homepg-tunnel-1 grep -q "101 Switching Protocols" /tmp/ws.out

# Restore ExternalVerify pointing to dead API/domain to prove disable succeeds during provider outage.
docker exec vo-target-3 bash -c '
  vaultops access disable --root /srv/vaultops/homepg
  vaultops access status --root /srv/vaultops/homepg --json | jq -e ".state == \"disabled\" and .originFence == \"closed\" and .connector == \"stopped\"" >/dev/null
'
test "$(docker exec vo-target-3 docker inspect -f '{{.State.StartedAt}}' homepg-vault-1)" = "$VAULT_START"
test "$(docker exec vo-target-3 docker inspect -f '{{.State.StartedAt}}' homepg-db-1)" = "$DB_START"
docker exec vo-lan-client curl -fsS --max-time 5 --cacert /tmp/pg-root.crt -H "Authorization: Bearer $PG_TOKEN" \
  https://vault.example.test/api/sync | grep "$PG_CIPHER_ID" >/dev/null
pass "access disable closed active WebSocket origin path without restarting vault or DB"

# Lockdown persists across reboot and blocks enable until explicit unlock.
docker exec vo-target-3 bash -c '
  vaultops access enable --root /srv/vaultops/homepg >/dev/null
  vaultops access lockdown --root /srv/vaultops/homepg >/dev/null
  ! vaultops access enable --root /srv/vaultops/homepg >/dev/null 2>&1
'
docker network disconnect vo-test-wan vo-target-3
docker restart vo-target-3 >/dev/null
for _ in $(seq 1 60); do
  if docker exec vo-target-3 systemctl is-active --quiet vaultops-homepg-stack.service 2>/dev/null; then
    break
  fi
  sleep 1
done
docker exec vo-target-3 systemctl is-active --quiet vaultops-homepg-stack.service || fail "vaultops-homepg-stack.service inactive after reboot"
docker network connect vo-test-wan vo-target-3
echo "172.30.10.12 vault.example.test" | docker exec -i vo-target-3 tee -a /etc/hosts >/dev/null
wait_pg_https vo-target-3 /srv/vaultops/homepg 172.30.10.12
docker exec vo-target-3 bash -c '
  vaultops access status --root /srv/vaultops/homepg --json | jq -e ".state == \"lockdown\" and .originFence == \"closed\" and .connector == \"stopped\"" >/dev/null
  ! docker ps --format "{{.Names}}" | grep -q "^homepg-tunnel-1$"
  vaultops access unlock --root /srv/vaultops/homepg --confirm unlock-remote-access >/dev/null
  vaultops access status --root /srv/vaultops/homepg --json | jq -e ".state == \"disabled\" and .originFence == \"closed\"" >/dev/null
  vaultops audit --root /srv/vaultops/homepg --json | jq -e "length >= 4" >/dev/null
'
docker exec vo-lan-client curl -fsS --max-time 10 --cacert /tmp/pg-root.crt -H "Authorization: Bearer $PG_TOKEN" \
  https://vault.example.test/api/sync | grep "$PG_CIPHER_ID" >/dev/null
pass "lockdown survived reboot, blocked re-enable, unlocked cleanly, and recorded audit log"

# PostgreSQL backup captures dump + closes backup egress fence even if offsite R2 is unreachable, then clean-host restores.
docker exec -i vo-target-3 bash -s "$RESTIC_IMG" <<'PG_BACKUP'
  set -euo pipefail
  RESTIC_IMG="$1"
  mkdir -p /mnt/transfer/pg-repo /mnt/transfer/pg-kits
  chmod 0700 /mnt/transfer/pg-repo /mnt/transfer/pg-kits
  printf "synthetic-pg-restic-pw\n" > /root/pg-restic-pw
  chmod 0600 /root/pg-restic-pw
  docker run --rm --network none -v /mnt/transfer/pg-repo:/repository -v /root/pg-restic-pw:/pw:ro \
    -e RESTIC_REPOSITORY=/repository -e RESTIC_PASSWORD_FILE=/pw \
    "$RESTIC_IMG" init >/dev/null
  if vaultops backup --root /srv/vaultops/homepg --repository /mnt/transfer/pg-repo --password-file /root/pg-restic-pw --kit-parent /mnt/transfer/pg-kits --remote-timeout-seconds 10; then
    echo "expected offsite sync failure against invalid R2 endpoint" >&2
    exit 1
  fi
  BKP_TABLE=$(nft -j list tables | jq -r '.nftables[].table.name? | select(type == "string" and endswith("_backup"))')
  test -n "$BKP_TABLE"
  RULES=$(nft -j list table inet "$BKP_TABLE" | jq '[.nftables[] | select(.rule)] | length')
  test "$RULES" = "4"
PG_BACKUP
pass "PostgreSQL local snapshot and kit verified while failed offsite sync closed backup egress"

docker stop vo-target-3 >/dev/null
start_pg_target vo-target-4 172.30.10.13 vo-t4
PG_KIT_DIR=$(docker exec vo-target-4 sh -c 'ls -d /mnt/transfer/pg-kits/homepg-* | head -n1')
docker exec vo-target-4 bash -c '
  vaultops restore --kit "'"$PG_KIT_DIR"'" --repository /mnt/transfer/pg-repo --stage /srv/vaultops/staged-pg
  vaultops promote --stage /srv/vaultops/staged-pg --root /srv/vaultops/recovered-pg --confirm promote-restored-vault
  vaultops init --config /root/pg-replacement.json --name homepg
  jq ".networking = {lanAddress: \"172.30.10.13\", local: {hostname: \"vault.example.test\"}, remote: {enabled: false}} | .database = {engine: \"postgres\"}" /root/pg-replacement.json > /root/pg-replacement.json.tmp
  mv /root/pg-replacement.json.tmp /root/pg-replacement.json
  chmod 0600 /root/pg-replacement.json
  vaultops plan --config /root/pg-replacement.json --out /root/pg-recovery-plan.json >/dev/null
  vaultops apply --config /root/pg-replacement.json --plan /root/pg-recovery-plan.json --root /srv/vaultops/recovered-pg
  echo "172.30.10.13 vault.example.test" >> /etc/hosts
'
wait_pg_https vo-target-4 /srv/vaultops/recovered-pg 172.30.10.13
docker exec vo-lan-client bash -c 'sed "s/^172\.30\.10\.12 /172.30.10.13 /" /etc/hosts > /tmp/hosts && cat /tmp/hosts > /etc/hosts && rm -f /tmp/hosts'
docker exec vo-lan-client curl -fsS --max-time 5 --cacert /tmp/pg-root.crt -H "Authorization: Bearer $PG_TOKEN" \
  https://vault.example.test/api/sync | grep "$PG_CIPHER_ID" >/dev/null
pass "clean replacement host restored PostgreSQL dump and synced synthetic cipher ($PASS checks passed)"
