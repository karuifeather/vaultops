#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
VAULTOPS_BIN="${VAULTOPS_BIN:-}"
IMAGE_TAG="vaultops-e2e-target:local"
PASS=0
VW_IMG="vaultwarden/server@sha256:4fe17f415f90087377d37c755e0ea3cf189dcc6794e49cdd2a9adbb4937d9e1f"
CADDY_IMG="caddy@sha256:4851e54a46b206517c574821bb5cc67f170d2156041e9fbc4c9193b45e84a75b"
RESTIC_IMG="ghcr.io/restic/restic@sha256:ccb3af1abb107769156f339823d746722eba67bed2d0590a775a566ae7fc2454"

pass() { echo "[PASS] $*"; PASS=$((PASS + 1)); }
fail() { echo "[FAIL] $*" >&2; exit 1; }

WORK_TMP="$(mktemp -d)"
cleanup() {
  docker rm -f vo-target-1 vo-target-2 vo-target-3 vo-target-4 vo-lan-client vo-wan-client >/dev/null 2>&1 || true
  docker network rm vo-test-lan vo-test-wan >/dev/null 2>&1 || true
  docker volume rm vo-t1-docker vo-t1-containerd vo-t2-docker vo-t2-containerd vo-t3-docker vo-t3-containerd vo-t4-docker vo-t4-containerd vo-transfer >/dev/null 2>&1 || true
  rm -rf "$WORK_TMP"
}
trap cleanup EXIT

if [ -z "$VAULTOPS_BIN" ]; then
  VAULTOPS_BIN="$WORK_TMP/vaultops"
  CGO_ENABLED=0 go build -mod=readonly -trimpath -o "$VAULTOPS_BIN" "$ROOT_DIR/cmd/vaultops"
fi

echo "=== Building disposable target image ==="
docker build -f "$ROOT_DIR/tests/e2e/target.Dockerfile" -t "$IMAGE_TAG" "$ROOT_DIR/tests/e2e" >/dev/null

start_target() {
  local name="$1" ip="$2" vol_prefix="$3"
  docker run -d --name "$name" --privileged --cgroupns=host \
    -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
    --tmpfs /tmp --tmpfs /run --tmpfs /run/lock \
    -v "${vol_prefix}-docker:/var/lib/docker" \
    -v "${vol_prefix}-containerd:/var/lib/containerd" \
    -v "$VAULTOPS_BIN:/usr/local/bin/vaultops:ro" \
    -v "vo-transfer:/mnt/transfer" \
    --network vo-test-lan --ip "$ip" \
    "$IMAGE_TAG" >/dev/null
  docker network connect vo-test-wan "$name"
  for _ in $(seq 1 45); do
    if docker exec "$name" docker info >/dev/null 2>&1; then
      break
    fi
    sleep 1
  done
  docker exec "$name" docker info >/dev/null
  for img in "$VW_IMG" "$CADDY_IMG" "$RESTIC_IMG"; do
    docker exec "$name" docker pull -q "$img" >/dev/null
  done
}

cleanup_init() {
  docker rm -f vo-target-1 vo-target-2 vo-target-3 vo-target-4 vo-lan-client vo-wan-client >/dev/null 2>&1 || true
  docker network rm vo-test-lan vo-test-wan >/dev/null 2>&1 || true
  docker volume rm vo-t1-docker vo-t1-containerd vo-t2-docker vo-t2-containerd vo-t3-docker vo-t3-containerd vo-t4-docker vo-t4-containerd vo-transfer >/dev/null 2>&1 || true
}
cleanup_init

docker network create vo-test-wan >/dev/null
docker network create --internal --subnet 172.30.10.0/24 vo-test-lan >/dev/null

start_target vo-target-1 172.30.10.10 vo-t1
pass "target-1 systemd, dockerd, and pinned candidate images ready"

docker run -d --name vo-lan-client --entrypoint /bin/sleep --network vo-test-lan --ip 172.30.10.20 "$IMAGE_TAG" infinity >/dev/null
docker run -d --name vo-wan-client --entrypoint /bin/sleep --network vo-test-wan "$IMAGE_TAG" infinity >/dev/null

docker exec vo-target-1 docker network create --subnet 10.99.0.0/24 unrelated-net >/dev/null
docker exec vo-target-1 docker run -d --name unrelated-app --network unrelated-net "$CADDY_IMG" \
  caddy respond --listen :8080 --body "unrelated-ok" >/dev/null
UNREL_IP=$(docker exec vo-target-1 docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' unrelated-app)
docker exec vo-target-1 curl -fsS "http://$UNREL_IP:8080" | grep "unrelated-ok" >/dev/null
pass "unrelated workload running before vaultops"

docker exec vo-target-1 bash -c '
  vaultops init --config /root/vaultops.json --name home
  jq ".networking = {lanAddress: \"172.30.10.10\", remote: {enabled: false}}" /root/vaultops.json > /root/vaultops.json.tmp
  mv /root/vaultops.json.tmp /root/vaultops.json
  chmod 0600 /root/vaultops.json
  vaultops validate --config /root/vaultops.json
  vaultops plan --config /root/vaultops.json --out /root/plan.json >/dev/null
'
if docker exec vo-target-1 nft list tables | grep "vaultops_" >/dev/null 2>&1; then
  fail "plan mutated nftables"
fi
pass "read-only plan validated without mutating host state"

docker exec vo-target-1 vaultops apply --config /root/vaultops.json --plan /root/plan.json --root /srv/vaultops/home
echo "172.30.10.10 home.home.arpa" | docker exec -i vo-target-1 tee -a /etc/hosts >/dev/null
echo "172.30.10.10 home.home.arpa" | docker exec -i vo-lan-client tee -a /etc/hosts >/dev/null

for _ in $(seq 1 30); do
  if docker exec vo-target-1 test -f /srv/vaultops/home/caddy-data/caddy/pki/authorities/local/root.crt && \
     docker exec vo-target-1 curl -fsS --max-time 3 --cacert /srv/vaultops/home/caddy-data/caddy/pki/authorities/local/root.crt \
       --resolve home.home.arpa:443:172.30.10.10 https://home.home.arpa/alive >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

docker exec vo-target-1 curl -fsS "http://$UNREL_IP:8080" | grep "unrelated-ok" >/dev/null
OWNERSHIP=$(docker exec vo-target-1 stat -c '%u:%g:%a' /srv/vaultops/home/data /srv/vaultops/home/caddy-data /srv/vaultops/home/Caddyfile)
echo "$OWNERSHIP" | grep "10001:10001:700" >/dev/null
echo "$OWNERSHIP" | grep "0:10001:640" >/dev/null
pass "apply succeeded with non-root 10001:10001 isolation and preserved unrelated workload"

docker exec vo-target-1 vaultops apply --config /root/vaultops.json --plan /root/plan.json --root /srv/vaultops/home
pass "repeated apply idempotence succeeded"

docker cp vo-target-1:/srv/vaultops/home/caddy-data/caddy/pki/authorities/local/root.crt "$WORK_TMP/root.crt"
docker cp "$WORK_TMP/root.crt" vo-lan-client:/tmp/root.crt

if docker exec vo-lan-client curl -sS --max-time 3 https://home.home.arpa/alive >/dev/null 2>&1; then
  fail "untrusted TLS succeeded without local CA"
fi
docker exec vo-lan-client curl -fsS --max-time 5 --cacert /tmp/root.crt https://home.home.arpa/alive >/dev/null
pass "TLS rejects untrusted clients and succeeds with Caddy internal CA"

WAN_IP=$(docker inspect -f '{{range $k,$v := .NetworkSettings.Networks}}{{if eq $k "vo-test-wan"}}{{$v.IPAddress}}{{end}}{{end}}' vo-wan-client)
TARGET_WAN_IP=$(docker inspect -f '{{range $k,$v := .NetworkSettings.Networks}}{{if eq $k "vo-test-wan"}}{{$v.IPAddress}}{{end}}{{end}}' vo-target-1)
VAULT_APP_IP=$(docker exec vo-target-1 docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' home-vault-1)

if docker exec vo-target-1 docker exec home-proxy-1 sh -c "nc -z -w 2 $WAN_IP 80" >/dev/null 2>&1 || \
   docker exec vo-target-1 docker exec home-vault-1 sh -c "curl -sS --max-time 2 http://1.1.1.1" >/dev/null 2>&1 || \
   docker exec vo-target-1 curl -sS --max-time 2 "http://$VAULT_APP_IP:8080/alive" >/dev/null 2>&1 || \
   docker exec vo-wan-client curl -k -sS --max-time 2 "https://$TARGET_WAN_IP/alive" >/dev/null 2>&1 || \
   docker exec vo-wan-client curl -k -sS --max-time 2 https://172.30.10.10/alive >/dev/null 2>&1; then
  fail "network isolation probe unexpectedly succeeded"
fi
IPV6_STATE=$(docker exec vo-target-1 bash -c '
  f=$(docker network ls --filter label=vaultops.role=front -q)
  a=$(docker network ls --filter label=vaultops.role=app -q)
  docker network inspect --format "{{.EnableIPv6}}" "$f" "$a"
')
if echo "$IPV6_STATE" | grep "true" >/dev/null; then
  fail "IPv6 enabled on owned bridge"
fi
pass "negative network isolation probes (proxy egress, app egress, direct origin, non-LAN, IPv6) passed"

REG_CLOSED_CODE=$(docker exec vo-lan-client curl -s -o /dev/null -w '%{http_code}' --max-time 5 --cacert /tmp/root.crt \
  -H 'Content-Type: application/json' -d '{"email":"syn@example.test","name":"Synthetic"}' \
  https://home.home.arpa/identity/accounts/register/send-verification-email || true)
test "$REG_CLOSED_CODE" != "200"

docker exec vo-target-1 vaultops enroll --root /srv/vaultops/home --client-ip 172.30.10.20 --minutes 2
docker exec vo-target-1 systemctl list-timers --all --no-pager | grep vaultops-home-enrollment >/dev/null
DENIED_API=$(docker exec vo-target-1 curl -s -o /dev/null -w '%{http_code}' --max-time 5 --cacert /srv/vaultops/home/caddy-data/caddy/pki/authorities/local/root.crt \
  --resolve home.home.arpa:443:172.30.10.10 https://home.home.arpa/api/accounts/register)
DENIED_ID=$(docker exec vo-target-1 curl -s -o /dev/null -w '%{http_code}' --max-time 5 --cacert /srv/vaultops/home/caddy-data/caddy/pki/authorities/local/root.crt \
  --resolve home.home.arpa:443:172.30.10.10 -H 'Content-Type: application/json' -d '{}' https://home.home.arpa/identity/accounts/register/finish)
test "$DENIED_API" = "403" && test "$DENIED_ID" = "403"

SYN_EMAIL="synthetic-user@home.arpa"
SYN_HASH="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
SYN_KEY="2.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
EMAIL_TOKEN=$(docker exec vo-lan-client curl -fsS --max-time 5 --cacert /tmp/root.crt \
  -H 'Content-Type: application/json' -d "{\"email\":\"$SYN_EMAIL\",\"name\":\"Synthetic\"}" \
  https://home.home.arpa/identity/accounts/register/send-verification-email | tr -d '"\r\n')
REG_CODE=$(docker exec vo-lan-client curl -s -o /dev/null -w '%{http_code}' --max-time 5 --cacert /tmp/root.crt \
  -H 'Content-Type: application/json' \
  -d "{\"name\":\"Synthetic\",\"email\":\"$SYN_EMAIL\",\"masterPasswordHash\":\"$SYN_HASH\",\"kdf\":0,\"kdfIterations\":600000,\"userSymmetricKey\":\"$SYN_KEY\",\"userAsymmetricKeys\":{\"publicKey\":\"ZmFrZQ==\",\"encryptedPrivateKey\":\"2.ZmFrZQ==|ZmFrZQ==|ZmFrZQ==\"},\"emailVerificationToken\":\"$EMAIL_TOKEN\"}" \
  https://home.home.arpa/identity/accounts/register/finish)
test "$REG_CODE" = "200"
docker exec vo-target-1 vaultops enroll-close --root /srv/vaultops/home
pass "controlled enrollment, 403 gating, synthetic registration, and closure passed"

TOKEN=$(docker exec vo-lan-client curl -fsS --max-time 5 --cacert /tmp/root.crt \
  -d "grant_type=password&username=$SYN_EMAIL&password=$SYN_HASH&scope=api+offline_access&client_id=web&deviceType=10&deviceIdentifier=syn-dev-1&deviceName=syn-cli" \
  https://home.home.arpa/identity/connect/token | jq -r '.access_token')
USER_ID=$(docker exec vo-lan-client curl -fsS --max-time 5 --cacert /tmp/root.crt -H "Authorization: Bearer $TOKEN" \
  https://home.home.arpa/api/sync | jq -r '.profile.id')
CIPHER_ID=$(docker exec vo-lan-client curl -fsS --max-time 5 --cacert /tmp/root.crt \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d "{\"type\":1,\"name\":\"2.AAAAAAAAAAAAAAAAAAAAAA==|AAAA|AAAA\",\"encryptedFor\":\"$USER_ID\",\"login\":{\"username\":\"2.AAAAAAAAAAAAAAAAAAAAAA==|AAAA|AAAA\",\"password\":\"2.AAAAAAAAAAAAAAAAAAAAAA==|AAAA|AAAA\"}}" \
  https://home.home.arpa/api/ciphers | jq -r '.id')
docker exec vo-lan-client curl -fsS --max-time 5 --cacert /tmp/root.crt -H "Authorization: Bearer $TOKEN" \
  https://home.home.arpa/api/sync | grep "$CIPHER_ID" >/dev/null
pass "synthetic cipher created and synced ($CIPHER_ID)"

docker exec vo-target-1 bash -c '
  mkdir -p /mnt/transfer/host-repo /mnt/transfer/host-kits
  chmod 0700 /mnt/transfer/host-repo /mnt/transfer/host-kits
  printf "synthetic-restic-passphrase\n" > /root/restic-pw
  chmod 0600 /root/restic-pw
  docker run --rm --network none -v /mnt/transfer/host-repo:/repository -v /root/restic-pw:/pw:ro \
    -e RESTIC_REPOSITORY=/repository -e RESTIC_PASSWORD_FILE=/pw \
    "'"$RESTIC_IMG"'" init >/dev/null
  vaultops backup --root /srv/vaultops/home --repository /mnt/transfer/host-repo --password-file /root/restic-pw --kit-parent /mnt/transfer/host-kits
  vaultops backup-schedule --root /srv/vaultops/home --repository /mnt/transfer/host-repo --password-file /root/restic-pw --kit-parent /mnt/transfer/host-kits --on-calendar hourly
  systemctl is-active --quiet vaultops-home-backup.timer
'
docker exec vo-target-1 vaultops doctor --root /srv/vaultops/home
pass "backup, scheduled timer, and doctor passed"

docker network disconnect vo-test-wan vo-target-1
docker exec vo-target-1 vaultops doctor --root /srv/vaultops/home
docker exec vo-lan-client curl -fsS --max-time 5 --cacert /tmp/root.crt -H "Authorization: Bearer $TOKEN" \
  https://home.home.arpa/api/sync | grep "$CIPHER_ID" >/dev/null
pass "WAN-off doctor and LAN sync succeeded"

docker restart vo-target-1 >/dev/null
for _ in $(seq 1 45); do
  if docker exec vo-target-1 systemctl is-active --quiet vaultops-home-stack.service 2>/dev/null; then
    break
  fi
  sleep 1
done
echo "172.30.10.10 home.home.arpa" | docker exec -i vo-target-1 tee -a /etc/hosts >/dev/null
docker exec vo-target-1 systemctl is-active --quiet vaultops-home-policy.service
docker exec vo-target-1 vaultops doctor --root /srv/vaultops/home
docker exec vo-lan-client curl -fsS --max-time 5 --cacert /tmp/root.crt -H "Authorization: Bearer $TOKEN" \
  https://home.home.arpa/api/sync | grep "$CIPHER_ID" >/dev/null
pass "reboot restored policy before stack and preserved LAN sync"

docker stop vo-target-1 >/dev/null
start_target vo-target-2 172.30.10.11 vo-t2
KIT_DIR=$(docker exec vo-target-2 sh -c 'ls -d /mnt/transfer/host-kits/home-* | head -n1')
docker exec vo-target-2 bash -c '
  vaultops restore --kit "'"$KIT_DIR"'" --repository /mnt/transfer/host-repo --stage /srv/vaultops/staged-home
  vaultops promote --stage /srv/vaultops/staged-home --root /srv/vaultops/recovered-home --confirm promote-restored-vault
  vaultops init --config /root/replacement.json --name home
  jq ".networking = {lanAddress: \"172.30.10.11\", remote: {enabled: false}}" /root/replacement.json > /root/replacement.json.tmp
  mv /root/replacement.json.tmp /root/replacement.json
  chmod 0600 /root/replacement.json
  vaultops plan --config /root/replacement.json --out /root/recovery-plan.json >/dev/null
  vaultops apply --config /root/replacement.json --plan /root/recovery-plan.json --root /srv/vaultops/recovered-home
  echo "172.30.10.11 home.home.arpa" >> /etc/hosts
'
for _ in $(seq 1 30); do
  if docker exec vo-target-2 curl -fsS --max-time 3 --cacert /srv/vaultops/recovered-home/caddy-data/caddy/pki/authorities/local/root.crt \
       --resolve home.home.arpa:443:172.30.10.11 https://home.home.arpa/alive >/dev/null 2>&1; then
    break
  fi
  sleep 1
done
docker exec vo-lan-client bash -c 'sed "s/^172\.30\.10\.10 /172.30.10.11 /" /etc/hosts > /tmp/hosts && cat /tmp/hosts > /etc/hosts && rm -f /tmp/hosts'
docker exec vo-lan-client curl -fsS --max-time 5 --cacert /tmp/root.crt -H "Authorization: Bearer $TOKEN" \
  https://home.home.arpa/api/sync | grep "$CIPHER_ID" >/dev/null
pass "clean replacement host restored with new LAN IP and synced synthetic cipher ($PASS checks passed)"

if [ "${RUN_MANAGED_OPS:-1}" = "1" ]; then
  # shellcheck source=tests/e2e/managed_ops.sh
  source "$ROOT_DIR/tests/e2e/managed_ops.sh"
fi

if [ "${RUN_REMOTE_PG:-1}" = "1" ]; then
  # shellcheck source=tests/e2e/remote_postgres.sh
  source "$ROOT_DIR/tests/e2e/remote_postgres.sh"
fi

if [ "${RUN_MULTIHOST:-1}" = "1" ]; then
  # shellcheck source=tests/e2e/multihost.sh
  source "$ROOT_DIR/tests/e2e/multihost.sh"
fi
