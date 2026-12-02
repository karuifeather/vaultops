#!/usr/bin/env bash
set -euo pipefail

echo "=== Running multi-host enrollment, placement, isolation, and safe removal E2E ==="

docker rm -f vo-mh-1 vo-mh-2 >/dev/null 2>&1 || true
docker volume rm vo-mh1-docker vo-mh1-containerd vo-mh2-docker vo-mh2-containerd >/dev/null 2>&1 || true

cleanup_mh() {
  docker rm -f vo-mh-1 vo-mh-2 >/dev/null 2>&1 || true
  docker volume rm vo-mh1-docker vo-mh1-containerd vo-mh2-docker vo-mh2-containerd >/dev/null 2>&1 || true
}
trap cleanup_mh EXIT

start_target vo-mh-1 172.30.10.31 vo-mh1
start_target vo-mh-2 172.30.10.32 vo-mh2

docker exec vo-mh-2 bash -c '
  systemctl start ssh
  for _ in $(seq 1 15); do
    if ss -ltn | grep -q ":22 "; then break; fi
    sleep 1
  done
  mkdir -p /root/.ssh
  chmod 0700 /root/.ssh
  docker network create --subnet 10.98.0.0/24 mh-unrelated-net >/dev/null
  docker run -d --name mh-unrelated --network mh-unrelated-net "'"$CADDY_IMG"'" \
    caddy respond --listen :8080 --body "mh-unrelated-ok" >/dev/null
'
MH_UNREL_IP=$(docker exec vo-mh-2 docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' mh-unrelated)
docker exec vo-mh-2 curl -fsS "http://$MH_UNREL_IP:8080" | grep "mh-unrelated-ok" >/dev/null

docker exec vo-mh-1 bash -c '
  mkdir -p /root/.ssh /srv/vaultops/mh
  chmod 0700 /root/.ssh /srv/vaultops/mh
  ssh-keygen -t ed25519 -N "" -f /root/.ssh/id_mh >/dev/null
  chmod 0600 /root/.ssh/id_mh
'
PUB_KEY=$(docker exec vo-mh-1 cat /root/.ssh/id_mh.pub)
docker exec -i vo-mh-2 bash -c 'cat >> /root/.ssh/authorized_keys && chmod 0600 /root/.ssh/authorized_keys' <<<"$PUB_KEY"

docker exec vo-mh-1 bash -c '
  ssh-keyscan -T 5 172.30.10.32 > /root/.ssh/known_hosts 2>/dev/null
  chmod 0600 /root/.ssh/known_hosts
  FP=$(ssh-keygen -lf /root/.ssh/known_hosts | awk "{print \$2; exit}")
  vaultops node discover --targets 172.30.10.32 --json | grep "172.30.10.32" >/dev/null
  cat > /root/mh.json <<EOF
{
  "apiVersion": "vaultops.io/v1alpha1",
  "metadata": {"name": "mhvault"},
  "deployment": {"runtime": "compose", "location": "local"},
  "inventory": {
    "nodes": [
      {"id": "node1", "address": "172.30.10.31", "local": true, "reserveMemoryMiB": 256, "storageClass": "ssd", "failureDomain": {"power": "p1", "network": "n1"}},
      {"id": "node2", "address": "172.30.10.32", "reserveMemoryMiB": 256, "storageClass": "ssd", "failureDomain": {"power": "p2", "network": "n1"},
       "ssh": {"user": "root", "port": 22, "keyFile": "/root/.ssh/id_mh", "knownHostsFile": "/root/.ssh/known_hosts", "hostKeyFingerprint": "$FP"}}
    ]
  },
  "placement": {"vault": "node1", "db": "node1", "proxy": "node1", "backup": "node2", "monitoring": "node2"},
  "networking": {
    "lanAddress": "172.30.10.31",
    "multihost": {"transport": "wireguard", "overlayCIDR": "10.83.0.0/24", "listenPort": 51820}
  }
}
EOF
  chmod 0600 /root/mh.json
  vaultops validate --config /root/mh.json
  vaultops node enroll --root /srv/vaultops/mh --config /root/mh.json --id node1
  vaultops node enroll --root /srv/vaultops/mh --config /root/mh.json --id node2
  vaultops placement recommend --root /srv/vaultops/mh --config /root/mh.json --json | grep "\"hardwareHA\": \"unsupported\"" >/dev/null
  vaultops plan --config /root/mh.json --root /srv/vaultops/mh --out /root/mh-plan.json >/dev/null
'
pass "multi-host discovery, pinned SSH enrollment, and placement plan passed"

if docker exec vo-mh-1 ip link add dev wgprobe0 type wireguard >/dev/null 2>&1; then
  docker exec vo-mh-1 ip link del wgprobe0 >/dev/null 2>&1 || true
  docker exec vo-mh-1 vaultops apply --config /root/mh.json --plan /root/mh-plan.json --root /srv/vaultops/mh
  docker exec vo-mh-1 vaultops status --root /srv/vaultops/mh --json | grep "\"healthy\": true" >/dev/null
  docker network disconnect vo-test-wan vo-mh-1
  docker exec vo-mh-1 vaultops status --root /srv/vaultops/mh --json | grep "\"healthy\": true" >/dev/null
  pass "multi-host WireGuard mesh apply and WAN-off status passed"
else
  echo "[INFO] host kernel wireguard unavailable inside DinD netns; exercising BYO-VLAN multi-host apply"
  docker exec vo-mh-1 bash -c '
    jq ".inventory.nodes[0].vlanAddress = \"172.30.10.31\" | .inventory.nodes[1].vlanAddress = \"172.30.10.32\" | .networking.multihost = {\"transport\": \"byo-vlan\", \"vlanCIDR\": \"172.30.10.0/24\", \"vlanInterface\": \"eth0\"}" /root/mh.json > /root/mh.json.tmp
    mv /root/mh.json.tmp /root/mh.json
    chmod 0600 /root/mh.json
    vaultops plan --config /root/mh.json --root /srv/vaultops/mh --out /root/mh-vlan-plan.json >/dev/null
    vaultops apply --config /root/mh.json --plan /root/mh-vlan-plan.json --root /srv/vaultops/mh
    vaultops status --root /srv/vaultops/mh --json | grep "\"healthy\": true" >/dev/null
  '
  docker network disconnect vo-test-wan vo-mh-1
  docker exec vo-mh-1 vaultops status --root /srv/vaultops/mh --json | grep "\"healthy\": true" >/dev/null
  pass "multi-host BYO-VLAN mesh apply and WAN-off status passed"
fi

docker exec vo-mh-1 bash -c '
  if vaultops node drain --root /srv/vaultops/mh --config /root/mh.json --id node1 >/dev/null 2>&1; then
    echo "unsafe drain of node1 unexpectedly succeeded" >&2
    exit 1
  fi
  if vaultops node drain --root /srv/vaultops/mh --config /root/mh.json --id node2 >/dev/null 2>&1; then
    echo "unsafe drain of sole backup node2 without verified backup unexpectedly succeeded" >&2
    exit 1
  fi
  if vaultops node remove --root /srv/vaultops/mh --config /root/mh.json --id node2 >/dev/null 2>&1; then
    echo "unsafe removal of undrained node2 unexpectedly succeeded" >&2
    exit 1
  fi
  for _ in $(seq 1 30); do
    if test -f /srv/vaultops/mh/data/db.sqlite3 && test -f /srv/vaultops/mh/caddy-data/caddy/pki/authorities/local/root.crt; then
      break
    fi
    sleep 1
  done
  mkdir -p /mnt/transfer/mh-repo /mnt/transfer/mh-kits
  chmod 0700 /mnt/transfer/mh-repo /mnt/transfer/mh-kits
  printf "synthetic-mh-restic-pw\n" > /root/mh-restic-pw
  chmod 0600 /root/mh-restic-pw
  docker run --rm --network none -v /mnt/transfer/mh-repo:/repository -v /root/mh-restic-pw:/pw:ro \
    -e RESTIC_REPOSITORY=/repository -e RESTIC_PASSWORD_FILE=/pw \
    "'"$RESTIC_IMG"'" init >/dev/null
  vaultops backup --root /srv/vaultops/mh --repository /mnt/transfer/mh-repo --password-file /root/mh-restic-pw --kit-parent /mnt/transfer/mh-kits >/dev/null
  KIT_MH=$(ls -d /mnt/transfer/mh-kits/mhvault-* | head -n1)
  vaultops restore-verify --root /srv/vaultops/mh --kit "$KIT_MH" --repository /mnt/transfer/mh-repo >/dev/null
  vaultops node drain --root /srv/vaultops/mh --config /root/mh.json --id node2 >/dev/null
  vaultops node remove --root /srv/vaultops/mh --config /root/mh.json --id node2 >/dev/null
'
docker exec vo-mh-2 curl -fsS "http://$MH_UNREL_IP:8080" | grep "mh-unrelated-ok" >/dev/null
pass "multi-host unsafe drain/remove blocked, safe removal revoked node2 and preserved unrelated workload"
