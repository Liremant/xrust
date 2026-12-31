#!/usr/bin/env bash
set -euo pipefail

# XRUST Distributed Speed Shaper — Hardened Redis Setup Script
# Deploys an ephemeral, ACL-restricted Redis 7 container via Docker Compose.

BIND_IP="127.0.0.1"
PORT="6379"
REDIS_USER="xrust-speed"
KEY_PREFIX="xrust:speed:"
DATA_DIR="/opt/xrust-speed-redis"
UNINSTALL=0

usage() {
  cat <<'EOF'
Usage: setup-speed-redis.sh [OPTIONS]

Deploy or remove a hardened Redis 7 instance for XRUST's distributed speed shaper.

Options:
  --bind <IP>         Host IP to bind Redis to (default: 127.0.0.1).
                      Recommended: pass your WireGuard/private IP (e.g. 10.8.0.1).
  --port <PORT>       Host TCP port to listen on (default: 6379).
  --user <USERNAME>   Dedicated Redis ACL username (default: xrust-speed).
  --prefix <PREFIX>   Allowed Redis key prefix (default: xrust:speed:).
  --dir <DATA_DIR>    Directory for compose and config files (default: /opt/xrust-speed-redis).
  --uninstall         Stop and remove the Redis container and delete DATA_DIR.
  -h, --help          Show this help message and exit.

Examples:
  sudo ./deploy/setup-speed-redis.sh --bind 10.8.0.1
  sudo ./deploy/setup-speed-redis.sh --bind 10.8.0.1 --port 6379 --user xrust-speed
  sudo ./deploy/setup-speed-redis.sh --uninstall
EOF
}

die() {
  echo "Error: $*" >&2
  exit 1
}

require_arg() {
  if [[ $# -lt 2 || -z "$2" ]]; then
    die "Option '$1' requires a non-empty argument."
  fi
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --bind)
      require_arg "$@"
      BIND_IP="$2"
      shift 2
      ;;
    --port)
      require_arg "$@"
      PORT="$2"
      shift 2
      ;;
    --user)
      require_arg "$@"
      REDIS_USER="$2"
      shift 2
      ;;
    --prefix)
      require_arg "$@"
      KEY_PREFIX="$2"
      shift 2
      ;;
    --dir)
      require_arg "$@"
      DATA_DIR="$2"
      shift 2
      ;;
    --uninstall)
      UNINSTALL=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die "Unknown option: $1 (use --help for usage)"
      ;;
  esac
done

# Validate inputs
if [[ ! "$PORT" =~ ^[0-9]+$ ]] || (( PORT < 1 || PORT > 65535 )); then
  die "Invalid --port '$PORT': must be an integer between 1 and 65535."
fi

if [[ ! "$REDIS_USER" =~ ^[A-Za-z0-9._-]+$ ]]; then
  die "Invalid --user '$REDIS_USER': only [A-Za-z0-9._-] are allowed."
fi

if [[ "$REDIS_USER" == "default" ]]; then
  die "Invalid --user 'default': the default user is disabled; choose a dedicated username."
fi

if [[ "$KEY_PREFIX" =~ [[:space:]] ]]; then
  die "Invalid --prefix '$KEY_PREFIX': whitespace is not allowed."
fi

if [[ -z "$DATA_DIR" || "$DATA_DIR" == "/" ]]; then
  die "Refusing to use unsafe --dir '$DATA_DIR'."
fi

# Detect Docker Compose command
detect_compose() {
  if ! command -v docker >/dev/null 2>&1; then
    die "Docker is not installed or not in PATH."
  fi
  if docker compose version >/dev/null 2>&1; then
    COMPOSE_CMD=(docker compose)
  elif command -v docker-compose >/dev/null 2>&1; then
    COMPOSE_CMD=(docker-compose)
  else
    die "Neither 'docker compose' nor 'docker-compose' is available."
  fi
}

generate_password() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 24
  else
    od -An -tx1 -N24 /dev/urandom | tr -d ' \n'
  fi
}

detect_compose

if [[ "$UNINSTALL" -eq 1 ]]; then
  echo "Uninstalling XRUST speed Redis from ${DATA_DIR}..."
  if [[ -f "${DATA_DIR}/docker-compose.yml" ]]; then
    "${COMPOSE_CMD[@]}" -f "${DATA_DIR}/docker-compose.yml" down --remove-orphans || true
  else
    docker rm -f xrust-speed-redis >/dev/null 2>&1 || true
  fi
  if [[ -d "${DATA_DIR}" ]]; then
    rm -rf "${DATA_DIR}"
    echo "Removed directory: ${DATA_DIR}"
  else
    echo "Directory not found (already removed): ${DATA_DIR}"
  fi
  echo "Uninstall complete."
  exit 0
fi

PASSWORD="$(generate_password)"
if [[ ${#PASSWORD} -lt 32 ]]; then
  die "Failed to generate a strong random password."
fi

mkdir -p "${DATA_DIR}"
chmod 750 "${DATA_DIR}"

# Write hardened redis.conf (ephemeral in-memory counters, no disk persistence)
cat > "${DATA_DIR}/redis.conf" <<'EOF'
bind 0.0.0.0
protected-mode yes
port 6379
tcp-keepalive 60
timeout 300

# ACL authentication
aclfile /usr/local/etc/redis/users.acl

# Bounded memory for ephemeral speed counters
maxmemory 128mb
maxmemory-policy allkeys-lru

# Disable disk persistence
save ""
appendonly no
EOF
chmod 644 "${DATA_DIR}/redis.conf"

# Write strict ACL file: disable default user, restrict dedicated user to key prefix and required commands
umask 077
cat > "${DATA_DIR}/users.acl" <<EOF
user default off
user ${REDIS_USER} on >${PASSWORD} ~${KEY_PREFIX}* -@all +hset +expire +hgetall +ping +select
EOF
chmod 600 "${DATA_DIR}/users.acl"
# redis:7-alpine drops privileges to UID 999 (redis); ensure it can read users.acl under 0600
chown 999:999 "${DATA_DIR}/users.acl" 2>/dev/null || true

# Write docker-compose.yml
cat > "${DATA_DIR}/docker-compose.yml" <<EOF
services:
  redis:
    image: redis:7-alpine
    container_name: xrust-speed-redis
    restart: unless-stopped
    read_only: true
    security_opt:
      - no-new-privileges:true
    ports:
      - "${BIND_IP}:${PORT}:6379"
    volumes:
      - ./redis.conf:/usr/local/etc/redis/redis.conf:ro
      - ./users.acl:/usr/local/etc/redis/users.acl:ro
    command: ["redis-server", "/usr/local/etc/redis/redis.conf"]
EOF
chmod 644 "${DATA_DIR}/docker-compose.yml"

echo "Starting XRUST speed Redis in ${DATA_DIR}..."
"${COMPOSE_CMD[@]}" -f "${DATA_DIR}/docker-compose.yml" up -d

REDIS_URL="redis://${REDIS_USER}:${PASSWORD}@${BIND_IP}:${PORT}/0"

cat <<EOF

========================================================================
XRUST Distributed Speed Shaper — Redis is ready
========================================================================
Config directory : ${DATA_DIR}
Bind address     : ${BIND_IP}:${PORT}
Key prefix       : ${KEY_PREFIX}

Login            : ${REDIS_USER}
Password         : ${PASSWORD}
Connection URL   : ${REDIS_URL}

Ready-to-paste XRUST policy JSON snippet:
------------------------------------------------------------------------
{
  "policy": {
    "speedScope": "global",
    "speedRedis": {
      "url": "${REDIS_URL}",
      "nodeId": "node-01",
      "keyPrefix": "${KEY_PREFIX}",
      "syncIntervalMs": 1000,
      "ttlSec": 4
    },
    "levels": {
      "0": {
        "speedLimit": "100Mbit"
      }
    }
  }
}
------------------------------------------------------------------------
EOF

if [[ "${BIND_IP}" == "127.0.0.1" ]]; then
  cat <<'EOF'
Note: Redis is bound to 127.0.0.1 (local only). For multi-node clusters,
re-run with your WireGuard/private network IP, e.g.:
  ./deploy/setup-speed-redis.sh --bind 10.8.0.1
EOF
fi
