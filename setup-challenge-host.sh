#!/usr/bin/env bash
# ==============================================================================
# CT 119: Setup & Zero-Trust Hardening Script (Docker-Only Challenge Host)
# - Removes exposure of 80/443/8080/2375 (Traefik & docker-socket-proxy retired)
# - Restricts port 5050 & 20000:29999 strictly to CT 118 (core-backend)
# - Creates isolated student bridge network ctf_labs_net (enable_icc=false)
# - Blocks student containers from 192.168.200.0/24, 192.168.200.201 & internet
#   (optional surgical exception for CT 118:5000 WEBHOOK callback)
# ==============================================================================

set -euo pipefail

echo "=========================================================="
echo " Setting up CT 119 (Docker-Only challenge-host)"
echo "=========================================================="

if [ "$EUID" -ne 0 ]; then
  echo "[!] Please run with root privileges (sudo bash setup-challenge-host.sh)"
  exit 1
fi

CORE_BACKEND_IP="${1:-192.168.200.13}"
LABS_NETWORK="${DOCKER_LABS_NETWORK:-ctf_labs_net}"
LABS_SUBNET="${DOCKER_LABS_SUBNET:-172.30.0.0/22}"
ORCH_SUBNET="${DOCKER_ORCH_SUBNET:-172.31.250.0/29}"
PROXMOX_API_IP="${PROXMOX_API_IP:-192.168.200.201}"
ALLOW_WEBHOOK_EGRESS="${ALLOW_WEBHOOK_EGRESS:-true}"
ALLOW_LAB_INTERNET="${ALLOW_LAB_INTERNET:-false}"

if ! [[ "$CORE_BACKEND_IP" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
  echo "[!] Invalid IPv4 address for CORE_BACKEND_IP: $CORE_BACKEND_IP"
  exit 1
fi
if ! [[ "$PROXMOX_API_IP" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
  echo "[!] Invalid IPv4 address for PROXMOX_API_IP: $PROXMOX_API_IP"
  exit 1
fi

echo "[+] Updating apt repositories and installing prerequisites..."
apt-get update -y
DEBIAN_FRONTEND=noninteractive apt-get install -y curl git ufw jq net-tools iptables iptables-persistent

# 1. Install Docker Engine
if ! command -v docker &> /dev/null; then
  echo "[+] Installing official Docker Engine..."
  curl -fsSL https://get.docker.com | sh
  systemctl enable --now docker
else
  echo "[+] Docker is already installed."
fi

# 2. Create isolated Docker bridge network for student labs (ICC disabled!)
if ! docker network inspect "$LABS_NETWORK" >/dev/null 2>&1; then
  echo "[+] Creating isolated network $LABS_NETWORK ($LABS_SUBNET, enable_icc=false)..."
  docker network create \
    --driver bridge \
    --subnet "$LABS_SUBNET" \
    --opt com.docker.network.bridge.enable_icc=false \
    --opt com.docker.network.bridge.enable_ip_masquerade=true \
    --opt com.docker.network.bridge.name=br-ctflabs \
    "$LABS_NETWORK"
else
  echo "[+] Network $LABS_NETWORK already exists."
fi

# 3. UFW host firewall (defense-in-depth alongside DOCKER-USER)
echo "[+] Configuring UFW firewall rules..."
ufw default deny incoming
ufw default allow outgoing
ufw allow 22/tcp comment 'SSH Access'
ufw allow from "$CORE_BACKEND_IP" to any port 5050 proto tcp comment 'Docker Orchestrator API from CT 118'
ufw allow from "$CORE_BACKEND_IP" to any port 20000:29999 proto tcp comment 'Docker Lab Ports from CT 118 LabProxy'
echo "y" | ufw enable || true

# 4. DOCKER-USER iptables/ip6tables rules (Docker bypasses UFW INPUT chain!)
echo "[+] Configuring Zero-Trust DOCKER-USER rules..."
iptables -N DOCKER-USER 2>/dev/null || true
iptables -F DOCKER-USER

# ORCHESTRATOR READINESS: Allow ctf_challenge_orchestrator (orch_net) to probe student labs.
# Must come BEFORE the generic ESTABLISHED,RELATED -j RETURN rule so return traffic uses -j ACCEPT
# to short-circuit DOCKER-ISOLATION while keeping student -> orchestrator NEW connections dropped.
iptables -A DOCKER-USER -s "$ORCH_SUBNET" -d "$LABS_SUBNET" -p tcp -j ACCEPT
iptables -A DOCKER-USER -s "$ORCH_SUBNET" -p tcp --dport 20000:29999 -j ACCEPT
iptables -A DOCKER-USER -s "$LABS_SUBNET" -d "$ORCH_SUBNET" -p tcp -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

# Allow established/related return traffic for remaining non-bridge flows
iptables -A DOCKER-USER -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN

# INBOUND: Allow ONLY CT 118 (LabProxy + core-backend) to reach port 5050 and lab ports 20000:29999
iptables -A DOCKER-USER -p tcp -s "$CORE_BACKEND_IP" --dport 5050 -j RETURN
iptables -A DOCKER-USER -p tcp --dport 5050 -j DROP
iptables -A DOCKER-USER -p tcp -s "$CORE_BACKEND_IP" --dport 20000:29999 -j RETURN
iptables -A DOCKER-USER -p tcp --dport 20000:29999 -j DROP

# EGRESS from student labs subnet (ctf_labs_net):
# Surgical exception ONLY for WEBHOOK verification callbacks to CT 118:5000
if [ "$ALLOW_WEBHOOK_EGRESS" = "true" ]; then
  iptables -A DOCKER-USER -s "$LABS_SUBNET" -d "$CORE_BACKEND_IP" -p tcp --dport 5000 -j RETURN
fi

# Block ALL other access from student labs to platform subnet (192.168.200.0/24),
# Proxmox API, RFC1918, loopback, link-local metadata & CGNAT ranges.
iptables -A DOCKER-USER -s "$LABS_SUBNET" -d 192.168.200.0/24 -j DROP
iptables -A DOCKER-USER -s "$LABS_SUBNET" -d "$PROXMOX_API_IP" -j DROP
iptables -A DOCKER-USER -s "$LABS_SUBNET" -d 192.168.0.0/16 -j DROP
iptables -A DOCKER-USER -s "$LABS_SUBNET" -d 10.0.0.0/8 -j DROP
iptables -A DOCKER-USER -s "$LABS_SUBNET" -d 172.16.0.0/12 -j DROP
iptables -A DOCKER-USER -s "$LABS_SUBNET" -d 127.0.0.0/8 -j DROP
iptables -A DOCKER-USER -s "$LABS_SUBNET" -d 169.254.0.0/16 -j DROP
iptables -A DOCKER-USER -s "$LABS_SUBNET" -d 100.64.0.0/10 -j DROP

# Block outbound internet by default (set ALLOW_LAB_INTERNET=true only if labs require it)
if [ "$ALLOW_LAB_INTERNET" != "true" ]; then
  iptables -A DOCKER-USER -s "$LABS_SUBNET" -j DROP
fi

iptables -A DOCKER-USER -j RETURN

# IPv6: blloko portet e publikuara dhe çdo trafik dalës IPv6 nga bridge-i i studentëve (br-ctflabs).
if command -v ip6tables &> /dev/null; then
  ip6tables -N DOCKER-USER 2>/dev/null || true
  ip6tables -F DOCKER-USER
  ip6tables -A DOCKER-USER -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
  ip6tables -A DOCKER-USER -i br-ctflabs -j DROP
  ip6tables -A DOCKER-USER -p tcp --dport 5050 -j DROP
  ip6tables -A DOCKER-USER -p tcp --dport 20000:29999 -j DROP
  ip6tables -A DOCKER-USER -j RETURN
fi

# Ruaj rregullat iptables/ip6tables në mënyrë persistente që të mos humbasin pas reboot-it.
echo "[+] Persisting DOCKER-USER rules across reboots..."
mkdir -p /etc/iptables
if command -v netfilter-persistent &> /dev/null; then
  netfilter-persistent save
else
  iptables-save > /etc/iptables/rules.v4
  if command -v ip6tables-save &> /dev/null; then
    ip6tables-save > /etc/iptables/rules.v6
  fi
fi

# 5. Pre-pull OWASP Juice Shop image & build local JWTCasino image
echo "[+] Pre-pulling OWASP Juice Shop target image..."
docker pull bkimminich/juice-shop:v16.0.0

if [ ! -f ../JWTCasino/Dockerfile ]; then
  echo "[+] ../JWTCasino/Dockerfile not found — attempting to clone JWTCasino.git..."
  git clone https://github.com/andigjetahf/JWTCasino.git ../JWTCasino || true
fi

if [ -f ../JWTCasino/Dockerfile ]; then
  echo "[+] Building local JWTCasino target image (jwt-casino:v1.0)..."
  docker build -t jwt-casino:v1.0 ../JWTCasino
else
  echo "[!] ../JWTCasino/Dockerfile not found — clone JWTCasino.git and run: docker build -t jwt-casino:v1.0 JWTCasino"
fi

# 6. Ensure .env exists before starting Docker Compose
if [ ! -f .env ] && [ -f .env.example ]; then
  cp .env.example .env
  echo "[!] Created challenge-host/.env from .env.example — set CHALLENGE_HOST_SECRET before starting."
fi

echo "=========================================================="
echo " CT 119 Setup Complete!"
echo " DOCKER-USER rules saved persistently (/etc/iptables/)."
echo " REMINDER: Remove any old PROXMOX_* / TRAEFIK_* / DOCKER_API_PORT"
echo "           keys from challenge-host/.env if upgrading."
echo " Next: docker compose up -d --build"
echo "=========================================================="
