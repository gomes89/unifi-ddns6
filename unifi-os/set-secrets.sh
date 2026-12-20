#!/bin/bash
# Prompts for settings and writes /data/unifi-ddns6/<name>.env (root-only, 600),
# then enables its timer and runs a test update.
# Usage: set-secrets.sh [name]   (default: home; one name per hostname, e.g. home, secondary)
set -euo pipefail

DIR=/data/unifi-ddns6
NAME=${1:-home}
[[ $NAME =~ ^[A-Za-z0-9_-]+$ ]] || { echo "Name may only contain letters, digits, - and _"; exit 1; }
ENV=$DIR/$NAME.env

# systemd EnvironmentFile double-quoted value: escape backslashes and quotes
q() { local v=${1//\\/\\\\}; v=${v//\"/\\\"}; printf '"%s"' "$v"; }

# Offers to copy the given variables from another hostname's file that has them
shopt -s nullglob
reuse() {
  local what=$1 pattern=$2 f lines answer
  for f in "$DIR"/*.env; do
    [ "$f" = "$ENV" ] && continue
    lines=$(grep -E "^($pattern)=" "$f" || true)
    [ -n "$lines" ] || continue
    read -rp "Reuse $what from $(basename "$f" .env)? [Y/n] " answer
    [[ $answer =~ ^[Nn] ]] || printf '%s\n' "$lines"
    return 0
  done
}

UNIFI=$(reuse "UniFi credentials" 'UNIFI_CONTROLLER_URL|UNIFI_SITE_NAME|UNIFI_API_USERNAME|UNIFI_API_PASSWORD')
if [ -z "$UNIFI" ]; then
  read -rp  "UniFi View Only username: " UNIFI_USER
  read -rsp "UniFi View Only password: " UNIFI_PASS; echo
  UNIFI="UNIFI_CONTROLLER_URL=https://127.0.0.1
UNIFI_SITE_NAME=default
UNIFI_API_USERNAME=$(q "$UNIFI_USER")
UNIFI_API_PASSWORD=$(q "$UNIFI_PASS")"
fi

read -rp "DNS provider: 1) Cloudflare  2) Hurricane Electric  3) DynDNS-compatible [1] " P
case ${P:-1} in
  1)
    PROVIDER=Cloudflare
    CREDS=$(reuse "Cloudflare credentials" 'CLOUDFLARE_ZONE_ID|CLOUDFLARE_API_TOKEN')
    if [ -z "$CREDS" ]; then
      read -rp  "Cloudflare Zone ID (zone Overview page, right sidebar): " CF_ZONE
      read -rsp "Cloudflare API token (Zone > DNS > Edit): " CF_TOKEN; echo
      CREDS="CLOUDFLARE_ZONE_ID=$(q "$CF_ZONE")
CLOUDFLARE_API_TOKEN=$(q "$CF_TOKEN")"
    fi
    read -rp "Record name (e.g. home.example.com): " HOST
    CREDS="CLOUDFLARE_RECORD_NAME=$(q "$HOST")
$CREDS"
    ;;
  2)
    PROVIDER=HE
    read -rp  "Hostname (e.g. home.example.com): " HOST
    read -rsp "Dynamic DNS key for this hostname (dns.he.net): " HE_KEY; echo
    CREDS="HE_HOSTNAME=$(q "$HOST")
HE_PASSWORD=$(q "$HE_KEY")"
    ;;
  3)
    PROVIDER=DynDNS
    read -rp  "Update URL (e.g. https://ipv64.net/nic/update): " DD_URL
    read -rp  "Hostname (e.g. home.ipv64.net): " HOST
    read -rp  "Username: " DD_USER
    read -rsp "Password / API token: " DD_PASS; echo
    CREDS="DYNDNS_UPDATE_URL=$(q "$DD_URL")
DYNDNS_HOSTNAME=$(q "$HOST")
DYNDNS_USERNAME=$(q "$DD_USER")
DYNDNS_PASSWORD=$(q "$DD_PASS")"
    ;;
  *) echo "Unknown choice: $P"; exit 1 ;;
esac

read -rp "Which WAN? [wan1] (wan1 = primary, wan2 = secondary) " WAN
WAN=${WAN:-wan1}
read -rp "Keep the AAAA record pointed at this WAN's IPv6? [Y/n] " V6
[[ $V6 =~ ^[Nn] ]] && V6=false || V6=true
read -rp "Keep the A record pointed at this WAN's public IPv4? [y/N] " V4
[[ $V4 =~ ^[Yy] ]] && V4=true || V4=false
if [ $V6 = false ] && [ $V4 = false ]; then
  echo "Nothing to update: enable IPv6, IPv4 or both."; exit 1
fi

umask 077
cat > "$ENV" <<EOF
DNS_PROVIDER=$PROVIDER
$CREDS
UNIFI_WAN=$(q "$WAN")
UPDATE_IPV6=$V6
UPDATE_IPV4=$V4
$UNIFI
EOF
chmod 600 "$ENV"
echo "Saved $ENV. Running a test update..."
systemctl enable --now "unifi-ddns6@$NAME.timer"
systemctl start "unifi-ddns6@$NAME.service" && echo "OK" || echo "Test run failed"
journalctl -u "unifi-ddns6@$NAME.service" -n 15 --no-pager -o cat
