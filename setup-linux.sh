#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
umask 077
[[ -f setup.json ]] || { echo 'Missing setup.json. Extract the entire ZIP file before running setup.'; exit 1; }
echo 'ZONELY  /  Linux service setup'
priv=()
if (( EUID != 0 )); then priv=(sudo); fi
if ! command -v docker >/dev/null; then
  . /etc/os-release
  case "$ID" in ubuntu|debian) ;; *) echo 'Install Docker Engine and Compose v2, then run setup again.'; exit 1 ;; esac
  if dpkg-query -W -f='${db:Status-Abbrev}\n' containerd docker.io podman-docker runc 2>/dev/null | grep -q '^ii'; then
    echo 'Existing container software detected. Check Docker Engine and Compose before continuing.'; exit 1
  fi
  read -r -p 'Add the official Docker repository and install Docker Engine? [y/N] ' ok
  [[ "$ok" =~ ^[Yy]$ ]] || exit 1
  runroot(){ "${priv[@]}" "$@"; }
  runroot apt-get update
  runroot apt-get install -y ca-certificates curl
  runroot install -d -m 0755 /etc/apt/keyrings
  repo="https://download.docker.com/linux/$ID"
  code="${UBUNTU_CODENAME:-${VERSION_CODENAME:?}}"
  [[ "$code" =~ ^[a-z0-9]+$ ]] || exit 1
  if [[ ! -f /etc/apt/sources.list.d/docker.sources && ! -f /etc/apt/sources.list.d/docker.list ]]; then
    tempdir=$(mktemp -d)
    curl -fsSL "$repo/gpg" -o "$tempdir/docker.asc"
    runroot install -m 0644 "$tempdir/docker.asc" /etc/apt/keyrings/zonely-docker.asc
    printf 'deb [arch=%s signed-by=/etc/apt/keyrings/zonely-docker.asc] %s %s stable\n' "$(dpkg --print-architecture)" "$repo" "$code" >"$tempdir/docker.list"
    runroot install -m 0644 "$tempdir/docker.list" /etc/apt/sources.list.d/docker.list
    rm -- "$tempdir/docker.list" "$tempdir/docker.asc"
    rmdir -- "$tempdir"
  fi
  runroot apt-get update
  runroot apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
  runroot systemctl enable --now docker
fi
if [[ -f sftp.enabled ]]; then
  if [[ -z "${SFTP_SHARE:-}" ]]; then read -r -p 'Full path to the shared sftp folder: ' SFTP_SHARE; fi
  if [[ "$SFTP_SHARE" =~ ^/([^/]+/)*(\.[a-zA-Z0-9_-]+|zonely-private)/sftp$ && ! -e "$SFTP_SHARE" && -d "${SFTP_SHARE%/*}" && ! -L "${SFTP_SHARE%/*}" ]]; then
    mkdir -m 0750 -- "$SFTP_SHARE"
    if (( EUID == 0 )); then chown --reference="${SFTP_SHARE%/*}" -- "$SFTP_SHARE"; fi
  fi
  [[ "$SFTP_SHARE" = /*/sftp && -d "$SFTP_SHARE" && ! -L "$SFTP_SHARE" ]] || { echo 'The shared SFTP folder was not found.'; exit 1; }
  SFTP_UID=$(stat -c '%u' -- "$SFTP_SHARE")
  SFTP_GID=$(stat -c '%g' -- "$SFTP_SHARE")
  export SFTP_SHARE SFTP_UID SFTP_GID
  mkdir -p connection
fi
dc=(docker)
if ! docker info >/dev/null 2>&1; then dc=("${priv[@]}" env "SFTP_UID=${SFTP_UID:-1000}" "SFTP_GID=${SFTP_GID:-1000}" "SFTP_SHARE=${SFTP_SHARE:-}" docker); fi
"${dc[@]}" compose version
echo '[1/3] Preparing service settings.'
"${dc[@]}" run --rm -i --network none -e ZONELY_SITE -e ZONELY_WAF_ORIGIN -e SFTP_SHARE -e SFTP_UID -e SFTP_GID --user "$(id -u):$(id -g)" --mount "type=bind,source=$PWD,target=/setup" python:3.12-alpine python -B /setup/setup.py
compose=("${dc[@]}" compose --env-file services.env)
"${compose[@]}" config --quiet
echo '[2/3] Downloading and starting services.'
"${compose[@]}" up -d --build --wait --wait-timeout 180
if [[ -f sftp.enabled ]]; then
  "${compose[@]}" run --rm --no-deps --user "$(id -u):$(id -g)" sftp-setup
  echo 'Enter api_key from connection/sftpgo.json in the SFTPGo settings.'
fi
echo '[3/3] Services started.'
"${compose[@]}" ps
if [[ ! -f sftp.enabled ]]; then
  echo 'Enter the address and API key from panel.json in the admin panel.'
fi
echo 'Check DNS and HTTPS access.'
echo 'Keep this folder and its keys private.'
