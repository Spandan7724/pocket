# Docker Engine from Ubuntu, with compose and buildx. pocket-init starts it, see docker.rs there.
set -eu
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends docker.io docker-compose-v2 docker-buildx
install -d -m 755 /etc/docker /usr/local/lib/pocket
# Docker Hub allows few downloads without a login; what the mirror lacks still comes from there.
cat > /etc/docker/daemon.json <<'JSON'
{ "registry-mirrors": ["https://mirror.gcr.io"] }
JSON
cat > /usr/local/lib/pocket/dockerd <<'SH'
#!/bin/sh
export LISTEN_PID=$$
exec /usr/bin/dockerd -H fd://
SH
chmod 755 /usr/local/lib/pocket/dockerd
docker --version
docker compose version
apt-get clean
rm -rf /var/lib/docker /var/lib/containerd /var/log/apt /var/log/dpkg.log
