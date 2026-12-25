# The base layer (V30): Ubuntu 26.04 LTS and the common tools. No agents, languages beyond
# Python and Node, or user account: those come from the tools layer and the first boot.
# Runs as root in a builder VM; all downloads go through the pocket proxy.
set -eux
export DEBIAN_FRONTEND=noninteractive

cat > /etc/apt/apt.conf.d/90pocket-proxy <<'APT'
Acquire::http::Proxy "http://127.0.0.1:3128";
Acquire::https::Proxy "http://127.0.0.1:3128";
Acquire::Retries "5";
APT
rm -f /etc/apt/apt.conf.d/docker-clean
apt-get update
apt-get install -y --no-install-recommends \
    ca-certificates curl wget git git-lfs gh sudo less vim nano tmux tree htop ncurses-term locales \
    procps psmisc lsof strace iproute2 iputils-ping bind9-dnsutils netcat-openbsd \
    openssh-client openssh-server nftables \
    unzip zip xz-utils zstd rsync jq ripgrep fd-find fzf file patch \
    bash-completion man-db zsh fish \
    build-essential pkg-config cmake \
    libssl-dev zlib1g-dev libffi-dev libsqlite3-dev sqlite3 \
    python3 python3-pip python3-venv python3-dev
ln -s /usr/bin/fdfind /usr/local/bin/fd
ln -sf /usr/bin/python3 /usr/local/bin/python

case "$(uname -m)" in x86_64) NODE_ARCH=x64 ;; aarch64) NODE_ARCH=arm64 ;; esac
NODE_DIST=https://nodejs.org/dist/latest-v26.x
curl -fsSL --retry 5 -o /tmp/node.sums "$NODE_DIST/SHASUMS256.txt"
NODE_TAR=$(awk "/linux-$NODE_ARCH.tar.xz\$/ {print \$2}" /tmp/node.sums)
curl -fsSL --retry 5 -o "/tmp/$NODE_TAR" "$NODE_DIST/$NODE_TAR"
(cd /tmp && grep " $NODE_TAR\$" node.sums | sha256sum -c -)
tar -xJf "/tmp/$NODE_TAR" -C /usr/local --strip-components=1 --no-same-owner
rm -f "/tmp/$NODE_TAR" /tmp/node.sums /usr/local/*.md /usr/local/LICENSE

pip3 install --break-system-packages --no-cache-dir uv

install -d -m 755 /etc/apt/keyrings
curl -fsSL --retry 5 https://mise.jdx.dev/gpg-key.pub -o /etc/apt/keyrings/mise.asc
echo "deb [signed-by=/etc/apt/keyrings/mise.asc] https://mise.jdx.dev/deb stable main" \
    > /etc/apt/sources.list.d/mise.list
apt-get update
apt-get install -y --no-install-recommends mise

# What a user installs with `npm -g` or an agent's own installer goes to their home, where it
# can update itself without root. mise serves the version a project's files name (V16).
echo 'prefix=${HOME}/.local/share/npm' > /etc/skel/.npmrc
mkdir -p /etc/skel/.local/bin /etc/fish/conf.d
cat > /etc/profile.d/pocket.sh <<'SH'
for d in "$HOME/.local/share/npm/bin" "$HOME/.local/share/mise/shims" "$HOME/.local/bin"; do
    case ":$PATH:" in *":$d:"*) ;; *) PATH="$d:$PATH" ;; esac
done
unset d
SH
cat /etc/profile.d/pocket.sh >> /etc/zsh/zshenv
echo 'fish_add_path --path --prepend "$HOME/.local/bin" "$HOME/.local/share/mise/shims" "$HOME/.local/share/npm/bin"' \
    > /etc/fish/conf.d/pocket.fish
# Version files are the VM's own business, so there is nothing to ask before reading them.
mkdir -p /etc/mise
cat > /etc/mise/config.toml <<'MISE'
[settings]
idiomatic_version_file_enable_tools = ["node", "npm", "pnpm", "yarn", "bun", "deno", "python", "ruby", "go", "rust", "java"]
trusted_config_paths = ["/"]
MISE

# A project may ask for an old Node; agents go on with the one they were installed with, and
# what they start still sees the project's. `~/.local/bin/AGENT` is a link to this file: npm
# writes elsewhere, so an update leaves it alone.
mkdir -p /usr/local/lib/pocket
cat > /usr/local/lib/pocket/agent <<'SH'
#!/bin/sh
npm="$HOME/.local/share/npm/bin"
t="$npm/${0##*/}"
[ -e "$t" ] || { echo "${0##*/}: not installed" >&2; exit 127; }
case "$(head -c 64 "$t" | head -n 1 | tr -d '\0')" in
    '#!/usr/bin/env node'*) exec /usr/local/bin/node "$t" "$@" ;;
    '#!/usr/bin/env bun'*) [ ! -x "$npm/bun" ] || exec "$npm/bun" "$t" "$@" ;;
esac
exec "$t" "$@"
SH
chmod 755 /usr/local/lib/pocket/agent
# zsh without a ~/.zshrc would open its setup wizard in every new VM.
echo '# Your zsh settings.' > /etc/skel/.zshrc

# sshd serves `pocket code` / `pocket ssh` over vsock only (no NIC); pocket starts it and
# creates host keys per VM, so clones of one image never share them.
mkdir -p /etc/ssh/sshd_config.d
cat > /etc/ssh/sshd_config.d/pocket.conf <<'SSHD'
ListenAddress 127.0.0.1
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
AuthorizedKeysFile .ssh/authorized_keys /run/pocket/ssh/authorized_keys
AllowTcpForwarding yes
PrintMotd no
SSHD
# No "To run a command as administrator…" or motd on every login shell.
touch /etc/skel/.sudo_as_admin_successful /etc/skel/.hushlogin
userdel -r ubuntu 2>/dev/null || true
echo 'Defaults env_keep += "http_proxy https_proxy HTTP_PROXY HTTPS_PROXY no_proxy NO_PROXY NODE_USE_ENV_PROXY TERM COLORTERM"' > /etc/sudoers.d/91-pocket
chmod 0440 /etc/sudoers.d/91-pocket

apt-get clean
rm -rf /var/lib/apt/lists/* /var/cache/apt/*.bin /root/.cache /root/.npm /tmp/* \
    /var/log/apt /var/log/dpkg.log

# Every tool of V30 must start.
for v in "gcc --version" "make --version" "cmake --version" "python3 --version" "uv --version" \
    "node --version" "npm --version" "git --version" "gh --version" "git-lfs --version" \
    "rg --version" "fd --version" "jq --version" "fzf --version" "tree --version" \
    "vim --version" "nano --version" "less --version" "tmux -V" "curl --version" "wget --version" \
    "ssh -V" "sshd -V" "rsync --version" "dig -v" "zip --version" "sqlite3 --version" \
    "bash --version" "zsh --version" "fish --version" "mise --version" "nft --version"; do
    $v > /tmp/v 2>&1 || { echo "$v does not run" >&2; cat /tmp/v >&2; exit 1; }
    echo "== $v: $(head -1 /tmp/v)"
done
rm -rf /tmp/v /root/.cache /root/.local
