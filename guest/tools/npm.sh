# Run before every agent installer that uses npm. As the VM user: ~/.npmrc (from the base
# image) puts global packages in ~/.local/share/npm, where the agents can update themselves.
set -eu
npm_i() {
    for attempt in 1 2 3; do
        npm install -g --no-fund --no-audit \
            --fetch-retries=5 --fetch-retry-maxtimeout=120000 "$@" && return 0
        echo "npm install failed (attempt $attempt), retrying" >&2
        sleep 5
    done
    return 1
}
