npm_i "@opencode/cli@$VERSION"
opencode --version
# The install step links the right build to bin/; the packages of all builds (270 MB each) are
# not needed after that.
rm -rf ~/.local/share/npm/lib/node_modules/@opencode/cli/node_modules
opencode --version
# Logins go into a database that OpenCode itself made (pocketd adds them at VM start). Nothing
# that identifies one installation may stay in it, or every VM would share it.
# Its service wants one fixed port, which a download's connection may still hold for a minute.
for attempt in 1 2 3 4 5; do
    timeout 120 opencode auth list > /dev/null && break
    [ "$attempt" != 5 ] || exit 1
    echo "opencode did not start (attempt $attempt), retrying" >&2
    sleep 20
done
timeout 60 opencode service stop
sqlite3 ~/.local/share/opencode/opencode.db \
    'DELETE FROM project; DELETE FROM space; VACUUM; PRAGMA wal_checkpoint(TRUNCATE);' > /dev/null
rm -rf ~/.config/opencode/service.json ~/.local/state/opencode ~/.local/share/opencode/log
