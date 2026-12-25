npm_i "@opencode/cli@$VERSION"
opencode --version
# The install step links the right build to bin/; the packages of all builds (270 MB each) are
# not needed after that.
rm -rf ~/.local/share/npm/lib/node_modules/@opencode/cli/node_modules
opencode --version
# Logins go into a database that OpenCode itself made (pocketd adds them at VM start). Nothing
# that identifies one installation may stay in it, or every VM would share it.
timeout 120 opencode auth list > /dev/null
timeout 60 opencode service stop
sqlite3 ~/.local/share/opencode/opencode.db \
    'DELETE FROM project; DELETE FROM space; VACUUM; PRAGMA wal_checkpoint(TRUNCATE);' > /dev/null
rm -rf ~/.config/opencode/service.json ~/.local/state/opencode ~/.local/share/opencode/log
