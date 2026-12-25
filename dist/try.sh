#!/bin/bash
# Installs what `cargo xtask release` made on a clean distribution and uses it there:
#   POCKET_DOWNLOAD_URL=http://10.0.2.2:8123 cargo xtask release
#   dist/try.sh NAME CLOUD-IMAGE.qcow2      NAME: arch, ubuntu, fedora, debian
# In a VM of QEMU with nested KVM; the image itself stays as it is. KEEP=1 leaves the VM on
# and says how to get in.
set -euo pipefail
name=$1 image=$(realpath "$2")
dist=$(realpath "$(dirname "$0")/../target/dist")
tmp=$(mktemp -d "$(dirname "$image")/try-XXXXXX")
pids=()
finish() {
  c=$?
  [ ${#pids[@]} = 0 ] || kill "${pids[@]}" 2>/dev/null || true
  wait 2>/dev/null || true
  rm -rf "$tmp"
  echo "== $name: exit $c"
}
trap finish EXIT
say() { printf '\n== %s: %s\n' "$name" "$*"; }

# The address 10.0.2.2 in the VM is this computer.
if ! curl -sf -o /dev/null http://127.0.0.1:8123/install.sh; then
  python3 -I -m http.server 8123 --bind 127.0.0.1 --directory "$dist/site" >"$tmp/web.log" 2>&1 &
  pids+=($!)
fi
ssh-keygen -q -t ed25519 -N '' -f "$tmp/key"
cat > "$tmp/user-data" <<END
#cloud-config
users:
  - name: me
    shell: /bin/bash
    sudo: ALL=(ALL) NOPASSWD:ALL
    ssh_authorized_keys: ["$(cat "$tmp/key.pub")"]
END
printf 'instance-id: try\nlocal-hostname: %s\n' "$name" > "$tmp/meta-data"
xorriso -as mkisofs -quiet -V cidata -J -r -o "$tmp/seed.iso" "$tmp/user-data" "$tmp/meta-data" 2>/dev/null
qemu-img create -q -f qcow2 -F qcow2 -b "$image" "$tmp/disk.qcow2" 40G
port=$((20000 + RANDOM % 10000))
say "starting"
qemu-system-x86_64 -enable-kvm -cpu host -smp 4 -m 6G -display none -serial "file:$tmp/console" \
  -drive "file=$tmp/disk.qcow2,if=virtio" -drive "file=$tmp/seed.iso,media=cdrom,readonly=on" \
  -nic "user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:$port-:22" -device virtio-rng-pci &
pids+=($!)
opts=(-q -i "$tmp/key" -p "$port" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
      -o IdentitiesOnly=yes -o ConnectTimeout=5)
# A new login each time, as groups and PATH change.
vm() {
  ssh "${opts[@]}" me@127.0.0.1 -- "bash -lic $(printf %q "$1")" \
    2> >(grep -vE 'terminal process group|no job control' >&2)
}
copy() { scp "${opts[@]/#-p/-P}" "$1" me@127.0.0.1:; }
end=$((SECONDS + 240))
until vm true 2>/dev/null; do
  [ $SECONDS -lt $end ] || { tail -30 "$tmp/console"; echo "no way in"; exit 1; }
  sleep 2
done
vm 'cloud-init status --wait >/dev/null 2>&1; . /etc/os-release; echo "$PRETTY_NAME, $(uname -r)"'

if [ "$name" = arch ] && [ -z "${NO_AUR:-}" ]; then
  say "the AUR package"
  copy "$dist/aur/PKGBUILD"
  vm 'sudo pacman -Syu --noconfirm --needed base-devel >/dev/null 2>&1; mkdir p && mv PKGBUILD p && cd p &&
      makepkg -si --noconfirm 2>&1 | tail -5; command -v pocket'
else
  say "the install script"
  vm 'curl -fsSL http://10.0.2.2:8123/install.sh | sh' | tee "$tmp/said"
  say "what it asked for"
  # Word for word, only that nobody is here to say yes.
  grep -E '^  (sudo|echo)' "$tmp/said" | sed 's/install /install -y /; s/pacman -S/pacman -Sy --noconfirm/' > "$tmp/todo" || true
  cat "$tmp/todo"
  copy "$tmp/todo"
  vm 'bash -e todo >todo.log 2>&1 || { tail todo.log; exit 1; }'
fi

say "setup"
vm 'pocket doctor'
vm 'time pocket setup --yes --agents none --memory 1G' 2>&1 | tail -40
say "use"
vm 'mkdir -p app && cd app && echo one > a.txt && pocket run "cat a.txt; head -1 /etc/os-release; id -un; curl --max-time 20 --retry 3 --retry-all-errors -sSo /dev/null -w \"%{http_code}\n\" https://example.com"'
vm 'cd app && pocket new box --folder . --detach && pocket exec box -- sh -c "echo two >> a.txt" &&
    pocket diff box | cat && pocket apply box --yes && cat a.txt && pocket hibernate box && pocket exec box -- cat a.txt'
if [ -s "$tmp/said" ]; then
  say "the install script again, as for an update"
  # The VM has to have a network afterwards without another command of pocket.
  vm 'cd app && pocket start box >/dev/null && before=$(pgrep -x pocketd) &&
      curl -fsSL http://10.0.2.2:8123/install.sh | sh >/dev/null && pocket daemon status &&
      test "$(pgrep -x pocketd)" != "$before" &&
      pocket exec box -- sh -c "cat a.txt; curl --max-time 20 --retry 3 --retry-all-errors -sSo /dev/null -w \"%{http_code}\n\" https://example.com"'
fi
say "logging out"
# systemd ends what is the user's 10 s after the last login is over.
vm 'cd app && pocket start box >/dev/null && pocket exec box -- sh -c "echo kept > last.txt" && loginctl show-user me -p Linger'
sleep 16
vm 'pocket ls && cd app && pocket start box && pocket exec box -- cat last.txt && ! pgrep -x -c pocketd | grep -v "^1$"'
say "the Python package"
wheel=$(basename "$dist"/python/*.whl)
copy "$dist/python/$wheel"
cat > "$tmp/use.py" <<'END'
from pocketvm import Sandbox
with Sandbox() as box:
    box.write("n.txt", "6 7")
    r = box.run("awk '{print $1*$2}' n.txt")
    assert (r.stdout.strip(), r.exit_code) == ("42", 0), r
    print("the sandbox says", r.stdout.strip())
END
copy "$tmp/use.py"
vm "python3 -m venv v 2>/dev/null || { sudo apt-get install -y python3-venv >/dev/null 2>&1 && python3 -m venv v; }
    v/bin/pip install -q ./$wheel && v/bin/python use.py"
say "everything works"
if [ -n "${KEEP:-}" ]; then
  echo "ssh ${opts[*]} me@127.0.0.1    (Enter ends the VM)"
  read -r _
fi
