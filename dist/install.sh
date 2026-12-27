#!/bin/sh
# Installs pocket for you alone, without root:
#   curl -fsSL @URL@/install.sh | sh
# or from a file downloaded before:
#   sh install.sh pocketvm-@VERSION@-x86_64-linux.tar.gz
# Everything goes to PREFIX (~/.local): bin/pocket, bin/pocketd and lib/pocket.
# Delete those three to remove it. Your VMs are in ~/.local/share/pocket and the settings in
# ~/.config/pocket. Logs and cache are in ~/.local/state/pocket and ~/.cache/pocket.
# These folders stay until you delete them, too.
set -eu

URL=@URL@
VERSION=@VERSION@
SHA256_x86_64=@SHA256_x86_64@

say() { printf '%s\n' "$*"; }
step() {
  if [ -t 1 ] && [ -z "${NO_COLOR:-}" ] && [ "${TERM:-}" != dumb ]; then
    printf '  \033[1;38;2;255;85;120m%s/4\033[0m  %s\n' "$1" "$2"
  else
    printf '  %s/4  %s\n' "$1" "$2"
  fi
}
fail() { say "pocket: $*" >&2; exit 1; }
has() { command -v "$1" >/dev/null 2>&1; }

# What the packages are called is the same everywhere; how they are installed is not.
packages() {
  need=
  has mkfs.erofs || [ -x /usr/sbin/mkfs.erofs ] || need="$need erofs-utils"
  has mkfs.ext4 || [ -x /usr/sbin/mkfs.ext4 ] || need="$need e2fsprogs"
  has git || need="$need git"
  [ -n "$need" ] || return 0
  if has pacman; then how="pacman -S --needed"
  elif has apt-get; then how="apt-get update && sudo apt-get install"
  elif has dnf; then how="dnf install"
  elif has zypper; then how="zypper install"
  else say "  install these packages:$need"; return 0
  fi
  say "  sudo $how$need"
}

kvm() {
  if [ ! -e /dev/kvm ]; then
    say "  turn on virtualization (VT-x or AMD-V) in the computer's firmware: there is no /dev/kvm"
  elif [ ! -r /dev/kvm ] || [ ! -w /dev/kvm ]; then
    say "  sudo usermod -aG kvm $(id -un)      # then log out and in again"
  fi
}

path() {
  case "${SHELL:-}" in
    */fish) say "  fish_add_path $prefix/bin" ;;
    */zsh) say "  echo 'export PATH=\"$prefix/bin:\$PATH\"' >> ~/.zshrc      # then open a new terminal" ;;
    */bash) say "  echo 'export PATH=\"$prefix/bin:\$PATH\"' >> ~/.bashrc      # then open a new terminal" ;;
    *) say "  add $prefix/bin to your PATH" ;;
  esac
}

main() {
  [ "$(uname -s)" = Linux ] || fail "this is for Linux"
  arch=$(uname -m)
  [ "$arch" = x86_64 ] || fail "there is no ready-made pocket for $arch, only for x86_64"
  for t in tar gzip sha256sum mktemp mv ln sync; do has $t || fail "$t is missing"; done
  prefix=${PREFIX:-$HOME/.local}
  name=pocketvm-$VERSION-$arch-linux
  tmp=$(mktemp -d)
  stage=
  trap 'rm -rf "$tmp"; if [ -n "$stage" ]; then rm -rf "$stage"; fi' EXIT
  trap 'exit 1' HUP INT TERM

  say "pocket $VERSION  ·  Linux $arch"
  if [ $# -gt 0 ]; then
    file=$1
    step 1 "Using local archive $file"
    [ -f "$file" ] || fail "there is no file $file"
  else
    file=$tmp/$name.tar.gz
    wait=20
    step 1 "Downloading the Pocket release"
    if has curl; then
      if [ -t 2 ]; then bar=--progress-bar; else bar=-sS; fi
      # Without limits, curl waits for ever for a connection that died.
      curl -fL $bar --connect-timeout "$wait" --speed-limit 1000 --speed-time "$wait" --retry 3 \
        -o "$file" "$URL/$VERSION/$name.tar.gz" || fail "the download failed"
    elif has wget; then
      wget -nv --timeout="$wait" --tries=4 -O "$file" "$URL/$VERSION/$name.tar.gz" || fail "the download failed"
    else
      fail "neither curl nor wget is here"
    fi
  fi
  step 2 "Verifying the release checksum (SHA-256)"
  sum=$(sha256sum < "$file")
  [ "${sum%% *}" = "$SHA256_x86_64" ] ||
    fail "$file is not pocket $VERSION as it was released; nothing was installed"
  # Every executable resolves its companion files beside its own real path.
  # Publish a complete tree with one rename, even when TMPDIR is on another disk.
  step 3 "Installing the CLI, daemon, hypervisor, kernel and system image"
  lib=$prefix/lib/pocket
  mkdir -p "$prefix/bin" "$lib"
  stage=$(mktemp -d "$lib/.install.XXXXXXXX")
  tar -xzf "$file" -C "$stage"
  tree=$stage/$name
  for f in bin/pocket bin/pocketd lib/pocket/bin/cloud-hypervisor; do
    [ -x "$tree/$f" ] || fail "missing program $f"
  done
  [ -s "$tree/lib/pocket/kernel/vmlinux" ] || fail "missing kernel"
  [ -s "$tree/lib/pocket/system.erofs" ] || fail "missing system image"
  version=release-$SHA256_x86_64
  ln -s "$version" "$stage/current"
  for bin in pocket pocketd; do
    ln -s "../lib/pocket/current/bin/$bin" "$stage/$bin"
  done
  sync -f "$stage"
  if [ ! -d "$lib/$version" ]; then mv -T "$tree" "$lib/$version"; fi
  mv -Tf "$stage/current" "$lib/current"
  for bin in pocket pocketd; do
    mv -Tf "$stage/$bin" "$prefix/bin/$bin"
  done
  sync -f "$lib"
  [ -x "$prefix/bin/pocket" ] || fail "could not install to $prefix"
  step 4 "Restarting pocketd and checking KVM, host tools and PATH"
  # A pocketd that runs is still the old one, and the kernel and system it starts VMs with are
  # new now. VMs go on, but have no network until the next one runs.
  "$prefix/bin/pocket" daemon restart >/dev/null ||
    say "the old version still runs; switch with: $prefix/bin/pocket daemon restart"

  todo=$(packages; kvm)
  case ":$PATH:" in
    *":$prefix/bin:"*) ;;
    *) todo="$todo
$(path)" ;;
  esac
  say "  ✓  pocket $VERSION is in $prefix/bin"
  if [ -n "$todo" ]; then
    say ""
    say "Before setup, complete these steps"
    say "$todo" | sed '/^$/d'
  fi
  say ""
  say "Next, run pocket setup to choose agents, tools and VM defaults."
}

main "$@"
