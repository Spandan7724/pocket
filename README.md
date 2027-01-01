# pocket

Linux VMs on your own computer for AI agents, and for anything else you don't want to run directly
on it. It feels like your own terminal, with your project, shell and tools, but what runs inside
cannot reach the rest of your files, your logins or your home network.

```console
$ cd ~/code/web-app
$ pocket                      # a shell in this folder's VM; it is made on first use
$ claude                      # or mu, codex, opencode, pi, npm, docker …
$ exit
[a]pply to your folder, [v]iew, [k]eep in the VM (Enter), [d]iscard?
```

- **A real VM for each project.** Every VM has a kernel of its own, on KVM. Starting one from a
  template takes milliseconds, and idle ones go to sleep and wake when you come back.
- **Your folder stays as it is** until you say `apply`. If you both changed the same lines, pocket
  asks. `pocket apply --undo` takes the last one back.
- **Logins stay outside.** Agents use the logins you already have on your computer. The VM only sees
  a stand-in; the real one is added outside, on requests to its own provider.
- **The web is open, your network is not.** Your computer's own services, your home network and
  cloud metadata addresses are blocked. Every connection is logged, and `--net strict` allows only
  the agents' own sites.
- **Works from Python, too.** See [`sdk/python`](sdk/python/README.md).

## What you need

- Linux on x86_64 with KVM (`/dev/kvm`, usable by you), and systemd
- `git` 2.38 or newer, `erofs-utils` 1.7 or newer, `e2fsprogs`
- For `--share-dir` only: `virtiofsd`, for read-only shares 1.11 or newer (Ubuntu 24.04 has 1.10)

`pocket doctor` checks all of it but `virtiofsd`, and says how to fix what is missing.

## Install

There is no published release yet. From source, with Rust and the usual tools for building a Linux
kernel:

```sh
cargo build --release
cargo xtask assets            # kernel, VMM and guest programs, in target/pocket
export POCKET_ASSETS_DIR=$PWD/target/pocket
export PATH=$PWD/target/release:$PATH
pocket doctor
pocket setup
```

`cargo xtask release` makes the install script, the AUR package, the Python wheel and the signed
base image in `target/dist`. It uploads nothing.

## Everyday use

| Command | What it does |
|---|---|
| `pocket setup` | Choose agents, logins, shell, extra tools, Docker and size. Once; `pocket config` changes it later |
| `pocket` | A shell in this folder's VM |
| `pocket run -- npm test` | One command in a VM that is deleted afterwards, with its exit code |
| `pocket update` | The latest agents for new VMs; `pocket update VM` updates them inside one |
| `pocket new` | One more VM with its own copy of the folder, for work side by side |
| `pocket ls` | Your VMs |
| `pocket logs -f` | Follow network requests from this folder's VM |
| `pocket web` | Manage pockets in a local browser dashboard |
| `pocket apply` | Bring a VM's changes into your folder; `--undo` takes them back |
| `pocket rm` | Delete VMs |

`pocket help --all` lists the rest: `diff`, `sync`, `cp`, `pr`, `exec`, `port`, `allow`, `code` (VS Code,
Cursor, Zed), the dashboard `pocket ui` and more.

**Web dashboard.** Run `pocket web` and open the private link it prints. Keep the link private.
Anyone who can use it locally can see session output and manage your VMs. Ctrl-C stops the web
server and leaves your VMs running. Try `pocket web --demo` for sample data without starting a VM.

Create an empty pocket or copy the folder where you started the dashboard. Select a session’s eye
icon for a live, read-only view. The copy button gives you the `pocket attach` command for typing
in your terminal. Review diffs, network activity and forwarded ports in the other tabs. Run
`pocket apply NAME` in the terminal when you want to bring changes back.

**Your project** is at the same path inside, with its git history and your uncommitted edits. Files
that look like secrets (`.env`, private keys, credential files) stay out, and pocket names them;
`pocket config include .env` lets one in. Missing versions of Node, Python, Go and other languages
that the project's files ask for are installed when you enter.

**Leaving** never loses work. "Keep" is the default. Closing the terminal leaves programs running, and
`pocket` brings you back to them. A folder's VM that was unused for 30 days is deleted, unless it holds
changes you have not applied.

**Ports** that programs open in the VM appear on `127.0.0.1` by themselves.

**Docker** is a choice in `setup`. It runs inside the VM, and containers follow the VM's network rules.

## Troubleshoot an interrupted agent request

If your agent reports `pocket proxy: upstream closed`, the proxy didn't receive a complete
response header. Check the request from another terminal on the host. Run `pocket ls` to
find the VM name, then replace `NAME` below.

```sh
pocket logs NAME --json
pocket logs NAME -f
```

Find the provider's hostname in the JSON output and check `verdict`, `reason`, and `status`.
An allowed request can still fail. A missing status with `allowed, still open` means the
request was in progress when pocket logged it. Look for a later entry with the result.

If requests stall as the conversation grows, update pocket and run `pocket daemon restart`
on the host after active transfers finish. Older builds could leave the end of a large
request buffered. Check what the agent already changed with `pocket diff NAME` before
resuming. Watch the live log for a response status from the provider.

## What it protects from, and what it does not

pocket assumes that anything in a VM may be hostile, with root rights there. It cannot read or change
files outside of the VM, reach your computer's services or home network, or read your real logins.

It does not protect from everything:

- With the open web, a program can send its copy of your project anywhere. Use `--net strict` or
  `--net offline` for private code with tools you don't trust.
- A login that a VM may use can be used by everything in it, for as long as the VM may. It can't be
  taken away, but it can be spent.
- `apply` writes what the VM made. pocket marks files that can run by themselves, such as `.envrc` and
  editor tasks, but reading the changes is up to you.
- `--copy-login`, `--copy-secret`, `--share-dir` and `--net full` open a door on purpose, and say so.
- A flaw in KVM or in the VMM could let a program out.

## Stop the daemon

Run these commands on the host to stop the daemon and check its status.

```sh
pocket daemon stop
pocket daemon status
```

When the daemon is stopped, `status` prints `pocketd is not running`. Your VMs keep
running, but open connections through the proxy close. The next command that needs
the daemon, such as `pocket ls`, starts it automatically.

## Update the agents

`pocket update` looks up the latest versions of the agents and languages you chose in `setup`, and
makes new VMs start with them. VMs you already have keep theirs until you update them, too.

```sh
pocket update --check         # only show what is newer
pocket update                 # for new VMs
pocket update web-app         # the agents inside this VM; it is started if it is off
pocket update --vms           # for new VMs, and inside every running VM
```

An agent you pinned, such as `mu@0.5.2` in `pocket config --agents`, stays at that version. Languages
inside existing VMs are not changed. Restart agents that were open during an update.

## Update pocket

After an update run `pocket daemon restart` (the install script does it itself). Running VMs go on;
connections they have open at that moment are cut. `loginctl enable-linger` keeps VMs running after
you log out; without it they are shut down cleanly.

## Uninstall pocket

Run `pocket uninstall` on the host to remove the programs installed by the install script.
Save your work and run `pocket stop NAME` for each active VM first. The command stops
the daemon and keeps your VM disks, credentials, and settings for a future install.

To remove your data too, run `pocket uninstall --purge` **instead**. This deletes every
VM, including running ones, and **permanently discards unapplied changes**. It also
removes Pocket's stored credentials, configuration, images, logs, and caches. Your host
projects and your agents' own login files stay in place.

Both commands ask for confirmation. Use `--yes` to skip the prompt.

For a source build, the command removes matching links in `~/.local/bin` and leaves
the checkout and build files intact. If you added `target/release` to your `PATH`
directly, remove that entry from your shell settings. For a system package, use your
package manager to remove the programs. You can run `pocket uninstall --purge` first
to delete your user data.

## Development

```sh
cargo build && cargo test
POCKET_KVM_TESTS=require cargo xtask ci      # everything, with real VMs
```

## License

Apache-2.0. The kernel, the VMM and other parts have their own licenses, listed in [`NOTICE`](NOTICE).
