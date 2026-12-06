# restrict_llm

Run Claude Code as a separate, locked-down Linux user inside a bubblewrap jail.

Why not rely on Claude Code's own permission prompts:

- A script written by the model can reach folders you never authorized.
- The permission logic is Anthropic's: one bug or change there and everything is reachable.
- Supply chain: the malicious axios npm package would have hit anyone updating Claude Code
  that day.

Sources:
  - https://www.securityweek.com/critical-vulnerability-in-claude-code-emerges-days-after-source-leak/
  - https://coder.com/blog/what-the-claude-code-leak-tells-us-about-supply-chain-security
  - https://www.zscaler.com/blogs/security-research/anthropic-claude-code-leak
  - https://www.trendmicro.com/en_us/research/26/d/weaponizing-trust-claude-code-lures-and-github-release-payloads.html
  - https://www.securityweek.com/claude-code-flaws-exposed-developer-devices-to-silent-hacking/
  - https://cybersecuritynews.com/claude-generated-commit-adds-promptmink-malware/
  - https://cyberunit.com/insights/claude-code-source-code-leak-business-implications/
  - https://papers.ssrn.com/sol3/papers.cfm?abstract_id=6504920

```
 you ── sudo (sw) ──> llm_restricted ── claude-sandboxed ──> bwrap jail ──> claude
        one-way         ACLs: only          root-owned         namespaces
        no password     allowed dirs        launcher           + seccomp
```

## At a glance

| Problem to mitigate | Action taken | What can still be done |
|---|---|---|
| Secrets/config in `$HOME` (`.ssh`, `.aws`, `.claude`, `.git-credentials`, …) | • blanket deny ACL on every `$HOME` dotfile/dir<br>• `$HOME` traverse-only, no `ls` | • files added after scan unprotected → re-run<br>• `umask 077` |
| Project secrets (`.env*`, `*.pem`, `*.key`, `id_rsa*`, `tfstate*`, `credentials*`) | • deny-list ACL on matching files<br>• recursive deny on `.aws` / `.ssh` / `.terraform` dirs | • scan-time files only<br>• new secrets inherit `rwx` → re-run / daily timer |
| Sandbox over-broad filesystem access | • `rwx` + default ACL only on `LLM_ALLOWED_DIRS`<br>• traversal granted up the chain | • `.git` reachable (needed for workflow)<br>• copied/restored files may carry own ACLs |
| New `$HOME` files readable by other local users | • default ACL `o::---` on `$HOME` | • new files only<br>• `umask 077` as belt-and-suspenders<br>• allowed-dir files shared w/ `llm_group` by design |
| Privilege of switching into the sandbox | • sudoers `NOPASSWD`, one-way (you → `llm_restricted`)<br>• `sw` alias | • foothold if your own account is compromised (by design) |
| Claude binary trust / reachability | • installed **as `llm_restricted`** into its own `~/.local/bin` (sha256-pinned installer)<br>• PATH export in sandbox `.bashrc` | • `llm_restricted` owns its binary → can self-update inside the jail<br>• re-pin hash when the installer changes |
| Cloud IAM creds via IMDS (`169.254.169.254`) | • UID-scoped nftables block (`harden-host.sh`) | • only if `harden-host.sh` run<br>• cloud VMs only |
| Persistence across reboots | • `loginctl disable-linger` (`harden-host.sh`) | • `crontab` / user units writable → keep lingering off |
| Data exfiltration / outbound network | • optional UID-scoped nftables FQDN allowlist (`APPLY_EGRESS=1`) | • off by default<br>• DNS exfil still open<br>• resolved IPs go stale → re-run<br>• no IPv6 |
| Code run as you later (git hooks, `Makefile`, npm `postinstall`, build hooks) | • — (OS sandbox cannot help) | • biggest residual risk<br>• review repos before `make` / `npm install` / `git pull` |
| Token/secret use by the sandbox | • — (not set up) | • auth-injecting proxy<br>• agent socket<br>• short-lived token issuer<br>• sudoers wrapper |
| Misc local escalation | • explicit non-recursive ACL on `/tmp` | • setuid binaries (`find / -perm -4000`)<br>• `docker.sock` if present<br>• shell commands unaudited |

## How to run

Both scripts need `sudo`.

```bash
# 1. User, ACLs, deny list, sudoers entry, Claude Code install. Safe to re-run.
sudo bash setup-llm-restricted_for_claude.sh

# 2. Optional host hardening (see "Optional host hardening" below).
sudo bash harden-host.sh
sudo APPLY_EGRESS=1 bash harden-host.sh   # strict egress allowlist, breaks other web fetches

# 3. Install the launcher and seccomp filter (see "Installing / updating" below).

# 4. Switch to the sandboxed user.
sudo -i -u llm_restricted

# 5. Launch. First run asks for auth; credentials stay in /home/llm_restricted/.claude/.
claude
```

Re-run step 1 after adding files, repositories or Claude versions, to refresh the rules.

## Namespace + seccomp sandbox (`claude-sandboxed`)

The setup script handles users and file permissions. The runtime jail is the launcher
`claude-sandboxed`, which wraps Claude Code in
[bubblewrap](https://github.com/containers/bubblewrap):

- **Namespaces**: all unshared (`--unshare-all`), network re-enabled (`--share-net`).
- **Terminal**: `--new-session` blocks TIOCSTI terminal injection.
- **Filesystem**: only bind-mounted paths exist.
  - Read-write: `~/projects`, `/home/emily/projects`, one config dir per launch
    (`CLAUDE_CONFIG_DIR`: `~/.claude` or `~/.claude-*`).
  - Read-only: minimal `/usr`, `/lib`, `/etc/ssl`, …
  - Rest of `$HOME`: empty tmpfs. No `/sys`, no `/run` (except the systemd-resolved stub).
- **seccomp-bpf filter**: ~52 syscalls rejected with `EPERM`. Generated from
  `generate-seccomp-filter.c`.
  - `mount`/`umount2`/`pivot_root`, kernel modules, `kexec`/`reboot`
  - `ptrace`/`process_vm_*`, `bpf`, `io_uring`, `perf_event_open`
  - raw sockets, clock and hostname changes, etc.
- **Root-owned launcher**: `/usr/local/bin/claude-sandboxed` and its filter belong to root.
  `llm_restricted` can run and read them but cannot modify or replace them, inside or outside
  the jail.

The setup script aliases `claude` to `/usr/local/bin/claude-sandboxed` in the restricted user's
`.bashrc`. This is convenience only: the raw binary is still reachable by full path or
`command claude`.

### Installing / updating the wrapper + filter

Manual step, on the **host**. Needs `gcc` and `libseccomp-dev`.

```bash
cd /home/<you>/projects/restrict_llm

# 1. install the launcher
sudo install -o root -g root -m 755 claude-sandboxed /usr/local/bin/claude-sandboxed

# 2. compile the generator and emit the BPF the launcher loads at startup
gcc -O2 -o generate-seccomp-filter generate-seccomp-filter.c -lseccomp
sudo install -d -o root -g root -m 755 /usr/local/share/claude-sandboxed
sudo ./generate-seccomp-filter -o /usr/local/share/claude-sandboxed/seccomp-filter.bpf
sudo chmod 644 /usr/local/share/claude-sandboxed/seccomp-filter.bpf
```

- Re-run step 1 after editing `claude-sandboxed`, step 2 after editing the blocklist.
- **Restart the Claude session** afterwards: the filter is read once, at launch.
- Both files must stay **root-owned, outside the restricted user's home**, so a session can
  never rewrite the launcher and drop the jail on its next start. Do not:
  - symlink the launcher into this repository (the jail can write here);
  - keep it in `~/.local/bin` (`llm_restricted` owns it, Claude Code updates itself there).

### No nested bwrap

`claude-sandboxed` is the **only** bwrap layer. Claude Code must not wrap its Bash commands in a
second one.

This is deliberate, to keep Ubuntu's AppArmor hardening of bwrap intact: a second layer only
works if that profile is loosened for the whole host (see below).

```
 claude-sandboxed -> outer bwrap -> claude -> Bash command      (works)
                                           -> inner bwrap -> X  (denied)
```

**Keep both of these off**, each one starts an inner bwrap:

- `sandbox.enabled: true` in Claude Code's settings.
- `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB=1`. It strips credentials from subprocess environments, but
  on Linux it also runs every Bash command in its own PID (process identifier) namespace through
  bwrap, whatever `sandbox.enabled` says.

**Why an inner bwrap cannot work:**

- Ubuntu 26 ships a strict AppArmor profile (`/etc/apparmor.d/bwrap-userns-restrict`).
  Everything started inside a bwrap gets the `unpriv_bwrap` profile, which denies all
  capabilities. An inner bwrap needs `CAP_SYS_ADMIN`.
- The seccomp filter blocks `mount`, `umount2` and `pivot_root`, which bwrap needs to set up.
  Nothing else in the jail needs them. The outer bwrap is unaffected: it loads the filter after
  its own mounts.

**How it shows up:** every shell command fails with one of

```
bwrap: No permissions to create a new namespace, likely because the kernel does not allow
non-privileged user namespaces.                        <- AppArmor (Ubuntu 26)
bwrap: Failed to make / slave: Operation not permitted <- seccomp
```

For the AppArmor case, `sudo journalctl -k | grep 'apparmor="DENIED"'` shows:

```
apparmor="DENIED" operation="capable" profile="unpriv_bwrap" comm="bwrap" capname="sys_admin"
```

**Why not loosen the AppArmor profile instead:** any program on the host could then get a user
namespace with full capabilities through bwrap. Losing the scrub costs much less:

| The scrub gave | Without it |
|---|---|
| No credentials in subprocess environments | bwrap has no `--clearenv`: anything exported in the launching shell or in the settings `env` block is visible to commands. Keep tokens out of both (use a proxy). |
| Commands cannot read other processes' environments in `/proc` | Already covered: `--unshare-all` limits `/proc` to the jail. |
| Commands cannot read the `claude` process environment | Lost. Claude Code's credentials are in the bound config dir, readable anyway. |

## What this setup brings

Done by `setup-llm-restricted_for_claude.sh`.

**User and group**

- Group `llm_group`; user `llm_restricted` (home `/home/llm_restricted`, shell `/bin/bash`).
- Password locked (`passwd -l`): no console, SSH-password or `su` access.
- You are added to `llm_group`, so files Claude creates stay accessible to you.

**Filesystem ACLs (POSIX)**

| ACL for `llm_group` | Where | Effect |
|---|---|---|
| `x` | your `$HOME` | traverse only: no `ls`, no reading dotfiles |
| `rwx`, recursive + default | each `LLM_ALLOWED_DIRS` entry | full edit / move / delete |
| `rwx`, non-recursive | `/tmp` | |
| `---` (deny) | every dotfile/dotdir directly under `$HOME` | covers `.claude`, `.ssh`, `.aws`, `.gnupg`, `.config`, `.git-credentials`, `.local`, … |
| `---` (deny) | in allowed dirs: `.env*`, `*.pem`, `*.key`, `id_rsa*`, `id_ed25519*`, `terraform.tfstate*`, `credentials*` | |
| `---` (deny), recursive + default | in allowed dirs: directories `.aws`, `.ssh`, `.terraform` | |

**Claude Code binary**

- Installed **as `llm_restricted`** from `https://claude.ai/install.sh` if
  `/home/llm_restricted/.local/bin/claude` is missing. The binary and its self-updates never run
  as root or as you.
- Installer sha256 is checked against a pinned value; mismatch aborts. Override with
  `CLAUDE_INSTALLER_SHA256=<hash>`, disable with `CLAUDE_INSTALLER_SHA256=""`.
- `~/.local/bin` is added to the restricted user's PATH.
- Setup never executes the binary; the smoke test only checks it is present.

**Config for the restricted Claude**

- `CLAUDE_CONFIG_DIR=/home/llm_restricted/.claude` is exported in the restricted `.bashrc`, and
  an existing `~/.claude.json` is moved into that directory. Reasons:
  - the jail makes `$HOME` a tmpfs and binds only the config dir, so `~/.claude.json` would be
    invisible;
  - binding the single file breaks Claude's temp+rename writes (`EBUSY`).
- bwrap has no `--clearenv`, so the exported variable reaches the jail.
- To share `CLAUDE.md`, agents, plugins or settings: keep them under `LLM_ALLOWED_DIRS`
  (e.g. `~/projects/claude_config/`) and symlink them into `/home/llm_restricted/.claude/`.
  Symlinks into your own `~/.claude/` fail by design.

**Sudoers**

- `/etc/sudoers.d/llm_restricted`: you can `sudo -u llm_restricted /bin/bash` without a password.
- One way only: `llm_restricted` has no sudo rights.

**AppArmor profile for bwrap (Ubuntu 24.04+)**

- Only when `kernel.apparmor_restrict_unprivileged_userns=1`; otherwise skipped.
- Writes `/etc/apparmor.d/bwrap`, granting bwrap the `userns` permission. Without it bwrap fails
  with `setting up uid map: Permission denied`.
- The restriction stays on for every other binary.
- **Ubuntu 26 ships its own, stricter bwrap profile** (see "No nested bwrap"). This step predates
  it and loads a profile with the same name.

**`sw` alias**

- Adds `alias sw='sudo -i -u llm_restricted script -q /dev/null'` to `/home/$INVOKING_USER/.alias`.
- Source it from your shell rc: `[ -f ~/.alias ] && . ~/.alias`.
- `script` gives the shell a terminal owned by `llm_restricted`, so a pinentry (e.g. YubiKey
  PIN) can open. Nothing is recorded.
- Re-runs update the line in place, no duplicates.

## Pitfalls: how Claude (or a compromised tool it runs) could still cause harm

**Code that runs as you later (biggest practical risk)**

- `llm_restricted` can plant a `Makefile`, `package.json` postinstall,
  `.git/hooks/post-checkout`, `pyproject.toml` build hook, …
- Your next `make`, `npm install`, `pip install -e .` or `git pull` runs it as you, with all
  your secrets. OS sandboxing does not help: review before running.

**Project `.git` directories are reachable** (your `~/.git*` is not). Claude can:

- set a credential helper or `core.sshCommand` with `git config`;
- rewrite your history (`git commit --amend --no-edit`);
- add hooks that run when you later use git there;
- `git push`, if a credential helper is reachable. Check
  `git config --global --get credential.helper`:
  - `cache`: socket in your `XDG_RUNTIME_DIR`, not reachable, fine;
  - `store`: plaintext `~/.git-credentials`, keep it outside the allowed dirs.

**Files that escape the deny list**

- The deny list is a one-shot scan. A `.env` added later inherits `rwx`: re-run the script, or
  use a daily systemd timer.
- `cp -p`, `tar -p` and restored backups keep their own ACLs, overriding the defaults.
  Spot-check imported trees with `getfacl`. A plain `git clone` is fine.

**World-writable paths** (`/tmp`, `/var/tmp`, `/dev/shm`)

- Anything Claude puts there is under its control. Do not trust what you copy out.

**Ambient credentials and sockets outside `~/`**

- Cloud metadata service (IMDS) at `169.254.169.254`: on a cloud VM with an instance role,
  `llm_restricted` could fetch credentials. Test from the sandbox:
  `curl http://169.254.169.254/latest/meta-data/`.
- Docker / Podman socket: `docker` group membership is root-equivalent.
  `groups llm_restricted` must show only `llm_group`.
- systemd user manager, dbus, gpg-agent, ssh-agent: sockets in `/run/user/$UID/`, mode 700 by
  default. Verify with `stat /run/user/$(id -u)`.
- Pulseaudio / Wayland / X11: not reachable, unless you run `xhost +` or share
  `XDG_RUNTIME_DIR`.

**Network egress = data exfiltration**

- Claude can read everything in the allowed dirs that is not denied, and send it anywhere.
- Only network controls stop that: egress firewall or allowlist (see `harden-host.sh`).

**Other**

- Setuid binaries: one buggy setuid binary on `$PATH` is a privilege escalation for any local
  user. Check periodically: `find / -perm -4000 -type f 2>/dev/null`.
- No audit: shell commands are bounded, not logged. Claude's own logs live in its home and it
  can edit or delete them.
- Persistence: `llm_restricted` can write its crontab and `~/.config/systemd/user/`. Keep
  lingering off (`loginctl disable-linger llm_restricted`) so units only run during a session.
- The sudoers entry is a foothold by design: whoever compromises your account becomes
  `llm_restricted` without a password. This isolates you from the LLM you run, not from an
  attacker who already is you.

## Recommended host-side hygiene

For **your own account**, not the sandbox: it limits what anything running as you (Claude, a
build script, an editor extension) can read.

### Stop using `credential.helper = store`

- `store` writes tokens in plaintext to `~/.git-credentials` (`https://user:token@host/path`).
- Mode 600 protects it from other users, not from code running as you.

```bash
git config --global --unset credential.helper
```

Better: use SSH remotes (`git@github.com:org/repo.git`) and skip HTTPS auth entirely.

## Optional host hardening: `harden-host.sh`

Run it **after** the setup script has created the user.

```bash
sudo bash harden-host.sh
```

| What | How | Effect |
|---|---|---|
| No systemd lingering | `loginctl disable-linger` | user units and timers stop with the session: no persistence across reboots |
| Cloud metadata block | nftables rule on `169.254.169.254`, scoped to the `llm_restricted` UID | closes "sandbox → IAM token → your cloud resources"; your own shells are unaffected; no-op on a laptop |
| Egress allowlist (opt-in, `APPLY_EGRESS=1`) | nftables, scoped to the UID, own table `inet llm_egress` | only DNS (UDP/TCP 53) and HTTPS to the listed hosts; no conflict with `ufw` / `firewalld` |

Hosts in the allowlist, resolved to IPs at install time: `api.anthropic.com`,
`statsig.anthropic.com`, `claude.ai`, `github.com`, `api.github.com`, `codeload.github.com`,
`*.githubusercontent.com`.

> **With `APPLY_EGRESS=1`, expect web fetches to break.** Anything outside the list fails:
> arbitrary `curl`/`wget`, package registries, Docker images, documentation sites, internal
> APIs. Add hosts with `EXTRA_FQDNS=`, or set `ALLOW_PACKAGE_REGISTRIES=1` for npm/pypi.
> Claude itself and git over HTTPS to github.com keep working.

### Knobs

| Env var | Default | Effect |
|---|---|---|
| `LLM_USER` | `llm_restricted` | Which user to filter |
| `APPLY_EGRESS` | `0` | `1` installs the allowlist and drops all other outbound traffic for the UID |
| `ALLOW_PACKAGE_REGISTRIES` | `0` | With `APPLY_EGRESS=1`: also allow `registry.npmjs.org`, `pypi.org`, `files.pythonhosted.org` |
| `EXTRA_FQDNS` | (empty) | With `APPLY_EGRESS=1`: space-separated extra hostnames |

### Caveats

- **Resolved IPs go stale** (GitHub's rotate). Re-run the script, or schedule it daily:
  ```
  systemd-run --on-calendar=daily --unit=harden-host bash /home/$INVOKING_USER/projects/restrict_llm/harden-host.sh
  ```
- **DNS is not restricted.** Port 53 is open to any resolver, so DNS exfiltration remains
  possible. Fix: pin a resolver (`ip daddr 1.1.1.1`). Not done by default, it breaks
  systemd-resolved setups.
- **IPv4 only.** With IPv6, add an `allow_v6` set and an `ip6 daddr @allow_v6` rule, or block
  IPv6 egress for the UID.

### Reversal

```bash
# Undo nftables rules
sudo nft delete table inet llm_egress 2>/dev/null
sudo rm -f /etc/nftables.d/llm_egress.nft
sudo sed -i '/llm_egress.nft/d;/managed by harden-host.sh/d' /etc/nftables.conf

# Lingering is already off when creating a fresh user, enable it only if you want it.
```

## Future improvements

- Install `claude-sandboxed` and generate the seccomp filter from the setup script (manual
  today).
- Seccomp allowlist in place of the denylist: more secure, more fragile (see the comment in
  `generate-seccomp-filter.c`).
- IPv6 egress allowlist and DNS pinning in `harden-host.sh`.

## What this setup does NOT do

Across the three scripts (`setup-llm-restricted_for_claude.sh`, `claude-sandboxed`,
`harden-host.sh`):

- **No resource limits**: no cgroup caps on CPU, memory, disk or process count.
- **No `.git/` deny**: Claude Code needs git, so `.git/` is reachable in allowed dirs.
- **No re-scan trigger**: secrets added after the setup run inherit `rwx` until you re-run it.
- **No automatic wrapper install**: launcher and filter are installed manually; the setup
  script only aliases `claude` to the wrapper.
- **No network restriction by default**: the egress allowlist is opt-in. Even with it, DNS
  exfiltration and IPv6 stay open.
- **No command auditing**: commands are bounded, not logged or inspected.
