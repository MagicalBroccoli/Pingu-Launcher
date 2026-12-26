# Command Line Usage

Everything the launcher window does is also available from a terminal, which helps
on machines without a graphical session and for scripting. The window is described
in the [README](../README.md); `pingu-launcher --help` lists every option and tool.

The launcher keeps its data (the hook, runtimes and companion Protons) in
`~/.local/share/pingu-runtime`, or in `$XDG_DATA_HOME/pingu-runtime`. `--data-dir`
and `PINGU_RUNTIME_DIR` override it. Wine prefixes may retain absolute paths into
that directory, so do not move it after setting up games.

## Check The Machine

```sh
pingu-launcher --check --mode artifact
```

prints every requirement with the exact steps for what is missing and exits with 0
when everything is ready. `--mode legacy` checks for games that only need the hook.
Without `--mode` the launcher scans the game directory for `artifact.dll`. Kernel and
boot changes need a reboot.

The game decides what is required:

- A game needs AVX-512 hidden when its `artifact.dll` carries the check that VBS 2.0 releases
  show when XCR0 is not 7 ("Run specifically the included VBS.cmd", the message `pingu-hook`
  recognizes them by; Phantom Blade Zero is one). Then real XCR0 = 7 comes through
  `pingu_policy`, the companion Proton and, on AVX-512 optimized hosts, the private runtime.
  The launcher looks for the dll like it does for the mode (also in `../platform` beside a
  launcher stub such as `steam/PBZ.exe`) and reads it. It does not look for
  `XGETBV`: the C runtime in every `artifact.dll` executes it, so it says nothing.
  `--mode artifact` reads the dll too, and `PINGU_VBS20=1` or `0` overrides the result (the
  same variable selects the VBS generation of `pingu-hook`). Every other game starts as it is,
  and an Artifact game of that kind runs on the Artifact path with the VBS 1.9 CPU, which
  needs no restriction.
- Without a command nothing is known about the game, so the checks show the requirements
  of a game that needs AVX-512 hidden and the private runtime card says that only such
  games need it.

## Update The Launcher

The launcher replaces itself from the releases of its own repository, and only when you ask:

- Looking for a newer release is opt-in. The window asks, on a **Pingu Launcher** card,
  whether a start may look (**Allow** or **No thanks**). Until you answer, the launcher never
  contacts GitHub. Starting a game opens the window for the question even when everything is
  ready, until it is answered; **Launch** starts the game without answering. `pingu-launcher
  update-check on` and `update-check off` give the answer from a terminal, and `update-check`
  alone shows it. The answer and what the lookups found are kept in `launcher.json` in the
  data directory.
- With the lookups on, a start looks up the latest release at most every six hours and records
  its tag. When it is newer than the launcher installed at the path of the binary, starting a
  game opens the window even though everything is ready, with the headline **Update available**
  and an **Update** button on the card; **Launch** starts the game with the installed version.
  The window opens at every start until the update is installed. Without a display the game
  starts as it is and a line on stderr says so; `--check` lists the update on the card. An
  unreachable GitHub is ignored.
- Every build carries its version in the executable (`pingu-launcher --version` prints it), and
  the launcher reads the version of the file at its own path instead of keeping a record of
  what was installed. So the offer ends as soon as that file is the new release, whoever replaced
  it, while another copy of the launcher with an older version still gets the offer.
- `pingu-launcher self-update` (or the button) works whatever the answer is. It downloads
  `pingu-launcher-<version>-x86_64` and its `.sha256` file, refuses a file that does not match
  the checksum or is no executable, and moves the verified file over the running binary. A
  release that is not newer is never installed. The checksum file comes from the same release,
  so it catches damaged downloads but does not replace trusting the release itself.
- The requests are made by the launcher itself (no `curl`), respect the proxy variables and need
  no GitHub account or token.
- The directory of the binary decides who updates it. Where you can write to it, the update
  runs as you. Where you cannot (`/usr/local/bin`, `/opt`), the button asks for your password
  through `pkexec` and the root process looks up and downloads the release itself, without your
  proxy settings; on the command line `self-update` stops and names
  `sudo pingu-launcher self-update`. A read-only directory (`/usr` on ostree) cannot be
  updated at all.
- The running process keeps the old version, so start the launcher again afterwards.
- On ostree images the boot service runs its own copy in `/var/lib/pingu-runtime`, made by
  `module install`. After an update the button refreshes it through `pkexec`, as root does
  at the end of `sudo pingu-launcher self-update`; `sudo pingu-launcher module refresh-launcher`
  only refreshes the copy. A `self-update` without root says when the copy is stale.

## Build And Select A Runtime

Only for games that need AVX-512 hidden, and only on hosts with AVX-512 packages. The window's
**Generate runtime** button does this, or:

```sh
pingu-launcher runtime provision            # or --gpu amd / --gpu intel
```

The builder verifies package signatures and hashes, resolves/audits libraries
and creates a new immutable generation in `runtime-generations/` without changing
host packages, then selects it through `<gpu>-current`. If the locked glibc
differs from your host's, it resolves current packages instead and records the
new lock in `locks/`.

The runtime's glibc does not have to be the host's exact build: a distribution
rebuild or a newer glibc works. It only has to define every symbol version that
the host's `libc` and `libm` define. If your distribution is ahead of Arch in
that respect, try again once Arch has caught up.

When the selected generation is older than the lock in effect, for example after a
launcher update added packages, games still start, and the window and `--check` offer
**Upgrade runtime**. The window's **Regenerate runtime** rebuilds a working generation
from its lock. See [runtime.md](runtime.md) for rebuilding exact inputs and updating.

## Install The Module (pingu-policy)

Skip installation if this module version is already installed and ready. Do not
try to unload an older loaded version. Reboot without autoloading it before
upgrading, or prepare the new module for a different installed kernel and boot
that kernel. The module takes no required parameters: remove
`/etc/modprobe.d/pingu-policy.conf` of version 0.3.0 first, because `modprobe`
refuses to load the module with its options. When an older version is loaded,
`pingu-launcher --check` lists the update steps. `module install` removes the
other versions from DKMS and from `/usr/src`; `dkms remove` alone keeps the
sources, and the distribution's DKMS hook builds them again at the next kernel update.

The module does three jobs, each only where the machine needs it: the exact XCR0
restriction (CPUs whose XCR0 is wider than 7; only games that need AVX-512 hidden need it), the real `SGDT`/`SIDT` limits while UMIP
is active (no `clearcpuid=umip`), and CPUID faulting on AMD CPUs without it. It is the
module that `--check` asks for whenever one of these is needed, in Legacy mode too.

The window's **Install DKMS module** button on the pingu-policy card (it needs `dkms`
and polkit's `pkexec`, and asks for your password once) runs the same work as:

```sh
sudo pingu-launcher module install
```

It removes the options file, an older DKMS version and the deprecated
`cpuid_fault_emulation` package with its loading at boot, exports the sources, builds and
tests the module through DKMS, loads it, runs the self test and enables loading on
future boots. An older loaded version keeps running until you reboot.

On SteamOS there is no DKMS. The button reads **Download module**
(`sudo pingu-launcher module install` does the same, and a Deck needs a password set
with `passwd` first). It downloads the module that
[Pingu-Launcher-SteamOS](https://github.com/MagicalBroccoli/Pingu-Launcher-SteamOS) built and
VM-tested for the running kernel build, checks its signature and installs it with a loader
service that survives system updates and downloads the module of a new kernel. New SteamOS
kernels are built within hours.

On ostree images such as Bazzite or Silverblue `/usr` is read-only, so DKMS cannot install
the module either. The button reads **Build and install module** instead and the same
command builds `pingu_policy` against the running kernel's headers on the machine, runs
the VM test, and stores the module under `/var/lib/pingu-runtime/modules/<kernel build ID>/`
for the loader service (the one SteamOS uses). It needs the headers of the running kernel,
`gcc`, `make` and `elfutils-libelf-devel` layered into the image, which the card lists with
the command:

```sh
sudo rpm-ostree install kernel-devel-$(uname -r) gcc make elfutils-libelf-devel
systemctl reboot
```

QEMU with KVM is optional but gives the VM test. The installation also copies the launcher
to `/var/lib/pingu-runtime/pingu-launcher`; after a kernel update the loader runs
`pingu-launcher module rebuild` from a transient unit (`pingu-modules-rebuild`, see
`journalctl -u pingu-modules-rebuild`) so the boot is not delayed, and restarts itself
when the build is done. With Secure Boot the kernel only loads signed modules: create a key
with the steps the card shows (`/var/lib/pingu-runtime/mok/MOK.priv` and `MOK.der`), enroll
it with `mokutil --import`, and the build signs the module with it. The manual steps for
other distributions are:

```sh
sudo pingu-launcher module export /usr/src/pingu-policy-0.5.2
sudo dkms add -m pingu-policy -v 0.5.2
sudo dkms install -m pingu-policy -v 0.5.2 -k "$(uname -r)"
```

DKMS automatically runs static checks and, when QEMU and KVM are available, the full VM
suite before installation (otherwise it warns that the module is untested). Do not
continue after a failure. Kernel package upgrades themselves are not rolled
back by a failed DKMS hook; retain a bootable fallback. `module export` refuses to
overwrite sources of an installed version with different content.

For the first native test, stop games and load explicitly:

```sh
sudo modprobe pingu_policy
cat /sys/module/pingu_policy/parameters/ready
pingu-launcher selftest
```

Readiness must be `Y`. If it is `N`, inspect the kernel log and reboot; do not
force removal. If `modprobe` reports "No such device" and the `ready` file is
missing, the module declined to load without patching anything (the kernel release
does not match the build). Secure Boot requires a module-signing key
trusted by your kernel; use your distribution's DKMS/MOK signing workflow. This
project does not disable Secure Boot, enroll keys or bypass lockdown.

After successful native testing, optionally enable loading on future boots:

```sh
sudo install -Dm644 /usr/src/pingu-policy-0.5.2/modules-load.d/pingu-policy.conf /etc/modules-load.d/pingu-policy.conf
```

See [kernel-module.md](kernel-module.md) for recovery and validation limits. What each
feature did is readable under `/sys/module/pingu_policy/parameters/`: `xcr0_policy`,
`umip_fixup` and `cpuid_fault` (`native`, `emulated`, `on_demand`, `busy` or `unavailable`).

## CPUID Faulting And UMIP

Both are handled by `pingu_policy` now; nothing needs a separate module or a boot
parameter. On an AMD CPU with SVM (AMD-V) enabled in the firmware that cannot fault
CPUID, the module provides it with a minimal hypervisor under the kernel, started on
demand: loading the module only makes it ready (`cpuid_fault` reads `on_demand`), the
hypervisor starts when a process asks for CPUID faulting (a game under `pingu-hook`) and
stops a few seconds after the last such process ended (`emulated` while it runs). KVM
cannot use SVM while it runs. `module install` therefore writes
`/etc/modprobe.d/pingu-kvm-lazy.conf` (`options kvm enable_virt_at_load=0`) on such a
CPU, which makes kvm claim SVM only while a virtual machine exists, and reloads
`kvm_amd` right away when no virtual machine runs (`module uninstall` removes the file).
With it, virtual machines work whenever no game is running. While one runs, a virtual
machine fails to start, and while a virtual machine runs `cpuid_fault` reads `busy`:
`--check` fails the CPUID faulting check and the launcher refuses to start the game
until the virtual machine has stopped. Save work and keep a recovery kernel before the
first game on such a CPU. Other CPUs are not virtualized.

## Migrating From cpuid_fault_emulation And clearcpuid=umip

The separate `cpuid_fault_emulation` module and `clearcpuid=umip` (also `fred=off` and
`ibt=off`, which `pingu_policy` no longer needs) still work, so a machine that has them
stays usable, but `pingu-launcher --check` adds a "Deprecated setup" card with the steps.
By hand:

```sh
sudo pingu-launcher module install    # also removes the cpuid_fault_emulation package and its autoload
sudo modprobe -r cpuid_fault_emulation   # optional, only while no game runs
```

Then delete `clearcpuid=umip` (and `fred=off ibt=off`) from the kernel command line of
your bootloader and reboot. When both modules are loaded the new one leaves CPUID faulting
to the old one (`cpuid_fault` reads `native`), and when `pingu_policy` loads first the old
module refuses to start ("SVM already enabled"). `module export-cpuid` and
`module install-cpuid` no longer exist.

## Starting Games

The launcher is a command prefix: it receives the game's command, wraps it and runs it.
Only a game that needs AVX-512 hidden is wrapped in a companion Proton (and so needs the original
Proton and the layouts below); every other game runs as it is, with the preload library added.

- **Lutris** starts the game through `umu-run`. Set the prefix to the full path of
  `pingu-launcher` and do not append `%command%`. The launcher finds the original Proton
  in `AVX2_PROTON_PATH` or `PROTONPATH`.
- **Faugus Launcher** builds `ENV... <launch arguments> [gamemoderun] [mangohud] umu-run <exe>`,
  so it behaves like Lutris. Enter the full path of `pingu-launcher` as a row of the game's
  **Launch Arguments** (Settings tab, Tools dropdown). Anything in front of `umu-run`
  (Faugus's `gamemoderun` and `mangohud`) stays there inside the launcher's namespace, so
  those checkboxes can stay on. Faugus passes the selected
  Proton as `PROTONPATH`. Use the native package, not the Flatpak.
- **Steam** passes its expanded command. Put `/path/to/pingu-launcher %command%` in the
  launch options (one line, and shell-quote paths with spaces). The launcher keeps
  Steam's outer reaper/runtime command, verifies the selected Proton is inside a
  container-runtime boundary and inserts the static launcher immediately before Proton.
  It does not launch the whole Steam client under the CPU restriction, replace the
  game's executable or create a custom compatibility tool.

The launcher sets `LD_PRELOAD` to `pingu-hook.so` itself (existing entries stay behind
it). Unknown command layouts, native Linux games without Proton, disabled container
runtimes and recursive companions are refused rather than guessed. Flatpak launchers
and every third-party wrapper chain are not supported. Use a new test prefix when
changing setups, and back up the old prefix and saves: this project does not delete,
reset or migrate your existing prefix.

## Settings

| Variable | Effect |
|---|---|
| `AVX2_POLICY` | `xcr0-only` (default), `1`, `runtime-only`, or `0` to bypass the restriction, the wrapper and its private libraries |
| `AVX2_RUNTIME` | A generation directory to use, or `none` to skip the private runtime |
| `AVX2_GPU` | `nvidia`, `amd` or `intel`; detected from the DRM devices otherwise |
| `AVX2_PROTON_PATH` | The original Proton directory (Lutris: `PROTONPATH` works too) |
| `PINGU_RUNTIME_DIR` | Data directory instead of `~/.local/share/pingu-runtime` |
| `PINGU_HOOK_VARIANT` | Use `variants/pingu-hook.<name>.so` of the data directory instead of the built-in library |

The launcher sets `PINGU_HOOK_PATH=artifact` in Artifact mode, except for a game that needs
AVX-512 hidden when XCR0 is not and will not be 7.
It also sets `PINGU_LAUNCHER` to its own path: when a game loads `artifact.dll`
without Artifact mode (the scan missed it, so the launch was passed through
unwrapped), `pingu-hook` writes a stderr line and asks that binary to show a
`notify TITLE TEXT` message box. Under gamescope the box may not present; the
stderr line is the authoritative message.

`pingu-hook` reads these variables itself (they work without the launcher):

| Variable | Effect |
|---|---|
| `PINGU_HOOK_PATH` | `reflex` (default) or `artifact` selects the compatibility path of the process and all its children. `reflex` is the Reflex/Denuvo protocol; `artifact` is the Artifact VBS 1.9/2.0 protocol (VBS 2.0 needs XCR0 = 7) |
| `PINGU_DEBUG`, `PINGU_LOG` | Debug logging and its log file |
| `PINGU_WIN32U_FREE_GUARD` | `1` works around a Wine `win32u` double free |

Reflex path only:

| Variable | Effect |
|---|---|
| `PINGU_LEGACY_PROFILE` | `1` forces the legacy CPU and KUSER presentation |
| `PINGU_SYSCALL_HACK` | Legacy syscall routing (only TopSpin needs it) |

Artifact path only:

| Variable | Effect |
|---|---|
| `PINGU_VBS20` | `1` forces VBS 2.0 mode, `0` forces VBS 1.9; the mode is detected from the game's `artifact.dll` otherwise. The launcher reads it too, to decide whether the game needs AVX-512 hidden |
| `PINGU_RESOLVER_BRIDGE` | `0` turns off the PE resolver bridge (diagnosis only, Artifact games need it) |
| `PINGU_SYSCALL_LEAK_TRAP` | `0` turns off the guard against Windows syscalls that slip past Wine's syscall dispatch (diagnosis only) |

On the Artifact path `pingu-hook` also sets `PROTON_DISABLE_LSTEAMCLIENT=1` unless it is already set. It
gives Wine exactly 16 CPUs through `WINE_CPU_TOPOLOGY` (a value you set yourself wins): hosts with more
keep their performance cores first, hosts with fewer repeat theirs.

## Update, Disable And Recover

- Runtime: `runtime update` builds a candidate without selecting it. Try it with
  `AVX2_RUNTIME=<generation>` in a game's settings, then `runtime select` it.
  Stop and relaunch games after switching.
- Kernel: normal DKMS hooks rebuild and VM-test the module for new compatible
  kernels. Changed unsupported private APIs/instructions fail closed.
- Module: never force-unload. Remove its modules-load configuration and reboot
  to disable it. Do not replace an installed version's source directory with
  different code; upgrade to a new version.
- Uninstall: the **Uninstall** button at the bottom left of the window (it asks to confirm
  and for your password) or `sudo pingu-launcher module uninstall` removes the DKMS
  modules, their sources in `/usr/src`, the boot loading and the old options file (on
  SteamOS the service and `/var/lib/pingu-runtime`). A loaded module stays until the next
  reboot. The data directory (`~/.local/share/pingu-runtime`: hook, runtimes, companion
  Protons) and the launcher itself are not touched; delete them by hand.
- Game opt-out: remove the launch option/prefix. `AVX2_POLICY=0` keeps only the
  hook; it does not make a game that needs AVX-512 hidden compatible with an unrestricted CPU.
- `AVX2_POLICY=runtime-only` retains the private runtime but skips CPU restriction
  for diagnosis. It cannot remove an inherited active policy.
