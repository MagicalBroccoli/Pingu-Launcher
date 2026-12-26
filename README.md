# Pingu Launcher

**Run Hypervisor Games releases with Artifact and DenuvOwO on Linux.** Pingu checks
your computer, helps install what these games need, and fits into the launcher you already use.
Once setup is complete, you start the game from Steam, Heroic, Lutris, or Faugus as usual.

Pingu is a fork of [LinUwUx](https://github.com/brcly/linuwux-runtime) with support for newer Artifact releases, solving
conflicts with newer CPU features or optimized system libraries. It does not modify your game
files, replace your game launcher, or change how unrelated programs run.

![Pingu Launcher showing that the computer is ready to play](docs/images/launcher.png)

## Start Here

1. [Download and install Pingu](#1-download-and-install-pingu).
2. [Open Pingu and complete the setup cards](#2-complete-the-setup).
3. [Add Pingu to your game](#3-add-pingu-to-your-game).
4. Start the game from your usual launcher.

You only need to do the computer setup once. Add Pingu separately to each game that needs it.

## 1. Download and Install Pingu

Download both `pingu-launcher-<version>-x86_64` and its `.sha256` file from the
[latest release](https://github.com/MagicalBroccoli/Pingu-Launcher/releases/latest).
Open a terminal in the download directory and run:

```sh
sha256sum -c pingu-launcher-*-x86_64.sha256
install -Dm755 pingu-launcher-*-x86_64 ~/.local/bin/pingu-launcher
```

This installs Pingu for your user only. Keep it in this location so your game settings do
not break when you update it.

You need:

- An x86-64 Linux system with a graphical session.
- A native installation of Steam, Heroic, Lutris, or Faugus. Flatpak launchers are not
  supported.
- Proton and, where required, Steam Linux Runtime or umu already installed through your
  game launcher.

Pingu's window will identify any additional packages your distribution needs.

## 2. Complete the Setup

Open **Pingu Launcher** from your application menu, or run:

```sh
pingu-launcher
```

Work through the cards from top to bottom. A card explains what is missing and provides an
action when Pingu can complete it for you. Depending on your computer, you may be asked to
install a kernel module, generate a game-specific runtime, or restart after a system change.

Press **Check again** after each action. You are finished when the window says
**Ready to play**.

A few things to expect:

- Administrative actions ask for your password. Pingu uses your system's normal permission
  prompt.
- Not every computer needs every card. Follow what Pingu shows rather than installing
  components from another guide.
- Update checks are optional. Pingu does not contact GitHub until you choose **Allow**.
- **Copy report** copies the diagnostic results if you need to ask for help.

> **Before installing the kernel module:** this component is experimental and changes kernel
> behavior. Save your work, keep a known-good kernel available in your boot menu, and never
> force-unload the module. See [safety and recovery](docs/kernel-module.md) before proceeding.

## 3. Add Pingu to Your Game

Choose your launcher below. Use the full path to Pingu; if you followed the installation
above, it is `/home/YOUR_USERNAME/.local/bin/pingu-launcher`.

Back up your save files and Wine prefix before changing an existing game. A separate test
prefix is recommended when trying a new setup.

### Steam

1. Open the game's **Properties > Compatibility**.
2. Select your original Proton version. Tested choices include GE-Proton,
   proton-cachyos-slr, and Valve's Proton.
3. Open **Properties > General** and enter this in **Launch Options**:

   ```text
   /home/YOUR_USERNAME/.local/bin/pingu-launcher %command%
   ```

Use the native Steam client. Keep Steam Linux Runtime enabled.

### Heroic

1. Open the game's **Settings > Advanced**.
2. Add a **Wrapper command**.
3. Set the executable to `/home/YOUR_USERNAME/.local/bin/pingu-launcher` with no arguments.
4. Under **Wine**, select your original Proton and leave **umu** enabled.

Set the wrapper in each game's settings. Per-game settings override Heroic's global settings.

### Lutris

1. Open the game's **Configure > System options**.
2. Set **Command prefix** to `/home/YOUR_USERNAME/.local/bin/pingu-launcher`.
3. Do not add `%command%`.

Keep umu enabled and select the original Proton in the game's runner settings.

### Faugus Launcher

1. Open the game's **Edit** dialog and select the **Settings** tab.
2. Choose **Launch Arguments** in the **Tools** dropdown.
3. Double-click the empty row, enter
   `/home/YOUR_USERNAME/.local/bin/pingu-launcher`, and press Enter.
4. Under **Specific Proton**, select the original Proton and keep umu enabled.

Do not add `%command%`. MangoHud and GameMode can remain enabled. Use the native Faugus
package rather than the Flatpak.

### Play

Launch the game normally. If Pingu needs your attention, its window explains what to do;
otherwise, the game starts without further setup.

To stop using Pingu for one game, remove its launch option, wrapper, command prefix, or
launch argument. Your other games are unaffected.

## What Has Been Tested?

### Games

| Game | Result |
|---|---|
| Phantom Blade Zero | Works |
| Star Wars Galactic Racer | Works |
| Planet Zoo 2 | Works |
| Crimson Desert | Works |
| Anno 117: Pax Romana | Works |
| F1 2025 | Works |
| Final Fantasy Resonance | Works |
| DRAGON QUEST MONSTERS: The Withered World | Works |
| Rayman Legends Retold | Works |
| Rayman Origins Enhanced Edition | Works |
| Football Manager 27 | **Does not work** |

A game not listed here may still work, but it has not been verified. Pingu is not a general
promise of compatibility for every Windows game.

### Systems

Testing covers Steam, Heroic, Lutris, and Faugus; GE-Proton, proton-cachyos-slr, and Valve's
Proton; Zen 4/5 systems with standard or optimized packages; Intel 12th and 14th Gen systems;
and SteamOS on Steam Machine. NVIDIA and AMD graphics are covered on the tested Zen systems.

## Need Help?

Start with what Pingu shows in its window:

| Situation | What to do |
|---|---|
| A setup card is not ready | Follow the card, then press **Check again**. |
| A button reports missing packages | Install the named packages using your distribution's package manager and check again. |
| The game opens Pingu instead of starting | Read the window. It may be waiting for setup, an update decision, or another required action. |
| The game worked before a system update | Open Pingu and check again. Follow any module or runtime action it offers. |
| You want to report a problem | Include the output of **Copy report**, your distribution, launcher, Proton version, GPU, and game. |
| You use an older Pingu setup | Follow the **Deprecated setup** card. The [migration guide](docs/cli.md#migrating-from-cpuid_fault_emulation-and-clearcpuidumip) explains the same steps. |
| You prefer a terminal or have no display | Run `pingu-launcher --check` and see the [command-line guide](docs/cli.md). |

Do not force-remove the kernel module when troubleshooting. Use the recovery instructions in
the [kernel module guide](docs/kernel-module.md).

## Updates and Removal

### Update Pingu

When update checks are enabled, Pingu offers an **Update** button when a new release is
available. You can still choose **Launch** to play with the installed version. Restart Pingu
after updating.

You can also update manually by replacing the binary with a newer release, or run:

```sh
pingu-launcher self-update
pingu-launcher update-check off  # optional: disable automatic update lookups
```

Kernel modules and game runtimes are maintained separately. Open Pingu after system updates
and follow any **Upgrade runtime** or module instructions shown there.

### Remove Pingu from a game

Remove the Pingu entry from that game's launch settings. This is enough to return the game to
its previous launch command.

### Uninstall Pingu from your computer

1. Close all games that use Pingu.
2. Open Pingu and choose **Uninstall**. Confirm the action and enter your password when asked.
3. Restart your computer to finish unloading the module.
4. Delete `~/.local/share/pingu-runtime` and `~/.local/bin/pingu-launcher` if you no longer
   want Pingu's downloaded data or the launcher itself.

The uninstall action does not delete your games, save files, Wine prefixes, or game launchers.

## Learn More

The main documentation goes deeper when you need it:

- [Command-line usage, settings, migration, and recovery](docs/cli.md)
- [Kernel module requirements, safety, and supported kernels](docs/kernel-module.md)
- [Game runtime maintenance](docs/runtime.md)
- [Compatibility hook documentation](pingu-hook/README.md)
- [Changelog](CHANGELOG.md)

Pingu does not distribute game files or modify game executables. Proton, Wine, umu, Steam
Linux Runtime, and your game launcher remain separate projects with their own licenses.

## Attributions

This project builds on the work of others:

- **LinUwUx Rust runtime** by [brcly](https://github.com/brcly/linuwux-runtime) (AGPL-3.0):
  the `reflex` path of `pingu-hook` is derived from it, with renamed packages and variables.
  The original license text is kept in [pingu-hook/LICENSE](pingu-hook/LICENSE).
- **Artitux** by [Lumice](https://github.com/Lumice/artitux) (AGPL-3.0): various fixes for the `reflex` path.
- **[Slint](https://slint.dev)**: the launcher window.
- **[Capstone](https://www.capstone-engine.org)**, liblzma, zstd, bzip2 and
  [musl libc](https://musl.libc.org): the static module helper.
- **[Arch Linux](https://archlinux.org) and [CachyOS](https://cachyos.org) packages**: the
  private runtime is built on your
  machine from their signed packages and is not redistributed here.
- **Proton and Wine** by Valve, CodeWeavers and the Wine project, **GE-Proton** by
  GloriousEggroll, **proton-cachyos** by [CachyOS](https://cachyos.org), **umu-launcher**,
  **Steam Linux Runtime** and **bubblewrap**: the stack the launcher wraps. None of them are
  bundled.
- **[Lutris](https://lutris.net)**, **[Heroic Games Launcher](https://heroicgameslauncher.com)**,
  **[Faugus Launcher](https://github.com/Faugus/faugus-launcher)** and **Steam**: the launchers
  it works with.
- The **Linux kernel** and **DKMS**: the modules are built against your kernel through them.

All trademarks belong to their owners. Games are named only to report what was tested.

## License

Copyright (C) 2026 Magical Broccoli

Pingu Launcher is licensed under the
[GNU Affero General Public License v3.0](LICENSE), unless a file states otherwise.
