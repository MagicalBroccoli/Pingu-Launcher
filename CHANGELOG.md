## v0.6.1 (2026-12-26)

### Fix

- **launcher**: make kvm lazy on SteamOS and keep it across updates
- **launcher**: skip the XCR0 self test where XCR0 is already 7

## v0.6.0 (2026-12-26)

### Feat

- **launcher**: download the SteamOS module instead of embedding it
- **launcher**: build the runtime from the CachyOS x86-64-v3 repositories on CachyOS

### Fix

- **launcher**: remove other pingu-policy versions on module install
- **pingu-hook**: adopt a PEB->Ldr swap made after the Artifact DllMain
- **pingu-hook**: let Wine serve performance counter reads directly
- **pingu-hook**: take the next bridge stack when the slot is busy
- **pingu-hook**: retry the kernel32 import lookup while Wine maps the image
- **pingu-hook**: report single-step after an emulated CPUID at the right address
- **pingu-hook**: keep RWX pages writable after patching INT 2E
- **pingu-hook**: keep one-shot signal handlers consistent
- **pingu-hook**: give Wine 16 CPUs on small hosts and keep performance cores
- **pingu-hook**: recognize grouped and upper case DLL overrides
- **pingu-policy**: keep kernel IBT on so CPU hotplug and suspend work
- **steamos**: keep building modules for kernels the channels no longer list
- **launcher**: accept a runtime glibc that provides the host symbol versions
- **launcher**: take missing runtime libraries from the standard directories

## v0.5.1 (2026-12-04)

### Fix

- **launcher**: corrected the current-version reading for the self updater

## v0.5.0 (2026-12-04)

### Feat

- **steamos**: add support for SteamOS kernel 7.3.5.valve1-1
- **steamos**: add support for SteamOS kernel 7.2.15.valve1nofrl-1
- **steamos**: add support for SteamOS kernel 7.2.15.valve1-2
- **launcher**: add a self updater that only looks for releases once allowed
- **launcher**: find the artifact.dll of the game tree beside a launcher stub
- **launcher**: only games whose artifact.dll carries the VBS 2.0 check need AVX-512 hidden

## v0.4.0 (2026-11-22)

### Feat

- warn when artifact.dll loads without Artifact mode
- **pingu-hook**: cleanup reflex and artifact path (fixes latest Planet Zoo 2 and Crimson Desert + older DenuvOwO titles)

### Fix

- **launcher**: record the original Proton path in the prefix config_info (compatibility with SCSKiller)

## v0.3.2 (2026-11-21)

### Feat

- **launcher**: prebuilt modules for the SteamOS stable channel kernels

## v0.3.1 (2026-11-21)

### Feat

- **launcher**: install pingu-policy on Bazzite and other ostree images
- **pingu-policy**: the CPUID faulting emulation runs only while a game needs it, so KVM works in between

## v0.3.0 (2026-11-21)

### Feat

- **launcher**: Faugus Launcher games keep their mangohud and gamemoderun prefix
- **launcher**: guide users off the old cpuid_fault_emulation module and kernel command line changes
- **pingu-policy**: one module now covers UMIP and CPUID faulting and works on IBT and FRED kernels

## v0.2.0 (2026-11-20)

### Feat

- initial public release
