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
