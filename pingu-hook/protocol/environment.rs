//! The `WINEDLLOVERRIDES` string manipulation pingu-hook needs to force native
//! DLL overrides for a detected game process: which DLLs to override, and
//! how to parse/extend the existing `;`-delimited value without duplicating
//! an entry. Pure byte-slice logic so it can be unit tested without libc;
//! `runtime/src/environment.rs` owns reading/writing the actual environment
//! variable and deciding whether the current process is a game process.
use crate::path::HookPath;
use core::ffi::CStr;

/// The Reflex path also forces the Reflex and Denuvo helper DLLs native.
pub const REFLEX_OVERRIDES: [&CStr; 16] = [
    c"winmm",
    c"version",
    c"reflex",
    c"reflex64",
    c"DenuvOwO",
    c"artifact",
    c"d3d9",
    c"d3d10",
    c"d3d11",
    c"d3d12",
    c"dinput8",
    c"dsound",
    c"dxgi",
    c"hid",
    c"wininet",
    c"winhttp",
];

pub const ARTIFACT_OVERRIDES: [&CStr; 13] = [
    c"winmm",
    c"version",
    c"artifact",
    c"d3d9",
    c"d3d10",
    c"d3d11",
    c"d3d12",
    c"dinput8",
    c"dsound",
    c"dxgi",
    c"hid",
    c"wininet",
    c"winhttp",
];

/// The DLL overrides forced native for a game process on `path`.
pub const fn overrides(path: HookPath) -> &'static [&'static CStr] {
    match path {
        HookPath::Reflex => &REFLEX_OVERRIDES,
        HookPath::Artifact => &ARTIFACT_OVERRIDES,
    }
}

pub fn already_present(existing: &[u8], dll: &[u8]) -> bool {
    dll.is_empty()
        || existing.split(|&byte| byte == b';').any(|entry| {
            let names = entry.split(|&byte| byte == b'=').next().unwrap_or_default();
            names.split(|&byte| byte == b',').any(|name| {
                name.trim_ascii()
                    .split_at_checked(dll.len())
                    .is_some_and(|(stem, suffix)| {
                        stem.eq_ignore_ascii_case(dll)
                            && (suffix.is_empty() || suffix.eq_ignore_ascii_case(b".dll"))
                    })
            })
        })
}

pub fn override_capacity(existing: Option<usize>, dll_length: usize) -> Option<usize> {
    let prefix = match existing {
        Some(length) => length.checked_add(1)?,
        None => 0,
    };
    prefix.checked_add(dll_length)?.checked_add(5)
}

/// Artifact presents exactly this many processors, while Wine checks some
/// requests against its own count. When the two disagree, requests sized for
/// 16 CPUs fail: on larger hosts `rand_s` (Planet Zoo 2's DirectStorage), on
/// smaller ones a 16-CPU affinity mask (Rayman Legends Retold).
pub const ARTIFACT_MAX_CPUS: usize = 16;

/// `"16:"`, up to 16 four-digit CPU numbers with separators, and a NUL.
pub const CPU_TOPOLOGY_CAPACITY: usize = 3 + ARTIFACT_MAX_CPUS * 5 + 1;

/// Builds a NUL-terminated `WINE_CPU_TOPOLOGY` value with exactly
/// `ARTIFACT_MAX_CPUS` processors from `cpus` (ascending host CPU numbers).
/// Larger hosts give up efficiency cores first, smaller ones repeat their CPUs.
/// Returns the value length without the NUL, or `None` when the host already
/// has exactly 16, `cpus` is empty, or a CPU number does not fit.
pub fn cpu_topology(
    cpus: impl IntoIterator<Item = usize>,
    is_efficiency: impl Fn(usize) -> bool,
    output: &mut [u8; CPU_TOPOLOGY_CAPACITY],
) -> Option<usize> {
    let mut chosen = [0usize; ARTIFACT_MAX_CPUS];
    let mut spare = [0usize; ARTIFACT_MAX_CPUS];
    let (mut total, mut found, mut spares) = (0, 0, 0);
    for cpu in cpus {
        total += 1;
        let (list, length) = if is_efficiency(cpu) {
            (&mut spare, &mut spares)
        } else {
            (&mut chosen, &mut found)
        };
        if *length < ARTIFACT_MAX_CPUS {
            list[*length] = cpu;
            *length += 1;
        }
    }
    if total == 0 || total == ARTIFACT_MAX_CPUS {
        return None;
    }
    let filled = spares.min(ARTIFACT_MAX_CPUS - found);
    chosen[found..found + filled].copy_from_slice(&spare[..filled]);
    found += filled;
    chosen[..found].sort_unstable();
    for index in found..ARTIFACT_MAX_CPUS {
        chosen[index] = chosen[index % found];
    }
    write_topology(&chosen, output)
}

/// Whether `cpu` is in a sysfs CPU list such as `0-3,8`.
pub fn cpu_list_contains(list: &[u8], cpu: usize) -> bool {
    list.trim_ascii().split(|&byte| byte == b',').any(|range| {
        let mut bounds = range.splitn(2, |&byte| byte == b'-').map(parse_decimal);
        let first = bounds.next().flatten();
        let last = bounds.next().unwrap_or(first);
        matches!((first, last), (Some(first), Some(last)) if (first..=last).contains(&cpu))
    })
}

pub fn parse_decimal(digits: &[u8]) -> Option<usize> {
    core::str::from_utf8(digits.trim_ascii()).ok()?.parse().ok()
}

/// Zen 4c/5c cores clock far lower; X3D and favored cores differ by a few percent.
pub fn is_efficiency_frequency(frequency: usize, highest: usize) -> bool {
    frequency.saturating_mul(5) < highest.saturating_mul(4)
}

fn write_topology(cpus: &[usize], output: &mut [u8; CPU_TOPOLOGY_CAPACITY]) -> Option<usize> {
    let mut position = 0;
    let mut push = |byte: u8| {
        *output.get_mut(position)? = byte;
        position += 1;
        Some(())
    };
    push_decimal(&mut push, cpus.len())?;
    push(b':')?;
    for (index, &cpu) in cpus.iter().enumerate() {
        if cpu > 9999 {
            return None;
        }
        if index > 0 {
            push(b',')?;
        }
        push_decimal(&mut push, cpu)?;
    }
    push(0)?;
    Some(position - 1)
}

fn push_decimal(push: &mut impl FnMut(u8) -> Option<()>, value: usize) -> Option<()> {
    let mut digits = [0u8; 20];
    let mut length = 0;
    let mut rest = value;
    loop {
        digits[length] = b'0' + (rest % 10) as u8;
        length += 1;
        rest /= 10;
        if rest == 0 {
            break;
        }
    }
    digits[..length]
        .iter()
        .rev()
        .try_for_each(|&digit| push(digit))
}

#[cfg(test)]
mod tests {
    use super::{
        ARTIFACT_OVERRIDES, CPU_TOPOLOGY_CAPACITY, REFLEX_OVERRIDES, already_present,
        cpu_list_contains, cpu_topology, is_efficiency_frequency,
    };

    #[test]
    fn recognizes_existing_dll_overrides() {
        for (existing, expected) in [
            ("dxgi=b", true),
            ("d3d11,DXGI=b", true),
            ("hid=n; D3D11.dll, DxGi.DLL =b", true),
            ("dxgi=", true),
            ("dxgi2,dxgihelper.dll=b", false),
            ("hid=dxgi", false),
            ("", false),
        ] {
            assert_eq!(
                already_present(existing.as_bytes(), b"dxgi"),
                expected,
                "{existing}"
            );
        }
    }

    struct Topology([u8; CPU_TOPOLOGY_CAPACITY], usize);

    impl Topology {
        fn bytes(&self) -> &[u8] {
            &self.0[..self.1]
        }
    }

    fn topology(cpus: impl IntoIterator<Item = usize>) -> Option<Topology> {
        hybrid(cpus, "")
    }

    fn hybrid(cpus: impl IntoIterator<Item = usize>, efficiency: &str) -> Option<Topology> {
        let mut output = [0xff; CPU_TOPOLOGY_CAPACITY];
        let is_efficiency = |cpu| cpu_list_contains(efficiency.as_bytes(), cpu);
        let length = cpu_topology(cpus, is_efficiency, &mut output)?;
        assert_eq!(output[length], 0);
        Some(Topology(output, length))
    }

    #[test]
    fn artifact_is_forced_native_for_game_processes() {
        for table in [&REFLEX_OVERRIDES[..], &ARTIFACT_OVERRIDES[..]] {
            assert!(table.iter().any(|dll| dll.to_bytes() == b"artifact"));
        }
    }

    #[test]
    fn hosts_with_exactly_sixteen_cpus_are_left_alone() {
        assert!(topology(0..16).is_none());
        assert!(topology([]).is_none());
    }

    #[test]
    fn smaller_hosts_repeat_their_cpus_up_to_sixteen() {
        for (topology, expected) in [
            (topology(0..12), "16:0,1,2,3,4,5,6,7,8,9,10,11,0,1,2,3"),
            (hybrid(0..8, "0-3"), "16:0,1,2,3,4,5,6,7,0,1,2,3,4,5,6,7"),
            (topology([2, 7, 9]), "16:2,7,9,2,7,9,2,7,9,2,7,9,2,7,9,2"),
        ] {
            assert_eq!(
                topology.as_ref().map(Topology::bytes),
                Some(expected.as_bytes())
            );
        }
    }

    #[test]
    fn hybrid_hosts_keep_performance_cores_first() {
        // Arrow Lake interleaves both core types.
        assert_eq!(
            hybrid(0..24, "2-9,14-21").as_ref().map(Topology::bytes),
            Some(b"16:0,1,2,3,4,5,6,7,8,9,10,11,12,13,22,23".as_slice())
        );
        // Efficiency cores at the start of the list do not displace later ones.
        assert_eq!(
            hybrid(0..24, "0-7").as_ref().map(Topology::bytes),
            Some(b"16:8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23".as_slice())
        );
        assert_eq!(
            hybrid(0..24, "0-19").as_ref().map(Topology::bytes),
            Some(b"16:0,1,2,3,4,5,6,7,8,9,10,11,20,21,22,23".as_slice())
        );
    }

    #[test]
    fn sysfs_cpu_lists_and_core_frequencies() {
        for (cpu, expected) in [(0, true), (2, true), (3, false), (8, true), (9, false)] {
            assert_eq!(cpu_list_contains(b"0-2,8\n", cpu), expected, "{cpu}");
        }
        assert!(!cpu_list_contains(b"\n", 0));
        // Zen 5c beside Zen 5, then an X3D die beside a frequency die.
        assert!(is_efficiency_frequency(3_300_000, 5_100_000));
        assert!(!is_efficiency_frequency(5_250_000, 5_750_000));
    }

    #[test]
    fn larger_hosts_are_capped_to_the_first_sixteen_cpus() {
        assert_eq!(
            topology(0..32).as_ref().map(Topology::bytes),
            Some(b"16:0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15".as_slice())
        );
        assert_eq!(
            topology(0..17).as_ref().map(Topology::bytes),
            Some(b"16:0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15".as_slice())
        );
    }

    #[test]
    fn sparse_affinity_masks_keep_their_cpu_numbers() {
        assert_eq!(
            topology((0..40).map(|cpu| cpu * 2 + 1))
                .as_ref()
                .map(Topology::bytes),
            Some(b"16:1,3,5,7,9,11,13,15,17,19,21,23,25,27,29,31".as_slice())
        );
    }

    #[test]
    fn four_digit_cpu_numbers_fit_and_larger_ones_are_rejected() {
        let value = topology(9980..10000).expect("four-digit CPUs fit");
        assert_eq!(value.bytes().len(), 3 + 16 * 4 + 15);
        assert!(topology(9990..10010).is_none());
    }
}
