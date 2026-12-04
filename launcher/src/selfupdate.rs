//! The launcher updating itself from the releases of its own repository. It only looks for a newer
//! release on a start once the user allowed that, and replacing the binary is up to the user too.
//! Where the binary or the boot service's copy of it needs root, the window asks through pkexec.

use std::ffi::CString;
use std::fs;
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::assets;
use crate::github::{self, Failure, Update};
use crate::home::Home;
use crate::install;
use crate::sys::{Sys, shell_quote};

pub const TITLE: &str = "Pingu Launcher";
/// The release this binary was built from.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Every build carries its version in its data as `\0pingu-launcher-version=<version>\0`, which
/// `binary_version` finds in the file of any build.
const MARKER_NAME: &[u8] = b"pingu-launcher-version=";
static MARKER: &str = concat!("\0pingu-launcher-version=", env!("CARGO_PKG_VERSION"), "\0");

const REPOSITORY: &str = "MagicalBroccoli/Pingu-Launcher";
const ELF_MAGIC: [u8; 4] = *b"\x7fELF";
const MAX_DOWNLOAD: u64 = 256 << 20;
const MAX_CHECKSUM: u64 = 4096;
/// A start asks GitHub at most this often (seconds), so a game does not wait for it every time.
const LOOKUP_INTERVAL: u64 = 6 * 3600;

/// What the launcher remembers about releases of itself.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Record {
    /// Whether a start may look for a newer release; None until the user answered.
    check_for_updates: Option<bool>,
    /// The newest release a lookup found.
    latest: Option<String>,
    /// When the latest release was looked up, in seconds since the epoch.
    checked: u64,
}

/// The user's answer to whether a start may look for a newer release.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpdateChecks {
    /// Nobody was asked yet, which counts as no: the launcher never contacts GitHub on its own then.
    Undecided,
    On,
    Off,
}

fn read_record(home: &Home) -> Record {
    let value: Value = fs::read_to_string(home.launcher_record())
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default();
    let text = |key: &str| value[key].as_str().map(str::to_string);
    Record {
        check_for_updates: value["check_for_updates"].as_bool(),
        latest: text("latest"),
        checked: value["checked"].as_u64().unwrap_or(0),
    }
}

fn write_record(home: &Home, record: &Record) -> Result<(), Failure> {
    let path = home.launcher_record();
    let mut value = json!({ "checked": record.checked });
    if let Some(answer) = record.check_for_updates {
        value["check_for_updates"] = json!(answer);
    }
    if let Some(latest) = &record.latest {
        value["latest"] = json!(latest);
    }
    assets::install(&path, value.to_string().as_bytes(), 0o644)
        .map(drop)
        .map_err(|error| Failure::Local(format!("Cannot write {}: {error}", path.display())))
}

pub fn update_checks(home: &Home) -> UpdateChecks {
    match read_record(home).check_for_updates {
        None => UpdateChecks::Undecided,
        Some(true) => UpdateChecks::On,
        Some(false) => UpdateChecks::Off,
    }
}

/// Records the user's answer. Allowing also forgets when the last lookup was, so the next start asks.
pub fn set_update_checks(home: &Home, allowed: bool) -> Result<(), Failure> {
    let mut record = read_record(home);
    record.check_for_updates = Some(allowed);
    if allowed {
        record.checked = 0;
    }
    write_record(home, &record)
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// The numbers of a release tag such as `v0.5.0`; None for any other tag.
fn parse_version(tag: &str) -> Option<Vec<u64>> {
    tag.strip_prefix('v')
        .unwrap_or(tag)
        .split('.')
        .map(|part| {
            part.bytes()
                .all(|byte| byte.is_ascii_digit())
                .then(|| part.parse().ok())
                .flatten()
        })
        .collect()
}

/// Whether version `latest` comes after `running`, where a missing number counts as 0.
fn is_newer(latest: &[u64], running: &[u64]) -> bool {
    let length = latest.len().max(running.len());
    let padded = |numbers: &[u64]| {
        let mut numbers = numbers.to_vec();
        numbers.resize(length, 0);
        numbers
    };
    padded(latest) > padded(running)
}

fn running_tag() -> String {
    format!("v{VERSION}")
}

/// Whether release `tag` comes after `than`; a tag that is no version is never newer.
fn tag_is_newer(tag: &str, than: &str) -> bool {
    match (parse_version(tag), parse_version(than)) {
        (Some(latest), Some(older)) => is_newer(&latest, &older),
        _ => false,
    }
}

/// This build's version, read back from its marker, which keeps the marker in the binary.
pub fn embedded_version() -> &'static str {
    std::hint::black_box(MARKER)
        .trim_matches('\0')
        .strip_prefix("pingu-launcher-version=")
        .unwrap_or(VERSION)
}

/// The version stored in the executable at `path`, whichever build it is; None when it has none.
pub fn binary_version(path: &Path) -> Option<String> {
    let mut data = Vec::new();
    fs::File::open(path)
        .ok()?
        .take(MAX_DOWNLOAD)
        .read_to_end(&mut data)
        .ok()?;
    let mut offset = 0;
    while let Some(found) = data[offset..]
        .iter()
        .position(|&byte| byte == MARKER_NAME[0])
    {
        offset += found;
        // The text of the code that searches is in the binary too, so only a complete marker counts.
        if let Some(tail) = data[offset..].strip_prefix(MARKER_NAME)
            && let Some(end) = tail.iter().position(|&byte| byte == 0)
            && let Ok(version) = std::str::from_utf8(&tail[..end])
            && parse_version(version).is_some()
        {
            return Some(version.to_string());
        }
        offset += 1;
    }
    None
}

/// The version installed at the path of this binary: the running one, or a newer one that another
/// process replaced the file with since this one started.
fn installed_tag(sys: &Sys) -> String {
    match binary_version(&sys.exe) {
        Some(found) if tag_is_newer(&found, VERSION) => format!("v{found}"),
        _ => running_tag(),
    }
}

/// Whether replacing the binary takes root, because the user cannot write to its directory.
/// A directory that cannot be written for another reason (read-only, missing) is not helped by root.
pub fn needs_root(sys: &Sys) -> bool {
    let Some(directory) = sys.exe.parent() else {
        return false;
    };
    let Ok(path) = CString::new(directory.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: access takes a NUL terminated path and changes nothing.
    let denied = unsafe { libc::access(path.as_ptr(), libc::W_OK) } != 0;
    denied && std::io::Error::last_os_error().raw_os_error() == Some(libc::EACCES)
}

/// The command that updates the launcher, for the user to run.
pub fn update_command(sys: &Sys) -> String {
    let sudo = if needs_root(sys) { "sudo " } else { "" };
    format!("{sudo}{} self-update", shell_quote(&sys.exe))
}

/// A newer release than the one installed at the path of this binary, as found by an earlier start;
/// reads the data directory and the binary only. Nothing is offered unless the user allowed the
/// lookups.
pub fn available_update(sys: &Sys, home: &Home) -> Option<Update> {
    let record = read_record(home);
    if record.check_for_updates != Some(true) {
        return None;
    }
    let latest = record.latest?;
    tag_is_newer(&latest, &installed_tag(sys)).then(|| Update {
        installed: running_tag(),
        latest,
    })
}

/// Asks GitHub for the latest release and records it for the window to offer. Nothing is
/// downloaded or replaced.
pub fn lookup(sys: &Sys, home: &Home) -> Result<(), Failure> {
    let latest = github::latest_tag(sys, REPOSITORY, TITLE)?;
    let mut record = read_record(home);
    record.latest = Some(latest);
    record.checked = now();
    write_record(home, &record)
}

/// The lookup of a start: only when the user allowed it, not more often than every few hours, and
/// a GitHub that cannot be reached is ignored.
pub fn look_for_update(sys: &Sys, home: &Home) {
    let record = read_record(home);
    if record.check_for_updates != Some(true) {
        return;
    }
    let now = now();
    if record.checked <= now && now - record.checked < LOOKUP_INTERVAL {
        return;
    }
    let _ = lookup(sys, home);
}

/// The command that turns the lookups of a start on or off, for the user to run.
pub fn update_checks_command(sys: &Sys, allowed: bool) -> String {
    format!(
        "{} update-check {}",
        shell_quote(&sys.exe),
        if allowed { "on" } else { "off" }
    )
}

/// Records the user's answer and says what it means. Allowing looks right away so the answer shows;
/// a GitHub that cannot be reached does not undo it.
pub fn answer_update_checks(sys: &Sys, home: &Home, allowed: bool) -> Result<String, Failure> {
    set_update_checks(home, allowed)?;
    if !allowed {
        return Ok(
            "Update checks are off. Nothing contacts GitHub unless you run `self-update`.".into(),
        );
    }
    Ok(match lookup(sys, home) {
        Ok(()) => match available_update(sys, home) {
            Some(update) => format!(
                "Update checks are on. {TITLE} {} is available.",
                update.latest
            ),
            None => format!(
                "Update checks are on. No release newer than {} was found.",
                running_tag()
            ),
        },
        Err(failure) => format!(
            "Update checks are on, but the first lookup failed: {failure} The next start tries again."
        ),
    })
}

/// What the lookups of a start do now, for `update-check` without an argument.
pub fn describe_update_checks(home: &Home) -> &'static str {
    match update_checks(home) {
        UpdateChecks::Undecided => {
            "Not decided yet: nothing contacts GitHub until you turn the update checks on."
        }
        UpdateChecks::On => {
            "On: a start looks for a newer release of the launcher at most every six hours."
        }
        UpdateChecks::Off => "Off: nothing contacts GitHub unless you run `self-update`.",
    }
}

/// What a comparison with the latest release found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    /// The release that is installed now.
    pub tag: String,
    /// The release this binary was built from.
    pub previous: String,
    /// Whether the binary was replaced.
    pub changed: bool,
}

impl Outcome {
    pub fn describe(&self) -> String {
        if self.changed {
            format!(
                "Updated {TITLE} from {} to {}. Start it again to use the new version.",
                self.previous, self.tag
            )
        } else {
            format!("{TITLE} {} is the latest release.", self.tag)
        }
    }
}

/// The checksum a `sha256sum` file states for the release binary.
fn expected_checksum(text: &str) -> Option<String> {
    let word = text.split_whitespace().next()?;
    (word.len() == 64 && word.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .then(|| word.to_ascii_lowercase())
}

/// Fetches the binary of release `tag` and checks it against the checksum file of the release.
fn download(sys: &Sys, tag: &str) -> Result<Vec<u8>, Failure> {
    let version = tag.strip_prefix('v').unwrap_or(tag);
    let url = format!(
        "{}/{REPOSITORY}/releases/download/{tag}/pingu-launcher-{version}-{}",
        sys.github_url,
        std::env::consts::ARCH
    );
    let failed =
        |error: ureq::Error| Failure::Network(format!("Cannot download {TITLE} {tag}: {error}"));
    let binary = github::fetch(sys, &url, MAX_DOWNLOAD, 300).map_err(failed)?;
    let checksums =
        github::fetch(sys, &format!("{url}.sha256"), MAX_CHECKSUM, 30).map_err(failed)?;
    let expected = expected_checksum(&String::from_utf8_lossy(&checksums)).ok_or_else(|| {
        Failure::Local(format!("The checksum file of {TITLE} {tag} is not usable."))
    })?;
    let actual: String = Sha256::digest(&binary)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    if actual != expected {
        return Err(Failure::Local(format!(
            "The downloaded {TITLE} {tag} does not match its checksum, so it is not installed."
        )));
    }
    if !binary.starts_with(&ELF_MAGIC) {
        return Err(Failure::Local(format!(
            "The downloaded {TITLE} {tag} is not an executable."
        )));
    }
    Ok(binary)
}

/// Compares the executable at the path of this binary with the latest release and, when that is
/// newer, downloads it and replaces the executable atomically. A release that is not newer is never
/// installed. Returns the outcome and the latest release tag, which is not the installed one when
/// nothing was installed.
fn install_latest(sys: &Sys) -> Result<(Outcome, String), Failure> {
    let tag = github::latest_tag(sys, REPOSITORY, TITLE)?;
    let previous = installed_tag(sys);
    if parse_version(&tag).is_none() {
        return Err(Failure::Network(format!(
            "The latest {TITLE} release has no version number ({tag})."
        )));
    }
    if !tag_is_newer(&tag, &previous) {
        let outcome = Outcome {
            tag: previous.clone(),
            previous,
            changed: false,
        };
        return Ok((outcome, tag));
    }

    let binary = download(sys, &tag)?;
    let mode = fs::metadata(&sys.exe).map_or(0o755, |meta| meta.permissions().mode() & 0o777);
    assets::install(&sys.exe, &binary, mode).map_err(|error| {
        Failure::Local(format!("Cannot replace {}: {error}.", sys.exe.display()))
    })?;
    let outcome = Outcome {
        tag: tag.clone(),
        previous,
        changed: true,
    };
    Ok((outcome, tag))
}

/// The update as the user: refused up front where the binary needs root, and the latest release is
/// recorded in the data directory.
pub fn refresh(sys: &Sys, home: &Home) -> Result<Outcome, Failure> {
    if needs_root(sys) {
        return Err(Failure::Local(format!(
            "{} sits in a directory you cannot write to. Run `{}` or use the button in the window.",
            sys.exe.display(),
            update_command(sys)
        )));
    }
    let (outcome, latest) = install_latest(sys)?;
    let mut record = read_record(home);
    record.latest = Some(latest);
    record.checked = now();
    let _ = write_record(home, &record);
    Ok(outcome)
}

/// The update as root. Nothing is recorded, because root's data directory is not the user's.
pub fn refresh_as_root(sys: &Sys) -> Result<Outcome, Failure> {
    install_latest(sys).map(|(outcome, _)| outcome)
}

/// The window's update. Where the binary needs root, pkexec runs the whole update as root; otherwise
/// the user does it, and a second pkexec refreshes the copy that the boot service of an ostree
/// image runs.
pub fn update_with_prompt(
    sys: &Sys,
    home: &Home,
    on_line: &(dyn Fn(&str) + Sync),
) -> Result<(), String> {
    if needs_root(sys) {
        // The offer ends by itself: the file now holds the new version.
        return install::run_as_root(sys, &["self-update"], on_line);
    }
    let outcome = refresh(sys, home).map_err(|failure| failure.to_string())?;
    on_line(&outcome.describe());
    if install::launcher_copy_stale(sys) {
        install::run_as_root(sys, &["module", "refresh-launcher"], on_line).map_err(|error| {
            format!(
                "The launcher is updated, but the copy that the boot service runs is not: {error}"
            )
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_are_compared_by_number() {
        let newer = |latest: &str, running: &str| {
            is_newer(
                &parse_version(latest).unwrap(),
                &parse_version(running).unwrap(),
            )
        };
        assert!(newer("v0.5.0", "0.4.0"));
        assert!(newer("v0.10.0", "0.9.9"));
        assert!(newer("v1", "0.9.9"));
        assert!(newer("v0.4.0.1", "0.4.0"));
        assert!(!newer("v0.4.0", "0.4.0"));
        assert!(!newer("v0.4", "0.4.0"));
        assert!(!newer("v0.3.9", "0.4.0"));
    }

    #[test]
    fn only_plain_version_tags_are_versions() {
        assert_eq!(parse_version("v0.5.0"), Some(vec![0, 5, 0]));
        assert_eq!(parse_version("12.1"), Some(vec![12, 1]));
        for tag in ["", "v", "v1..2", "v1.2-rc1", "v1.2+b", "nightly", "v+1.2"] {
            assert_eq!(parse_version(tag), None, "{tag}");
        }
    }

    #[test]
    fn the_running_version_is_a_version() {
        assert!(parse_version(VERSION).is_some());
    }

    #[test]
    fn the_checksum_is_the_first_word_of_a_sha256sum_file() {
        let hash = "ab".repeat(32);
        assert_eq!(
            expected_checksum(&format!("{hash}  pingu-launcher-0.5.0-x86_64\n")),
            Some(hash.clone())
        );
        assert_eq!(expected_checksum(&hash.to_uppercase()), Some(hash.clone()));
        for bad in ["", "abc  file", &format!("{}g", "a".repeat(63))] {
            assert_eq!(expected_checksum(bad), None, "{bad}");
        }
    }
}
