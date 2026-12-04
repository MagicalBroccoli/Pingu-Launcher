use std::collections::VecDeque;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use crate::sys::Sys;

const ARTIFACT: &str = "artifact.dll";
const MAX_DEPTH: usize = 8;
const MAX_ENTRIES: usize = 400_000;

// The message VBS 2.0 releases show when XCR0 is not 7, which pingu-hook also takes as their mark.
// XGETBV is no signal: the C runtime in every artifact.dll executes it.
const XCR0_MARKER: &[u8] = b"Run specifically the included VBS.cmd";
const MAX_DLL: u64 = 64 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GameMode {
    Artifact,
    Legacy,
}

impl GameMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Artifact => "Artifact mode",
            Self::Legacy => "Legacy mode",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ModeSetting {
    #[default]
    Auto,
    Artifact,
    Legacy,
}

impl FromStr for ModeSetting {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, String> {
        match value {
            "auto" => Ok(Self::Auto),
            "artifact" => Ok(Self::Artifact),
            "legacy" => Ok(Self::Legacy),
            other => Err(format!(
                "--mode must be auto, artifact or legacy, not {other}"
            )),
        }
    }
}

/// Whether the game needs AVX-512 hidden: real XCR0 = 7 through pingu_policy and, on AVX-512
/// optimized hosts, the private runtime.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hiding {
    /// Its artifact.dll asks for XCR0 = 7 (a VBS 2.0 release such as Phantom Blade Zero).
    Needed,
    NotNeeded,
    /// No command was given, so there is no game to look at.
    Unspecified,
}

#[derive(Clone, Debug)]
pub struct Detection {
    pub mode: GameMode,
    pub hiding: Hiding,
    pub note: String,
}

/// Whether the artifact.dll at `path` carries the VBS 2.0 check.
fn asks_for_xcr0(path: &Path) -> bool {
    let mut data = Vec::new();
    let read = fs::File::open(path).and_then(|file| file.take(MAX_DLL).read_to_end(&mut data));
    read.is_ok()
        && data
            .windows(XCR0_MARKER.len())
            .any(|window| window == XCR0_MARKER)
}

/// What the game needs, from `PINGU_VBS20` when the user set it (as pingu-hook reads it) and
/// otherwise from its artifact.dll, with a remark for the note.
fn hiding(sys: &Sys, mode: GameMode, artifact: Option<&Path>) -> (Hiding, Option<String>) {
    if mode != GameMode::Artifact {
        return (Hiding::NotNeeded, None);
    }
    match sys.env("PINGU_VBS20") {
        Some("1") => {
            return (
                Hiding::Needed,
                Some("PINGU_VBS20=1 forces XCR0 = 7.".into()),
            );
        }
        Some("0") => {
            return (
                Hiding::NotNeeded,
                Some("PINGU_VBS20=0 turns XCR0 = 7 off.".into()),
            );
        }
        _ => {}
    }
    if artifact.is_some_and(asks_for_xcr0) {
        (
            Hiding::Needed,
            Some("It carries the VBS.cmd check, so it needs real XCR0 = 7.".into()),
        )
    } else {
        (Hiding::NotNeeded, None)
    }
}

/// Directories that may hold the game, most specific first.
pub fn game_dirs(sys: &Sys, command: &[String]) -> Vec<PathBuf> {
    let mut candidates: Vec<PathBuf> = ["STEAM_COMPAT_INSTALL_PATH", "GAMEDIR"]
        .iter()
        .filter_map(|key| sys.env_path(key))
        .collect();
    for argument in command {
        let path = Path::new(argument);
        let is_exe = path
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("exe"));
        if is_exe
            && path.is_file()
            && let Some(parent) = path.parent()
        {
            candidates.push(parent.to_path_buf());
            // A launcher stub such as steam/PBZ.exe sits beside the tree of the real game.
            candidates.push(parent.join("../platform"));
        }
    }
    // The working directory is only a fallback; Lutris and Steam normally start in the game
    // directory, but anything else may be an unrelated tree. The home directory and / say nothing.
    if candidates.is_empty() {
        let home = sys.env_path("HOME");
        if sys.cwd != Path::new("/") && Some(&sys.cwd) != home.as_ref() {
            candidates.push(sys.cwd.clone());
        }
    }

    let mut result: Vec<PathBuf> = Vec::new();
    for candidate in candidates {
        let Ok(resolved) = fs::canonicalize(&candidate) else {
            continue;
        };
        if resolved.is_dir() && !result.iter().any(|known| resolved.starts_with(known)) {
            result.push(resolved);
        }
    }
    result
}

/// Breadth first and case-insensitive; directory symlinks are not followed.
pub fn find_artifact(root: &Path) -> Option<PathBuf> {
    let mut queue = VecDeque::from([(root.to_path_buf(), 0usize)]);
    let mut seen = 0usize;
    while let Some((directory, depth)) = queue.pop_front() {
        let Ok(entries) = fs::read_dir(&directory) else {
            continue;
        };
        for entry in entries.flatten() {
            seen += 1;
            if seen > MAX_ENTRIES {
                return None;
            }
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            if kind.is_dir() {
                if depth < MAX_DEPTH {
                    queue.push_back((entry.path(), depth + 1));
                }
            } else if entry
                .file_name()
                .to_string_lossy()
                .eq_ignore_ascii_case(ARTIFACT)
            {
                return Some(entry.path());
            }
        }
    }
    None
}

pub fn detect(sys: &Sys, command: &[String], setting: ModeSetting) -> Detection {
    // Opened on its own there is no game to scan, so show the full requirements.
    if command.is_empty() {
        let (mode, note) = match setting {
            ModeSetting::Auto => (
                GameMode::Artifact,
                "no command was given, so Artifact mode is assumed.",
            ),
            ModeSetting::Artifact => (GameMode::Artifact, "forced with --mode artifact."),
            ModeSetting::Legacy => (GameMode::Legacy, "forced with --mode legacy."),
        };
        return Detection {
            mode,
            hiding: Hiding::Unspecified,
            note: note.into(),
        };
    }
    if setting == ModeSetting::Legacy {
        return Detection {
            mode: GameMode::Legacy,
            hiding: Hiding::NotNeeded,
            note: "forced with --mode legacy.".into(),
        };
    }
    let dirs = game_dirs(sys, command);
    let found = dirs.iter().find_map(|directory| find_artifact(directory));
    // --mode artifact only skips the decision; the artifact.dll still tells what the game needs.
    let mode = if setting == ModeSetting::Artifact || found.is_some() {
        GameMode::Artifact
    } else {
        GameMode::Legacy
    };
    let note = match (&found, setting) {
        (_, ModeSetting::Artifact) => "forced with --mode artifact.".to_string(),
        (Some(found), _) => format!("artifact.dll found at {}.", found.display()),
        (None, _) if dirs.is_empty() => {
            "no game directory could be determined, so artifact.dll was not looked for.".to_string()
        }
        (None, _) => {
            let list: Vec<String> = dirs
                .iter()
                .map(|directory| directory.display().to_string())
                .collect();
            format!("no artifact.dll in {}.", list.join(", "))
        }
    };
    let (hiding, remark) = hiding(sys, mode, found.as_deref());
    Detection {
        mode,
        hiding,
        note: match remark {
            Some(remark) => format!("{note} {remark}"),
            None => note,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_setting_parses() {
        assert_eq!("auto".parse(), Ok(ModeSetting::Auto));
        assert_eq!("artifact".parse(), Ok(ModeSetting::Artifact));
        assert_eq!("legacy".parse(), Ok(ModeSetting::Legacy));
        assert!("both".parse::<ModeSetting>().is_err());
    }
}
