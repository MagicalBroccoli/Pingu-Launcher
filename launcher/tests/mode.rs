mod common;

use std::fs;
use std::os::unix::fs::symlink;
use std::path::PathBuf;

use pingu_launcher::mode::{self, GameMode, Hiding, ModeSetting};

use common::Fixture;

/// What VBS 2.0 releases of artifact.dll show when XCR0 is not 7.
const VBS_CHECK: &[u8] =
    b"RFLAGS not equalRun specifically the included VBS.cmd and restart before launching the game";
/// The C runtime in every artifact.dll: `xor ecx, ecx; xgetbv; shl rdx, 32`.
const XGETBV: &[u8] = b"\x31\xc9\x0f\x01\xd0\x48\xc1\xe2\x20";

fn words(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| item.to_string()).collect()
}

fn game_dir(fixture: &Fixture, name: &str) -> PathBuf {
    let dir = fixture.root.join("games").join(name);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// A game directory with an artifact.dll that holds `content` between other bytes.
fn game_with_dll(fixture: &mut Fixture, name: &str, content: &[u8]) -> PathBuf {
    let dir = game_dir(fixture, name);
    let mut dll = b"MZ\x90\x00 header ".to_vec();
    dll.extend_from_slice(content);
    dll.extend_from_slice(b" trailer");
    fs::write(dir.join("artifact.dll"), dll).unwrap();
    fixture.set_env("GAMEDIR", &dir.to_string_lossy());
    dir
}

fn detect(fixture: &Fixture, command: &[&str]) -> mode::Detection {
    let command: Vec<String> = command.iter().map(|part| part.to_string()).collect();
    mode::detect(&fixture.sys, &command, ModeSetting::Auto)
}

#[test]
fn artifact_dll_anywhere_below_the_game_dir_selects_artifact_mode() {
    let mut fixture = Fixture::healthy("mode-found");
    let dir = game_dir(&fixture, "found");
    fs::create_dir_all(dir.join("Binaries/Win64")).unwrap();
    fs::write(dir.join("Binaries/Win64/Artifact.DLL"), "").unwrap();
    fixture.set_env("STEAM_COMPAT_INSTALL_PATH", &dir.to_string_lossy());

    let detection = detect(&fixture, &["reaper"]);
    assert_eq!(detection.mode, GameMode::Artifact);
    assert!(
        detection.note.contains("Artifact.DLL"),
        "{}",
        detection.note
    );
}

#[test]
fn no_artifact_dll_means_legacy_mode() {
    let mut fixture = Fixture::healthy("mode-missing");
    let dir = game_dir(&fixture, "plain");
    fs::write(dir.join("game.exe"), "").unwrap();
    fixture.set_env("GAMEDIR", &dir.to_string_lossy());

    let detection = detect(&fixture, &["umu-run"]);
    assert_eq!(detection.mode, GameMode::Legacy);
    assert!(
        detection.note.contains("no artifact.dll in"),
        "{}",
        detection.note
    );
}

#[test]
fn without_any_game_directory_the_mode_is_legacy() {
    let mut fixture = Fixture::healthy("mode-unknown");
    // Started from the home directory, which says nothing about the game.
    let home = fixture.root.join("home/user");
    fs::create_dir_all(&home).unwrap();
    fs::write(home.join("artifact.dll"), "").unwrap();
    fixture.set_env("HOME", &home.to_string_lossy());

    let detection = detect(&fixture, &["umu-run"]);
    assert_eq!(detection.mode, GameMode::Legacy);
    assert!(
        detection.note.contains("no game directory"),
        "{}",
        detection.note
    );
}

#[test]
fn the_window_without_a_command_assumes_artifact_mode() {
    let fixture = Fixture::healthy("mode-no-command");
    let detection = detect(&fixture, &[]);
    assert_eq!(detection.mode, GameMode::Artifact);
    assert_eq!(detection.hiding, Hiding::Unspecified);
    assert!(detection.note.contains("no command"), "{}", detection.note);
}

#[test]
fn an_artifact_dll_with_the_vbs_check_needs_avx512_hidden() {
    let mut fixture = Fixture::healthy("mode-vbs2");
    game_with_dll(&mut fixture, "vbs2", VBS_CHECK);
    let detection = detect(&fixture, &["umu-run"]);
    assert_eq!(detection.mode, GameMode::Artifact);
    assert_eq!(detection.hiding, Hiding::Needed);
    assert!(
        detection.note.contains("VBS.cmd check"),
        "{}",
        detection.note
    );
}

#[test]
fn the_check_is_found_at_the_edges_of_the_file() {
    const MARKER: &[u8] = b"Run specifically the included VBS.cmd";
    let mut fixture = Fixture::healthy("mode-vbs2-edges");
    let dir = game_with_dll(&mut fixture, "edges", b"");
    let hiding = |content: &[u8]| {
        fs::write(dir.join("artifact.dll"), content).unwrap();
        detect(&fixture, &["umu-run"]).hiding
    };
    assert_eq!(hiding(MARKER), Hiding::Needed);
    assert_eq!(hiding(&[b"x", MARKER].concat()), Hiding::Needed);
    assert_eq!(hiding(&[MARKER, b"x"].concat()), Hiding::Needed);
    // One byte short of the message is no match.
    assert_eq!(hiding(&MARKER[1..]), Hiding::NotNeeded);
    assert_eq!(hiding(&MARKER[..MARKER.len() - 1]), Hiding::NotNeeded);
}

#[test]
fn xgetbv_alone_says_nothing_because_every_artifact_dll_has_it() {
    let mut fixture = Fixture::healthy("mode-xgetbv");
    game_with_dll(&mut fixture, "older", XGETBV);
    let detection = detect(&fixture, &["umu-run"]);
    assert_eq!(detection.mode, GameMode::Artifact);
    assert_eq!(detection.hiding, Hiding::NotNeeded);
}

#[test]
fn an_unreadable_artifact_dll_needs_nothing() {
    let mut fixture = Fixture::healthy("mode-unreadable");
    let dir = game_dir(&fixture, "dangling");
    symlink(dir.join("gone"), dir.join("artifact.dll")).unwrap();
    fixture.set_env("GAMEDIR", &dir.to_string_lossy());
    let detection = detect(&fixture, &["umu-run"]);
    assert_eq!(detection.mode, GameMode::Artifact);
    assert_eq!(detection.hiding, Hiding::NotNeeded);
}

#[test]
fn an_explicit_mode_still_reads_the_artifact_dll() {
    let mut fixture = Fixture::healthy("mode-forced-dll");
    game_with_dll(&mut fixture, "vbs2", VBS_CHECK);
    let command = words(&["umu-run"]);
    let artifact = mode::detect(&fixture.sys, &command, ModeSetting::Artifact);
    assert_eq!(
        (artifact.mode, artifact.hiding),
        (GameMode::Artifact, Hiding::Needed)
    );
    assert!(
        artifact.note.contains("--mode artifact"),
        "{}",
        artifact.note
    );
    // Legacy mode has no use for it.
    let legacy = mode::detect(&fixture.sys, &command, ModeSetting::Legacy);
    assert_eq!(
        (legacy.mode, legacy.hiding),
        (GameMode::Legacy, Hiding::NotNeeded)
    );

    // Forced without an artifact.dll there is nothing that asks for it.
    let plain = game_dir(&fixture, "plain");
    fixture.set_env("GAMEDIR", &plain.to_string_lossy());
    let artifact = mode::detect(&fixture.sys, &command, ModeSetting::Artifact);
    assert_eq!(
        (artifact.mode, artifact.hiding),
        (GameMode::Artifact, Hiding::NotNeeded)
    );

    // Without a command only the mode is forced; nothing is known about the game.
    let none = mode::detect(&fixture.sys, &[], ModeSetting::Legacy);
    assert_eq!(
        (none.mode, none.hiding),
        (GameMode::Legacy, Hiding::Unspecified)
    );
}

#[test]
fn pingu_vbs20_overrides_what_the_artifact_dll_says() {
    let mut fixture = Fixture::healthy("mode-vbs20");
    game_with_dll(&mut fixture, "vbs2", VBS_CHECK);
    fixture.set_env("PINGU_VBS20", "0");
    let off = detect(&fixture, &["umu-run"]);
    assert_eq!(off.hiding, Hiding::NotNeeded);
    assert!(off.note.contains("PINGU_VBS20=0"), "{}", off.note);
    // Any other value is not an override.
    fixture.set_env("PINGU_VBS20", "maybe");
    assert_eq!(detect(&fixture, &["umu-run"]).hiding, Hiding::Needed);

    let mut fixture = Fixture::healthy("mode-vbs20-on");
    game_with_dll(&mut fixture, "older", XGETBV);
    fixture.set_env("PINGU_VBS20", "1");
    let on = detect(&fixture, &["umu-run"]);
    assert_eq!(on.hiding, Hiding::Needed);
    assert!(on.note.contains("PINGU_VBS20=1"), "{}", on.note);

    // Without an artifact.dll the game runs in Legacy mode, which has no use for it.
    let mut fixture = Fixture::healthy("mode-vbs20-legacy");
    let plain = game_dir(&fixture, "plain");
    fixture.set_env("GAMEDIR", &plain.to_string_lossy());
    fixture.set_env("PINGU_VBS20", "1");
    let legacy = detect(&fixture, &["umu-run"]);
    assert_eq!(
        (legacy.mode, legacy.hiding),
        (GameMode::Legacy, Hiding::NotNeeded)
    );
}

#[test]
fn a_launcher_stub_finds_the_artifact_dll_of_the_tree_beside_it() {
    let fixture = Fixture::healthy("mode-stub");
    let game = game_dir(&fixture, "stub-game");
    fs::create_dir_all(game.join("steam")).unwrap();
    fs::create_dir_all(game.join("platform/steam")).unwrap();
    fs::write(game.join("steam/Stub.exe"), "").unwrap();
    let mut dll = b"MZ".to_vec();
    dll.extend(VBS_CHECK);
    fs::write(game.join("platform/steam/artifact.dll"), dll).unwrap();

    let stub = game.join("steam/Stub.exe").to_string_lossy().into_owned();
    let detection = detect(&fixture, &["umu-run", &stub]);
    assert_eq!(detection.mode, GameMode::Artifact);
    assert_eq!(detection.hiding, Hiding::Needed);
    assert!(
        detection.note.contains("platform/steam/artifact.dll"),
        "{}",
        detection.note
    );
}

#[test]
fn executable_argument_and_working_directory_are_searched() {
    let mut fixture = Fixture::healthy("mode-sources");
    let exe_dir = game_dir(&fixture, "by-exe");
    fs::write(exe_dir.join("artifact.dll"), "").unwrap();
    fs::write(exe_dir.join("Game.EXE"), "").unwrap();
    let exe = exe_dir.join("Game.EXE").to_string_lossy().into_owned();
    assert_eq!(
        detect(&fixture, &["umu-run", &exe]).mode,
        GameMode::Artifact
    );

    let cwd = game_dir(&fixture, "by-cwd");
    fs::write(cwd.join("artifact.dll"), "").unwrap();
    fixture.sys.cwd = cwd;
    assert_eq!(detect(&fixture, &["umu-run"]).mode, GameMode::Artifact);
}

#[test]
fn working_directory_is_only_a_fallback() {
    let mut fixture = Fixture::healthy("mode-cwd");
    let cwd = game_dir(&fixture, "unrelated-cwd");
    fs::write(cwd.join("artifact.dll"), "").unwrap();
    fixture.sys.cwd = cwd;
    let plain = game_dir(&fixture, "plain-game");
    fixture.set_env("STEAM_COMPAT_INSTALL_PATH", &plain.to_string_lossy());
    assert_eq!(detect(&fixture, &["reaper"]).mode, GameMode::Legacy);
}

#[test]
fn every_explicit_directory_is_searched() {
    let mut fixture = Fixture::healthy("mode-order");
    let install = game_dir(&fixture, "install");
    let other = game_dir(&fixture, "other");
    fs::write(other.join("artifact.dll"), "").unwrap();
    fixture.set_env("STEAM_COMPAT_INSTALL_PATH", &install.to_string_lossy());
    fixture.set_env("GAMEDIR", &other.to_string_lossy());
    assert_eq!(detect(&fixture, &["reaper"]).mode, GameMode::Artifact);
}

#[test]
fn explicit_mode_skips_the_scan() {
    let mut fixture = Fixture::healthy("mode-forced");
    let dir = game_dir(&fixture, "forced");
    fs::write(dir.join("artifact.dll"), "").unwrap();
    fixture.set_env("GAMEDIR", &dir.to_string_lossy());
    let forced = mode::detect(&fixture.sys, &[], ModeSetting::Legacy);
    assert_eq!(forced.mode, GameMode::Legacy);
    assert!(forced.note.contains("--mode legacy"));
    assert_eq!(
        mode::detect(&fixture.sys, &[], ModeSetting::Artifact).mode,
        GameMode::Artifact
    );
}

#[test]
fn the_scan_is_bounded_and_ignores_symlinked_directories() {
    let mut fixture = Fixture::healthy("mode-limits");
    let dir = game_dir(&fixture, "deep");
    let mut deep = dir.clone();
    for _ in 0..9 {
        deep.push("d");
    }
    fs::create_dir_all(&deep).unwrap();
    fs::write(deep.join("artifact.dll"), "").unwrap();
    fixture.set_env("GAMEDIR", &dir.to_string_lossy());
    assert_eq!(detect(&fixture, &["x"]).mode, GameMode::Legacy);

    let shallow = game_dir(&fixture, "shallow");
    let mut near = shallow.clone();
    for _ in 0..8 {
        near.push("d");
    }
    fs::create_dir_all(&near).unwrap();
    fs::write(near.join("artifact.dll"), "").unwrap();
    fixture.set_env("GAMEDIR", &shallow.to_string_lossy());
    assert_eq!(detect(&fixture, &["x"]).mode, GameMode::Artifact);

    let outside = game_dir(&fixture, "outside");
    fs::write(outside.join("artifact.dll"), "").unwrap();
    let linked = game_dir(&fixture, "linked");
    symlink(&outside, linked.join("elsewhere")).unwrap();
    fixture.set_env("GAMEDIR", &linked.to_string_lossy());
    assert_eq!(detect(&fixture, &["x"]).mode, GameMode::Legacy);
}
