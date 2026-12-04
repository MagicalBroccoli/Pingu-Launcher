//! The launcher updating itself against a local HTTP server that plays GitHub's release pages: a
//! start only looks for a newer release once the user allowed it, and only an explicit request
//! replaces the binary.

mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;

use pingu_launcher::checks::{Action, Notice, Status};
use pingu_launcher::cli::Tool;
use pingu_launcher::github::{Failure, Update};
use pingu_launcher::selfupdate::{self, Outcome, UpdateChecks, VERSION};
use pingu_launcher::tools;
use sha2::{Digest, Sha256};

use common::{Fixture, Reply, Server, closed_port};

const REPOSITORY: &str = "MagicalBroccoli/Pingu-Launcher";
/// Stand-ins for executables: the marker is how a build carries its version.
const RUNNING_BINARY: &str = concat!(
    "\x7fELF the running launcher\0pingu-launcher-version=",
    env!("CARGO_PKG_VERSION"),
    "\0"
);
const NEW_BINARY: &[u8] = b"\x7fELF the new launcher\0pingu-launcher-version=999.0.0\0";
/// A release that is newer than any this crate will ever be.
const NEWER: &str = "v999.0.0";

fn running() -> String {
    format!("v{VERSION}")
}

fn latest_path() -> String {
    format!("/{REPOSITORY}/releases/latest")
}

fn asset(tag: &str) -> String {
    format!(
        "pingu-launcher-{}-{}",
        tag.trim_start_matches('v'),
        std::env::consts::ARCH
    )
}

fn exe(fixture: &Fixture) -> std::path::PathBuf {
    fixture.root.join("install/pingu-launcher")
}

/// A machine that reaches the server, with the launcher binary in a directory of its own and the
/// update checks allowed.
fn online(name: &str) -> (Fixture, Server) {
    let mut fixture = Fixture::healthy(name);
    fixture.update_checks(true);
    let server = Server::start();
    fixture.sys.github_url = server.url.clone();
    fixture.write("install/pingu-launcher", RUNNING_BINARY);
    fs::set_permissions(exe(&fixture), fs::Permissions::from_mode(0o750)).unwrap();
    fixture.sys.exe = exe(&fixture);
    (fixture, server)
}

fn checksum(data: &[u8]) -> String {
    let hash: String = Sha256::digest(data)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("{hash}  file\n")
}

/// Makes `binary` the latest release `tag`, with `checksums` as its checksum file. The downloads
/// redirect to another path, as GitHub does to its CDN.
fn publish_with(server: &Server, tag: &str, binary: &[u8], checksums: &str) {
    server.set(
        &latest_path(),
        Reply::Redirect(format!("/{REPOSITORY}/releases/tag/{tag}")),
    );
    for (name, body) in [
        (asset(tag), binary.to_vec()),
        (
            format!("{}.sha256", asset(tag)),
            checksums.as_bytes().to_vec(),
        ),
    ] {
        server.set(
            &format!("/{REPOSITORY}/releases/download/{tag}/{name}"),
            Reply::Redirect(format!("/cdn/{tag}/{name}")),
        );
        server.set(&format!("/cdn/{tag}/{name}"), Reply::Body(body));
    }
}

fn publish(server: &Server, tag: &str, binary: &[u8]) {
    publish_with(server, tag, binary, &checksum(binary));
}

fn installed(fixture: &Fixture) -> Vec<u8> {
    fs::read(exe(fixture)).unwrap()
}

fn card(fixture: &Fixture) -> Option<pingu_launcher::checks::Check> {
    fixture
        .report()
        .checks
        .into_iter()
        .find(|check| check.title == selfupdate::TITLE)
}

/// What the launcher wrote about releases of itself.
fn record(fixture: &Fixture) -> String {
    fs::read_to_string(fixture.home.launcher_record()).unwrap_or_default()
}

#[test]
fn a_start_records_a_newer_release_without_installing_it() {
    let (fixture, server) = online("self-offer");
    publish(&server, NEWER, NEW_BINARY);
    assert_eq!(
        selfupdate::available_update(&fixture.sys, &fixture.home),
        None
    );
    assert!(card(&fixture).is_none());

    selfupdate::look_for_update(&fixture.sys, &fixture.home);

    // Only the page of the latest release was asked; the binary is as it was.
    assert_eq!(server.requests(), [latest_path()]);
    assert_eq!(installed(&fixture), RUNNING_BINARY.as_bytes());
    assert_eq!(
        selfupdate::available_update(&fixture.sys, &fixture.home),
        Some(Update {
            installed: running(),
            latest: NEWER.into()
        })
    );

    // The report offers it on a card, which still counts as ready and forces nothing. The notice
    // is what opens the window when a game is started.
    let report = fixture.report();
    assert!(report.ok());
    assert_eq!(
        report.notice,
        Some(Notice::Update(Update {
            installed: running(),
            latest: NEWER.into()
        }))
    );
    let card = card(&fixture).unwrap();
    assert_eq!(card.status, Status::Ok);
    assert!(
        card.detail.contains("An update is available: v999.0.0"),
        "{}",
        card.detail
    );
    assert_eq!(card.action, Some(Action::UpdateLauncher));
    assert_eq!(card.action_label, "Update");
    assert!(card.fix.ends_with(" self-update"), "{}", card.fix);
    // Building the report never talks to the network.
    assert_eq!(server.requests().len(), 1);
}

#[test]
fn a_lookup_is_repeated_only_after_a_while() {
    let (fixture, server) = online("self-throttle");
    publish(&server, NEWER, NEW_BINARY);
    for _ in 0..3 {
        selfupdate::look_for_update(&fixture.sys, &fixture.home);
    }
    assert_eq!(server.requests().len(), 1);

    // A record from long ago is checked again.
    fixture.write_data(
        "launcher.json",
        r#"{"check_for_updates": true, "latest": "v0.0.1", "checked": 0}"#,
    );
    assert_eq!(
        selfupdate::available_update(&fixture.sys, &fixture.home),
        None
    );
    selfupdate::look_for_update(&fixture.sys, &fixture.home);
    assert_eq!(server.requests().len(), 2);
    assert!(selfupdate::available_update(&fixture.sys, &fixture.home).is_some());
}

#[test]
fn the_running_or_an_older_release_is_no_update() {
    let (fixture, server) = online("self-current");
    for tag in [running(), "v0.0.1".to_string()] {
        publish(&server, &tag, NEW_BINARY);
        fixture.update_checks(true);
        selfupdate::look_for_update(&fixture.sys, &fixture.home);
        assert_eq!(
            selfupdate::available_update(&fixture.sys, &fixture.home),
            None,
            "{tag}"
        );
        assert!(card(&fixture).is_none(), "{tag}");
    }
}

#[test]
fn an_unreachable_or_refusing_github_is_ignored_by_a_start() {
    let (mut fixture, server) = online("self-offline");
    server.set(&latest_path(), Reply::Status(403));
    selfupdate::look_for_update(&fixture.sys, &fixture.home);
    fixture.sys.github_url = closed_port();
    selfupdate::look_for_update(&fixture.sys, &fixture.home);
    assert!(!record(&fixture).contains("latest"));
    assert_eq!(
        selfupdate::available_update(&fixture.sys, &fixture.home),
        None
    );

    // An offer from an earlier start stays.
    fixture.write_data(
        "launcher.json",
        &format!(r#"{{"check_for_updates": true, "latest": "{NEWER}", "checked": 0}}"#),
    );
    selfupdate::look_for_update(&fixture.sys, &fixture.home);
    assert!(selfupdate::available_update(&fixture.sys, &fixture.home).is_some());
}

#[test]
fn only_a_request_replaces_the_binary() {
    let (fixture, server) = online("self-install");
    publish(&server, NEWER, NEW_BINARY);
    selfupdate::look_for_update(&fixture.sys, &fixture.home);
    assert_eq!(installed(&fixture), RUNNING_BINARY.as_bytes());

    let outcome = selfupdate::refresh(&fixture.sys, &fixture.home).unwrap();
    assert_eq!(
        outcome,
        Outcome {
            tag: NEWER.into(),
            previous: running(),
            changed: true,
        }
    );
    assert_eq!(
        outcome.describe(),
        format!(
            "Updated Pingu Launcher from {} to v999.0.0. Start it again to use the new version.",
            running()
        )
    );
    assert_eq!(installed(&fixture), NEW_BINARY);
    let mode = fs::metadata(exe(&fixture)).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o750);

    // The lookup of the start, then the lookup, the binary and the checksum, each through the CDN.
    let name = asset(NEWER);
    let download = format!("/{REPOSITORY}/releases/download/{NEWER}/{name}");
    assert_eq!(
        server.requests()[1..],
        [
            latest_path(),
            download.clone(),
            format!("/cdn/{NEWER}/{name}"),
            format!("{download}.sha256"),
            format!("/cdn/{NEWER}/{name}.sha256"),
        ]
    );
    // Nothing is left of the transfer, and the offer is gone although this process is the old one.
    let files: Vec<_> = fs::read_dir(exe(&fixture).parent().unwrap())
        .unwrap()
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(files, ["pingu-launcher"]);
    assert_eq!(
        selfupdate::available_update(&fixture.sys, &fixture.home),
        None
    );
    assert!(card(&fixture).is_none());
    // The window no longer opens for it at the next start.
    assert_eq!(fixture.report().notice, None);
}

#[test]
fn a_release_that_is_not_newer_is_never_installed() {
    let (fixture, server) = online("self-no-downgrade");
    for tag in [running(), "v0.0.1".to_string()] {
        publish(&server, &tag, NEW_BINARY);
        let outcome = selfupdate::refresh(&fixture.sys, &fixture.home).unwrap();
        assert!(!outcome.changed, "{tag}");
        assert_eq!(
            outcome.describe(),
            format!("Pingu Launcher {} is the latest release.", running())
        );
        assert_eq!(installed(&fixture), RUNNING_BINARY.as_bytes());
    }
    // Only the pages of the latest release were asked, never a download.
    assert_eq!(server.requests(), [latest_path(), latest_path()]);
}

#[test]
fn the_installed_file_decides_whether_an_offer_stands() {
    let (fixture, _) = online("self-file-version");
    fixture.write_data(
        "launcher.json",
        &format!(r#"{{"check_for_updates": true, "latest": "{NEWER}", "checked": 0}}"#),
    );
    let offer = |content: &str| {
        fixture.write("install/pingu-launcher", content);
        selfupdate::available_update(&fixture.sys, &fixture.home)
    };
    // A copy of the launcher that is an older version, whatever else shares the data directory.
    assert!(offer("\x7fELF old\0pingu-launcher-version=0.0.1\0").is_some());
    // The file was replaced with the release, by another process or by this one's own update,
    // although this process still is the old version.
    assert_eq!(offer("\x7fELF new\0pingu-launcher-version=999.0.0\0"), None);
    // A file without a usable version says nothing, so the offer stands.
    assert!(offer("\x7fELF unknown").is_some());
    assert!(offer("\x7fELF\0pingu-launcher-version=1.2.3").is_some());
}

#[test]
fn a_version_is_read_from_the_marker_of_any_build() {
    let (fixture, _) = online("self-marker");
    let read = |content: &[u8]| {
        fs::write(exe(&fixture), content).unwrap();
        selfupdate::binary_version(&exe(&fixture))
    };
    assert_eq!(
        read(b"\x7fELF\0pingu-launcher-version=1.2.3\0tail").as_deref(),
        Some("1.2.3")
    );
    // The text of the search itself and anything that is no complete version do not count.
    let noise = b"pingu-launcher-version= pingu-launcher-version=x\0 pingu-launcher-version=1.2\0";
    assert_eq!(read(noise).as_deref(), Some("1.2"));
    assert_eq!(read(b"pingu-launcher-version=1.2.3"), None);
    assert_eq!(read(b"nothing here"), None);
    fs::remove_file(exe(&fixture)).unwrap();
    assert_eq!(selfupdate::binary_version(&exe(&fixture)), None);
}

#[test]
fn a_request_withdraws_an_offer_that_is_gone() {
    let (fixture, server) = online("self-withdrawn");
    fixture.write_data(
        "launcher.json",
        &format!(r#"{{"check_for_updates": true, "latest": "{NEWER}", "checked": 0}}"#),
    );
    assert!(selfupdate::available_update(&fixture.sys, &fixture.home).is_some());
    // The release was pulled, so the latest one is the running one again.
    publish(&server, &running(), NEW_BINARY);
    selfupdate::refresh(&fixture.sys, &fixture.home).unwrap();
    assert_eq!(
        selfupdate::available_update(&fixture.sys, &fixture.home),
        None
    );
}

#[test]
fn a_binary_that_does_not_match_its_checksum_is_refused() {
    let (fixture, server) = online("self-bad-checksum");
    publish_with(
        &server,
        NEWER,
        NEW_BINARY,
        &checksum(b"\x7fELF another file"),
    );
    let failure = selfupdate::refresh(&fixture.sys, &fixture.home).unwrap_err();
    assert!(
        matches!(&failure, Failure::Local(text) if text.contains("does not match its checksum")),
        "{failure:?}"
    );
    assert_eq!(installed(&fixture), RUNNING_BINARY.as_bytes());
    assert!(!record(&fixture).contains("latest"));
}

#[test]
fn an_unusable_checksum_file_is_refused() {
    let (fixture, server) = online("self-no-checksum");
    publish_with(&server, NEWER, NEW_BINARY, "<html>not found</html>");
    let failure = selfupdate::refresh(&fixture.sys, &fixture.home).unwrap_err();
    assert!(
        matches!(&failure, Failure::Local(text) if text.contains("checksum file")),
        "{failure:?}"
    );
    assert_eq!(installed(&fixture), RUNNING_BINARY.as_bytes());
}

#[test]
fn a_download_that_is_no_executable_is_refused() {
    let (fixture, server) = online("self-not-elf");
    publish(&server, NEWER, b"<html>sign in</html>");
    let failure = selfupdate::refresh(&fixture.sys, &fixture.home).unwrap_err();
    assert!(
        matches!(&failure, Failure::Local(text) if text.contains("not an executable")),
        "{failure:?}"
    );
    assert_eq!(installed(&fixture), RUNNING_BINARY.as_bytes());
}

#[test]
fn a_release_without_its_files_keeps_the_binary() {
    let (fixture, server) = online("self-no-files");
    server.set(
        &latest_path(),
        Reply::Redirect(format!("/{REPOSITORY}/releases/tag/{NEWER}")),
    );
    let failure = selfupdate::refresh(&fixture.sys, &fixture.home).unwrap_err();
    assert!(
        matches!(&failure, Failure::Network(text) if text.contains("404")),
        "{failure:?}"
    );

    // The binary is there, its checksum is not.
    let name = asset(NEWER);
    server.set(
        &format!("/{REPOSITORY}/releases/download/{NEWER}/{name}"),
        Reply::Body(NEW_BINARY.to_vec()),
    );
    let failure = selfupdate::refresh(&fixture.sys, &fixture.home).unwrap_err();
    assert!(
        matches!(&failure, Failure::Network(text) if text.contains("404")),
        "{failure:?}"
    );
    assert_eq!(installed(&fixture), RUNNING_BINARY.as_bytes());
}

#[test]
fn a_request_reports_an_unreachable_refusing_or_odd_github() {
    let (mut fixture, server) = online("self-request-fails");
    server.set(&latest_path(), Reply::Status(403));
    let refused = selfupdate::refresh(&fixture.sys, &fixture.home).unwrap_err();
    assert!(
        matches!(&refused, Failure::Network(text) if text.contains("403")),
        "{refused:?}"
    );

    // A release whose tag is no version number cannot be compared.
    server.set(
        &latest_path(),
        Reply::Redirect(format!("/{REPOSITORY}/releases/tag/nightly")),
    );
    let odd = selfupdate::refresh(&fixture.sys, &fixture.home).unwrap_err();
    assert!(odd.to_string().contains("no version number"), "{odd}");

    fixture.sys.github_url = closed_port();
    let unreachable = selfupdate::refresh(&fixture.sys, &fixture.home).unwrap_err();
    assert!(
        unreachable
            .to_string()
            .contains("Cannot look up the latest Pingu Launcher release"),
        "{unreachable}"
    );
    assert_eq!(installed(&fixture), RUNNING_BINARY.as_bytes());
}

#[test]
fn a_binary_in_an_unwritable_place_is_reported() {
    let (mut fixture, server) = online("self-unwritable");
    publish(&server, NEWER, NEW_BINARY);
    // The directory of the binary cannot be created below a regular file.
    let blocker = fixture.root.join("blocker");
    fs::write(&blocker, "x").unwrap();
    fixture.sys.exe = blocker.join("pingu-launcher");
    // Root would not help below a regular file, so no password is asked for.
    assert!(!selfupdate::needs_root(&fixture.sys));
    let failure = selfupdate::refresh(&fixture.sys, &fixture.home).unwrap_err();
    assert!(
        matches!(&failure, Failure::Local(text) if text.contains("Cannot replace")),
        "{failure:?}"
    );
    assert!(!record(&fixture).contains("latest"));
}

fn is_root() -> bool {
    // SAFETY: only reads the effective user id.
    unsafe { libc::geteuid() == 0 }
}

fn set_directory_mode(fixture: &Fixture, mode: u32) {
    let directory = exe(fixture).parent().unwrap().to_path_buf();
    fs::set_permissions(directory, fs::Permissions::from_mode(mode)).unwrap();
}

/// A pkexec that notes what it was asked to run and then exits with `code`.
fn fake_pkexec(fixture: &Fixture, code: i32) {
    fixture.script(
        "bin/pkexec",
        &format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" >> {}/pkexec.args\necho prompted\nexit {code}\n",
            fixture.root.display()
        ),
    );
}

fn pkexec_arguments(fixture: &Fixture) -> Vec<String> {
    fs::read_to_string(fixture.root.join("pkexec.args"))
        .unwrap_or_default()
        .lines()
        .map(str::to_string)
        .collect()
}

/// Runs the window's update and returns its result with the lines it showed.
fn update_in_window(fixture: &Fixture) -> (Result<(), String>, Vec<String>) {
    let lines = std::sync::Mutex::new(Vec::new());
    let result = selfupdate::update_with_prompt(&fixture.sys, &fixture.home, &|line| {
        lines.lock().unwrap().push(line.to_string());
    });
    (result, lines.into_inner().unwrap())
}

#[test]
fn a_binary_in_a_directory_the_user_cannot_write_needs_root() {
    if is_root() {
        return;
    }
    let (fixture, server) = online("self-needs-root");
    publish(&server, NEWER, NEW_BINARY);
    assert!(!selfupdate::needs_root(&fixture.sys));
    assert!(!selfupdate::update_command(&fixture.sys).starts_with("sudo "));

    set_directory_mode(&fixture, 0o555);
    let needs_root = selfupdate::needs_root(&fixture.sys);
    let command = selfupdate::update_command(&fixture.sys);
    let failure = selfupdate::refresh(&fixture.sys, &fixture.home);
    set_directory_mode(&fixture, 0o755);

    assert!(needs_root);
    assert!(command.starts_with("sudo "), "{command}");
    let failure = failure.unwrap_err();
    assert!(
        matches!(&failure, Failure::Local(text) if text.contains("cannot write") && text.contains(&command)),
        "{failure:?}"
    );
    // Nothing was asked of GitHub or replaced.
    assert!(server.requests().is_empty());
    assert_eq!(installed(&fixture), RUNNING_BINARY.as_bytes());
}

#[test]
fn root_updates_without_recording_anything() {
    let (fixture, server) = online("self-as-root");
    publish(&server, NEWER, NEW_BINARY);
    let outcome = selfupdate::refresh_as_root(&fixture.sys).unwrap();
    assert!(outcome.changed);
    assert_eq!(installed(&fixture), NEW_BINARY);
    // Root's data directory is not the user's, so the user's window withdraws the offer itself.
    assert!(!record(&fixture).contains("latest"));
}

#[test]
fn the_window_asks_pkexec_where_the_binary_needs_root() {
    if is_root() {
        return;
    }
    let (fixture, server) = online("self-prompt-root");
    publish(&server, NEWER, NEW_BINARY);
    selfupdate::look_for_update(&fixture.sys, &fixture.home);
    assert!(selfupdate::available_update(&fixture.sys, &fixture.home).is_some());
    // The stand-in does what the root process does: it puts the release in place of the binary.
    fs::write(fixture.root.join("release.bin"), NEW_BINARY).unwrap();
    fixture.script(
        "bin/pkexec",
        &format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" >> {0}/pkexec.args\ncat {0}/release.bin > \"$1\"\necho prompted\n",
            fixture.root.display()
        ),
    );

    set_directory_mode(&fixture, 0o555);
    let (result, lines) = update_in_window(&fixture);
    set_directory_mode(&fixture, 0o755);

    result.unwrap();
    let exe = exe(&fixture).to_string_lossy().into_owned();
    assert_eq!(pkexec_arguments(&fixture), [exe.as_str(), "self-update"]);
    assert_eq!(lines, ["prompted"]);
    // The root process does the download, and the offer ends because the file holds the release.
    assert_eq!(server.requests().len(), 1);
    assert_eq!(installed(&fixture), NEW_BINARY);
    assert_eq!(
        selfupdate::available_update(&fixture.sys, &fixture.home),
        None
    );
}

#[test]
fn a_refused_prompt_keeps_the_offer() {
    if is_root() {
        return;
    }
    let (fixture, server) = online("self-prompt-cancelled");
    publish(&server, NEWER, NEW_BINARY);
    selfupdate::look_for_update(&fixture.sys, &fixture.home);
    fake_pkexec(&fixture, 126);

    set_directory_mode(&fixture, 0o555);
    let (result, _) = update_in_window(&fixture);
    set_directory_mode(&fixture, 0o755);

    assert_eq!(result.unwrap_err(), "The authentication was cancelled.");
    assert!(selfupdate::available_update(&fixture.sys, &fixture.home).is_some());
    assert_eq!(installed(&fixture), RUNNING_BINARY.as_bytes());
}

/// An ostree image on which `module install` left the boot service's copy of the launcher.
fn with_boot_service_copy(fixture: &Fixture, copy: &str) {
    fixture.write("run/ostree-booted", "");
    fixture.write("var/lib/pingu-runtime/pingu-launcher", copy);
}

#[test]
fn the_window_refreshes_the_boot_services_copy_through_pkexec() {
    let (fixture, server) = online("self-prompt-copy");
    publish(&server, NEWER, NEW_BINARY);
    with_boot_service_copy(&fixture, "\x7fELF the old copy");
    fake_pkexec(&fixture, 0);

    let (result, lines) = update_in_window(&fixture);

    result.unwrap();
    // The user replaced the binary itself; only the root owned copy takes a password.
    assert_eq!(installed(&fixture), NEW_BINARY);
    assert!(lines[0].starts_with("Updated Pingu Launcher"), "{lines:?}");
    let exe = exe(&fixture).to_string_lossy().into_owned();
    assert_eq!(
        pkexec_arguments(&fixture),
        [exe.as_str(), "module", "refresh-launcher"]
    );
}

#[test]
fn a_current_copy_or_a_plain_machine_asks_for_no_password() {
    let (fixture, server) = online("self-prompt-none");
    publish(&server, NEWER, NEW_BINARY);
    fake_pkexec(&fixture, 0);
    // The copy of a machine that is not an ostree image is nobody's business.
    fixture.write(
        "var/lib/pingu-runtime/pingu-launcher",
        "\x7fELF the old copy",
    );
    update_in_window(&fixture).0.unwrap();
    assert!(pkexec_arguments(&fixture).is_empty());

    // An ostree image whose copy already is this binary.
    fixture.write("run/ostree-booted", "");
    fixture.write(
        "var/lib/pingu-runtime/pingu-launcher",
        std::str::from_utf8(NEW_BINARY).unwrap(),
    );
    update_in_window(&fixture).0.unwrap();
    assert!(pkexec_arguments(&fixture).is_empty());
}

#[test]
fn a_refused_prompt_for_the_copy_still_reports_the_update() {
    let (fixture, server) = online("self-prompt-copy-refused");
    publish(&server, NEWER, NEW_BINARY);
    with_boot_service_copy(&fixture, "\x7fELF the old copy");
    fake_pkexec(&fixture, 127);

    let (result, lines) = update_in_window(&fixture);

    let error = result.unwrap_err();
    assert!(
        error.contains("The launcher is updated, but the copy") && error.contains("polkit refused"),
        "{error}"
    );
    assert_eq!(installed(&fixture), NEW_BINARY);
    assert!(lines[0].starts_with("Updated Pingu Launcher"), "{lines:?}");
}

#[test]
fn refreshing_the_copy_without_root_names_the_command() {
    if is_root() {
        return;
    }
    let (fixture, _) = online("self-copy-tool");
    let error = tools::run(&fixture.sys, &fixture.home, Tool::RefreshLauncherCopy).unwrap_err();
    assert!(
        error.contains("sudo") && error.contains("module refresh-launcher"),
        "{error}"
    );
}

#[test]
fn nothing_contacts_github_until_the_user_allows_it() {
    let (fixture, server) = online("self-undecided");
    publish(&server, NEWER, NEW_BINARY);
    fixture.remove("data/launcher.json");
    assert_eq!(
        selfupdate::update_checks(&fixture.home),
        UpdateChecks::Undecided
    );

    selfupdate::look_for_update(&fixture.sys, &fixture.home);
    assert!(server.requests().is_empty());
    assert!(!fixture.home.launcher_record().exists());
    assert_eq!(
        selfupdate::available_update(&fixture.sys, &fixture.home),
        None
    );

    // The report asks on a card that counts as ready and forces nothing, but the window opens for
    // it when a game is started.
    let report = fixture.report();
    assert!(report.ok());
    assert_eq!(report.notice, Some(Notice::Question));
    let card = card(&fixture).unwrap();
    assert_eq!(card.status, Status::Ok);
    assert_eq!(card.action, Some(Action::AllowUpdateChecks));
    assert_eq!(card.action_label, "Allow");
    assert_eq!(card.secondary, Some(Action::DeclineUpdateChecks));
    assert_eq!(card.secondary_label, "No thanks");
    assert!(card.fix.ends_with(" update-check on"), "{}", card.fix);
    assert!(server.requests().is_empty());
}

#[test]
fn a_refusal_keeps_the_launcher_quiet_and_withdraws_an_offer() {
    let (fixture, server) = online("self-declined");
    publish(&server, NEWER, NEW_BINARY);
    selfupdate::look_for_update(&fixture.sys, &fixture.home);
    assert!(selfupdate::available_update(&fixture.sys, &fixture.home).is_some());
    assert_eq!(server.requests().len(), 1);

    let message = selfupdate::answer_update_checks(&fixture.sys, &fixture.home, false).unwrap();
    assert!(message.contains("are off"), "{message}");
    assert_eq!(selfupdate::update_checks(&fixture.home), UpdateChecks::Off);
    assert_eq!(
        selfupdate::available_update(&fixture.sys, &fixture.home),
        None
    );
    assert!(card(&fixture).is_none());
    assert_eq!(fixture.report().notice, None);

    // Not even a record from long ago makes a start ask again.
    fixture.write_data(
        "launcher.json",
        r#"{"check_for_updates": false, "checked": 0}"#,
    );
    selfupdate::look_for_update(&fixture.sys, &fixture.home);
    assert_eq!(server.requests().len(), 1);
}

#[test]
fn allowing_looks_right_away_and_offers_the_update() {
    let (fixture, server) = online("self-allowed");
    fixture.remove("data/launcher.json");
    publish(&server, NEWER, NEW_BINARY);

    let message = selfupdate::answer_update_checks(&fixture.sys, &fixture.home, true).unwrap();
    assert_eq!(
        message,
        "Update checks are on. Pingu Launcher v999.0.0 is available."
    );
    assert_eq!(server.requests(), [latest_path()]);
    assert_eq!(selfupdate::update_checks(&fixture.home), UpdateChecks::On);
    let card = card(&fixture).unwrap();
    assert_eq!(card.action, Some(Action::UpdateLauncher));
    assert_eq!(card.secondary, None);
    assert!(matches!(fixture.report().notice, Some(Notice::Update(_))));
    // The binary is as it was until the user presses Update.
    assert_eq!(installed(&fixture), RUNNING_BINARY.as_bytes());
}

#[test]
fn allowing_says_when_there_is_nothing_newer_or_github_cannot_be_reached() {
    let (mut fixture, server) = online("self-allowed-quiet");
    fixture.remove("data/launcher.json");
    publish(&server, &running(), NEW_BINARY);
    let message = selfupdate::answer_update_checks(&fixture.sys, &fixture.home, true).unwrap();
    assert_eq!(
        message,
        format!(
            "Update checks are on. No release newer than {} was found.",
            running()
        )
    );
    assert!(card(&fixture).is_none());
    assert_eq!(fixture.report().notice, None);

    // A GitHub that cannot be reached does not undo the answer; the next start tries again.
    fixture.remove("data/launcher.json");
    fixture.sys.github_url = closed_port();
    let message = selfupdate::answer_update_checks(&fixture.sys, &fixture.home, true).unwrap();
    assert!(message.contains("the first lookup failed"), "{message}");
    assert_eq!(selfupdate::update_checks(&fixture.home), UpdateChecks::On);
}

#[test]
fn an_explicit_update_neither_needs_nor_gives_the_answer() {
    let (fixture, server) = online("self-explicit");
    fixture.remove("data/launcher.json");
    publish(&server, NEWER, NEW_BINARY);

    tools::run(&fixture.sys, &fixture.home, Tool::SelfUpdate).unwrap();

    assert_eq!(installed(&fixture), NEW_BINARY);
    assert_eq!(
        selfupdate::update_checks(&fixture.home),
        UpdateChecks::Undecided
    );
}

#[test]
fn the_update_check_tool_shows_and_sets_the_answer() {
    let (fixture, server) = online("self-tool-checks");
    fixture.remove("data/launcher.json");
    publish(&server, NEWER, NEW_BINARY);
    let tool = |allowed| {
        tools::run(&fixture.sys, &fixture.home, Tool::UpdateChecks { allowed }).unwrap();
        selfupdate::update_checks(&fixture.home)
    };
    assert_eq!(tool(None), UpdateChecks::Undecided);
    assert!(server.requests().is_empty());
    assert_eq!(tool(Some(true)), UpdateChecks::On);
    assert_eq!(tool(None), UpdateChecks::On);
    assert_eq!(tool(Some(false)), UpdateChecks::Off);
    assert!(
        selfupdate::describe_update_checks(&fixture.home).starts_with("Off"),
        "{}",
        selfupdate::describe_update_checks(&fixture.home)
    );
}

#[test]
fn the_self_update_tool_installs_and_reports() {
    let (mut fixture, server) = online("self-tool");
    publish(&server, NEWER, NEW_BINARY);
    tools::run(&fixture.sys, &fixture.home, Tool::SelfUpdate).unwrap();
    assert_eq!(installed(&fixture), NEW_BINARY);

    fixture.sys.github_url = closed_port();
    let error = tools::run(&fixture.sys, &fixture.home, Tool::SelfUpdate).unwrap_err();
    assert!(error.contains("Cannot look up"), "{error}");
}
