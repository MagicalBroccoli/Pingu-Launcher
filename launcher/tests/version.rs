//! The built executable states its version and carries it where `binary_version` finds it, which
//! is how a launcher tells what is installed at its own path without any record.

use std::path::Path;
use std::process::Command;

use pingu_launcher::selfupdate;

#[test]
fn the_executable_prints_its_version_and_carries_the_marker() {
    let exe = Path::new(env!("CARGO_BIN_EXE_pingu-launcher"));
    let version = env!("CARGO_PKG_VERSION");

    for flag in ["--version", "-V"] {
        let output = Command::new(exe).arg(flag).output().unwrap();
        assert!(output.status.success(), "{flag}");
        assert_eq!(
            String::from_utf8_lossy(&output.stdout),
            format!("pingu-launcher {version}\n"),
            "{flag}"
        );
    }
    assert_eq!(selfupdate::binary_version(exe).as_deref(), Some(version));
    assert_eq!(selfupdate::embedded_version(), version);
}
