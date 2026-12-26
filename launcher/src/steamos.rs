//! The modules for SteamOS kernels, which the module repository builds, tests and signs. The launcher
//! downloads the one for the running kernel build.

use ring::signature::{ED25519, UnparsedPublicKey};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::assets;
use crate::github::{self, Failure};
use crate::sys::Sys;

pub const REPOSITORY: &str = "MagicalBroccoli/Pingu-Launcher-SteamOS";
/// The public half of the key that signs the published modules.
pub const PUBLIC_KEY: [u8; 32] = [
    0x2e, 0xad, 0x9a, 0xca, 0xaf, 0x62, 0xbd, 0x1e, 0x41, 0x77, 0x22, 0x12, 0x55, 0xc8, 0xbd, 0xc8,
    0x91, 0xb1, 0x88, 0x50, 0xa4, 0xbd, 0xfc, 0x1f, 0xa9, 0xf8, 0x0b, 0x4b, 0xbe, 0x5d, 0x8a, 0x0c,
];
const MAX_METADATA: u64 = 16 * 1024;
const MAX_MODULE: u64 = 16 * 1024 * 1024;

#[derive(Debug)]
pub struct Download {
    pub module: Vec<u8>,
    pub version: String,
}

/// The number of the launcher to module interface; the releases are named by it.
pub fn interface() -> &'static str {
    assets::MODULE_INTERFACE.trim()
}

/// Whether `version` is `wanted` or newer.
pub fn version_at_least(version: &str, wanted: &str) -> bool {
    let parts = |text: &str| {
        text.split('.')
            .map(|part| part.parse::<u32>().unwrap_or(0))
            .collect::<Vec<_>>()
    };
    parts(version) >= parts(wanted)
}

fn fetch(sys: &Sys, url: &str, limit: u64) -> Result<Vec<u8>, Failure> {
    github::fetch(sys, url, limit, 120).map_err(|error| match error {
        ureq::Error::StatusCode(404) => Failure::Local(format!(
            "No module for this kernel has been published yet ({url}). New kernels are built within a few hours."
        )),
        error => Failure::Network(format!("Cannot download {url}: {error}")),
    })
}

/// The published module of the kernel build `build_id`, once its signature and checksum hold.
pub fn download(sys: &Sys, build_id: &str) -> Result<Download, Failure> {
    let base = format!(
        "{}/{REPOSITORY}/releases/download/interface-{}/{build_id}",
        sys.github_url,
        interface()
    );
    let metadata = fetch(sys, &format!("{base}.json"), MAX_METADATA)?;
    let signature = fetch(sys, &format!("{base}.json.sig"), MAX_METADATA)?;
    UnparsedPublicKey::new(&ED25519, sys.module_key)
        .verify(&metadata, &signature)
        .map_err(|_| Failure::Local("The signature of the module is not valid.".into()))?;
    let metadata: Value = serde_json::from_slice(&metadata)
        .map_err(|error| Failure::Local(format!("The module metadata is not usable: {error}")))?;
    let text = |key: &str| metadata[key].as_str().unwrap_or_default();
    // The signature covers these, so another kernel's or interface's module cannot be served here.
    if text("build_id") != build_id || metadata["interface"].as_u64() != interface().parse().ok() {
        return Err(Failure::Local(
            "The module metadata is for another kernel or interface.".into(),
        ));
    }
    let module = fetch(sys, &format!("{base}.ko"), MAX_MODULE)?;
    let actual: String = Sha256::digest(&module)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    if actual != text("sha256") {
        return Err(Failure::Local(
            "The module does not match its checksum; try again.".into(),
        ));
    }
    Ok(Download {
        module,
        version: text("module_version").to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_compare_by_number() {
        assert!(version_at_least("0.10.0", "0.9.1"));
        assert!(version_at_least("0.5.1", "0.5.1"));
        assert!(!version_at_least("0.5.0", "0.5.1"));
    }

    #[test]
    fn signatures_made_by_openssl_verify() {
        // openssl pkeyutl -sign -rawin with a throwaway Ed25519 key, as the module repository does.
        let hex = |text: &str| {
            (0..text.len())
                .step_by(2)
                .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
                .collect::<Vec<u8>>()
        };
        let key = hex("db265bc3fb4326b5f95bd9df24efc0cedb1e927bf22f3a863da0c2b17b64eaae");
        let signature = hex(
            "fe193670b24ad4a15ef8473e31c39b6f061aafd0cd3acfabc981a5749acbbf1a6bf3c25e9824e3b2a332d4fa254f19cf1e4221964d83b5bcaeb788a3ff670802",
        );
        assert!(
            UnparsedPublicKey::new(&ED25519, &key)
                .verify(b"{\"test\":1}\n", &signature)
                .is_ok()
        );
    }
}
