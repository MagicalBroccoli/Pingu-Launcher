mod common;

use common::{Fixture, Reply, Server};
use pingu_launcher::install::{self, Module};
use pingu_launcher::steamos;
use ring::signature::{Ed25519KeyPair, KeyPair};
use sha2::{Digest, Sha256};

const BUILD_ID: &str = "aa";

/// A SteamOS machine that downloads from a local server, which signs with a fresh key.
struct Published {
    fixture: Fixture,
    server: Server,
    key: Ed25519KeyPair,
}

impl Published {
    fn new(name: &str) -> Self {
        let mut fixture = Fixture::healthy(name);
        fixture.write("etc/os-release", "ID=steamos\n");
        let mut notes = Vec::new();
        for word in [4u32, 1, 3] {
            notes.extend(word.to_ne_bytes());
        }
        notes.extend(b"GNU\0\xaa\0\0\0");
        let path = fixture.root.join("sys/kernel/notes");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, notes).unwrap();
        let server = Server::start();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
        let key = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        fixture.sys.module_key = key.public_key().as_ref().to_vec().leak();
        fixture.sys.github_url = server.url.clone();
        Self {
            fixture,
            server,
            key,
        }
    }

    fn publish(&self, build_id: &str, module: &[u8], checksum_of: &[u8]) {
        let checksum: String = Sha256::digest(checksum_of)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let metadata = format!(
            r#"{{"build_id": "{build_id}", "interface": {}, "module_version": "9.0.0", "sha256": "{checksum}"}}"#,
            steamos::interface()
        );
        let base = format!(
            "/{}/releases/download/interface-{}/{BUILD_ID}",
            steamos::REPOSITORY,
            steamos::interface()
        );
        let signature = self.key.sign(metadata.as_bytes()).as_ref().to_vec();
        self.server
            .set(&format!("{base}.json"), Reply::Body(metadata.into_bytes()));
        self.server
            .set(&format!("{base}.json.sig"), Reply::Body(signature));
        self.server
            .set(&format!("{base}.ko"), Reply::Body(module.to_vec()));
    }

    fn install(&self) -> Result<(), String> {
        install::download_module(&self.fixture.sys, Module::Policy, 1)
    }

    fn stored(&self, file: &str) -> Option<String> {
        self.fixture
            .sys
            .read(&format!("/var/lib/pingu-runtime/modules/{BUILD_ID}/{file}"))
    }
}

#[test]
fn a_published_module_is_verified_and_stored_for_the_kernel() {
    let published = Published::new("steamos-download");
    published.publish(BUILD_ID, b"module", b"module");
    published.install().unwrap();
    assert_eq!(
        published.stored("pingu_policy.ko").as_deref(),
        Some("module")
    );
    assert_eq!(published.stored("VERSION").as_deref(), Some("9.0.0\n"));
    assert_eq!(
        install::downloaded_version(&published.fixture.sys, Module::Policy).as_deref(),
        Some("9.0.0")
    );
    assert!(install::installed_for_running_kernel(
        &published.fixture.sys,
        Module::Policy
    ));
}

#[test]
fn a_kernel_without_a_published_module_is_named() {
    let published = Published::new("steamos-unpublished");
    let error = published.install().unwrap_err();
    assert!(
        error.contains("No module for this kernel has been published yet"),
        "{error}"
    );
}

#[test]
fn a_module_signed_with_another_key_is_refused() {
    let mut published = Published::new("steamos-bad-signature");
    published.publish(BUILD_ID, b"module", b"module");
    published.fixture.sys.module_key = &[7; 32];
    let error = published.install().unwrap_err();
    assert!(error.contains("signature"), "{error}");
    assert_eq!(published.stored("pingu_policy.ko"), None);
}

#[test]
fn signed_metadata_of_another_kernel_is_refused() {
    let published = Published::new("steamos-other-kernel");
    published.publish("bb", b"module", b"module");
    let error = published.install().unwrap_err();
    assert!(error.contains("another kernel"), "{error}");
    assert_eq!(published.stored("pingu_policy.ko"), None);
}

#[test]
fn a_module_that_differs_from_its_signed_checksum_is_refused() {
    let published = Published::new("steamos-bad-checksum");
    published.publish(BUILD_ID, b"tampered", b"module");
    let error = published.install().unwrap_err();
    assert!(error.contains("checksum"), "{error}");
    assert_eq!(published.stored("pingu_policy.ko"), None);
}
