#![allow(dead_code)]

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use pingu_launcher::checks::{self, Report};
use pingu_launcher::home::Home;
use pingu_launcher::mode::{Detection, GameMode, Hiding};
use pingu_launcher::runtime::RuntimeMode;
use pingu_launcher::sys::Sys;

pub fn faulting() -> bool {
    true
}

pub fn no_faulting() -> bool {
    false
}

pub fn wide_xcr0() -> Option<u64> {
    Some(0x2e7)
}

pub fn narrow_xcr0() -> Option<u64> {
    Some(7)
}

pub fn arm_ok(_: &Path, _: &str) -> Result<(), String> {
    Ok(())
}

pub struct Fixture {
    pub root: PathBuf,
    pub sys: Sys,
    pub home: Home,
}

impl Fixture {
    /// A machine that passes every check for a game that needs AVX-512 hidden, in artifact mode with a wide native XCR0.
    pub fn healthy(name: &str) -> Self {
        let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
        let _ = fs::remove_dir_all(&root);
        let bin = root.join("bin");
        let fixture = Self {
            sys: Sys {
                root: root.clone(),
                env: HashMap::from([
                    ("HOME".to_string(), "/home/user".to_string()),
                    ("PATH".to_string(), bin.to_string_lossy().into_owned()),
                ]),
                cwd: root.join("home/user"),
                exe: PathBuf::from("/opt/pingu-launcher"),
                cpuid_faulting: faulting,
                native_xcr0: wide_xcr0,
                arm_check: arm_ok,
                steamos_modules: &[],
                github_url: String::new(),
            },
            home: Home {
                root: root.join("data"),
            },
            root,
        };
        fixture.write(
            "proc/cpuinfo",
            "processor\t: 0\nvendor_id\t: AuthenticAMD\nflags\t\t: fpu avx2 avx512f svm\n",
        );
        fixture.write("proc/cmdline", "initrd=\\initramfs.img root=/dev/sda1\n");
        fixture.write("proc/sys/kernel/osrelease", "7.3.3-test\n");
        fixture.write("sys/module/pingu_policy/parameters/ready", "Y\n");
        fixture.write("sys/module/pingu_policy/parameters/umip_fixup", "Y\n");
        fixture.write("sys/module/pingu_policy/parameters/cpuid_fault", "native\n");
        fixture.write(
            "var/lib/pacman/local/glibc-2.44-1/desc",
            "%NAME%\nglibc\n\n%VERSION%\n2.44-1\n\n%ARCH%\nx86_64\n",
        );
        // Answered already, so the launcher's own card stays out of the way of the other tests.
        fixture.update_checks(false);
        fixture
    }

    /// The user's answer to whether a start may look for a newer launcher release.
    pub fn update_checks(&self, allowed: bool) {
        self.write_data(
            "launcher.json",
            &format!(r#"{{"check_for_updates": {allowed}, "checked": 0}}"#),
        );
    }

    pub fn write(&self, relative: &str, content: &str) {
        let path = self.root.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }

    /// Writes below the data directory.
    pub fn write_data(&self, relative: &str, content: &str) {
        let path = self.home.file(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }

    /// Puts the data directory below a regular file, so nothing can be installed there.
    pub fn break_hook(&mut self) {
        let blocker = self.root.join("blocker");
        fs::write(&blocker, "x").unwrap();
        self.home.root = blocker.join("below");
    }

    pub fn executable(&self, relative: &str) {
        self.script(relative, "#!/bin/sh\n");
    }

    pub fn script(&self, relative: &str, content: &str) {
        self.write(relative, content);
        let path = self.root.join(relative);
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    pub fn remove(&self, relative: &str) {
        let path = self.root.join(relative);
        if path.is_dir() {
            fs::remove_dir_all(path).unwrap();
        } else {
            fs::remove_file(path).unwrap();
        }
    }

    pub fn set_env(&mut self, key: &str, value: &str) {
        self.sys.env.insert(key.to_string(), value.to_string());
    }

    pub fn detection(mode: GameMode) -> Detection {
        Self::detection_of(mode, Hiding::Needed)
    }

    pub fn detection_of(mode: GameMode, hiding: Hiding) -> Detection {
        Detection {
            mode,
            hiding,
            note: "test fixture.".into(),
        }
    }

    pub fn report_in(&self, mode: GameMode) -> Report {
        checks::run_all(
            &self.sys,
            &self.home,
            RuntimeMode::Auto,
            &Self::detection(mode),
        )
    }

    pub fn report_of(&self, mode: GameMode, hiding: Hiding) -> Report {
        checks::run_all(
            &self.sys,
            &self.home,
            RuntimeMode::Auto,
            &Self::detection_of(mode, hiding),
        )
    }

    pub fn report(&self) -> Report {
        self.report_in(GameMode::Artifact)
    }
}

pub enum Reply {
    Redirect(String),
    Body(Vec<u8>),
    Status(u16),
}

type Routes = Arc<Mutex<HashMap<String, Reply>>>;

/// A local HTTP server that plays GitHub's release pages. It answers every path that a test set
/// up and records each request; anything else is a 404.
pub struct Server {
    pub url: String,
    routes: Routes,
    requests: Arc<Mutex<Vec<String>>>,
}

impl Server {
    pub fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let routes = Routes::default();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let server = Self {
            url: format!("http://{}", listener.local_addr().unwrap()),
            routes: routes.clone(),
            requests: requests.clone(),
        };
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (routes, requests) = (routes.clone(), requests.clone());
                std::thread::spawn(move || answer(stream, &routes, &requests));
            }
        });
        server
    }

    pub fn set(&self, path: &str, reply: Reply) {
        self.routes.lock().unwrap().insert(path.to_string(), reply);
    }

    pub fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }
}

fn answer(mut stream: TcpStream, routes: &Routes, requests: &Mutex<Vec<String>>) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut line = String::new();
    let _ = reader.read_line(&mut line);
    let path = line.split_whitespace().nth(1).unwrap_or("/").to_string();
    loop {
        let mut header = String::new();
        if reader.read_line(&mut header).unwrap_or(0) == 0 || header == "\r\n" {
            break;
        }
    }
    requests.lock().unwrap().push(path.clone());
    let response = match routes.lock().unwrap().get(&path) {
        Some(Reply::Redirect(to)) => format!(
            "HTTP/1.1 302 Found\r\nLocation: {to}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
        .into_bytes(),
        Some(Reply::Body(data)) => {
            let mut response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                data.len()
            )
            .into_bytes();
            response.extend(data);
            response
        }
        Some(Reply::Status(code)) => {
            format!("HTTP/1.1 {code} Refused\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .into_bytes()
        }
        None => {
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
        }
    };
    let _ = stream.write_all(&response);
}

/// An address where nothing listens.
pub fn closed_port() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    format!("http://{}", listener.local_addr().unwrap())
}

pub fn titles(report: &Report) -> Vec<&'static str> {
    report.checks.iter().map(|check| check.title).collect()
}
