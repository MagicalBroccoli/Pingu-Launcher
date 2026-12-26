use std::path::PathBuf;

use crate::mode::ModeSetting;
use crate::runtime::RuntimeMode;

pub const USAGE: &str = "\
Usage: pingu-launcher [OPTIONS] [--] COMMAND [ARGS...]
       pingu-launcher [OPTIONS] TOOL ...

Checks that the machine is ready for the game, sets up the pingu-hook preload and
runs COMMAND. If something is missing, a window explains what to fix.

The game directory is scanned for artifact.dll. Found means Artifact mode,
otherwise Legacy mode. Without a COMMAND nothing is scanned and Artifact mode is
assumed. Legacy mode needs UMIP off, CPUID faulting and the hook.
Artifact mode needs the same.
A game whose artifact.dll carries the VBS.cmd check (a VBS 2.0 release such as Phantom Blade
Zero) also needs real XCR0 = 7. When the native XCR0 is not 7 that means the pingu_policy
module and (on AVX-512 optimized hosts) the private runtime. No other game needs either.
PINGU_VBS20=1 or 0 overrides what the artifact.dll says. The restriction is applied by
wrapping COMMAND (Lutris's umu-run or Steam's expanded %command%) in a companion Proton.
Without a COMMAND the window shows these requirements.

Options:
  --check              Print the check results and exit (0 when everything is ready)
  --ui                 Show the window even when everything is ready (the default
                       when no COMMAND is given)
  --mode MODE          auto (default), artifact or legacy: decide the mode without the
                       artifact.dll scan (an Artifact game's dll is still read for what it needs)
  --data-dir DIR       Data directory (default: $PINGU_RUNTIME_DIR, then
                       $XDG_DATA_HOME/pingu-runtime, then ~/.local/share/pingu-runtime)
  --runtime MODE       auto (default), always or never: whether the private runtime is required
  -h, --help           Show this help
  -V, --version        Show the version

Tools:
  self-update          Download the latest release of the launcher and replace this binary
                       unless it is current (needs write access to its directory; the
                       window asks for the password through pkexec when you lack it)
  update-check [on|off]
                       Allow or forbid a start to look for a newer release of the launcher
                       on GitHub (asked once in the window; nothing contacts GitHub until
                       you allow it); without an argument it shows the setting
  runtime provision [--gpu GPU]
                       Generate or upgrade the private runtime and select it
  runtime build [--gpu GPU] [--offline] [--work DIR]
                       Rebuild exactly the locked package set
  runtime update [--gpu GPU] [--mirror URL] [--add PACKAGE]... [--work DIR]
                       Resolve current packages, build and record the new lock
  runtime select GENERATION
                       Select a generation through its <gpu>-current link
  runtime audit PATH   Recheck the library closure of a generation
  module export DIR    Write the pingu-policy DKMS sources to DIR
  module install       Install, test and load pingu-policy through DKMS (needs root); also
                       removes the deprecated cpuid_fault_emulation package. On SteamOS it
                       downloads the module for the running kernel, on ostree images
                       (Bazzite) it builds it here; both install a boot service that gets it
                       again after kernel updates
  module rebuild       Get pingu-policy for the running kernel on SteamOS or an ostree
                       image (needs root; the boot service runs it)
  module refresh-launcher
                       Copy this launcher to where the boot service runs it (needs root;
                       the window does it after an update)
  module uninstall     Remove the installed modules and their loading at boot (needs root)
  selftest             Run the native module test (needs the loaded module)
  prepare PROTON_DIR   Print the companion Proton the wrapper would use
  notify TITLE TEXT    Show a message box (pingu-hook spawns this when a game
                       loads artifact.dll without Artifact mode)

Use it as a command prefix, for example in Lutris:
  pingu-launcher

Setting AVX2_POLICY=0 turns the XCR0 restriction off.";

#[derive(Debug, Default)]
pub struct Options {
    pub check: bool,
    pub force_ui: bool,
    pub mode: ModeSetting,
    pub data_dir: Option<PathBuf>,
    pub runtime: RuntimeMode,
    pub command: Vec<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Tool {
    SelfUpdate,
    /// Turns the lookups of a start on or off; None reports the setting.
    UpdateChecks {
        allowed: Option<bool>,
    },
    Provision {
        gpu: Option<String>,
    },
    Build {
        gpu: Option<String>,
        offline: bool,
        work: Option<PathBuf>,
    },
    Update {
        gpu: Option<String>,
        mirror: Option<String>,
        add: Vec<String>,
        work: Option<PathBuf>,
    },
    Select {
        generation: PathBuf,
    },
    Audit {
        path: PathBuf,
    },
    ExportModule {
        destination: PathBuf,
    },
    InstallModule,
    RebuildModule,
    RefreshLauncherCopy,
    UninstallModules,
    Selftest,
    Prepare {
        proton: PathBuf,
    },
    Notify {
        title: String,
        text: String,
    },
}

#[derive(Debug)]
pub enum Parsed {
    Run(Options),
    Tool {
        data_dir: Option<PathBuf>,
        tool: Tool,
    },
    Help,
    Version,
    Error(String),
}

fn parse_tool(name: &str, args: Vec<String>) -> Result<Tool, String> {
    let mut args = args.into_iter();
    let mut gpu = None;
    let mut work = None;
    let mut mirror = None;
    let mut offline = false;
    let mut add = Vec::new();
    let mut positional = Vec::new();
    let subcommand = match name {
        "runtime" => args
            .next()
            .ok_or("runtime needs provision, build, update, select or audit")?,
        "module" => args.next().ok_or("module needs export")?,
        other => other.to_string(),
    };
    while let Some(arg) = args.next() {
        let mut value = |what: &str| args.next().ok_or_else(|| format!("{what} needs a value"));
        match arg.as_str() {
            "--gpu" => gpu = Some(value("--gpu")?),
            "--work" => work = Some(PathBuf::from(value("--work")?)),
            "--mirror" => mirror = Some(value("--mirror")?),
            "--add" => add.push(value("--add")?),
            "--offline" => offline = true,
            other if other.starts_with('-') => return Err(format!("unknown option {other}")),
            _ => positional.push(arg),
        }
    }
    let one = |what: &str, positional: Vec<String>| -> Result<PathBuf, String> {
        match <[String; 1]>::try_from(positional) {
            Ok([value]) => Ok(PathBuf::from(value)),
            Err(_) => Err(format!("{what} needs exactly one argument")),
        }
    };
    let none = |positional: &[String]| {
        if positional.is_empty() {
            Ok(())
        } else {
            Err(format!("{subcommand} takes no arguments"))
        }
    };
    match (name, subcommand.as_str()) {
        ("runtime", "provision") => {
            none(&positional)?;
            Ok(Tool::Provision { gpu })
        }
        ("runtime", "build") => {
            none(&positional)?;
            Ok(Tool::Build { gpu, offline, work })
        }
        ("runtime", "update") => {
            none(&positional)?;
            Ok(Tool::Update {
                gpu,
                mirror,
                add,
                work,
            })
        }
        ("runtime", "select") => Ok(Tool::Select {
            generation: one("runtime select", positional)?,
        }),
        ("runtime", "audit") => Ok(Tool::Audit {
            path: one("runtime audit", positional)?,
        }),
        ("module", "export") => Ok(Tool::ExportModule {
            destination: one("module export", positional)?,
        }),
        ("module", "export-cpuid" | "install-cpuid") => Err(format!(
            "module {subcommand} was removed: pingu_policy emulates CPUID faulting itself now. Run `pingu-launcher module install` and remove cpuid_fault_emulation (`pingu-launcher --check` lists the steps)."
        )),
        ("module", "install") => {
            none(&positional)?;
            Ok(Tool::InstallModule)
        }
        ("module", "rebuild") => {
            none(&positional)?;
            Ok(Tool::RebuildModule)
        }
        ("module", "refresh-launcher") => {
            none(&positional)?;
            Ok(Tool::RefreshLauncherCopy)
        }
        ("module", "uninstall") => {
            none(&positional)?;
            Ok(Tool::UninstallModules)
        }
        ("selftest", _) => {
            none(&positional)?;
            Ok(Tool::Selftest)
        }
        ("self-update", _) => {
            none(&positional)?;
            Ok(Tool::SelfUpdate)
        }
        ("update-check", _) => {
            match positional.iter().map(String::as_str).collect::<Vec<_>>()[..] {
                [] => Ok(Tool::UpdateChecks { allowed: None }),
                ["on"] => Ok(Tool::UpdateChecks {
                    allowed: Some(true),
                }),
                ["off"] => Ok(Tool::UpdateChecks {
                    allowed: Some(false),
                }),
                _ => Err("update-check takes on or off, or nothing to show the setting".into()),
            }
        }
        ("prepare", _) => Ok(Tool::Prepare {
            proton: one("prepare", positional)?,
        }),
        ("notify", _) => match <[String; 2]>::try_from(positional) {
            Ok([title, text]) => Ok(Tool::Notify { title, text }),
            Err(_) => Err("notify needs exactly two arguments: TITLE TEXT".into()),
        },
        ("runtime", other) => Err(format!("unknown runtime tool {other}")),
        ("module", other) => Err(format!("unknown module tool {other}")),
        (other, _) => Err(format!("unknown tool {other}")),
    }
}

pub fn parse<I: IntoIterator<Item = String>>(args: I) -> Parsed {
    let mut args = args.into_iter();
    let mut options = Options::default();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--check" => options.check = true,
            "--ui" => options.force_ui = true,
            "-h" | "--help" => return Parsed::Help,
            "-V" | "--version" => return Parsed::Version,
            "--data-dir" => match args.next() {
                Some(value) => options.data_dir = Some(PathBuf::from(value)),
                None => return Parsed::Error("--data-dir needs a value".into()),
            },
            "--runtime" => match args.next().map(|value| value.parse()) {
                Some(Ok(mode)) => options.runtime = mode,
                Some(Err(error)) => return Parsed::Error(error),
                None => return Parsed::Error("--runtime needs a value".into()),
            },
            "--mode" => match args.next().map(|value| value.parse()) {
                Some(Ok(mode)) => options.mode = mode,
                Some(Err(error)) => return Parsed::Error(error),
                None => return Parsed::Error("--mode needs a value".into()),
            },
            "--" => {
                options.command.extend(args);
                break;
            }
            other if other.starts_with("--data-dir=") => {
                options.data_dir = Some(PathBuf::from(&other["--data-dir=".len()..]));
            }
            other if other.starts_with("--runtime=") => match other["--runtime=".len()..].parse() {
                Ok(mode) => options.runtime = mode,
                Err(error) => return Parsed::Error(error),
            },
            other if other.starts_with("--mode=") => match other["--mode=".len()..].parse() {
                Ok(mode) => options.mode = mode,
                Err(error) => return Parsed::Error(error),
            },
            other if other.starts_with('-') && other.len() > 1 => {
                return Parsed::Error(format!("unknown option {other}"));
            }
            "runtime" | "module" | "selftest" | "self-update" | "update-check" | "prepare"
            | "notify" => {
                return match parse_tool(&arg, args.collect()) {
                    Ok(tool) => Parsed::Tool {
                        data_dir: options.data_dir,
                        tool,
                    },
                    Err(error) => Parsed::Error(error),
                };
            }
            _ => {
                options.command.push(arg);
                options.command.extend(args);
                break;
            }
        }
    }
    Parsed::Run(options)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(args: &[&str]) -> Vec<String> {
        args.iter().map(|arg| arg.to_string()).collect()
    }

    fn run(args: &[&str]) -> Options {
        match parse(words(args)) {
            Parsed::Run(options) => options,
            other => panic!("unexpected {other:?}"),
        }
    }

    fn tool(args: &[&str]) -> Tool {
        match parse(words(args)) {
            Parsed::Tool { tool, .. } => tool,
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn command_starts_at_first_positional_and_keeps_its_flags() {
        let options = run(&["--ui", "umu-run", "--steam", "--", "%command%"]);
        assert!(options.force_ui);
        assert_eq!(options.command, ["umu-run", "--steam", "--", "%command%"]);
    }

    #[test]
    fn double_dash_ends_options() {
        let options = run(&["--check", "--", "--odd-program"]);
        assert!(options.check);
        assert_eq!(options.command, ["--odd-program"]);
        let options = run(&["--", "runtime", "x"]);
        assert_eq!(options.command, ["runtime", "x"]);
    }

    #[test]
    fn value_options_accept_both_forms() {
        let options = run(&["--data-dir=/a", "--runtime", "never"]);
        assert_eq!(options.data_dir, Some(PathBuf::from("/a")));
        assert_eq!(options.runtime, RuntimeMode::Never);
    }

    #[test]
    fn the_version_is_an_option_and_not_part_of_a_command() {
        assert!(matches!(parse(words(&["--version"])), Parsed::Version));
        assert!(matches!(parse(words(&["-V"])), Parsed::Version));
        let options = run(&["--", "--version"]);
        assert_eq!(options.command, ["--version"]);
        let options = run(&["umu-run", "--version"]);
        assert_eq!(options.command, ["umu-run", "--version"]);
    }

    #[test]
    fn rejects_unknown_options_and_bad_modes() {
        assert!(matches!(parse(words(&["--nope"])), Parsed::Error(_)));
        assert!(matches!(
            parse(words(&["--runtime=maybe"])),
            Parsed::Error(_)
        ));
        assert!(matches!(parse(words(&["--runtime"])), Parsed::Error(_)));
        assert!(matches!(
            parse(words(&["--project-dir", "x"])),
            Parsed::Error(_)
        ));
    }

    #[test]
    fn notify_takes_a_title_and_a_text() {
        assert_eq!(
            tool(&[
                "notify",
                "Artifact mode needed",
                "relaunch with --mode artifact"
            ]),
            Tool::Notify {
                title: "Artifact mode needed".into(),
                text: "relaunch with --mode artifact".into(),
            }
        );
        assert!(matches!(
            parse(words(&["notify", "only"])),
            Parsed::Error(_)
        ));
    }

    #[test]
    fn the_launcher_updates_itself_without_arguments() {
        assert_eq!(tool(&["self-update"]), Tool::SelfUpdate);
        assert!(matches!(
            parse(words(&["self-update", "now"])),
            Parsed::Error(_)
        ));
        assert_eq!(
            tool(&["module", "refresh-launcher"]),
            Tool::RefreshLauncherCopy
        );
        assert!(matches!(
            parse(words(&["module", "refresh-launcher", "x"])),
            Parsed::Error(_)
        ));
    }

    #[test]
    fn update_checks_are_turned_on_or_off_or_shown() {
        assert_eq!(
            tool(&["update-check"]),
            Tool::UpdateChecks { allowed: None }
        );
        assert_eq!(
            tool(&["update-check", "on"]),
            Tool::UpdateChecks {
                allowed: Some(true)
            }
        );
        assert_eq!(
            tool(&["update-check", "off"]),
            Tool::UpdateChecks {
                allowed: Some(false)
            }
        );
        for bad in [&["update-check", "yes"][..], &["update-check", "on", "off"]] {
            assert!(matches!(parse(words(bad)), Parsed::Error(_)), "{bad:?}");
        }
    }

    #[test]
    fn runtime_tools_are_parsed() {
        assert_eq!(
            tool(&["runtime", "provision", "--gpu", "amd"]),
            Tool::Provision {
                gpu: Some("amd".into())
            }
        );
        assert_eq!(
            tool(&["runtime", "build", "--offline", "--work", "/w"]),
            Tool::Build {
                gpu: None,
                offline: true,
                work: Some("/w".into())
            }
        );
        assert_eq!(
            tool(&[
                "runtime",
                "update",
                "--add",
                "libpulse",
                "--add",
                "lib32-libpulse",
                "--mirror",
                "https://m"
            ]),
            Tool::Update {
                gpu: None,
                mirror: Some("https://m".into()),
                add: words(&["libpulse", "lib32-libpulse"]),
                work: None,
            }
        );
        assert_eq!(
            tool(&["runtime", "select", "/g"]),
            Tool::Select {
                generation: "/g".into()
            }
        );
        assert_eq!(
            tool(&["runtime", "audit", "/g"]),
            Tool::Audit { path: "/g".into() }
        );
    }

    #[test]
    fn other_tools_and_their_errors() {
        assert_eq!(
            tool(&["module", "export", "/d"]),
            Tool::ExportModule {
                destination: "/d".into()
            }
        );
        assert_eq!(tool(&["module", "install"]), Tool::InstallModule);
        assert_eq!(tool(&["module", "rebuild"]), Tool::RebuildModule);
        assert_eq!(tool(&["module", "uninstall"]), Tool::UninstallModules);
        for removed in ["export-cpuid", "install-cpuid"] {
            match parse(words(&["module", removed])) {
                Parsed::Error(message) => assert!(message.contains("module install"), "{message}"),
                other => panic!("unexpected {other:?}"),
            }
        }
        assert_eq!(tool(&["selftest"]), Tool::Selftest);
        assert_eq!(
            tool(&["prepare", "/p"]),
            Tool::Prepare {
                proton: "/p".into()
            }
        );
        for bad in [
            &["runtime"][..],
            &["runtime", "nope"],
            &["runtime", "select"],
            &["runtime", "provision", "extra"],
            &["module", "import", "/d"],
            &["selftest", "x"],
            &["prepare"],
            &["runtime", "update", "--gpu"],
        ] {
            assert!(matches!(parse(words(bad)), Parsed::Error(_)), "{bad:?}");
        }
    }

    #[test]
    fn the_data_directory_flag_applies_to_tools() {
        match parse(words(&["--data-dir", "/x", "selftest"])) {
            Parsed::Tool { data_dir, .. } => assert_eq!(data_dir, Some(PathBuf::from("/x"))),
            other => panic!("unexpected {other:?}"),
        }
    }
}
