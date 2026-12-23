//! The command line. A word that is not known never opens the window: a typo
//! would otherwise start the program on the user's own data.

use crate::sys::WAIT_FLAG;
use crate::ui::Options;
use std::path::PathBuf;

pub const USAGE: &str = "WireForge

  WireForge.exe                    open the program
  WireForge.exe --minimized        start hidden in the notification area
  WireForge.exe --demo             show invented data; this PC and its network are not read
  WireForge.exe --demo --screenshot <png>   render the window to a PNG and exit
        [--view <name>] [--light]
        views: overview, overview-ip, apps, apps-details, usage, connections,
               wifi, wifi-channels, wifi-signal, saved, saved-qr, saved-export, devices,
               devices-scan, devices-details, devices-options, devices-map,
               devices-history, devices-thispc, tools-ping, tools-trace, tools-dns,
               tools-ports, tools-wol,
               tools-whois, tools-subnet, tools-report, tools-actions, speed, speed-running,
               speed-consent, settings, about,
               firewall, firewall-alert, firewall-block, firewall-lockdown
        (the view can also be set with the WIREFORGE_VIEW environment variable)
  WireForge.exe --selftest         run every collector once and print success or failure
                                   with counts only (no addresses, names or passwords)
  WireForge.exe --help | --version

Firewall (changes need an administrator terminal; the window asks by itself):
  WireForge.exe --fw-list                       firewall state and the apps WireForge blocks
  WireForge.exe --fw-block <exe> [--for 1h | --until-restart] [--inbound]
        [--profiles all|domain,private,public]  block a program from the network
  WireForge.exe --fw-unblock <exe>              remove WireForge's block of a program
  WireForge.exe --fw-lockdown on [--allow <exe>]...   block all outgoing except allowed programs
  WireForge.exe --fw-lockdown off               end lockdown, restore the previous settings
  WireForge.exe --fw-allow <exe> | --fw-disallow <exe>   change the lockdown allow list
  WireForge.exe --fw-undo <id>                  undo a change from the journal
  WireForge.exe --fw-expire                     remove temporary blocks whose time is up
  WireForge.exe --fw-remove-all                 remove every WireForge rule (end lockdown too)";

pub enum Command {
    Help,
    Version,
    SelfTest,
    Window {
        options: Options,
        /// Wait for the copy that started this one to close.
        wait: bool,
    },
}

/// Reads everything except the firewall commands (`--fw-...`), which have
/// their own strict parser.
pub fn parse(args: &[String]) -> Result<Command, String> {
    let mut options = Options::default();
    let (mut help, mut version, mut selftest, mut wait) = (false, false, false, false);
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let mut value = |what: &str| match args.next() {
            Some(v) if !v.starts_with("--") => Ok(v.clone()),
            _ => Err(format!("{arg} needs {what}.")),
        };
        match arg.as_str() {
            "--help" | "-h" | "/?" => help = true,
            "--version" | "-V" => version = true,
            "--selftest" => selftest = true,
            "--demo" => options.demo = true,
            "--light" => options.light = true,
            "--minimized" => options.minimized = true,
            "--screenshot" => options.screenshot = Some(PathBuf::from(value("a file name")?)),
            "--view" => options.view = Some(value("the name of a view")?),
            WAIT_FLAG => wait = true,
            other => return Err(format!("Unknown option: {other}")),
        }
    }
    if help {
        return Ok(Command::Help);
    }
    if version {
        return Ok(Command::Version);
    }
    if selftest {
        return Ok(Command::SelfTest);
    }
    if options.screenshot.is_some() && !options.demo {
        // It would read this PC, and save usage next to a running copy.
        return Err("--screenshot works only together with --demo.".into());
    }
    Ok(Command::Window { options, wait })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(args: &[&str]) -> Result<Command, String> {
        parse(&args.iter().map(|a| a.to_string()).collect::<Vec<_>>())
    }

    #[test]
    fn known_options() {
        assert!(matches!(p(&["--help"]), Ok(Command::Help)));
        assert!(matches!(p(&["/?"]), Ok(Command::Help)));
        assert!(matches!(p(&["--version"]), Ok(Command::Version)));
        assert!(matches!(p(&["-V"]), Ok(Command::Version)));
        assert!(matches!(p(&["--selftest"]), Ok(Command::SelfTest)));
        let Ok(Command::Window { options, wait }) = p(&[]) else {
            panic!("no arguments open the window");
        };
        assert!(!options.demo && !options.minimized && !wait);
        let Ok(Command::Window { options, .. }) = p(&[
            "--demo",
            "--screenshot",
            "a.png",
            "--view",
            "usage",
            "--light",
        ]) else {
            panic!("a demo screenshot");
        };
        assert!(options.demo && options.light);
        assert_eq!(options.view.as_deref(), Some("usage"));
        assert_eq!(options.screenshot, Some(PathBuf::from("a.png")));
        // What the installer's startup entry and "Restart as administrator" pass.
        assert!(matches!(
            p(&["--minimized"]),
            Ok(Command::Window { options, wait: false }) if options.minimized
        ));
        assert!(matches!(
            p(&[WAIT_FLAG]),
            Ok(Command::Window { wait: true, .. })
        ));
    }

    #[test]
    fn anything_else_is_refused() {
        for bad in [
            &["--versoin"][..],
            &["-v"],
            &["version"],
            &["--demo", "--foo"],
            &["--selftest", "--foo"],
            &["--version", "--foo"],
            &["--view"],
            &["--view", "--light"],
            &["--screenshot"],
            &["--screenshot", "a.png"],
            &[""],
        ] {
            assert!(p(bad).is_err(), "{bad:?}");
        }
    }
}
