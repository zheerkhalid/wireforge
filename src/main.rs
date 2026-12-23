#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use eframe::egui;
use wireforge::cli::{self, Command, USAGE};
use wireforge::{single, sys, ui};

fn main() -> eframe::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let asks_help = args
        .iter()
        .any(|a| matches!(a.as_str(), "--help" | "-h" | "/?"));
    if let Some(parsed) = wireforge::fw::cli::parse(&args).filter(|_| !asks_help) {
        sys::attach_console();
        let code = match parsed {
            Ok(inv) => wireforge::firewall::run_cli(inv),
            Err(e) => {
                if let Some(i) = args.iter().position(|a| a == "--result") {
                    if let Some(f) = args.get(i + 1) {
                        let _ = std::fs::write(f, &e);
                    }
                }
                eprintln!("{e}\n\n{USAGE}");
                2
            }
        };
        std::process::exit(code);
    }
    let command = if asks_help {
        Ok(Command::Help)
    } else {
        cli::parse(&args)
    };
    let (mut options, wait) = match command {
        Ok(Command::Window { options, wait }) => (options, wait),
        Ok(Command::Help) => {
            sys::attach_console();
            println!("{USAGE}");
            return Ok(());
        }
        Ok(Command::Version) => {
            sys::attach_console();
            println!("WireForge {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        Ok(Command::SelfTest) => std::process::exit(selftest()),
        Err(e) => {
            sys::attach_console();
            eprintln!("{e}\n\n{USAGE}");
            std::process::exit(2);
        }
    };
    if options.view.is_none() {
        options.view = std::env::var("WIREFORGE_VIEW").ok();
    }

    // One copy per data folder; demo mode (and so every screenshot) touches no data.
    let mut lock = None;
    if !options.demo {
        let dir = wireforge::settings::data_dir();
        let patience = if wait { 20 } else { 0 };
        match single::claim(&dir, std::time::Duration::from_secs(patience)) {
            single::Start::First(l) => lock = l,
            // The startup entry found it running already: nothing to do.
            single::Start::AlreadyRunning if options.minimized => return Ok(()),
            single::Start::AlreadyRunning => {
                if !single::ask_to_show(&dir) {
                    sys::message(
                        "WireForge is already running as administrator. Open it from its icon \
                         in the notification area.",
                    );
                }
                return Ok(());
            }
        }
    }

    let result = ui::run(options, window_icon());
    drop(lock); // everything is saved: the next copy may start
    result
}

/// Runs every check and returns the exit code.
fn selftest() -> i32 {
    sys::attach_console();
    let mut failed = 0;
    for (name, result) in wireforge::selftest::run() {
        match result {
            Ok(summary) => println!("ok    {name}: {summary}"),
            Err(reason) if wireforge::selftest::needs_admin(&name, &reason) => {
                println!("skip  {name}: {reason}")
            }
            Err(reason) => {
                failed += 1;
                println!("FAIL  {name}: {reason}");
            }
        }
    }
    if failed == 0 {
        println!("SELFTEST PASSED");
        return 0;
    }
    println!("SELFTEST FAILED ({failed})");
    1
}

fn window_icon() -> egui::IconData {
    let bytes = include_bytes!(concat!(env!("OUT_DIR"), "/icon-256.png"));
    match image::load_from_memory(bytes) {
        Ok(img) => {
            let rgba = img.into_rgba8();
            let (width, height) = rgba.dimensions();
            egui::IconData {
                rgba: rgba.into_raw(),
                width,
                height,
            }
        }
        Err(_) => egui::IconData::default(),
    }
}
