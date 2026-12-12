#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use anyhow::{bail, Context, Result};
use splitvpn::config::WgConfig;
use splitvpn::engine::{self, Engine};
use splitvpn::rules::AppRules;
use std::path::PathBuf;
use std::time::Duration;

const USAGE: &str = "\
splitvpn                       open the window
splitvpn --check               test that the WinDivert driver loads
splitvpn --app EXE [--app EXE ...] [--conf FILE] [--accept-warp-terms] [--no-dns] [--seconds N]
                               run headless until Ctrl+C. Without --conf it uses a
                               free Cloudflare WARP account, created on first use
                               once you pass --accept-warp-terms (or agreed in the window).";

fn cli(args: Vec<String>) -> Result<()> {
    let mut conf = None;
    let mut apps = Vec::new();
    let mut dns = true;
    let mut seconds: Option<u64> = None;
    let mut accept_terms = false;
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--accept-warp-terms" => accept_terms = true,
            "--conf" => conf = Some(PathBuf::from(it.next().context("--conf needs a file")?)),
            "--app" => apps.push(PathBuf::from(it.next().context("--app needs a path")?)),
            "--no-dns" => dns = false,
            "--check" => return check(),
            "--seconds" => seconds = Some(it.next().context("--seconds needs a number")?.parse::<u64>()?),
            "-h" | "--help" => {
                println!("{USAGE}");
                return Ok(());
            }
            other => bail!("unknown argument '{other}'\n{USAGE}"),
        }
    }
    if apps.is_empty() {
        bail!("give at least one --app");
    }
    let cfg = match conf {
        Some(conf) => WgConfig::parse(&std::fs::read_to_string(&conf)?)?,
        None => {
            let agreed = accept_terms
                || splitvpn::rules::Settings::load(&splitvpn::rules::Settings::default_path())
                    .map(|s| s.warp_tos_accepted)
                    .unwrap_or(false);
            splitvpn::warp::prepare(&splitvpn::warp::account_path(), agreed, &|m| println!("{m}"))?
        }
    };
    let engine = Engine::start(&cfg, AppRules::new(&apps), dns, &engine::exe_dir())?;
    println!("splitvpn running: {} app(s) via {}", apps.len(), cfg.endpoint);
    let started = std::time::Instant::now();
    loop {
        std::thread::sleep(Duration::from_secs(5));
        if seconds.is_some_and(|s| started.elapsed().as_secs() >= s) {
            engine.stop();
            println!("stopped after {}s", started.elapsed().as_secs());
            return Ok(());
        }
        let s = engine.stats();
        println!(
            "handshake {:?} ago | tx {} rx {} | {} tunnelled flows, {} packets{}",
            s.handshake_age.map(|d| d.as_secs()),
            s.tx_bytes,
            s.rx_bytes,
            s.tunnelled_flows,
            s.packets_tunnelled,
            s.last_error.map(|e| format!(" | last error: {e}")).unwrap_or_default()
        );
    }
}

/// Load WinDivert and open (then close) a handle that matches nothing:
/// proves the driver installs and loads on this machine.
fn check() -> Result<()> {
    use splitvpn::win;
    println!("elevated: {}", win::is_elevated());
    let dir = engine::exe_dir();
    let lib = std::sync::Arc::new(win::WinDivertLib::load(&dir)?);
    println!("WinDivert.dll loaded from {}", dir.display());
    let h = win::Divert::open(lib, "false", 0, win::FLAG_SEND_ONLY)?;
    drop(h);
    println!("OK: WinDivert driver loaded and a handle opened");
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        if let Err(e) = splitvpn::gui::run() {
            eprintln!("{e}");
        }
        return;
    }
    attach_console();
    if let Err(e) = cli(args) {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

/// Release builds are GUI-subsystem; reuse the parent console for CLI output.
fn attach_console() {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn AttachConsole(pid: u32) -> i32;
    }
    unsafe {
        AttachConsole(u32::MAX);
    }
}
