//! `splitvpn-ctl`: scriptable unprivileged CLI for SplitVPN.
//!
//! Communicates with `splitvpn-svc` over the exact same hardened local Named Pipe
//! (`\\.\pipe\splitvpn-ctl-v1`), enabling Stream Deck hotkeys, Task Scheduler
//! jobs, and game-launch scripts with zero extra attack surface.

use anyhow::{bail, Result};
use splitvpn_core::ipc::{IpcClient, IpcRequest, IpcResponse, MAX_CONFIG_TEXT_BYTES, PIPE_NAME};
use splitvpn_core::rules::{self, DnsFilterMode, SplitMode};
use splitvpn_core::state::{OverrideMode, ServiceState};
use std::path::PathBuf;

const CLIENT_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, PartialEq, Eq)]
enum Command {
    Status { json: bool },
    Connect,
    Disconnect,
    Reconnect,
    AutoConnect(bool),
    Mode(SplitMode),
    DnsFilter(DnsFilterMode),
    AppsList,
    AppsAdd(PathBuf),
    AppsRm(PathBuf),
    AppsPause(PathBuf, bool),
    AppsExit(PathBuf, Option<String>),
    ProfileList,
    ProfileUse(String),
    ProfileWarp,
    ProfileImport(PathBuf),
    Help,
}

fn parse_args(args: &[String]) -> Result<Command> {
    let mut it = args.iter().map(String::as_str);
    let Some(first) = it.next() else {
        return Ok(Command::Help);
    };
    match first {
        "-h" | "--help" | "help" => Ok(Command::Help),
        "status" => Ok(Command::Status { json: it.any(|a| a == "--json") }),
        "connect" => Ok(Command::Connect),
        "disconnect" | "pause" => Ok(Command::Disconnect),
        "reconnect" => Ok(Command::Reconnect),
        "auto-connect" => match it.next() {
            Some("on" | "true" | "1") => Ok(Command::AutoConnect(true)),
            Some("off" | "false" | "0") => Ok(Command::AutoConnect(false)),
            _ => bail!("usage: splitvpn-ctl auto-connect <on|off>"),
        },
        "mode" => match it.next() {
            Some("include") => Ok(Command::Mode(SplitMode::Include)),
            Some("exclude") => Ok(Command::Mode(SplitMode::Exclude)),
            _ => bail!("usage: splitvpn-ctl mode <include|exclude>"),
        },
        "dns-filter" => match it.next() {
            Some("off") => Ok(Command::DnsFilter(DnsFilterMode::Off)),
            Some("malware") => Ok(Command::DnsFilter(DnsFilterMode::Malware)),
            Some("ads" | "all") => Ok(Command::DnsFilter(DnsFilterMode::AdsAndTrackers)),
            _ => bail!("usage: splitvpn-ctl dns-filter <off|malware|ads>"),
        },
        "apps" => match it.next() {
            Some("list") | None => Ok(Command::AppsList),
            Some("add") => Ok(Command::AppsAdd(PathBuf::from(
                it.next().ok_or_else(|| anyhow::anyhow!("missing exe path"))?,
            ))),
            Some("rm" | "remove") => Ok(Command::AppsRm(PathBuf::from(
                it.next().ok_or_else(|| anyhow::anyhow!("missing exe path"))?,
            ))),
            Some("pause") => Ok(Command::AppsPause(
                PathBuf::from(it.next().ok_or_else(|| anyhow::anyhow!("missing exe path"))?),
                true,
            )),
            Some("resume") => Ok(Command::AppsPause(
                PathBuf::from(it.next().ok_or_else(|| anyhow::anyhow!("missing exe path"))?),
                false,
            )),
            Some("exit") => {
                let p = PathBuf::from(it.next().ok_or_else(|| anyhow::anyhow!("missing exe path"))?);
                let target = match it.next() {
                    Some("default" | "none") | None => None,
                    Some(name) => Some(name.to_string()),
                };
                Ok(Command::AppsExit(p, target))
            }
            Some(other) => bail!("unknown apps subcommand '{other}'"),
        },
        "profile" => match it.next() {
            Some("list") | None => Ok(Command::ProfileList),
            Some("use") => Ok(Command::ProfileUse(
                it.next().ok_or_else(|| anyhow::anyhow!("missing profile name"))?.to_string(),
            )),
            Some("warp") => Ok(Command::ProfileWarp),
            Some("import") => Ok(Command::ProfileImport(PathBuf::from(
                it.next().ok_or_else(|| anyhow::anyhow!("missing .conf path"))?,
            ))),
            Some(other) => bail!("unknown profile subcommand '{other}'"),
        },
        other => bail!("unknown command '{other}'. Run 'splitvpn-ctl --help' for usage."),
    }
}

fn call_state(req: &IpcRequest) -> Result<ServiceState> {
    match IpcClient::request_once(PIPE_NAME, CLIENT_VERSION, req)? {
        IpcResponse::State { state } => Ok(*state),
        IpcResponse::Error { message, .. } => bail!("{message}"),
        other => bail!("unexpected service response: {other:?}"),
    }
}

fn print_status(st: &ServiceState, json: bool) -> Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(st)?);
        return Ok(());
    }
    println!("{}", st.tray_verdict());
    println!("Mode: {:?} | Split: {:?} | MTU: {} | Auto-Connect: {}",
        st.override_mode, st.split_mode, st.effective_mtu, st.auto_connect_enabled);
    if let Some(ex) = &st.verified_exit {
        println!("Exit: {} ({}) | IP: {}", ex.display_place(), ex.colo.as_deref().unwrap_or("--"), ex.ip);
    }
    println!("Apps: {} configured ({} paused) | DNS Filter: {:?} | LAN Bypass: {}",
        st.apps.len(), st.paused_apps.len(), st.dns_filter_mode, st.bypass_lan);
    if !st.exits.is_empty() {
        println!("Active exits:");
        for e in &st.exits {
            println!("  - {} [{}] rtt={:?}ms apps={:?}", e.name, e.endpoint, e.rtt_ms, e.active_apps);
        }
    }
    Ok(())
}

fn print_help() {
    println!(
        "splitvpn-ctl {CLIENT_VERSION}\n\
         \n\
         Commands:\n\
           status [--json]                     Show live service status and exit details\n\
           connect | disconnect | reconnect    Control VPN protection\n\
           auto-connect <on|off>               Toggle persisted Auto-Connect\n\
           mode <include|exclude>              Switch Protect Selected vs Protect All Except\n\
           dns-filter <off|malware|ads>        Toggle local zero-latency DNS filter\n\
           apps list                           List configured app rules\n\
           apps add|rm <exe_path>              Add or remove an app rule\n\
           apps pause|resume <exe_path>        Pause or resume VPN for one app\n\
           apps exit <exe_path> <name|default> Pin an app to a specific saved server\n\
           profile list|warp                   List saved profiles or switch to Free WARP\n\
           profile use <name>                  Switch primary server to a saved profile\n\
           profile import <file.conf>          Import a WireGuard .conf into the DPAPI vault"
    );
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match parse_args(&args)? {
        Command::Help => print_help(),
        Command::Status { json } => {
            let st = call_state(&IpcRequest::GetState)?;
            print_status(&st, json)?;
        }
        Command::Connect => {
            let st = call_state(&IpcRequest::SetOverride { mode: OverrideMode::ManualAlwaysOn })?;
            print_status(&st, false)?;
        }
        Command::Disconnect => {
            let st = call_state(&IpcRequest::SetOverride { mode: OverrideMode::ExplicitlyOff })?;
            print_status(&st, false)?;
        }
        Command::Reconnect => {
            let st = call_state(&IpcRequest::ReconnectNow)?;
            print_status(&st, false)?;
        }
        Command::AutoConnect(enabled) => {
            let st = call_state(&IpcRequest::SetAutoConnect { enabled })?;
            print_status(&st, false)?;
        }
        Command::Mode(mode) => {
            let st = call_state(&IpcRequest::SetSplitMode { mode })?;
            print_status(&st, false)?;
        }
        Command::DnsFilter(mode) => {
            let st = call_state(&IpcRequest::SetDnsFilter { mode })?;
            print_status(&st, false)?;
        }
        Command::AppsList => {
            let st = call_state(&IpcRequest::GetState)?;
            for p in &st.apps {
                let norm = rules::normalize(p);
                let paused = st.paused_apps.iter().any(|x| rules::normalize(x) == norm);
                let exit = st.app_exits.get(&norm).map(String::as_str).unwrap_or("default");
                println!("{} [exit={exit}{}]", p.display(), if paused { ", PAUSED" } else { "" });
            }
        }
        Command::AppsAdd(path) => {
            let mut st = call_state(&IpcRequest::GetState)?;
            let norm = rules::normalize(&path);
            if !st.apps.iter().any(|p| rules::normalize(p) == norm) {
                st.apps.push(path);
            }
            let updated = call_state(&IpcRequest::SetApps { apps: st.apps })?;
            println!("Protected apps: {}", updated.apps.len());
        }
        Command::AppsRm(path) => {
            let mut st = call_state(&IpcRequest::GetState)?;
            let norm = rules::normalize(&path);
            st.apps.retain(|p| rules::normalize(p) != norm);
            let updated = call_state(&IpcRequest::SetApps { apps: st.apps })?;
            println!("Protected apps: {}", updated.apps.len());
        }
        Command::AppsPause(path, paused) => {
            let updated = call_state(&IpcRequest::SetAppPaused { path, paused })?;
            println!("Paused apps: {}", updated.paused_apps.len());
        }
        Command::AppsExit(path, profile_name) => {
            let updated = call_state(&IpcRequest::SetAppExit { path, profile_name })?;
            println!("App exit overrides: {}", updated.app_exits.len());
        }
        Command::ProfileList => {
            let st = call_state(&IpcRequest::GetState)?;
            for p in &st.saved_profiles {
                println!(
                    "{} [{} - {}]{}",
                    p.name,
                    p.country_code,
                    p.country_name,
                    if p.active { " *ACTIVE*" } else { "" }
                );
            }
        }
        Command::ProfileUse(name) => {
            let st = call_state(&IpcRequest::SelectSavedProfile { name })?;
            print_status(&st, false)?;
        }
        Command::ProfileWarp => {
            let cur = call_state(&IpcRequest::GetState)?;
            let st = call_state(&IpcRequest::SetConfig {
                use_own_config: false,
                config_name: None,
                config_text: None,
                tunnel_dns: cur.tunnel_dns,
                warp_tos_accepted: true,
            })?;
            print_status(&st, false)?;
        }
        Command::ProfileImport(path) => {
            let text = std::fs::read_to_string(&path)?;
            if text.len() > MAX_CONFIG_TEXT_BYTES {
                bail!("WireGuard config exceeds 16 KB limit");
            }
            let name = path.file_name().map(|n| n.to_string_lossy().into_owned());
            let cur = call_state(&IpcRequest::GetState)?;
            let st = call_state(&IpcRequest::SetConfig {
                use_own_config: true,
                config_name: name,
                config_text: Some(text),
                tunnel_dns: cur.tunnel_dns,
                warp_tos_accepted: true,
            })?;
            print_status(&st, false)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_cli_subcommands() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert_eq!(parse_args(&s(&["status", "--json"])).unwrap(), Command::Status { json: true });
        assert_eq!(parse_args(&s(&["mode", "exclude"])).unwrap(), Command::Mode(SplitMode::Exclude));
        assert_eq!(parse_args(&s(&["dns-filter", "ads"])).unwrap(), Command::DnsFilter(DnsFilterMode::AdsAndTrackers));
        assert_eq!(
            parse_args(&s(&["apps", "exit", r"C:\chrome.exe", "proton-nl.conf"])).unwrap(),
            Command::AppsExit(PathBuf::from(r"C:\chrome.exe"), Some("proton-nl.conf".into()))
        );
        assert_eq!(parse_args(&s(&["profile", "use", "de.conf"])).unwrap(), Command::ProfileUse("de.conf".into()));
    }
}
