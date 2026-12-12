//! `splitvpn-ui`: unprivileged on-demand desktop window.
//!
//! Closing the window exits this process completely so GPU and UI memory drop to
//! 0 MB while idle. All routing state and mutations go over the hardened named
//! pipe to `splitvpn-svc`.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod apps;
mod globe;
mod gui;
mod icons;
mod theme;
mod widgets;
mod world_map;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut demo: Option<gui::DemoScenario> = None;
    let mut initial_theme = theme::ThemeMode::Dark;
    let mut zoom: f32 = 1.0;
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--demo" => {
                demo = match it.next().as_deref() {
                    Some("recovery") => Some(gui::DemoScenario::RecoveryBlocked),
                    Some("unknown") => Some(gui::DemoScenario::UnknownState),
                    Some("rehearse") => Some(gui::DemoScenario::Rehearse),
                    Some("multiexit") => Some(gui::DemoScenario::MultiExit),
                    Some("stutter") => Some(gui::DemoScenario::Stutter),
                    _ => Some(gui::DemoScenario::Protected),
                };
            }
            "--theme" => {
                initial_theme = match it.next().as_deref() {
                    Some("light") => theme::ThemeMode::Light,
                    Some("hc") | Some("high-contrast") => theme::ThemeMode::HighContrast,
                    _ => theme::ThemeMode::Dark,
                };
            }
            "--zoom" => {
                if let Some(v) = it.next().and_then(|s| s.parse::<f32>().ok()) {
                    zoom = v.clamp(1.0, 2.5);
                }
            }
            _ => {}
        }
    }
    if let Err(e) = gui::run(demo, initial_theme, zoom) {
        eprintln!("{e}");
    }
}
