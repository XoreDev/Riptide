//! `splitvpn-ui`: unprivileged on-demand desktop window.
//!
//! Closing the window exits this process completely so GPU and UI memory drop to
//! 0 MB while idle. All routing state and mutations go over the hardened named
//! pipe to `splitvpn-svc`.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod gui;

fn main() {
    if let Err(e) = gui::run() {
        eprintln!("{e}");
    }
}
