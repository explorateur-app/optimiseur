#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use optimiseur::app::{self, App};
use optimiseur::settings::Settings;
use optimiseur::setup::{self, Setup};
use optimiseur::wake::Waker;
use optimiseur::window::{self, Look, Turn};
use optimiseur::{admin, log};
use windows::core::{Result, w};

fn main() {
    std::panic::set_hook(Box::new(|info| log(&format!("erreur interne : {info}"))));
    let args: Vec<String> = std::env::args_os().skip(1).map(|a| a.to_string_lossy().into_owned()).collect();
    let done = match args.first().map(String::as_str) {
        // Relancé par lui-même avec les droits d'administrateur : une seule tâche, sans fenêtre.
        Some("--admin") => std::process::exit(!admin::serve(&args[1..]) as i32),
        Some("--installer") => open_setup(false),
        Some("--desinstaller") => open_setup(true),
        _ if setup::is_wanted() => open_setup(false),
        _ => open_app(),
    };
    if let Err(e) = done {
        log(&format!("fenêtre : {e}"));
        std::process::exit(1);
    }
}

fn open_app() -> Result<()> {
    let turn = Turn::take();
    if window::call_other() {
        return Ok(());
    }
    let settings = Settings::load();
    let look = Look { class: window::main_class(), title: w!("Optimiseur"), size: app::SIZE, least: Some(app::LEAST), place: settings.window, maximized: settings.maximized };
    let wake = Waker::default();
    let app = App::new(settings, wake.clone(), window::is_still());
    window::run(Box::new(app), &wake, look, Some(turn))
}

fn open_setup(removing: bool) -> Result<()> {
    let title = if removing { w!("Désinstaller Optimiseur") } else { w!("Installer Optimiseur") };
    let look = Look { class: w!("OptimiseurInstallation"), title, size: setup::SIZE, least: None, place: None, maximized: false };
    let wake = Waker::default();
    let page = Setup::new(removing, wake.clone(), window::is_still());
    window::run(Box::new(page), &wake, look, None)
}
