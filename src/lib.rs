//! Optimiseur de PC. `app` est indépendant de la fenêtre : il se pilote et se dessine
//! aussi en mémoire, ce qui permet de l'essayer sans rien afficher.

pub mod admin;
pub mod app;
pub mod base;
pub mod clues;
pub mod disk;
pub mod engine;
pub mod files;
pub mod format;
pub mod gfx;
pub mod growth;
pub mod guard;
pub mod integration;
pub mod junk;
pub mod launch;
pub mod lnk;
pub mod marks;
pub mod memo;
pub mod office;
pub mod paint;
pub mod pe;
pub mod programs;
pub mod scan;
pub mod secure;
pub mod settings;
pub mod setup;
pub mod shell;
pub mod sigs;
pub mod startup;
pub mod system;
pub mod theme;
pub mod trust;
pub mod ui;
pub mod vault;
pub mod wake;
pub mod window;
pub mod zip;

/// Note un problème dans `erreurs.txt`, à côté des réglages.
pub fn log(text: &str) {
    use std::io::Write;
    let dir = settings::data_dir();
    let _ = std::fs::create_dir_all(&dir);
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(dir.join("erreurs.txt")) {
        let _ = writeln!(f, "{} {text}", format::stamp(format::now()));
    }
}
