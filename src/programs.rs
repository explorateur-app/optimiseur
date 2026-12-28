//! Applications installées, avec leur vrai poids quand leur dossier est connu.

use crate::base::{Bases, expand};
use crate::disk::{self, Buffer, from_wide};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

const PATHS: [(bool, &str); 3] = [
    (true, r"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
    (true, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
    (false, r"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
];

#[derive(Clone, PartialEq, Debug)]
pub struct Program {
    pub name: String,
    pub maker: String,
    pub bytes: u64,
    /// AAAAMMJJ, 0 si inconnue.
    pub date: u32,
    pub icon: Option<PathBuf>,
    dir: Option<PathBuf>,
    remove: String,
}

impl Program {
    /// Programme inventé, pour les captures.
    pub fn sample(name: &str, maker: &str, bytes: u64, date: u32, icon: PathBuf) -> Program {
        Program { name: name.into(), maker: maker.into(), bytes, date, icon: Some(icon), dir: None, remove: String::new() }
    }
}

pub fn list(bases: &Bases) -> Vec<Program> {
    let mut out: Vec<Program> = Vec::new();
    for (machine, path) in PATHS {
        let Ok(root) = bases.key(machine, path) else { continue };
        for id in root.enum_keys().flatten() {
            let Ok(k) = root.open_subkey(&id) else { continue };
            let text = |n: &str| k.get_value::<String, _>(n).unwrap_or_default().trim().to_owned();
            let number = |n: &str| k.get_value::<u32, _>(n).unwrap_or(0);
            let (name, mut remove) = (text("DisplayName"), text("UninstallString"));
            // Morceaux de Windows, mises à jour et compléments : pas des applications.
            if name.is_empty() || remove.is_empty() || number("SystemComponent") == 1 || !text("ParentKeyName").is_empty() || !text("ReleaseType").is_empty() {
                continue;
            }
            // Certains installeurs Windows rouvrent leur assistant au lieu de désinstaller.
            if number("WindowsInstaller") == 1 && id.starts_with('{') {
                remove = format!("MsiExec.exe /X{id}");
            }
            let icon = text("DisplayIcon");
            let icon = PathBuf::from(expand(icon.rsplit_once(',').map_or(icon.as_str(), |(f, _)| f).trim_matches('"')));
            let dir = PathBuf::from(expand(text("InstallLocation").trim_matches('"')));
            out.push(Program {
                name,
                maker: text("Publisher"),
                bytes: number("EstimatedSize") as u64 * 1024,
                date: text("InstallDate").parse().unwrap_or(0),
                icon: icon.is_file().then_some(icon),
                dir: weighable(&dir).then_some(dir),
                remove,
            });
        }
    }
    out.sort_by_key(|p| p.name.to_lowercase());
    out.dedup_by(|a, b| a.name == b.name && a.remove == b.remove);
    out
}

/// Un vrai dossier d'application : ni un disque, ni « Program Files » entier.
fn weighable(dir: &Path) -> bool {
    let name = dir.file_name().unwrap_or_default().to_string_lossy().to_lowercase();
    dir.is_absolute() && dir.components().count() > 2 && !["program files", "program files (x86)", "windows", "system32", "programs", "users", "local", "roaming"].contains(&name.as_str()) && dir.is_dir()
}

/// Remplace la taille annoncée par la taille réelle.
pub fn weigh(all: &mut [Program], stop: &AtomicBool) {
    let jobs: Vec<(usize, PathBuf)> = all.iter().enumerate().filter_map(|(i, p)| Some((i, p.dir.clone()?))).collect();
    let sums = Mutex::new(vec![0u64; all.len()]);
    disk::pool(jobs, disk::threads(), stop, |_, (i, dir), buffer, more| {
        let bytes = here(&dir, buffer, &mut |d| more.push((i, d)));
        sums.lock().unwrap_or_else(|e| e.into_inner())[i] += bytes;
    });
    if stop.load(Ordering::Relaxed) {
        return;
    }
    for (p, bytes) in all.iter_mut().zip(sums.into_inner().unwrap_or_else(|e| e.into_inner())) {
        if bytes > 0 {
            p.bytes = bytes;
        }
    }
}

fn here(dir: &Path, buffer: &mut Buffer, deeper: &mut dyn FnMut(PathBuf)) -> u64 {
    let mut sum = 0;
    let _ = disk::read_dir(dir, buffer, &mut |e| {
        if e.is_link() {
        } else if e.is_dir() {
            deeper(dir.join(from_wide(e.name)));
        } else {
            sum += e.weight();
        }
        true
    });
    sum
}

/// Sépare le programme de ses paramètres.
fn split(command: &str) -> (String, String) {
    let c = expand(command.trim());
    if let Some(rest) = c.strip_prefix('"') {
        let (exe, args) = rest.split_once('"').unwrap_or((rest, ""));
        return (exe.into(), args.trim().into());
    }
    match c.to_lowercase().find(".exe") {
        Some(i) => (c[..i + 4].into(), c[i + 4..].trim().into()),
        None => (c, String::new()),
    }
}

/// Ouvre le désinstalleur de l'application : c'est lui qui demande confirmation.
pub fn uninstall(p: &Program) -> Result<(), String> {
    let (exe, args) = split(&p.remove);
    crate::shell::run(&exe, &args)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_uninstall_entries() {
        let root = std::env::temp_dir().join(format!("opti-applis-{}", std::process::id()));
        let b = Bases::under(&root);
        let dir = root.join(r"Program Files\Photo");
        std::fs::create_dir_all(dir.join("sous")).unwrap();
        std::fs::write(dir.join(r"sous\a.bin"), vec![0; 5000]).unwrap();
        let put = |id: &str, values: &[(&str, &str)]| {
            let k = b.create_key(true, &format!(r"{}\{id}", PATHS[0].1)).unwrap();
            values.iter().for_each(|(n, v)| k.set_value(n, v).unwrap());
            k
        };
        put("photo", &[("DisplayName", "Photo"), ("UninstallString", r#""C:\x y\u.exe" /S"#), ("InstallLocation", dir.to_str().unwrap())]);
        put("morceau", &[("DisplayName", "Morceau"), ("UninstallString", "x")]).set_value("SystemComponent", &1u32).unwrap();
        put("{ABC}", &[("DisplayName", "Msi"), ("UninstallString", "MsiExec.exe /I{ABC}")]).set_value("WindowsInstaller", &1u32).unwrap();
        let mut all = list(&b);
        weigh(&mut all, &AtomicBool::new(false));
        assert_eq!(all.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(), ["Msi", "Photo"]);
        assert_eq!((all[1].bytes, all[0].remove.as_str()), (5000, "MsiExec.exe /X{ABC}"));
        assert_eq!(split(&all[1].remove), (r"C:\x y\u.exe".into(), "/S".into()));
        let name = root.file_name().unwrap().to_string_lossy().into_owned();
        winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER).delete_subkey_all(format!(r"Software\Optimiseur-essai\{name}")).unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn never_weighs_shared_folders() {
        assert!(!weighable(Path::new(r"C:\")) && !weighable(Path::new(r"C:\Program Files")) && !weighable(Path::new("")));
    }
}
