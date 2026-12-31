//! Programmes lancés avec Windows. Les couper utilise le même interrupteur que le
//! Gestionnaire des tâches : rien n'est supprimé, tout se rallume.

use crate::base::{Bases, expand};
use crate::format::now;
use crate::system::{Process, memory_beside, version_info};
use std::io;
use std::path::{Path, PathBuf};
use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance, IPersistFile, STGM_READ};
use windows::Win32::UI::Shell::{IShellLinkW, SHLoadIndirectString, ShellLink};
use windows::core::{HSTRING, Interface};
use winreg::RegValue;
use winreg::enums::RegType;

const RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const RUN32: &str = r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run";
const APPROVED: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved";
const APPS: &str = r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData";
const PACKAGES: &str = r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages";
const FOLDER: &str = r"Microsoft\Windows\Start Menu\Programs\Startup";

/// D'où vient un lancement automatique.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Source {
    User,
    Machine,
    Machine32,
    UserFolder,
    AllFolder,
    /// Application du Microsoft Store : le nom est « paquet\tâche ».
    Store,
}

pub const SOURCES: [(Source, &str); 6] = [
    (Source::User, "moi"),
    (Source::Machine, "pc"),
    (Source::Machine32, "pc32"),
    (Source::UserFolder, "dossier"),
    (Source::AllFolder, "dossierpc"),
    (Source::Store, "store"),
];

impl Source {
    pub fn code(self) -> &'static str {
        SOURCES.iter().find(|s| s.0 == self).map_or("", |s| s.1)
    }

    pub fn from_code(code: &str) -> Option<Source> {
        SOURCES.iter().find(|s| s.1 == code).map(|s| s.0)
    }

    /// Réglage commun à tout le PC : il faut un administrateur.
    pub fn admin(self) -> bool {
        matches!(self, Source::Machine | Source::Machine32 | Source::AllFolder)
    }

    fn approved(self) -> String {
        let part = match self {
            Source::Machine32 => "Run32",
            Source::UserFolder | Source::AllFolder => "StartupFolder",
            _ => "Run",
        };
        format!(r"{APPROVED}\{part}")
    }
}

#[derive(Clone, PartialEq, Debug)]
pub struct Entry {
    pub source: Source,
    /// Nom dans le registre, ou nom du fichier.
    pub id: String,
    pub title: String,
    pub maker: String,
    pub exe: Option<PathBuf>,
    pub on: bool,
    /// Mémoire prise en ce moment.
    pub memory: u64,
    /// À garder : protection de Windows.
    pub keep: bool,
}

/// Programme désigné par une ligne de commande.
fn program(command: &str) -> Option<PathBuf> {
    let c = expand(command.trim());
    let path = if let Some(rest) = c.strip_prefix('"') {
        rest.split('"').next().unwrap_or("").to_owned()
    } else {
        match c.to_lowercase().find(".exe") {
            Some(i) => c[..i + 4].to_owned(),
            None => c.split(' ').next().unwrap_or("").to_owned(),
        }
    };
    let path = PathBuf::from(path);
    path.is_absolute().then_some(path)
}

/// Discord, Slack… se lancent par « Update.exe --processStart Discord.exe ».
fn launched(command: &str, exe: &Path) -> Option<PathBuf> {
    let name = command.split("--processStart").nth(1)?.trim().trim_matches('"').split(['"', ' ']).next()?.to_owned();
    let dir = exe.parent()?;
    let mut versions: Vec<PathBuf> = std::fs::read_dir(dir).ok()?.flatten().map(|e| e.path().join(&name)).filter(|p| p.is_file()).collect();
    versions.sort();
    versions.pop()
}

fn target(link: &Path) -> Option<PathBuf> {
    unsafe {
        let l: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER).ok()?;
        l.cast::<IPersistFile>().ok()?.Load(&HSTRING::from(link), STGM_READ).ok()?;
        let mut name = [0u16; 1024];
        l.GetPath(&mut name, std::ptr::null_mut(), 0).ok()?;
        let len = name.iter().position(|&c| c == 0)?;
        (len > 0).then(|| crate::disk::from_wide(&name[..len]))
    }
}

/// « MicrosoftEdgeAutoLaunch_6F7A… » → « MicrosoftEdgeAutoLaunch ».
fn tidy(id: &str) -> String {
    let id = id.rsplit_once('.').filter(|(_, e)| matches!(e.to_lowercase().as_str(), "lnk" | "exe" | "url" | "bat" | "cmd" | "vbs")).map_or(id, |(n, _)| n);
    match id.rsplit_once('_') {
        Some((name, tail)) if tail.len() >= 16 && tail.chars().all(|c| c.is_ascii_hexdigit()) => name.into(),
        _ => id.into(),
    }
}

fn entry(source: Source, id: String, exe: Option<PathBuf>, on: bool, all: &[Process]) -> Entry {
    const VAGUE: [&str; 9] = ["update", "updater", "cmd", "powershell", "rundll32", "wscript", "javaw", "explorer", "conhost"];
    let stem = exe.as_ref().and_then(|e| e.file_stem()).unwrap_or_default().to_string_lossy().to_lowercase();
    let (name, maker) = exe.as_deref().map(version_info).unwrap_or_default();
    let title = if name.is_empty() || name.len() > 60 || VAGUE.contains(&stem.as_str()) { tidy(&id) } else { name };
    let memory = exe.as_deref().map_or(0, |e| memory_beside(all, e));
    let keep = stem == "securityhealthsystray";
    Entry { source, title: if keep { "Sécurité Windows".into() } else { title }, id, maker, exe, on, memory, keep }
}

/// Ce lancement est-il allumé dans la liste « Démarrage » de Windows ?
pub fn is_on(bases: &Bases, source: Source, id: &str) -> bool {
    let machine = source.admin();
    let value = bases.key(machine, &source.approved()).and_then(|k| k.get_raw_value(id));
    // Premier octet impair : coupé.
    value.map_or(true, |v| v.bytes.first().is_none_or(|b| b & 1 == 0))
}

pub fn list(bases: &Bases, all: &[Process]) -> Vec<Entry> {
    let mut out = Vec::new();
    for (source, machine, path) in [(Source::User, false, RUN), (Source::Machine, true, RUN), (Source::Machine32, true, RUN32)] {
        let Ok(key) = bases.key(machine, path) else { continue };
        for (id, value) in key.enum_values().flatten() {
            let command = value.to_string();
            let command = command.trim_matches('"').is_empty().then(String::new).unwrap_or_else(|| key.get_value(&id).unwrap_or_default());
            if id.is_empty() || command.is_empty() {
                continue;
            }
            let mut exe = program(&command);
            if let Some(real) = exe.as_deref().and_then(|e| launched(&command, e)) {
                exe = Some(real);
            }
            let on = is_on(bases, source, &id);
            out.push(entry(source, id, exe, on, all));
        }
    }
    for (source, root) in [(Source::UserFolder, crate::base::Root::Roaming), (Source::AllFolder, crate::base::Root::Data)] {
        for dir in bases.of(root) {
            for file in std::fs::read_dir(dir.join(FOLDER)).into_iter().flatten().flatten() {
                let (path, id) = (file.path(), file.file_name().to_string_lossy().into_owned());
                if id.eq_ignore_ascii_case("desktop.ini") || path.is_dir() {
                    continue;
                }
                let link = path.extension().is_some_and(|e| e.eq_ignore_ascii_case("lnk"));
                let exe = if link { target(&path) } else { Some(path) };
                let on = is_on(bases, source, &id);
                out.push(entry(source, id, exe, on, all));
            }
        }
    }
    out.extend(store(bases, all));
    out.sort_by(|a, b| b.on.cmp(&a.on).then(b.memory.cmp(&a.memory)).then_with(|| a.title.to_lowercase().cmp(&b.title.to_lowercase())));
    out
}

/// Applications du Microsoft Store qui se lancent toutes seules.
fn store(bases: &Bases, all: &[Process]) -> Vec<Entry> {
    let mut out = Vec::new();
    let Ok(apps) = bases.key(false, APPS) else { return out };
    let packages = bases.key(false, PACKAGES).ok();
    for family in apps.enum_keys().flatten() {
        let Ok(app) = apps.open_subkey(&family) else { continue };
        for task in app.enum_keys().flatten() {
            let Ok(state) = app.open_subkey(&task).and_then(|k| k.get_value::<u32, _>("State")) else { continue };
            // Le nom complet du paquet donne son vrai nom et son dossier.
            let (name, author) = family.rsplit_once('_').unwrap_or((&family, ""));
            let full = packages.as_ref().and_then(|p| p.enum_keys().flatten().find(|f| f.starts_with(&format!("{name}_")) && f.ends_with(&format!("__{author}"))));
            let Some((full, info)) = full.and_then(|f| Some((f.clone(), packages.as_ref()?.open_subkey(f).ok()?))) else { continue };
            let title = readable(&info.get_value::<String, _>("DisplayName").unwrap_or_default(), &full);
            let folder: String = info.get_value("PackageRootFolder").unwrap_or_default();
            let dir = PathBuf::from(folder);
            let memory = if dir.is_absolute() { all.iter().filter(|p| crate::system::below(&p.path, &dir)).map(|p| p.memory).sum() } else { 0 };
            let exe = all.iter().find(|p| dir.is_absolute() && crate::system::below(&p.path, &dir)).map(|p| p.path.clone());
            let title = if title.is_empty() { name.rsplit('.').next().unwrap_or(name).to_owned() } else { title };
            out.push(Entry { source: Source::Store, id: format!(r"{family}\{task}"), title, maker: "Microsoft Store".into(), exe, on: state == 2 || state == 4, memory, keep: false });
        }
    }
    out
}

/// Où chercher le vrai nom, si celui du registre est un renvoi : « @{Paquet?ms-resource://…} »,
/// ou « ms-resource:Clé », une clé du paquet `full` lui-même.
fn pointer(name: &str, full: &str) -> Option<String> {
    let Some(key) = name.strip_prefix("ms-resource:") else { return name.starts_with('@').then(|| name.into()) };
    let own = full.split('_').next().unwrap_or(full);
    let path = match key {
        k if k.starts_with("//") => k.to_owned(),
        k if k.contains('/') => format!("//{own}/{}", k.trim_start_matches('/')),
        k => format!("//{own}/Resources/{k}"),
    };
    Some(format!("@{{{full}?ms-resource:{path}}}"))
}

fn readable(name: &str, full: &str) -> String {
    let Some(name) = pointer(name, full) else { return name.into() };
    let mut out = [0u16; 256];
    unsafe {
        if SHLoadIndirectString(&HSTRING::from(name.as_str()), &mut out, None).is_err() {
            return String::new();
        }
    }
    String::from_utf16_lossy(&out[..out.iter().position(|&c| c == 0).unwrap_or(0)])
}

/// La page de Windows qui règle tout cela.
pub const WINDOWS: &str = "ms-settings:startupapps";

/// Coupe ou rallume un lancement automatique. Il doit encore exister.
pub fn set(bases: &Bases, source: Source, id: &str, on: bool) -> io::Result<()> {
    let gone = || io::Error::new(io::ErrorKind::NotFound, "Ce programme n'est plus dans le démarrage.");
    match source {
        Source::Store => {
            let path = format!(r"{APPS}\{id}");
            let state: u32 = bases.key(false, &path).and_then(|k| k.get_value("State")).map_err(|_| gone())?;
            if state > 2 {
                return Err(io::Error::other("Réglage imposé par l'administrateur du PC."));
            }
            return bases.create_key(false, &path)?.set_value("State", &(if on { 2u32 } else { 1 }));
        }
        Source::User | Source::Machine | Source::Machine32 => {
            let path = if source == Source::Machine32 { RUN32 } else { RUN };
            bases.key(source.admin(), path).and_then(|k| k.get_raw_value(id)).map_err(|_| gone())?;
        }
        Source::UserFolder | Source::AllFolder => {
            let root = if source == Source::UserFolder { crate::base::Root::Roaming } else { crate::base::Root::Data };
            let plain = Path::new(id).file_name().is_some_and(|n| n == id);
            if !plain || !bases.of(root).iter().any(|d| d.join(FOLDER).join(id).is_file()) {
                return Err(gone());
            }
        }
    }
    // Même format que le Gestionnaire des tâches : 2 allumé, 3 coupé, puis la date de coupure.
    let mut bytes = vec![if on { 2u8 } else { 3 }, 0, 0, 0];
    bytes.extend(if on { [0; 8] } else { now().to_le_bytes() });
    bases.create_key(source.admin(), &source.approved())?.set_raw_value(id, &RegValue { bytes: bytes.into(), vtype: RegType::REG_BINARY })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands_and_names() {
        assert_eq!(program(r#""C:\A b\c.exe" --x"#).unwrap(), PathBuf::from(r"C:\A b\c.exe"));
        assert_eq!(program(r"C:\A b\c.EXE /silent").unwrap(), PathBuf::from(r"C:\A b\c.EXE"));
        assert_eq!(program("truc /x"), None);
        assert_eq!(tidy("MicrosoftEdgeAutoLaunch_6F7A1B2C3D4E5F60"), "MicrosoftEdgeAutoLaunch");
        assert_eq!(tidy("Mon_outil.lnk"), "Mon_outil");
        let at = |name: &str| pointer(name, "A.B_1.0_x64__z");
        assert_eq!(at("ms-resource:Nom").unwrap(), "@{A.B_1.0_x64__z?ms-resource://A.B/Resources/Nom}");
        assert_eq!(at("ms-resource:Textes/Nom").unwrap(), "@{A.B_1.0_x64__z?ms-resource://A.B/Textes/Nom}");
        assert_eq!(at("@{X?ms-resource://X/Y}").unwrap(), "@{X?ms-resource://X/Y}");
        assert_eq!(at("Discord"), None);
    }

    #[test]
    fn off_then_on_again() {
        let root = std::env::temp_dir().join(format!("opti-demarrage-{}", std::process::id()));
        let b = Bases::under(&root);
        b.create_key(false, RUN).unwrap().set_value("Truc", &r"C:\Truc\truc.exe").unwrap();
        b.create_key(true, RUN).unwrap().set_value("Commun", &r"C:\Commun\commun.exe").unwrap();
        let dir = b.of(crate::base::Root::Roaming).remove(0).join(FOLDER);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("Outil.bat"), "").unwrap();
        let state = |id: &str| list(&b, &[]).into_iter().find(|e| e.id == id).unwrap().on;
        assert_eq!(list(&b, &[]).len(), 3);
        for (source, id) in [(Source::User, "Truc"), (Source::Machine, "Commun"), (Source::UserFolder, "Outil.bat")] {
            assert!(state(id));
            set(&b, source, id, false).unwrap();
            assert!(!state(id));
            set(&b, source, id, true).unwrap();
            assert!(state(id));
        }
        assert!(set(&b, Source::User, "Absent", false).is_err());
        assert!(set(&b, Source::UserFolder, r"..\Outil.bat", false).is_err());
        let name = root.file_name().unwrap().to_string_lossy().into_owned();
        winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER).delete_subkey_all(format!(r"Software\Optimiseur-essai\{name}")).unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }
}
