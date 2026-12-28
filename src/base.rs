//! Emplacements de Windows. En essai, tout est détourné vers un dossier à part :
//! aucun vrai fichier, aucune vraie clé du registre.

use std::path::{Path, PathBuf};
use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::UI::Shell::{
    FOLDERID_Desktop, FOLDERID_Documents, FOLDERID_Downloads, FOLDERID_LocalAppData, FOLDERID_LocalAppDataLow, FOLDERID_Music,
    FOLDERID_Pictures, FOLDERID_Profile, FOLDERID_ProgramData, FOLDERID_RoamingAppData, FOLDERID_Videos, FOLDERID_Windows,
    KF_FLAG_DEFAULT, SHGetKnownFolderPath,
};
use windows::core::GUID;
use winreg::RegKey;
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Root {
    Local,
    Roaming,
    Low,
    Home,
    Windows,
    Data,
    Temp,
}

#[derive(Clone, Debug)]
pub struct Bases {
    local: PathBuf,
    roaming: PathBuf,
    low: PathBuf,
    pub home: PathBuf,
    windows: PathBuf,
    data: PathBuf,
    temp: Vec<PathBuf>,
    /// Bureau, Documents, Téléchargements…
    pub folders: Vec<PathBuf>,
    /// Dossier d'essai : ni corbeille, ni disques, ni registre du PC.
    pub trial: Option<PathBuf>,
}

fn known(id: GUID) -> PathBuf {
    unsafe {
        let Ok(p) = SHGetKnownFolderPath(&id, KF_FLAG_DEFAULT, None) else { return PathBuf::new() };
        let path = p.to_string().unwrap_or_default();
        CoTaskMemFree(Some(p.0.cast()));
        path.into()
    }
}

impl Bases {
    pub fn here() -> Bases {
        if cfg!(debug_assertions)
            && let Some(root) = std::env::var_os("OPTIMISEUR_RACINE")
        {
            return Bases::under(Path::new(&root));
        }
        let local = known(FOLDERID_LocalAppData);
        let mut temp = vec![local.join("Temp")];
        // Un réglage bizarre de %TEMP% ne doit jamais faire vider un vrai dossier.
        if let Some(t) = std::env::var_os("TEMP").map(PathBuf::from).and_then(|t| std::fs::canonicalize(t).ok()) {
            let name = t.file_name().unwrap_or_default().to_string_lossy().to_lowercase();
            let first = std::fs::canonicalize(&temp[0]).unwrap_or_default();
            if (name == "temp" || name == "tmp") && t != first && !t.starts_with(known(FOLDERID_Windows)) {
                temp.push(t);
            }
        }
        let folders = [FOLDERID_Desktop, FOLDERID_Documents, FOLDERID_Downloads, FOLDERID_Pictures, FOLDERID_Videos, FOLDERID_Music];
        Bases {
            local,
            roaming: known(FOLDERID_RoamingAppData),
            low: known(FOLDERID_LocalAppDataLow),
            home: known(FOLDERID_Profile),
            windows: known(FOLDERID_Windows),
            data: known(FOLDERID_ProgramData),
            temp,
            folders: folders.map(known).into_iter().filter(|p| p.is_absolute()).collect(),
            trial: None,
        }
    }

    pub fn under(root: &Path) -> Bases {
        let home = root.join("Maison");
        let app = home.join("AppData");
        Bases {
            local: app.join("Local"),
            roaming: app.join("Roaming"),
            low: app.join("LocalLow"),
            windows: root.join("Windows"),
            data: root.join("ProgramData"),
            temp: vec![app.join(r"Local\Temp")],
            folders: ["Bureau", "Documents", "Téléchargements", "Images", "Vidéos", "Musique"].iter().map(|n| home.join(n)).collect(),
            home,
            trial: Some(root.into()),
        }
    }

    /// Emplacements d'une racine ; vide si Windows ne la connaît pas.
    pub fn of(&self, root: Root) -> Vec<PathBuf> {
        let one = match root {
            Root::Temp => return self.temp.iter().filter(|p| p.is_absolute()).cloned().collect(),
            Root::Local => &self.local,
            Root::Roaming => &self.roaming,
            Root::Low => &self.low,
            Root::Home => &self.home,
            Root::Windows => &self.windows,
            Root::Data => &self.data,
        };
        // Jamais la racine d'un disque, ni un chemin relatif.
        if one.is_absolute() && one.parent().is_some() { vec![one.clone()] } else { Vec::new() }
    }

    /// Ouvre une branche du registre : celle de l'utilisateur, ou celle du PC.
    pub fn key(&self, machine: bool, path: &str) -> std::io::Result<RegKey> {
        match &self.trial {
            Some(root) => RegKey::predef(HKEY_CURRENT_USER).open_subkey(trial_key(root, machine, path)),
            None => RegKey::predef(if machine { HKEY_LOCAL_MACHINE } else { HKEY_CURRENT_USER }).open_subkey(path),
        }
    }

    pub fn create_key(&self, machine: bool, path: &str) -> std::io::Result<RegKey> {
        let (hive, path) = match &self.trial {
            Some(root) => (HKEY_CURRENT_USER, trial_key(root, machine, path)),
            None => (if machine { HKEY_LOCAL_MACHINE } else { HKEY_CURRENT_USER }, path.into()),
        };
        Ok(RegKey::predef(hive).create_subkey(path)?.0)
    }
}

pub fn trial_key(root: &Path, machine: bool, path: &str) -> String {
    let name = root.file_name().unwrap_or_default().to_string_lossy();
    format!(r"Software\Optimiseur-essai\{name}\{}\{path}", if machine { "pc" } else { "moi" })
}

/// Remplace les variables comme `%APPDATA%`.
pub fn expand(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some((before, after)) = rest.split_once('%') {
        out.push_str(before);
        match after.split_once('%') {
            Some((name, tail)) if !name.is_empty() && std::env::var(name).is_ok() => {
                out.push_str(&std::env::var(name).unwrap_or_default());
                rest = tail;
            }
            _ => {
                out.push('%');
                rest = after;
            }
        }
    }
    out + rest
}
