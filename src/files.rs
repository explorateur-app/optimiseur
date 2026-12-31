//! Gros fichiers et doublons, parmi les fichiers personnels seulement : jamais ceux de
//! Windows, d'un programme ou d'un jeu.

use crate::base::Bases;
use crate::disk::{self, Buffer, REMOTE, SYSTEM, from_wide};
use crate::system::{Drive, same};
use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use windows::Win32::Security::Cryptography::*;
use windows::Win32::Storage::FileSystem::{BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle};

pub const MB: u64 = 1 << 20;
pub const BIG: u64 = 100 * MB;
const MOST: usize = 400;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Family {
    Video,
    Archive,
    Other,
}

impl Family {
    fn of(name: &str) -> Family {
        match name.rsplit_once('.').map_or("", |(_, e)| e) {
            "mp4" | "mkv" | "avi" | "mov" | "wmv" | "webm" | "m4v" | "mpg" | "mpeg" | "ts" | "flv" => Family::Video,
            "zip" | "rar" | "7z" | "iso" | "exe" | "msi" | "tar" | "gz" | "xz" | "zst" | "cab" | "msix" | "dmg" | "apk" => Family::Archive,
            _ => Family::Other,
        }
    }
}

#[derive(Clone, PartialEq, Debug)]
pub struct Item {
    pub path: PathBuf,
    pub size: u64,
    pub modified: i64,
    pub family: Family,
}

impl Item {
    /// Toujours le même fichier, ni modifié ni remplacé depuis l'analyse.
    pub fn unchanged(&self) -> bool {
        use std::os::windows::fs::MetadataExt;
        self.path.symlink_metadata().is_ok_and(|m| m.is_file() && m.file_size() == self.size && m.last_write_time() as i64 == self.modified)
    }
}

/// Dossiers à la racine d'un disque qui ne sont pas personnels.
const ROOTS: [&str; 16] = [
    "windows", "program files", "program files (x86)", "programdata", "$recycle.bin", "system volume information", "recovery", "perflogs", "msocache",
    "xboxgames", "windows.old", "windowsapps", "wpsystem", "boot", "efi", "wudownloadcache",
];
/// Dossiers de programmes ou de jeux, où qu'ils soient.
const LANDS: [&str; 20] = [
    "appdata", "steamapps", "steamlibrary", "epic games", "riot games", "gog games", "gog galaxy", "battle.net", "battlenet", "ea games", "origin games",
    "ubisoft game launcher", "rockstar games", "node_modules", "site-packages", "__pycache__", "$windows.~bt", "$windows.~ws", "windowsapps", "modifiablewindowsapps",
];
/// Fichiers dont un programme, un jeu ou une machine virtuelle a besoin.
const VITAL: [&str; 24] = [
    "dll", "sys", "pak", "ucas", "utoc", "vhd", "vhdx", "vmdk", "vdi", "qcow2", "bundle", "assets", "ress", "resource", "vpk", "bsa", "ba2", "rpf", "forge", "wad", "cas", "sav", "db", "edb",
];

pub struct Where {
    roots: Vec<PathBuf>,
    /// Bureau, Documents… : jamais pris pour un dossier de programme.
    mine: Vec<PathBuf>,
    /// Coffres chiffrés et dossiers en ligne déclarés à Windows.
    avoid: Vec<PathBuf>,
}

impl Where {
    /// Dossier personnel, puis les autres disques internes.
    pub fn everywhere(bases: &Bases, drives: &[Drive]) -> Where {
        let mut roots = vec![bases.home.clone()];
        for f in &bases.folders {
            // Un dossier déplacé sur un autre disque sera trouvé avec ce disque.
            if !roots.iter().any(|r| crate::system::below(f, r)) && !drives.iter().any(|d| d.local && !d.system && f.starts_with(d.root())) {
                roots.push(f.clone());
            }
        }
        if bases.trial.is_none() {
            roots.extend(drives.iter().filter(|d| d.local && !d.system).map(Drive::root));
        }
        Where { roots, mine: bases.folders.clone(), avoid: if bases.trial.is_none() { vaults() } else { Vec::new() } }
    }

    fn enters(&self, dir: &Path, name: &str) -> bool {
        let top = dir.parent().is_some_and(|p| p.parent().is_none());
        let is = |list: &[&str]| list.contains(&name);
        !(name.starts_with('.') || is(&LANDS) || (top && is(&ROOTS)) || self.avoid.iter().any(|a| same(a, dir)))
    }
}

/// Emplacements ajoutés par NordLocker, Google Drive… : les lire les téléchargerait.
pub fn vaults() -> Vec<PathBuf> {
    let user = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER);
    let Ok(spaces) = user.open_subkey(r"Software\Microsoft\Windows\CurrentVersion\Explorer\Desktop\NameSpace") else { return Vec::new() };
    let target = |id: String| {
        let class = user.open_subkey(format!(r"Software\Classes\CLSID\{id}")).ok()?;
        // OneDrive peut contenir le Bureau et les Documents : ses fichiers en ligne se reconnaissent un par un.
        if class.get_value::<String, _>("").is_ok_and(|n| n.to_lowercase().contains("onedrive")) {
            return None;
        }
        let path: String = class.open_subkey(r"Instance\InitPropertyBag").ok()?.get_value("TargetFolderPath").ok()?;
        Some(PathBuf::from(crate::base::expand(&path)))
    };
    spaces.enum_keys().flatten().filter_map(target).collect()
}

/// Parcourt les fichiers personnels d'au moins `least` octets.
fn walk(place: &Where, least: u64, stop: &AtomicBool, seen: &AtomicU64) -> Vec<Item> {
    let found = Mutex::new(Vec::new());
    disk::pool(place.roots.clone(), disk::threads(), stop, |_, dir, buffer, more| {
        let (mut files, mut dirs) = (Vec::new(), Vec::new());
        let (mut programs, mut libraries, mut count) = (0, 0, 0u64);
        let _ = disk::read_dir(&dir, buffer, &mut |e| {
            if e.is_link() || e.attrs & (REMOTE | SYSTEM) != 0 {
                return true;
            }
            let name = from_wide(e.name);
            let low = name.to_string_lossy().to_lowercase();
            if e.is_dir() {
                dirs.push((dir.join(&name), low));
                return true;
            }
            count += 1;
            let ext = low.rsplit_once('.').map_or("", |(_, e)| e);
            programs += (ext == "exe") as u32;
            libraries += (ext == "dll") as u32;
            if e.size >= least && !VITAL.contains(&ext) {
                files.push(Item { path: dir.join(&name), size: e.size, modified: e.modified, family: Family::of(&low) });
            }
            true
        });
        seen.fetch_add(count, Ordering::Relaxed);
        // Un programme entouré de ses bibliothèques : tout ce dossier lui appartient.
        let mine = place.roots.iter().chain(&place.mine).any(|m| same(m, &dir));
        if programs >= 1 && libraries >= 2 && !mine {
            return;
        }
        more.extend(dirs.into_iter().filter(|(d, name)| place.enters(d, name)).map(|d| d.0));
        if !files.is_empty() {
            found.lock().unwrap_or_else(|e| e.into_inner()).append(&mut files);
        }
    });
    found.into_inner().unwrap_or_else(|e| e.into_inner())
}

pub fn biggest(place: &Where, stop: &AtomicBool, seen: &AtomicU64) -> Vec<Item> {
    let mut all = walk(place, BIG, stop, seen);
    all.sort_by(|a, b| b.size.cmp(&a.size).then_with(|| a.path.cmp(&b.path)));
    all.truncate(MOST);
    all
}

// ---------------------------------------------------------------- doublons

/// Copies identiques ; la première est celle à garder.
#[derive(Clone, PartialEq, Debug)]
pub struct Twins {
    pub items: Vec<Item>,
}

impl Twins {
    pub fn size(&self) -> u64 {
        self.items[0].size
    }

    /// Place prise par les copies en trop.
    pub fn waste(&self) -> u64 {
        self.size() * (self.items.len() as u64 - 1)
    }
}

pub(crate) struct Sha(BCRYPT_HASH_HANDLE);

impl Sha {
    pub(crate) fn new() -> Option<Sha> {
        let mut h = BCRYPT_HASH_HANDLE::default();
        unsafe { BCryptCreateHash(BCRYPT_SHA256_ALG_HANDLE, &mut h, None, None, 0).is_ok().then_some(Sha(h)) }
    }

    pub(crate) fn feed(&self, data: &[u8]) -> bool {
        unsafe { BCryptHashData(self.0, data, 0).is_ok() }
    }

    pub(crate) fn end(self) -> Option<[u8; 32]> {
        let mut out = [0; 32];
        unsafe { BCryptFinishHash(self.0, &mut out, 0).is_ok().then_some(out) }
    }
}

impl Drop for Sha {
    fn drop(&mut self) {
        unsafe {
            let _ = BCryptDestroyHash(self.0);
        }
    }
}

/// Empreinte du début et de la fin, ou du fichier entier.
fn print(path: &Path, whole: bool, stop: &AtomicBool, read: &AtomicU64) -> Option<[u8; 32]> {
    const EDGE: usize = 64 * 1024;
    let mut f = File::open(path).ok()?;
    let sha = Sha::new()?;
    let mut data = vec![0u8; if whole { 1 << 20 } else { EDGE }];
    if whole {
        loop {
            if stop.load(Ordering::Relaxed) {
                return None;
            }
            let n = f.read(&mut data).ok()?;
            if n == 0 {
                break;
            }
            sha.feed(&data[..n]).then_some(())?;
            read.fetch_add(n as u64, Ordering::Relaxed);
        }
    } else {
        for at in [SeekFrom::Start(0), SeekFrom::End(-(EDGE as i64))] {
            f.seek(at).ok()?;
            f.read_exact(&mut data).ok()?;
            sha.feed(&data).then_some(())?;
        }
    }
    sha.end()
}

/// Identité sur le disque : deux noms du même fichier ne sont pas des doublons.
fn identity(path: &Path) -> Option<(u32, u64)> {
    use std::os::windows::io::AsRawHandle;
    let f = File::open(path).ok()?;
    let mut i = BY_HANDLE_FILE_INFORMATION::default();
    unsafe { GetFileInformationByHandle(windows::Win32::Foundation::HANDLE(f.as_raw_handle()), &mut i).ok()? };
    Some((i.dwVolumeSerialNumber, (i.nFileIndexHigh as u64) << 32 | i.nFileIndexLow as u64))
}

/// Avancement de la recherche de doublons.
#[derive(Default)]
pub struct Reading {
    pub seen: AtomicU64,
    pub read: AtomicU64,
    pub total: AtomicU64,
}

/// Regroupe les fichiers par taille, puis par extraits, puis par contenu entier.
pub fn twins(place: &Where, threads: usize, stop: &AtomicBool, p: &Reading) -> Vec<Twins> {
    let mut sizes: HashMap<u64, Vec<Item>> = HashMap::new();
    for i in walk(place, MB, stop, &p.seen) {
        sizes.entry(i.size).or_default().push(i);
    }
    let same_size = sizes.into_values().filter(|v| v.len() > 1).flatten().collect();
    let edges = sort_out(same_size, false, threads, stop, p);
    let same_edges: Vec<Item> = edges.into_iter().flatten().collect();
    p.total.store(same_edges.iter().map(|i| i.size).sum(), Ordering::Relaxed);
    let mut out: Vec<Twins> = sort_out(same_edges, true, threads, stop, p).into_iter().filter_map(finish).collect();
    out.sort_by(|a, b| b.waste().cmp(&a.waste()).then_with(|| a.items[0].path.cmp(&b.items[0].path)));
    out.truncate(MOST);
    out
}

fn sort_out(items: Vec<Item>, whole: bool, threads: usize, stop: &AtomicBool, p: &Reading) -> Vec<Vec<Item>> {
    let groups: Mutex<HashMap<(u64, [u8; 32]), Vec<Item>>> = Mutex::default();
    disk::pool(items, threads, stop, |_, item, _: &mut Buffer, _| {
        if let Some(mark) = print(&item.path, whole, stop, &p.read) {
            groups.lock().unwrap_or_else(|e| e.into_inner()).entry((item.size, mark)).or_default().push(item);
        }
    });
    if stop.load(Ordering::Relaxed) {
        return Vec::new();
    }
    groups.into_inner().unwrap_or_else(|e| e.into_inner()).into_values().filter(|v| v.len() > 1).collect()
}

/// Retire les liens vers un même fichier et met en premier la copie à garder.
fn finish(mut items: Vec<Item>) -> Option<Twins> {
    let mut known = Vec::new();
    items.sort_by(|a, b| spare(a).cmp(&spare(b)).then(a.modified.cmp(&b.modified)).then_with(|| a.path.cmp(&b.path)));
    items.retain(|i| match identity(&i.path) {
        Some(id) if !known.contains(&id) => {
            known.push(id);
            true
        }
        _ => false,
    });
    (items.len() > 1).then_some(Twins { items })
}

/// Plus c'est grand, plus le fichier a l'air d'une copie.
fn spare(i: &Item) -> u32 {
    let name = i.path.file_stem().unwrap_or_default().to_string_lossy().to_lowercase();
    let copied = name.contains("copie") || name.contains("copy") || (name.ends_with(')') && name.rsplit_once('(').is_some_and(|(_, n)| n.trim_end_matches(')').parse::<u32>().is_ok()));
    let dir = i.path.parent().unwrap_or(Path::new("")).to_string_lossy().to_lowercase();
    copied as u32 * 2 + ["downloads", "téléchargements", "desktop", "bureau"].iter().any(|d| dir.contains(d)) as u32
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn put(path: PathBuf, size: usize, fill: u8) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, vec![fill; size]).unwrap();
    }

    #[test]
    fn finds_true_copies_among_personal_files() {
        let root = std::env::temp_dir().join(format!("opti-doublons-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let b = Bases::under(&root);
        let h = &b.home;
        let size = 2 * MB as usize;
        put(h.join(r"Images\vacances.jpg"), size, 1);
        put(h.join(r"Téléchargements\vacances (1).jpg"), size, 1);
        put(h.join(r"Images\autre.jpg"), size, 2);
        // Même taille, mêmes bords, milieu différent.
        let mut sly = vec![1u8; size];
        sly[size / 2] = 9;
        fs::write(h.join(r"Images\presque.jpg"), sly).unwrap();
        // Un lien dur n'est pas une copie.
        fs::hard_link(h.join(r"Images\autre.jpg"), h.join(r"Images\meme.jpg")).unwrap();
        // Un programme, un jeu, les données d'une application : hors de portée.
        for place in [r"AppData\Local\x\vacances.jpg", r"Documents\steamapps\vacances.jpg", r"Documents\.git\vacances.jpg"] {
            put(h.join(place), size, 1);
        }
        for name in ["jeu.exe", "a.dll", "b.dll"] {
            put(h.join(r"Documents\Jeu").join(name), 10, 1);
        }
        put(h.join(r"Documents\Jeu\donnees.bin"), size, 1);
        put(h.join(r"Documents\machine.vhdx"), size, 1);
        let place = Where::everywhere(&b, &[]);
        let stop = AtomicBool::new(false);
        let found = twins(&place, 4, &stop, &Reading::default());
        assert_eq!(found.len(), 1, "{found:?}");
        let names: Vec<_> = found[0].items.iter().map(|i| i.path.file_name().unwrap().to_string_lossy().into_owned()).collect();
        assert_eq!(names, ["vacances.jpg", "vacances (1).jpg"]);
        assert_eq!(found[0].waste(), size as u64);
        assert!(found[0].items[0].unchanged());
        fs::write(&found[0].items[0].path, "autre chose").unwrap();
        assert!(!found[0].items[0].unchanged());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn system_folders_are_left_out() {
        let w = Where { roots: vec![], mine: vec![], avoid: vec![r"D:\Coffre".into()] };
        assert!(!w.enters(Path::new(r"D:\Windows"), "windows") && !w.enters(Path::new(r"D:\Coffre"), "coffre"));
        assert!(w.enters(Path::new(r"D:\Photos\Windows"), "windows") && w.enters(Path::new(r"D:\Films"), "films"));
    }
}
