//! Nettoyage du disque : ce que Windows et les programmes savent refaire tout seuls.
//!
//! Règles de sécurité :
//! - seules les catégories de cette liste existent, et chacune nomme ses dossiers ;
//! - un lien n'est jamais suivi, un fichier resté en ligne jamais touché ;
//! - dans les dossiers temporaires, un élément part en entier ou pas du tout, et
//!   seulement si rien dedans n'a bougé depuis plusieurs jours.

use crate::base::{Bases, Root};
use crate::disk::{self, Buffer, REMOTE, from_wide, win32};
use crate::format::{DAY, now};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use windows::Win32::Storage::FileSystem::*;
use windows::Win32::UI::Shell::{SHEmptyRecycleBinW, SHERB_NOCONFIRMATION, SHERB_NOPROGRESSUI, SHERB_NOSOUND, SHQUERYRBINFO, SHQueryRecycleBinW};
use windows::core::PCWSTR;

pub struct Kind {
    pub id: &'static str,
    pub title: &'static str,
    pub detail: &'static str,
    pub glyph: char,
    pub color: u32,
    /// Demande l'accord d'un administrateur.
    pub admin: bool,
    /// Coché d'office : rien à perdre.
    pub safe: bool,
    /// Programmes à fermer d'abord.
    pub closed: &'static [&'static str],
    /// Racine, motif de ce qui part (`*` : n'importe quel nom), âge minimal en jours.
    what: &'static [(Root, &'static str, i64)],
}

const BIN: &str = "corbeille";

macro_rules! chromium {
    ($root:expr, $dir:literal) => {
        &[
            ($root, concat!($dir, r"\*\Cache\*"), 0),
            ($root, concat!($dir, r"\*\Code Cache\*"), 0),
            ($root, concat!($dir, r"\*\GPUCache\*"), 0),
            ($root, concat!($dir, r"\*\DawnGraphiteCache\*"), 0),
            ($root, concat!($dir, r"\*\DawnWebGPUCache\*"), 0),
            ($root, concat!($dir, r"\ShaderCache\*"), 0),
            ($root, concat!($dir, r"\GrShaderCache\*"), 0),
            ($root, concat!($dir, r"\GraphiteDawnCache\*"), 0),
        ]
    };
}

macro_rules! electron {
    ($dir:literal) => {
        &[
            (Root::Roaming, concat!($dir, r"\Cache\*"), 0),
            (Root::Roaming, concat!($dir, r"\Code Cache\*"), 0),
            (Root::Roaming, concat!($dir, r"\GPUCache\*"), 0),
            (Root::Roaming, concat!($dir, r"\DawnGraphiteCache\*"), 0),
            (Root::Roaming, concat!($dir, r"\DawnWebGPUCache\*"), 0),
        ]
    };
}

const BROWSER: &str = "Images et pages gardées. Tes mots de passe, ton historique et tes connexions restent.";
const APP: &str = "Images et pages gardées. Tes messages et tes réglages restent.";

const fn plain(id: &'static str, title: &'static str, detail: &'static str, glyph: char, color: u32, what: &'static [(Root, &'static str, i64)]) -> Kind {
    Kind { id, title, detail, glyph, color, admin: false, safe: true, closed: &[], what }
}

pub const KINDS: &[Kind] = &[
    plain(
        "temporaires",
        "Fichiers temporaires",
        "Restes de programmes et d'installations, intacts depuis plus de 3 jours.",
        '\u{E823}',
        0x45B8FF,
        &[(Root::Temp, "*", 3)],
    ),
    Kind { closed: &["chrome.exe"], ..plain("chrome", "Cache de Chrome", BROWSER, '\u{E774}', 0x4CC98A, chromium!(Root::Local, r"Google\Chrome\User Data")) },
    Kind { closed: &["msedge.exe"], ..plain("edge", "Cache d'Edge", BROWSER, '\u{E774}', 0x35C5CF, chromium!(Root::Local, r"Microsoft\Edge\User Data")) },
    Kind { closed: &["brave.exe"], ..plain("brave", "Cache de Brave", BROWSER, '\u{E774}', 0xF28B4B, chromium!(Root::Local, r"BraveSoftware\Brave-Browser\User Data")) },
    Kind { closed: &["vivaldi.exe"], ..plain("vivaldi", "Cache de Vivaldi", BROWSER, '\u{E774}', 0xEF5F6B, chromium!(Root::Local, r"Vivaldi\User Data")) },
    Kind {
        closed: &["opera.exe"],
        ..plain(
            "opera",
            "Cache d'Opera",
            BROWSER,
            '\u{E774}',
            0xEF5F6B,
            &[
                (Root::Local, r"Opera Software\Opera*\Cache\*", 0),
                (Root::Local, r"Opera Software\Opera*\Code Cache\*", 0),
                (Root::Local, r"Opera Software\Opera*\GPUCache\*", 0),
                (Root::Local, r"Opera Software\Opera*\Default\Cache\*", 0),
                (Root::Local, r"Opera Software\Opera*\Default\Code Cache\*", 0),
                (Root::Local, r"Opera Software\Opera*\Default\GPUCache\*", 0),
                (Root::Roaming, r"Opera Software\Opera*\GPUCache\*", 0),
                (Root::Roaming, r"Opera Software\Opera*\Default\GPUCache\*", 0),
                (Root::Roaming, r"Opera Software\Opera*\ShaderCache\*", 0),
                (Root::Roaming, r"Opera Software\Opera*\GrShaderCache\*", 0),
            ],
        )
    },
    Kind {
        closed: &["firefox.exe"],
        ..plain(
            "firefox",
            "Cache de Firefox",
            BROWSER,
            '\u{E774}',
            0xF28B4B,
            &[(Root::Local, r"Mozilla\Firefox\Profiles\*\cache2\*", 0), (Root::Local, r"Mozilla\Firefox\Profiles\*\startupCache\*", 0)],
        )
    },
    Kind { closed: &["discord.exe"], ..plain("discord", "Cache de Discord", APP, '\u{E8BD}', 0x8B9BFF, electron!("discord")) },
    Kind { closed: &["slack.exe"], ..plain("slack", "Cache de Slack", APP, '\u{E8BD}', 0xA583F5, electron!("Slack")) },
    Kind {
        closed: &["ms-teams.exe"],
        ..plain(
            "teams",
            "Cache de Teams",
            APP,
            '\u{E8BD}',
            0x8B9BFF,
            &[
                (Root::Local, r"Packages\MSTeams_8wekyb3d8bbwe\LocalCache\Microsoft\MSTeams\EBWebView\*\Cache\*", 0),
                (Root::Local, r"Packages\MSTeams_8wekyb3d8bbwe\LocalCache\Microsoft\MSTeams\EBWebView\*\Code Cache\*", 0),
                (Root::Local, r"Packages\MSTeams_8wekyb3d8bbwe\LocalCache\Microsoft\MSTeams\EBWebView\*\GPUCache\*", 0),
            ],
        )
    },
    Kind {
        closed: &["code.exe"],
        ..plain(
            "vscode",
            "Cache de Visual Studio Code",
            "Copies de travail du logiciel. Tes projets et tes réglages restent.",
            '\u{E943}',
            0x45B8FF,
            &[
                (Root::Roaming, r"Code\Cache\*", 0),
                (Root::Roaming, r"Code\CachedData\*", 0),
                (Root::Roaming, r"Code\CachedExtensionVSIXs\*", 0),
                (Root::Roaming, r"Code\Code Cache\*", 0),
                (Root::Roaming, r"Code\GPUCache\*", 0),
                (Root::Roaming, r"Code\DawnGraphiteCache\*", 0),
                (Root::Roaming, r"Code\DawnWebGPUCache\*", 0),
            ],
        )
    },
    Kind {
        closed: &["steam.exe", "steamwebhelper.exe"],
        ..plain(
            "steam",
            "Cache de Steam",
            "Pages de la boutique. Tes jeux et tes sauvegardes restent.",
            '\u{E7FC}',
            0x5B9DFF,
            &[
                (Root::Local, r"Steam\htmlcache\Cache\*", 0),
                (Root::Local, r"Steam\htmlcache\Code Cache\*", 0),
                (Root::Local, r"Steam\htmlcache\GPUCache\*", 0),
                (Root::Local, r"Steam\htmlcache\*\Cache\*", 0),
                (Root::Local, r"Steam\htmlcache\*\Code Cache\*", 0),
                (Root::Local, r"Steam\htmlcache\*\GPUCache\*", 0),
            ],
        )
    },
    Kind {
        closed: &["epicgameslauncher.exe", "epicwebhelper.exe"],
        ..plain(
            "epic",
            "Cache d'Epic Games",
            "Pages de la boutique. Tes jeux et tes sauvegardes restent.",
            '\u{E7FC}',
            0x8E98AC,
            &[(Root::Local, r"EpicGamesLauncher\Saved\webcache*\Cache\*", 0), (Root::Local, r"EpicGamesLauncher\Saved\webcache*\Code Cache\*", 0), (Root::Local, r"EpicGamesLauncher\Saved\webcache*\*\Cache\*", 0)],
        )
    },
    plain(
        "rapports",
        "Rapports de plantage",
        "Notes prises quand un programme s'est arrêté tout seul, de plus de 7 jours.",
        '\u{E7BA}',
        0xF6BE4F,
        &[(Root::Local, r"CrashDumps\*", 7), (Root::Local, r"Microsoft\Windows\WER\ReportQueue\*", 7), (Root::Local, r"Microsoft\Windows\WER\ReportArchive\*", 7)],
    ),
    Kind {
        admin: true,
        ..plain(
            "miseajour",
            "Restes de mises à jour de Windows",
            "Téléchargements déjà installés, de plus de 10 jours.",
            '\u{E895}',
            0x45B8FF,
            &[(Root::Windows, r"SoftwareDistribution\Download\*", 10)],
        )
    },
    Kind {
        admin: true,
        ..plain("windows", "Fichiers temporaires de Windows", "Intacts depuis plus de 3 jours.", '\u{E770}', 0x5B9DFF, &[(Root::Windows, r"Temp\*", 3)])
    },
    Kind {
        admin: true,
        safe: false,
        ..plain(
            "ecransbleus",
            "Rapports d'écran bleu",
            "Utiles seulement si tu fais réparer ton PC. De plus de 30 jours.",
            '\u{E7BA}',
            0xEF5F6B,
            &[
                (Root::Windows, r"MEMORY.DMP", 30),
                (Root::Windows, r"Minidump\*", 30),
                (Root::Windows, r"LiveKernelReports\*", 30),
                (Root::Data, r"Microsoft\Windows\WER\ReportQueue\*", 30),
                (Root::Data, r"Microsoft\Windows\WER\ReportArchive\*", 30),
            ],
        )
    },
    Kind { safe: false, ..plain(BIN, "Corbeille", "Ce que tu as jeté s'efface pour de bon.", '\u{E74D}', 0x8E98AC, &[]) },
    Kind {
        safe: false,
        ..plain(
            "graphismes",
            "Cache graphique des jeux",
            "Se refait tout seul, mais tes jeux saccaderont à leur prochain lancement.",
            '\u{E7FC}',
            0xA583F5,
            &[
                (Root::Local, r"D3DSCache\*", 0),
                (Root::Local, r"NVIDIA\DXCache\*", 0),
                (Root::Local, r"NVIDIA\GLCache\*", 0),
                (Root::Low, r"NVIDIA\PerDriverVersion\DXCache\*", 0),
                (Root::Local, r"AMD\DxCache\*", 0),
                (Root::Local, r"AMD\DxcCache\*", 0),
                (Root::Local, r"AMD\VkCache\*", 0),
                (Root::Local, r"Intel\ShaderCache\*", 0),
            ],
        )
    },
    Kind {
        safe: false,
        ..plain(
            "developpement",
            "Caches de développement",
            "npm, pip, NuGet, Gradle, Cargo : se retéléchargent au prochain besoin.",
            '\u{E943}',
            0x4CC98A,
            &[
                (Root::Local, r"npm-cache\_cacache\*", 0),
                (Root::Local, r"pip\cache\*", 0),
                (Root::Local, r"Yarn\Cache\*", 0),
                (Root::Local, r"NuGet\v3-cache\*", 0),
                (Root::Local, r"go-build\*", 0),
                (Root::Home, r".gradle\caches\*", 0),
                (Root::Home, r".cargo\registry\cache\*", 0),
                (Root::Home, r".cargo\registry\src\*", 0),
            ],
        )
    },
];

pub fn kind(id: &str) -> Option<&'static Kind> {
    KINDS.iter().find(|k| k.id == id)
}

/// Ce qu'une catégorie contient.
#[derive(Clone, Copy, Default, PartialEq, Debug)]
pub struct Found {
    pub bytes: u64,
    pub files: u64,
    /// Windows refuse la lecture sans administrateur : taille inconnue.
    pub hidden: bool,
}

/// Ce qui est vraiment parti.
#[derive(Clone, Copy, Default, PartialEq, Debug)]
pub struct Freed {
    pub bytes: u64,
    pub files: u64,
    /// Fichiers encore utilisés, laissés en place.
    pub kept: u64,
}

impl std::ops::AddAssign for Freed {
    fn add_assign(&mut self, o: Freed) {
        self.bytes += o.bytes;
        self.files += o.files;
        self.kept += o.kept;
    }
}

struct Unit {
    path: PathBuf,
    dir: bool,
    /// Âge minimal, en centaines de nanosecondes.
    age: i64,
}

/// `modele*fin` : un seul astérisque suffit ici.
fn matches(pattern: &str, name: &str) -> bool {
    let (pattern, name) = (pattern.to_lowercase(), name.to_lowercase());
    match pattern.split_once('*') {
        Some((a, b)) => name.len() >= a.len() + b.len() && name.starts_with(a) && name.ends_with(b),
        None => pattern == name,
    }
}

/// Déplie un motif. `true` en plus si Windows a refusé de lire un dossier.
fn units(kind: &Kind, bases: &Bases) -> (Vec<Unit>, bool) {
    let (mut found, mut refused) = (Vec::new(), false);
    let mut buffer = Buffer::default();
    for &(root, pattern, days) in kind.what {
        let mut dirs = bases.of(root);
        let parts: Vec<&str> = pattern.split('\\').collect();
        for (i, part) in parts.iter().enumerate() {
            let last = i + 1 == parts.len();
            let mut next = Vec::new();
            for dir in dirs {
                if !part.contains('*') && !last {
                    next.push(dir.join(part));
                    continue;
                }
                let read = disk::read_dir(&dir, &mut buffer, &mut |e| {
                    let name = from_wide(e.name);
                    if e.is_link() || e.attrs & REMOTE != 0 || !matches(part, &name.to_string_lossy()) {
                        return true;
                    }
                    if last {
                        found.push(Unit { path: dir.join(&name), dir: e.is_dir(), age: days * DAY });
                    } else if e.is_dir() {
                        next.push(dir.join(&name));
                    }
                    true
                });
                refused |= read.is_err_and(|e| e.raw_os_error() == Some(5));
            }
            dirs = next;
        }
    }
    (found, refused)
}

#[derive(Default)]
struct Measure {
    bytes: u64,
    files: u64,
    newest: i64,
    /// Contient un fichier resté en ligne, ou un dossier illisible : ne pas y toucher.
    odd: bool,
}

fn measure(unit: &Unit, buffer: &mut Buffer, stop: &AtomicBool) -> Measure {
    let mut m = Measure::default();
    let mut dirs = Vec::new();
    // L'élément lui-même, vu depuis son dossier.
    let Ok(meta) = unit.path.symlink_metadata() else { return Measure { odd: true, ..m } };
    use std::os::windows::fs::MetadataExt;
    m.newest = (meta.last_write_time().max(meta.creation_time())) as i64;
    if unit.dir {
        dirs.push(unit.path.clone());
    } else {
        (m.bytes, m.files) = (meta.file_size(), 1);
    }
    while let Some(dir) = dirs.pop() {
        if stop.load(Ordering::Relaxed) {
            return Measure { odd: true, ..m };
        }
        let read = disk::read_real_dir(&dir, buffer, &mut |e| {
            m.newest = m.newest.max(e.modified).max(e.created);
            m.odd |= e.attrs & REMOTE != 0;
            if e.is_link() {
                return true;
            }
            if e.is_dir() {
                dirs.push(dir.join(from_wide(e.name)));
            } else {
                m.bytes += e.weight();
                m.files += 1;
            }
            true
        });
        m.odd |= read.is_err();
    }
    m
}

fn ripe(unit: &Unit, m: &Measure, now: i64) -> bool {
    !m.odd && (unit.age == 0 || now - m.newest > unit.age)
}

/// Pèse une catégorie, sans rien changer.
pub fn scan(kind: &Kind, bases: &Bases, stop: &AtomicBool) -> Found {
    if kind.id == BIN {
        return bin(bases);
    }
    let (units, hidden) = units(kind, bases);
    let (bytes, files, now) = (AtomicU64::new(0), AtomicU64::new(0), now());
    disk::pool(units, disk::threads(), stop, |_, unit, buffer, _| {
        let m = measure(&unit, buffer, stop);
        if ripe(&unit, &m, now) {
            bytes.fetch_add(m.bytes, Ordering::Relaxed);
            files.fetch_add(m.files, Ordering::Relaxed);
        }
    });
    Found { bytes: bytes.into_inner(), files: files.into_inner(), hidden }
}

/// Efface une catégorie. Tout est revérifié à l'instant : l'analyse a pu vieillir.
pub fn clean(kind: &Kind, bases: &Bases, stop: &AtomicBool, freed: &AtomicU64) -> Freed {
    if kind.id == BIN {
        let had = bin(bases);
        let gone = empty_bin(bases);
        let left = if gone { Found::default() } else { bin(bases) };
        let done = Freed { bytes: had.bytes.saturating_sub(left.bytes), files: had.files.saturating_sub(left.files), kept: left.files };
        freed.fetch_add(done.bytes, Ordering::Relaxed);
        return done;
    }
    let (units, _) = units(kind, bases);
    let (total, now) = (Mutex::new(Freed::default()), now());
    disk::pool(units, disk::threads(), stop, |_, unit, buffer, _| {
        let m = measure(&unit, buffer, stop);
        if !ripe(&unit, &m, now) {
            return;
        }
        let done = remove(&unit, buffer, stop, freed);
        *total.lock().unwrap_or_else(|e| e.into_inner()) += done;
    });
    total.into_inner().unwrap_or_else(|e| e.into_inner())
}

fn remove(unit: &Unit, buffer: &mut Buffer, stop: &AtomicBool, freed: &AtomicU64) -> Freed {
    let mut done = Freed::default();
    if !unit.dir {
        erase_file(&unit.path, 0, &mut done, freed);
        return done;
    }
    // Un dossier temporaire part en entier : s'il refuse de changer de nom, un programme s'en sert.
    let aside = (unit.age > 0).then(|| {
        let mut name = unit.path.file_name().unwrap_or_default().to_owned();
        name.push(".a-effacer");
        unit.path.with_file_name(name)
    });
    let place = aside.as_ref().unwrap_or(&unit.path);
    if aside.is_some() && (place.symlink_metadata().is_ok() || std::fs::rename(&unit.path, place).is_err()) {
        done.kept += 1;
        return done;
    }
    erase_dir(place, buffer, stop, freed, &mut done);
    if aside.is_some() && place.is_dir() {
        let _ = std::fs::rename(place, &unit.path);
    }
    done
}

/// Vide puis retire un dossier. Un lien est retiré, jamais suivi.
fn erase_dir(dir: &Path, buffer: &mut Buffer, stop: &AtomicBool, freed: &AtomicU64, done: &mut Freed) {
    // Immobilisé jusqu'au bout : un lien glissé à sa place enverrait l'effacement ailleurs.
    let Some(held) = disk::hold(dir) else {
        done.kept += 1;
        return;
    };
    let (mut dirs, mut files, mut links) = (Vec::new(), Vec::new(), Vec::new());
    let _ = disk::read_real_dir(dir, buffer, &mut |e| {
        let path = dir.join(from_wide(e.name));
        match (e.is_link(), e.is_dir()) {
            (true, true) => links.push(path),
            (false, true) => dirs.push(path),
            _ => files.push((path, e.weight())),
        }
        true
    });
    for (f, size) in files {
        if stop.load(Ordering::Relaxed) {
            return;
        }
        erase_file(&f, size, done, freed);
    }
    for d in dirs {
        erase_dir(&d, buffer, stop, freed, done);
    }
    for l in links {
        let _ = drop_dir(&l);
    }
    drop(held);
    let _ = drop_dir(dir);
}

fn drop_dir(path: &Path) -> Result<(), i32> {
    let name = disk::wide(path);
    unlock_and_retry(&name, |n| unsafe { RemoveDirectoryW(n) })
}

/// `size` : 0 si elle n'est pas encore connue.
fn erase_file(path: &Path, size: u64, done: &mut Freed, freed: &AtomicU64) {
    let size = if size > 0 { size } else { path.symlink_metadata().map_or(0, |m| m.len()) };
    let name = disk::wide(path);
    if unlock_and_retry(&name, |n| unsafe { DeleteFileW(n) }).is_ok() {
        done.bytes += size;
        done.files += 1;
        freed.fetch_add(size, Ordering::Relaxed);
    } else {
        done.kept += 1;
    }
}

/// Un élément en lecture seule refuse de partir : retire cette protection, puis réessaie.
fn unlock_and_retry(name: &[u16], act: impl Fn(PCWSTR) -> windows::core::Result<()>) -> Result<(), i32> {
    const DENIED: i32 = 5;
    let name = PCWSTR(name.as_ptr());
    act(name).map_err(|e| win32(&e)).or_else(|code| unsafe {
        let attrs = GetFileAttributesW(name);
        if code != DENIED || attrs == INVALID_FILE_ATTRIBUTES || attrs & FILE_ATTRIBUTE_READONLY.0 == 0 {
            return Err(code);
        }
        let _ = SetFileAttributesW(name, FILE_FLAGS_AND_ATTRIBUTES(attrs & !FILE_ATTRIBUTE_READONLY.0));
        act(name).map_err(|e| {
            let _ = SetFileAttributesW(name, FILE_FLAGS_AND_ATTRIBUTES(attrs));
            win32(&e)
        })
    })
}

// ---------------------------------------------------------------- corbeille

fn bin(bases: &Bases) -> Found {
    if bases.trial.is_some() {
        return Found::default();
    }
    let mut info = SHQUERYRBINFO { cbSize: size_of::<SHQUERYRBINFO>() as u32, ..Default::default() };
    match unsafe { SHQueryRecycleBinW(PCWSTR::null(), &mut info) } {
        Ok(()) => Found { bytes: info.i64Size.max(0) as u64, files: info.i64NumItems.max(0) as u64, hidden: false },
        Err(_) => Found::default(),
    }
}

fn empty_bin(bases: &Bases) -> bool {
    bases.trial.is_none() && unsafe { SHEmptyRecycleBinW(None, PCWSTR::null(), SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND).is_ok() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, File, FileTimes};
    use std::os::windows::fs::{FileTimesExt, OpenOptionsExt};
    use std::time::{Duration, SystemTime};

    fn trial(name: &str) -> (PathBuf, Bases) {
        let root = std::env::temp_dir().join(format!("opti-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        (root.clone(), Bases::under(&root))
    }

    fn put(path: &Path, size: usize, days: u64) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, vec![7u8; size]).unwrap();
        age(path, days);
    }

    /// Vieillit un fichier ou un dossier.
    fn age(path: &Path, days: u64) {
        let t = SystemTime::now() - Duration::from_secs(days * 86_400);
        let f = File::options().write(true).custom_flags(0x0200_0000).open(path).unwrap();
        f.set_times(FileTimes::new().set_modified(t).set_accessed(t).set_created(t)).unwrap();
    }

    fn wipe(id: &str, b: &Bases) -> (Found, Freed) {
        let stop = AtomicBool::new(false);
        let k = kind(id).unwrap();
        (scan(k, b, &stop), clean(k, b, &stop, &AtomicU64::new(0)))
    }

    #[test]
    fn old_leftovers_go_and_recent_ones_stay() {
        let (root, b) = trial("temp");
        let temp = b.of(Root::Temp).remove(0);
        put(&temp.join("vieux.tmp"), 100, 9);
        put(&temp.join("neuf.tmp"), 100, 0);
        put(&temp.join(r"vieux dossier\a\b.bin"), 1000, 9);
        put(&temp.join(r"mixte\ancien.bin"), 500, 9);
        put(&temp.join(r"mixte\recent.bin"), 500, 1);
        for d in [r"vieux dossier\a", "vieux dossier", "mixte"] {
            age(&temp.join(d), 9);
        }
        let mut ro = fs::metadata(temp.join("vieux.tmp")).unwrap().permissions();
        ro.set_readonly(true);
        fs::set_permissions(temp.join("vieux.tmp"), ro).unwrap();
        let (found, freed) = wipe("temporaires", &b);
        assert_eq!((found.bytes, found.files), (1100, 2));
        assert_eq!(freed, Freed { bytes: 1100, files: 2, kept: 0 });
        assert!(!temp.join("vieux dossier").exists() && !temp.join("vieux.tmp").exists());
        assert!(temp.join(r"mixte\ancien.bin").exists() && temp.join("neuf.tmp").exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_folder_in_use_is_left_whole() {
        let (root, b) = trial("occupe");
        let temp = b.of(Root::Temp).remove(0);
        put(&temp.join(r"app\a.bin"), 10, 9);
        put(&temp.join(r"app\b.bin"), 10, 9);
        age(&temp.join("app"), 9);
        let held = File::options().read(true).share_mode(1).open(temp.join(r"app\b.bin")).unwrap();
        let (_, freed) = wipe("temporaires", &b);
        assert_eq!((freed.files, freed.kept), (0, 1));
        assert!(temp.join(r"app\a.bin").exists() && temp.join(r"app\b.bin").exists());
        drop(held);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn links_are_never_followed() {
        let (root, b) = trial("liens");
        let temp = b.of(Root::Temp).remove(0);
        let treasure = root.join(r"precieux\photo.jpg");
        put(&treasure, 50, 900);
        fs::create_dir_all(temp.join("dossier")).unwrap();
        for link in [temp.join("raccourci"), temp.join(r"dossier\raccourci")] {
            let made = std::process::Command::new("cmd").args(["/c", "mklink", "/J"]).arg(&link).arg(root.join("precieux")).output().unwrap();
            assert!(made.status.success());
        }
        put(&temp.join(r"dossier\reste.tmp"), 30, 9);
        age(&temp.join("dossier"), 9);
        let stop = AtomicBool::new(false);
        // Âge nul : même sans la protection de l'âge, la cible doit rester.
        let k = Kind { id: "essai", what: &[(Root::Temp, "*", 0)], ..plain("essai", "", "", ' ', 0, &[]) };
        clean(&k, &b, &stop, &AtomicU64::new(0));
        assert!(treasure.exists());
        assert!(!temp.join("dossier").exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn browsers_lose_their_cache_only() {
        let (root, b) = trial("navigateur");
        let chrome = b.of(Root::Local).remove(0).join(r"Google\Chrome\User Data");
        for name in [r"Default\Cache\Cache_Data\f_1", r"Profile 2\Code Cache\js\x", r"ShaderCache\d"] {
            put(&chrome.join(name), 200, 0);
        }
        let precious = [r"Default\Login Data", r"Default\History", r"Default\Network\Cookies", r"Local State", r"Default\Bookmarks"];
        for name in precious {
            put(&chrome.join(name), 10, 900);
        }
        let (found, freed) = wipe("chrome", &b);
        assert_eq!((found.bytes, freed.bytes, freed.files), (600, 600, 3));
        assert!(precious.iter().all(|n| chrome.join(n).exists()));
        assert!(chrome.join(r"Default\Cache").is_dir());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn patterns_stay_inside_named_folders() {
        assert!(matches("*", "x") && matches("webcache*", "WebCache_4430") && !matches("Cache", "Cache2"));
        for k in KINDS {
            assert_eq!(KINDS.iter().filter(|o| o.id == k.id).count(), 1);
            for (root, pattern, days) in k.what {
                // Un motif nu ne vaut que pour le dossier temporaire, et seulement avec un âge.
                assert!(pattern.contains('\\') || (*root == Root::Temp && *days > 0) || pattern.ends_with(".DMP"), "{pattern}");
                assert!(!pattern.starts_with('*') || *root == Root::Temp, "{pattern}");
                assert!(!pattern.contains("..") && !pattern.contains(':'), "{pattern}");
            }
            // Avec les droits d'administrateur, jamais un dossier de l'utilisateur.
            assert!(!k.admin || k.what.iter().all(|w| matches!(w.0, Root::Windows | Root::Data)), "{}", k.id);
        }
    }
}
