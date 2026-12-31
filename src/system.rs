//! État du PC : disques, mémoire, programmes ouverts, et ce qui le ralentit vraiment.

use crate::base::Bases;
use crate::disk::from_wide;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use windows::Win32::Foundation::{CloseHandle, HANDLE, HLOCAL, LocalFree};
use windows::Win32::Graphics::Gdi::{
    DEVMODEW, DISPLAY_DEVICE_ATTACHED_TO_DESKTOP, DISPLAY_DEVICEW, ENUM_CURRENT_SETTINGS, ENUM_DISPLAY_SETTINGS_MODE, EnumDisplayDevicesW,
    EnumDisplaySettingsW,
};
use windows::Win32::Storage::FileSystem::*;
use windows::Win32::System::IO::DeviceIoControl;
use windows::Win32::System::Power::PowerGetActiveScheme;
use windows::Win32::System::ProcessStatus::{EnumProcesses, GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS, PROCESS_MEMORY_COUNTERS_EX};
use windows::Win32::System::SystemInformation::{GetTickCount64, GlobalMemoryStatusEx, MEMORYSTATUSEX};
use windows::Win32::System::Threading::{
    GetCurrentProcessId, OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE, QueryFullProcessImageNameW, TerminateProcess,
    WaitForSingleObject,
};
use windows::core::{GUID, HSTRING, PCWSTR, PWSTR};

// ---------------------------------------------------------------- disques

#[derive(Clone, PartialEq, Debug)]
pub struct Drive {
    pub letter: char,
    pub name: String,
    pub total: u64,
    pub free: u64,
    pub system: bool,
    /// Disque interne au format de Windows : le seul qu'on fouille. Les disques en ligne
    /// (Google Drive…) se présentent autrement, et les lire les téléchargerait.
    pub local: bool,
    /// Disque à plateaux.
    pub spins: bool,
}

impl Drive {
    pub fn used(&self) -> f32 {
        if self.total == 0 { 0.0 } else { 1.0 - self.free as f32 / self.total as f32 }
    }

    pub fn root(&self) -> PathBuf {
        format!("{}:\\", self.letter).into()
    }
}

pub fn drives() -> Vec<Drive> {
    let mask = unsafe { GetLogicalDrives() };
    let system = std::env::var("SystemDrive").unwrap_or_default();
    (0..26u8).filter(|i| mask & (1 << i) != 0).filter_map(|i| drive((b'A' + i) as char, system.starts_with((b'A' + i) as char))).collect()
}

fn drive(letter: char, system: bool) -> Option<Drive> {
    let root = HSTRING::from(format!("{letter}:\\"));
    let (mut label, mut format) = ([0u16; 261], [0u16; 64]);
    let (mut total, mut free) = (0u64, 0u64);
    let kind = unsafe {
        let kind = GetDriveTypeW(&root);
        // Disques internes et clés USB seulement : un réseau absent ferait attendre.
        if kind != 2 && kind != 3 {
            return None;
        }
        GetVolumeInformationW(&root, Some(&mut label), None, None, None, Some(&mut format)).ok()?;
        GetDiskFreeSpaceExW(&root, None, Some(&mut total), Some(&mut free)).ok()?;
        kind
    };
    let text = |b: &[u16]| String::from_utf16_lossy(&b[..b.iter().position(|&c| c == 0).unwrap_or(0)]);
    let (name, format) = (text(&label), text(&format));
    let fixed = kind == 3;
    let name = if !name.is_empty() {
        name
    } else if fixed {
        "Disque local".into()
    } else {
        "Clé USB".into()
    };
    Some(Drive { letter, name, total, free, system, local: fixed && (format == "NTFS" || format == "ReFS"), spins: fixed && spins(letter) })
}

/// Demande au disque s'il a une tête de lecture à déplacer.
fn spins(letter: char) -> bool {
    const QUERY: u32 = 0x2D_1400;
    let name = HSTRING::from(format!(r"\\.\{letter}:"));
    unsafe {
        let share = FILE_SHARE_READ | FILE_SHARE_WRITE;
        let Ok(h) = CreateFileW(&name, 0, share, None, OPEN_EXISTING, FILE_FLAGS_AND_ATTRIBUTES(0), None) else { return false };
        let (ask, mut answer, mut read) = ([7u32, 0, 0], [0u32; 3], 0);
        let asked = DeviceIoControl(h, QUERY, Some(ask.as_ptr().cast()), 12, Some(answer.as_mut_ptr().cast()), 12, Some(&mut read), None);
        let _ = CloseHandle(h);
        asked.is_ok() && answer[2] & 0xff != 0
    }
}

pub fn free_space(path: &Path) -> u64 {
    let mut free = 0;
    unsafe {
        let _ = GetDiskFreeSpaceExW(&HSTRING::from(path), Some(&mut free), None, None);
    }
    free
}

// ---------------------------------------------------------------- mémoire et programmes

#[derive(Clone, Copy, Default, PartialEq, Debug)]
pub struct Memory {
    pub total: u64,
    pub used: u64,
}

pub fn memory() -> Memory {
    let mut m = MEMORYSTATUSEX { dwLength: size_of::<MEMORYSTATUSEX>() as u32, ..Default::default() };
    unsafe {
        let _ = GlobalMemoryStatusEx(&mut m);
    }
    Memory { total: m.ullTotalPhys, used: m.ullTotalPhys - m.ullAvailPhys }
}

#[derive(Clone, PartialEq, Debug)]
pub struct Process {
    pub path: PathBuf,
    pub memory: u64,
}

/// Programmes ouverts, sauf ceux que Windows protège.
pub fn processes() -> Vec<Process> {
    let mut ids = vec![0u32; 4096];
    let mut size = 0;
    unsafe {
        if EnumProcesses(ids.as_mut_ptr(), (ids.len() * 4) as u32, &mut size).is_err() {
            return Vec::new();
        }
        ids.truncate(size as usize / 4);
        ids.iter().filter(|id| **id != 0).filter_map(|&id| {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, id).ok()?;
            let p = describe(h);
            let _ = CloseHandle(h);
            p
        }).collect()
    }
}

unsafe fn describe(h: HANDLE) -> Option<Process> {
    unsafe {
        let mut name = [0u16; 1024];
        let mut len = name.len() as u32;
        QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, PWSTR(name.as_mut_ptr()), &mut len).ok()?;
        let mut c = PROCESS_MEMORY_COUNTERS_EX { cb: size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32, ..Default::default() };
        GetProcessMemoryInfo(h, (&raw mut c).cast::<PROCESS_MEMORY_COUNTERS>(), c.cb).ok()?;
        // La part propre au programme, au plus ce qui est vraiment en mémoire.
        Some(Process { path: from_wide(&name[..len as usize]), memory: (c.PrivateUsage.min(c.WorkingSetSize)) as u64 })
    }
}

/// Arrête tous les programmes ouverts depuis ce fichier, et attend qu'ils aient lâché leur
/// fichier. Retourne combien ont été arrêtés.
pub fn stop(exe: &Path) -> Result<usize, String> {
    let mut ids = vec![0u32; 4096];
    let mut size = 0;
    let (mut stopped, mut refused) = (0, 0);
    unsafe {
        EnumProcesses(ids.as_mut_ptr(), (ids.len() * 4) as u32, &mut size).map_err(|e| e.message())?;
        ids.truncate(size as usize / 4);
        let me = GetCurrentProcessId();
        for id in ids.into_iter().filter(|id| *id != 0 && *id != me) {
            let Ok(h) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, id) else { continue };
            let is_it = describe(h).is_some_and(|p| same(&p.path, exe));
            let _ = CloseHandle(h);
            if !is_it {
                continue;
            }
            match OpenProcess(PROCESS_TERMINATE | PROCESS_SYNCHRONIZE, false, id) {
                Ok(h) => {
                    if TerminateProcess(h, 1).is_ok() {
                        WaitForSingleObject(h, 3000);
                        stopped += 1;
                    } else {
                        refused += 1;
                    }
                    let _ = CloseHandle(h);
                }
                Err(_) => refused += 1,
            }
        }
    }
    if refused > 0 { Err("Windows n'a pas laissé arrêter ce programme. Redémarre le PC, puis relance l'analyse.".into()) } else { Ok(stopped) }
}

pub fn is_running(all: &[Process], names: &[&str]) -> bool {
    all.iter().any(|p| p.path.file_name().is_some_and(|n| names.contains(&n.to_string_lossy().to_lowercase().as_str())))
}

#[derive(Clone, PartialEq, Debug)]
pub struct Hungry {
    pub name: String,
    pub path: PathBuf,
    pub memory: u64,
}

/// Les programmes qui prennent le plus de mémoire, processus regroupés.
pub fn hungriest(all: &[Process], count: usize) -> Vec<Hungry> {
    let mut sums: HashMap<&Path, u64> = HashMap::new();
    for p in all {
        *sums.entry(&p.path).or_default() += p.memory;
    }
    let mut sums: Vec<(&Path, u64)> = sums.into_iter().collect();
    sums.sort_by_key(|s| std::cmp::Reverse(s.1));
    sums.into_iter().take(count).map(|(path, memory)| Hungry { name: title(path), path: path.into(), memory }).collect()
}

/// Mémoire prise par les programmes d'un même dossier.
pub fn memory_beside(all: &[Process], exe: &Path) -> u64 {
    let Some(dir) = exe.parent() else { return 0 };
    let shared = dir.to_string_lossy().to_lowercase().contains(r"\windows");
    all.iter().filter(|p| if shared { same(&p.path, exe) } else { below(&p.path, dir) }).map(|p| p.memory).sum()
}

pub fn same(a: &Path, b: &Path) -> bool {
    a.as_os_str().eq_ignore_ascii_case(b.as_os_str())
}

pub fn below(path: &Path, dir: &Path) -> bool {
    path.ancestors().skip(1).any(|a| same(a, dir))
}

/// Nom et éditeur écrits dans un programme.
pub fn version_info(exe: &Path) -> (String, String) {
    let name = HSTRING::from(exe);
    unsafe {
        let size = GetFileVersionInfoSizeW(&name, None);
        if size == 0 {
            return Default::default();
        }
        let mut data = vec![0u8; size as usize];
        if GetFileVersionInfoW(&name, None, size, data.as_mut_ptr().cast()).is_err() {
            return Default::default();
        }
        let query = |path: &str| {
            let (mut at, mut len) = (std::ptr::null_mut(), 0u32);
            let found = VerQueryValueW(data.as_ptr().cast(), &HSTRING::from(path), &mut at, &mut len).as_bool();
            (found && len > 0 && !at.is_null()).then_some((at, len))
        };
        let lang = query(r"\VarFileInfo\Translation").filter(|(_, l)| *l >= 4).map_or(0x0409_04B0, |(p, _)| {
            let p = p as *const u16;
            (*p as u32) << 16 | *p.add(1) as u32
        });
        let text = |field: &str| {
            query(&format!(r"\StringFileInfo\{lang:08x}\{field}")).map_or(String::new(), |(p, len)| {
                let s = std::slice::from_raw_parts(p as *const u16, len as usize);
                String::from_utf16_lossy(s).trim_end_matches('\0').trim().to_owned()
            })
        };
        (text("FileDescription"), text("CompanyName"))
    }
}

pub fn title(exe: &Path) -> String {
    let (name, _) = version_info(exe);
    if name.is_empty() || name.len() > 60 { exe.file_stem().unwrap_or_default().to_string_lossy().into_owned() } else { name }
}

// ---------------------------------------------------------------- conseils

/// Où mène un conseil.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fix {
    None,
    Clean,
    Startup,
    /// Onglet « Sécurité ».
    Guard,
    /// Page des Paramètres de Windows.
    Settings(&'static str),
}

#[derive(Clone, PartialEq, Debug)]
pub struct Tip {
    pub glyph: char,
    pub title: String,
    pub detail: String,
    /// À régler, ou simplement à savoir.
    pub bad: bool,
    pub fix: Fix,
    pub label: &'static str,
}

fn tip(glyph: char, title: impl Into<String>, detail: impl Into<String>, fix: Fix, label: &'static str) -> Tip {
    Tip { glyph, title: title.into(), detail: detail.into(), bad: true, fix, label }
}

/// Ce qui ralentit vraiment ce PC, et rien d'autre.
pub fn tips(bases: &Bases, drives: &[Drive], memory: Memory) -> Vec<Tip> {
    let mut out = Vec::new();
    if let Some(d) = drives.iter().find(|d| d.system) {
        if d.free < d.total / 10 {
            out.push(tip('\u{EDA2}', "Le disque de Windows est presque plein", "Sous 10 % de place, Windows ralentit et ses mises à jour échouent.", Fix::Clean, "Nettoyer"));
        }
        if d.spins {
            out.push(tip('\u{EDA2}', "Windows est sur un disque dur", "Un SSD changerait tout : c'est le vrai coup d'accélérateur de ce PC.", Fix::None, ""));
        }
    }
    if let Some((now, max)) = slow_screen() {
        out.push(tip('\u{E7F4}', format!("Ton écran est à {now} Hz, il sait faire {max} Hz"), "L'image sera bien plus fluide, sans rien coûter.", Fix::Settings("ms-settings:display-advanced"), "Régler"));
    }
    if saving_power() {
        out.push(tip('\u{E83F}', "Mode économie d'énergie actif", "Le processeur est bridé. Choisis « Équilibré » si ton PC est branché.", Fix::Settings("ms-settings:powersleep"), "Régler"));
    }
    let days = unsafe { GetTickCount64() } / 86_400_000;
    if days >= 7 {
        out.push(tip('\u{E777}', format!("Pas redémarré depuis {days} jours"), "« Éteindre » ne suffit pas : choisis « Redémarrer » dans le menu Démarrer.", Fix::None, ""));
    }
    if memory.total > 0 && memory.used * 100 / memory.total >= 88 {
        out.push(tip('\u{E950}', "Mémoire presque pleine", "Ferme un des programmes ci-contre, ou enlève-le du démarrage.", Fix::Startup, "Voir"));
    }
    if bases.trial.is_none() && drives.iter().filter(|d| d.system).any(|d| d.root().join("Windows.old").is_dir()) {
        out.push(tip('\u{E81C}', "L'ancien Windows est encore là", "Il prend souvent plus de 10 Go. Seul Windows sait l'enlever proprement.", Fix::Settings("ms-settings:storagesense"), "Ouvrir"));
    }
    out
}

/// Fréquence actuelle et meilleure fréquence d'un écran qui n'est pas à son maximum.
fn slow_screen() -> Option<(u32, u32)> {
    unsafe {
        for i in 0..16 {
            let mut d = DISPLAY_DEVICEW { cb: size_of::<DISPLAY_DEVICEW>() as u32, ..Default::default() };
            if !EnumDisplayDevicesW(PCWSTR::null(), i, &mut d, 0).as_bool() {
                break;
            }
            if !d.StateFlags.contains(DISPLAY_DEVICE_ATTACHED_TO_DESKTOP) {
                continue;
            }
            let name = PCWSTR(d.DeviceName.as_ptr());
            let mode = |n| {
                let mut m = DEVMODEW { dmSize: size_of::<DEVMODEW>() as u16, ..Default::default() };
                EnumDisplaySettingsW(name, n, &mut m).as_bool().then_some(m)
            };
            let Some(now) = mode(ENUM_CURRENT_SETTINGS) else { continue };
            let best = (0..).map_while(|n| mode(ENUM_DISPLAY_SETTINGS_MODE(n))).filter(|m| m.dmPelsWidth == now.dmPelsWidth && m.dmPelsHeight == now.dmPelsHeight).map(|m| m.dmDisplayFrequency).max();
            // 59 et 60 Hz, 143 et 144 Hz : le même réglage, arrondi autrement.
            if let Some(best) = best.filter(|b| now.dmDisplayFrequency > 1 && *b >= now.dmDisplayFrequency + 10) {
                return Some((now.dmDisplayFrequency, best));
            }
        }
    }
    None
}

fn saving_power() -> bool {
    const SAVER: GUID = GUID::from_u128(0xa1841308_3541_4fab_bc81_f71556f20b4a);
    unsafe {
        let mut p: *mut GUID = std::ptr::null_mut();
        if PowerGetActiveScheme(None, &mut p).is_err() || p.is_null() {
            return false;
        }
        let saver = *p == SAVER;
        let _ = LocalFree(Some(HLOCAL(p.cast())));
        saver
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Arrête un programme à nous et lui seul : une copie de l'invite de commandes de Windows, sans
    /// fenêtre, qui attend une touche. Si l'essai s'interrompt, elle s'éteint d'elle-même.
    #[test]
    fn stops_only_the_program_it_is_given() {
        use std::os::windows::process::CommandExt;
        use std::process::{Command, Stdio};
        let dir = std::env::temp_dir().join(format!("opti-arret-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("essai-arret.exe");
        let windows = PathBuf::from(std::env::var_os("SystemRoot").unwrap());
        std::fs::copy(windows.join(r"System32\cmd.exe"), &exe).unwrap();
        // 0x0800_0000 : sans fenêtre. L'entrée reste ouverte de notre côté : « pause » attend.
        let start = || Command::new(&exe).args(["/d", "/c", "pause"]).creation_flags(0x0800_0000).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
        let (mut a, mut b) = (start(), start());
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(a.try_wait().unwrap().is_none() && b.try_wait().unwrap().is_none(), "les deux attendent");
        assert_eq!(stop(Path::new(r"C:\rien\essai-arret.exe")), Ok(0), "même nom, autre dossier : pas touché");
        assert!(a.try_wait().unwrap().is_none());
        assert_eq!(stop(&exe), Ok(2));
        assert!(a.try_wait().unwrap().is_some() && b.try_wait().unwrap().is_some());
        assert_eq!(stop(&exe), Ok(0));
        // Le fichier est libéré : il peut partir en quarantaine.
        std::fs::remove_file(&exe).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sees_this_computer() {
        let m = memory();
        assert!(m.used > 0 && m.used < m.total);
        let all = processes();
        let me = std::env::current_exe().unwrap();
        assert!(all.iter().any(|p| same(&p.path, &me) && p.memory > 0));
        assert!(drives().iter().any(|d| d.system && d.local && d.free > 0 && d.free < d.total));
        assert!(!hungriest(&all, 3).is_empty());
        let (name, maker) = version_info(Path::new(r"C:\Windows\explorer.exe"));
        assert!(!name.is_empty() && maker.contains("Microsoft"), "{name} {maker}");
    }

    #[test]
    fn folders_compare_whole_names() {
        assert!(below(Path::new(r"C:\Jeux\Steam\a.exe"), Path::new(r"c:\jeux\steam")));
        assert!(!below(Path::new(r"C:\Jeux\SteamVR\a.exe"), Path::new(r"C:\Jeux\Steam")));
    }
}
