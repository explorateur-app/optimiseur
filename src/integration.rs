//! Installation pour l'utilisateur courant, sans droits d'administrateur : programme,
//! raccourcis, désinstallation.

use std::io;
use std::path::{Path, PathBuf};
use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS};
use windows::Win32::Storage::Packaging::Appx::GetCurrentPackageFamilyName;
use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance, CoTaskMemFree, IPersistFile};
use windows::Win32::UI::Shell::{FOLDERID_Desktop, IShellLinkW, KF_FLAG_DEFAULT, SHCNE_CREATE, SHCNE_DELETE, SHCNE_ID, SHCNF_PATHW, SHChangeNotify, SHGetKnownFolderPath, ShellLink};
use windows::core::{HSTRING, Interface, PWSTR};
use winreg::RegKey;
use winreg::enums::HKEY_CURRENT_USER;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const SITE: &str = env!("CARGO_PKG_HOMEPAGE");

/// Entrée des « Applications installées » de Windows.
const UNINSTALL: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\Optimiseur";
const EXE: &str = "optimiseur.exe";
const FRESH: &str = "optimiseur.nouveau.exe";
/// Noms donnés au programme remplacé ; le second sert si le premier tourne encore.
const OLD: [&str; 2] = ["optimiseur.old.exe", "optimiseur.old2.exe"];
const LINK: &str = "Optimiseur.lnk";
const MENU: &str = r"Microsoft\Windows\Start Menu\Programs\Optimiseur.lnk";

/// Emplacements où l'installation écrit.
pub struct Spot {
    pub dir: PathBuf,
    appdata: PathBuf,
    desktop: PathBuf,
    /// Placé devant chaque clé du registre : vide, sauf pour les essais.
    keys: String,
}

fn ignore_missing(r: io::Result<()>) -> io::Result<()> {
    match r {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

fn desktop() -> Option<PathBuf> {
    unsafe {
        let p = SHGetKnownFolderPath(&FOLDERID_Desktop, KF_FLAG_DEFAULT, None).ok()?;
        let path = p.to_string().ok();
        CoTaskMemFree(Some(p.0.cast()));
        path.map(PathBuf::from)
    }
}

impl Spot {
    /// Les vrais emplacements. En développement, `OPTIMISEUR_RACINE` les détourne vers un dossier d'essai.
    pub fn here() -> Spot {
        if cfg!(debug_assertions)
            && let Some(root) = std::env::var_os("OPTIMISEUR_RACINE")
        {
            return Spot::under(&Path::new(&root).join("installation"), "installation");
        }
        let var = |name| PathBuf::from(std::env::var_os(name).unwrap_or_default());
        Spot {
            dir: var("LOCALAPPDATA").join(r"Programs\Optimiseur"),
            appdata: var("APPDATA"),
            desktop: desktop().unwrap_or_else(|| var("USERPROFILE").join("Desktop")),
            keys: String::new(),
        }
    }

    /// Installation d'essai, entièrement contenue dans `root` et dans une clé à part.
    fn under(root: &Path, name: &str) -> Spot {
        Spot { dir: root.join("programme"), appdata: root.join("appdata"), desktop: root.join("bureau"), keys: format!(r"Software\Optimiseur-essai\{name}\") }
    }

    pub fn exe(&self) -> PathBuf {
        self.dir.join(EXE)
    }

    fn key(&self, path: &str) -> String {
        format!("{}{path}", self.keys)
    }

    pub fn is_installed(&self) -> bool {
        self.exe().is_file()
    }

    /// Raccourci sur le Bureau : le choix en place, ou oui à une première installation.
    pub fn wants_desktop(&self) -> bool {
        !self.is_installed() || self.desktop.join(LINK).is_file()
    }

    /// Copie le programme à un emplacement stable, avec ses raccourcis et sa désinstallation.
    pub fn install(&self, on_desktop: bool, step: &mut dyn FnMut(f32, &str)) -> io::Result<()> {
        step(0.1, "Copie du programme");
        put_program(&self.dir)?;
        step(0.6, "Raccourcis");
        self.put_link(&self.appdata.join(MENU))?;
        let link = self.desktop.join(LINK);
        if on_desktop {
            self.put_link(&link)?;
        } else {
            drop_link(&link)?;
        }
        step(0.85, "Désinstallation");
        self.declare()?;
        step(1.0, "Terminé");
        Ok(())
    }

    fn put_link(&self, to: &Path) -> io::Result<()> {
        if let Some(dir) = to.parent() {
            std::fs::create_dir_all(dir)?;
        }
        make_link(to, &self.exe())?;
        tell(SHCNE_CREATE, to);
        Ok(())
    }

    /// Fait apparaître le programme dans les « Applications installées » de Windows.
    fn declare(&self) -> io::Result<()> {
        let exe = self.exe();
        let size = std::fs::metadata(&exe).map_or(0, |m| m.len() / 1024) as u32;
        let key = RegKey::predef(HKEY_CURRENT_USER).create_subkey(self.key(UNINSTALL))?.0;
        for (name, value) in [
            ("DisplayName", "Optimiseur".to_owned()),
            ("DisplayVersion", VERSION.to_owned()),
            ("Publisher", env!("CARGO_PKG_AUTHORS").to_owned()),
            ("DisplayIcon", exe.display().to_string()),
            ("InstallLocation", self.dir.display().to_string()),
            ("UninstallString", format!("\"{}\" --desinstaller", exe.display())),
            ("URLInfoAbout", SITE.to_owned()),
        ] {
            key.set_value(name, &value)?;
        }
        key.set_value("EstimatedSize", &size)?;
        key.set_value("NoModify", &1u32)?;
        key.set_value("NoRepair", &1u32)
    }

    /// Retire tout ce que l'installation a posé.
    /// Seuls les fichiers connus sont effacés : rien d'autre ne peut disparaître avec eux.
    pub fn uninstall(&self, settings: bool) -> io::Result<()> {
        drop_link(&self.desktop.join(LINK))?;
        drop_link(&self.appdata.join(MENU))?;
        ignore_missing(RegKey::predef(HKEY_CURRENT_USER).delete_subkey_all(self.key(UNINSTALL)))?;
        for name in [OLD[0], OLD[1], FRESH] {
            let _ = std::fs::remove_file(self.dir.join(name));
        }
        if settings {
            let data = crate::settings::data_dir();
            crate::growth::forget();
            for name in ["reglages.ini", "erreurs.txt"] {
                let _ = std::fs::remove_file(data.join(name));
            }
            let _ = std::fs::remove_dir(&data);
        }
        // Un programme ne peut pas s'effacer lui-même : il le demande pour après sa fermeture.
        if std::fs::remove_file(self.exe()).is_err() && self.exe().is_file() {
            erase_later(&self.exe(), &self.dir)?;
        }
        let _ = std::fs::remove_dir(&self.dir);
        Ok(())
    }
}

/// Copie le programme ouvert dans `dir`, à la place de l'ancien s'il y en a un.
fn put_program(dir: &Path) -> io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let exe = dir.join(EXE);
    let current = std::env::current_exe()?;
    if current.canonicalize().ok() == exe.canonicalize().ok() {
        return Ok(());
    }
    // Copié à côté puis échangé : une coupure laisse l'ancien programme intact.
    let fresh = dir.join(FRESH);
    std::fs::copy(&current, &fresh)?;
    // La copie n'est plus un fichier « venu d'internet » : le téléchargement a déjà été accepté.
    let _ = std::fs::remove_file(dir.join(format!("{FRESH}:Zone.Identifier")));
    // Un exe en cours d'utilisation peut être renommé, pas écrasé.
    let mut old = dir.join(OLD[0]);
    let had = exe.is_file();
    if had {
        let places = OLD.map(|name| dir.join(name));
        let free = places.iter().find(|p| std::fs::remove_file(p).is_ok() || !p.exists());
        old = free.unwrap_or(&places[0]).clone();
        std::fs::rename(&exe, &old)?;
    }
    std::fs::rename(&fresh, &exe).inspect_err(|_| {
        if had {
            let _ = std::fs::rename(&old, &exe);
        }
    })?;
    // Refusé si l'ancien tourne encore : il partira à la prochaine mise à jour.
    let _ = std::fs::remove_file(&old);
    Ok(())
}

fn drop_link(at: &Path) -> io::Result<()> {
    ignore_missing(std::fs::remove_file(at))?;
    tell(SHCNE_DELETE, at);
    Ok(())
}

fn make_link(at: &Path, exe: &Path) -> io::Result<()> {
    crate::shell::start_com();
    let make = || -> windows::core::Result<()> {
        unsafe {
            let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)?;
            link.SetPath(&HSTRING::from(exe))?;
            link.SetIconLocation(&HSTRING::from(exe), 0)?;
            link.SetDescription(&HSTRING::from("Nettoyer et alléger ce PC"))?;
            link.cast::<IPersistFile>()?.Save(&HSTRING::from(at), true)
        }
    };
    make().map_err(|e| io::Error::other(e.message()))
}

/// Efface le programme dès qu'il est fermé, puis son dossier s'il est vide.
fn erase_later(exe: &Path, dir: &Path) -> io::Result<()> {
    use std::os::windows::process::CommandExt;
    let (e, d) = (exe.display(), dir.display());
    let script = format!("/d /c for /l %i in (1,1,60) do @(if exist \"{e}\" (del /f /q \"{e}\" & ping -n 2 127.0.0.1) else (rmdir \"{d}\" & exit))");
    let mut c = std::process::Command::new("cmd.exe");
    c.raw_arg(script).creation_flags(0x0800_0000).current_dir(std::env::temp_dir());
    c.stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
    c.spawn().map(drop)
}

fn tell(what: SHCNE_ID, path: &Path) {
    let wide = HSTRING::from(path);
    unsafe { SHChangeNotify(what, SHCNF_PATHW, Some(wide.as_ptr().cast()), None) }
}

// ---------------------------------------------------------------- Microsoft Store

/// Nom de famille du paquet, si c'est la version du Store qui tourne. Ce qu'elle écrit dans le
/// registre reste enfermé avec elle, et elle ne peut pas demander les droits d'administrateur :
/// elle montre, et laisse les réglages de Windows à Windows.
pub fn store() -> Option<&'static str> {
    static STORE: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    let family = STORE.get_or_init(|| {
        if cfg!(debug_assertions)
            && let Ok(name) = std::env::var("OPTIMISEUR_MAGASIN")
        {
            return Some(name);
        }
        let mut len = 0;
        unsafe {
            // Hors d'un paquet, Windows répond autre chose que « place insuffisante ».
            if GetCurrentPackageFamilyName(&mut len, None) != ERROR_INSUFFICIENT_BUFFER {
                return None;
            }
            let mut name = vec![0u16; len as usize];
            let read = GetCurrentPackageFamilyName(&mut len, Some(PWSTR(name.as_mut_ptr())));
            (read == ERROR_SUCCESS).then(|| String::from_utf16_lossy(&name).trim_end_matches('\0').to_owned())
        }
    });
    family.as_deref()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Tout se passe dans un dossier temporaire et une clé à part.
    #[test]
    fn install_update_remove() {
        let id = format!("pose-{}", std::process::id());
        let root = std::env::temp_dir().join(format!("optimiseur-{id}"));
        let spot = Spot::under(&root, &id);
        let user = RegKey::predef(HKEY_CURRENT_USER);
        let read = |name: &str| user.open_subkey(spot.key(UNINSTALL)).and_then(|k| k.get_value::<String, _>(name)).ok();

        assert!(!spot.is_installed() && spot.wants_desktop());
        let mut steps = Vec::new();
        spot.install(true, &mut |r, _| steps.push(r)).unwrap();
        assert!(steps.is_sorted() && steps.last() == Some(&1.0));
        assert!(spot.is_installed() && spot.wants_desktop());
        assert!(spot.appdata.join(MENU).is_file() && spot.desktop.join(LINK).is_file());
        assert_eq!(read("DisplayVersion").as_deref(), Some(VERSION));

        // Mise à jour, sans raccourci sur le Bureau.
        spot.install(false, &mut |_, _| {}).unwrap();
        assert!(spot.is_installed() && !spot.wants_desktop() && !spot.dir.join(OLD[0]).exists());

        // Un fichier étranger dans le dossier survit à la désinstallation.
        std::fs::write(spot.dir.join("à moi.txt"), "x").unwrap();
        spot.uninstall(false).unwrap();
        assert!(!spot.is_installed() && !spot.appdata.join(MENU).exists());
        assert_eq!(read("DisplayName"), None);
        let left: Vec<_> = std::fs::read_dir(&spot.dir).unwrap().flatten().map(|e| e.file_name()).collect();
        assert_eq!(left, ["à moi.txt"]);

        user.delete_subkey_all(spot.keys.trim_end_matches('\\')).unwrap();
        std::fs::remove_dir_all(&root).unwrap();
    }
}
