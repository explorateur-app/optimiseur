//! La quarantaine : un fichier douteux y est rangé brouillé, incapable de se lancer, et peut
//! en ressortir intact. S'y ajoute la liste de ce que l'utilisateur a déclaré sûr.
//!
//! Le fichier d'origine n'est effacé qu'une fois sa copie relue et reconnue identique.

use crate::files::Sha;
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

/// Un fichier en quarantaine.
#[derive(Clone, Debug, PartialEq)]
pub struct Held {
    pub id: String,
    pub name: String,
    /// Où il était.
    pub from: PathBuf,
    pub size: u64,
    pub when: i64,
    /// Empreinte SHA-256 du fichier d'origine.
    pub sha: String,
    pub why: String,
}

pub struct Vault {
    dir: PathBuf,
}

/// Brouille ou débrouille : la même opération dans les deux sens.
struct Scramble(u64);

impl Scramble {
    fn new(id: &str) -> Scramble {
        Scramble(u64::from_str_radix(id, 16).unwrap_or(0) | 1)
    }

    fn apply(&mut self, data: &mut [u8]) {
        for b in data {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            *b ^= (self.0 >> 32) as u8;
        }
    }
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Empreinte SHA-256 d'un fichier, celle que les sites d'analyse reconnaissent.
pub fn sha256(path: &Path) -> Option<String> {
    let mut file = open(path).ok()?;
    let sha = Sha::new()?;
    let mut data = vec![0u8; 1 << 20];
    loop {
        let n = file.read(&mut data).ok()?;
        if n == 0 {
            return sha.end().map(|h| hex(&h));
        }
        sha.feed(&data[..n]).then_some(())?;
    }
}

/// Ouvre en lecture sans jamais gêner un autre programme.
pub fn open(path: &Path) -> std::io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    // Lecture d'une traite ; les autres gardent le droit de lire, écrire, supprimer.
    OpenOptions::new().read(true).share_mode(7).custom_flags(0x0800_0000).open(path)
}

fn fresh_id() -> String {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_i64(crate::format::now());
    format!("{:016x}", h.finish() | 1)
}

fn explain(e: &std::io::Error) -> String {
    match e.raw_os_error() {
        Some(225) | Some(226) => "Ton antivirus bloque déjà ce fichier : il s'en occupe lui-même.".into(),
        Some(32) | Some(5) => "Windows refuse d'y toucher : ce fichier est en cours d'utilisation ou protégé.".into(),
        Some(2) | Some(3) => "Ce fichier n'existe plus.".into(),
        Some(112) => "Plus assez de place sur le disque.".into(),
        _ => format!("Windows a refusé : {e}."),
    }
}

impl Vault {
    /// La quarantaine de l'utilisateur, à côté des réglages.
    pub fn here() -> Vault {
        Vault { dir: crate::settings::data_dir().join("quarantaine") }
    }

    pub fn at(dir: &Path) -> Vault {
        Vault { dir: dir.into() }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn content(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.bin"))
    }

    fn label(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.txt"))
    }

    /// Copie brouillée, relue, puis seulement alors le fichier d'origine disparaît.
    pub fn put(&self, path: &Path, why: &str) -> Result<Held, String> {
        let meta = path.symlink_metadata().map_err(|e| explain(&e))?;
        if !meta.is_file() {
            return Err("Ce n'est pas un fichier.".into());
        }
        fs::create_dir_all(&self.dir).map_err(|e| explain(&e))?;
        let id = fresh_id();
        let (part, done) = (self.dir.join(format!("{id}.part")), self.content(&id));
        let copy = || -> std::io::Result<Option<[u8; 32]>> {
            let mut from = open(path)?;
            let mut to = OpenOptions::new().write(true).create_new(true).open(&part)?;
            let (Some(sha), mut scramble) = (Sha::new(), Scramble::new(&id)) else { return Ok(None) };
            let mut data = vec![0u8; 1 << 20];
            loop {
                let n = from.read(&mut data)?;
                if n == 0 {
                    break;
                }
                if !sha.feed(&data[..n]) {
                    return Ok(None);
                }
                scramble.apply(&mut data[..n]);
                to.write_all(&data[..n])?;
            }
            to.sync_all()?;
            Ok(sha.end())
        };
        let fail = |text: String| {
            let _ = fs::remove_file(&part);
            Err(text)
        };
        let hash = match copy() {
            Ok(Some(h)) => h,
            Ok(None) => return fail("Windows n'a pas pu calculer l'empreinte du fichier.".into()),
            Err(e) => return fail(explain(&e)),
        };
        if self.read_back(&part, &id) != Some(hash) {
            return fail("La copie de sécurité n'est pas identique : rien n'a été touché.".into());
        }
        let held = Held {
            id: id.clone(),
            name: path.file_name().unwrap_or_default().to_string_lossy().into_owned(),
            from: path.into(),
            size: meta.len(),
            when: crate::format::now(),
            sha: hex(&hash),
            why: why.replace(['\n', '\r'], " "),
        };
        let text = format!("nom={}\nchemin={}\ntaille={}\ndate={}\nempreinte={}\nraison={}\n", held.name, held.from.display(), held.size, held.when, held.sha, held.why);
        if let Err(e) = fs::write(self.label(&id), text).and_then(|_| fs::rename(&part, &done)) {
            let _ = fs::remove_file(self.label(&id));
            return fail(explain(&e));
        }
        // Un fichier en lecture seule se supprime une fois ce verrou levé.
        if meta.permissions().readonly() {
            let mut p = meta.permissions();
            #[allow(clippy::permissions_set_readonly_false)]
            p.set_readonly(false);
            let _ = fs::set_permissions(path, p);
        }
        if let Err(e) = fs::remove_file(path) {
            let _ = fs::remove_file(&done);
            let _ = fs::remove_file(self.label(&id));
            return Err(explain(&e));
        }
        Ok(held)
    }

    /// Empreinte du contenu d'origine, relu depuis sa copie brouillée.
    fn read_back(&self, file: &Path, id: &str) -> Option<[u8; 32]> {
        let mut from = File::open(file).ok()?;
        let (sha, mut scramble) = (Sha::new()?, Scramble::new(id));
        let mut data = vec![0u8; 1 << 20];
        loop {
            let n = from.read(&mut data).ok()?;
            if n == 0 {
                return sha.end();
            }
            scramble.apply(&mut data[..n]);
            sha.feed(&data[..n]).then_some(())?;
        }
    }

    pub fn list(&self) -> Vec<Held> {
        let mut out: Vec<Held> = fs::read_dir(&self.dir).into_iter().flatten().flatten().filter_map(|e| {
            let path = e.path();
            let id = path.file_stem()?.to_str()?.to_owned();
            if path.extension()? != "txt" || !self.content(&id).is_file() {
                return None;
            }
            let text = fs::read_to_string(&path).ok()?;
            let get = |key: &str| text.lines().find_map(|l| l.strip_prefix(key)?.strip_prefix('=')).unwrap_or("").to_owned();
            Some(Held { id, name: get("nom"), from: get("chemin").into(), size: get("taille").parse().ok()?, when: get("date").parse().ok()?, sha: get("empreinte"), why: get("raison") })
        }).collect();
        out.sort_by(|a, b| b.when.cmp(&a.when).then_with(|| a.id.cmp(&b.id)));
        out
    }

    fn find(&self, id: &str) -> Result<Held, String> {
        self.list().into_iter().find(|h| h.id == id).ok_or_else(|| "Ce fichier n'est plus en quarantaine.".to_owned())
    }

    /// Remet le fichier où il était, sous un autre nom si la place est prise. Rend son nouvel emplacement.
    pub fn restore(&self, id: &str) -> Result<PathBuf, String> {
        let held = self.find(id)?;
        let dir = held.from.parent().ok_or("Son dossier d'origine est inconnu.")?;
        fs::create_dir_all(dir).map_err(|e| explain(&e))?;
        let (stem, ext) = (held.from.file_stem().unwrap_or_default().to_string_lossy().into_owned(), held.from.extension().map(|e| format!(".{}", e.to_string_lossy())).unwrap_or_default());
        let target = (0..100).map(|n| if n == 0 { held.from.clone() } else { dir.join(format!("{stem} (restauré {n}){ext}")) }).find(|p| !p.exists()).ok_or("Trop de copies portent déjà ce nom.")?;
        let write = || -> std::io::Result<Option<[u8; 32]>> {
            let mut from = File::open(self.content(id))?;
            let mut to = OpenOptions::new().write(true).create_new(true).open(&target)?;
            let (Some(sha), mut scramble) = (Sha::new(), Scramble::new(id)) else { return Ok(None) };
            let mut data = vec![0u8; 1 << 20];
            loop {
                let n = from.read(&mut data)?;
                if n == 0 {
                    break;
                }
                scramble.apply(&mut data[..n]);
                if !sha.feed(&data[..n]) {
                    return Ok(None);
                }
                to.write_all(&data[..n])?;
            }
            Ok(sha.end())
        };
        match write() {
            Ok(Some(hash)) if hex(&hash) == held.sha => {
                let _ = fs::remove_file(self.content(id));
                let _ = fs::remove_file(self.label(id));
                Ok(target)
            }
            Ok(_) => {
                let _ = fs::remove_file(&target);
                Err("La copie en quarantaine est abîmée : elle n'a pas été remise.".into())
            }
            Err(e) => {
                let _ = fs::remove_file(&target);
                Err(explain(&e))
            }
        }
    }

    /// Efface pour de bon un fichier en quarantaine.
    pub fn delete(&self, id: &str) -> Result<(), String> {
        self.find(id)?;
        fs::remove_file(self.content(id)).map_err(|e| explain(&e))?;
        let _ = fs::remove_file(self.label(id));
        Ok(())
    }

    fn trusted_file(&self) -> PathBuf {
        self.dir.join("confiance.txt")
    }

    /// Ce que l'utilisateur a déclaré sûr : empreintes de fichiers, noms de réglages.
    pub fn trusted(&self) -> HashSet<String> {
        fs::read_to_string(self.trusted_file()).unwrap_or_default().lines().filter_map(|l| l.split('\t').next()).filter(|k| !k.is_empty()).map(str::to_owned).collect()
    }

    pub fn trust(&self, key: &str, label: &str) -> std::io::Result<()> {
        if key.is_empty() || key.contains(['\t', '\n']) || self.trusted().contains(key) {
            return Ok(());
        }
        fs::create_dir_all(&self.dir)?;
        let mut f = OpenOptions::new().create(true).append(true).open(self.trusted_file())?;
        writeln!(f, "{key}\t{}", label.replace(['\t', '\n', '\r'], " "))
    }

    /// Oublie tout ce qui a été déclaré sûr. Rend le nombre d'éléments oubliés.
    pub fn forget_trusted(&self) -> usize {
        let n = self.trusted().len();
        let _ = fs::remove_file(self.trusted_file());
        n
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_and_out_of_quarantine() {
        let root = std::env::temp_dir().join(format!("opti-quarantaine-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("dossier")).unwrap();
        let vault = Vault::at(&root.join("quarantaine"));
        assert!(vault.list().is_empty() && vault.trusted().is_empty());
        let file = root.join(r"dossier\douteux.exe");
        let content = crate::pe::tests::noise(3_000_000, 5);
        fs::write(&file, &content).unwrap();
        let print = sha256(&file).unwrap();
        assert_eq!(print.len(), 64);
        let held = vault.put(&file, "essai\nsur deux lignes").unwrap();
        assert!(!file.exists());
        assert_eq!((held.name.as_str(), held.size, held.sha.as_str(), held.why.as_str(), &held.from), ("douteux.exe", 3_000_000, print.as_str(), "essai sur deux lignes", &file));
        assert_eq!(vault.list(), vec![held.clone()]);
        // Rangé brouillé : rien du contenu d'origine ne se lit dans la copie.
        let stored = fs::read(vault.content(&held.id)).unwrap();
        assert_eq!(stored.len(), content.len());
        assert!(stored[..4096] != content[..4096] && !stored.windows(16).any(|w| w == &content[..16]));
        // La place est prise : il ressort sous un autre nom, identique à l'octet près.
        fs::write(&file, "un autre fichier a pris sa place").unwrap();
        let back = vault.restore(&held.id).unwrap();
        assert_eq!(back, root.join(r"dossier\douteux (restauré 1).exe"));
        assert_eq!(fs::read(&back).unwrap(), content);
        assert!(vault.list().is_empty() && vault.restore(&held.id).is_err() && vault.delete(&held.id).is_err());
        // Une copie abîmée n'est jamais remise.
        let again = vault.put(&back, "").unwrap();
        let mut bytes = fs::read(vault.content(&again.id)).unwrap();
        bytes[100] ^= 1;
        fs::write(vault.content(&again.id), bytes).unwrap();
        assert!(vault.restore(&again.id).unwrap_err().contains("abîmée") && !back.exists());
        vault.delete(&again.id).unwrap();
        assert!(vault.list().is_empty());
        // Refus : un dossier, un fichier absent, un fichier tenu ouvert par un autre.
        assert!(vault.put(&root.join("dossier"), "").is_err() && vault.put(&root.join("absent.exe"), "").is_err());
        let busy = root.join("occupe.exe");
        fs::write(&busy, "x").unwrap();
        let lock = {
            use std::os::windows::fs::OpenOptionsExt;
            OpenOptions::new().read(true).share_mode(1).open(&busy).unwrap()
        };
        assert!(vault.put(&busy, "").is_err());
        drop(lock);
        assert!(busy.exists() && vault.list().is_empty() && fs::read_dir(vault.dir()).unwrap().count() == 0);
        let read_only = root.join("verrou.exe");
        fs::write(&read_only, "y").unwrap();
        let mut p = fs::metadata(&read_only).unwrap().permissions();
        p.set_readonly(true);
        fs::set_permissions(&read_only, p).unwrap();
        vault.put(&read_only, "").unwrap();
        assert!(!read_only.exists());
        // Ce qui est déclaré sûr.
        vault.trust("abc", "fichier\tun").unwrap();
        vault.trust("abc", "encore").unwrap();
        vault.trust("regle:proxy", "proxy").unwrap();
        vault.trust("", "vide").unwrap();
        assert_eq!(vault.trusted(), HashSet::from(["abc".to_owned(), "regle:proxy".to_owned()]));
        assert_eq!((vault.forget_trusted(), vault.trusted().len()), (2, 0));
        fs::remove_dir_all(root).unwrap();
    }
}
