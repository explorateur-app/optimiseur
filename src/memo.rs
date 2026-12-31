//! La mémoire de l'analyse : les fichiers déjà vérifiés qui n'ont pas changé depuis.
//!
//! Une analyse rapide ne les rouvre pas à chaque fois : elle en revoit une partie à chaque
//! passage, par roulement, pour que les mises à jour de l'antivirus finissent par repasser sur
//! chacun. L'analyse complète rouvre tout. Ce qui se lance tout seul ou tourne en ce moment
//! n'est jamais sauté.
//!
//! Cette mémoire est rangée chez l'utilisateur, comme la liste « déclaré sûr ». Un programme
//! malveillant déjà lancé sous son compte pourrait la modifier, comme il pourrait modifier
//! l'Optimiseur lui-même : elle n'ouvre donc aucune porte qui n'existait pas.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Ce qui prouve qu'un fichier n'a pas bougé : taille, dernière écriture, dernier changement.
pub type Stamp = (u64, i64, i64);

const MAGIC: &[u8; 8] = b"OPTIMEM1";
const RECORD: usize = 36;
/// Un fichier inchangé est rouvert un jour sur `TURN`.
const TURN: u32 = 7;
/// Passé ce nombre de jours sans vérification, un souvenir ne vaut plus rien.
const STALE: u32 = 30;

pub struct Memo {
    file: PathBuf,
    today: u32,
    old: HashMap<u64, (Stamp, u32)>,
    /// Ce que cette analyse a appris : nouvelle preuve, ou souvenir à oublier.
    new: Mutex<HashMap<u64, Option<Stamp>>>,
}

/// Le chemin, sans majuscules, réduit à un nombre.
fn key(path: &Path) -> u64 {
    let mut h = 0xCBF2_9CE4_8422_2325u64;
    for b in path.to_string_lossy().to_lowercase().bytes() {
        h = (h ^ b as u64).wrapping_mul(0x0000_0100_0000_01B3);
    }
    h
}

impl Memo {
    /// `today` : le jour, compté en jours entiers.
    pub fn load(file: PathBuf, today: u32) -> Memo {
        let mut old = HashMap::new();
        let bytes = std::fs::read(&file).unwrap_or_default();
        if bytes.len() >= 8 && &bytes[..8] == MAGIC {
            for r in bytes[8..].chunks_exact(RECORD) {
                let n = |at: usize| u64::from_le_bytes(r[at..at + 8].try_into().unwrap());
                old.insert(n(0), ((n(8), n(16) as i64, n(24) as i64), u32::from_le_bytes(r[32..36].try_into().unwrap())));
            }
        }
        Memo { file, today, old, new: Mutex::default() }
    }

    /// Déjà vérifié, inchangé depuis, et ce n'est pas son tour d'être rouvert.
    pub fn fresh(&self, path: &Path, stamp: Stamp) -> bool {
        let k = key(path);
        self.old.get(&k).is_some_and(|&(known, day)| {
            let turn = day != self.today && k % TURN as u64 == (self.today % TURN) as u64;
            known == stamp && day <= self.today && self.today - day <= STALE && !turn
        })
    }

    /// Retient un fichier vérifié sans rien trouver ; `None` : il n'est plus sûr, on l'oublie.
    pub fn note(&self, path: &Path, clean: Option<Stamp>) {
        let k = key(path);
        if clean.is_some() || self.old.contains_key(&k) {
            self.new.lock().unwrap_or_else(|e| e.into_inner()).insert(k, clean);
        }
    }

    pub fn save(&self) -> std::io::Result<()> {
        let new = self.new.lock().unwrap_or_else(|e| e.into_inner());
        let kept = self.old.iter().filter(|(k, (_, day))| !new.contains_key(k) && *day <= self.today && self.today - day <= STALE).map(|(k, v)| (*k, *v));
        let learnt = new.iter().filter_map(|(k, s)| s.map(|s| (*k, (s, self.today))));
        let mut bytes = MAGIC.to_vec();
        for (k, ((size, modified, changed), day)) in kept.chain(learnt) {
            bytes.extend_from_slice(&k.to_le_bytes());
            bytes.extend_from_slice(&size.to_le_bytes());
            bytes.extend_from_slice(&modified.to_le_bytes());
            bytes.extend_from_slice(&changed.to_le_bytes());
            bytes.extend_from_slice(&day.to_le_bytes());
        }
        if let Some(dir) = self.file.parent() {
            std::fs::create_dir_all(dir)?;
        }
        // Écrit à côté puis mis en place d'un coup : une coupure ne laisse pas une mémoire à moitié écrite.
        let draft = self.file.with_extension("neuf");
        std::fs::write(&draft, bytes)?;
        std::fs::rename(&draft, &self.file)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remembers_only_what_has_not_changed() {
        let dir = std::env::temp_dir().join(format!("opti-memoire-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let file = dir.join("analyse.mem");
        let (a, b, c) = (Path::new(r"C:\Dossier\A.exe"), Path::new(r"C:\Dossier\b.dll"), Path::new(r"C:\Dossier\c.exe"));
        let stamp: Stamp = (1000, 5, 6);
        // Un jour où ce n'est le tour d'aucun des trois.
        let day = (20_000..).find(|d| [a, b, c].iter().all(|p| key(p) % TURN as u64 != (*d % TURN) as u64)).unwrap();
        let memo = Memo::load(file.clone(), day);
        assert!(!memo.fresh(a, stamp));
        memo.note(a, Some(stamp));
        memo.note(b, Some(stamp));
        memo.note(c, None);
        memo.save().unwrap();
        // Le lendemain : inchangé, donc sauté ; la casse du chemin ne compte pas.
        let next = Memo::load(file.clone(), day + 1);
        let turn = |p: &Path, d: u32| key(p) % TURN as u64 == (d % TURN) as u64;
        assert_eq!(next.fresh(Path::new(r"c:\dossier\a.EXE"), stamp), !turn(a, day + 1));
        assert!(!next.fresh(c, stamp));
        // La moindre différence, et il est rouvert.
        for changed in [(1001, 5, 6), (1000, 4, 6), (1000, 5, 7)] {
            assert!(!next.fresh(a, changed));
        }
        // Un fichier qui n'est plus sûr est oublié ; les autres souvenirs restent.
        next.note(b, None);
        next.save().unwrap();
        let later = Memo::load(file.clone(), day);
        assert!(later.fresh(a, stamp) && !later.fresh(b, stamp));
        // Chaque fichier est rouvert un jour sur sept, et toujours après un mois.
        let turns = (day..day + TURN).filter(|d| !Memo::load(file.clone(), *d).fresh(a, stamp)).count();
        assert_eq!(turns, 1);
        assert!(!Memo::load(file.clone(), day + STALE + 1).fresh(a, stamp));
        // Une horloge reculée ne rend pas un souvenir valable.
        assert!(!Memo::load(file.clone(), day - 1).fresh(a, stamp));
        // Les souvenirs périmés ne sont pas recopiés.
        let old = Memo::load(file.clone(), day + STALE + 5);
        old.save().unwrap();
        assert_eq!(std::fs::read(&file).unwrap().len(), 8);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
