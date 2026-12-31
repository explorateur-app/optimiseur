//! Le peu qui demande un administrateur. Le programme se relance avec ses droits, fait
//! exactement une chose, note le résultat et se ferme. Il ne reçoit que des noms de
//! catégories ou de réglages, jamais un chemin à effacer.

use crate::base::Bases;
use crate::junk::{self, Freed};
use crate::startup::{self, Source};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64};

/// Fichier de résultat, au nom imprévisible.
fn note() -> PathBuf {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_i64(crate::format::now());
    std::env::temp_dir().join(format!("optimiseur-{:016x}.txt", h.finish()))
}

fn ask(what: &str) -> Result<Option<String>, String> {
    let file = note();
    let done = crate::shell::elevated(&format!("--admin \"{}\" {what}", file.display()))?;
    if !done {
        return Ok(None);
    }
    let text = std::fs::read_to_string(&file).map_err(|_| "Le nettoyage en administrateur n'a pas répondu.".to_owned())?;
    let _ = std::fs::remove_file(&file);
    match text.strip_prefix("erreur ") {
        Some(e) => Err(e.trim().into()),
        None => Ok(Some(text)),
    }
}

/// Nettoie des catégories de Windows. `None` : l'utilisateur a refusé.
pub fn clean(ids: &[&str]) -> Result<Option<Vec<(String, Freed)>>, String> {
    let Some(text) = ask(&format!("nettoyer {}", ids.join(",")))? else { return Ok(None) };
    Ok(Some(text.lines().filter_map(parse).collect()))
}

fn parse(line: &str) -> Option<(String, Freed)> {
    let mut p = line.split(' ');
    let id = p.next()?.to_owned();
    let mut n = || p.next()?.parse::<u64>().ok();
    Some((id, Freed { bytes: n()?, files: n()?, kept: n()? }))
}

/// Coupe ou rallume un démarrage commun à tout le PC. `false` : refusé.
pub fn startup(source: Source, id: &str, on: bool) -> Result<bool, String> {
    // Le nom vient du registre : écrit en hexadécimal, il ne peut rien ajouter à la commande.
    let hex: String = id.encode_utf16().map(|c| format!("{c:04x}")).collect();
    Ok(ask(&format!("demarrage {} {} {hex}", source.code(), on as u8))?.is_some())
}

/// Remet d'origine un réglage de Windows commun à tout le PC. `false` : refusé.
pub fn repair(id: &str) -> Result<bool, String> {
    // Seuls les noms de la liste fixe partent dans la commande.
    if crate::guard::needs_admin(id) != Some(true) {
        return Err("Réglage inconnu.".into());
    }
    Ok(ask(&format!("reparer {id}"))?.is_some())
}

/// Côté administrateur : `<fichier de résultat> <ordre> …`.
pub fn serve(args: &[String]) -> bool {
    let [file, order, rest @ ..] = args else { return false };
    let answer = obey(&Bases::here(), order, rest).unwrap_or_else(|e| format!("erreur {e}"));
    write(Path::new(file), &answer).is_ok()
}

/// Le fichier ne doit pas exister : impossible de faire écraser autre chose.
fn write(file: &Path, text: &str) -> std::io::Result<()> {
    OpenOptions::new().write(true).create_new(true).open(file)?.write_all(text.as_bytes())
}

fn obey(bases: &Bases, order: &str, rest: &[String]) -> Result<String, String> {
    match (order, rest) {
        ("nettoyer", [ids]) => {
            let (stop, freed) = (AtomicBool::new(false), AtomicU64::new(0));
            let mut out = String::new();
            for k in ids.split(',').filter_map(junk::kind).filter(|k| k.admin) {
                let f = junk::clean(k, bases, &stop, &freed);
                out += &format!("{} {} {} {}\n", k.id, f.bytes, f.files, f.kept);
            }
            Ok(out)
        }
        ("demarrage", [source, on, hex]) => {
            let source = Source::from_code(source).filter(|s| s.admin()).ok_or("Réglage inconnu.")?;
            let units: Option<Vec<u16>> = hex.as_bytes().chunks(4).map(|c| u16::from_str_radix(std::str::from_utf8(c).ok()?, 16).ok()).collect();
            let id = String::from_utf16(&units.ok_or("Nom illisible.")?).map_err(|_| "Nom illisible.")?;
            startup::set(bases, source, &id, on == "1").map_err(|e| e.to_string())?;
            Ok("fait\n".into())
        }
        ("reparer", [id]) => {
            if crate::guard::needs_admin(id) != Some(true) {
                return Err("Réglage inconnu.".into());
            }
            crate::guard::repair(bases, id).map_err(|e| e.to_string())?;
            Ok("fait\n".into())
        }
        _ => Err("Ordre inconnu.".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_known_orders() {
        let root = std::env::temp_dir().join(format!("opti-admin-{}", std::process::id()));
        let b = Bases::under(&root);
        std::fs::create_dir_all(root.join(r"Windows\Temp")).unwrap();
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        // Une catégorie de l'utilisateur ou inventée est ignorée.
        assert_eq!(obey(&b, "nettoyer", &s(&["temporaires,truc,windows"])).unwrap(), "windows 0 0 0\n");
        assert!(obey(&b, "demarrage", &s(&["moi", "0", "0041"])).is_err());
        assert!(obey(&b, "demarrage", &s(&["pc", "0", "0041"])).is_err());
        assert!(obey(&b, "effacer", &s(&["C:"])).is_err());
        // Un réglage de l'utilisateur ou inventé ne se répare pas en administrateur.
        assert!(obey(&b, "reparer", &s(&["proxy"])).is_err());
        assert!(obey(&b, "reparer", &s(&["n'importe quoi"])).is_err());
        assert!(repair("proxy").is_err());
        assert_eq!(obey(&b, "reparer", &s(&["compte"])).unwrap(), "fait\n");
        assert_eq!(parse("windows 12 3 1").unwrap(), ("windows".into(), Freed { bytes: 12, files: 3, kept: 1 }));
        let f = root.join("resultat.txt");
        write(&f, "a").unwrap();
        assert!(write(&f, "b").is_err());
        std::fs::remove_dir_all(root).unwrap();
    }
}
