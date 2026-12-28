//! « Ce qui a grossi » : pèse tous les dossiers, puis dit lesquels ont pris de la place.
//!
//! Deux mesures. La date d'arrivée des fichiers répond dès la première fois : ce qui est
//! arrivé depuis 7 ou 30 jours. Chaque pesée est aussi gardée, à côté des réglages : la fois
//! suivante, la vraie différence se calcule, avec ce qui a fondu.

use crate::base::{Bases, Root};
use crate::disk::{self, REMOTE, from_wide};
use crate::files::vaults;
use crate::format::{DAY, SECOND, days_ago, size};
use crate::settings::data_dir;
use crate::system::{Drive, below, same};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

const MB: u64 = 1 << 20;
/// Un dossier plus léger n'est ni gardé ni comparé.
const FLOOR: u64 = 16 * MB;
/// Différence à partir de laquelle on en parle.
const LEAST: i64 = 50 * MB as i64;
/// Lignes montrées.
const MOST: usize = 40;

/// Un dossier et tout ce qu'il contient.
#[derive(Clone, PartialEq, Debug)]
pub struct Weight {
    pub path: String,
    pub size: u64,
    /// Fichiers arrivés depuis 7 et 30 jours.
    pub week: u64,
    pub month: u64,
    pub top: Option<Top>,
}

/// Le plus gros fichier arrivé depuis 30 jours dans un dossier.
#[derive(Clone, PartialEq, Debug)]
pub struct Top {
    pub size: u64,
    pub created: i64,
    pub path: String,
}

#[derive(Clone, PartialEq, Debug, Default)]
pub struct Weighing {
    pub time: i64,
    /// Place prise sur chaque disque.
    pub drives: Vec<(String, u64)>,
    pub folders: Vec<Weight>,
}

struct Node {
    parent: u32,
    name: Box<[u16]>,
    size: u64,
    week: u64,
    month: u64,
    /// Taille et arrivée du plus gros fichier récent, et le dossier où il est.
    top: (u64, i64, u32),
    top_name: Box<[u16]>,
}

fn node(parent: u32, name: &[u16]) -> Node {
    Node { parent, name: name.into(), size: 0, week: 0, month: 0, top: (0, 0, 0), top_name: Box::default() }
}

/// Pèse ces racines. `None` si on l'arrête en route.
pub fn weigh(roots: &[PathBuf], avoid: &[PathBuf], threads: usize, now: i64, stop: &AtomicBool, seen: &AtomicU64) -> Option<Vec<Weight>> {
    use std::os::windows::ffi::OsStrExt;
    let (week, month) = (now - 7 * DAY, now - 30 * DAY);
    let nodes = Mutex::new(roots.iter().map(|r| node(u32::MAX, &r.as_os_str().encode_wide().collect::<Vec<_>>())).collect::<Vec<_>>());
    let start = roots.iter().enumerate().map(|(i, r)| (i as u32, r.clone())).collect();
    disk::pool(start, threads, stop, |_, (id, dir): (u32, PathBuf), buffer, more| {
        let mut own = node(0, &[]);
        let (mut files, mut dirs, mut alone) = (0, Vec::new(), Vec::new());
        let _ = disk::read_dir(&dir, buffer, &mut |e| {
            if e.is_link() {
                return !stop.load(Ordering::Relaxed);
            }
            if e.is_dir() {
                let path = dir.join(from_wide(e.name));
                // Un dossier resté en ligne ne pèse rien, et le lire pourrait le télécharger.
                if e.attrs & REMOTE == 0 && !avoid.iter().any(|a| same(a, &path)) {
                    dirs.push((node(id, e.name), path));
                }
                return true;
            }
            files += 1;
            let w = e.weight();
            // Une date dans le futur vient d'une horloge déréglée : elle ne prouve rien.
            let recent = e.created >= month && e.created <= now + DAY;
            let (in_month, in_week) = (if recent { w } else { 0 }, if recent && e.created >= week { w } else { 0 });
            // À la racine d'un disque, un gros fichier compte comme un dossier : c'est là que Windows met sa mémoire virtuelle.
            if (id as usize) < roots.len() && w >= FLOOR {
                alone.push(Node { size: w, week: in_week, month: in_month, ..node(id, e.name) });
                return true;
            }
            own.size += w;
            own.month += in_month;
            own.week += in_week;
            if recent && w >= FLOOR && w > own.top.0 {
                own.top = (w, e.created, id);
                own.top_name = e.name.into();
            }
            true
        });
        seen.fetch_add(files, Ordering::Relaxed);
        let mut all = nodes.lock().unwrap_or_else(|e| e.into_inner());
        let me = &mut all[id as usize];
        (me.size, me.week, me.month, me.top, me.top_name) = (own.size, own.week, own.month, own.top, own.top_name);
        for (n, path) in dirs {
            more.push((all.len() as u32, path));
            all.push(n);
        }
        all.append(&mut alone);
    });
    if stop.load(Ordering::Relaxed) {
        return None;
    }
    let mut all = nodes.into_inner().unwrap_or_else(|e| e.into_inner());
    // Un dossier est toujours rangé après son parent : en remontant, tout s'additionne.
    for i in (0..all.len()).rev() {
        let (p, s, w, m, top) = (all[i].parent, all[i].size, all[i].week, all[i].month, all[i].top);
        if p == u32::MAX {
            continue;
        }
        let up = &mut all[p as usize];
        (up.size, up.week, up.month) = (up.size + s, up.week + w, up.month + m);
        if top.0 > up.top.0 {
            up.top = top;
        }
    }
    let path = |mut i: u32| {
        let mut parts = Vec::new();
        while i != u32::MAX {
            parts.push(i);
            i = all[i as usize].parent;
        }
        parts.iter().rev().fold(Vec::new(), |p, &i| if p.is_empty() { all[i as usize].name.to_vec() } else { disk::push(&p, &all[i as usize].name) })
    };
    let text = |w: &[u16]| String::from_utf16_lossy(w);
    let kept = (0..all.len()).filter(|&i| all[i].size >= FLOOR);
    let made = kept.map(|i| {
        let n = &all[i];
        let top = (n.top.0 > 0).then(|| Top { size: n.top.0, created: n.top.1, path: text(&disk::push(&path(n.top.2), &all[n.top.2 as usize].top_name)) });
        Weight { path: text(&path(i as u32)), size: n.size, week: n.week, month: n.month, top }
    });
    Some(made.collect())
}

/// Pèse tous les disques internes de ce PC.
pub fn weigh_all(bases: &Bases, drives: &[Drive], now: i64, stop: &AtomicBool, seen: &AtomicU64) -> Option<Weighing> {
    let mine: Vec<&Drive> = drives.iter().filter(|d| d.local).collect();
    // Un disque à plateaux perd son temps à sauter d'un dossier à l'autre.
    let threads = if mine.iter().any(|d| d.spins) { 2 } else { disk::threads() };
    let (roots, mut avoid) = match &bases.trial {
        Some(root) => (vec![root.clone()], Vec::new()),
        None => (mine.iter().map(|d| d.root()).collect(), vaults()),
    };
    // WinSxS : presque tous ses fichiers sont aussi, et sans place en plus, dans les autres dossiers de Windows.
    avoid.extend(bases.of(Root::Windows).iter().map(|w| w.join("WinSxS")));
    let folders = weigh(&roots, &avoid, threads, now, stop, seen)?;
    Some(Weighing { time: now, drives: mine.iter().map(|d| (format!("{}:", d.letter), d.total - d.free)).collect(), folders })
}

// ---------------------------------------------------------------- pesées gardées

fn dir() -> PathBuf {
    data_dir().join("pesees")
}

impl Weighing {
    /// Une ligne par disque, puis une par dossier. Les fichiers récents n'y vont pas : ils vieillissent.
    fn encode(&self) -> String {
        let mut out = format!("pesee 1\t{}\n", self.time);
        for (d, used) in &self.drives {
            out += &format!("={d}\t{used}\n");
        }
        for f in &self.folders {
            out += &format!("{}\t{}\n", f.size, f.path);
        }
        // Une pesée coupée en route se reconnaît à la fin qui manque.
        out + "fin\n"
    }

    fn parse(text: &str) -> Option<Weighing> {
        let mut lines = text.strip_suffix("fin\n")?.lines();
        let time = lines.next()?.strip_prefix("pesee 1\t")?.parse().ok()?;
        let mut out = Weighing { time, ..Default::default() };
        for l in lines {
            let (a, b) = l.split_once('\t')?;
            match a.strip_prefix('=') {
                Some(d) => out.drives.push((d.into(), b.parse().ok()?)),
                None => out.folders.push(Weight { path: b.into(), size: a.parse().ok()?, week: 0, month: 0, top: None }),
            }
        }
        Some(out)
    }
}

/// Dates des pesées gardées, de la plus ancienne à la plus récente.
fn dates() -> Vec<i64> {
    let names = std::fs::read_dir(dir()).into_iter().flatten().flatten().map(|e| e.file_name().to_string_lossy().into_owned());
    let mut all: Vec<i64> = names.filter_map(|n| n.strip_suffix(".txt")?.parse().ok()).collect();
    all.sort_unstable();
    all
}

fn file(time: i64) -> PathBuf {
    dir().join(format!("{time}.txt"))
}

/// Garde cette pesée : une par jour, douze au plus, la plus ancienne comprise.
pub fn keep(w: &Weighing) -> std::io::Result<()> {
    std::fs::create_dir_all(dir())?;
    let temp = dir().join(format!("{}.tmp", std::process::id()));
    std::fs::write(&temp, w.encode())?;
    std::fs::rename(&temp, file(w.time))?;
    let today = days_ago(w.time, 0);
    let mut others: Vec<i64> = dates().into_iter().filter(|&t| t != w.time).collect();
    let mut drop = Vec::new();
    others.retain(|&t| {
        let stays = t < today && t > w.time - 180 * DAY;
        if !stays {
            drop.push(t);
        }
        stays
    });
    while others.len() > 11 {
        drop.push(others.remove(1));
    }
    drop.into_iter().for_each(|t| _ = std::fs::remove_file(file(t)));
    Ok(())
}

/// Efface toutes les pesées.
pub fn forget() {
    dates().into_iter().for_each(|t| _ = std::fs::remove_file(file(t)));
    let _ = std::fs::remove_dir(dir());
}

/// La dernière pesée d'un autre moment, et la plus ancienne si elle raconte autre chose.
fn earlier(now: i64) -> Vec<Weighing> {
    let old: Vec<i64> = dates().into_iter().filter(|&t| t < now - 20 * 3600 * SECOND).collect();
    let (Some(&first), Some(&last)) = (old.first(), old.last()) else { return Vec::new() };
    let mut pick = vec![last];
    if last - first > 4 * DAY {
        pick.push(first);
    }
    pick.into_iter().filter_map(|t| Weighing::parse(&std::fs::read_to_string(file(t)).ok()?)).collect()
}

// ---------------------------------------------------------------- classement

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Kind {
    Game,
    Program,
    Data,
    Windows,
    Temp,
    Trash,
    Folder,
}

#[derive(Clone, PartialEq, Debug)]
pub struct Grown {
    pub path: PathBuf,
    pub title: String,
    /// Ce que c'est, en deux mots, ou là où c'est.
    pub detail: String,
    pub kind: Kind,
    pub bytes: u64,
}

/// Une façon de regarder : depuis une pesée, ou depuis quelques jours.
#[derive(Clone, PartialEq, Debug)]
pub struct View {
    pub label: String,
    pub text: String,
    /// Une vraie différence, et pas seulement des fichiers arrivés.
    pub exact: bool,
    pub grown: Vec<Grown>,
    pub lost: Vec<Grown>,
}

struct Change<'a> {
    path: &'a str,
    bytes: i64,
    top: Option<&'a Top>,
}

/// Boutiques de jeux et dossiers de programmes : chaque dossier dedans est une seule chose.
const GAMES: [&str; 8] = ["epic games", "xboxgames", "riot games", "gog games", "ea games", "origin games", "ubisoft game launcher", "battle.net"];
const PROGRAMS: [&str; 4] = ["program files", "program files (x86)", "windowsapps", "programs"];
/// Dossiers dont le contenu n'apprend rien de plus.
const LEAVES: [&str; 24] = [
    "target", "node_modules", ".git", "cache", "caches", "temp", "tmp", "deriveddatacache", "intermediate", "saved", "binaries", "dist", "build", "venv", ".venv", "__pycache__",
    "user data", "logs", "$recycle.bin", "system volume information", "windows.old", "$windows.~bt", "$windows.~ws", "site-packages",
];

/// Noms qui ne disent rien sans celui du dossier d'au-dessus.
const VAGUE: [&str; 14] = ["data", "content", "engine", "lib", "bin", "assets", "files", "game", "src", "resources", "output", "export", "backup", "x64"];
/// Au-delà, un nom de dossier n'aide plus personne.
const DEEP: usize = 3;

/// Ce qu'on sait d'un emplacement.
struct Places<'a> {
    bases: &'a Bases,
    /// Dossiers qui mènent à un jeu : à traverser, même profonds.
    paths: HashSet<PathBuf>,
    /// Les trois dossiers cachés des programmes.
    data: Vec<PathBuf>,
}

fn lower(p: &Path) -> String {
    p.file_name().map_or(String::new(), |n| n.to_string_lossy().to_lowercase())
}

fn last(p: &Path) -> String {
    p.file_name().map_or_else(|| p.display().to_string(), |n| n.to_string_lossy().into_owned())
}

/// Dossier dont chaque sous-dossier est un jeu.
fn holds_games(p: &Path) -> bool {
    let name = lower(p);
    GAMES.contains(&name.as_str()) || (name == "common" && p.parent().is_some_and(|u| lower(u) == "steamapps"))
}

impl Places<'_> {
    fn new<'a>(bases: &'a Bases, all: &[Change]) -> Places<'a> {
        let mut data: Vec<PathBuf> = [Root::Local, Root::Roaming, Root::Low].into_iter().flat_map(|r| bases.of(r)).collect();
        data.extend(bases.of(Root::Data));
        let games = all.iter().map(|c| Path::new(c.path)).filter(|p| p.parent().is_some_and(holds_games));
        Places { bases, paths: games.flat_map(|p| p.ancestors().skip(1)).map(Path::to_path_buf).collect(), data }
    }

    fn is_windows(&self, p: &Path) -> bool {
        self.bases.of(Root::Windows).iter().any(|w| same(w, p))
    }

    /// Un seul programme, un seul jeu, un seul cache : inutile de descendre plus bas.
    fn is_end(&self, p: &Path) -> bool {
        let Some(up) = p.parent() else { return false };
        let (name, above) = (lower(p), lower(up));
        if LEAVES.contains(&name.as_str()) || self.is_windows(up) || holds_games(up) || PROGRAMS.contains(&above.as_str()) && name != "windowsapps" {
            return true;
        }
        if let Some(root) = self.data.iter().find(|d| below(p, d)) {
            let depth = p.components().count() - root.components().count();
            // « Microsoft » et « Packages » contiennent plusieurs programmes.
            return depth >= 2 || (depth == 1 && !matches!(name.as_str(), "microsoft" | "packages" | "programs"));
        }
        // « .cargo », « .gradle »… dans le dossier personnel.
        if same(up, &self.bases.home) && name.starts_with('.') {
            return true;
        }
        let base = if below(p, &self.bases.home) { self.bases.home.components().count() } else { 2 };
        p.components().count() >= base + DEEP && !self.paths.contains(p) && !self.data.iter().any(|d| below(d, p))
    }

    fn describe(&self, p: &Path) -> (String, String, Kind) {
        let Some(up) = p.parent() else {
            return (format!("Disque {}", p.display().to_string().trim_end_matches('\\')), "Ses autres dossiers et fichiers".into(), Kind::Folder);
        };
        let (name, low, above) = (last(p), lower(p), lower(up));
        let say = |title: &str, detail: &str, kind| (title.to_owned(), detail.to_owned(), kind);
        match low.as_str() {
            "$recycle.bin" => return say("Corbeille", "Se vide dans Nettoyage", Kind::Trash),
            "pagefile.sys" | "swapfile.sys" => return say("Mémoire virtuelle de Windows", "Windows règle sa taille tout seul", Kind::Windows),
            "hiberfil.sys" => return say("Veille prolongée", "La mémoire, copiée sur le disque pour la veille", Kind::Windows),
            "crashdumps" => return say("Rapports de plantage", "Se vident dans Nettoyage", Kind::Temp),
            "system volume information" => return say("Points de restauration", "Sauvegardes de Windows", Kind::Windows),
            "windows.old" | "$windows.~bt" | "$windows.~ws" => return say("Ancienne version de Windows", "Se vide dans Nettoyage", Kind::Temp),
            _ => {}
        }
        if self.bases.of(Root::Temp).iter().any(|t| same(t, p)) || (low == "temp" && self.is_windows(up)) {
            return say("Fichiers temporaires", "Se vident dans Nettoyage", Kind::Temp);
        }
        if self.is_windows(p) {
            return say("Windows", "Le système", Kind::Windows);
        }
        if self.is_windows(up) {
            let known = match low.as_str() {
                "softwaredistribution" => "Mises à jour de Windows",
                "installer" => "Installeurs gardés par Windows",
                "system32" | "syswow64" => "Cœur de Windows",
                "memory.dmp" | "minidump" | "livekernelreports" => "Rapports de plantage",
                _ => return (format!("Windows, {name}"), "Dossier de Windows".into(), Kind::Windows),
            };
            return say(known, "Dossier de Windows", Kind::Windows);
        }
        if holds_games(up) {
            return (name, if above == "common" { "Jeu Steam" } else { "Jeu" }.into(), Kind::Game);
        }
        if PROGRAMS.contains(&above.as_str()) {
            return (store(&name), "Programme".into(), Kind::Program);
        }
        if self.data.iter().any(|d| below(p, d) && !same(d, p)) {
            return match above.as_str() {
                "packages" => (store(&name), "Application du Store".into(), Kind::Data),
                "microsoft" => (format!("Microsoft {name}"), "Données de programme".into(), Kind::Data),
                _ => (name, "Données de programme".into(), Kind::Data),
            };
        }
        let mine = ["Bureau", "Documents", "Téléchargements", "Images", "Vidéos", "Musique"];
        if let Some(i) = self.bases.folders.iter().position(|f| same(f, p)).filter(|_| self.bases.folders.len() == mine.len()) {
            return say(mine[i], "Ton dossier", Kind::Folder);
        }
        if same(&self.bases.home, p) {
            return say("Ton dossier personnel", "Hors Bureau, Documents, Téléchargements…", Kind::Folder);
        }
        // « target » ne dit rien : « explorateur, target » si.
        let title = if (LEAVES.contains(&low.as_str()) || VAGUE.contains(&low.as_str())) && up.parent().is_some() { format!("{}, {name}", last(up)) } else { name };
        (title, format!("Dans {}", up.display()), Kind::Folder)
    }
}

/// « SpotifyAB.SpotifyMusic_zpdnekdrzrea0 » → « SpotifyMusic ».
fn store(name: &str) -> String {
    let Some((family, _)) = name.split_once('_').filter(|(f, _)| f.contains('.')) else { return name.to_owned() };
    family.split_once('.').map_or(family, |f| f.1).to_owned()
}

/// Les dossiers qui expliquent le mieux la différence : ni trop vagues, ni trop précis.
fn rank(all: &[Change], bases: &Bases) -> Vec<Grown> {
    let places = Places::new(bases, all);
    let index: HashMap<&str, usize> = all.iter().enumerate().map(|(i, c)| (c.path, i)).collect();
    let mut inside: Vec<Vec<usize>> = vec![Vec::new(); all.len()];
    let mut roots = Vec::new();
    for (i, c) in all.iter().enumerate() {
        match Path::new(c.path).parent().and_then(|p| index.get(p.to_str()?)) {
            Some(&p) => inside[p].push(i),
            None => roots.push(i),
        }
    }
    // Un dossier peut avoir maigri alors qu'un autre, dedans, a grossi : il faut aller voir.
    let mut holds: Vec<bool> = all.iter().map(|c| c.bytes >= LEAST).collect();
    let mut deepest: Vec<usize> = (0..all.len()).collect();
    deepest.sort_by_key(|&i| std::cmp::Reverse(all[i].path.len()));
    for i in deepest {
        holds[i] |= inside[i].iter().any(|&k| holds[k]);
    }
    let mut out = Vec::new();
    let mut todo = roots;
    while let Some(i) = todo.pop() {
        let c = &all[i];
        let path = Path::new(c.path);
        let big: Vec<usize> = if places.is_end(path) { Vec::new() } else { inside[i].iter().copied().filter(|&k| holds[k]).collect() };
        if c.bytes < LEAST {
            todo.extend(big);
            continue;
        }
        let sum: i64 = big.iter().map(|&k| all[k].bytes.max(0)).sum();
        // Ses gros morceaux l'expliquent : ce sont eux qu'on nomme. Un disque entier ne dit jamais rien.
        let split = !big.is_empty() && (sum * 10 >= c.bytes * 6 || path.parent().is_none() || same(path, &bases.home));
        let mut bytes = c.bytes;
        if split {
            bytes -= sum;
            todo.extend(big);
            if bytes < LEAST {
                continue;
            }
        }
        let (title, mut detail, kind) = places.describe(path);
        // Un seul fichier explique l'essentiel : le nommer.
        if let Some(t) = c.top.filter(|t| t.size as i64 * 10 >= bytes * 4 && t.size as i64 <= bytes)
            && !split
        {
            detail += &format!(", surtout {} ({})", last(Path::new(&t.path)), size(t.size));
        }
        let title = if split && path.parent().is_some() && !same(path, &bases.home) { format!("{title}, le reste") } else { title };
        out.push(Grown { path: path.into(), title, detail, kind, bytes: bytes as u64 });
    }
    out.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.path.cmp(&b.path)));
    out.truncate(MOST);
    out
}

/// « hier », « le 21 déc. ».
fn since(time: i64, now: i64) -> String {
    let date = crate::format::date(time, now);
    let day = date.rsplit_once(' ').map_or(date.as_str(), |d| d.0);
    match day {
        "Hier" => "hier".into(),
        "Aujourd'hui" => "ce matin".into(),
        d => format!("le {d}"),
    }
}

fn compare(w: &Weighing, old: &Weighing, bases: &Bases) -> View {
    let mut both: HashMap<&str, (i64, Option<&Top>)> = w.folders.iter().map(|f| (f.path.as_str(), (f.size as i64, f.top.as_ref().filter(|t| t.created >= old.time)))).collect();
    for f in &old.folders {
        both.entry(&f.path).or_default().0 -= f.size as i64;
    }
    let changes = |sign: i64| -> Vec<Change> { both.iter().map(|(p, (b, top))| Change { path: p, bytes: b * sign, top: if sign > 0 { *top } else { None } }).collect() };
    let day = since(old.time, w.time);
    let moves: Vec<String> = w
        .drives
        .iter()
        .filter_map(|(d, used)| {
            let before = old.drives.iter().find(|o| o.0 == *d)?.1;
            let gap = used.abs_diff(before);
            (gap >= 100 * MB).then(|| format!("{d} {} de {}", size(gap), if *used > before { "plus" } else { "moins" }))
        })
        .collect();
    let text = if moves.is_empty() { format!("Presque rien n'a bougé depuis {day}.") } else { format!("Depuis {day} : {}.", moves.join(", ")) };
    View { label: format!("Depuis {day}"), text, exact: true, grown: rank(&changes(1), bases), lost: rank(&changes(-1), bases) }
}

/// Toutes les façons de regarder cette pesée, la plus parlante d'abord.
fn look(w: &Weighing, old: &[Weighing], bases: &Bases) -> Vec<View> {
    let mut out: Vec<View> = old.iter().map(|o| compare(w, o, bases)).collect();
    for (label, days, of) in [("7 jours", 7, (|f| f.week) as fn(&Weight) -> u64), ("30 jours", 30, |f| f.month)] {
        let changes: Vec<Change> = w.folders.iter().map(|f| Change { path: &f.path, bytes: of(f) as i64, top: f.top.as_ref().filter(|t| t.created >= w.time - days * DAY) }).collect();
        let roots = w.folders.iter().filter(|f| Path::new(&f.path).parent().is_none_or(|p| !w.folders.iter().any(|o| Path::new(&o.path) == p)));
        let sum: u64 = roots.map(of).sum();
        let text = if sum < MB { format!("Presque aucun fichier arrivé en {days} jours.") } else { format!("{} de fichiers arrivés sur ce PC en {days} jours.", size(sum)) };
        out.push(View { label: label.into(), text, exact: false, grown: rank(&changes, bases), lost: Vec::new() });
    }
    out
}

/// Compare cette pesée aux précédentes, puis la garde.
pub fn views(w: &Weighing, bases: &Bases) -> Vec<View> {
    let out = look(w, &earlier(w.time), bases);
    if let Err(e) = keep(w) {
        crate::log(&format!("pesée : {e}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::now;

    const GB: u64 = 1 << 30;

    fn weight(path: &str, size: u64, week: u64) -> Weight {
        Weight { path: path.into(), size, week, month: week, top: None }
    }

    #[test]
    fn names_the_right_folders() {
        let b = Bases::under(Path::new(r"C:\"));
        let mut game = weight(r"C:\Jeux\steamapps\common\Un grand jeu", 60 * GB, 20 * GB);
        game.top = Some(Top { size: 9 * GB, created: now() - DAY, path: r"C:\Jeux\steamapps\common\Un grand jeu\a\donnees.pak".into() });
        let w = Weighing {
            time: now(),
            drives: vec![("C:".into(), 100 * GB)],
            folders: vec![
                weight(r"C:\", 100 * GB, 31 * GB),
                weight(r"C:\Jeux", 60 * GB, 20 * GB),
                weight(r"C:\Jeux\steamapps", 60 * GB, 20 * GB),
                weight(r"C:\Jeux\steamapps\common", 60 * GB, 20 * GB),
                game,
                weight(r"C:\Jeux\steamapps\common\Un grand jeu\a", 50 * GB, 19 * GB),
                weight(r"C:\Maison", 30 * GB, 10 * GB),
                weight(r"C:\Maison\AppData", 12 * GB, 6 * GB),
                weight(r"C:\Maison\AppData\Local", 12 * GB, 6 * GB),
                weight(r"C:\Maison\AppData\Local\Discord", 4 * GB, 2 * GB),
                weight(r"C:\Maison\AppData\Local\Packages", 5 * GB, 3 * GB),
                weight(r"C:\Maison\AppData\Local\Packages\SpotifyAB.SpotifyMusic_zpdnekdrzrea0", 5 * GB, 3 * GB),
                weight(r"C:\Maison\AppData\Local\Temp", GB, GB),
                weight(r"C:\Maison\Téléchargements", 9 * GB, 4 * GB),
                weight(r"C:\Windows", 8 * GB, GB),
                weight(r"C:\Windows\SoftwareDistribution", 5 * GB, 700 * MB),
            ],
        };
        let all = look(&w, &[], &b);
        assert_eq!(all.iter().map(|v| v.label.as_str()).collect::<Vec<_>>(), ["7 jours", "30 jours"]);
        assert_eq!(all[0].text, "31 Go de fichiers arrivés sur ce PC en 7 jours.");
        let short: Vec<(&str, u64, Kind)> = all[0].grown.iter().map(|g| (g.title.as_str(), g.bytes / MB, g.kind)).collect();
        assert_eq!(
            short,
            [
                ("Un grand jeu", 20 * 1024, Kind::Game),
                ("Téléchargements", 4096, Kind::Folder),
                ("SpotifyMusic", 3072, Kind::Data),
                ("Discord", 2048, Kind::Data),
                ("Fichiers temporaires", 1024, Kind::Temp),
                ("Mises à jour de Windows", 700, Kind::Windows),
                ("Windows, le reste", 324, Kind::Windows),
            ]
        );
        assert_eq!(all[0].grown[0].detail, "Jeu Steam, surtout donnees.pak (9,0 Go)");
    }

    /// Des noms qui parlent, même quand la place est prise tout au fond.
    #[test]
    fn stops_before_the_names_get_silly() {
        let b = Bases::under(Path::new(r"C:\"));
        let mut folders = Vec::new();
        let mut add = |path: &str, gb: u64| {
            for a in Path::new(path).ancestors() {
                let a = a.to_str().unwrap();
                match folders.iter_mut().find(|f: &&mut Weight| f.path == a) {
                    Some(f) => (f.size, f.week) = (f.size + gb * GB, f.week + gb * GB),
                    None => folders.push(weight(a, gb * GB, gb * GB)),
                }
            }
        };
        add(r"D:\Projets\outils\cache-python\archives\B6d8\torch\lib", 5);
        add(r"D:\Projets\outils\cache-python\archives\Gyx4\torch\lib", 4);
        add(r"D:\a\b\c\Jeux\steamapps\common\Un jeu\Content", 7);
        add(r"D:\Moteur\Zen\Data\cas\common\x", 2);
        add(r"C:\Maison\Documents\Films\2026\Vacances\Rushs", 3);
        add(r"C:\pagefile.sys", 6);
        let v = &look(&Weighing { time: now(), drives: vec![], folders }, &[], &b)[0];
        let short: Vec<_> = v.grown.iter().map(|g| (g.title.as_str(), g.bytes / GB)).collect();
        assert_eq!(short, [("cache-python", 9), ("Un jeu", 7), ("Mémoire virtuelle de Windows", 6), ("2026", 3), ("Zen, Data", 2)]);
    }

    #[test]
    fn compares_two_weighings() {
        let b = Bases::under(Path::new(r"C:\"));
        let n = now();
        let make = |time, used, folders| Weighing { time, drives: vec![("C:".into(), used)], folders };
        let before = make(n - 3 * DAY, 50 * GB, vec![weight(r"C:\", 50 * GB, 0), weight(r"C:\Films", 20 * GB, 0), weight(r"C:\Vieux", 6 * GB, 0), weight(r"C:\Calme", 9 * GB, 0)]);
        let after = make(n, 47 * GB, vec![weight(r"C:\", 47 * GB, 0), weight(r"C:\Films", 23 * GB, 0), weight(r"C:\Calme", 9 * GB, 0)]);
        assert_eq!(Weighing::parse(&before.encode()), Some(before.clone()));
        // Coupée en route : ignorée.
        assert_eq!(Weighing::parse(&before.encode()[..60]), None);
        let v = &look(&after, &[before], &b)[0];
        assert!(v.exact && v.text.ends_with(": C: 3,0 Go de moins."), "{}", v.text);
        // Le disque a fondu, et pourtant un dossier a grossi : les deux se voient.
        let names = |g: &[Grown]| g.iter().map(|g| (g.title.clone(), g.bytes / GB)).collect::<Vec<_>>();
        assert_eq!(names(&v.lost), [("Vieux".to_owned(), 6)]);
        assert_eq!(names(&v.grown), [("Films".to_owned(), 3)]);
    }

    /// Un vrai dossier, avec un fichier ancien, un récent et un lien à ne pas suivre.
    #[test]
    fn weighs_real_folders() {
        use std::os::windows::fs::FileTimesExt;
        let root = std::env::temp_dir().join(format!("opti-pesee-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join(r"neuf\profond")).unwrap();
        std::fs::create_dir_all(root.join("ancien")).unwrap();
        let big = vec![7u8; 20 * MB as usize];
        std::fs::write(root.join(r"neuf\profond\film.mkv"), &big).unwrap();
        std::fs::write(root.join(r"ancien\film.mkv"), &big).unwrap();
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(20 * 86_400);
        std::fs::File::options().write(true).open(root.join(r"ancien\film.mkv")).unwrap().set_times(std::fs::FileTimes::new().set_created(old)).unwrap();
        assert!(std::process::Command::new("cmd").args(["/c", "mklink", "/J"]).arg(root.join("lien")).arg(root.join("neuf")).output().unwrap().status.success());
        let (stop, seen) = (AtomicBool::new(false), AtomicU64::new(0));
        let mut all = weigh(std::slice::from_ref(&root), &[], 4, now(), &stop, &seen).unwrap();
        all.sort_by(|a, b| a.path.cmp(&b.path));
        let short: Vec<_> = all.iter().map(|w| (w.path[root.as_os_str().len()..].to_owned(), w.size / MB, w.week / MB, w.month / MB)).collect();
        assert_eq!(short, [("".into(), 40, 20, 40), (r"\ancien".into(), 20, 0, 20), (r"\neuf".into(), 20, 20, 20), (r"\neuf\profond".into(), 20, 20, 20)]);
        assert_eq!(seen.into_inner(), 2);
        assert!(all[3].top.as_ref().unwrap().path.ends_with(r"neuf\profond\film.mkv"));
        stop.store(true, Ordering::Relaxed);
        assert!(weigh(std::slice::from_ref(&root), &[], 2, now(), &stop, &AtomicU64::new(0)).is_none());
        std::fs::remove_dir(root.join("lien")).unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn tidy_names() {
        assert_eq!(store("Microsoft.WindowsStore_8wekyb3d8bbwe"), "WindowsStore");
        assert_eq!(store("Mon_outil"), "Mon_outil");
        assert_eq!(since(now() - 2 * 365 * DAY, now()).chars().take(3).collect::<String>(), "le ");
    }
}
