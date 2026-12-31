//! Analyse en ligne de commande, pour mesurer et régler. Ne modifie rien.
//!
//! `analyse lancements` : protections, réglages, ce qui se lance tout seul, programmes ouverts.
//! `analyse dossier <chemin>` : un dossier et tout ce qu'il contient.
//! `analyse fichier <chemin>` : un seul fichier, chaque étape chronométrée.
//!
//! `RELIRE=1` rouvre aussi les fichiers déjà vérifiés, `SANS_AVIS=1` ne demande rien à
//! l'antivirus du PC, `MEMOIRE=<dossier>` range la mémoire de l'analyse ailleurs.

use optimiseur::base::Bases;
use optimiseur::clues::Level;
use optimiseur::scan::{self, Options, Plan, Progress};
use optimiseur::vault::Vault;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};

fn main() {
    optimiseur::shell::start_com();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let bases = Bases::here();
    // Une liste « déclaré sûr » vide : l'essai voit tout, sans toucher à celle de l'utilisateur.
    let vault = Vault::at(&std::env::var_os("MEMOIRE").map_or_else(|| std::env::temp_dir().join("optimiseur-analyse-vide"), Into::into));
    let options = Options { second: std::env::var_os("SANS_AVIS").is_none(), again: std::env::var_os("RELIRE").is_some() };
    let (stop, progress) = (AtomicBool::new(false), Progress::default());
    // `LIMITE=<secondes>` : arrête l'analyse passé ce délai, et montre ce qu'elle a déjà vu.
    let limit: u64 = std::env::var("LIMITE").ok().and_then(|v| v.parse().ok()).unwrap_or(u64::MAX);
    let finished = AtomicBool::new(false);
    let report = std::thread::scope(|scope| {
        // Toutes les dix secondes, où en est l'analyse.
        scope.spawn(|| {
            let start = std::time::Instant::now();
            let mut told = 0;
            while !finished.load(Relaxed) {
                std::thread::sleep(std::time::Duration::from_millis(200));
                let s = start.elapsed().as_secs();
                if s >= limit {
                    stop.store(true, Relaxed);
                }
                if s / 10 > told {
                    told = s / 10;
                    let place = progress.place.lock().map(|p| p.clone()).unwrap_or_default();
                    eprintln!("{s:>4} s : {} vus, {} examinés, {:.0} Mo, {place}", progress.seen.load(Relaxed), progress.checked.load(Relaxed), progress.bytes.load(Relaxed) as f64 / 1e6);
                    if let Some((path, size, wait)) = progress.slowest().filter(|s| s.2 >= 2.0) {
                        eprintln!("       attend depuis {wait:.0} s sur {} ({:.1} Mo)", path.display(), size as f64 / 1e6);
                    }
                }
            }
        });
        let report = match (args.first().map(String::as_str), args.get(1)) {
            (Some("lancements"), _) => Some(scan::run_parts(&bases, Plan::Quick, options, &vault, &stop, &progress, true, false)),
            (Some("dossier"), Some(dir)) => Some(scan::run(&bases, Plan::Folder(dir.into()), options, &vault, &stop, &progress)),
            _ => None,
        };
        finished.store(true, Relaxed);
        report
    });
    let Some(report) = report else {
        if let (Some("fichier"), Some(path)) = (args.first().map(String::as_str), args.get(1)) {
            return one_file(std::path::Path::new(path));
        }
        return eprintln!("analyse lancements | analyse dossier <chemin> | analyse fichier <chemin>");
    };
    for s in &report.shields {
        println!("{:<20} {:?} : {}", s.title, s.state, s.detail);
    }
    println!(
        "{} signatures ; deuxième avis de {} : {} demandés, {} reconnus{} ; {} fichiers vus, {} examinés, {:.1} Mo lus, {} lancements, {} programmes ouverts, {} illisibles, {:.1} s",
        report.signatures,
        report.engine,
        report.asked,
        report.agreed,
        if report.mute { " (muet)" } else { "" },
        report.seen,
        report.checked,
        report.bytes as f64 / 1e6,
        report.launches,
        report.running,
        report.unread,
        report.seconds
    );
    if report.stopped {
        println!("arrêtée avant la fin");
    }
    if report.kept > 0 {
        println!("{} fichiers déjà vérifiés et inchangés, pas rouverts", report.kept);
    }
    if report.slow > 0 {
        println!("{} fichiers trop longs à passer devant les signatures", report.slow);
    }
    println!("{} dangereux, {} suspects, {} à vérifier", report.count(Level::Danger), report.count(Level::Suspect), report.count(Level::Check));
    for f in &report.findings {
        println!("\n[{:?} {}] {}", f.level, f.score, f.title);
        if let Some(p) = &f.path {
            println!("  fichier : {}", p.display());
        }
        if let Some(s) = &f.sign {
            println!("  signature : {:?} {}", s.trust, s.maker);
        }
        if let Some((origin, name, command)) = &f.launch {
            println!("  lancé par : {origin:?} « {name} » : {command}");
        }
        if let Some((id, place)) = &f.rule {
            println!("  réglage : {id} ({place})");
        }
        for r in &f.reasons {
            println!("  - {r}");
        }
    }
}

/// Chronomètre chaque étape de l'examen d'un fichier.
fn one_file(path: &std::path::Path) {
    use std::io::Read;
    use std::time::Instant;
    let size = path.metadata().map_or(0, |m| m.len());
    println!("{} : {:.1} Mo", path.display(), size as f64 / 1e6);
    let t = Instant::now();
    let mut reader = optimiseur::sigs::Reader::open();
    optimiseur::marks::warm();
    println!("  moteur prêt en {:.0} ms ({} signatures)", t.elapsed().as_secs_f64() * 1e3, optimiseur::sigs::count());
    let t = Instant::now();
    let mut data = Vec::new();
    let _ = optimiseur::vault::open(path).map(|f| f.take(optimiseur::engine::MOST as u64).read_to_end(&mut data));
    println!("  {:.1} Mo lus en {:.0} ms", data.len() as f64 / 1e6, t.elapsed().as_secs_f64() * 1e3);
    let t = Instant::now();
    let known = reader.as_mut().and_then(|r| r.read(&data));
    println!("  signatures en {:.0} ms : {known:?}", t.elapsed().as_secs_f64() * 1e3);
    let t = Instant::now();
    let hits = optimiseur::marks::Hits::of(&data);
    let parsed = optimiseur::pe::parse(&data, size);
    let body = match &parsed {
        Some(p) => optimiseur::clues::Body::Program { dotnet: p.dotnet },
        None => optimiseur::clues::Body::Script,
    };
    let mut clues = optimiseur::clues::content(&hits, body);
    clues.extend(parsed.as_ref().map_or(Vec::new(), |p| optimiseur::clues::program(p, size)));
    println!("  marques et indices en {:.0} ms :", t.elapsed().as_secs_f64() * 1e3);
    for c in &clues {
        println!("    {:>3} {}{}", c.weight, c.text, if c.trick { " (ruse)" } else { "" });
    }
    if std::env::var_os("MARQUES").is_some() {
        for (kind, text) in hits.seen() {
            println!("    {kind:?} : {text}");
        }
        for s in parsed.iter().flat_map(|p| &p.sections) {
            println!("    morceau {:<10} {:>9} octets, désordre {:.2}{}", s.name, s.size, s.entropy, if s.code { ", code" } else { "" });
        }
    }
    let t = Instant::now();
    let sign = optimiseur::trust::of(path);
    println!("  signature d'éditeur {:?} « {} » en {:.0} ms", sign.trust, sign.maker, t.elapsed().as_secs_f64() * 1e3);
    println!("  poids, signature d'éditeur comprise : {}", optimiseur::clues::rate(&clues, sign.trust));
}
