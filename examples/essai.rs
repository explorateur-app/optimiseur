//! Pilote l'optimiseur en mémoire, sans fenêtre, et enregistre des captures.
//!
//! `essai <dossier des captures> <étape>…`, par exemple :
//! `taille:1080,720 demo onglet:1 attends:300 clic:400,200 photo:nettoyage`
//!
//! `OPTIMISEUR_RACINE=<dossier>` : travaille sur un faux PC contenu dans ce dossier.

use optimiseur::app::{App, TABS};
use optimiseur::clues::Level;
use optimiseur::files::{Family, Item, Twins};
use optimiseur::gfx::{Gfx, Rect};
use optimiseur::growth::{Grown, Kind, View};
use optimiseur::guard::{Shield, State};
use optimiseur::junk::{Found, KINDS};
use optimiseur::launch::Origin;
use optimiseur::programs::Program;
use optimiseur::scan::{Finding, Plan, Report};
use optimiseur::settings::Settings;
use optimiseur::setup::{self, Page, Setup};
use optimiseur::startup::{Entry, Source};
use optimiseur::system::{Drive, Fix, Hungry, Memory, Tip};
use optimiseur::theme::Mode;
use optimiseur::trust::{Sign, Trust};
use optimiseur::ui::Act;
use optimiseur::vault::Held;
use optimiseur::wake::Waker;
use optimiseur::window::{Ask, Screen};
use std::time::{Duration, Instant};

const MB: u64 = 1 << 20;

/// `ECHELLE=2` donne des captures deux fois plus fines.
fn scale() -> f32 {
    std::env::var("ECHELLE").ok().and_then(|v| v.parse().ok()).unwrap_or(1.25)
}

fn px(v: f32) -> u32 {
    (v * scale()).round() as u32
}

/// Un PC inventé, pour les captures publiques.
fn show_off(app: &mut App) {
    let now = optimiseur::format::now();
    let drive = |letter, total: u64, free: u64, system| Drive { letter, name: String::new(), total: total << 30, free: free << 30, system, local: true, spins: false };
    let app_dir = |p: &str| std::path::PathBuf::from(format!(r"C:\{p}"));
    let hungry = |name: &str, exe: &str, mb: u64| Hungry { name: name.into(), path: app_dir(exe), memory: mb * MB };
    app.state = Some(Box::new(optimiseur::app::State {
        drives: vec![drive('C', 476, 61, true), drive('D', 931, 402, false)],
        memory: Memory { total: 16 << 30, used: 11 << 30 },
        hungry: vec![
            hungry("Google Chrome", r"Program Files\Google\Chrome\Application\chrome.exe", 2380),
            hungry("Discord", r"demo\discord.exe", 790),
            hungry("Explorateur Windows", r"Windows\explorer.exe", 410),
            hungry("Steam", r"demo\steam.exe", 355),
            hungry("Bloc-notes", r"Windows\notepad.exe", 120),
            hungry("Paramètres", r"Windows\ImmersiveControlPanel\SystemSettings.exe", 96),
        ],
        tips: vec![
            Tip { glyph: '\u{E7F4}', title: "Ton écran est à 60 Hz, il sait faire 144 Hz".into(), detail: "L'image sera bien plus fluide, sans rien coûter.".into(), bad: true, fix: Fix::Settings(""), label: "Régler" },
            Tip { glyph: '\u{E777}', title: "Pas redémarré depuis 12 jours".into(), detail: "« Éteindre » ne suffit pas : choisis « Redémarrer » dans le menu Démarrer.".into(), bad: true, fix: Fix::None, label: "" },
            Tip { glyph: '\u{EA18}', title: "5 éléments signalés par l'analyse".into(), detail: "Ils attendent ta décision dans l'onglet Sécurité.".into(), bad: true, fix: Fix::Guard, label: "Voir" },
        ],
        busy: KINDS.iter().map(|k| k.id == "discord").collect(),
    }));
    let sizes = [("temporaires", 3240), ("chrome", 1890), ("edge", 412), ("discord", 655), ("vscode", 380), ("steam", 298), ("rapports", 164), ("miseajour", 2210), ("windows", 0), ("ecransbleus", 1130), ("corbeille", 5320), ("graphismes", 1480)];
    let shop = app.shop;
    app.found = KINDS.iter().map(|k| (!k.admin || !shop).then(|| sizes.iter().find(|s| s.0 == k.id).map_or(Found::default(), |s| Found { bytes: s.1 * MB, files: s.1 * 3, hidden: s.1 == 0 }))).collect();
    app.scanning = false;
    app.s.freed = 34 << 30;
    app.s.last = optimiseur::format::now() - 9 * optimiseur::format::DAY;
    let entry = |title: &str, maker: &str, exe: &str, on, mb: u64, source, keep| Entry { source, id: title.into(), title: title.into(), maker: maker.into(), exe: Some(app_dir(exe)), on, memory: mb * MB, keep };
    app.startup = Some(vec![
        entry("Discord", "Discord Inc.", r"demo\discord.exe", true, 790, Source::User, false),
        entry("Steam", "Valve Corporation", r"demo\steam.exe", true, 355, Source::User, false),
        entry("Microsoft Edge", "Microsoft Corporation", r"Program Files (x86)\Microsoft\Edge\Application\msedge.exe", true, 210, Source::User, false),
        entry("Sécurité Windows", "Microsoft Corporation", r"Windows\System32\SecurityHealthSystray.exe", true, 9, Source::Machine, true),
        entry("Pilote audio", "Realtek", r"demo\audio.exe", true, 24, Source::Machine, false),
        entry("Spotify", "Spotify AB", r"demo\spotify.exe", false, 0, Source::User, false),
    ]);
    let item = |path: &str, mb: u64, days: i64, family| Item { path: path.into(), size: mb * MB, modified: now - days * optimiseur::format::DAY, family };
    app.big = Some(vec![
        item(r"D:\Vidéos\Vacances 2025 montage final.mp4", 8900, 210, Family::Video),
        item(r"C:\Utilisateurs\Moi\Téléchargements\Windows11.iso", 6300, 95, Family::Archive),
        item(r"D:\Sauvegardes\Ancien téléphone.zip", 4100, 700, Family::Archive),
        item(r"C:\Utilisateurs\Moi\Vidéos\Enregistrement 14.mkv", 2700, 31, Family::Video),
        item(r"C:\Utilisateurs\Moi\Téléchargements\jeu-demo-setup.exe", 1900, 400, Family::Archive),
        item(r"D:\Musique\Projet guitare.wav", 870, 12, Family::Other),
        item(r"C:\Utilisateurs\Moi\Documents\Base photos.db", 640, 3, Family::Other),
        item(r"D:\Vidéos\Anniversaire.mov", 512, 120, Family::Video),
        item(r"C:\Utilisateurs\Moi\Téléchargements\pilotes-graphiques.exe", 480, 60, Family::Archive),
    ]);
    app.twins = Some(vec![
        Twins { items: vec![item(r"D:\Vidéos\Anniversaire.mov", 512, 120, Family::Video), item(r"C:\Utilisateurs\Moi\Bureau\Anniversaire.mov", 512, 119, Family::Video), item(r"C:\Utilisateurs\Moi\Téléchargements\Anniversaire (1).mov", 512, 118, Family::Video)] },
        Twins { items: vec![item(r"D:\Sauvegardes\Photos été.zip", 340, 300, Family::Archive), item(r"C:\Utilisateurs\Moi\Téléchargements\Photos été.zip", 340, 299, Family::Archive)] },
        Twins { items: vec![item(r"D:\Musique\Projet guitare.wav", 87, 12, Family::Other), item(r"D:\Musique\Projet guitare - Copie.wav", 87, 12, Family::Other)] },
    ]);
    let grown = |title: &str, detail: &str, mb: u64, kind| Grown { path: app_dir(title), title: title.into(), detail: detail.into(), kind, bytes: mb * MB };
    let view = |label: &str, text: &str, exact, grown, lost| View { label: label.into(), text: text.into(), exact, grown, lost };
    let new = vec![
        grown("Un grand jeu", "Jeu Steam, surtout donnees.pak (9,0 Go)", 21_300, Kind::Game),
        grown("Vidéos", "Ton dossier, surtout Enregistrement 14.mkv (2,6 Go)", 6_900, Kind::Folder),
        grown("Discord", "Données de programme", 2_450, Kind::Data),
        grown("Fichiers temporaires", "Se vident dans Nettoyage", 1_830, Kind::Temp),
        grown("Mises à jour de Windows", "Dossier de Windows", 1_120, Kind::Windows),
        grown("Blender", "Programme", 640, Kind::Program),
        grown("Corbeille", "Se vide dans Nettoyage", 310, Kind::Trash),
    ];
    let lost = vec![grown("Téléchargements", "Ton dossier", 4_700, Kind::Folder), grown("Ancien jeu", "Jeu Steam", 2_200, Kind::Game)];
    app.growth = Some(vec![
        view("Depuis le 21 déc.", "Depuis le 21 déc. : C: 24 Go de plus, D: 2,4 Go de plus.", true, new.clone(), lost),
        view("7 jours", "31 Go de fichiers arrivés sur ce PC en 7 jours.", false, new, vec![]),
        view("30 jours", "58 Go de fichiers arrivés sur ce PC en 30 jours.", false, vec![], vec![]),
    ]);
    let program = |name: &str, maker: &str, mb: u64, date, exe: &str| Program::sample(name, maker, mb * MB, date, app_dir(exe));
    app.programs = Some(vec![
        program("Un grand jeu", "Studio d'exemple", 87_400, 20260914, r"demo\jeu.exe"),
        program("Blender", "Blender Foundation", 1_240, 20261102, r"demo\blender.exe"),
        program("Google Chrome", "Google LLC", 690, 20261218, r"Program Files\Google\Chrome\Application\chrome.exe"),
        program("Microsoft Edge", "Microsoft Corporation", 655, 20261220, r"Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
        program("Discord", "Discord Inc.", 480, 20260803, r"demo\discord.exe"),
        program("VLC media player", "VideoLAN", 172, 20260211, r"demo\vlc.exe"),
        program("7-Zip", "Igor Pavlov", 6, 20260110, r"demo\7z.exe"),
    ]);
    app.weighed = true;
    show_off_guard(app, now);
    app.redraw();
}

/// Une analyse de sécurité inventée : de quoi montrer chaque genre de trouvaille.
fn show_off_guard(app: &mut App, now: i64) {
    let shield = |glyph, title, detail: &str| Shield { glyph, title, state: State::Good, detail: detail.into(), page: "" };
    let shields = vec![
        shield('\u{E83D}', "Antivirus", "Microsoft Defender : allumé, à jour"),
        shield('\u{E785}', "Pare-feu", "Allumé"),
        shield('\u{E7EF}', "Contrôle de compte", "Windows demande avant toute modification"),
        shield('\u{E895}', "Mises à jour", "Automatiques"),
    ];
    let sha = |seed: u8| (0..32).map(|i| format!("{:02x}", (i as u8).wrapping_mul(37).wrapping_add(seed.wrapping_mul(91)))).collect::<String>();
    let file = |level, score, path: &str, reasons: &[&str], trust, maker: &str, mb: f64, days: i64, seed: u8| Finding {
        level,
        score,
        title: path.rsplit('\\').next().unwrap_or(path).into(),
        path: Some(path.into()),
        reasons: reasons.iter().map(|r| r.to_string()).collect(),
        sign: Some(Sign { trust, maker: maker.into() }),
        size: (mb * MB as f64) as u64,
        modified: now - days * optimiseur::format::DAY,
        sha: sha(seed),
        source: String::new(),
        launch: None,
        running: false,
        rule: None,
        fix: None,
        key: sha(seed),
    };
    let mut bad = file(Level::Danger, 100, r"C:\Utilisateurs\Moi\Téléchargements\jeu-gratuit-setup.exe", &["Reconnu par une signature : cheval de Troie RedLineStealer (liste Elastic)", "Va chercher les mots de passe et les cookies des navigateurs et les portefeuilles de cryptomonnaie, et contient de quoi les envoyer ailleurs (Discord, Telegram ou un site de dépôt)", "Deuxième avis : Microsoft Defender le reconnaît lui aussi comme dangereux"], Trust::Unsigned, "", 4.7, 0, 1);
    bad.source = "telechargement-exemple.net".into();
    let mut fake = file(
        Level::Suspect,
        85,
        r"C:\Utilisateurs\Moi\AppData\Roaming\svch0st.exe",
        &["Son nom imite « svchost.exe », un programme de Windows", "Se lance tout seul, sans signature d'éditeur, depuis un dossier que n'importe quel programme peut modifier", "Sait écouter le clavier, même quand il n'a pas la main"],
        Trust::Unsigned,
        "",
        0.6,
        3,
        2,
    );
    fake.launch = Some((Origin::Run(Source::User), "Windows Update Helper".into(), r#""C:\Utilisateurs\Moi\AppData\Roaming\svch0st.exe" --silent"#.into()));
    fake.running = true;
    let invoice = file(Level::Suspect, 65, r"C:\Utilisateurs\Moi\Bureau\facture_2026.pdf.exe", &["Se fait passer pour un fichier .pdf, alors que c'est un programme (.exe)", "Aucune signature d'éditeur reconnue"], Trust::Unsigned, "", 1.2, 1, 3);
    let tool = file(Level::Check, 30, r"C:\Utilisateurs\Moi\AppData\Local\Programs\Petit outil\outil.exe", &["Se lance tout seul, sans signature d'éditeur, depuis un dossier que n'importe quel programme peut modifier"], Trust::Unsigned, "", 88.0, 40, 4);
    let proxy = Finding {
        level: Level::Check,
        score: 30,
        title: "Ta navigation passe par un intermédiaire (proxy)".into(),
        path: None,
        reasons: vec!["Normal avec certains VPN, filtres ou outils de développement. Sinon, celui qui tient cet intermédiaire peut lire ce que tu fais sur internet. Adresse : 127.0.0.1:8080.".into()],
        sign: None,
        size: 0,
        modified: 0,
        sha: String::new(),
        source: String::new(),
        launch: None,
        running: false,
        rule: Some(("proxy", r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Internet Settings\ProxyEnable".into())),
        fix: Some(false),
        key: "regle:proxy".into(),
    };
    let mut tool = tool;
    tool.launch = Some((Origin::Run(Source::User), "Petit outil".into(), r#""C:\Utilisateurs\Moi\AppData\Local\Programs\Petit outil\outil.exe" --demarrage"#.into()));
    app.secure.shields = Some(shields.clone());
    app.secure.report = Some(Box::new(Report {
        plan: Plan::Quick,
        shields,
        signatures: optimiseur::sigs::count(),
        engine: "Microsoft Defender".into(),
        second: true,
        asked: 3,
        agreed: 1,
        mute: false,
        findings: vec![bad, fake, invoice, tool, proxy],
        seen: 184_320,
        checked: 23_870,
        bytes: 9_400 * MB,
        launches: 1_016,
        running: 81,
        unread: 0,
        slow: 0,
        kept: 0,
        ignored: 0,
        seconds: 74.0,
        stopped: false,
        when: now - 180 * optimiseur::format::SECOND,
    }));
    app.secure.held = vec![Held { id: "exemple".into(), name: "crack-office.exe".into(), from: r"C:\Utilisateurs\Moi\Téléchargements\crack-office.exe".into(), size: 3 * MB, when: now - 2 * optimiseur::format::DAY, sha: sha(9), why: "Reconnu par une signature : outil d'attaque (liste Elastic)".into() }];
    app.secure.run = None;
    app.secure.open = None;
}

/// Remplit le faux PC de quoi faire réagir l'analyse de sécurité. Seulement sous `OPTIMISEUR_RACINE`.
fn fake_pc(app: &App, slow: bool) {
    let b = &app.bases;
    b.trial.as_ref().expect("le faux PC demande OPTIMISEUR_RACINE");
    let (desk, downloads) = (&b.folders[0], &b.folders[2]);
    let tool = b.home.join(r"AppData\Roaming\Outil");
    for dir in [desk, downloads, &tool] {
        std::fs::create_dir_all(dir).unwrap();
    }
    let program = |extra: &[u8]| [b"MZ".as_slice(), &[0u8; 126], extra, &[7u8; 900]].concat();
    // Le faux moteur reconnaît cette phrase : aucun vrai antivirus ne s'en soucie.
    std::fs::write(downloads.join("jeu-gratuit.exe"), program(optimiseur::engine::FAKE)).unwrap();
    std::fs::write(desk.join("facture_2026.pdf.exe"), program(b"facture")).unwrap();
    std::fs::write(downloads.join("notes.txt"), "rien à signaler").unwrap();
    if slow {
        // Le faux moteur met trois secondes à répondre sur celui-là.
        std::fs::write(downloads.join("pilote-carte-graphique.exe"), [program(optimiseur::engine::SLOW), vec![3u8; 40 << 20]].concat()).unwrap();
    }
    std::fs::write(tool.join("outil.exe"), program(b"outil")).unwrap();
    let run = b.create_key(false, r"Software\Microsoft\Windows\CurrentVersion\Run").unwrap();
    run.set_value("Outil", &format!("\"{}\" --demarrage", tool.join("outil.exe").display())).unwrap();
    let net = b.create_key(false, r"Software\Microsoft\Windows\CurrentVersion\Internet Settings").unwrap();
    net.set_value("ProxyEnable", &1u32).unwrap();
    net.set_value("ProxyServer", &"127.0.0.1:8080").unwrap();
}

/// Rectangle élargi à des pixels entiers, comme le fait la fenêtre.
fn whole(r: Rect, app: &App) -> Rect {
    let (x, y) = ((r.x * scale()).floor() / scale(), (r.y * scale()).floor() / scale());
    let r = Rect::new(x, y, (r.right() * scale()).ceil() / scale() - x, (r.bottom() * scale()).ceil() / scale() - y);
    r.clip(&Rect::new(0.0, 0.0, app.size.0, app.size.1))
}

/// Vit et dessine pendant `ms`, en ne repeignant que ce qui a changé, comme la fenêtre.
fn turn(app: &mut App, g: &mut Gfx, ms: u64) {
    let end = Instant::now() + Duration::from_millis(ms);
    loop {
        app.woken();
        app.tick();
        if let Some(r) = app.ui.dirty() {
            app.paint(g, whole(r, app));
        }
        app.asks.drain(..).filter(|a| *a != Ask::Theme).for_each(|a| println!("demande : {a:?}"));
        if Instant::now() > end {
            break;
        }
        std::thread::sleep(Duration::from_millis(4));
    }
}

/// Dessine une page de l'installation.
fn pose(out: &str, name: &str, mode: Mode) {
    let page = match name {
        "choisir" => Page::Choose,
        "travail" => Page::Working,
        "fait" => Page::Done,
        "retirer" => Page::Remove,
        "retire" => Page::Removed,
        _ => Page::Failed("Le disque est plein.".into()),
    };
    let mut s = Setup::new(matches!(page, Page::Remove | Page::Removed), Waker::default(), true);
    s.page = page;
    s.mode = mode;
    s.restyle();
    let mut g = Gfx::offscreen(px(setup::SIZE.0), px(setup::SIZE.1), scale()).unwrap();
    let start = Instant::now();
    while start.elapsed() < Duration::from_millis(1500) {
        s.woken();
        if s.ui.dirty().is_some() {
            s.paint(&mut g, Rect::default());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    // Le total du PC inventé, comme dans les autres captures publiques.
    s.found = Some(8650 * MB);
    s.paint(&mut g, Rect::default());
    g.save_png(&format!("{out}\\pose-{name}.png")).unwrap();
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (out, steps) = args.split_first().expect("dossier des captures");
    optimiseur::shell::start_com();
    let mut settings = Settings::load();
    if let Some(t) = steps.iter().find_map(|s| s.strip_prefix("theme:")) {
        settings.mode = if t == "clair" { Mode::Light } else { Mode::Dark };
    }
    let start = Instant::now();
    let mut app = App::new(settings, Waker::default(), !steps.iter().any(|s| s == "anime"));
    let mut g = Gfx::offscreen(px(app.size.0), px(app.size.1), scale()).unwrap();
    turn(&mut app, &mut g, 0);
    println!("premier dessin : {:.0} ms", start.elapsed().as_secs_f64() * 1000.0);
    for step in steps {
        let (what, value) = step.split_once(':').unwrap_or((step, ""));
        let n: Vec<f32> = value.split(',').filter_map(|v| v.parse().ok()).collect();
        match what {
            "taille" => {
                app.size = (n[0], n[1]);
                g = Gfx::offscreen(px(n[0]), px(n[1]), scale()).unwrap();
                app.lost_graphics();
            }
            "demo" => show_off(&mut app),
            "fauxpc" => fake_pc(&app, value == "lent"),
            // Lance une analyse rapide sans attendre sa fin.
            "lance" => app.guard_scan(Plan::Quick),
            "analyse" => app.begin(),
            // Va jusqu'au bout de la pesée, et dit ce qu'elle a trouvé.
            "pesee" => {
                let start = Instant::now();
                let mut seen = 0;
                while app.growth.is_none() && start.elapsed() < Duration::from_secs(300) {
                    seen = app.growth_hunt.as_ref().map_or(seen, |h| h.reading.seen.load(std::sync::atomic::Ordering::Relaxed));
                    turn(&mut app, &mut g, 100);
                }
                println!("pesée en {:.1} s, {seen} fichiers", start.elapsed().as_secs_f64());
                for v in app.growth.iter().flatten() {
                    println!("== {} : {}", v.label, v.text);
                    v.grown.iter().map(|g| ('+', g)).chain(v.lost.iter().map(|g| ('-', g))).for_each(|(s, g)| println!("{s} {} | {} | {} | {:?} | {}", optimiseur::format::size(g.bytes), g.title, g.detail, g.kind, g.path.display()));
                }
            }
            "onglet" => {
                // Sans relancer de vraie analyse par-dessus la démonstration.
                app.tab = TABS[n[0] as usize].0;
                app.redraw();
            }
            "va" => app.go(TABS[n[0] as usize].0),
            "attends" => turn(&mut app, &mut g, value.parse().unwrap()),
            "clic" => {
                app.mouse_move(n[0], n[1]);
                app.mouse_down(n[0], n[1]);
                turn(&mut app, &mut g, 0);
                app.mouse_up(n[0], n[1]);
            }
            "bouge" => app.mouse_move(n[0], n[1]),
            "molette" => app.wheel(n[0]),
            "etat" => {
                let found: Vec<_> = KINDS.iter().zip(&app.found).filter_map(|(k, f)| f.filter(|f| f.bytes > 0 || f.hidden).map(|f| format!("{} {}", k.id, optimiseur::format::size(f.bytes)))).collect();
                println!("{:?} · analyse {} · {} · message {:?} · bilan {:?}", app.tab, app.scanning, found.join(", "), app.toast.as_ref().map(|t| &t.text), app.done.as_ref().map(|d| (d.freed, d.skipped, d.refused)));
            }
            // Page « Sécurité » : lance une analyse et attend son bilan.
            "securite" => {
                let plan = match value {
                    "" | "rapide" => Plan::Quick,
                    "complete" => Plan::Full,
                    dir => Plan::Folder(dir.into()),
                };
                app.guard_scan(plan);
                let start = Instant::now();
                while app.secure.run.is_some() && start.elapsed() < Duration::from_secs(600) {
                    turn(&mut app, &mut g, 50);
                }
                turn(&mut app, &mut g, 200);
            }
            "ligne" => app.press(Act::Row(n[0] as usize)),
            "fais" => app.press(Act::Do(n[0] as usize, n[1] as u8)),
            "pastille" => app.press(Act::Chip(n[0] as u8)),
            "bouton" => app.press(Act::Button(n[0] as u8)),
            "protection" => app.press(Act::Tip(n[0] as usize)),
            "bilan" => {
                match app.secure.report.as_deref() {
                    None => println!("bilan : aucune analyse"),
                    Some(r) => {
                        println!(
                            "bilan : {} dangereux, {} suspects, {} à vérifier · {} vus, {} examinés, {} ignorés, {} illisibles · moteur {} · arrêtée {}",
                            r.count(Level::Danger),
                            r.count(Level::Suspect),
                            r.count(Level::Check),
                            r.seen,
                            r.checked,
                            r.ignored,
                            r.unread,
                            if r.mute { "muet" } else { "répond" },
                            r.stopped
                        );
                        for (i, f) in r.findings.iter().enumerate() {
                            println!("  {i} [{:?} {}] {} · {}", f.level, f.score, f.title, f.reasons.first().map_or("", String::as_str));
                        }
                    }
                }
                let held: Vec<_> = app.secure.held.iter().map(|h| h.name.as_str()).collect();
                println!("  quarantaine : {held:?} · coupés : {} · en cours : {} · message {:?}", app.secure.cut.len(), app.secure.busy.len(), app.toast.as_ref().map(|t| &t.text));
            }
            "pose" => pose(out, value, app.s.mode),
            "photo" => g.save_png(&format!("{out}\\{value}.png")).unwrap(),
            // Repeindre par morceaux doit donner la même image que tout repeindre.
            "traces" => {
                let before = g.pixels();
                let now = app.ui.now;
                app.paint_at(&mut g, Rect::new(0.0, 0.0, app.size.0, app.size.1), now);
                let after = g.pixels();
                let bad = before.chunks_exact(4).zip(after.chunks_exact(4)).filter(|(a, b)| a.iter().zip(*b).any(|(a, b)| a.abs_diff(*b) > 6)).count();
                println!("traces {value} : {bad} pixels");
            }
            // Au repos, plus rien ne doit demander à être repeint.
            "repos" => {
                let mut n = 0;
                let end = Instant::now() + Duration::from_millis(600);
                while Instant::now() < end {
                    app.woken();
                    app.tick();
                    if let Some(r) = app.ui.dirty() {
                        n += 1;
                        app.paint(&mut g, whole(r, &app));
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                println!("repos {value} : {n} dessins, prochaine échéance {:?}", app.next_tick());
            }
            "chrono" => {
                let all = Rect::new(0.0, 0.0, app.size.0, app.size.1);
                let mut t: Vec<f64> = (0..40)
                    .map(|_| {
                        let s = Instant::now();
                        app.paint(&mut g, all);
                        s.elapsed().as_secs_f64() * 1000.0
                    })
                    .collect();
                t.sort_by(f64::total_cmp);
                println!("dessin complet {value} : médiane {:.1} ms, pire {:.1} ms", t[20], t[39]);
            }
            "anime" | "theme" => {}
            _ => panic!("étape inconnue : {step}"),
        }
        turn(&mut app, &mut g, 0);
    }
}
