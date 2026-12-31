//! Page « Sécurité » : l'analyse, ce qu'elle a trouvé, et ce qu'on peut en faire.
//!
//! L'analyse ne modifie rien. Ensuite, rien ne part sans un clic, et ce qui part va en
//! quarantaine, d'où tout se remet à sa place.

use crate::app::{App, FOLDER, FORGET, FULL, LICENCES, MAIN, Msg, REREAD, SECOND, STOP, Tab};
use crate::base::Root;
use crate::clues::Level;
use crate::format::{self, count, plural, size};
use crate::gfx::{Align, Color, Font, Gfx, Rect, Shade};
use crate::guard::{self, Shield, State};
use crate::launch::Origin;
use crate::paint::utf16;
use crate::scan::{self, Finding, Options, Plan, Progress, Report};
use crate::trust::Trust;
use crate::ui::{Act, Cursor, Tone};
use crate::vault::{Held, Vault};
use crate::{admin, shell, startup, system};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use windows::Win32::Foundation::HWND;

/// Ce qu'on peut faire d'une trouvaille ou d'un fichier en quarantaine.
pub const ISOLATE: u8 = 0;
pub const REVEAL: u8 = 1;
pub const LOOKUP: u8 = 2;
pub const TRUST: u8 = 3;
pub const UNHOOK: u8 = 4;
pub const REPAIR: u8 = 5;
/// Ouvre l'outil de Windows qui règle ce lancement.
pub const TOOL: u8 = 6;
pub const RESTORE: u8 = 7;
pub const DELETE: u8 = 8;
/// Ouvre Sécurité Windows.
pub const DEFEND: u8 = 9;

const DEFENDER: &str = "windowsdefender://threat";
const LOOKUP_AT: &str = "https://www.virustotal.com/gui/file/";

/// Une analyse en cours ; l'abandonner l'arrête.
pub struct Run {
    pub plan: Plan,
    pub stop: Arc<AtomicBool>,
    pub progress: Arc<Progress>,
}

impl Drop for Run {
    fn drop(&mut self) {
        self.stop.store(true, Relaxed);
    }
}

/// Suite d'une action réussie.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Effect {
    /// Le lancement automatique est coupé.
    Cut,
    /// Le réglage est revenu à son état d'origine.
    Fixed,
}

#[derive(Default)]
pub struct Secure {
    pub shields: Option<Vec<Shield>>,
    pub run: Option<Run>,
    pub report: Option<Box<Report>>,
    /// Trouvaille dépliée.
    pub open: Option<usize>,
    pub held: Vec<Held>,
    /// La page montre la quarantaine.
    pub vault: bool,
    /// Actions en cours : clé de la trouvaille ou nom du fichier en quarantaine.
    pub busy: Vec<String>,
    /// Action sans retour cliquée une fois : elle attend sa confirmation jusqu'à cette heure.
    pub armed: Option<(Act, f64)>,
    /// La fenêtre de choix d'un dossier est ouverte.
    pub picking: bool,
    /// Lancements coupés depuis l'analyse, par clé de trouvaille.
    pub cut: Vec<String>,
}

const LEVELS: [(Level, &str, &str); 3] = [
    (Level::Danger, "Dangereux", "Reconnu par une signature, ou trahi par tout ce qu'il sait faire."),
    (Level::Suspect, "Suspect", "Plusieurs indices de piège. À regarder de près."),
    (Level::Check, "À vérifier", "Un indice isolé, souvent sans gravité. À toi de voir."),
];

const INTRO: &str = "L'analyse rapide regarde là où les virus arrivent et s'accrochent : téléchargements, bureau, programmes ouverts, tout ce qui se lance tout seul. Le moteur est celui de l'Optimiseur : des milliers de signatures de virus connus, et la reconnaissance de ce qu'un programme sait faire. Elle ne modifie rien, et ne rouvre jamais un fichier déjà vérifié qui n'a pas changé.";
const HONEST: &str = "Cette analyse se lance quand tu le demandes : elle ne surveille pas ton PC en continu, garde donc ton antivirus allumé. Sa liste de signatures a l'âge de cette version de l'Optimiseur et ne connaît pas tous les virus du monde ; ce qu'elle ne connaît pas, elle le juge à ses traits, et peut se tromper dans les deux sens. Un programme honnête peut être signalé : dans le doute, mets-le en quarantaine, tu pourras toujours le remettre.";

fn plan_name(plan: &Plan) -> &'static str {
    match plan {
        Plan::Quick => "Analyse rapide",
        Plan::Full => "Analyse complète",
        Plan::Folder(_) => "Analyse du dossier",
    }
}

fn took(seconds: f32) -> String {
    match seconds.round() as usize {
        0 => "moins d'une seconde".into(),
        s @ 1..90 => plural(s, "seconde", "secondes"),
        s => format!("{} min {:02}", s / 60, s % 60),
    }
}

fn shorten(text: &str, most: usize) -> String {
    if text.chars().count() <= most { text.into() } else { format!("{}…", text.chars().take(most).collect::<String>()) }
}

/// Fichier que désigne un réglage détourné, quand c'en est un.
fn rule_file(f: &Finding) -> Option<PathBuf> {
    f.rule.as_ref().map(|r| PathBuf::from(&r.1)).filter(|p| p.is_absolute())
}

/// L'antivirus du PC interdit déjà de lire ce fichier : lui seul peut l'enlever.
fn locked(f: &Finding) -> bool {
    f.path.is_some() && f.sha.is_empty()
}

/// Ce qu'on sait d'une trouvaille : libellé, texte, écrit en chasse fixe.
fn facts(f: &Finding, cut: bool) -> Vec<(&'static str, String, bool)> {
    let mut out = Vec::new();
    if let Some(p) = &f.path {
        out.push(("Fichier", p.display().to_string(), false));
    }
    if f.size > 0 {
        out.push(("Taille", format!("{}, modifié {}", size(f.size), format::ago(f.modified, format::now())), false));
    }
    if let Some(s) = &f.sign {
        let who = if s.maker.is_empty() { "un éditeur inconnu" } else { s.maker.as_str() };
        let text = match s.trust {
            Trust::Windows => "Fichier de Windows, signé par Microsoft".into(),
            Trust::Signed => format!("Signé par {who}"),
            Trust::Unsigned => "Aucune signature d'éditeur".into(),
            Trust::Broken => format!("Cassée : le fichier a changé après sa signature par {who}"),
            Trust::Refused => format!("Certificat refusé par Windows ({who})"),
            Trust::Unknown => "Windows n'a pas pu la vérifier".into(),
        };
        out.push(("Signature", text, false));
    }
    if !f.source.is_empty() {
        out.push(("Téléchargé de", f.source.clone(), false));
    }
    if f.running {
        out.push(("En ce moment", "Ouvert : ce programme tourne".into(), false));
    }
    if let Some((origin, name, command)) = &f.launch {
        out.push(("Démarrage", if cut { "Coupé à ta demande".into() } else { format!("{} ({name})", origin.label()) }, false));
        out.push(("Commande", shorten(command, 600), true));
    }
    if let Some((_, place)) = &f.rule {
        out.push(("Emplacement", place.clone(), true));
    }
    if !f.sha.is_empty() {
        out.push(("Empreinte", f.sha.clone(), true));
    }
    out
}

// ------------------------------------------------------------------ actions

impl App {
    /// Relit les protections de Windows et la quarantaine.
    pub fn load_guard(&mut self) {
        self.work(|bases, send| {
            send(Msg::Shields(guard::shields(bases)));
            send(Msg::Held(Vault::here().list()));
        });
    }

    pub fn guard_scan(&mut self, plan: Plan) {
        self.guard_scan_with(plan, false);
    }

    /// `again` : rouvre aussi les fichiers déjà vérifiés qui n'ont pas changé.
    fn guard_scan_with(&mut self, plan: Plan, again: bool) {
        if self.secure.run.is_some() {
            return;
        }
        let options = Options { second: self.s.second, again };
        let run = Run { plan: plan.clone(), stop: Arc::default(), progress: Arc::default() };
        let (stop, progress) = (run.stop.clone(), run.progress.clone());
        let s = &mut self.secure;
        (s.run, s.report, s.open, s.armed, s.vault) = (Some(run), None, None, None, false);
        s.cut.clear();
        self.scroll[Tab::Guard as usize] = 0.0;
        self.work(move |bases, send| send(Msg::Report(Box::new(scan::run(bases, plan, options, &Vault::here(), &stop, &progress)))));
        self.redraw();
    }

    pub(crate) fn guard_button(&mut self, n: u8) {
        match n {
            MAIN => self.guard_scan(Plan::Quick),
            FULL => self.guard_scan(Plan::Full),
            STOP => {
                if let Some(run) = &self.secure.run {
                    run.stop.store(true, Relaxed);
                }
            }
            // Sans fenêtre, pas de question à poser.
            FOLDER if !self.secure.picking && self.secure.run.is_none() && !self.window.is_invalid() => {
                self.secure.picking = true;
                let owner = self.window.0 as isize;
                self.work(move |_, send| send(Msg::Picked(shell::pick_folder(HWND(owner as *mut _), "Choisis le dossier à analyser"))));
            }
            SECOND => {
                self.s.second = !self.s.second;
                self.save();
            }
            REREAD => {
                if let Some(plan) = self.secure.report.as_ref().map(|r| r.plan.clone()) {
                    self.guard_scan_with(plan, true);
                }
            }
            LICENCES => {
                let file = crate::settings::data_dir().join("licences-des-signatures.txt");
                let text: String = crate::sigs::LICENCES.iter().map(|(name, text)| format!("{name}\r\n{}\r\n\r\n{}\r\n\r\n\r\n", "=".repeat(name.chars().count()), text.replace("\r\n", "\n").replace('\n', "\r\n"))).collect();
                match std::fs::create_dir_all(crate::settings::data_dir()).and_then(|()| std::fs::write(&file, text)) {
                    Ok(()) => self.opens(&file.display().to_string()),
                    Err(e) => self.toast(&format!("Impossible d'écrire le texte des licences : {e}"), true),
                }
            }
            FORGET => {
                let n = Vault::here().forget_trusted();
                if let Some(r) = &mut self.secure.report {
                    r.ignored = 0;
                }
                self.toast(&format!("{} : relance une analyse pour les revoir.", plural(n, "élément n'est plus ignoré", "éléments ne sont plus ignorés")), false);
            }
            _ => {}
        }
    }

    pub(crate) fn guard_received(&mut self, m: Msg) {
        match m {
            Msg::Shields(all) => self.secure.shields = Some(all),
            Msg::Held(all) => {
                self.secure.held = all;
                self.secure.vault &= !self.secure.held.is_empty();
            }
            Msg::Picked(dir) => {
                self.secure.picking = false;
                if let Some(dir) = dir {
                    self.guard_scan(Plan::Folder(dir));
                }
            }
            Msg::Report(r) => {
                self.secure.run = None;
                if !r.shields.is_empty() {
                    self.secure.shields = Some(r.shields.clone());
                }
                // Seule une analyse du PC menée à son terme compte comme « dernière analyse ».
                if !r.stopped && !matches!(r.plan, Plan::Folder(_)) {
                    (self.s.scanned, self.s.flagged) = (r.when, r.findings.len() as u32);
                    self.save();
                    self.refresh();
                }
                self.secure.report = Some(r);
            }
            Msg::Acted(key, done, effect) => self.acted(key, done, effect),
            _ => {}
        }
    }

    fn drop_findings(&mut self, gone: impl Fn(&Finding) -> bool) {
        let Some(r) = &mut self.secure.report else { return };
        let before = r.findings.len();
        r.findings.retain(|f| !gone(f));
        let (left, when) = (r.findings.len(), r.when);
        if left != before {
            (self.secure.open, self.secure.armed) = (None, None);
            // Ce que la « dernière analyse » laisse en attente suit ce qui vient d'être réglé.
            if when == self.s.scanned {
                self.s.flagged = left as u32;
                self.save();
                self.refresh();
            }
        }
    }

    fn acted(&mut self, key: String, done: Result<String, String>, effect: Option<Effect>) {
        self.secure.busy.retain(|k| *k != key);
        match done {
            Ok(text) => {
                match effect {
                    Some(Effect::Cut) => self.secure.cut.push(key),
                    Some(Effect::Fixed) => self.drop_findings(|f| f.key == key),
                    None => {}
                }
                self.toast(&text, false);
            }
            Err(e) => self.toast(&e, true),
        }
        // Un fichier parti en quarantaine n'est plus à signaler.
        self.drop_findings(|f| f.path.as_ref().is_some_and(|p| !p.exists()));
        self.work(|_, send| send(Msg::Held(Vault::here().list())));
    }

    /// Premier clic : arme l'action et rend `false`. Second clic dans les six secondes : `true`.
    fn confirm(&mut self, act: Act) -> bool {
        let now = self.now();
        if self.secure.armed.is_some_and(|(a, until)| a == act && until > now) {
            self.secure.armed = None;
            return true;
        }
        self.secure.armed = Some((act, now + 6.0));
        false
    }

    /// Ouvre une page ou un outil de Windows. Sans fenêtre (essais), dit seulement ce qui s'ouvrirait.
    fn opens(&mut self, what: &str) {
        if what.is_empty() {
            return;
        }
        if self.window.is_invalid() {
            return self.toast(&format!("Ouvrirait : {what}"), false);
        }
        if let Err(e) = shell::run(what, "") {
            self.toast(&e, true);
        }
    }

    pub(crate) fn open_shield(&mut self, i: usize) {
        let page = self.secure.shields.as_ref().and_then(|all| all.get(i)).map_or("", |s| s.page);
        self.opens(page);
    }

    /// Déplie ou replie une trouvaille.
    pub(crate) fn guard_row(&mut self, i: usize) {
        self.secure.open = if self.secure.open == Some(i) { None } else { Some(i) };
        self.secure.armed = None;
    }

    pub(crate) fn act(&mut self, i: usize, what: u8) {
        if self.secure.vault {
            return self.act_held(i, what);
        }
        let Some(f) = self.secure.report.as_ref().and_then(|r| r.findings.get(i)).cloned() else { return };
        if self.secure.busy.contains(&f.key) {
            return;
        }
        let key = f.key.clone();
        match what {
            REVEAL => {
                if let Some(p) = f.path.clone().or_else(|| rule_file(&f)) {
                    if self.window.is_invalid() { self.toast(&format!("Montrerait : {}", p.display()), false) } else { shell::reveal(&p) }
                }
            }
            LOOKUP if f.sha.len() == 64 => self.opens(&format!("{LOOKUP_AT}{}", f.sha)),
            DEFEND => self.opens(DEFENDER),
            TOOL => match f.launch {
                Some((Origin::Task, ..)) => self.opens("taskschd.msc"),
                Some((Origin::Service | Origin::Driver, ..)) => self.opens("services.msc"),
                _ => {}
            },
            TRUST => {
                let label = f.path.as_ref().map_or(f.title.clone(), |p| p.display().to_string());
                match Vault::here().trust(&key, &label) {
                    Ok(()) => {
                        self.drop_findings(|x| x.key == key);
                        if let Some(r) = &mut self.secure.report {
                            r.ignored += 1;
                        }
                        self.toast("Noté : ce ne sera plus signalé.", false);
                    }
                    Err(e) => self.toast(&format!("Impossible de le noter : {e}"), true),
                }
            }
            ISOLATE => {
                let Some(path) = f.path.clone() else { return };
                // Arrêter un programme ne se rattrape pas : il faut le vouloir deux fois.
                if f.running && !self.confirm(Act::Do(i, what)) {
                    return;
                }
                self.secure.busy.push(key.clone());
                let (why, running) = (f.reasons.first().cloned().unwrap_or_default(), f.running);
                self.work(move |bases, send| {
                    let stopped = if running && bases.trial.is_none() { system::stop(&path).map(|_| ()) } else { Ok(()) };
                    let done = stopped.and_then(|()| Vault::here().put(&path, &why)).map(|h| format!("{} est en quarantaine : il ne peut plus se lancer.", h.name));
                    send(Msg::Acted(key, done, None));
                });
            }
            UNHOOK if !self.shop => {
                let Some((Origin::Run(source) | Origin::Folder(source), id, _)) = f.launch.clone() else { return };
                self.secure.busy.push(key.clone());
                self.work(move |bases, send| {
                    let done = if source.admin() && bases.trial.is_none() { admin::startup(source, &id, false) } else { startup::set(bases, source, &id, false).map(|()| true).map_err(|e| e.to_string()) };
                    let done = done.and_then(|ok| if ok { Ok("Coupé du démarrage : il ne se lancera plus tout seul.".to_owned()) } else { Err("Sans ton accord, ce réglage ne peut pas changer.".to_owned()) });
                    send(Msg::Acted(key, done, Some(Effect::Cut)));
                });
            }
            REPAIR if !self.shop => {
                let (Some((id, _)), Some(admin)) = (f.rule.clone(), f.fix) else { return };
                self.secure.busy.push(key.clone());
                self.work(move |bases, send| {
                    let done = if admin && bases.trial.is_none() { admin::repair(id) } else { guard::repair(bases, id).map(|()| true).map_err(|e| e.to_string()) };
                    let done = done.and_then(|ok| if ok { Ok("Réglage remis d'origine.".to_owned()) } else { Err("Sans ton accord, ce réglage ne peut pas changer.".to_owned()) });
                    send(Msg::Acted(key, done, Some(Effect::Fixed)));
                });
            }
            _ => {}
        }
    }

    fn act_held(&mut self, i: usize, what: u8) {
        let Some(h) = self.secure.held.get(i).cloned() else { return };
        if self.secure.busy.contains(&h.id) {
            return;
        }
        match what {
            RESTORE => {
                self.secure.busy.push(h.id.clone());
                self.work(move |_, send| send(Msg::Acted(h.id.clone(), Vault::here().restore(&h.id).map(|p| format!("Remis à sa place : {}", p.display())), None)));
            }
            DELETE if self.confirm(Act::Do(i, what)) => {
                self.secure.busy.push(h.id.clone());
                self.work(move |_, send| send(Msg::Acted(h.id.clone(), Vault::here().delete(&h.id).map(|()| format!("{} est effacé pour de bon.", h.name)), None)));
            }
            _ => {}
        }
    }

    fn is_armed(&self, act: Act) -> bool {
        self.secure.armed.is_some_and(|(a, until)| a == act && until > self.ui.now)
    }

    /// Ce qu'on peut faire d'une trouvaille : action, libellé, ton du bouton.
    fn deeds(&self, i: usize, f: &Finding) -> Vec<(u8, &'static str, Tone)> {
        let mut out = Vec::new();
        let windows = f.path.as_ref().is_some_and(|p| self.bases.of(Root::Windows).iter().any(|w| system::below(p, w)));
        let cut = self.secure.cut.contains(&f.key);
        if f.path.is_some() {
            if windows || locked(f) {
                // Windows protège ce dossier, ou l'antivirus tient déjà le fichier : c'est à lui de l'enlever.
                out.push((DEFEND, "Ouvrir Sécurité Windows", Tone::Accent));
            } else if self.is_armed(Act::Do(i, ISOLATE)) {
                out.push((ISOLATE, "Confirmer : l'arrêter et l'isoler", Tone::Danger));
            } else {
                out.push((ISOLATE, if f.running { "Arrêter et mettre en quarantaine" } else { "Mettre en quarantaine" }, Tone::Accent));
            }
        }
        if f.rule.is_some() {
            if f.fix.is_some() && !self.shop {
                out.push((REPAIR, "Remettre d'origine", Tone::Accent));
            } else if f.rule.as_ref().is_some_and(|r| r.0 == "exceptions") {
                out.push((DEFEND, "Ouvrir Sécurité Windows", Tone::Accent));
            }
        }
        match f.launch {
            Some((Origin::Run(_) | Origin::Folder(_), ..)) if !self.shop && !cut => out.push((UNHOOK, "Couper du démarrage", Tone::Plain)),
            Some((Origin::Task, ..)) => out.push((TOOL, "Ouvrir les tâches planifiées", Tone::Plain)),
            Some((Origin::Service | Origin::Driver, ..)) => out.push((TOOL, "Ouvrir les services", Tone::Plain)),
            _ => {}
        }
        if f.path.is_some() || rule_file(f).is_some() {
            out.push((REVEAL, "Montrer dans le dossier", Tone::Plain));
        }
        if f.sha.len() == 64 {
            out.push((LOOKUP, "Chercher sur VirusTotal", Tone::Plain));
        }
        out.push((TRUST, "C'est sûr, ignorer", Tone::Plain));
        out
    }
}

// ------------------------------------------------------------------ dessin

impl App {
    pub(crate) fn guard_head(&self) -> String {
        if self.secure.vault {
            let n = self.secure.held.len();
            return format!("{} : {} plus se lancer, et tout se remet à sa place.", plural(n, "fichier isolé", "fichiers isolés"), if n > 1 { "ils ne peuvent" } else { "il ne peut" });
        }
        "Cherche les virus avec son propre moteur, et ce qui se déguise ou s'accroche au démarrage.".into()
    }

    /// Nombre de trouvailles en attente, pour la colonne de gauche.
    pub(crate) fn guard_note(&self) -> Option<String> {
        self.secure.report.as_ref().map(|r| r.findings.len()).filter(|n| *n > 0).map(|n| n.to_string())
    }

    pub(crate) fn guard_chips(&self) -> Vec<(String, bool)> {
        vec![("Analyse".into(), !self.secure.vault), (format!("Quarantaine · {}", self.secure.held.len()), self.secure.vault)]
    }

    fn level_color(&self, level: Level) -> Color {
        let t = self.ui.t;
        match level {
            Level::Danger => t.danger,
            Level::Suspect => t.warn,
            Level::Check => t.accent,
        }
    }

    pub(crate) fn paint_guard(&mut self, g: &mut Gfx, r: Rect) -> f32 {
        if self.secure.vault {
            return self.paint_vault(g, r);
        }
        let mut y = self.paint_watch(g, r) + 24.0;
        y = self.paint_findings(g, Rect { y, ..r });
        y = self.paint_shields(g, Rect { y, ..r }) + 22.0;
        self.paint_guard_foot(g, Rect { y, ..r })
    }

    /// L'état de l'analyse, et de quoi en lancer une.
    fn paint_watch(&mut self, g: &mut Gfx, r: Rect) -> f32 {
        let t = self.ui.t;
        let card = Rect { h: 184.0, ..r };
        self.card(g, card);
        let (cx, cy) = (card.x + 56.0, card.y + 52.0);
        let text = Rect::new(card.x + 104.0, card.y + 22.0, card.w - 130.0, 30.0);
        if let Some(run) = &self.secure.run {
            let p = run.progress.clone();
            let (stage, stopping) = (p.stage.load(Relaxed) as usize, run.stop.load(Relaxed));
            let (seen, checked, bytes, found) = (p.seen.load(Relaxed), p.checked.load(Relaxed), p.bytes.load(Relaxed), p.found.load(Relaxed) as usize);
            let title = if stopping { "Arrêt de l'analyse…".to_owned() } else { format!("{} en cours", plan_name(&run.plan)) };
            g.ring(cx, cy, 24.0, 4.0, t.press);
            g.spinner(cx, cy, 24.0, self.ui.now, t.accent);
            let mut line = text;
            if !stopping {
                let w = self.ui.button_width(g, None, "Arrêter").max(96.0);
                let b = line.take_right(w);
                self.ui.button(g, Rect { y: b.y - 1.0, h: 32.0, ..b }, None, "Arrêter", Act::Button(STOP), Tone::Plain);
                line.take_right(14.0);
            }
            g.text(&title, line, Font::Big, t.text, Align::Left);
            const STEPS: [&str; 5] = ["Préparation", "Protections et réglages de Windows", "Ce qui se lance tout seul", "Programmes ouverts", "Fichiers"];
            let step = Rect::new(text.x, text.y + 38.0, text.w, 20.0);
            g.text(STEPS[stage.min(4)], step, Font::Strong, t.text, Align::Left);
            if found > 0 {
                g.text(&plural(found, "élément signalé", "éléments signalés"), step, Font::SmallStrong, t.warn, Align::Right);
            }
            let detail = format!("{} croisés, {} examinés ({})", plural(seen as usize, "fichier", "fichiers"), count(checked), size(bytes));
            g.text(&detail, step.shift(0.0, 22.0), Font::Small, t.soft, Align::Left);
            // Un fichier qui fait attendre est nommé : l'analyse n'est pas figée.
            let place = match p.slowest().filter(|s| s.2 >= 2.0) {
                Some((path, bytes, wait)) => {
                    let name = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
                    format!("{name} ({}) : en cours d'examen depuis {}", size(bytes), took(wait))
                }
                None => p.place.lock().map(|p| p.clone()).unwrap_or_default(),
            };
            g.text(&place, Rect { h: 18.0, ..step.shift(0.0, 43.0) }, Font::Caption, t.faint, Align::Left);
            // Les quatre étapes.
            let gap = 6.0;
            let w = (text.w - 3.0 * gap) / 4.0;
            let pulse = if self.ui.still { 0.7 } else { 0.55 + 0.3 * (self.ui.now * 4.0).sin() as f32 };
            for i in 0..4 {
                let c = if stage > i + 1 { t.accent } else if stage == i + 1 { t.accent.alpha(pulse) } else { t.press };
                g.round(Rect::new(text.x + (w + gap) * i as f32, card.bottom() - 34.0, w, 5.0), 2.5, c);
            }
            return card.bottom();
        }
        let now = format::now();
        let (glyph, color, title, detail) = match self.secure.report.as_deref() {
            Some(r) => {
                let stats = format!("{} {} : {} examinés en {}.", plan_name(&r.plan), format::ago(r.when, now), plural(r.checked as usize, "fichier", "fichiers"), took(r.seconds));
                let todo = format!("Regarde chaque élément plus bas : c'est toi qui décides, rien n'a été modifié. {stats}{}", if r.stopped { " Analyse arrêtée avant la fin." } else { "" });
                match (r.count(Level::Danger), r.count(Level::Suspect), r.count(Level::Check)) {
                    (n @ 1.., _, _) => ('\u{E7BA}', t.danger, plural(n, "élément dangereux", "éléments dangereux"), todo),
                    (0, n @ 1.., _) => ('\u{E7BA}', t.warn, plural(n, "élément suspect", "éléments suspects"), todo),
                    (0, 0, n @ 1..) => ('\u{E9CE}', t.accent, plural(n, "élément à vérifier", "éléments à vérifier"), todo),
                    _ if r.stopped => ('\u{E71A}', t.soft, "Analyse arrêtée avant la fin".to_owned(), format!("Rien de suspect jusque-là. {stats}")),
                    _ => ('\u{E73E}', t.good, "Rien de suspect".to_owned(), stats),
                }
            }
            None if self.s.scanned > 0 => {
                let found = match self.s.flagged as usize {
                    0 => "rien de suspect n'avait été trouvé.".to_owned(),
                    n => format!("{}. Relance une analyse pour les revoir.", plural(n, "élément avait été signalé", "éléments avaient été signalés")),
                };
                ('\u{EA18}', t.accent, "Prêt pour une analyse".to_owned(), format!("Dernière analyse {} : {found}", format::ago(self.s.scanned, now)))
            }
            None => ('\u{EA18}', t.accent, "Ce PC n'a pas encore été analysé".to_owned(), INTRO.to_owned()),
        };
        g.circle(cx, cy, 28.0, color.alpha(0.15));
        g.icon(glyph, cx, cy, Font::IconBig, color);
        g.text(&title, text, Font::Big, t.text, Align::Left);
        g.paragraph(&utf16(&detail), Rect { y: text.y + 36.0, h: 54.0, ..text }, Font::Small, t.soft, Align::Left);
        let (mut x, y) = (text.x, card.bottom() - 60.0);
        for (label, id, tone) in [("Analyse rapide", MAIN, Tone::Accent), ("Analyse complète", FULL, Tone::Plain), ("Un dossier…", FOLDER, Tone::Plain)] {
            let w = self.ui.button_width(g, None, label).max(118.0);
            self.ui.button(g, Rect::new(x, y, w, 38.0), None, label, Act::Button(id), tone);
            x += w + 10.0;
        }
        card.bottom()
    }

    fn paint_shields(&mut self, g: &mut Gfx, r: Rect) -> f32 {
        let t = self.ui.t;
        let Some(all) = self.secure.shields.clone() else { return r.y };
        g.text("Protections de Windows", Rect::new(r.x, r.y, r.w, 26.0), Font::Title, t.text, Align::Left);
        let bad = all.iter().filter(|s| s.state == State::Bad).count();
        let note = if bad == 0 { "Tout est en place".to_owned() } else { plural(bad, "protection à rétablir", "protections à rétablir") };
        g.text(&note, Rect::new(r.x, r.y, r.w - 4.0, 26.0), Font::Small, if bad == 0 { t.good } else { t.danger }, Align::Right);
        let (y, gap, h) = (r.y + 34.0, 12.0, 70.0);
        let w = (r.w - gap) / 2.0;
        for (i, s) in all.iter().enumerate() {
            let cell = Rect::new(r.x + (w + gap) * (i % 2) as f32, y + (h + gap) * (i / 2) as f32, w, h);
            let act = Act::Tip(i);
            if !s.page.is_empty() {
                self.ui.zone_as(cell, act, Cursor::Hand);
            }
            if !self.ui.shows(cell) {
                continue;
            }
            let glow = if s.page.is_empty() { 0.0 } else { self.ui.glow(&act, cell) };
            let c = match s.state {
                State::Good => t.good,
                State::Bad => t.danger,
                State::Unknown => t.faint,
            };
            g.round(cell, 12.0, t.field.mix(t.press, glow));
            g.outline(cell, 12.0, 1.0, if s.state == State::Bad { c.alpha(0.5) } else { t.line });
            g.round(Rect::new(cell.x + 16.0, cell.cy() - 19.0, 38.0, 38.0), 10.0, c.alpha(0.15));
            g.icon(s.glyph, cell.x + 35.0, cell.cy(), Font::Icon, c);
            let line = Rect::new(cell.x + 68.0, cell.y + 11.0, cell.w - 82.0, 20.0);
            g.text(s.title, line, Font::Strong, t.text, Align::Left);
            g.paragraph(&utf16(&s.detail), Rect { y: line.y + 22.0, h: 31.0, ..line }, Font::Caption, if s.state == State::Bad { c } else { t.soft }, Align::Left);
        }
        y + (h + gap) * all.len().div_ceil(2) as f32 - gap
    }

    fn paint_findings(&mut self, g: &mut Gfx, r: Rect) -> f32 {
        let t = self.ui.t;
        let Some(report) = self.secure.report.take() else { return r.y };
        let mut y = r.y;
        for (level, title, hint) in LEVELS {
            let shown: Vec<usize> = (0..report.findings.len()).filter(|&i| report.findings[i].level == level).collect();
            if shown.is_empty() {
                continue;
            }
            g.text(title, Rect::new(r.x, y, r.w, 26.0), Font::Title, t.text, Align::Left);
            let used = g.width(title, Font::Title) + 12.0;
            g.text(hint, Rect::new(r.x + used, y + 1.0, r.w - used, 26.0), Font::Small, t.faint, Align::Left);
            y += 34.0;
            let heights: Vec<f32> = shown.iter().map(|&i| 62.0 + if self.secure.open == Some(i) { self.paint_detail(g, Rect::new(r.x, 0.0, r.w, 0.0), i, &report.findings[i], false) } else { 0.0 }).collect();
            self.card(g, Rect::new(r.x, y, r.w, heights.iter().sum()));
            for (n, (&i, h)) in shown.iter().zip(&heights).enumerate() {
                let line = Rect::new(r.x, y, r.w, 62.0);
                if self.ui.shows(Rect { h: *h, ..line }) {
                    self.paint_finding(g, line, i, &report.findings[i], n == 0);
                    if self.secure.open == Some(i) {
                        self.paint_detail(g, Rect::new(r.x, y + 62.0, r.w, 0.0), i, &report.findings[i], true);
                    }
                }
                y += h;
            }
            y += 24.0;
        }
        self.secure.report = Some(report);
        y
    }

    fn paint_finding(&mut self, g: &mut Gfx, line: Rect, i: usize, f: &Finding, first: bool) {
        let t = self.ui.t;
        let c = self.level_color(f.level);
        self.row_back(g, line, Act::Row(i), first, true);
        g.round(Rect::new(line.x + 16.0, line.cy() - 17.0, 34.0, 34.0), 9.0, c.alpha(0.16));
        g.icon(if f.level == Level::Check { '\u{E9CE}' } else { '\u{E7BA}' }, line.x + 33.0, line.cy(), Font::Icon, c);
        let open = self.secure.open == Some(i);
        g.icon(if open { '\u{E70E}' } else { '\u{E70D}' }, line.right() - 30.0, line.cy(), Font::IconSmall, t.soft);
        let mut text = Rect::new(line.x + 64.0, line.y, line.w - 64.0 - 56.0, line.h);
        let cut = self.secure.cut.contains(&f.key);
        let badge = if f.running {
            Some("Ouvert en ce moment")
        } else if cut {
            Some("Coupé du démarrage")
        } else if f.launch.is_some() {
            Some("Se lance tout seul")
        } else {
            None
        };
        if let Some(label) = badge {
            let c = if cut && !f.running { t.good } else { c };
            let w = g.width(label, Font::Caption) + 20.0;
            let b = Rect::new(text.right() - w, line.cy() - 11.0, w, 22.0);
            g.round(b, 11.0, c.alpha(0.14));
            g.text(label, b, Font::Caption, c, Align::Center);
            text.w -= w + 14.0;
        }
        self.two_lines(g, text, &f.title, f.reasons.first().map_or("", String::as_str), t.soft);
    }

    /// Ce qu'on sait d'une trouvaille, et ce qu'on peut en faire. Sans `draw`, mesure seulement.
    /// Rend la hauteur occupée.
    fn paint_detail(&mut self, g: &mut Gfx, at: Rect, i: usize, f: &Finding, draw: bool) -> f32 {
        let t = self.ui.t;
        let (x, w) = (at.x + 64.0, at.w - 64.0 - 28.0);
        let mut y = at.y + 2.0;
        let block = |g: &mut Gfx, y: &mut f32, x: f32, w: f32, text: &str, font: Font, c: Color| {
            let (r, text) = (Rect::new(x, *y, w, 400.0), utf16(text));
            *y += if draw { g.paragraph(&text, r, font, c, Align::Left) } else { g.tall(&text, r, font, Align::Left) };
        };
        for reason in &f.reasons {
            if draw {
                g.circle(x + 4.0, y + 9.0, 2.5, self.level_color(f.level));
            }
            block(g, &mut y, x + 16.0, w - 16.0, reason, Font::Small, t.text);
            y += 6.0;
        }
        y += 6.0;
        for (label, text, mono) in facts(f, self.secure.cut.contains(&f.key)) {
            if draw {
                g.text(label, Rect::new(x, y, 100.0, 17.0), Font::Caption, t.faint, Align::Left);
            }
            block(g, &mut y, x + 104.0, w - 104.0, &text, if mono { Font::Mono } else { Font::Small }, t.soft);
            y += 5.0;
        }
        y += 9.0;
        if self.secure.busy.contains(&f.key) {
            if draw {
                g.spinner(x + 10.0, y + 16.0, 8.0, self.ui.now, t.accent);
                g.text("En cours…", Rect::new(x + 30.0, y, w - 30.0, 32.0), Font::Small, t.soft, Align::Left);
                if !self.ui.still {
                    self.ui.touch(Rect::new(x, y, 30.0, 32.0));
                }
            }
            return y + 32.0 + 18.0 - at.y;
        }
        let deeds = self.deeds(i, f);
        let (mut bx, mut by) = (x, y);
        for &(what, label, tone) in &deeds {
            let bw = self.ui.button_width(g, None, label);
            if bx > x && bx + bw > x + w {
                (bx, by) = (x, by + 40.0);
            }
            if draw {
                self.ui.button(g, Rect::new(bx, by, bw, 32.0), None, label, Act::Do(i, what), tone);
            }
            bx += bw + 8.0;
        }
        y = by + 32.0;
        if deeds.iter().any(|d| d.0 == LOOKUP) {
            y += 10.0;
            block(g, &mut y, x, w, "« Chercher sur VirusTotal » ouvre ce site dans ton navigateur avec l'empreinte du fichier. Le fichier lui-même ne quitte pas ton PC.", Font::Caption, t.faint);
        }
        y + 18.0 - at.y
    }

    fn paint_guard_foot(&mut self, g: &mut Gfx, r: Rect) -> f32 {
        let t = self.ui.t;
        let mut y = r.y;
        let line = |g: &mut Gfx, y: &mut f32, text: &str, c: Color| {
            *y += g.paragraph(&utf16(text), Rect::new(r.x + 4.0, *y, r.w - 8.0, 120.0), Font::Small, c, Align::Left) + 8.0;
        };
        if let Some(rep) = self.secure.report.as_deref() {
            if rep.signatures == 0 {
                line(g, &mut y, "La liste de signatures n'a pas pu être chargée : cette analyse n'a jugé les fichiers que sur leurs traits. Réinstalle l'Optimiseur.", t.warn);
            }
            if rep.mute {
                line(g, &mut y, &format!("{} n'a pas répondu quand un deuxième avis lui a été demandé. L'analyse ne dépend pas de lui, mais vérifie que ta protection est allumée.", rep.engine), t.warn);
            }
            let mut stats = format!("{} du {} : {} croisés, {} examinés ({}) en {}", plan_name(&rep.plan), format::full_date(rep.when), plural(rep.seen as usize, "fichier", "fichiers"), count(rep.checked), size(rep.bytes), took(rep.seconds));
            if rep.launches > 0 {
                stats += &format!(", {} et {} passés en revue", plural(rep.launches, "lancement automatique", "lancements automatiques"), plural(rep.running, "programme ouvert", "programmes ouverts"));
            }
            stats.push('.');
            if rep.unread > 0 {
                stats += &format!(" Windows n'a pas laissé lire {}.", plural(rep.unread as usize, "fichier", "fichiers"));
            }
            if rep.slow > 0 {
                stats += &format!(" {} devant les signatures : jugés sur leurs seuls traits.", plural(rep.slow as usize, "fichier a mis trop longtemps", "fichiers ont mis trop longtemps"));
            }
            if rep.asked > 0 {
                stats += &format!(" Deuxième avis demandé à {} sur {} : {}.", rep.engine, plural(rep.asked as usize, "fichier signalé", "fichiers signalés"), match rep.agreed {
                    0 => "il n'en reconnaît aucun".to_owned(),
                    n => format!("il en reconnaît {n}"),
                });
            }
            if rep.stopped {
                stats += " Analyse arrêtée avant la fin.";
            }
            line(g, &mut y, &stats, t.faint);
            if rep.kept > 0 && self.secure.run.is_none() {
                let label = "Tout relire";
                let w = self.ui.button_width(g, None, label);
                let text = format!("{} : pas rouverts cette fois.", plural(rep.kept as usize, "fichier déjà vérifié n'a pas changé", "fichiers déjà vérifiés n'ont pas changé"));
                g.text(&text, Rect::new(r.x + 4.0, y, r.w - w - 20.0, 32.0), Font::Small, t.faint, Align::Left);
                self.ui.button(g, Rect::new(r.right() - w, y, w, 32.0), None, label, Act::Button(REREAD), Tone::Plain);
                y += 40.0;
            }
            if rep.ignored > 0 {
                let label = "Ne plus rien ignorer";
                let w = self.ui.button_width(g, None, label);
                g.text(&format!("{} à ta demande.", plural(rep.ignored as usize, "élément ignoré", "éléments ignorés")), Rect::new(r.x + 4.0, y, r.w - w - 20.0, 32.0), Font::Small, t.faint, Align::Left);
                self.ui.button(g, Rect::new(r.right() - w, y, w, 32.0), None, label, Act::Button(FORGET), Tone::Plain);
                y += 40.0;
            }
        }
        // Le deuxième avis : un interrupteur, et ce qu'il fait au juste.
        let name = self.secure.report.as_ref().map(|r| r.engine.clone()).filter(|n| !n.is_empty()).unwrap_or_else(|| "l'antivirus du PC".into());
        let row = Rect::new(r.x + 4.0, y, r.w - 8.0, 44.0);
        self.ui.switch(g, Rect::new(row.right() - 40.0, row.y + 6.0, 40.0, 22.0), Act::Button(SECOND), self.s.second);
        g.text(&format!("Deuxième avis de {name}"), Rect::new(row.x, row.y, row.w - 60.0, 20.0), Font::SmallStrong, t.soft, Align::Left);
        g.text("Seuls les fichiers que l'analyse signale lui sont montrés. Coupé, l'analyse ne lui demande rien.", Rect::new(row.x, row.y + 20.0, row.w - 60.0, 18.0), Font::Caption, t.faint, Align::Left);
        y += 52.0;
        let label = "Licences";
        let w = self.ui.button_width(g, None, label);
        let lists = format!("{} : listes publiques de ReversingLabs (licence MIT) et d'Elastic (Elastic License 2.0), lues par YARA-X.", plural(crate::sigs::count(), "signature", "signatures"));
        g.text(&lists, Rect::new(r.x + 4.0, y, r.w - w - 20.0, 32.0), Font::Caption, t.faint, Align::Left);
        self.ui.button(g, Rect::new(r.right() - w, y, w, 32.0), None, label, Act::Button(LICENCES), Tone::Plain);
        y += 44.0;
        line(g, &mut y, HONEST, t.faint);
        y
    }

    fn paint_vault(&mut self, g: &mut Gfx, r: Rect) -> f32 {
        let t = self.ui.t;
        let all = self.secure.held.clone();
        if all.is_empty() {
            let text = "Les fichiers que tu isoles arrivent ici, brouillés : ils ne peuvent plus se lancer, et tu peux les remettre à leur place à tout moment.";
            return self.empty(g, r, '\u{E72E}', t.good, "La quarantaine est vide", text, None);
        }
        let now = format::now();
        let mut y = r.y;
        self.card(g, Rect::new(r.x, y, r.w, 64.0 * all.len() as f32));
        for (i, h) in all.iter().enumerate() {
            let line = Rect::new(r.x, y, r.w, 64.0);
            y += 64.0;
            if !self.ui.shows(line) {
                continue;
            }
            self.row_back(g, line, Act::Wall, i == 0, false);
            self.tile(g, line.x + 16.0, line.cy(), '\u{E72E}', 0x5FC9D8);
            let mut right = line.right() - 14.0;
            if self.secure.busy.contains(&h.id) {
                g.spinner(right - 16.0, line.cy(), 8.0, self.ui.now, t.accent);
                if !self.ui.still {
                    self.ui.touch(Rect::new(right - 30.0, line.cy() - 14.0, 30.0, 28.0));
                }
                right -= 40.0;
            } else {
                let armed = self.is_armed(Act::Do(i, DELETE));
                for (what, label, tone) in [(DELETE, if armed { "Confirmer" } else { "Supprimer" }, if armed { Tone::Danger } else { Tone::Plain }), (RESTORE, "Remettre", Tone::Plain)] {
                    let w = self.ui.button_width(g, None, label).max(92.0);
                    right -= w;
                    self.ui.button(g, Rect::new(right, line.cy() - 15.0, w, 30.0), None, label, Act::Do(i, what), tone);
                    right -= 8.0;
                }
            }
            let note = format!("{}, {}", size(h.size), format::ago(h.when, now));
            let w = g.width(&note, Font::Caption) + 6.0;
            g.text(&note, Rect::new(right - w - 8.0, line.y, w, line.h), Font::Caption, t.faint, Align::Right);
            let from = h.from.parent().map_or(String::new(), |d| format!("Venait de {}", d.display()));
            self.two_lines(g, Rect::new(line.x + 64.0, line.y, right - w - 20.0 - line.x - 64.0, line.h), &h.name, &from, t.soft);
        }
        y += 16.0;
        y + g.paragraph(&utf16("Un fichier en quarantaine est brouillé : il ne peut plus se lancer, ni être lu par un autre programme. « Supprimer » l'efface pour de bon, sans passer par la corbeille."), Rect::new(r.x + 4.0, y, r.w - 8.0, 80.0), Font::Small, t.faint, Align::Left)
    }
}
