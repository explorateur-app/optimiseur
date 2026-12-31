//! État de l'application et travail en arrière-plan. Ne connaît pas la fenêtre.

use crate::base::Bases;
use crate::files::{self, Family, Item, Reading, Twins, Where};
use crate::gfx::{Gfx, Rect};
use crate::growth::{self, Kind, View};
use crate::junk::{self, Found, Freed, KINDS};
use crate::programs::{self, Program};
use crate::scan::Report;
use crate::secure::{Effect, Secure};
use crate::settings::Settings;
use crate::shell::{self, Icons};
use crate::startup::{self, Entry, Source};
use crate::system::{self, Drive, Fix, Hungry, Memory, Tip};
use crate::theme::{self, ACCENTS, Mode, Theme};
use crate::ui::{Act, Ui};
use crate::wake::Waker;
use crate::window::{Ask, Screen};
use crate::paint::TOP;
use crate::{admin, format};
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::Instant;
use windows::Win32::Foundation::HWND;
use windows::Win32::UI::Input::KeyboardAndMouse::*;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[repr(usize)]
pub enum Tab {
    Home,
    Clean,
    Guard,
    Growth,
    Startup,
    Big,
    Twins,
    Programs,
    Settings,
}

pub const TABS: [(Tab, &str, char); 9] = [
    (Tab::Home, "Accueil", '\u{E80F}'),
    (Tab::Clean, "Nettoyage", '\u{EA99}'),
    (Tab::Guard, "Sécurité", '\u{EA18}'),
    (Tab::Growth, "Ce qui a grossi", '\u{E9D2}'),
    (Tab::Startup, "Démarrage", '\u{E7E8}'),
    (Tab::Big, "Gros fichiers", '\u{E8A5}'),
    (Tab::Twins, "Doublons", '\u{E8C8}'),
    (Tab::Programs, "Applications", '\u{ECAA}'),
    (Tab::Settings, "Réglages", '\u{E713}'),
];

/// Taille de départ et taille minimale, en unités logiques.
pub const SIZE: (f32, f32) = (1080.0, 720.0);
pub const LEAST: (f32, f32) = (900.0, 600.0);

pub struct State {
    pub drives: Vec<Drive>,
    pub memory: Memory,
    pub hungry: Vec<Hungry>,
    pub tips: Vec<Tip>,
    /// Catégories dont le programme est ouvert.
    pub busy: Vec<bool>,
}

pub struct Done {
    pub freed: Freed,
    pub seconds: f32,
    /// Catégories sautées : leur programme s'est rouvert.
    pub skipped: usize,
    /// L'autorisation d'administrateur a été refusée.
    pub refused: bool,
    pub error: Option<String>,
}

pub(crate) enum Msg {
    State(Box<State>),
    Found(usize, Found),
    Scanned,
    Cleaned(Done),
    Startup(Vec<Entry>),
    Switched(Source, String, bool, Result<bool, String>),
    Growth(Vec<View>),
    Big(Vec<Item>),
    Twins(Vec<Twins>),
    Programs(Vec<Program>, bool),
    Recycled(Result<(), String>),
    Shields(Vec<crate::guard::Shield>),
    Held(Vec<crate::vault::Held>),
    /// Dossier choisi pour une analyse.
    Picked(Option<PathBuf>),
    Report(Box<Report>),
    /// Fin d'une action de la page « Sécurité » : sa clé, ce qu'il faut en dire, sa suite.
    Acted(String, Result<String, String>, Option<Effect>),
}

pub struct Cleaning {
    pub goal: u64,
    pub freed: Arc<AtomicU64>,
    pub stop: Arc<AtomicBool>,
    /// Attend la réponse à la question de Windows.
    pub asking: Arc<AtomicBool>,
}

/// Recherche en cours ; l'abandonner l'arrête.
#[derive(Default)]
pub struct Hunt {
    pub stop: Arc<AtomicBool>,
    pub reading: Arc<Reading>,
}

impl Drop for Hunt {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

pub struct Toast {
    pub text: String,
    pub bad: bool,
    pub until: f64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Sort {
    Size,
    Name,
    Date,
}

pub struct App {
    pub ui: Ui,
    pub s: Settings,
    pub size: (f32, f32),
    pub maximized: bool,
    /// Version du Microsoft Store : ni registre, ni droits d'administrateur.
    pub shop: bool,
    pub window: HWND,
    pub tab: Tab,
    pub icons: Icons,
    pub bases: Arc<Bases>,
    pub state: Option<Box<State>>,

    pub found: Vec<Option<Found>>,
    pub picked: Vec<bool>,
    pub scanning: bool,
    pub cleaning: Option<Cleaning>,
    pub done: Option<Done>,

    /// Ce qui a grossi, regardé de plusieurs façons.
    pub growth: Option<Vec<View>>,
    pub view: usize,
    pub growth_hunt: Option<Hunt>,
    /// Recherche arrêtée exprès : ne pas la relancer toute seule.
    pub paused: bool,

    pub startup: Option<Vec<Entry>>,
    /// Bascules envoyées, pas encore confirmées.
    pub switching: Vec<String>,

    pub big: Option<Vec<Item>>,
    pub big_on: HashSet<PathBuf>,
    pub filter: Option<Family>,
    pub big_hunt: Option<Hunt>,

    pub twins: Option<Vec<Twins>>,
    pub twin_on: HashSet<PathBuf>,
    pub twin_hunt: Option<Hunt>,

    pub programs: Option<Vec<Program>>,
    pub weighed: bool,
    pub sort: Sort,

    pub secure: Secure,

    /// Fichiers en route vers la corbeille.
    pub leaving: Vec<PathBuf>,
    pub scroll: [f32; TABS.len()],
    /// Hauteur visible et hauteur du contenu, connues après le dessin.
    pub extent: (f32, f32),
    pub tips_height: f32,
    grab: Option<f32>,
    pub toast: Option<Toast>,
    pub asks: Vec<Ask>,
    refreshed: f64,
    pub active: bool,
    tx: Sender<Msg>,
    rx: Receiver<Msg>,
    wake: Waker,
    pub started: Instant,
}

impl App {
    pub fn new(s: Settings, wake: Waker, still: bool) -> App {
        let (tx, rx) = channel();
        let mut ui = Ui::new(Theme::new(true, ACCENTS[0].1));
        ui.still = still;
        let mut app = App {
            ui,
            s,
            size: SIZE,
            maximized: false,
            shop: crate::integration::store().is_some(),
            window: HWND::default(),
            tab: Tab::Home,
            icons: Icons::new(&wake),
            bases: Arc::new(Bases::here()),
            state: None,
            found: vec![None; KINDS.len()],
            picked: KINDS.iter().map(|k| k.safe).collect(),
            scanning: false,
            cleaning: None,
            done: None,
            growth: None,
            view: 0,
            growth_hunt: None,
            paused: false,
            startup: None,
            switching: Vec::new(),
            big: None,
            big_on: HashSet::new(),
            filter: None,
            big_hunt: None,
            twins: None,
            twin_on: HashSet::new(),
            twin_hunt: None,
            programs: None,
            weighed: false,
            sort: Sort::Size,
            secure: Secure::default(),
            leaving: Vec::new(),
            scroll: [0.0; TABS.len()],
            extent: (0.0, 0.0),
            tips_height: 0.0,
            grab: None,
            toast: None,
            asks: Vec::new(),
            refreshed: 0.0,
            active: true,
            tx,
            rx,
            wake,
            started: Instant::now(),
        };
        app.restyle();
        app
    }

    pub fn now(&self) -> f64 {
        self.started.elapsed().as_secs_f64()
    }

    pub fn restyle(&mut self) {
        let dark = match self.s.mode {
            Mode::Auto => theme::system_is_dark(),
            Mode::Dark => true,
            Mode::Light => false,
        };
        let accent = match ACCENTS[self.s.accent].1 {
            0 => theme::system_accent(),
            c => c,
        };
        self.ui.t = Theme::new(dark, accent);
        self.asks.push(Ask::Theme);
        self.redraw();
    }

    pub fn redraw(&mut self) {
        self.ui.touch(Rect::new(0.0, 0.0, self.size.0, self.size.1));
    }

    pub(crate) fn work(&self, f: impl FnOnce(&Bases, &dyn Fn(Msg)) + Send + 'static) {
        let (tx, wake, bases) = (self.tx.clone(), self.wake.clone(), self.bases.clone());
        std::thread::spawn(move || {
            shell::start_com();
            f(&bases, &|m| {
                let _ = tx.send(m);
                wake.wake();
            });
        });
    }

    // ------------------------------------------------ analyses

    pub fn begin(&mut self) {
        self.refresh();
        self.scan();
        self.load_startup();
        self.load_guard();
    }

    pub fn refresh(&mut self) {
        self.refreshed = self.now();
        let flagged = self.s.flagged as usize;
        self.work(move |bases, send| {
            let all = system::processes();
            let (drives, memory) = (system::drives(), system::memory());
            let mut tips = system::tips(bases, &drives, memory);
            tips.extend(crate::guard::tips(bases, flagged));
            let busy = KINDS.iter().map(|k| system::is_running(&all, k.closed)).collect();
            send(Msg::State(Box::new(State { drives, memory, hungry: system::hungriest(&all, 6), tips, busy })));
        });
    }

    pub fn scan(&mut self) {
        if self.scanning || self.cleaning.is_some() {
            return;
        }
        self.scanning = true;
        self.found = vec![None; KINDS.len()];
        self.redraw();
        let shop = self.shop;
        self.work(move |bases, send| {
            let stop = AtomicBool::new(false);
            for (i, k) in KINDS.iter().enumerate().filter(|(_, k)| !k.admin || !shop) {
                send(Msg::Found(i, junk::scan(k, bases, &stop)));
            }
            send(Msg::Scanned);
        });
    }

    fn load_startup(&mut self) {
        self.work(|bases, send| send(Msg::Startup(startup::list(bases, &system::processes()))));
    }

    fn load_programs(&mut self) {
        self.weighed = false;
        self.work(|bases, send| {
            let mut all = programs::list(bases);
            send(Msg::Programs(all.clone(), false));
            programs::weigh(&mut all, &AtomicBool::new(false));
            send(Msg::Programs(all, true));
        });
    }

    /// Pèse tous les dossiers. Continue même si on change de page.
    fn hunt_growth(&mut self) {
        let hunt = Hunt::default();
        let (stop, reading) = (hunt.stop.clone(), hunt.reading.clone());
        self.growth_hunt = Some(hunt);
        self.growth = None;
        self.paused = false;
        self.work(move |bases, send| {
            if let Some(w) = growth::weigh_all(bases, &system::drives(), format::now(), &stop, &reading.seen) {
                send(Msg::Growth(growth::views(&w, bases)));
            }
        });
    }

    fn hunt_big(&mut self) {
        let hunt = Hunt::default();
        let (stop, reading) = (hunt.stop.clone(), hunt.reading.clone());
        self.big_hunt = Some(hunt);
        self.big_on.clear();
        self.work(move |bases, send| {
            let place = Where::everywhere(bases, &system::drives());
            let found = files::biggest(&place, &stop, &reading.seen);
            if !stop.load(Ordering::Relaxed) {
                send(Msg::Big(found));
            }
        });
    }

    fn hunt_twins(&mut self) {
        let hunt = Hunt::default();
        let (stop, reading) = (hunt.stop.clone(), hunt.reading.clone());
        self.twin_hunt = Some(hunt);
        self.twins = None;
        self.twin_on.clear();
        self.work(move |bases, send| {
            let drives = system::drives();
            // Un disque à plateaux lit mieux un fichier à la fois.
            let threads = if drives.iter().any(|d| d.spins) { 1 } else { crate::disk::threads() / 2 };
            let found = files::twins(&Where::everywhere(bases, &drives), threads.max(1), &stop, &reading);
            if !stop.load(Ordering::Relaxed) {
                send(Msg::Twins(found));
            }
        });
    }

    // ------------------------------------------------ nettoyage

    pub fn is_open(&self, kind: usize) -> bool {
        self.state.as_ref().is_some_and(|s| s.busy.get(kind) == Some(&true))
    }

    /// Catégories qui partiront.
    pub fn chosen(&self) -> Vec<usize> {
        (0..KINDS.len()).filter(|&i| self.picked[i] && !self.is_open(i) && self.found[i].is_some_and(|f| f.bytes > 0 || f.hidden)).collect()
    }

    /// Place que le nettoyage conseillé rendrait.
    pub fn safe_bytes(&self) -> u64 {
        (0..KINDS.len()).filter(|&i| KINDS[i].safe && !self.is_open(i)).filter_map(|i| self.found[i]).map(|f| f.bytes).sum()
    }

    fn clean(&mut self) {
        let chosen = self.chosen();
        if chosen.is_empty() || self.scanning || self.cleaning.is_some() {
            return;
        }
        let goal = chosen.iter().filter_map(|&i| self.found[i]).map(|f| f.bytes).sum();
        let job = Cleaning { goal, freed: Arc::default(), stop: Arc::default(), asking: Arc::default() };
        let (freed, stop, asking) = (job.freed.clone(), job.stop.clone(), job.asking.clone());
        self.cleaning = Some(job);
        self.done = None;
        self.work(move |bases, send| {
            let start = Instant::now();
            let mut done = Done { freed: Freed::default(), seconds: 0.0, skipped: 0, refused: false, error: None };
            // En essai, jamais de vraie demande d'administrateur.
            let (mine, windows): (Vec<_>, Vec<_>) = chosen.into_iter().map(|i| &KINDS[i]).partition(|k| !k.admin || bases.trial.is_some());
            for k in mine {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                if system::is_running(&system::processes(), k.closed) {
                    done.skipped += 1;
                    continue;
                }
                done.freed += junk::clean(k, bases, &stop, &freed);
            }
            if !windows.is_empty() && !stop.load(Ordering::Relaxed) {
                asking.store(true, Ordering::Relaxed);
                let ids: Vec<&str> = windows.iter().map(|k| k.id).collect();
                match admin::clean(&ids) {
                    Ok(Some(all)) => all.into_iter().for_each(|(_, f)| done.freed += f),
                    Ok(None) => done.refused = true,
                    Err(e) => done.error = Some(e),
                }
            }
            done.seconds = start.elapsed().as_secs_f32();
            send(Msg::Cleaned(done));
        });
        self.redraw();
    }

    fn switch(&mut self, row: usize) {
        let Some(e) = self.startup.as_ref().and_then(|all| all.get(row)) else { return };
        if self.shop || e.keep || self.switching.contains(&e.id) {
            return;
        }
        let (source, id, on) = (e.source, e.id.clone(), !e.on);
        self.switching.push(id.clone());
        self.work(move |bases, send| {
            let done = if source.admin() && bases.trial.is_none() { admin::startup(source, &id, on) } else { startup::set(bases, source, &id, on).map(|()| true).map_err(|e| e.to_string()) };
            send(Msg::Switched(source, id, on, done));
        });
    }

    // ------------------------------------------------ corbeille

    /// Fichiers cochés dans la page affichée, encore tels que l'analyse les a vus.
    fn recycle(&mut self) {
        if !self.leaving.is_empty() {
            return;
        }
        let paths: Vec<PathBuf> = match self.tab {
            Tab::Big => self.big.iter().flatten().filter(|i| self.big_on.contains(&i.path) && i.unchanged()).map(|i| i.path.clone()).collect(),
            Tab::Twins => self.spare_twins(),
            _ => return,
        };
        if paths.is_empty() {
            return self.toast("Ces fichiers ont changé depuis l'analyse. Relance-la.", true);
        }
        self.leaving = paths.clone();
        let owner = self.window.0 as isize;
        let trial = self.bases.trial.is_some();
        self.work(move |_, send| {
            // En essai, la vraie corbeille reste intacte.
            let done = if trial { paths.iter().try_for_each(|p| std::fs::remove_file(p).map_err(|e| e.to_string())) } else { shell::recycle(HWND(owner as *mut _), &paths) };
            send(Msg::Recycled(done));
        });
        self.redraw();
    }

    /// Copies cochées, à condition qu'une copie non cochée existe encore, intacte.
    fn spare_twins(&self) -> Vec<PathBuf> {
        let mut out = Vec::new();
        for t in self.twins.iter().flatten() {
            let (gone, kept): (Vec<&Item>, Vec<&Item>) = t.items.iter().partition(|i| self.twin_on.contains(&i.path));
            if kept.iter().any(|i| i.unchanged()) {
                out.extend(gone.into_iter().filter(|i| i.unchanged()).map(|i| i.path.clone()));
            }
        }
        out
    }

    fn recycled(&mut self, r: Result<(), String>) {
        let paths = std::mem::take(&mut self.leaving);
        let gone: HashSet<&PathBuf> = paths.iter().filter(|p| !p.exists()).collect();
        let mut bytes = 0;
        if let Some(all) = &mut self.big {
            all.retain(|i| {
                let stays = !gone.contains(&i.path);
                bytes += if stays { 0 } else { i.size };
                stays
            });
        }
        if let Some(all) = &mut self.twins {
            let mut there = 0;
            for t in all.iter_mut() {
                there += t.items.iter().filter(|i| gone.contains(&i.path)).map(|i| i.size).sum::<u64>();
                t.items.retain(|i| !gone.contains(&i.path));
            }
            all.retain(|t| t.items.len() > 1);
            bytes = bytes.max(there);
        }
        self.big_on.retain(|p| !gone.contains(p));
        self.twin_on.retain(|p| !gone.contains(p));
        match r {
            Err(e) => self.toast(&e, true),
            Ok(()) if gone.is_empty() => self.toast("Rien n'a été jeté.", true),
            Ok(()) => self.toast(&format!("{} dans la corbeille. La place se libère quand tu la vides.", format::size(bytes)), false),
        }
        // La corbeille a grossi.
        if let Some(i) = KINDS.iter().position(|k| k.id == "corbeille") {
            self.found[i] = Some(junk::scan(&KINDS[i], &self.bases, &AtomicBool::new(false)));
        }
    }

    pub fn toast(&mut self, text: &str, bad: bool) {
        self.toast = Some(Toast { text: text.into(), bad, until: self.now() + if bad { 7.0 } else { 4.5 } });
        self.redraw();
    }

    // ------------------------------------------------ nouvelles

    fn receive(&mut self, m: Msg) {
        match m {
            Msg::State(s) => self.state = Some(s),
            Msg::Found(i, f) => self.found[i] = Some(f),
            Msg::Scanned => self.scanning = false,
            Msg::Cleaned(d) => {
                self.cleaning = None;
                self.s.freed += d.freed.bytes;
                self.s.last = format::now();
                self.save();
                if let Some(e) = &d.error {
                    crate::log(&format!("nettoyage : {e}"));
                }
                self.done = Some(d);
                self.scroll[Tab::Clean as usize] = 0.0;
                self.scan();
                self.refresh();
            }
            Msg::Startup(all) => self.startup = Some(all),
            Msg::Switched(source, id, on, r) => {
                self.switching.retain(|s| *s != id);
                match r {
                    Ok(true) => {
                        if let Some(e) = self.startup.iter_mut().flatten().find(|e| e.source == source && e.id == id) {
                            e.on = on;
                        }
                    }
                    Ok(false) => self.toast("Sans ton accord, ce réglage ne peut pas changer.", true),
                    Err(e) => self.toast(&e, true),
                }
            }
            Msg::Growth(all) => {
                self.growth = Some(all);
                self.view = 0;
                self.growth_hunt = None;
            }
            Msg::Big(all) => {
                self.big = Some(all);
                self.big_hunt = None;
            }
            Msg::Twins(all) => {
                self.twins = Some(all);
                self.twin_hunt = None;
            }
            Msg::Programs(all, last) => {
                self.programs = Some(all);
                self.weighed = last;
                self.sort_programs();
            }
            Msg::Recycled(r) => self.recycled(r),
            m => self.guard_received(m),
        }
    }

    pub fn sort_programs(&mut self) {
        let sort = self.sort;
        if let Some(all) = &mut self.programs {
            all.sort_by_key(|p| p.name.to_lowercase());
            match sort {
                Sort::Size => all.sort_by_key(|p| std::cmp::Reverse(p.bytes)),
                Sort::Date => all.sort_by_key(|p| std::cmp::Reverse(p.date)),
                Sort::Name => {}
            }
        }
    }

    pub fn save(&self) {
        if let Err(e) = self.s.save() {
            crate::log(&format!("réglages : {e}"));
        }
    }

    // ------------------------------------------------ actions

    pub fn go(&mut self, tab: Tab) {
        self.tab = tab;
        self.ui.forget("défilement");
        match tab {
            Tab::Startup => self.load_startup(),
            Tab::Guard => self.load_guard(),
            Tab::Growth if self.growth.is_none() && self.growth_hunt.is_none() && !self.paused => self.hunt_growth(),
            Tab::Big if self.big.is_none() && self.big_hunt.is_none() => self.hunt_big(),
            Tab::Programs if self.programs.is_none() => self.load_programs(),
            Tab::Home => self.refresh(),
            _ => {}
        }
        self.redraw();
    }

    pub fn press(&mut self, act: Act) {
        match act {
            Act::Close => self.asks.push(Ask::Close),
            Act::Minimize => self.asks.push(Ask::Minimize),
            Act::Maximize => self.asks.push(Ask::Maximize),
            Act::Tab(i) => self.go(TABS[i as usize].0),
            Act::Toast => self.toast = None,
            Act::Button(n) => self.button(n),
            Act::Chip(n) => self.chip(n),
            Act::Row(i) => self.row(i),
            Act::Side(i) => self.side(i),
            Act::Copy(g, i) => self.pick_copy(g, i),
            Act::Do(i, what) => self.act(i, what),
            Act::Tip(i) if self.tab == Tab::Guard => self.open_shield(i),
            Act::Tip(i) => {
                let fix = self.state.as_ref().and_then(|s| s.tips.get(i)).map(|t| t.fix);
                match fix {
                    Some(Fix::Clean) => self.go(Tab::Clean),
                    Some(Fix::Startup) => self.go(Tab::Startup),
                    Some(Fix::Guard) => self.go(Tab::Guard),
                    Some(Fix::Settings(uri)) => {
                        if let Err(e) = shell::run(uri, "") {
                            self.toast(&e, true);
                        }
                    }
                    _ => {}
                }
            }
            Act::Wall | Act::Scroll => {}
        }
        self.redraw();
    }

    fn button(&mut self, n: u8) {
        match (self.tab, n) {
            (Tab::Home, MAIN) => self.go(Tab::Clean),
            (Tab::Guard, n) => self.guard_button(n),
            (Tab::Clean, MAIN) => self.clean(),
            (Tab::Clean, STOP) => {
                if let Some(c) = &self.cleaning {
                    c.stop.store(true, Ordering::Relaxed);
                }
            }
            (Tab::Clean, AGAIN) => {
                self.done = None;
                self.scan();
                self.refresh();
            }
            (Tab::Big | Tab::Twins, MAIN) => self.recycle(),
            (Tab::Growth, AGAIN) => self.hunt_growth(),
            (Tab::Growth, STOP) => (self.growth_hunt, self.paused) = (None, true),
            (Tab::Big, AGAIN) => {
                self.big = None;
                self.hunt_big();
            }
            (Tab::Twins, AGAIN) => self.hunt_twins(),
            (Tab::Twins, STOP) => self.twin_hunt = None,
            (Tab::Twins, SPARE) => {
                let all: HashSet<PathBuf> = self.twins.iter().flatten().flat_map(|t| t.items[1..].iter().map(|i| i.path.clone())).collect();
                self.twin_on = if self.twin_on == all { HashSet::new() } else { all };
            }
            (Tab::Startup, WINDOWS) => {
                if let Err(e) = shell::run(startup::WINDOWS, "") {
                    self.toast(&e, true);
                }
            }
            (Tab::Settings, SITE) => {
                if let Err(e) = shell::run(env!("CARGO_PKG_HOMEPAGE"), "") {
                    self.toast(&e, true);
                }
            }
            _ => {}
        }
    }

    fn chip(&mut self, n: u8) {
        match self.tab {
            Tab::Guard => (self.secure.vault, self.secure.armed, self.secure.open) = (n == 1, None, None),
            Tab::Growth => self.view = n as usize,
            Tab::Big => self.filter = [None, Some(Family::Video), Some(Family::Archive), Some(Family::Other)][n as usize % 4],
            Tab::Programs => {
                self.sort = [Sort::Size, Sort::Name, Sort::Date][n as usize % 3];
                self.sort_programs();
            }
            Tab::Settings => {
                match n {
                    0..=2 => self.s.mode = [Mode::Auto, Mode::Light, Mode::Dark][n as usize],
                    n => self.s.accent = (n as usize - 10).min(ACCENTS.len() - 1),
                }
                self.restyle();
                self.save();
            }
            _ => {}
        }
        self.scroll[self.tab as usize] = 0.0;
    }

    fn row(&mut self, i: usize) {
        match self.tab {
            Tab::Clean if self.cleaning.is_none() && !self.is_open(i) => self.picked[i] = !self.picked[i],
            Tab::Startup => self.switch(i),
            Tab::Guard => self.guard_row(i),
            Tab::Big => {
                if let Some(path) = self.big.as_ref().and_then(|all| all.get(i)).map(|f| f.path.clone())
                    && !self.big_on.remove(&path)
                {
                    self.big_on.insert(path);
                }
            }
            _ => {}
        }
    }

    fn side(&mut self, i: usize) {
        match self.tab {
            Tab::Growth => {
                let row = self.growth.as_ref().and_then(|v| v.get(self.view)?.grown.get(i)).map(|g| (g.path.clone(), g.kind));
                match row {
                    Some((_, Kind::Temp | Kind::Trash)) => self.go(Tab::Clean),
                    Some((path, _)) => {
                        // Un fichier se montre dans son dossier, un dossier s'ouvre.
                        let done = if path.is_dir() { shell::run(&path.display().to_string(), "") } else { Ok(shell::reveal(&path)) };
                        if let Err(e) = done {
                            self.toast(&e, true);
                        }
                    }
                    None => {}
                }
            }
            Tab::Big => {
                if let Some(f) = self.big.as_ref().and_then(|all| all.get(i)) {
                    shell::reveal(&f.path);
                }
            }
            Tab::Programs => {
                let r = self.programs.as_ref().and_then(|all| all.get(i)).map(programs::uninstall);
                match r {
                    Some(Err(e)) => self.toast(&e, true),
                    // La liste se relit au retour dans la fenêtre.
                    Some(Ok(())) => self.weighed = false,
                    None => {}
                }
            }
            _ => {}
        }
    }

    /// Coche une copie, en laissant toujours au moins un exemplaire.
    fn pick_copy(&mut self, group: usize, i: usize) {
        let Some(t) = self.twins.as_ref().and_then(|all| all.get(group)) else { return };
        let Some(path) = t.items.get(i).map(|i| i.path.clone()) else { return };
        if self.twin_on.contains(&path) {
            self.twin_on.remove(&path);
        } else if t.items.iter().filter(|i| !self.twin_on.contains(&i.path)).count() > 1 {
            self.twin_on.insert(path);
        } else {
            self.toast("Il faut garder au moins un exemplaire.", true);
        }
    }
}

impl App {
    /// Un compteur ou une barre avance à l'écran.
    fn is_working(&self) -> bool {
        self.cleaning.is_some() || self.big_hunt.is_some() || self.twin_hunt.is_some() || (self.growth_hunt.is_some() && self.tab == Tab::Growth) || (self.secure.run.is_some() && self.tab == Tab::Guard)
    }

    pub fn scroll_to(&mut self, y: f32) {
        let (view, whole) = self.extent;
        let y = y.clamp(0.0, (whole - view).max(0.0));
        if y != self.scroll[self.tab as usize] {
            self.scroll[self.tab as usize] = y;
            self.redraw();
        }
    }
}

impl Screen for App {
    fn ui(&self) -> &Ui {
        &self.ui
    }

    fn redraw(&mut self) {
        App::redraw(self);
    }

    fn restyle(&mut self) {
        App::restyle(self);
    }

    /// Premier travail, une fois la fenêtre visible.
    fn shown(&mut self, window: HWND) {
        self.window = window;
        self.begin();
    }

    fn progress(&self) -> Option<f32> {
        let c = self.cleaning.as_ref()?;
        Some((c.freed.load(Ordering::Relaxed) as f64 / c.goal.max(1) as f64).min(1.0) as f32)
    }

    fn resize(&mut self, size: (f32, f32), maximized: bool) {
        (self.size, self.maximized) = (size, maximized);
        App::redraw(self);
    }

    fn paint(&mut self, g: &mut Gfx, clip: Rect) -> bool {
        self.paint_at(g, clip, self.now())
    }

    fn lost_graphics(&mut self) {
        self.icons.reset();
        App::redraw(self);
    }

    fn is_caption(&self, x: f32, y: f32) -> bool {
        y < TOP && self.ui.at(x, y).is_none()
    }

    fn take_asks(&mut self) -> Vec<Ask> {
        std::mem::take(&mut self.asks)
    }

    fn wind_down(&mut self, place: Option<([i32; 4], bool)>) {
        if let Some(c) = &self.cleaning {
            c.stop.store(true, Ordering::Relaxed);
        }
        (self.big_hunt, self.twin_hunt, self.growth_hunt, self.secure.run) = (None, None, None, None);
        if let Some((at, maximized)) = place {
            (self.s.window, self.s.maximized) = (Some(at), maximized);
        }
        self.save();
    }

    fn is_busy(&self) -> bool {
        // Une mise en quarantaine commencée doit finir : copie vérifiée, puis seulement l'original part.
        !self.leaving.is_empty() || !self.secure.busy.is_empty() || self.cleaning.as_ref().is_some_and(|c| !c.asking.load(Ordering::Relaxed))
    }

    fn woken(&mut self) {
        self.wake.take();
        if self.icons.arrived() {
            self.redraw();
        }
        while let Ok(m) = self.rx.try_recv() {
            self.receive(m);
            self.redraw();
        }
    }

    /// Secondes avant le prochain passage de `tick`.
    fn next_tick(&self) -> Option<f64> {
        let now = self.now();
        let toast = self.toast.as_ref().map(|t| t.until - now);
        let refresh = (self.active && self.tab == Tab::Home).then_some(self.refreshed + 5.0 - now);
        let work = self.is_working().then_some(0.1);
        let armed = self.secure.armed.map(|a| a.1 - now);
        [toast, refresh, work, armed].into_iter().flatten().reduce(f64::min).map(|s| s.max(0.02))
    }

    fn tick(&mut self) {
        let now = self.now();
        if self.toast.as_ref().is_some_and(|t| t.until <= now) {
            self.toast = None;
            self.redraw();
        }
        if self.secure.armed.is_some_and(|a| a.1 <= now) {
            self.secure.armed = None;
            self.redraw();
        }
        if self.active && self.tab == Tab::Home && now >= self.refreshed + 5.0 {
            self.refresh();
        }
        if self.is_working() {
            self.redraw();
        }
    }

    /// La fenêtre revient au premier plan.
    fn activated(&mut self, on: bool) {
        self.active = on;
        // Avant d'être montrée, elle n'a encore rien à relire.
        if on && !self.window.is_invalid() {
            self.refresh();
            match self.tab {
                Tab::Startup => self.load_startup(),
                Tab::Guard => self.load_guard(),
                Tab::Programs if self.programs.is_some() && !self.weighed => self.load_programs(),
                _ => {}
            }
        }
        self.redraw();
    }

    fn mouse_move(&mut self, x: f32, y: f32) {
        self.ui.point(x, y);
        if let Some(grab) = self.grab {
            let (view, whole) = self.extent;
            let thumb = (view * view / whole.max(1.0)).max(34.0).min(view);
            let ratio = (y - grab) / (view - thumb).max(1.0);
            self.scroll_to(ratio * (whole - view));
        }
    }

    fn mouse_down(&mut self, x: f32, y: f32) {
        self.ui.point(x, y);
        self.ui.pressed = self.ui.hot;
        if self.ui.hot == Some(Act::Scroll) {
            let (view, whole) = self.extent;
            let track = self.ui.hot_rect();
            let thumb = crate::ui::scroll_thumb(track, self.scroll[self.tab as usize], whole);
            // Hors de la partie mobile : elle vient sous la souris.
            let inside = if thumb.has(x, y) { y - thumb.y } else { thumb.h / 2.0 };
            self.grab = Some(track.y + inside);
            let _ = view;
            self.mouse_move(x, y);
        }
        self.redraw();
    }

    fn mouse_up(&mut self, x: f32, y: f32) {
        self.ui.point(x, y);
        self.grab = None;
        if let Some(act) = self.ui.pressed.take().filter(|a| self.ui.is_hot(a)) {
            self.press(act);
        }
        self.redraw();
    }

    fn let_go(&mut self) {
        self.grab = None;
        if self.ui.pressed.take().is_some() {
            self.redraw();
        }
    }

    fn wheel(&mut self, notches: f32) {
        self.scroll_to(self.scroll[self.tab as usize] - notches * 104.0);
    }

    fn key(&mut self, vk: u16, ctrl: bool, shift: bool) -> bool {
        let (view, at) = (self.extent.0, self.scroll[self.tab as usize]);
        let step = |app: &mut App, back: bool| {
            let n = TABS.len();
            let i = (app.tab as usize + if back { n - 1 } else { 1 }) % n;
            app.go(TABS[i].0);
        };
        match VIRTUAL_KEY(vk) {
            VK_TAB if ctrl => step(self, shift),
            VK_F5 => match self.tab {
                Tab::Home => {
                    self.refresh();
                    self.scan();
                }
                Tab::Startup => self.load_startup(),
                Tab::Guard => self.load_guard(),
                Tab::Programs => self.load_programs(),
                Tab::Twins if self.twins.is_none() => {}
                Tab::Growth if self.growth_hunt.is_some() => {}
                _ => self.button(AGAIN),
            },
            VK_DOWN => self.scroll_to(at + 60.0),
            VK_UP => self.scroll_to(at - 60.0),
            VK_NEXT | VK_SPACE => self.scroll_to(at + view * 0.9),
            VK_PRIOR => self.scroll_to(at - view * 0.9),
            VK_HOME => self.scroll_to(0.0),
            VK_END => self.scroll_to(f32::MAX),
            _ if ctrl && (0x31..0x31 + TABS.len() as u16).contains(&vk) => self.go(TABS[vk as usize - 0x31].0),
            _ => return false,
        }
        self.redraw();
        true
    }
}

pub const MAIN: u8 = 1;
pub const STOP: u8 = 2;
pub const AGAIN: u8 = 3;
pub const SPARE: u8 = 4;
pub const SITE: u8 = 5;
pub const WINDOWS: u8 = 6;
pub const FULL: u8 = 7;
pub const FOLDER: u8 = 8;
pub const FORGET: u8 = 9;
/// Deuxième avis de l'antivirus du PC : oui ou non.
pub const SECOND: u8 = 10;
/// Relancer la même analyse en rouvrant tout.
pub const REREAD: u8 = 11;
pub const LICENCES: u8 = 12;
