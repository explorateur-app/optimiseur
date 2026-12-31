//! Dessin de la fenêtre et des pages.

use crate::app::{AGAIN, App, MAIN, SITE, SPARE, STOP, Sort, TABS, Tab, WINDOWS};
use crate::files::{Family, Item};
use crate::format::{self, count, plural, size};
use crate::gfx::{Align, Color, Font, Gfx, Rect, Shade, rgb};
use crate::growth::{Grown, Kind};
use crate::junk::KINDS;
use crate::system::Fix;
use crate::theme::{ACCENTS, Mode, system_accent};
use crate::ui::{Act, Area, Cursor, Tone};
use std::path::Path;
use std::sync::atomic::Ordering::Relaxed;

pub const SIDE: f32 = 212.0;
pub const TOP: f32 = 40.0;
const BAR: f32 = 68.0;
const PAD: f32 = 28.0;
/// Au-delà, les lignes deviennent trop longues à suivre des yeux.
const WIDEST: f32 = 980.0;

pub(crate) fn utf16(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

fn folder(p: &Path) -> String {
    p.parent().map_or(String::new(), |d| d.display().to_string())
}

fn name(p: &Path) -> String {
    p.file_name().map_or_else(|| p.display().to_string(), |n| n.to_string_lossy().into_owned())
}

/// « Cache de Chrome » → « Chrome ».
fn program_of(title: &str) -> &str {
    title.strip_prefix("Cache de ").or_else(|| title.strip_prefix("Cache d'")).unwrap_or(title)
}

struct Head<'a> {
    title: &'a str,
    detail: String,
    /// Place gardée sous le titre pour des pastilles.
    chips: bool,
}

impl App {
    /// Panneau qui porte la page.
    fn panel(&self) -> Rect {
        Rect::new(SIDE, TOP, self.size.0 - SIDE - 10.0, self.size.1 - TOP - 10.0)
    }

    pub fn paint_at(&mut self, g: &mut Gfx, clip: Rect, now: f64) -> bool {
        self.icons.poll(g);
        self.ui.begin(now, clip);
        g.begin();
        g.push_clip(clip);
        g.fill(clip, self.ui.t.base);
        self.paint_side(g);
        self.paint_page(g);
        self.paint_float(g);
        self.paint_buttons(g);
        g.pop_clip();
        let (x, y) = self.ui.mouse;
        self.ui.point(x, y);
        g.end()
    }

    fn paint_buttons(&mut self, g: &mut Gfx) {
        let area = Rect::new(self.size.0 - 138.0, 0.0, 138.0, 34.0);
        if !self.ui.enter(Area::Title, area) {
            return;
        }
        let t = self.ui.t;
        let middle = if self.maximized { '\u{E923}' } else { '\u{E922}' };
        for (i, (glyph, act)) in [('\u{E921}', Act::Minimize), (middle, Act::Maximize), ('\u{E8BB}', Act::Close)].into_iter().enumerate() {
            let r = Rect::new(area.x + 46.0 * i as f32, 0.0, 46.0, 34.0);
            self.ui.zone(r, act);
            let glow = self.ui.glow(&act, r);
            let (back, front) = if act == Act::Close { (rgb(0xe81123), t.soft.mix(rgb(0xffffff), glow)) } else { (t.press, t.soft.mix(t.text, glow)) };
            g.fill(r, back.alpha(glow));
            g.icon(glyph, r.cx(), r.cy(), Font::IconTiny, front.alpha(if self.active { 1.0 } else { 0.55 }));
        }
    }

    // ------------------------------------------------ colonne de gauche

    fn paint_side(&mut self, g: &mut Gfx) {
        let area = Rect::new(0.0, 0.0, SIDE, self.size.1);
        if !self.ui.enter(Area::Side, area) {
            return;
        }
        let t = self.ui.t;
        mark(g, Rect::new(16.0, 11.0, 22.0, 22.0));
        g.text("Optimiseur", Rect::new(47.0, 8.0, 150.0, 28.0), Font::Strong, t.text, Align::Left);
        let mut y = TOP + 8.0;
        for (i, (tab, label, glyph)) in TABS.into_iter().enumerate() {
            // Les réglages se tiennent à part.
            y += if tab == Tab::Settings { 10.0 } else { 0.0 };
            let r = Rect::new(8.0, y, SIDE - 18.0, 38.0);
            let act = Act::Tab(i as u8);
            let on = self.tab == tab;
            self.ui.zone(r, act);
            let glow = self.ui.glow(&act, r);
            let v = self.ui.ease(("page", i), on as u8 as f32, on as u8 as f32, 22.0, r);
            g.round(r, 9.0, t.hover.alpha(glow * (1.0 - v)));
            g.round(r, 9.0, t.select.alpha(v));
            g.icon(glyph, r.x + 20.0, r.cy(), Font::Icon, t.soft.mix(t.accent, v));
            g.text(label, Rect::new(r.x + 42.0, r.y, r.w - 50.0, r.h), if on { Font::Strong } else { Font::Body }, t.soft.mix(t.text, v.max(glow)), Align::Left);
            if let Some(note) = self.side_note(tab) {
                g.text(&note, Rect::new(r.x + 100.0, r.y, r.w - 110.0, r.h), Font::Caption, if on { t.accent } else { t.faint }, Align::Right);
            }
            y += 41.0;
        }
        let Some(state) = &self.state else { return };
        let drives: Vec<_> = state.drives.iter().filter(|d| d.local).take(((self.size.1 - y - 20.0) / 46.0).max(0.0) as usize).cloned().collect();
        let mut y = self.size.1 - 14.0 - 46.0 * drives.len() as f32;
        for d in drives {
            let r = Rect::new(18.0, y, SIDE - 38.0, 40.0);
            let full = d.used() > 0.9;
            g.text(&format!("{}:", d.letter), Rect::new(r.x, r.y, 30.0, 20.0), Font::SmallStrong, t.soft, Align::Left);
            g.text(&format!("{} libres", size(d.free)), Rect::new(r.x + 30.0, r.y, r.w - 30.0, 20.0), Font::Caption, if full { t.warn } else { t.faint }, Align::Right);
            let c = if full { t.warn } else { t.accent };
            self.ui.meter(g, Rect::new(r.x, r.y + 24.0, r.w, 5.0), d.used(), c.alpha(0.75), c);
            y += 46.0;
        }
    }

    fn side_note(&self, tab: Tab) -> Option<String> {
        match tab {
            Tab::Clean if !self.scanning => Some(self.safe_bytes()).filter(|b| *b > 50 << 20).map(size),
            Tab::Guard => self.guard_note(),
            Tab::Startup => self.startup.as_ref().map(|all| all.iter().filter(|e| e.on).count().to_string()),
            _ => None,
        }
    }

    // ------------------------------------------------ page

    fn paint_page(&mut self, g: &mut Gfx) {
        let panel = self.panel();
        if !self.ui.enter(Area::Page, panel) {
            return;
        }
        let t = self.ui.t;
        g.round(panel, 12.0, t.card);
        g.outline(panel, 12.0, 1.0, t.line);
        let head = self.head();
        let top = if head.chips { 126.0 } else { 90.0 };
        let mut body = Rect::new(panel.x + 1.0, panel.y + top, panel.w - 2.0, panel.h - top - 1.0);
        if self.has_bar() {
            body.h -= BAR;
        }
        let tab = self.tab as usize;
        let most = (self.extent.1 - body.h).max(0.0);
        self.scroll[tab] = self.scroll[tab].min(most);
        let at = self.ui.ease("défilement", self.scroll[tab], self.scroll[tab], 24.0, panel);
        let w = (body.w - 2.0 * PAD).min(WIDEST);
        let x = body.x + (body.w - w) / 2.0;
        g.push_clip(body);
        let from = body.y - g.snap(at);
        let area = Rect::new(x, from + 2.0, w, body.h);
        // Les pages vides se centrent dessus : la bonne hauteur dès le premier dessin.
        self.extent.0 = body.h;
        let end = match self.tab {
            Tab::Home => self.paint_home(g, area),
            Tab::Clean => self.paint_clean(g, area),
            Tab::Guard => self.paint_guard(g, area),
            Tab::Growth => self.paint_growth(g, area),
            Tab::Startup => self.paint_startup(g, area),
            Tab::Big => self.paint_big(g, area),
            Tab::Twins => self.paint_twins(g, area),
            Tab::Programs => self.paint_programs(g, area),
            Tab::Settings => self.paint_settings(g, area),
        };
        g.pop_clip();
        let whole = end - from + 22.0;
        if self.extent != (body.h, whole) {
            self.extent = (body.h, whole);
            // La hauteur vient de changer : la place de la barre aussi.
            if self.scroll[tab] > (whole - body.h).max(0.0) {
                self.ui.touch(panel);
            }
        }
        self.ui.scrollbar(g, body.inset(0.0, 2.0), at, whole);

        // Par-dessus les lignes qui défilent.
        let bar = Rect { h: top, ..panel };
        self.ui.zone(bar, Act::Wall);
        let mut line = Rect::new(x, panel.y + 24.0, w, 34.0);
        self.paint_actions(g, &mut line);
        g.text(head.title, line, Font::Big, t.text, Align::Left);
        g.text(&head.detail, Rect::new(x, panel.y + 58.0, w, 20.0), Font::Small, t.soft, Align::Left);
        if head.chips {
            self.paint_chips(g, x, panel.y + 88.0);
        }
        if at > 1.0 {
            g.hline(body.x, body.y, body.w, t.line);
        }
    }

    fn head(&self) -> Head<'static> {
        let plain = |title, detail: &str| Head { title, detail: detail.into(), chips: false };
        match self.tab {
            Tab::Home => plain("Accueil", "Ce qui encombre ce PC, et ce qui le ralentit vraiment."),
            Tab::Clean => plain("Nettoyage", "Tes documents, tes photos, tes mots de passe et tes jeux ne sont jamais touchés."),
            Tab::Guard => Head { title: "Sécurité", detail: self.guard_head(), chips: self.secure.vault || !self.secure.held.is_empty() },
            Tab::Growth => {
                let view = self.growth.as_ref().and_then(|v| v.get(self.view));
                Head { title: "Ce qui a grossi", detail: view.map_or_else(|| "Les dossiers qui ont pris de la place, le plus gros d'abord.".into(), |v| v.text.clone()), chips: view.is_some() }
            }
            Tab::Startup => {
                let on: Vec<_> = self.startup.iter().flatten().filter(|e| e.on).collect();
                let memory: u64 = on.iter().map(|e| e.memory).sum();
                let detail = match on.len() {
                    0 => "Rien ne se lance avec Windows.".into(),
                    n if memory > 0 => format!("{} avec Windows et prennent {} de mémoire en ce moment.", plural(n, "programme se lance", "programmes se lancent"), size(memory)),
                    n => format!("{} avec Windows.", plural(n, "programme se lance", "programmes se lancent")),
                };
                Head { title: "Démarrage", detail, chips: false }
            }
            Tab::Big => Head { title: "Gros fichiers", detail: "Tes fichiers de plus de 100 Mo, sans ceux de Windows, des programmes et des jeux.".into(), chips: self.big.is_some() },
            Tab::Twins => plain("Doublons", "Les fichiers présents en plusieurs exemplaires, au contenu identique."),
            Tab::Programs => {
                let all = self.programs.as_deref().unwrap_or_default();
                let sum = size(all.iter().map(|p| p.bytes).sum());
                Head { title: "Applications", detail: format!("{} sur ce PC, {sum}{}", plural(all.len(), "application", "applications"), if self.weighed { "." } else { " pour l'instant…" }), chips: true }
            }
            Tab::Settings => plain("Réglages", "Enregistrés tout de suite."),
        }
    }

    /// Boutons à droite du titre.
    fn paint_actions(&mut self, g: &mut Gfx, line: &mut Rect) {
        let again = match self.tab {
            Tab::Clean => !self.scanning && self.cleaning.is_none(),
            Tab::Growth => self.growth_hunt.is_none() && self.growth.is_some(),
            Tab::Big => self.big_hunt.is_none() && self.big.is_some(),
            Tab::Twins => self.twin_hunt.is_none() && self.twins.is_some(),
            _ => return,
        };
        let r = line.take_right(self.ui.button_width(g, Some('\u{E72C}'), "Relancer l'analyse"));
        line.take_right(12.0);
        if again {
            self.ui.button(g, Rect { y: r.y + 1.0, h: 33.0, ..r }, Some('\u{E72C}'), "Relancer l'analyse", Act::Button(AGAIN), Tone::Plain);
        }
    }

    fn paint_chips(&mut self, g: &mut Gfx, x: f32, y: f32) {
        let views: Vec<String> = self.growth.iter().flatten().map(|v| v.label.clone()).collect();
        let guard = self.guard_chips();
        let all: Vec<(&str, bool)> = match self.tab {
            Tab::Guard => guard.iter().map(|(l, on)| (l.as_str(), *on)).collect(),
            Tab::Growth => views.iter().enumerate().map(|(i, l)| (l.as_str(), self.view == i)).collect(),
            Tab::Big => [("Tout", None), ("Vidéos", Some(Family::Video)), ("Archives et installeurs", Some(Family::Archive)), ("Autres", Some(Family::Other))].into_iter().map(|(l, f)| (l, self.filter == f)).collect(),
            _ => [("Les plus lourdes", Sort::Size), ("Par nom", Sort::Name), ("Les plus récentes", Sort::Date)].into_iter().map(|(l, s)| (l, self.sort == s)).collect(),
        };
        let mut x = x;
        for (i, (label, on)) in all.into_iter().enumerate() {
            x += self.ui.chip(g, x, y, label, None, Act::Chip(i as u8), on) + 8.0;
        }
    }

    // ------------------------------------------------ éléments communs

    pub(crate) fn card(&self, g: &Gfx, r: Rect) {
        let t = self.ui.t;
        if self.ui.shows(r) {
            g.round(r, 12.0, t.field);
            g.outline(r, 12.0, 1.0, t.line);
        }
    }

    /// Ligne d'une liste : le fond au survol, et le trait qui la sépare de la précédente.
    pub(crate) fn row_back(&mut self, g: &Gfx, r: Rect, act: Act, first: bool, live: bool) {
        let t = self.ui.t;
        if live {
            self.ui.zone_as(r, act, Cursor::Hand);
            let glow = self.ui.glow(&act, r);
            g.round(r.inset(4.0, 2.0), 8.0, t.hover.alpha(glow));
        }
        if !first {
            g.hline(r.x + 16.0, r.y, r.w - 32.0, t.line);
        }
    }

    /// Deux lignes de texte, l'une sous l'autre.
    pub(crate) fn two_lines(&self, g: &mut Gfx, r: Rect, title: &str, detail: &str, color: Color) {
        let t = self.ui.t;
        if detail.is_empty() {
            return g.text(title, r, Font::Strong, t.text, Align::Left);
        }
        let y = r.cy() - 19.0;
        g.text(title, Rect { y, h: 20.0, ..r }, Font::Strong, t.text, Align::Left);
        g.text(detail, Rect { y: y + 20.0, h: 18.0, ..r }, Font::Caption, color, Align::Left);
    }

    /// Pastille colorée avec un symbole.
    pub(crate) fn tile(&self, g: &mut Gfx, x: f32, y: f32, glyph: char, color: u32) {
        let c = self.ui.t.tint(color);
        g.round(Rect::new(x, y - 17.0, 34.0, 34.0), 9.0, c.alpha(0.16));
        g.icon(glyph, x + 17.0, y, Font::Icon, c);
    }

    /// Icône d'un programme ou d'un fichier, telle que Windows la montre.
    fn file_icon(&mut self, g: &mut Gfx, x: f32, y: f32, px: f32, path: Option<&Path>, fallback: char) {
        let r = g.snap_rect(Rect::new(x, y - px / 2.0, px, px));
        match path.and_then(|p| self.icons.get(p, g.px(px))) {
            Some(img) => g.draw(img, r, 1.0),
            None => g.icon(fallback, r.cx(), r.cy(), Font::Icon, self.ui.t.faint),
        }
    }

    /// Page vide : un symbole, une phrase, et parfois un bouton.
    pub(crate) fn empty(&mut self, g: &mut Gfx, r: Rect, glyph: char, color: Color, title: &str, detail: &str, button: Option<(&str, u8, Tone)>) -> f32 {
        let t = self.ui.t;
        let mut y = r.y + (self.extent.0.max(300.0) * 0.5 - 130.0).max(20.0);
        g.circle(r.cx(), y + 32.0, 32.0, color.alpha(0.15));
        g.icon(glyph, r.cx(), y + 32.0, Font::IconBig, color);
        y += 82.0;
        g.text(title, Rect::new(r.x, y, r.w, 32.0), Font::Big, t.text, Align::Center);
        y += 38.0;
        let w = r.w.min(520.0);
        y += g.paragraph(&utf16(detail), Rect::new(r.cx() - w / 2.0, y, w, 90.0), Font::Body, t.soft, Align::Center) + 22.0;
        if let Some((label, id, tone)) = button {
            let w = self.ui.button_width(g, None, label).max(180.0);
            self.ui.button(g, Rect::new(r.cx() - w / 2.0, y, w, 38.0), None, label, Act::Button(id), tone);
            y += 38.0;
        }
        y + 20.0
    }

    /// Recherche en cours : cercle qui tourne, titre, détail, et barre si la fin est connue.
    fn waiting(&mut self, g: &mut Gfx, r: Rect, title: &str, detail: &str, ratio: Option<f32>) -> f32 {
        let t = self.ui.t;
        let y = r.y + (self.extent.0.max(300.0) * 0.5 - 100.0).max(20.0);
        let ring = Rect::new(r.cx() - 26.0, y, 52.0, 52.0);
        g.ring(ring.cx(), ring.cy(), 21.0, 4.0, t.press);
        g.spinner(ring.cx(), ring.cy(), 21.0, self.ui.now, t.accent);
        g.text(title, Rect::new(r.x, y + 70.0, r.w, 32.0), Font::Big, t.text, Align::Center);
        g.text(detail, Rect::new(r.x, y + 106.0, r.w, 20.0), Font::Body, t.soft, Align::Center);
        if let Some(v) = ratio {
            let bar = Rect::new(r.cx() - 170.0, y + 142.0, 340.0, 7.0);
            self.ui.meter(g, bar, v, t.accent.alpha(0.8), t.accent);
        }
        if !self.ui.still {
            self.ui.touch(Rect::new(r.x, y, r.w, 160.0));
        }
        y + 170.0
    }

    // ------------------------------------------------ accueil

    fn paint_home(&mut self, g: &mut Gfx, r: Rect) -> f32 {
        let t = self.ui.t;
        let hero = Rect { h: 220.0, ..r };
        self.card(g, hero);
        let inner = hero.inset(30.0, 26.0);
        let bytes = self.safe_bytes();
        let shown = self.ui.ease("octets", 0.0, bytes as f32, 7.0, hero) as u64;
        let known = !self.scanning && self.found.iter().any(Option::is_some);
        let clean = known && bytes < 20 << 20;
        if clean {
            g.icon('\u{E73E}', inner.x + 16.0, inner.y + 30.0, Font::IconBig, t.good);
            g.text("C'est propre", Rect::new(inner.x + 44.0, inner.y + 6.0, 360.0, 48.0), Font::Huge, t.text, Align::Left);
            g.text("Rien d'inutile à enlever pour l'instant.", Rect::new(inner.x, inner.y + 66.0, 400.0, 24.0), Font::Title, t.soft, Align::Left);
        } else {
            g.text(&size(shown.min(bytes)), Rect::new(inner.x - 2.0, inner.y - 6.0, 440.0, 72.0), Font::Giant, t.accent, Align::Left);
            let label = if known { "à récupérer" } else { "trouvés, analyse en cours…" };
            g.text(label, Rect::new(inner.x, inner.y + 66.0, 400.0, 24.0), Font::Title, t.text, Align::Left);
        }
        let mut y = inner.y + 108.0;
        if self.s.freed > 0 {
            let last = if self.s.last > 0 { format!(", dernier nettoyage {}", format::ago(self.s.last, format::now())) } else { String::new() };
            g.text(&format!("Déjà libéré : {}{last}", size(self.s.freed)), Rect::new(inner.x, inner.y + 92.0, 420.0, 20.0), Font::Small, t.soft, Align::Left);
            y += 14.0;
        }
        let label = if clean { "Voir le nettoyage" } else { "Voir et nettoyer" };
        let w = self.ui.button_width(g, None, label).max(168.0);
        self.ui.button(g, Rect::new(inner.x, y + 6.0, w, 40.0), None, label, Act::Button(MAIN), if clean { Tone::Plain } else { Tone::Accent });
        self.paint_gauge(g, inner, bytes);

        let gap = 16.0;
        let w = (r.w - gap) / 2.0;
        let y = hero.bottom() + gap;
        let left = self.paint_hungry(g, Rect::new(r.x, y, w, 0.0));
        let right = self.paint_tips(g, Rect::new(r.x + w + gap, y, w, 0.0), left - y);
        left.max(right)
    }

    /// Le disque de Windows : ce qui est pris, et ce qui peut partir.
    fn paint_gauge(&mut self, g: &mut Gfx, inner: Rect, bytes: u64) {
        let t = self.ui.t;
        let Some(d) = self.state.as_ref().and_then(|s| s.drives.iter().find(|d| d.system)).cloned() else { return };
        let (x, y, radius) = (inner.right() - 84.0, inner.y + 76.0, 68.0);
        let area = Rect::new(x - 84.0, y - 84.0, 168.0, 190.0);
        let used = self.ui.ease("disque", 0.0, d.used(), 5.0, area);
        let part = (bytes as f32 / d.total.max(1) as f32).min(used);
        let part = self.ui.ease("part", 0.0, if bytes > 20 << 20 { part.max(0.012) } else { 0.0 }, 5.0, area);
        g.ring(x, y, radius, 13.0, t.press);
        g.arc(x, y, radius, 0.0, used, 13.0, t.soft.alpha(0.55));
        g.arc(x, y, radius, (used - part).max(0.0), used, 13.0, t.accent);
        g.text(&format!("{:.0} %", d.used() * 100.0), Rect::new(x - 60.0, y - 25.0, 120.0, 34.0), Font::Big, t.text, Align::Center);
        g.text("rempli", Rect::new(x - 60.0, y + 6.0, 120.0, 18.0), Font::Caption, t.soft, Align::Center);
        g.text(&format!("{}:  {} libres sur {}", d.letter, size(d.free), size(d.total)), Rect::new(x - 120.0, y + 84.0, 240.0, 18.0), Font::Caption, t.soft, Align::Center);
    }

    fn paint_hungry(&mut self, g: &mut Gfx, r: Rect) -> f32 {
        let t = self.ui.t;
        let (hungry, memory) = self.state.as_ref().map_or((Vec::new(), Default::default()), |s| (s.hungry.clone(), s.memory));
        let r = Rect { h: 64.0 + 38.0 * 6.0 + 12.0, ..r };
        self.card(g, r);
        let x = r.x + 20.0;
        let w = r.w - 40.0;
        g.text("Ce qui prend ta mémoire", Rect::new(x, r.y + 16.0, w, 22.0), Font::Title, t.text, Align::Left);
        if memory.total > 0 {
            g.text(&format!("{} pris sur {}", size(memory.used), size(memory.total)), Rect::new(x, r.y + 38.0, w, 18.0), Font::Caption, t.soft, Align::Left);
        }
        let most = hungry.first().map_or(1, |h| h.memory).max(1);
        let mut y = r.y + 64.0;
        for h in &hungry {
            let line = Rect::new(x, y, w, 38.0);
            self.file_icon(g, x, line.cy(), 24.0, Some(&h.path), '\u{ECAA}');
            g.text(&h.name, Rect::new(x + 36.0, y + 3.0, w - 110.0, 20.0), Font::Small, t.text, Align::Left);
            g.text(&size(h.memory), Rect::new(x + w - 80.0, y + 3.0, 80.0, 20.0), Font::SmallStrong, t.soft, Align::Right);
            let bar = Rect::new(x + 36.0, y + 27.0, w - 36.0, 4.0);
            let v = self.ui.ease(("mémoire", &h.path), 0.0, h.memory as f32 / most as f32, 8.0, bar);
            self.ui.meter(g, bar, v, t.accent.alpha(0.55), t.accent.alpha(0.9));
            y += 38.0;
        }
        r.bottom()
    }

    fn paint_tips(&mut self, g: &mut Gfx, r: Rect, least: f32) -> f32 {
        let t = self.ui.t;
        let tips = self.state.as_ref().map(|s| s.tips.clone());
        let x = r.x + 20.0;
        let w = r.w - 40.0;
        // La hauteur dépend des textes : la mesurer avant de dessiner la carte.
        let known = self.tips_height;
        let r = Rect { h: known.max(least), ..r };
        self.card(g, r);
        g.text("À régler sur ce PC", Rect::new(x, r.y + 16.0, w, 22.0), Font::Title, t.text, Align::Left);
        let mut y = r.y + 56.0;
        match tips.as_deref() {
            None => {}
            Some([]) => {
                let y = r.y + r.h / 2.0 - 30.0;
                g.circle(r.cx(), y, 26.0, t.good.alpha(0.15));
                g.icon('\u{E73E}', r.cx(), y, Font::IconBig, t.good);
                g.text("Rien à signaler", Rect::new(x, y + 38.0, w, 22.0), Font::Strong, t.text, Align::Center);
                g.text("Disque, écran, énergie, mémoire et protections vont bien.", Rect::new(x, y + 60.0, w, 18.0), Font::Caption, t.soft, Align::Center);
            }
            Some(tips) => {
                for (i, tip) in tips.iter().enumerate() {
                    if i > 0 {
                        g.hline(x, y, w, t.line);
                        y += 12.0;
                    }
                    g.icon(tip.glyph, x + 10.0, y + 11.0, Font::Icon, if tip.bad { t.warn } else { t.soft });
                    let mut text = Rect::new(x + 34.0, y, w - 34.0, 200.0);
                    let button = (tip.fix != Fix::None).then(|| {
                        let bw = self.ui.button_width(g, None, tip.label).max(78.0);
                        text.w -= bw + 14.0;
                        Rect::new(x + w - bw, y + 2.0, bw, 32.0)
                    });
                    let h = g.paragraph(&utf16(&tip.title), text, Font::Strong, t.text, Align::Left);
                    let d = g.paragraph(&utf16(&tip.detail), Rect { y: y + h + 2.0, ..text }, Font::Caption, t.soft, Align::Left);
                    if let Some(b) = button {
                        self.ui.button(g, b, None, tip.label, Act::Tip(i), Tone::Plain);
                    }
                    y += h + d + 16.0;
                }
            }
        }
        let need = y - r.y + 8.0;
        if (need - self.tips_height).abs() > 0.5 {
            self.tips_height = need;
            self.ui.touch(self.panel());
        }
        r.bottom()
    }

    // ------------------------------------------------ nettoyage

    fn paint_clean(&mut self, g: &mut Gfx, r: Rect) -> f32 {
        let t = self.ui.t;
        let mut y = r.y;
        if self.done.is_some() && self.cleaning.is_none() {
            y = self.paint_done(g, Rect { y, ..r }) + 20.0;
        }
        let mut any = false;
        for (safe, title) in [(true, "Conseillé"), (false, "À toi de voir")] {
            let shown: Vec<usize> = (0..KINDS.len()).filter(|&i| KINDS[i].safe == safe && self.found[i].is_some_and(|f| f.bytes > 0 || f.hidden)).collect();
            if shown.is_empty() {
                continue;
            }
            any = true;
            let sum: u64 = shown.iter().filter_map(|&i| self.found[i]).map(|f| f.bytes).sum();
            g.text(title, Rect::new(r.x, y, r.w, 26.0), Font::Title, t.text, Align::Left);
            g.text(&size(sum), Rect::new(r.x, y, r.w - 20.0, 26.0), Font::Strong, t.soft, Align::Right);
            y += 34.0;
            let card = Rect::new(r.x, y, r.w, 60.0 * shown.len() as f32);
            self.card(g, card);
            for (n, i) in shown.into_iter().enumerate() {
                self.paint_kind(g, Rect::new(r.x, y, r.w, 60.0), i, n == 0);
                y += 60.0;
            }
            y += 24.0;
        }
        if self.scanning && !any {
            return self.waiting(g, r, "Analyse en cours", "Rien n'est effacé pendant l'analyse.", None);
        }
        if self.scanning {
            g.spinner(r.x + 12.0, y + 12.0, 8.0, self.ui.now, t.accent);
            g.text("Analyse en cours…", Rect::new(r.x + 32.0, y, r.w, 24.0), Font::Small, t.soft, Align::Left);
            if !self.ui.still {
                self.ui.touch(Rect::new(r.x, y, 30.0, 24.0));
            }
            y += 30.0;
        } else if !any && self.done.is_none() {
            return self.empty(g, r, '\u{E73E}', t.good, "Rien à nettoyer", "Aucun cache ni fichier temporaire ne traîne sur ce PC.", None);
        }
        y
    }

    fn paint_kind(&mut self, g: &mut Gfx, r: Rect, i: usize, first: bool) {
        if !self.ui.shows(r) {
            return;
        }
        let t = self.ui.t;
        let (kind, found) = (&KINDS[i], self.found[i].unwrap_or_default());
        let busy = self.is_open(i);
        let live = !busy && self.cleaning.is_none();
        let act = Act::Row(i);
        self.row_back(g, r, act, first, live);
        if busy {
            g.outline(Rect::new(r.x + 19.0, r.cy() - 9.0, 18.0, 18.0), 5.0, 1.4, t.faint.alpha(0.35));
        } else {
            self.ui.check(g, r.x + 28.0, r.cy(), act, self.picked[i]);
        }
        self.tile(g, r.x + 52.0, r.cy(), kind.glyph, kind.color);
        let text = Rect::new(r.x + 98.0, r.y, r.w - 98.0 - 130.0, r.h);
        if busy {
            self.two_lines(g, text, kind.title, &format!("Ferme {} pour pouvoir nettoyer.", program_of(kind.title)), t.warn);
        } else {
            self.two_lines(g, text, kind.title, kind.detail, t.soft);
        }
        let (label, color) = if found.hidden && found.bytes == 0 { ("Taille à découvrir".into(), t.faint) } else { (size(found.bytes), if busy { t.faint } else { t.text }) };
        let mut right = Rect::new(r.right() - 150.0, r.y, 130.0, r.h);
        if kind.admin {
            // Bouclier de Windows : il demandera l'accord.
            let w = g.width(&label, Font::Strong);
            g.icon('\u{EA18}', right.right() - w - 16.0, r.cy(), Font::IconSmall, t.soft);
        }
        right.x -= 20.0;
        right.w += 20.0;
        g.text(&label, right, if found.hidden && found.bytes == 0 { Font::Caption } else { Font::Strong }, color, Align::Right);
    }

    /// Bilan du dernier nettoyage.
    fn paint_done(&mut self, g: &mut Gfx, r: Rect) -> f32 {
        let t = self.ui.t;
        let Some(d) = &self.done else { return r.y };
        let mut notes = Vec::new();
        if d.freed.kept > 0 {
            notes.push(format!("{} encore en service : laissé{} en place.", plural(d.freed.kept as usize, "fichier", "fichiers"), if d.freed.kept > 1 { "s" } else { "" }));
        }
        if d.skipped > 0 {
            notes.push(format!("{} entre-temps : cache laissé en place.", plural(d.skipped, "programme s'est rouvert", "programmes se sont rouverts")));
        }
        if d.refused {
            notes.push("Sans ton accord, les fichiers de Windows sont restés.".into());
        }
        if let Some(e) = &d.error {
            notes.push(format!("Fichiers de Windows : {e}"));
        }
        let title = if d.freed.bytes > 0 { format!("{} libérés", size(d.freed.bytes)) } else { "Rien n'a été effacé".into() };
        let detail = format!("{} en {}", plural(d.freed.files as usize, "fichier effacé", "fichiers effacés"), if d.seconds < 1.0 { "moins d'une seconde".into() } else { plural(d.seconds.round() as usize, "seconde", "secondes") });
        let good = if d.freed.bytes > 0 { t.good } else { t.warn };
        let card = Rect { h: 88.0 + 20.0 * notes.len() as f32, ..r };
        if self.ui.shows(card) {
            g.round(card, 12.0, good.alpha(0.10));
            g.outline(card, 12.0, 1.0, good.alpha(0.35));
            g.circle(card.x + 44.0, card.y + 44.0, 23.0, good.alpha(0.20));
            g.icon(if d.freed.bytes > 0 { '\u{E73E}' } else { '\u{E783}' }, card.x + 44.0, card.y + 44.0, Font::IconBig, good);
            let x = card.x + 86.0;
            let w = card.w - 106.0;
            g.text(&title, Rect::new(x, card.y + 16.0, w, 34.0), Font::Big, t.text, Align::Left);
            g.text(&detail, Rect::new(x, card.y + 50.0, w, 20.0), Font::Small, t.soft, Align::Left);
            for (i, n) in notes.iter().enumerate() {
                g.text(n, Rect::new(x, card.y + 72.0 + 20.0 * i as f32, w, 20.0), Font::Caption, t.soft, Align::Left);
            }
        }
        card.bottom()
    }

    // ------------------------------------------------ démarrage

    fn paint_startup(&mut self, g: &mut Gfx, r: Rect) -> f32 {
        let t = self.ui.t;
        let Some(all) = self.startup.take() else {
            return self.waiting(g, r, "Lecture du démarrage", "Un instant.", None);
        };
        if all.is_empty() {
            self.startup = Some(all);
            return self.empty(g, r, '\u{E73E}', t.good, "Rien au démarrage", "Aucun programme ne se lance tout seul avec Windows.", None);
        }
        let mut y = r.y + 32.0;
        if self.shop {
            let label = "Régler dans Windows";
            let w = self.ui.button_width(g, None, label);
            self.ui.button(g, Rect::new(r.right() - w, r.y, w, 34.0), None, label, Act::Button(WINDOWS), Tone::Accent);
            g.text("Voici ce qui s'ouvre tout seul. Pour en couper un, passe par Windows.", Rect::new(r.x, r.y, r.w - w - 20.0, 34.0), Font::Small, t.faint, Align::Left);
            y += 14.0;
        } else {
            g.text("Éteindre un programme ici ne l'enlève pas : il s'ouvre toujours quand tu le lances.", Rect::new(r.x, r.y, r.w, 20.0), Font::Small, t.faint, Align::Left);
        }
        self.card(g, Rect::new(r.x, y, r.w, 58.0 * all.len() as f32));
        for (i, e) in all.iter().enumerate() {
            let line = Rect::new(r.x, y, r.w, 58.0);
            y += 58.0;
            if !self.ui.shows(line) {
                continue;
            }
            let wait = self.switching.contains(&e.id);
            self.row_back(g, line, Act::Row(i), i == 0, !e.keep && !wait && !self.shop);
            self.file_icon(g, line.x + 20.0, line.cy(), 28.0, e.exe.as_deref(), '\u{ECAA}');
            let detail = match (e.maker.as_str(), e.memory) {
                ("", 0) => String::new(),
                ("", m) => format!("{} de mémoire", size(m)),
                (maker, 0) => maker.into(),
                (maker, m) => format!("{maker}, {} de mémoire", size(m)),
            };
            self.two_lines(g, Rect::new(line.x + 64.0, line.y, line.w - 230.0, line.h), &e.title, &detail, t.soft);
            let right = Rect::new(line.right() - 62.0, line.cy() - 11.0, 42.0, 22.0);
            if e.keep {
                g.text("Protège ton PC, à garder", Rect::new(line.right() - 220.0, line.y, 200.0, line.h), Font::Caption, t.faint, Align::Right);
            } else if self.shop {
                g.text(if e.on { "Allumé" } else { "Coupé" }, Rect::new(line.right() - 120.0, line.y, 100.0, line.h), Font::Small, if e.on { t.text } else { t.faint }, Align::Right);
            } else {
                self.ui.switch(g, right, Act::Row(i), e.on);
                if e.source.admin() {
                    g.icon('\u{EA18}', right.x - 18.0, line.cy(), Font::IconSmall, t.faint);
                }
            }
        }
        self.startup = Some(all);
        y
    }

    // ------------------------------------------------ gros fichiers et doublons

    /// Nom, dossier et taille d'un fichier.
    fn paint_file(&mut self, g: &mut Gfx, line: Rect, item: &Item, act: Act, on: bool, note: &str) {
        let t = self.ui.t;
        self.ui.check(g, line.x + 28.0, line.cy(), act, on);
        let glyph = match item.family {
            Family::Video => '\u{E714}',
            Family::Archive => '\u{E7B8}',
            Family::Other => '\u{E8A5}',
        };
        self.file_icon(g, line.x + 52.0, line.cy(), 28.0, Some(&item.path), glyph);
        let text = Rect::new(line.x + 92.0, line.y, line.w - 92.0 - 190.0, line.h);
        self.two_lines(g, text, &name(&item.path), &folder(&item.path), t.faint);
        g.text(note, Rect::new(line.right() - 250.0, line.y, 110.0, line.h), Font::Caption, t.faint, Align::Right);
    }

    /// Dossiers, avec ce que chacun a pris ou rendu.
    fn paint_grown(&mut self, g: &mut Gfx, r: Rect, all: &[Grown], up: bool) -> f32 {
        let t = self.ui.t;
        let most = all.iter().map(|g| g.bytes).max().unwrap_or(1) as f32;
        let mut y = r.y;
        self.card(g, Rect::new(r.x, y, r.w, 56.0 * all.len() as f32));
        for (i, item) in all.iter().enumerate() {
            let line = Rect::new(r.x, y, r.w, 56.0);
            y += 56.0;
            if !self.ui.shows(line) {
                continue;
            }
            if i > 0 {
                g.hline(line.x + 16.0, line.y, line.w - 32.0, t.line);
            }
            let (glyph, color) = match item.kind {
                Kind::Game => ('\u{E7FC}', 0xBD93FF),
                Kind::Program => ('\u{ECAA}', 0x45B8FF),
                Kind::Data => ('\u{E74C}', 0x5FC9D8),
                Kind::Windows => ('\u{E770}', 0x8B9BFF),
                Kind::Temp => ('\u{EA99}', 0x3DD6A3),
                Kind::Trash => ('\u{E74D}', 0x3DD6A3),
                Kind::Folder => ('\u{E8B7}', 0xFFB84D),
            };
            self.tile(g, line.x + 16.0, line.cy(), glyph, color);
            let c = if up { t.accent } else { t.good };
            let bar = Rect::new(line.right() - 250.0, line.cy() - 3.0, 100.0, 6.0);
            self.ui.meter(g, bar, (item.bytes as f32 / most).max(0.02), c.alpha(0.75), c);
            let amount = format!("{} {}", if up { '+' } else { '−' }, size(item.bytes));
            g.text(&amount, Rect::new(line.right() - 144.0, line.y, 88.0, line.h), Font::Strong, if up { t.text } else { t.good }, Align::Right);
            self.two_lines(g, Rect::new(line.x + 64.0, line.y, line.w - 64.0 - 264.0, line.h), &item.title, &item.detail, t.soft);
            if up {
                let glyph = if matches!(item.kind, Kind::Temp | Kind::Trash) { '\u{EA99}' } else { '\u{E838}' };
                self.ui.icon_button(g, Rect::new(line.right() - 44.0, line.cy() - 15.0, 30.0, 30.0), glyph, Act::Side(i), true, false);
            }
        }
        y
    }

    fn paint_growth(&mut self, g: &mut Gfx, r: Rect) -> f32 {
        let t = self.ui.t;
        if let Some(h) = &self.growth_hunt {
            let seen = h.reading.seen.load(Relaxed);
            let y = self.waiting(g, r, "Pesée de tous les dossiers", &format!("{} regardés. Ça peut prendre quelques minutes, fais autre chose en attendant.", plural(seen as usize, "fichier", "fichiers")), None);
            let w = self.ui.button_width(g, None, "Arrêter").max(120.0);
            self.ui.button(g, Rect::new(r.cx() - w / 2.0, y, w, 36.0), None, "Arrêter", Act::Button(STOP), Tone::Plain);
            return y + 56.0;
        }
        let Some(all) = self.growth.take() else {
            let text = "Un disque qui se remplit tout seul ? Je pèse chaque dossier et je te dis lesquels ont pris de la place. Rien n'est effacé.";
            return self.empty(g, r, '\u{E9D2}', t.accent, "Qu'est-ce qui a grossi ?", text, Some(("Peser les dossiers", AGAIN, Tone::Accent)));
        };
        let end = match all.get(self.view) {
            Some(v) if !v.grown.is_empty() || !v.lost.is_empty() => {
                let mut y = r.y;
                if !v.grown.is_empty() {
                    y = self.paint_grown(g, Rect { y, ..r }, &v.grown, true) + 16.0;
                }
                if !v.lost.is_empty() {
                    g.text("Ce qui a fondu", Rect::new(r.x + 4.0, y, r.w, 28.0), Font::Strong, t.text, Align::Left);
                    y = self.paint_grown(g, Rect { y: y + 34.0, ..r }, &v.lost, false) + 16.0;
                }
                let note = if v.exact { "Différence entre deux pesées. Les changements de moins de 50 Mo ne sont pas montrés." } else { "Fichiers arrivés, même s'ils en remplacent d'autres. À ta prochaine visite, tu verras aussi la vraie différence avec aujourd'hui." };
                y + g.paragraph(&utf16(note), Rect::new(r.x + 4.0, y, r.w - 8.0, 60.0), Font::Small, t.faint, Align::Left)
            }
            _ => self.empty(g, r, '\u{E73E}', t.good, "Rien n'a vraiment grossi", "Aucun dossier n'a pris plus de 50 Mo.", None),
        };
        self.growth = Some(all);
        end
    }

    fn paint_big(&mut self, g: &mut Gfx, r: Rect) -> f32 {
        let t = self.ui.t;
        if let Some(h) = &self.big_hunt {
            let seen = h.reading.seen.load(Relaxed);
            return self.waiting(g, r, "Recherche des gros fichiers", &format!("{} regardés", plural(seen as usize, "fichier", "fichiers")), None);
        }
        let Some(all) = self.big.take() else { return r.y };
        let shown: Vec<usize> = (0..all.len()).filter(|&i| self.filter.is_none_or(|f| all[i].family == f)).collect();
        let end = if shown.is_empty() {
            self.empty(g, r, '\u{E73E}', t.good, "Rien de très gros ici", "Aucun de tes fichiers ne dépasse 100 Mo dans cette catégorie.", None)
        } else {
            let mut y = r.y;
            let now = format::now();
            self.card(g, Rect::new(r.x, y, r.w, 56.0 * shown.len() as f32));
            for (n, i) in shown.into_iter().enumerate() {
                let line = Rect::new(r.x, y, r.w, 56.0);
                y += 56.0;
                if !self.ui.shows(line) {
                    continue;
                }
                let item = &all[i];
                self.row_back(g, line, Act::Row(i), n == 0, self.leaving.is_empty());
                let on = self.big_on.contains(&item.path);
                self.paint_file(g, line, item, Act::Row(i), on, &format::ago(item.modified, now));
                g.text(&size(item.size), Rect::new(line.right() - 134.0, line.y, 80.0, line.h), Font::Strong, t.text, Align::Right);
                self.ui.icon_button(g, Rect::new(line.right() - 44.0, line.cy() - 15.0, 30.0, 30.0), '\u{E838}', Act::Side(i), true, false);
            }
            y
        };
        self.big = Some(all);
        end
    }

    fn paint_twins(&mut self, g: &mut Gfx, r: Rect) -> f32 {
        let t = self.ui.t;
        if let Some(h) = &self.twin_hunt {
            let (seen, read, total) = (h.reading.seen.load(Relaxed), h.reading.read.load(Relaxed), h.reading.total.load(Relaxed));
            let (detail, ratio) = if total == 0 {
                (format!("{} regardés", plural(seen as usize, "fichier", "fichiers")), None)
            } else {
                (format!("{} comparés sur {}", size(read), size(total)), Some(read as f32 / total as f32))
            };
            let y = self.waiting(g, r, "Comparaison des fichiers", &detail, ratio);
            let w = self.ui.button_width(g, None, "Arrêter").max(120.0);
            self.ui.button(g, Rect::new(r.cx() - w / 2.0, y, w, 36.0), None, "Arrêter", Act::Button(STOP), Tone::Plain);
            return y + 56.0;
        }
        let Some(all) = self.twins.take() else {
            return self.empty(
                g,
                r,
                '\u{E8C8}',
                t.accent,
                "Trouver les fichiers en double",
                "Photos copiées deux fois, téléchargements répétés… La recherche lit tes fichiers et prend quelques minutes sur un gros disque. Rien n'est effacé sans ton accord.",
                Some(("Lancer la recherche", AGAIN, Tone::Accent)),
            );
        };
        if all.is_empty() {
            self.twins = Some(all);
            return self.empty(g, r, '\u{E73E}', t.good, "Aucun doublon", "Tous tes fichiers sont uniques.", None);
        }
        let mut y = r.y;
        let waste: u64 = all.iter().map(|t| t.waste()).sum();
        g.text(&format!("{} de copies en trop, dans {}", size(waste), plural(all.len(), "groupe", "groupes")), Rect::new(r.x, y, r.w - 260.0, 32.0), Font::Title, t.text, Align::Left);
        let label = if self.twin_on.is_empty() { "Cocher les copies en trop" } else { "Changer la sélection" };
        let w = self.ui.button_width(g, None, label);
        self.ui.button(g, Rect::new(r.right() - w, y, w, 32.0), None, label, Act::Button(SPARE), Tone::Plain);
        y += 46.0;
        for (n, group) in all.iter().enumerate() {
            let card = Rect::new(r.x, y, r.w, 38.0 + 52.0 * group.items.len() as f32);
            if self.ui.shows(card) {
                self.card(g, card);
                g.text(&format!("{} exemplaires de {}", count(group.items.len() as u64), size(group.size())), Rect::new(r.x + 20.0, y, r.w - 40.0, 38.0), Font::SmallStrong, t.soft, Align::Left);
                for (i, item) in group.items.iter().enumerate() {
                    let line = Rect::new(r.x, y + 38.0 + 52.0 * i as f32, r.w, 52.0);
                    if self.ui.shows(line) {
                        let (act, on) = (Act::Copy(n, i), self.twin_on.contains(&item.path));
                        self.row_back(g, line, act, false, self.leaving.is_empty());
                        self.paint_file(g, line, item, act, on, "");
                        let (word, c) = if on { ("à jeter", t.danger) } else { ("gardé", t.good) };
                        g.text(word, Rect::new(line.right() - 120.0, line.y, 100.0, line.h), Font::Small, c, Align::Right);
                    }
                }
            }
            y = card.bottom() + 14.0;
        }
        self.twins = Some(all);
        y
    }

    // ------------------------------------------------ applications

    fn paint_programs(&mut self, g: &mut Gfx, r: Rect) -> f32 {
        let t = self.ui.t;
        let Some(all) = self.programs.take() else {
            return self.waiting(g, r, "Lecture des applications", "Un instant.", None);
        };
        let mut y = r.y;
        self.card(g, Rect::new(r.x, y, r.w, 58.0 * all.len() as f32));
        for (i, p) in all.iter().enumerate() {
            let line = Rect::new(r.x, y, r.w, 58.0);
            y += 58.0;
            if !self.ui.shows(line) {
                continue;
            }
            self.row_back(g, line, Act::Wall, i == 0, false);
            self.file_icon(g, line.x + 20.0, line.cy(), 28.0, p.icon.as_deref(), '\u{ECAA}');
            let day = (p.date > 0).then(|| format!("installée le {:02}/{:02}/{}", p.date % 100, p.date / 100 % 100, p.date / 10000));
            let detail = [Some(p.maker.clone()).filter(|m| !m.is_empty()), day].into_iter().flatten().collect::<Vec<_>>().join(", ");
            self.two_lines(g, Rect::new(line.x + 64.0, line.y, line.w - 64.0 - 250.0, line.h), &p.name, &detail, t.soft);
            if p.bytes > 0 {
                g.text(&size(p.bytes), Rect::new(line.right() - 230.0, line.y, 90.0, line.h), Font::Strong, t.text, Align::Right);
            }
            let w = self.ui.button_width(g, None, "Désinstaller");
            self.ui.button(g, Rect::new(line.right() - 14.0 - w, line.cy() - 15.0, w, 30.0), None, "Désinstaller", Act::Side(i), Tone::Plain);
        }
        self.programs = Some(all);
        y
    }

    // ------------------------------------------------ réglages

    fn paint_settings(&mut self, g: &mut Gfx, r: Rect) -> f32 {
        let t = self.ui.t;
        let card = Rect { h: 116.0, ..r };
        self.card(g, card);
        let line = Rect::new(r.x + 20.0, r.y, r.w - 40.0, 58.0);
        g.text("Thème", line, Font::Strong, t.text, Align::Left);
        let mut x = line.right();
        for (i, label, mode) in [(2u8, "Sombre", Mode::Dark), (1, "Clair", Mode::Light), (0, "Comme Windows", Mode::Auto)] {
            x -= crate::ui::Ui::chip_width(g, label, false);
            self.ui.chip(g, x, line.cy() - 13.0, label, None, Act::Chip(i), self.s.mode == mode);
            x -= 8.0;
        }
        g.hline(line.x, line.bottom(), line.w, t.line);
        let line = line.shift(0.0, 58.0);
        g.text("Couleur", line, Font::Strong, t.text, Align::Left);
        g.text(ACCENTS[self.s.accent].0, Rect::new(line.x + 80.0, line.y, 120.0, line.h), Font::Small, t.faint, Align::Left);
        for (i, (_, hex)) in ACCENTS.iter().enumerate() {
            let (x, y) = (line.right() - 12.0 - (ACCENTS.len() - 1 - i) as f32 * 32.0, line.cy());
            let act = Act::Chip(10 + i as u8);
            let z = Rect::new(x - 15.0, y - 15.0, 30.0, 30.0);
            self.ui.zone(z, act);
            let glow = self.ui.glow(&act, z);
            g.circle(x, y, 9.5 + glow, rgb(if *hex == 0 { system_accent() } else { *hex }));
            if self.s.accent == i {
                g.ring(x, y, 13.5, 2.0, t.text);
            }
            if *hex == 0 {
                g.icon('\u{E770}', x, y, Font::IconTiny, rgb(0xffffff));
            }
        }

        let mut y = card.bottom() + 28.0;
        g.text("Ce que ce programme ne fait pas", Rect::new(r.x, y, r.w, 26.0), Font::Title, t.text, Align::Left);
        y += 36.0;
        const NEVER: [(&str, &str); 5] = [
            ("Vider la mémoire", "Windows s'en sert pour aller plus vite. La vider de force ralentit le PC."),
            ("Nettoyer le registre", "Le gain ne se mesure pas, et une erreur peut empêcher Windows de démarrer."),
            ("Se connecter à internet", "Aucun compte, aucune publicité, aucune statistique envoyée. Tes fichiers ne quittent pas ton PC."),
            ("Remplacer ton antivirus", "L'analyse de sécurité s'ajoute à lui. Lui surveille en continu : garde-le allumé."),
            ("Effacer sans te demander", "Rien ne part sans ton clic. Corbeille ou quarantaine : tout se récupère."),
        ];
        self.card(g, Rect::new(r.x, y, r.w, 58.0 * NEVER.len() as f32));
        for (i, (title, detail)) in NEVER.into_iter().enumerate() {
            let line = Rect::new(r.x, y, r.w, 58.0);
            self.row_back(g, line, Act::Wall, i == 0, false);
            g.icon('\u{E711}', line.x + 28.0, line.cy(), Font::IconSmall, t.danger);
            self.two_lines(g, Rect::new(line.x + 54.0, line.y, line.w - 74.0, line.h), title, detail, t.soft);
            y += 58.0;
        }
        y += 24.0;
        g.text(&format!("Optimiseur {}, logiciel libre et gratuit", env!("CARGO_PKG_VERSION")), Rect::new(r.x, y, r.w - 200.0, 34.0), Font::Small, t.faint, Align::Left);
        let w = self.ui.button_width(g, None, "Ouvrir le site");
        self.ui.button(g, Rect::new(r.right() - w, y, w, 34.0), None, "Ouvrir le site", Act::Button(SITE), Tone::Plain);
        y + 34.0
    }

    // ------------------------------------------------ barre du bas et messages

    /// Fichiers cochés dans la page : nombre et taille.
    fn ticked(&self) -> (usize, u64) {
        match self.tab {
            Tab::Big => self.big.iter().flatten().filter(|i| self.big_on.contains(&i.path)).fold((0, 0), |(n, b), i| (n + 1, b + i.size)),
            Tab::Twins => self.twins.iter().flatten().flat_map(|t| &t.items).filter(|i| self.twin_on.contains(&i.path)).fold((0, 0), |(n, b), i| (n + 1, b + i.size)),
            _ => (0, 0),
        }
    }

    fn has_bar(&self) -> bool {
        match self.tab {
            Tab::Clean => self.cleaning.is_some() || (!self.scanning && !self.chosen().is_empty()),
            Tab::Big | Tab::Twins => self.ticked().0 > 0 || !self.leaving.is_empty(),
            _ => false,
        }
    }

    fn paint_float(&mut self, g: &mut Gfx) {
        let panel = self.panel();
        let area = Rect::new(panel.x, panel.bottom() - BAR - 70.0, panel.w, BAR + 70.0);
        if !self.ui.enter(Area::Float, area) {
            return;
        }
        let t = self.ui.t;
        let mut floor = panel.bottom();
        if self.has_bar() {
            let bar = Rect::new(panel.x + 1.0, panel.bottom() - BAR - 1.0, panel.w - 2.0, BAR);
            floor = bar.y;
            self.ui.zone(bar, Act::Wall);
            // Le bas suit l'arrondi du panneau.
            g.push_clip(bar);
            g.round(Rect { y: bar.y - 14.0, h: BAR + 14.0, ..bar }, 11.0, t.raised);
            g.pop_clip();
            g.hline(bar.x, bar.y, bar.w, t.line);
            let w = (bar.w - 2.0 * PAD).min(WIDEST);
            self.paint_bar(g, Rect::new(bar.x + (bar.w - w) / 2.0, bar.y, w, BAR));
        }
        if let Some(toast) = &self.toast {
            let w = (g.width(&toast.text, Font::Small) + 62.0).min(panel.w - 40.0);
            let r = Rect::new(panel.cx() - w / 2.0, floor - 58.0, w, 42.0);
            g.shadow(r, 10.0, 16.0, 0.30 * t.shade);
            g.round(r, 10.0, t.raised);
            g.outline(r, 10.0, 1.0, if toast.bad { t.warn.alpha(0.5) } else { t.line });
            let (glyph, c) = if toast.bad { ('\u{E783}', t.warn) } else { ('\u{E73E}', t.good) };
            g.icon(glyph, r.x + 22.0, r.cy(), Font::Icon, c);
            g.text(&toast.text, Rect::new(r.x + 42.0, r.y, r.w - 52.0, r.h), Font::Small, t.text, Align::Left);
            self.ui.zone(r, Act::Toast);
        }
    }

    fn paint_bar(&mut self, g: &mut Gfx, mut r: Rect) {
        let t = self.ui.t;
        let button = |app: &mut App, g: &mut Gfx, r: &mut Rect, label: &str, id: u8, tone: Tone| {
            let w = app.ui.button_width(g, None, label).max(130.0);
            let b = r.take_right(w);
            app.ui.button(g, Rect { y: b.cy() - 19.0, h: 38.0, ..b }, None, label, Act::Button(id), tone);
            r.take_right(24.0);
        };
        if let Some(c) = &self.cleaning {
            let (freed, goal) = (c.freed.load(Relaxed), c.goal.max(1));
            let (asking, stopping) = (c.asking.load(Relaxed), c.stop.load(Relaxed));
            if !asking && !stopping {
                button(self, g, &mut r, "Arrêter", STOP, Tone::Plain);
            }
            let text = if asking { "Windows demande ton accord…".into() } else if stopping { "Arrêt…".into() } else { format!("{} libérés sur {}", size(freed), size(goal)) };
            g.text(&text, Rect { y: r.y + 14.0, h: 20.0, ..r }, Font::Strong, t.text, Align::Left);
            let bar = Rect::new(r.x, r.y + 43.0, r.w, 7.0);
            let v = self.ui.ease("nettoyage", 0.0, (freed as f32 / goal as f32).min(1.0), 8.0, bar);
            self.ui.meter(g, bar, v, t.accent.alpha(0.8), t.accent);
            return;
        }
        if self.tab == Tab::Clean {
            let chosen = self.chosen();
            let found = chosen.iter().filter_map(|&i| self.found[i]);
            let (bytes, unknown) = found.fold((0, false), |(b, h), f| (b + f.bytes, h || (f.hidden && f.bytes == 0)));
            let shield = chosen.iter().any(|&i| KINDS[i].admin);
            button(self, g, &mut r, "Nettoyer", MAIN, Tone::Accent);
            let detail = if shield { "Windows demandera ton accord pour ses propres fichiers.".to_owned() } else { plural(chosen.len(), "catégorie cochée", "catégories cochées") };
            let title = if bytes == 0 { "Taille à découvrir".into() } else { format!("{}{} à libérer", size(bytes), if unknown { " ou plus" } else { "" }) };
            return self.two_lines(g, r, &title, &detail, t.soft);
        }
        if !self.leaving.is_empty() {
            return g.text("En route vers la corbeille…", r, Font::Strong, t.text, Align::Left);
        }
        let (n, bytes) = self.ticked();
        button(self, g, &mut r, "Mettre à la corbeille", MAIN, Tone::Accent);
        self.two_lines(g, r, &format!("{}, {}", plural(n, "fichier coché", "fichiers cochés"), size(bytes)), "Tu pourras encore les récupérer dans la corbeille.", t.soft);
    }
}

/// Le logo, dessiné : un cadran dont l'aiguille est dans le vert.
pub fn mark(g: &mut Gfx, r: Rect) {
    let white = rgb(0xffffff);
    let u = r.w / 22.0;
    g.gradient(r, 6.5 * u, rgb(0x12B886), rgb(0x0E6FC4), true);
    let (x, y) = (r.cx(), r.cy() + 1.6 * u);
    g.arc(x, y, 6.4 * u, 0.69, 1.31, 2.1 * u, white.alpha(0.45));
    g.arc(x, y, 6.4 * u, 1.10, 1.31, 2.1 * u, white);
    g.line((x, y), (x + 3.2 * u, y - 3.5 * u), 2.0 * u, white);
    g.circle(x, y, 1.7 * u, white);
}
