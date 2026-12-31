//! La vraie fenêtre : messages de Windows, bord sans barre de titre, instance unique.
//! Elle porte n'importe quel `Screen` : l'application, ou la page d'installation.

use crate::gfx::{Gfx, Rect};
use crate::integration::Spot;
use crate::ui::{Act, Cursor, Ui, union};
use crate::wake::{WM_WAKE, Waker};
use std::cell::{Cell, RefCell};
use std::path::Path;
use std::time::{Duration, Instant};
use windows::Win32::Foundation::*;
use windows::Win32::Graphics::Dwm::*;
use windows::Win32::Graphics::Gdi::*;
use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Threading::*;
use windows::Win32::UI::Controls::{MARGINS, WM_MOUSELEAVE};
use windows::Win32::UI::HiDpi::*;
use windows::Win32::UI::Input::KeyboardAndMouse::*;
use windows::Win32::UI::Shell::*;
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::{BOOL, PCWSTR, Result, w};

/// Ce qu'une page demande à sa fenêtre.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Ask {
    Close,
    Minimize,
    Maximize,
    /// Le thème a changé.
    Theme,
    /// Ouvrir le programme installé, puis fermer.
    Launch,
    /// Ouvrir ce fichier-ci sans l'installer, puis fermer.
    Try,
}

/// Contenu d'une fenêtre. Tout est en unités logiques.
pub trait Screen {
    fn ui(&self) -> &Ui;
    fn redraw(&mut self);
    fn restyle(&mut self);
    fn paint(&mut self, g: &mut Gfx, clip: Rect) -> bool;
    fn is_caption(&self, x: f32, y: f32) -> bool;
    fn take_asks(&mut self) -> Vec<Ask>;
    fn woken(&mut self);
    fn mouse_move(&mut self, x: f32, y: f32);
    fn mouse_down(&mut self, x: f32, y: f32);
    fn mouse_up(&mut self, x: f32, y: f32);
    /// Le bouton a été relâché ailleurs.
    fn let_go(&mut self);
    /// `true` si la touche a servi.
    fn key(&mut self, vk: u16, ctrl: bool, shift: bool) -> bool;

    /// La fenêtre est à l'écran.
    fn shown(&mut self, _window: HWND) {}
    fn resize(&mut self, _size: (f32, f32), _maximized: bool) {}
    fn lost_graphics(&mut self) {}
    fn wheel(&mut self, _notches: f32) {}
    fn activated(&mut self, _on: bool) {}
    /// Secondes avant le prochain passage de `tick`.
    fn next_tick(&self) -> Option<f64> {
        None
    }
    fn tick(&mut self) {}
    /// La fenêtre se ferme : arrêter ce qui peut l'être, enregistrer.
    fn wind_down(&mut self, _place: Option<([i32; 4], bool)>) {}
    /// Un travail doit finir avant de quitter.
    fn is_busy(&self) -> bool {
        false
    }
    /// Avancement montré dans la barre des tâches.
    fn progress(&self) -> Option<f32> {
        None
    }
}

/// Forme de la fenêtre.
pub struct Look {
    pub class: PCWSTR,
    pub title: PCWSTR,
    pub size: (f32, f32),
    /// Taille minimale ; `None` : taille fixe.
    pub least: Option<(f32, f32)>,
    pub place: Option<[i32; 4]>,
    pub maximized: bool,
}

/// Essais : hors de l'écran, sans bouton dans la barre des tâches ni prise du clavier, et
/// sans jamais parler à la fenêtre ouverte par l'utilisateur.
pub fn quiet() -> bool {
    cfg!(debug_assertions) && (std::env::var_os("OPTIMISEUR_ESSAI").is_some() || crate::integration::store().is_some_and(|name| name.contains("Essai")))
}

pub fn main_class() -> PCWSTR {
    if quiet() { w!("OptimiseurEssai") } else { w!("OptimiseurFenetre") }
}

/// Une autre instance demande de revenir au premier plan.
const WM_COME: u32 = WM_APP + 2;
const TICK: usize = 1;

struct Host {
    screen: Box<dyn Screen>,
    h: HWND,
    g: Option<Gfx>,
    scale: f32,
    size: (f32, f32),
    least: Option<(f32, f32)>,
    maximized: bool,
    /// Windows préviendra quand la souris sortira.
    tracking: bool,
    /// La dernière image en appelle une autre : attendre le rafraîchissement de l'écran.
    moving: bool,
    /// Fermée pendant un travail : elle le finit sans se montrer.
    closing: bool,
    /// Heure du prochain réveil demandé à Windows.
    due: Option<Instant>,
    taskbar: Option<ITaskbarList3>,
    progress: Option<u64>,
}

thread_local! {
    static HOST: RefCell<Option<Host>> = const { RefCell::new(None) };
    /// Un message est arrivé pendant que la page travaillait.
    static MISSED: Cell<bool> = const { Cell::new(false) };
}

/// Passe la main à la page, puis fait ce qu'elle a demandé.
/// `None` si elle est déjà occupée : Windows peut rappeler la fenêtre à tout moment.
fn event<T>(f: impl FnOnce(&mut Host) -> T) -> Option<T> {
    let (h, out, asks) = HOST.with(|cell| {
        let Ok(mut host) = cell.try_borrow_mut() else {
            MISSED.set(true);
            return None;
        };
        let host = host.as_mut()?;
        let out = f(host);
        Some((host.h, out, host.settle()))
    })?;
    for ask in asks {
        obey(h, ask);
    }
    Some(out)
}

/// Lit l'état sans rien changer.
fn peek<T>(f: impl FnOnce(&Host) -> T) -> Option<T> {
    HOST.with(|cell| cell.try_borrow().ok()?.as_ref().map(f))
}

fn pixels(r: Rect, s: f32) -> RECT {
    RECT {
        left: (r.x * s).floor() as i32,
        top: (r.y * s).floor() as i32,
        right: (r.right() * s).ceil() as i32,
        bottom: (r.bottom() * s).ceil() as i32,
    }
}

fn point(l: LPARAM) -> (i32, i32) {
    (l.0 as i16 as i32, (l.0 >> 16) as i16 as i32)
}

fn held(k: VIRTUAL_KEY) -> bool {
    unsafe { GetKeyState(k.0 as i32) < 0 }
}

impl Host {
    /// Après chaque événement : ce qui est à repeindre et la prochaine échéance.
    fn settle(&mut self) -> Vec<Ask> {
        if MISSED.take() {
            self.screen.woken();
            self.screen.tick();
            self.screen.redraw();
        }
        unsafe {
            // Réduite, elle ne dessine rien : redemander une image tournerait sans fin.
            if let Some(r) = self.screen.ui().dirty().filter(|_| !IsIconic(self.h).as_bool()) {
                let _ = InvalidateRect(Some(self.h), Some(&pixels(r, self.scale)), false);
            }
            match self.screen.next_tick() {
                Some(s) => {
                    let at = Instant::now() + Duration::from_secs_f64(s.clamp(0.01, 86_400.0));
                    // Une échéance plus proche est déjà prévue : la garder, sinon la souris la repousserait sans fin.
                    if self.due.is_none_or(|due| at < due) {
                        self.due = Some(at);
                        SetTimer(Some(self.h), TICK, (s * 1000.0).ceil().clamp(10.0, 8.64e7) as u32, None);
                    }
                }
                None if self.due.take().is_some() => {
                    let _ = KillTimer(Some(self.h), TICK);
                }
                None => {}
            }
        }
        self.show_progress();
        if self.closing && !self.screen.is_busy() {
            unsafe {
                let _ = PostMessageW(Some(self.h), WM_CLOSE, WPARAM(0), LPARAM(0));
            }
        }
        self.screen.take_asks()
    }

    fn show_progress(&mut self) {
        let ratio = self.screen.progress().map(|r| (r * 100.0) as u64);
        if ratio == self.progress {
            return;
        }
        self.progress = ratio;
        unsafe {
            if self.taskbar.is_none() {
                self.taskbar = CoCreateInstance(&TaskbarList, None, CLSCTX_INPROC_SERVER).ok();
            }
            let Some(t) = &self.taskbar else { return };
            let _ = match ratio {
                Some(r) => t.SetProgressValue(self.h, r.clamp(1, 100), 100),
                None => t.SetProgressState(self.h, TBPF_NOPROGRESS),
            };
        }
    }

    /// Reprend la taille réelle de la fenêtre.
    fn fit(&mut self) {
        let mut r = RECT::default();
        unsafe {
            let _ = GetClientRect(self.h, &mut r);
        }
        if r.right <= 0 || r.bottom <= 0 {
            return;
        }
        if let Some(g) = &mut self.g {
            g.resize(r.right as u32, r.bottom as u32);
        }
        self.size = (r.right as f32 / self.scale, r.bottom as f32 / self.scale);
        self.screen.resize(self.size, self.maximized);
        self.screen.redraw();
    }

    fn paint(&mut self) {
        let (h, scale) = (self.h, self.scale);
        let mut r = RECT::default();
        unsafe {
            let _ = GetUpdateRect(h, Some(&mut r), false);
            let _ = ValidateRect(Some(h), None);
            if IsIconic(h).as_bool() {
                return;
            }
            if std::mem::take(&mut self.moving) {
                let _ = DwmFlush();
            }
        }
        let asked = Rect::new(r.left as f32 / scale, r.top as f32 / scale, (r.right - r.left) as f32 / scale, (r.bottom - r.top) as f32 / scale);
        let all = Rect::new(0.0, 0.0, self.size.0, self.size.1);
        let mut clip = union(asked, self.screen.ui().dirty().unwrap_or_default());
        if self.g.is_none() {
            let (w, hh) = ((all.w * scale).round() as u32, (all.h * scale).round() as u32);
            match Gfx::for_window(h, w, hh, scale) {
                Ok(g) => {
                    self.g = Some(g);
                    self.screen.lost_graphics();
                    clip = all;
                }
                Err(e) => return crate::log(&format!("dessin impossible : {e}")),
            }
        }
        // Des pixels entiers : une bande à moitié repeinte laisserait une trace.
        let p = pixels(clip, scale);
        let whole = Rect::new(p.left as f32 / scale, p.top as f32 / scale, (p.right - p.left) as f32 / scale, (p.bottom - p.top) as f32 / scale);
        let clip = whole.clip(&all);
        if clip.w <= 0.0 || clip.h <= 0.0 {
            return;
        }
        let Some(g) = &mut self.g else { return };
        if self.screen.paint(g, clip) {
            self.moving = self.screen.ui().dirty().is_some();
        } else {
            self.g = None;
            self.screen.redraw();
        }
    }

    fn dip(&self, at: (i32, i32)) -> (f32, f32) {
        (at.0 as f32 / self.scale, at.1 as f32 / self.scale)
    }

    /// Point de l'écran, en unités de la fenêtre.
    fn dip_of_screen(&self, at: (i32, i32)) -> (f32, f32) {
        let mut p = POINT { x: at.0, y: at.1 };
        unsafe {
            let _ = ScreenToClient(self.h, &mut p);
        }
        self.dip((p.x, p.y))
    }

    fn mouse_move(&mut self, at: (f32, f32), outside: TRACKMOUSEEVENT_FLAGS) {
        if !std::mem::replace(&mut self.tracking, true) {
            let mut t = TRACKMOUSEEVENT { cbSize: size_of::<TRACKMOUSEEVENT>() as u32, dwFlags: TME_LEAVE | outside, hwndTrack: self.h, dwHoverTime: 0 };
            unsafe {
                let _ = TrackMouseEvent(&mut t);
            }
        }
        // Le bouton a pu être relâché ailleurs, sans que la fenêtre le sache.
        if !held(VK_LBUTTON) {
            self.screen.let_go();
        }
        self.screen.mouse_move(at.0, at.1);
    }

    /// Place de la fenêtre hors agrandissement, et si elle est agrandie.
    fn place(&self) -> Option<([i32; 4], bool)> {
        let mut p = WINDOWPLACEMENT { length: size_of::<WINDOWPLACEMENT>() as u32, ..Default::default() };
        unsafe { GetWindowPlacement(self.h, &mut p) }.ok()?;
        let r = p.rcNormalPosition;
        let maximized = p.showCmd == SW_SHOWMAXIMIZED.0 as u32 || p.flags.contains(WPF_RESTORETOMAXIMIZED);
        Some(([r.left, r.top, r.right - r.left, r.bottom - r.top], maximized))
    }
}

/// Bord assorti au thème.
fn apply_theme(h: HWND, dark: bool) {
    let on = BOOL::from(dark);
    unsafe {
        let _ = DwmSetWindowAttribute(h, DWMWA_USE_IMMERSIVE_DARK_MODE, (&raw const on).cast(), size_of::<BOOL>() as u32);
    }
}

fn cloak(h: HWND, on: bool) {
    let on = BOOL::from(on);
    unsafe {
        let _ = DwmSetWindowAttribute(h, DWMWA_CLOAK, (&raw const on).cast(), size_of::<BOOL>() as u32);
    }
}

/// Exécute une demande, sans tenir la page empruntée : ces appels font revenir des messages.
fn obey(h: HWND, ask: Ask) {
    unsafe {
        match ask {
            Ask::Minimize => {
                let _ = ShowWindow(h, SW_MINIMIZE);
            }
            Ask::Maximize => {
                let _ = ShowWindow(h, if IsZoomed(h).as_bool() { SW_RESTORE } else { SW_MAXIMIZE });
            }
            Ask::Close => {
                let _ = PostMessageW(Some(h), WM_CLOSE, WPARAM(0), LPARAM(0));
            }
            Ask::Theme => {
                if let Some(dark) = peek(|host| host.screen.ui().t.dark) {
                    apply_theme(h, dark);
                }
            }
            Ask::Launch => open(h, &Spot::here().exe(), None),
            Ask::Try => open(h, &std::env::current_exe().unwrap_or_default(), Some("--sans-installer")),
        }
    }
}

/// Ouvre l'optimiseur, puis ferme cette fenêtre.
fn open(h: HWND, exe: &Path, arg: Option<&str>) {
    unsafe {
        let _ = AllowSetForegroundWindow(ASFW_ANY);
        if let Err(e) = std::process::Command::new(exe).args(arg).spawn() {
            crate::log(&format!("ouverture : {e}"));
        }
        let _ = PostMessageW(Some(h), WM_CLOSE, WPARAM(0), LPARAM(0));
    }
}

// ---------------------------------------------------------------- messages

/// Épaisseur du bord que Windows ajoute hors de l'écran quand la fenêtre est agrandie.
fn frame_width(h: HWND) -> i32 {
    unsafe {
        let dpi = GetDpiForWindow(h);
        GetSystemMetricsForDpi(SM_CYSIZEFRAME, dpi) + GetSystemMetricsForDpi(SM_CXPADDEDBORDER, dpi)
    }
}

/// Une barre des tâches qui se masque a besoin d'un pixel libre pour revenir.
fn leave_room_for_taskbar(h: HWND, r: &mut RECT) {
    unsafe {
        let mut m = MONITORINFO { cbSize: size_of::<MONITORINFO>() as u32, ..Default::default() };
        if !GetMonitorInfoW(MonitorFromWindow(h, MONITOR_DEFAULTTONEAREST), &mut m).as_bool() {
            return;
        }
        for edge in [ABE_LEFT, ABE_TOP, ABE_RIGHT, ABE_BOTTOM] {
            let mut bar = APPBARDATA { cbSize: size_of::<APPBARDATA>() as u32, uEdge: edge, rc: m.rcMonitor, ..Default::default() };
            if SHAppBarMessage(ABM_GETAUTOHIDEBAREX, &mut bar) != 0 {
                match edge {
                    ABE_LEFT => r.left += 2,
                    ABE_TOP => r.top += 2,
                    ABE_RIGHT => r.right -= 2,
                    _ => r.bottom -= 2,
                }
            }
        }
    }
}

fn is_fixed(h: HWND) -> bool {
    unsafe { GetWindowLongW(h, GWL_STYLE) & WS_THICKFRAME.0 as i32 == 0 }
}

/// Garde les bords de Windows (ombre, redimensionnement) mais retire la barre de titre.
unsafe fn client_area(h: HWND, wp: WPARAM, lp: LPARAM) -> LRESULT {
    unsafe {
        // Taille fixe : toute la fenêtre est à nous.
        if is_fixed(h) {
            return if wp.0 != 0 { LRESULT(0) } else { DefWindowProcW(h, WM_NCCALCSIZE, wp, lp) };
        }
        // Premier rectangle dans les deux formes de ce message.
        let r = &mut *(lp.0 as *mut RECT);
        let top = r.top;
        let out = DefWindowProcW(h, WM_NCCALCSIZE, wp, lp);
        if out.0 != 0 {
            return out;
        }
        r.top = top;
        if IsZoomed(h).as_bool() {
            r.top += frame_width(h);
            leave_room_for_taskbar(h, r);
        }
        LRESULT(0)
    }
}

/// Ce que la souris a sous elle : bord, barre de titre, bouton d'agrandissement ou contenu.
unsafe fn hit_test(h: HWND, wp: WPARAM, lp: LPARAM) -> LRESULT {
    let fixed = is_fixed(h);
    if !fixed {
        let hit = unsafe { DefWindowProcW(h, WM_NCHITTEST, wp, lp) };
        if hit.0 != HTCLIENT as isize {
            return hit;
        }
    }
    let code = peek(|host| {
        let (x, y) = host.dip_of_screen(point(lp));
        if !fixed && !host.maximized && y < 5.0 {
            return if x < 12.0 {
                HTTOPLEFT
            } else if x > host.size.0 - 12.0 {
                HTTOPRIGHT
            } else {
                HTTOP
            };
        }
        // Ce code fait apparaître les dispositions d'ancrage de Windows 11.
        if host.screen.ui().at(x, y).is_some_and(|(_, z)| z.act == Act::Maximize) {
            return HTMAXBUTTON;
        }
        if host.screen.is_caption(x, y) { HTCAPTION } else { HTCLIENT }
    });
    LRESULT(code.unwrap_or(HTCLIENT) as isize)
}

/// Traite un message. `None` : laisser faire Windows.
unsafe fn handle(h: HWND, m: u32, wp: WPARAM, lp: LPARAM) -> Option<LRESULT> {
    const DONE: Option<LRESULT> = Some(LRESULT(0));
    unsafe {
        match m {
            WM_NCCALCSIZE => Some(client_area(h, wp, lp)),
            WM_NCHITTEST => Some(hit_test(h, wp, lp)),
            // Sans barre de titre, il n'y a rien à redessiner autour.
            WM_NCACTIVATE => Some(DefWindowProcW(h, m, wp, LPARAM(-1))),
            WM_ERASEBKGND => Some(LRESULT(1)),
            WM_PAINT => event(Host::paint).and(DONE),
            WM_WAKE => {
                event(|host| host.screen.woken());
                DONE
            }
            WM_TIMER if wp.0 == TICK => {
                event(|host| {
                    host.due = None;
                    host.screen.tick();
                });
                DONE
            }

            WM_MOUSEMOVE => {
                event(|host| host.mouse_move(host.dip(point(lp)), TRACKMOUSEEVENT_FLAGS(0)));
                DONE
            }
            WM_NCMOUSEMOVE if wp.0 == HTMAXBUTTON as usize => {
                event(|host| host.mouse_move(host.dip_of_screen(point(lp)), TME_NONCLIENT));
                DONE
            }
            WM_MOUSELEAVE | WM_NCMOUSELEAVE => {
                event(|host| {
                    host.tracking = false;
                    if !held(VK_LBUTTON) {
                        host.screen.mouse_move(-1.0, -1.0);
                    }
                });
                DONE
            }
            WM_LBUTTONDOWN => {
                SetCapture(h);
                event(|host| {
                    let (x, y) = host.dip(point(lp));
                    host.screen.mouse_down(x, y);
                });
                DONE
            }
            WM_NCLBUTTONDOWN | WM_NCLBUTTONDBLCLK if wp.0 == HTMAXBUTTON as usize => {
                event(|host| {
                    let (x, y) = host.dip_of_screen(point(lp));
                    host.screen.mouse_down(x, y);
                });
                DONE
            }
            WM_LBUTTONUP | WM_NCLBUTTONUP => {
                if m == WM_NCLBUTTONUP && wp.0 != HTMAXBUTTON as usize {
                    return None;
                }
                event(|host| {
                    let (x, y) = if m == WM_LBUTTONUP { host.dip(point(lp)) } else { host.dip_of_screen(point(lp)) };
                    host.screen.mouse_up(x, y);
                });
                if m == WM_LBUTTONUP {
                    let _ = ReleaseCapture();
                }
                DONE
            }
            WM_CAPTURECHANGED => {
                event(|host| host.screen.let_go());
                DONE
            }
            WM_MOUSEWHEEL => {
                let mut lines = 3u32;
                let _ = SystemParametersInfoW(SPI_GETWHEELSCROLLLINES, 0, Some((&raw mut lines).cast()), SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0));
                let notches = (wp.0 >> 16) as i16 as f32 / WHEEL_DELTA as f32;
                event(|host| host.screen.wheel(notches * lines.clamp(1, 12) as f32 / 3.0));
                DONE
            }
            WM_SETCURSOR if lp.0 as u16 as u32 == HTCLIENT => {
                let hand = peek(|host| host.screen.ui().cursor() == Cursor::Hand)?;
                SetCursor(LoadCursorW(None, if hand { IDC_HAND } else { IDC_ARROW }).ok());
                Some(LRESULT(1))
            }
            WM_NCRBUTTONUP if wp.0 == HTCAPTION as usize && !is_fixed(h) => {
                system_menu(h, point(lp));
                DONE
            }

            WM_KEYDOWN => {
                let used = event(|host| host.screen.key(wp.0 as u16, held(VK_CONTROL), held(VK_SHIFT)));
                (used == Some(true)).then_some(LRESULT(0))
            }
            // Alt+lettre ne sert à rien, et ferait sonner Windows.
            WM_SYSCHAR if wp.0 != ' ' as usize => DONE,
            WM_SYSCOMMAND if wp.0 & 0xFFF0 == SC_KEYMENU as usize && lp.0 == 0 => DONE,

            WM_SIZE => {
                if wp.0 == SIZE_MINIMIZED as usize {
                    event(|host| {
                        if let Some(g) = &mut host.g {
                            g.forget_text();
                        }
                    });
                    return DONE;
                }
                event(|host| {
                    host.maximized = wp.0 == SIZE_MAXIMIZED as usize;
                    host.fit();
                });
                // Repeindre sans attendre, pour suivre la souris.
                let _ = UpdateWindow(h);
                DONE
            }
            WM_GETMINMAXINFO => {
                let least = peek(|host| host.least)??;
                let s = GetDpiForWindow(h).max(96) as f32 / 96.0;
                let info = &mut *(lp.0 as *mut MINMAXINFO);
                info.ptMinTrackSize = POINT { x: (least.0 * s) as i32, y: (least.1 * s) as i32 };
                DONE
            }
            WM_DPICHANGED => {
                let r = *(lp.0 as *const RECT);
                event(|host| {
                    host.scale = (wp.0 & 0xFFFF) as f32 / 96.0;
                    if let Some(g) = &mut host.g {
                        g.set_scale(host.scale);
                    }
                    host.fit();
                });
                let _ = SetWindowPos(h, None, r.left, r.top, r.right - r.left, r.bottom - r.top, SWP_NOZORDER | SWP_NOACTIVATE);
                DONE
            }
            WM_ACTIVATE => {
                event(|host| host.screen.activated(wp.0 & 0xFFFF != 0));
                None
            }
            WM_SETTINGCHANGE => {
                let what = PCWSTR(lp.0 as *const u16);
                if !what.is_null() && what.to_string().is_ok_and(|s| s == "ImmersiveColorSet") {
                    event(|host| host.screen.restyle());
                }
                None
            }
            WM_COME => {
                event(|host| host.closing = false);
                if !quiet() {
                    let _ = ShowWindow(h, if IsIconic(h).as_bool() { SW_RESTORE } else { SW_SHOW });
                    let _ = SetForegroundWindow(h);
                }
                Some(LRESULT(1))
            }

            WM_CLOSE => {
                let busy = event(|host| {
                    host.screen.wind_down(host.place());
                    host.closing = host.screen.is_busy();
                    host.closing
                })?;
                if busy {
                    let _ = ShowWindow(h, SW_HIDE);
                } else {
                    let _ = DestroyWindow(h);
                }
                DONE
            }
            WM_ENDSESSION if wp.0 != 0 => {
                event(|host| host.screen.wind_down(host.place()));
                DONE
            }
            WM_DESTROY => {
                PostQuitMessage(0);
                DONE
            }
            _ => None,
        }
    }
}

/// Menu de la fenêtre (déplacer, réduire, fermer), au clic droit sur le haut.
unsafe fn system_menu(h: HWND, at: (i32, i32)) {
    unsafe {
        let menu = GetSystemMenu(h, false);
        let zoomed = IsZoomed(h).as_bool();
        let allow = |id: u32, yes: bool| {
            let _ = EnableMenuItem(menu, id, MF_BYCOMMAND | if yes { MF_ENABLED } else { MF_GRAYED });
        };
        allow(SC_RESTORE, zoomed);
        allow(SC_MAXIMIZE, !zoomed);
        allow(SC_MOVE, !zoomed);
        allow(SC_SIZE, !zoomed);
        let id = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_RIGHTBUTTON, at.0, at.1, None, h, None).0;
        if id != 0 {
            let _ = PostMessageW(Some(h), WM_SYSCOMMAND, WPARAM(id as usize), LPARAM(0));
        }
    }
}

unsafe extern "system" fn procedure(h: HWND, m: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    // Une erreur dans une action ne doit pas emporter la fenêtre : elle est notée, on continue.
    let done = std::panic::catch_unwind(|| unsafe { handle(h, m, wp, lp) });
    match done {
        Ok(Some(r)) => r,
        Ok(None) => unsafe { DefWindowProcW(h, m, wp, lp) },
        Err(_) => LRESULT(0),
    }
}

// ---------------------------------------------------------------- instance unique

/// Un seul démarrage à la fois : deux doubles-clics ne donnent pas deux fenêtres.
pub struct Turn(HANDLE);

impl Turn {
    pub fn take() -> Turn {
        unsafe {
            let m = CreateMutexW(None, false, w!("OptimiseurDemarrage")).unwrap_or_default();
            WaitForSingleObject(m, 4000);
            Turn(m)
        }
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        unsafe {
            let _ = ReleaseMutex(self.0);
            let _ = CloseHandle(self.0);
        }
    }
}

fn find(after: Option<HWND>) -> Option<HWND> {
    unsafe { FindWindowExW(None, after, main_class(), None).ok() }
}

/// Ramène la fenêtre déjà ouverte. `false` s'il n'y en a pas, ou si elle ne répond plus.
pub fn call_other() -> bool {
    let Some(h) = find(None) else { return false };
    let mut answer = 0;
    unsafe {
        let mut pid = 0;
        GetWindowThreadProcessId(h, Some(&mut pid));
        let _ = AllowSetForegroundWindow(pid);
        SendMessageTimeoutW(h, WM_COME, WPARAM(0), LPARAM(0), SMTO_ABORTIFHUNG, 3000, Some(&mut answer));
    }
    answer == 1
}

/// Ferme l'optimiseur ouvert et attend qu'il ait fini, au plus `limit`.
pub fn close_all(limit: Duration) -> bool {
    let end = Instant::now() + limit;
    let mut last = None;
    while let Some(h) = find(last) {
        unsafe {
            let _ = PostMessageW(Some(h), WM_CLOSE, WPARAM(0), LPARAM(0));
        }
        last = Some(h);
    }
    while find(None).is_some() {
        if Instant::now() > end {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    true
}

// ---------------------------------------------------------------- démarrage

/// Place de départ : centrée sur l'écran où se trouve la souris.
fn centered(size: (f32, f32)) -> [i32; 4] {
    unsafe {
        let mut p = POINT::default();
        let _ = GetCursorPos(&mut p);
        let screen = MonitorFromPoint(p, MONITOR_DEFAULTTONEAREST);
        let mut m = MONITORINFO { cbSize: size_of::<MONITORINFO>() as u32, ..Default::default() };
        let _ = GetMonitorInfoW(screen, &mut m);
        let (mut dpi, mut other) = (96, 96);
        let _ = GetDpiForMonitor(screen, MDT_EFFECTIVE_DPI, &mut dpi, &mut other);
        let (s, r) = (dpi as f32 / 96.0, m.rcWork);
        let (rw, rh) = (r.right - r.left, r.bottom - r.top);
        let (w, h) = (((size.0 * s).round() as i32).min(rw), ((size.1 * s).round() as i32).min(rh));
        [r.left + (rw - w) / 2, r.top + (rh - h) / 2, w, h]
    }
}

fn icon(px: i32) -> HICON {
    unsafe {
        let module = GetModuleHandleW(None).unwrap_or_default();
        // 1 : l'icône rangée dans le programme par `build.rs`.
        LoadImageW(Some(module.into()), PCWSTR(1 as *const u16), IMAGE_ICON, px, px, LR_DEFAULTCOLOR).map_or(HICON::default(), |i| HICON(i.0))
    }
}

/// `true` si l'utilisateur a coupé les animations dans Windows.
pub fn is_still() -> bool {
    let mut animated = BOOL::from(true);
    unsafe {
        let _ = SystemParametersInfoW(SPI_GETCLIENTAREAANIMATION, 0, Some((&raw mut animated).cast()), SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0));
    }
    !animated.as_bool()
}

/// Ouvre la fenêtre et la fait vivre jusqu'à sa fermeture.
pub fn run(screen: Box<dyn Screen>, wake: &Waker, look: Look, turn: Option<Turn>) -> Result<()> {
    unsafe {
        crate::shell::start_com();
        let module = GetModuleHandleW(None)?;
        let class = WNDCLASSEXW {
            cbSize: size_of::<WNDCLASSEXW>() as u32,
            lpfnWndProc: Some(procedure),
            hInstance: module.into(),
            hIcon: icon(GetSystemMetrics(SM_CXICON)),
            hIconSm: icon(GetSystemMetrics(SM_CXSMICON)),
            hCursor: LoadCursorW(None, IDC_ARROW)?,
            lpszClassName: look.class,
            ..Default::default()
        };
        if RegisterClassExW(&class) == 0 {
            return Err(windows::core::Error::from_thread());
        }
        let known = look.place.filter(|p| p[2] >= 300 && p[3] >= 200);
        let mut at = known.unwrap_or_else(|| centered(look.size));
        let quiet = quiet();
        if quiet {
            (at[0], at[1]) = (-9000, -9000);
        }
        let style = if look.least.is_some() { WS_OVERLAPPEDWINDOW } else { WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX };
        let extra = if quiet { WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE } else { WS_EX_APPWINDOW };
        let h = CreateWindowExW(extra, look.class, look.title, style, at[0], at[1], at[2], at[3], None, None, Some(module.into()), None)?;
        // Dès maintenant, les autres démarrages trouvent cette fenêtre.
        drop(turn);
        if look.least.is_none() {
            // Ombre et coins arrondis de Windows.
            let _ = DwmExtendFrameIntoClientArea(h, &MARGINS { cxLeftWidth: 1, cxRightWidth: 1, cyTopHeight: 1, cyBottomHeight: 1 });
            let round = DWMWCP_ROUND;
            let _ = DwmSetWindowAttribute(h, DWMWA_WINDOW_CORNER_PREFERENCE, (&raw const round).cast(), 4);
        }
        let scale = GetDpiForWindow(h).max(96) as f32 / 96.0;
        let host = Host {
            screen,
            h,
            g: None,
            scale,
            size: look.size,
            least: look.least,
            maximized: false,
            tracking: false,
            moving: false,
            closing: false,
            due: None,
            taskbar: None,
            progress: None,
        };
        HOST.set(Some(host));
        // Pour que Windows redemande la place de la barre de titre, maintenant qu'elle est à nous.
        let _ = SetWindowPos(h, None, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED);
        event(Host::fit);

        // Masquée jusqu'à la première image complète : jamais de rectangle blanc.
        cloak(h, true);
        let show = if look.maximized { SW_SHOWMAXIMIZED } else { SW_SHOWNORMAL };
        let place = WINDOWPLACEMENT {
            length: size_of::<WINDOWPLACEMENT>() as u32,
            showCmd: show.0 as u32,
            rcNormalPosition: RECT { left: at[0], top: at[1], right: at[0] + at[2], bottom: at[1] + at[3] },
            ..Default::default()
        };
        // Windows ramène ici une fenêtre dont l'écran a été débranché.
        if quiet {
            let _ = ShowWindow(h, SW_SHOWNOACTIVATE);
        } else if known.is_none() || SetWindowPlacement(h, &place).is_err() {
            let _ = ShowWindow(h, show);
        }
        let _ = UpdateWindow(h);
        cloak(h, false);
        if !quiet {
            let _ = SetForegroundWindow(h);
        }
        wake.attach(h);
        event(|host| host.screen.shown(h));

        let mut msg = MSG::default();
        while GetMessageW(&mut msg, None, 0, 0).as_bool() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        // Libère les objets de Windows avant la fin du fil.
        HOST.set(None);
    }
    Ok(())
}
