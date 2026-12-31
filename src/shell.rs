//! Échanges avec Windows : ouvrir, mettre à la corbeille, icônes.

use crate::gfx::{Gfx, Image, Pixels};
use crate::wake::Waker;
use std::collections::HashMap;
use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, Sender, channel};
use windows::Win32::Foundation::{HWND, SIZE};
use windows::Win32::Graphics::Gdi::*;
use windows::Win32::System::Com::*;
use windows::Win32::UI::Shell::*;
use windows::Win32::UI::WindowsAndMessaging::{SW_HIDE, SW_SHOWNORMAL};
use windows::core::{HRESULT, HSTRING, PCWSTR, Result, w};

pub fn start_com() {
    unsafe {
        let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
    }
}

/// Lance un programme avec l'accord de Windows s'il le demande.
pub fn run(file: &str, args: &str) -> std::result::Result<(), String> {
    start_com();
    let code = unsafe { ShellExecuteW(None, w!("open"), &HSTRING::from(file), &HSTRING::from(args), None, SW_SHOWNORMAL) }.0 as isize;
    match code {
        33.. => Ok(()),
        5 => Err("Windows a refusé l'autorisation.".into()),
        2 | 3 => Err("Le fichier n'existe plus.".into()),
        c => Err(format!("Windows n'a pas pu l'ouvrir (code {c}).")),
    }
}

/// Montre un fichier dans son dossier.
pub fn reveal(path: &Path) {
    // Le programme de l'utilisateur ouvre le dossier ; à défaut, l'Explorateur Windows y va tout droit.
    let args = format!("/select,\"{}\"", path.display());
    if let Err(e) = run("explorer.exe", &args) {
        crate::log(&format!("montrer un fichier : {e}"));
    }
}

/// Met des fichiers à la corbeille. Windows prévient si l'un d'eux n'y tient pas.
pub fn recycle(owner: HWND, paths: &[PathBuf]) -> std::result::Result<(), String> {
    start_com();
    let go = || -> Result<()> {
        unsafe {
            let op: IFileOperation = CoCreateInstance(&FileOperation, None, CLSCTX_ALL)?;
            let mut flags = FOF_ALLOWUNDO | FOFX_RECYCLEONDELETE | FOF_WANTNUKEWARNING;
            if owner.is_invalid() {
                flags |= FOF_NO_UI;
            } else {
                op.SetOwnerWindow(owner)?;
            }
            op.SetOperationFlags(flags)?;
            for p in paths {
                let item: IShellItem = SHCreateItemFromParsingName(&HSTRING::from(p.as_path()), None)?;
                op.DeleteItem(&item, None)?;
            }
            op.PerformOperations()
        }
    };
    go().map_err(|e| e.message())
}

/// Demande un dossier à l'utilisateur. `None` : il a renoncé.
pub fn pick_folder(owner: HWND, title: &str) -> Option<PathBuf> {
    start_com();
    unsafe {
        let dialog: IFileOpenDialog = CoCreateInstance(&FileOpenDialog, None, CLSCTX_ALL).ok()?;
        let options = dialog.GetOptions().ok()?;
        dialog.SetOptions(options | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST).ok()?;
        let _ = dialog.SetTitle(&HSTRING::from(title));
        dialog.Show((!owner.is_invalid()).then_some(owner)).ok()?;
        let name = dialog.GetResult().ok()?.GetDisplayName(SIGDN_FILESYSPATH).ok()?;
        let path = name.to_string().ok().map(PathBuf::from);
        CoTaskMemFree(Some(name.0.cast()));
        path.filter(|p| p.is_dir())
    }
}

// ---------------------------------------------------------------- icônes

unsafe fn read_bitmap(bitmap: HBITMAP) -> Option<Pixels> {
    unsafe {
        let mut info = BITMAP::default();
        let read = GetObjectW(bitmap.into(), size_of::<BITMAP>() as i32, Some((&raw mut info).cast::<c_void>()));
        let (w, h) = (info.bmWidth, info.bmHeight.abs());
        if read == 0 || w <= 0 || h <= 0 {
            return None;
        }
        let mut header = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER { biSize: size_of::<BITMAPINFOHEADER>() as u32, biWidth: w, biHeight: -h, biPlanes: 1, biBitCount: 32, ..Default::default() },
            ..Default::default()
        };
        let mut data = vec![0u8; w as usize * h as usize * 4];
        let dc = CreateCompatibleDC(None);
        let lines = GetDIBits(dc, bitmap, 0, h as u32, Some(data.as_mut_ptr().cast()), &mut header, DIB_RGB_COLORS);
        let _ = DeleteDC(dc);
        if lines == 0 {
            return None;
        }
        if data.chunks_exact(4).all(|p| p[3] == 0) {
            data.chunks_exact_mut(4).for_each(|p| p[3] = 255);
        } else if data.chunks_exact(4).any(|p| p[..3].iter().any(|c| *c > p[3])) {
            // Transparence non prémultipliée : elle ferait un liseré clair.
            for p in data.chunks_exact_mut(4) {
                let a = p[3] as u32;
                p[..3].iter_mut().for_each(|c| *c = ((*c as u32 * a + 127) / 255) as u8);
            }
        }
        Some(Pixels { w: w as u32, h: h as u32, data })
    }
}

/// Icône donnée par Windows, sans jamais lire le contenu du fichier.
fn load(path: &Path, px: u32) -> Option<Pixels> {
    const NOT_READY: HRESULT = HRESULT(0x8000_000A_u32 as i32);
    unsafe {
        let item: IShellItemImageFactory = SHCreateItemFromParsingName(PCWSTR(HSTRING::from(path).as_ptr()), None).ok()?;
        for _ in 0..8 {
            match item.GetImage(SIZE { cx: px as i32, cy: px as i32 }, SIIGBF_RESIZETOFIT | SIIGBF_ICONONLY) {
                Err(e) if e.code() == NOT_READY => std::thread::sleep(std::time::Duration::from_millis(60)),
                Err(_) => return None,
                Ok(bitmap) => {
                    let p = read_bitmap(bitmap);
                    let _ = DeleteObject(bitmap.into());
                    return p;
                }
            }
        }
        None
    }
}

type Made = (PathBuf, Option<Pixels>);

pub struct Icons {
    ask: Sender<(PathBuf, u32)>,
    made: Receiver<Made>,
    /// Prêtes, à transformer en images au prochain dessin.
    fresh: Vec<Made>,
    ready: HashMap<PathBuf, Option<Image>>,
}

impl Icons {
    pub fn new(wake: &Waker) -> Icons {
        let (ask, jobs) = channel::<(PathBuf, u32)>();
        let (tx, made) = channel();
        let wake = wake.clone();
        std::thread::spawn(move || {
            start_com();
            for (path, px) in jobs {
                let p = load(&path, px);
                if tx.send((path, p)).is_err() {
                    return;
                }
                wake.wake();
            }
        });
        Icons { ask, made, fresh: Vec::new(), ready: HashMap::new() }
    }

    /// `true` si de nouvelles icônes attendent d'être dessinées.
    pub fn arrived(&mut self) -> bool {
        let before = self.fresh.len();
        self.fresh.extend(self.made.try_iter());
        self.fresh.len() > before
    }

    pub fn poll(&mut self, g: &Gfx) {
        self.arrived();
        for (path, p) in self.fresh.drain(..) {
            self.ready.insert(path, p.and_then(|p| g.image(&p)));
        }
    }

    pub fn get(&mut self, path: &Path, px: u32) -> Option<&Image> {
        if !self.ready.contains_key(path) {
            self.ready.insert(path.into(), None);
            let _ = self.ask.send((path.into(), px));
        }
        self.ready.get(path)?.as_ref()
    }

    /// La surface de dessin a changé : tout est à refaire.
    pub fn reset(&mut self) {
        self.ready.clear();
    }
}

// ---------------------------------------------------------------- administrateur

/// Relance ce programme en administrateur et attend sa fin. `Ok(false)` : refusé.
pub fn elevated(args: &str) -> std::result::Result<bool, String> {
    use windows::Win32::Foundation::{CloseHandle, ERROR_CANCELLED};
    use windows::Win32::System::Threading::{INFINITE, WaitForSingleObject};
    start_com();
    let exe = HSTRING::from(std::env::current_exe().map_err(|e| e.to_string())?.as_path());
    let args = HSTRING::from(args);
    let mut info = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
        lpVerb: w!("runas"),
        lpFile: PCWSTR(exe.as_ptr()),
        lpParameters: PCWSTR(args.as_ptr()),
        nShow: SW_HIDE.0,
        ..Default::default()
    };
    unsafe {
        if let Err(e) = ShellExecuteExW(&mut info) {
            return if e.code() == ERROR_CANCELLED.to_hresult() { Ok(false) } else { Err(e.message()) };
        }
        WaitForSingleObject(info.hProcess, INFINITE);
        let _ = CloseHandle(info.hProcess);
    }
    Ok(true)
}
