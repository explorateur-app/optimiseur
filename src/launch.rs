//! Tout ce qui se lance tout seul : au démarrage, à l'ouverture de session, par une tâche
//! planifiée, comme service. C'est là qu'un programme malveillant s'accroche pour revenir.
//!
//! Ce fichier ne fait que dresser la liste. Rien n'y est jugé, rien n'y est modifié.

use crate::base::{Bases, Root, expand};
use crate::clues::{split_command, tool};
use crate::startup::Source;
use std::path::{Path, PathBuf};
use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance, IPersistFile, STGM_READ};
use windows::Win32::System::TaskScheduler::*;
use windows::Win32::System::Variant::VARIANT;
use windows::Win32::UI::Shell::{IShellLinkW, ShellLink};
use windows::core::{BSTR, HSTRING, Interface};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    /// Liste « Démarrage » de Windows.
    Run(Source),
    /// Dossier « Démarrage » du menu.
    Folder(Source),
    /// Une seule fois, au prochain démarrage.
    Once,
    /// Démarrage imposé par une règle.
    Policy,
    Task,
    Service,
    Driver,
    /// Réglages de l'ouverture de session.
    Logon,
    /// Lancé à la place d'un autre programme.
    Debugger,
    /// Chargé dans presque tous les programmes.
    AppInit,
    /// À chaque ouverture d'une invite de commandes.
    Prompt,
    /// Écran de veille.
    Saver,
}

impl Origin {
    pub fn label(self) -> &'static str {
        match self {
            Origin::Run(_) | Origin::Policy => "Se lance au démarrage de Windows",
            Origin::Folder(_) => "Se lance depuis le dossier « Démarrage »",
            Origin::Once => "Se lancera une fois, au prochain démarrage",
            Origin::Task => "Lancé par une tâche planifiée",
            Origin::Service => "Tourne comme service de Windows",
            Origin::Driver => "Pilote chargé par Windows",
            Origin::Logon => "Se lance à l'ouverture de session",
            Origin::Debugger => "Se lance à la place d'un autre programme",
            Origin::AppInit => "Chargé dans presque tous les programmes",
            Origin::Prompt => "Se lance à chaque invite de commandes",
            Origin::Saver => "Réglé comme écran de veille",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    pub origin: Origin,
    /// Nom dans le registre, chemin de la tâche, nom du service.
    pub name: String,
    /// Ligne de commande complète.
    pub command: String,
    /// Programme lancé, s'il a pu être retrouvé sur le disque.
    pub program: Option<PathBuf>,
    /// Ce qu'un outil de Windows est chargé d'exécuter : script, morceau de programme.
    pub payload: Option<PathBuf>,
    /// Tâche cachée dans le planificateur.
    pub hidden: bool,
}

const WINLOGON: &str = r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon";
const NT_WINDOWS: &str = r"Software\Microsoft\Windows NT\CurrentVersion\Windows";
const NT_WINDOWS32: &str = r"Software\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows";
const DEBUGGERS: &str = r"Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
const DEBUGGERS32: &str = r"Software\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
const SERVICES: &str = r"SYSTEM\CurrentControlSet\Services";
const FOLDER: &str = r"Microsoft\Windows\Start Menu\Programs\Startup";

/// Les clés qui lancent un programme à chaque ouverture de session. Les plus prisées des virus
/// sont brouillées dans le programme, comme tout ce que le scanner cherche.
fn runs() -> [(bool, &'static str, Origin); 8] {
    [
    (false, r"Software\Microsoft\Windows\CurrentVersion\Run", Origin::Run(Source::User)),
    (true, r"Software\Microsoft\Windows\CurrentVersion\Run", Origin::Run(Source::Machine)),
    (true, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", Origin::Run(Source::Machine32)),
    (false, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", Origin::Once),
    (true, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", Origin::Once),
    (true, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce", Origin::Once),
    (false, crate::word!(r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"), Origin::Policy),
    (true, crate::word!(r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"), Origin::Policy),
    ]
}

/// Coupe des arguments aux espaces, sauf entre guillemets.
pub fn words(args: &str) -> Vec<String> {
    let (mut out, mut word, mut quoted) = (Vec::new(), String::new(), false);
    for c in args.chars() {
        match c {
            '"' => quoted = !quoted,
            ' ' | '\t' if !quoted => {
                if !word.is_empty() {
                    out.push(std::mem::take(&mut word));
                }
            }
            c => word.push(c),
        }
    }
    if !word.is_empty() {
        out.push(word);
    }
    out
}

/// Retrouve sur le disque le programme désigné par une commande, tel que Windows le chercherait.
pub fn resolve(program: &str, bases: &Bases) -> Option<PathBuf> {
    let windows = bases.of(Root::Windows).pop()?;
    let p = expand(program.trim().trim_matches('"'));
    let low = p.to_lowercase();
    let path = if let Some(rest) = low.strip_prefix(r"\systemroot\") {
        windows.join(&p[p.len() - rest.len()..])
    } else if let Some(rest) = low.strip_prefix(r"\??\") {
        PathBuf::from(&p[p.len() - rest.len()..])
    } else if low.starts_with(r"system32\") || low.starts_with(r"syswow64\") {
        windows.join(&p)
    } else {
        PathBuf::from(&p)
    };
    if path.is_absolute() {
        return path.is_file().then_some(path);
    }
    if p.is_empty() || p.contains(['\\', '/', ':']) {
        return None;
    }
    // Un simple nom : Windows regarde d'abord dans ses propres dossiers.
    let names = if Path::new(&p).extension().is_some() { vec![p.clone()] } else { vec![format!("{p}.exe"), format!("{p}.com"), format!("{p}.bat"), format!("{p}.cmd")] };
    ["System32", "", "SysWOW64", r"System32\WindowsPowerShell\v1.0", r"System32\wbem"].iter().flat_map(|d| names.iter().map(move |n| (d, n))).map(|(d, n)| windows.join(d).join(n)).find(|f| f.is_file())
}

/// Ce qu'un outil de Windows est chargé d'exécuter.
pub fn payload(tool: &str, args: &str, bases: &Bases) -> Option<PathBuf> {
    let all = words(args);
    let plain = |w: &&String| !w.starts_with(['/', '-']);
    let after = |names: &[&str]| all.iter().position(|w| names.contains(&w.to_lowercase().as_str())).and_then(|i| all.get(i + 1));
    let found = match tool {
        "rundll32" => args.split(',').next().map(|d| d.trim().trim_matches('"').to_owned()),
        "regsvr32" => all.iter().rev().find(plain).cloned(),
        "wscript" | "cscript" | "mshta" => all.iter().find(plain).cloned(),
        "powershell" | "pwsh" => after(&["-file", "-f", "-fi", "-fil"]).cloned().or_else(|| all.iter().find(|w| plain(w) && w.to_lowercase().ends_with(".ps1")).cloned()),
        "cmd" => after(&["/c", "/k"]).filter(|w| !w.eq_ignore_ascii_case("start")).cloned(),
        "java" | "javaw" => after(&["-jar"]).cloned(),
        "msiexec" => after(&["/i", "/package", "-i"]).cloned(),
        _ => None,
    }?;
    let path = resolve(&found, bases)?;
    // L'outil lui-même n'est pas sa propre charge.
    (!path.file_stem().is_some_and(|s| s.to_string_lossy().eq_ignore_ascii_case(tool))).then_some(path)
}

fn entry(origin: Origin, name: impl Into<String>, command: &str, bases: &Bases) -> Entry {
    let (first, args) = split_command(command);
    let program = resolve(&first, bases);
    let payload = payload(&tool(&first), &args, bases);
    Entry { origin, name: name.into(), command: command.trim().to_owned(), program, payload, hidden: false }
}

/// Cible et arguments d'un raccourci.
pub fn link(path: &Path) -> Option<(PathBuf, String)> {
    unsafe {
        let l: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER).ok()?;
        l.cast::<IPersistFile>().ok()?.Load(&HSTRING::from(path), STGM_READ).ok()?;
        let mut name = [0u16; 1024];
        l.GetPath(&mut name, std::ptr::null_mut(), 0).ok()?;
        let len = name.iter().position(|&c| c == 0)?;
        let mut args = [0u16; 4096];
        let _ = l.GetArguments(&mut args);
        let args = String::from_utf16_lossy(&args[..args.iter().position(|&c| c == 0).unwrap_or(0)]);
        (len > 0).then(|| (crate::disk::from_wide(&name[..len]), args))
    }
}

fn text(bases: &Bases, machine: bool, path: &str, value: &str) -> Option<String> {
    bases.key(machine, path).ok()?.get_value::<String, _>(value).ok().filter(|v| !v.trim().is_empty())
}

fn registry(bases: &Bases, out: &mut Vec<Entry>) {
    for (machine, path, origin) in runs() {
        let Ok(key) = bases.key(machine, path) else { continue };
        for (name, _) in key.enum_values().flatten() {
            if let Some(command) = key.get_value::<String, _>(&name).ok().filter(|c| !c.trim().is_empty()) {
                out.push(entry(origin, name, &command, bases));
            }
        }
    }
    // Ouverture de session : seul ce qui s'écarte du réglage d'origine compte.
    for (machine, value, usual) in [(true, "Shell", "explorer"), (true, "Userinit", "userinit"), (false, "Shell", ""), (false, "Userinit", "")] {
        for part in text(bases, machine, WINLOGON, value).unwrap_or_default().split(',').map(str::trim).filter(|p| !p.is_empty()) {
            let e = entry(Origin::Logon, value, part, bases);
            let own = tool(&split_command(part).0) == usual && e.program.as_ref().is_none_or(|p| bases.of(Root::Windows).iter().any(|w| crate::system::below(p, w)));
            if !own {
                out.push(e);
            }
        }
    }
    for value in ["Load", "Run"] {
        if let Some(command) = text(bases, false, NT_WINDOWS, value) {
            out.push(entry(Origin::Logon, value, &command, bases));
        }
    }
    if let Some(command) = text(bases, false, "Environment", "UserInitMprLogonScript") {
        out.push(entry(Origin::Logon, "UserInitMprLogonScript", &command, bases));
    }
    let boot = bases.key(true, r"SYSTEM\CurrentControlSet\Control\Session Manager").and_then(|k| k.get_value::<Vec<String>, _>("BootExecute")).unwrap_or_default();
    for line in boot.iter().map(|l| l.trim()).filter(|l| !l.is_empty() && !l.to_lowercase().starts_with("autocheck autochk")) {
        out.push(entry(Origin::Logon, "BootExecute", line, bases));
    }
    for path in [DEBUGGERS, DEBUGGERS32] {
        let Ok(key) = bases.key(true, path) else { continue };
        for name in key.enum_keys().flatten() {
            if let Some(command) = key.open_subkey(&name).ok().and_then(|k| k.get_value::<String, _>("Debugger").ok()).filter(|c| !c.trim().is_empty()) {
                out.push(entry(Origin::Debugger, name, &command, bases));
            }
        }
    }
    for path in [NT_WINDOWS, NT_WINDOWS32] {
        let Ok(key) = bases.key(true, path) else { continue };
        let init = crate::word!("AppInit_DLLs");
        if key.get_value::<u32, _>(crate::word!("LoadAppInit_DLLs")).unwrap_or(0) == 0 {
            continue;
        }
        for dll in key.get_value::<String, _>(init).unwrap_or_default().split([',', ' ']).filter(|d| !d.is_empty()) {
            out.push(entry(Origin::AppInit, init, dll, bases));
        }
    }
    for machine in [false, true] {
        if let Some(command) = text(bases, machine, r"Software\Microsoft\Command Processor", "AutoRun") {
            out.push(entry(Origin::Prompt, "AutoRun", &command, bases));
        }
    }
    if let Some(command) = text(bases, false, r"Control Panel\Desktop", "SCRNSAVE.EXE") {
        out.push(entry(Origin::Saver, "SCRNSAVE.EXE", &command, bases));
    }
}

fn folders(bases: &Bases, out: &mut Vec<Entry>) {
    for (source, root) in [(Source::UserFolder, Root::Roaming), (Source::AllFolder, Root::Data)] {
        for dir in bases.of(root) {
            for file in std::fs::read_dir(dir.join(FOLDER)).into_iter().flatten().flatten() {
                let (path, name) = (file.path(), file.file_name().to_string_lossy().into_owned());
                if name.eq_ignore_ascii_case("desktop.ini") || path.is_dir() {
                    continue;
                }
                let is_link = path.extension().is_some_and(|e| e.eq_ignore_ascii_case("lnk"));
                let mut e = match is_link.then(|| link(&path)).flatten() {
                    Some((target, args)) => entry(Origin::Folder(source), &name, &format!("\"{}\" {args}", target.display()), bases),
                    None => entry(Origin::Folder(source), &name, &format!("\"{}\"", path.display()), bases),
                };
                // Un raccourci illisible reste lui-même à regarder.
                e.program = e.program.or(Some(path));
                out.push(e);
            }
        }
    }
}

fn services(bases: &Bases, out: &mut Vec<Entry>) {
    let Ok(all) = bases.key(true, SERVICES) else { return };
    for name in all.enum_keys().flatten() {
        let Ok(key) = all.open_subkey(&name) else { continue };
        let (kind, start): (u32, u32) = (key.get_value("Type").unwrap_or(0), key.get_value("Start").unwrap_or(4));
        // 4 : désactivé. Les autres peuvent être lancés.
        if start >= 4 || kind == 0 {
            continue;
        }
        let driver = kind & 0xF != 0;
        let image = key.get_value::<String, _>("ImagePath").ok().filter(|i| !i.trim().is_empty());
        let image = match (image, driver) {
            (Some(i), _) => i,
            (None, true) => format!(r"System32\drivers\{name}.sys"),
            (None, false) => continue,
        };
        let mut e = entry(if driver { Origin::Driver } else { Origin::Service }, &name, &image, bases);
        // Un service hébergé par Windows : son vrai contenu est le morceau de programme qu'il charge.
        if let Some(dll) = key.open_subkey("Parameters").ok().and_then(|p| p.get_value::<String, _>("ServiceDll").ok()).or_else(|| key.get_value::<String, _>("ServiceDll").ok()) {
            e.payload = resolve(&dll, bases).or(e.payload);
        }
        out.push(e);
    }
}

/// Tâches planifiées, lues comme le Planificateur de Windows les montre.
fn tasks(bases: &Bases, out: &mut Vec<Entry>) {
    unsafe fn walk(folder: &ITaskFolder, bases: &Bases, out: &mut Vec<Entry>, depth: u32) {
        unsafe {
            if let Ok(tasks) = folder.GetTasks(TASK_ENUM_HIDDEN.0) {
                for i in 1..=tasks.Count().unwrap_or(0) {
                    let Ok(task) = tasks.get_Item(&VARIANT::from(i)) else { continue };
                    if !task.Enabled().is_ok_and(|e| e.as_bool()) {
                        continue;
                    }
                    let Ok(definition) = task.Definition() else { continue };
                    let path = task.Path().map(|p| p.to_string()).unwrap_or_default();
                    let mut hidden = Default::default();
                    let _ = definition.Settings().and_then(|s| s.Hidden(&mut hidden));
                    let Ok(actions) = definition.Actions() else { continue };
                    let mut count = 0;
                    let _ = actions.Count(&mut count);
                    for a in 1..=count {
                        let Some(exec) = actions.get_Item(a).ok().and_then(|a| a.cast::<IExecAction>().ok()) else { continue };
                        let (mut program, mut args) = (BSTR::new(), BSTR::new());
                        let _ = exec.Path(&mut program);
                        let _ = exec.Arguments(&mut args);
                        let program = program.to_string();
                        if program.trim().is_empty() {
                            continue;
                        }
                        let quoted = if program.trim().starts_with('"') { program.trim().to_owned() } else { format!("\"{}\"", program.trim()) };
                        let mut e = entry(Origin::Task, &path, &format!("{quoted} {args}"), bases);
                        e.hidden = hidden.as_bool();
                        out.push(e);
                    }
                }
            }
            if depth < 12
                && let Ok(folders) = folder.GetFolders(0)
            {
                for i in 1..=folders.Count().unwrap_or(0) {
                    if let Ok(f) = folders.get_Item(&VARIANT::from(i)) {
                        walk(&f, bases, out, depth + 1);
                    }
                }
            }
        }
    }
    unsafe {
        let Ok(service) = CoCreateInstance::<_, ITaskService>(&TaskScheduler, None, CLSCTX_INPROC_SERVER) else { return };
        let none = VARIANT::default();
        if service.Connect(&none, &none, &none, &none).is_err() {
            return;
        }
        if let Ok(root) = service.GetFolder(&BSTR::from("\\")) {
            walk(&root, bases, out, 0);
        }
    }
}

/// Tout ce qui se lance tout seul sur ce PC. Le fil qui appelle doit avoir démarré COM.
pub fn list(bases: &Bases) -> Vec<Entry> {
    let mut out = Vec::new();
    registry(bases, &mut out);
    folders(bases, &mut out);
    services(bases, &mut out);
    // En essai, pas de vraies tâches : elles appartiennent au vrai PC.
    if bases.trial.is_none() {
        tasks(bases, &mut out);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands_are_taken_apart() {
        assert_eq!(words(r#"-x "a b" c  "d""#), ["-x", "a b", "c", "d"]);
        assert_eq!(words("  "), Vec::<String>::new());
        let b = Bases::here();
        let windows = b.of(Root::Windows).pop().unwrap();
        let system = windows.join("System32");
        let same = |a: Option<PathBuf>, b: PathBuf| a.is_some_and(|a| crate::system::same(&a, &b));
        assert!(same(resolve("cmd.exe", &b), system.join("cmd.exe")));
        assert!(same(resolve("rundll32", &b), system.join("rundll32.exe")));
        assert!(same(resolve("explorer.exe", &b), windows.join("explorer.exe")));
        assert!(same(resolve(r"\SystemRoot\System32\drivers\ntfs.sys", &b), system.join(r"drivers\ntfs.sys")));
        assert!(same(resolve(r"system32\drivers\ntfs.sys", &b), system.join(r"drivers\ntfs.sys")));
        assert!(same(resolve(&format!(r"\??\{}", system.join("cmd.exe").display()), &b), system.join("cmd.exe")));
        assert!(same(resolve(r"%SystemRoot%\System32\cmd.exe", &b), system.join("cmd.exe")));
        assert!(same(resolve("powershell.exe", &b), system.join(r"WindowsPowerShell\v1.0\powershell.exe")));
        assert_eq!(resolve("ce-programme-n-existe-pas", &b), None);
        assert_eq!(resolve(r"C:\absent\rien.exe", &b), None);
        assert_eq!(resolve(r"dossier\relatif.exe", &b), None);
        assert_eq!(resolve("", &b), None);
        let shell = system.join("shell32.dll").display().to_string();
        assert!(same(payload("rundll32", &format!("\"{shell}\",Control_RunDLL x"), &b), system.join("shell32.dll")));
        assert!(same(payload("rundll32", "shell32.dll,Control_RunDLL", &b), system.join("shell32.dll")));
        assert!(same(payload("regsvr32", &format!("/s \"{shell}\""), &b), system.join("shell32.dll")));
        assert!(same(payload("cmd", "/c cmd.exe /k rien", &b), system.join("cmd.exe")).eq(&false), "l'outil n'est pas sa propre charge");
        assert!(same(payload("cmd", "/c notepad.exe", &b), system.join("notepad.exe")) || resolve("notepad.exe", &b).is_none());
        assert_eq!(payload("powershell", "-NoProfile -Command echo", &b), None);
        assert_eq!(payload("inconnu", "a b c", &b), None);
    }

    #[test]
    fn a_fake_pc_shows_every_hook() {
        let root = std::env::temp_dir().join(format!("opti-lancements-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let b = Bases::under(&root);
        let system = root.join(r"Windows\System32");
        std::fs::create_dir_all(system.join("drivers")).unwrap();
        for name in ["cmd.exe", "userinit.exe", "rundll32.exe", "svchost.exe", r"drivers\disque.sys", "service.dll"] {
            std::fs::write(system.join(name), "").unwrap();
        }
        std::fs::write(root.join(r"Windows\explorer.exe"), "").unwrap();
        let tools = root.join("Outils");
        std::fs::create_dir_all(&tools).unwrap();
        for name in ["truc.exe", "piege.dll", "espion.exe", "veille.scr", "script.bat"] {
            std::fs::write(tools.join(name), "").unwrap();
        }
        let at = |name: &str| tools.join(name).display().to_string();
        b.create_key(false, runs()[0].1).unwrap().set_value("Truc", &format!("\"{}\" --discret", at("truc.exe"))).unwrap();
        b.create_key(true, runs()[1].1).unwrap().set_value("Charge", &format!("rundll32.exe \"{}\",Start", at("piege.dll"))).unwrap();
        b.create_key(false, runs()[3].1).unwrap().set_value("Une fois", &"cmd.exe /c echo").unwrap();
        b.create_key(false, runs()[0].1).unwrap().set_value("Vide", &"  ").unwrap();
        let logon = b.create_key(true, WINLOGON).unwrap();
        logon.set_value("Shell", &format!("explorer.exe, {}", at("espion.exe"))).unwrap();
        // Windows écrit ses propres chemins tantôt en majuscules, tantôt non.
        logon.set_value("Userinit", &format!(r"{}\userinit.exe,", system.display().to_string().to_uppercase())).unwrap();
        b.create_key(true, &format!(r"{DEBUGGERS}\sethc.exe")).unwrap().set_value("Debugger", &"cmd.exe").unwrap();
        b.create_key(true, &format!(r"{DEBUGGERS}\sain.exe")).unwrap().set_value("MitigationOptions", &1u32).unwrap();
        let init = b.create_key(true, NT_WINDOWS).unwrap();
        init.set_value("LoadAppInit_DLLs", &1u32).unwrap();
        init.set_value("AppInit_DLLs", &at("piege.dll")).unwrap();
        b.create_key(false, r"Control Panel\Desktop").unwrap().set_value("SCRNSAVE.EXE", &at("veille.scr")).unwrap();
        b.create_key(false, r"Software\Microsoft\Command Processor").unwrap().set_value("AutoRun", &at("script.bat")).unwrap();
        let service = |name: &str, kind: u32, start: u32, image: Option<&str>| {
            let k = b.create_key(true, &format!(r"{SERVICES}\{name}")).unwrap();
            k.set_value("Type", &kind).unwrap();
            k.set_value("Start", &start).unwrap();
            if let Some(i) = image {
                k.set_value("ImagePath", &i).unwrap();
            }
        };
        service("Heberge", 0x20, 2, Some(r"\SystemRoot\System32\svchost.exe -k netsvcs"));
        b.create_key(true, &format!(r"{SERVICES}\Heberge\Parameters")).unwrap().set_value("ServiceDll", &r"\SystemRoot\System32\service.dll").unwrap();
        service("Espion", 0x10, 2, Some(&format!("\"{}\" --service", at("espion.exe"))));
        service("Coupe", 0x10, 4, Some(&at("truc.exe")));
        service("disque", 1, 0, None);
        let folder = b.of(Root::Roaming).remove(0).join(FOLDER);
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join("Outil.bat"), "").unwrap();
        std::fs::write(folder.join("desktop.ini"), "").unwrap();
        let all = list(&b);
        let find = |origin: Origin, name: &str| all.iter().find(|e| e.origin == origin && e.name == name).unwrap_or_else(|| panic!("{name} absent de {all:#?}"));
        let ends = |p: &Option<PathBuf>, name: &str| p.as_ref().is_some_and(|p| p.ends_with(name));
        let truc = find(Origin::Run(Source::User), "Truc");
        assert!(ends(&truc.program, "truc.exe") && truc.payload.is_none() && truc.command.ends_with("--discret"));
        let charge = find(Origin::Run(Source::Machine), "Charge");
        assert!(ends(&charge.program, "rundll32.exe") && ends(&charge.payload, "piege.dll"));
        assert!(ends(&find(Origin::Once, "Une fois").program, "cmd.exe"));
        // L'écran d'origine de Windows n'est pas listé, ce qu'on lui a ajouté l'est.
        let logons: Vec<&Entry> = all.iter().filter(|e| e.origin == Origin::Logon).collect();
        assert!(logons.len() == 1 && ends(&logons[0].program, "espion.exe"), "{logons:#?}");
        assert!(ends(&find(Origin::Debugger, "sethc.exe").program, "cmd.exe"));
        assert!(ends(&find(Origin::AppInit, "AppInit_DLLs").program, "piege.dll"));
        assert!(ends(&find(Origin::Saver, "SCRNSAVE.EXE").program, "veille.scr"));
        assert!(ends(&find(Origin::Prompt, "AutoRun").program, "script.bat"));
        let hosted = find(Origin::Service, "Heberge");
        assert!(ends(&hosted.program, "svchost.exe") && ends(&hosted.payload, "service.dll"));
        assert!(ends(&find(Origin::Service, "Espion").program, "espion.exe"));
        assert!(ends(&find(Origin::Driver, "disque").program, "disque.sys"));
        assert!(ends(&find(Origin::Folder(Source::UserFolder), "Outil.bat").program, "Outil.bat"));
        assert!(!all.iter().any(|e| e.name == "Coupe" || e.name == "Vide" || e.name == "sain.exe" || e.name == "desktop.ini"));
        assert_eq!(all.len(), 12, "{all:#?}");
        let name = root.file_name().unwrap().to_string_lossy().into_owned();
        winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER).delete_subkey_all(format!(r"Software\Optimiseur-essai\{name}")).unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    /// Le vrai PC, en lecture seule : la liste se dresse et les programmes de Windows sont retrouvés.
    #[test]
    fn the_real_pc_can_be_listed() {
        crate::shell::start_com();
        let b = Bases::here();
        let all = list(&b);
        let count = |o: fn(&Origin) -> bool| all.iter().filter(|e| o(&e.origin)).count();
        let (services, drivers, tasks) = (count(|o| *o == Origin::Service), count(|o| *o == Origin::Driver), count(|o| *o == Origin::Task));
        assert!(services > 50 && drivers > 50 && tasks > 10, "{services} services, {drivers} pilotes, {tasks} tâches");
        let found = all.iter().filter(|e| e.program.is_some()).count();
        assert!(found * 10 >= all.len() * 8, "{found} programmes retrouvés sur {}", all.len());
        assert!(all.iter().any(|e| e.origin == Origin::Service && e.payload.is_some()));
    }
}
