//! Les protections de Windows sont-elles en place, et des réglages ont-ils été détournés ?
//!
//! Les réglages surveillés forment une liste fixe : chacun a son état d'origine connu, et
//! c'est le seul état que l'Optimiseur sait remettre.

use crate::base::{Bases, Root};
use crate::word;
use std::io;
use std::sync::OnceLock;
use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance};
use windows::Win32::System::SecurityCenter::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Good,
    Bad,
    /// Windows n'a pas su répondre.
    Unknown,
}

/// Ce que la page d'accueil doit dire de la sécurité : chaque protection éteinte, et ce que la
/// dernière analyse a laissé en attente.
pub fn tips(bases: &Bases, flagged: usize) -> Vec<crate::system::Tip> {
    use crate::system::{Fix, Tip};
    let tip = |glyph, title: String, detail: String| Tip { glyph, title, detail, bad: true, fix: Fix::Guard, label: "Voir" };
    let mut out: Vec<Tip> = shields(bases).into_iter().filter(|s| s.state == State::Bad).map(|s| tip(s.glyph, format!("{} : à rétablir", s.title), s.detail)).collect();
    if flagged > 0 {
        out.push(tip('\u{EA18}', crate::format::plural(flagged, "élément signalé par l'analyse", "éléments signalés par l'analyse"), "Ils attendent ta décision dans l'onglet Sécurité.".into()));
    }
    out
}

/// Une protection de Windows et son état.
#[derive(Clone, Debug, PartialEq)]
pub struct Shield {
    pub glyph: char,
    pub title: &'static str,
    pub state: State,
    pub detail: String,
    /// Page de Windows où la régler.
    pub page: &'static str,
}

fn health(provider: WSC_SECURITY_PROVIDER) -> State {
    let mut h = WSC_SECURITY_PROVIDER_HEALTH::default();
    match unsafe { WscGetSecurityProviderHealth(provider.0 as u32, &mut h) } {
        Ok(()) if h == WSC_SECURITY_PROVIDER_HEALTH_GOOD => State::Good,
        Ok(()) if h == WSC_SECURITY_PROVIDER_HEALTH_NOTMONITORED => State::Unknown,
        Ok(()) => State::Bad,
        Err(_) => State::Unknown,
    }
}

/// Antivirus déclarés à Windows : nom, allumé, à jour.
fn antivirus() -> Vec<(String, bool, bool)> {
    unsafe {
        let Ok(list) = CoCreateInstance::<_, IWSCProductList>(&WSCProductList, None, CLSCTX_INPROC_SERVER) else { return Vec::new() };
        if list.Initialize(WSC_SECURITY_PROVIDER_ANTIVIRUS).is_err() {
            return Vec::new();
        }
        (0..list.Count().unwrap_or(0).max(0) as u32)
            .filter_map(|i| {
                let p = list.get_Item(i).ok()?;
                let on = p.ProductState().ok()? == WSC_SECURITY_PRODUCT_STATE_ON;
                Some((p.ProductName().ok()?.to_string(), on, p.SignatureStatus().ok()? == WSC_SECURITY_PRODUCT_UP_TO_DATE))
            })
            .collect()
    }
}

/// Nom de l'antivirus qui protège ce PC en ce moment.
pub fn antivirus_name(bases: &Bases) -> Option<String> {
    if bases.trial.is_some() {
        return Some("Antivirus d'essai".into());
    }
    let all = antivirus();
    all.iter().find(|a| a.1).or(all.first()).map(|a| a.0.clone())
}

/// État des protections. Le fil qui appelle doit avoir démarré COM.
pub fn shields(bases: &Bases) -> Vec<Shield> {
    let shield = |glyph, title, state, detail: &str, page| Shield { glyph, title, state, detail: detail.into(), page };
    if bases.trial.is_some() {
        // Un faux PC n'a pas de protections : état fixe, pour des essais qui ne dépendent pas de la machine.
        return vec![
            shield('\u{E83D}', "Antivirus", State::Good, "Antivirus d'essai : allumé, à jour", ""),
            shield('\u{E785}', "Pare-feu", State::Good, "Allumé", ""),
            shield('\u{E7EF}', "Contrôle de compte", State::Good, "Windows demande avant toute modification", ""),
            shield('\u{E895}', "Mises à jour", State::Good, "Automatiques", ""),
        ];
    }
    let all = antivirus();
    let active = all.iter().find(|a| a.1);
    let (state, detail) = match (active, all.first(), health(WSC_SECURITY_PROVIDER_ANTIVIRUS)) {
        (Some((name, _, true)), _, _) => (State::Good, format!("{name} : allumé, à jour")),
        (Some((name, _, false)), _, _) => (State::Bad, format!("{name} : allumé, mais sa liste de virus n'est plus à jour")),
        (None, Some((name, _, _)), _) => (State::Bad, format!("{name} est coupé : rien ne surveille ce PC")),
        (None, None, State::Good) => (State::Good, "Allumé".into()),
        (None, None, State::Bad) => (State::Bad, "Aucun antivirus allumé".into()),
        (None, None, State::Unknown) => (State::Unknown, "Windows n'a pas su dire".into()),
    };
    let simple = |provider, good: &str, bad: &str| match health(provider) {
        State::Good => (State::Good, good.to_owned()),
        State::Bad => (State::Bad, bad.to_owned()),
        State::Unknown => (State::Unknown, "Windows n'a pas su dire".to_owned()),
    };
    let wall = simple(WSC_SECURITY_PROVIDER_FIREWALL, "Allumé", "Coupé : ce PC accepte les connexions venues du réseau");
    let account = simple(WSC_SECURITY_PROVIDER_USER_ACCOUNT_CONTROL, "Windows demande avant toute modification", "Coupé : un programme peut modifier Windows sans rien demander");
    let updates = simple(WSC_SECURITY_PROVIDER_AUTOUPDATE_SETTINGS, "Automatiques", "Pas automatiques : les failles connues restent ouvertes");
    vec![
        shield('\u{E83D}', "Antivirus", state, &detail, "windowsdefender://threat"),
        shield('\u{E785}', "Pare-feu", wall.0, &wall.1, "windowsdefender://network"),
        shield('\u{E7EF}', "Contrôle de compte", account.0, &account.1, "UserAccountControlSettings.exe"),
        shield('\u{E895}', "Mises à jour", updates.0, &updates.1, "ms-settings:windowsupdate"),
    ]
}

/// Ce qui trahit un réglage détourné.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Bad {
    /// Nombre différent de zéro.
    On,
    /// Nombre égal à zéro.
    Off,
    /// Texte présent et différent de celui d'origine.
    Not(&'static str),
}

/// Comment revenir à l'état d'origine.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Repair {
    Remove,
    Number(u32),
    Text(&'static str),
}

struct Rule {
    id: &'static str,
    machine: bool,
    key: &'static str,
    value: &'static str,
    bad: Bad,
    repair: Repair,
    weight: u32,
    title: &'static str,
    detail: &'static str,
}

const POLICIES: &str = r"Software\Microsoft\Windows\CurrentVersion\Policies\System";

/// Les réglages de l'antivirus de Windows. Brouillés dans le programme, comme tout ce que le
/// scanner cherche : en clair, ils feraient passer l'Optimiseur pour ce qu'il surveille.
fn defender() -> &'static str {
    word!(r"SOFTWARE\Policies\Microsoft\Windows Defender")
}
const STOPS: &str = "Sur un PC personnel, c'est presque toujours l'œuvre d'un programme qui ne veut pas être arrêté.";
const OPENS: &str = "Chaque programme que tu ouvres passe d'abord par un autre. Aucun logiciel honnête ne fait ça.";

fn rules() -> &'static [Rule; 15] {
    static RULES: OnceLock<[Rule; 15]> = OnceLock::new();
    RULES.get_or_init(|| [
    Rule { id: "taches-moi", machine: false, key: POLICIES, value: "DisableTaskMgr", bad: Bad::On, repair: Repair::Remove, weight: 60, title: "Le Gestionnaire des tâches est bloqué", detail: STOPS },
    Rule { id: "taches-pc", machine: true, key: POLICIES, value: "DisableTaskMgr", bad: Bad::On, repair: Repair::Remove, weight: 60, title: "Le Gestionnaire des tâches est bloqué pour tout le PC", detail: STOPS },
    Rule { id: "registre-moi", machine: false, key: POLICIES, value: "DisableRegistryTools", bad: Bad::On, repair: Repair::Remove, weight: 55, title: "L'éditeur du registre est bloqué", detail: STOPS },
    Rule { id: "registre-pc", machine: true, key: POLICIES, value: "DisableRegistryTools", bad: Bad::On, repair: Repair::Remove, weight: 55, title: "L'éditeur du registre est bloqué pour tout le PC", detail: STOPS },
    Rule { id: "invite-moi", machine: false, key: r"Software\Policies\Microsoft\Windows\System", value: "DisableCMD", bad: Bad::On, repair: Repair::Remove, weight: 45, title: "L'invite de commandes est bloquée", detail: STOPS },
    Rule { id: "antivirus-regle", machine: true, key: defender(), value: word!("DisableAntiSpyware"), bad: Bad::On, repair: Repair::Remove, weight: 60, title: "Un réglage demande de couper l'antivirus de Windows", detail: "Un Windows récent n'obéit plus à ce réglage, mais sa présence montre que quelque chose a essayé de désarmer le PC." },
    Rule { id: "antivirus-direct", machine: true, key: word!(r"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection"), value: word!("DisableRealtimeMonitoring"), bad: Bad::On, repair: Repair::Remove, weight: 60, title: "Un réglage coupe la surveillance en direct de l'antivirus", detail: "Les fichiers ne sont plus vérifiés au moment où ils arrivent ou se lancent." },
    Rule { id: "alertes", machine: true, key: word!(r"SOFTWARE\Policies\Microsoft\Windows Defender Security Center\Notifications"), value: "DisableNotifications", bad: Bad::On, repair: Repair::Remove, weight: 35, title: "Les alertes de Sécurité Windows sont masquées", detail: "Si l'antivirus trouve quelque chose, tu n'en seras pas prévenu." },
    Rule { id: "compte", machine: true, key: POLICIES, value: "EnableLUA", bad: Bad::Off, repair: Repair::Number(1), weight: 45, title: "Le contrôle de compte (UAC) est coupé", detail: "N'importe quel programme peut modifier Windows sans que rien ne te soit demandé. Le retour à la normale prend effet au redémarrage." },
    Rule { id: "restauration", machine: true, key: r"SOFTWARE\Policies\Microsoft\Windows NT\SystemRestore", value: "DisableSR", bad: Bad::On, repair: Repair::Remove, weight: 30, title: "La restauration du système est interdite", detail: "Windows ne peut plus revenir à un état d'avant en cas de problème." },
    Rule { id: "lancement-moi", machine: false, key: r"Software\Classes\exefile\shell\open\command", value: "", bad: Bad::Not("\"%1\" %*"), repair: Repair::Remove, weight: 65, title: "Un programme s'intercale à chaque lancement", detail: OPENS },
    Rule { id: "lancement-pc", machine: true, key: r"Software\Classes\exefile\shell\open\command", value: "", bad: Bad::Not("\"%1\" %*"), repair: Repair::Text("\"%1\" %*"), weight: 65, title: "Un programme s'intercale à chaque lancement, pour tout le PC", detail: OPENS },
    Rule { id: "extension-moi", machine: false, key: r"Software\Classes\.exe", value: "", bad: Bad::Not("exefile"), repair: Repair::Remove, weight: 60, title: "Les fichiers .exe ne s'ouvrent plus normalement", detail: OPENS },
    Rule { id: "proxy", machine: false, key: r"Software\Microsoft\Windows\CurrentVersion\Internet Settings", value: "ProxyEnable", bad: Bad::On, repair: Repair::Number(0), weight: 30, title: "Ta navigation passe par un intermédiaire (proxy)", detail: "Normal avec certains VPN, filtres ou outils de développement. Sinon, celui qui tient cet intermédiaire peut lire ce que tu fais sur internet." },
    Rule { id: "proxy-script", machine: false, key: r"Software\Microsoft\Windows\CurrentVersion\Internet Settings", value: "AutoConfigURL", bad: Bad::Not(""), repair: Repair::Remove, weight: 30, title: "Un script décide par où passe ta navigation", detail: "Normal dans une entreprise ou une école. Sur un PC personnel, il peut détourner certains sites." },
    ])
}

/// Un réglage qui n'est plus dans son état d'origine, ou un fichier de Windows détourné.
#[derive(Clone, Debug, PartialEq)]
pub struct Oddity {
    pub id: &'static str,
    pub weight: u32,
    pub title: String,
    pub detail: String,
    /// Clé du registre ou fichier, pour qui veut vérifier.
    pub place: String,
    /// L'Optimiseur sait le remettre d'origine ; `true` : il faut un administrateur.
    pub fix: Option<bool>,
}

fn broken(bases: &Bases, rule: &Rule) -> Option<String> {
    let key = bases.key(rule.machine, rule.key).ok()?;
    match rule.bad {
        Bad::On => key.get_value::<u32, _>(rule.value).ok().filter(|v| *v != 0).map(|v| v.to_string()),
        Bad::Off => key.get_value::<u32, _>(rule.value).ok().filter(|v| *v == 0).map(|v| v.to_string()),
        Bad::Not(usual) => key.get_value::<String, _>(rule.value).ok().filter(|v| !v.trim().is_empty() && !v.trim().eq_ignore_ascii_case(usual)),
    }
}

/// Sites de sécurité et de mise à jour : les bloquer empêche le PC de se défendre.
fn defences() -> [&'static str; 22] {
    [
        "windowsupdate.com", "update.microsoft.com", "download.microsoft.com", "definitionupdates.microsoft.com", "wdcp.microsoft.com", "smartscreen", word!("kaspersky"),
        word!("avast.com"), word!("avg.com"), word!("eset.com"), word!("bitdefender"), word!("malwarebytes"), word!("norton.com"), word!("mcafee.com"), word!("symantec.com"),
        word!("sophos.com"), word!("trendmicro.com"), word!("virustotal.com"), word!("f-secure.com"), word!("drweb.com"), word!("avira.com"), word!("emsisoft.com"),
    ]
}

/// Adresse qui reste sur ce PC ou sur le réseau de la maison.
fn local(ip: &str) -> bool {
    let n: Vec<u32> = ip.split('.').filter_map(|p| p.parse().ok()).collect();
    ip.contains(':') && (ip == "::1" || ip == "::" || ip.to_lowercase().starts_with("fe80") || ip.to_lowercase().starts_with("fd"))
        || n.len() == 4 && (n[0] == 127 || n[0] == 0 || n[0] == 10 || (n[0] == 192 && n[1] == 168) || (n[0] == 172 && (16..32).contains(&n[1])) || (n[0] == 169 && n[1] == 254))
}

/// Lit le fichier « hosts » : (sites de défense bloqués, sites détournés vers une adresse lointaine).
pub fn hosts(text: &str) -> (Vec<String>, Vec<String>) {
    let (mut blocked, mut moved) = (Vec::new(), Vec::new());
    for line in text.lines().map(|l| l.split('#').next().unwrap_or("").trim()).filter(|l| !l.is_empty()) {
        let mut parts = line.split_whitespace();
        let Some(ip) = parts.next() else { continue };
        for site in parts.map(str::to_lowercase).filter(|s| s != "localhost" && s.contains('.')) {
            if defences().iter().any(|d| site.contains(d)) {
                blocked.push(site);
            } else if !local(ip) {
                moved.push(format!("{site} → {ip}"));
            }
        }
    }
    (blocked, moved)
}

/// Exceptions données à l'antivirus de Windows, assez larges pour tout cacher.
fn exceptions(bases: &Bases) -> Vec<String> {
    let mut out = Vec::new();
    let home = bases.home.to_string_lossy().to_lowercase();
    for base in [word!(r"SOFTWARE\Microsoft\Windows Defender\Exclusions"), word!(r"SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions")] {
        for (part, extension) in [("Paths", false), ("Extensions", true), ("Processes", false)] {
            let Ok(key) = bases.key(true, &format!(r"{base}\{part}")) else { continue };
            for (name, _) in key.enum_values().flatten() {
                let low = name.trim().trim_end_matches('\\').to_lowercase();
                let wide = if extension {
                    ["exe", "dll", "scr", "ps1", "bat", "cmd", "vbs", "js", "*"].contains(&low.trim_start_matches(['.', '*']))
                } else {
                    part == "Paths" && (low.len() <= 2 || low == home || low.ends_with(r"\users") || low.ends_with(r"\windows") || low.ends_with(r"\appdata") || low.ends_with(r"\appdata\local") || low.ends_with(r"\appdata\roaming") || low.ends_with(r"\temp") || low.ends_with(r"\downloads") || low.ends_with(r"\programdata"))
                };
                if wide && !out.contains(&name) {
                    out.push(if extension { format!(".{}", low.trim_start_matches('.')) } else { name });
                }
            }
        }
    }
    out
}

fn sample(items: &[String]) -> String {
    let shown = items.iter().take(3).cloned().collect::<Vec<_>>().join(", ");
    if items.len() > 3 { format!("{shown} et {} de plus", items.len() - 3) } else { shown }
}

/// Réglages détournés sur ce PC.
pub fn oddities(bases: &Bases) -> Vec<Oddity> {
    let mut out = Vec::new();
    for rule in rules() {
        let Some(found) = broken(bases, rule) else { continue };
        // Un intermédiaire sans adresse ne fait rien.
        let server = bases.key(false, rule.key).ok().and_then(|k| k.get_value::<String, _>("ProxyServer").ok()).unwrap_or_default();
        if rule.id == "proxy" && server.trim().is_empty() {
            continue;
        }
        let hive = if rule.machine { "HKEY_LOCAL_MACHINE" } else { "HKEY_CURRENT_USER" };
        let value = if rule.value.is_empty() { "(par défaut)" } else { rule.value };
        let shown = match rule.id {
            "proxy" => format!(" Adresse : {}.", server.trim()),
            _ if matches!(rule.bad, Bad::Not(_)) => format!(" Valeur trouvée : {}.", found.chars().take(160).collect::<String>()),
            _ => String::new(),
        };
        out.push(Oddity { id: rule.id, weight: rule.weight, title: rule.title.into(), detail: format!("{}{shown}", rule.detail), place: format!(r"{hive}\{}\{value}", rule.key), fix: Some(rule.machine) });
    }
    for windows in bases.of(Root::Windows) {
        let file = windows.join(r"System32\drivers\etc\hosts");
        let Ok(bytes) = std::fs::read(&file) else { continue };
        let (blocked, moved) = hosts(&String::from_utf8_lossy(&bytes));
        if !blocked.is_empty() {
            let n = blocked.len();
            let title = format!("{n} site{} de sécurité ou de mise à jour {} par le fichier « hosts »", if n > 1 { "s" } else { "" }, if n > 1 { "sont bloqués" } else { "est bloqué" });
            out.push(Oddity { id: "hosts-defenses", weight: 55, title, detail: format!("{}. Le PC ne peut plus se mettre à jour ou demander de l'aide à ces sites : c'est ce que fait un virus pour ne pas être délogé.", sample(&blocked)), place: file.display().to_string(), fix: None });
        }
        if !moved.is_empty() {
            let n = moved.len();
            let title = format!("{n} site{} par le fichier « hosts »", if n > 1 { "s sont détournés" } else { " est détourné" });
            out.push(Oddity { id: "hosts-detour", weight: 40, title, detail: format!("{}. En tapant ce nom, tu arrives sur une autre machine que le vrai site. Normal si tu l'as réglé toi-même pour un serveur à toi.", sample(&moved)), place: file.display().to_string(), fix: None });
        }
    }
    let ignored = exceptions(bases);
    if !ignored.is_empty() {
        out.push(Oddity { id: "exceptions", weight: 45, title: "L'antivirus de Windows a l'ordre de ne pas regarder partout".into(), detail: format!("Il ignore : {}. Une exception aussi large cache tout ce qui s'y trouve ; un programme malveillant en ajoute souvent une pour lui.", sample(&ignored)), place: "Sécurité Windows, Protection contre les virus, Exclusions".into(), fix: None });
    }
    out.sort_by(|a, b| b.weight.cmp(&a.weight));
    out
}

/// Faut-il un administrateur pour remettre ce réglage ? `None` : réglage inconnu.
pub fn needs_admin(id: &str) -> Option<bool> {
    rules().iter().find(|r| r.id == id).map(|r| r.machine)
}

/// Remet un réglage de la liste dans son état d'origine, et note l'ancien.
pub fn repair(bases: &Bases, id: &str) -> io::Result<()> {
    let rule = rules().iter().find(|r| r.id == id).ok_or_else(|| io::Error::other("Réglage inconnu."))?;
    let Some(old) = broken(bases, rule) else { return Ok(()) };
    let key = bases.create_key(rule.machine, rule.key)?;
    match rule.repair {
        Repair::Remove => key.delete_value(rule.value)?,
        Repair::Number(n) => key.set_value(rule.value, &n)?,
        Repair::Text(t) => key.set_value(rule.value, &t)?,
    }
    crate::log(&format!("réglage remis d'origine : {id} (avant : {})", old.chars().take(300).collect::<String>()));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_hosts_file_is_read() {
        let text = "# commentaire\n127.0.0.1 localhost\n::1 localhost\n0.0.0.0 www.virustotal.com download.windowsupdate.com # bloque\n127.0.0.1\tmon-site.test\n192.168.1.20 nas.maison\n203.0.113.9 banque.exemple.com\n0.0.0.0 pub.exemple.net\n\n   \n127.0.0.1 telemetry.microsoft.com\n";
        let (blocked, moved) = hosts(text);
        assert_eq!(blocked, ["www.virustotal.com", "download.windowsupdate.com"]);
        assert_eq!(moved, ["banque.exemple.com → 203.0.113.9"]);
        assert_eq!(hosts(""), (Vec::new(), Vec::new()));
        assert!(local("127.0.0.1") && local("0.0.0.0") && local("10.1.2.3") && local("192.168.0.1") && local("172.20.0.1") && local("::1") && local("fe80::1"));
        assert!(!local("172.32.0.1") && !local("8.8.8.8") && !local("2001:db8::1") && !local("texte"));
        assert_eq!(sample(&["a".into(), "b".into(), "c".into(), "d".into(), "e".into()]), "a, b, c et 2 de plus");
    }

    #[test]
    fn hijacked_settings_are_found_and_put_back() {
        let root = std::env::temp_dir().join(format!("opti-garde-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let b = Bases::under(&root);
        assert_eq!(oddities(&b), Vec::new());
        assert!(shields(&b).iter().all(|s| s.state == State::Good) && antivirus_name(&b).is_some());
        b.create_key(false, POLICIES).unwrap().set_value("DisableTaskMgr", &1u32).unwrap();
        let machine = b.create_key(true, POLICIES).unwrap();
        machine.set_value("EnableLUA", &0u32).unwrap();
        machine.set_value("DisableRegistryTools", &0u32).unwrap();
        b.create_key(true, defender()).unwrap().set_value("DisableAntiSpyware", &1u32).unwrap();
        b.create_key(false, r"Software\Classes\exefile\shell\open\command").unwrap().set_value("", &"\"C:\\piege.exe\" \"%1\" %*").unwrap();
        b.create_key(true, r"Software\Classes\exefile\shell\open\command").unwrap().set_value("", &"\"%1\" %*").unwrap();
        let net = b.create_key(false, r"Software\Microsoft\Windows\CurrentVersion\Internet Settings").unwrap();
        net.set_value("ProxyEnable", &1u32).unwrap();
        b.create_key(true, r"SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths").unwrap().set_value("C:\\", &0u32).unwrap();
        b.create_key(true, r"SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths").unwrap().set_value(r"D:\jeux\un-jeu", &0u32).unwrap();
        b.create_key(true, r"SOFTWARE\Microsoft\Windows Defender\Exclusions\Extensions").unwrap().set_value("exe", &0u32).unwrap();
        let etc = root.join(r"Windows\System32\drivers\etc");
        std::fs::create_dir_all(&etc).unwrap();
        std::fs::write(etc.join("hosts"), "0.0.0.0 update.microsoft.com\n198.51.100.4 banque.exemple.com\n").unwrap();
        let found = oddities(&b);
        let ids: Vec<&str> = found.iter().map(|o| o.id).collect();
        // Un intermédiaire sans adresse n'est pas compté ; il l'est dès qu'il en a une.
        assert_eq!(ids, ["lancement-moi", "taches-moi", "antivirus-regle", "hosts-defenses", "compte", "exceptions", "hosts-detour"], "{found:#?}");
        assert!(found[0].detail.contains("piege.exe") && found[0].place.ends_with("(par défaut)") && found[0].fix == Some(false));
        assert!(found[5].detail.contains("C:\\, .exe") && !found[5].detail.contains("un-jeu") && found[5].fix.is_none());
        assert_eq!((found[2].fix, found[3].fix), (Some(true), None));
        net.set_value("ProxyServer", &"127.0.0.1:8080").unwrap();
        assert!(oddities(&b).iter().any(|o| o.id == "proxy" && o.detail.contains("127.0.0.1:8080")));
        // Tout ce qui se remet d'origine l'est, et rien d'autre ne bouge.
        assert_eq!((needs_admin("taches-moi"), needs_admin("compte"), needs_admin("inconnu")), (Some(false), Some(true), None));
        assert!(repair(&b, "inconnu").is_err());
        for id in ["taches-moi", "compte", "antivirus-regle", "lancement-moi", "proxy", "taches-moi"] {
            repair(&b, id).unwrap();
        }
        let left: Vec<&str> = oddities(&b).iter().map(|o| o.id).collect();
        assert_eq!(left, ["hosts-defenses", "exceptions", "hosts-detour"]);
        assert_eq!(b.key(true, POLICIES).unwrap().get_value::<u32, _>("EnableLUA").unwrap(), 1);
        assert_eq!(b.key(true, POLICIES).unwrap().get_value::<u32, _>("DisableRegistryTools").unwrap(), 0);
        assert_eq!(b.key(false, r"Software\Microsoft\Windows\CurrentVersion\Internet Settings").unwrap().get_value::<String, _>("ProxyServer").unwrap(), "127.0.0.1:8080");
        let name = root.file_name().unwrap().to_string_lossy().into_owned();
        winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER).delete_subkey_all(format!(r"Software\Optimiseur-essai\{name}")).unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    /// Le vrai PC, en lecture seule.
    #[test]
    fn the_real_pc_answers() {
        crate::shell::start_com();
        let b = Bases::here();
        let all = shields(&b);
        assert_eq!(all.len(), 4);
        eprintln!("{all:#?}\n{:?}\n{:#?}", antivirus_name(&b), oddities(&b));
        assert!(all[0].state != State::Unknown, "Windows ne dit rien de l'antivirus");
    }
}
