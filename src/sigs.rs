//! Les signatures : ce que les chercheurs en sécurité ont appris des virus déjà rencontrés.
//!
//! Ce sont des règles YARA publiques, celles de ReversingLabs et celles d'Elastic : chacune
//! décrit un virus, un outil d'attaque, un pilote vulnérable ou un certificat volé. Elles
//! voyagent dans le programme, compilées, compressées et brouillées (en clair, un antivirus
//! prendrait l'Optimiseur pour ce qu'il cherche), et sont lues par le moteur `yara-x`.
//! Rien n'est téléchargé : la liste a l'âge de la version installée.

use std::sync::OnceLock;
use std::time::Duration;

/// Règles compilées, compressées puis brouillées : fabriquées par `examples/signatures.rs`.
static PACKED: &[u8] = include_bytes!("../signatures/compile.bin");

/// Nos propres règles, ajoutées aux listes publiques : le faux virus d'essai, inoffensif.
pub const OWN: &str = r#"
rule Essai_Optimiseur {
    strings:
        $marque = "OPTIMISEUR-FAUX-VIRUS-D-ESSAI"
    condition:
        $marque
}
"#;

/// Les textes des licences des deux listes et du moteur qui les lit, à montrer à qui les demande.
pub const LICENCES: [(&str, &str); 3] = [
    ("ReversingLabs YARA Rules (licence MIT)", include_str!("../signatures/LICENCE-ReversingLabs.txt")),
    ("Elastic protections-artifacts (Elastic License 2.0)", include_str!("../signatures/LICENCE-Elastic.txt")),
    ("YARA-X, le moteur qui lit les signatures (licence BSD-3-Clause)", include_str!("../signatures/LICENCE-YARA-X.txt")),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// Programme malveillant reconnu : la signature ne laisse guère de doute.
    Malware,
    /// Reconnu sur des traits plus généraux : sérieux, pas certain.
    Likely,
    /// Signé avec un certificat volé, ou qui a servi à signer des virus.
    Cert,
    /// Outil d'attaque : sert aux pirates comme à ceux qui testent la sécurité.
    Tool,
    /// Logiciel indésirable : publicité, installeurs envahissants.
    Unwanted,
    /// Pilote honnête mais vulnérable : des virus l'apportent avec eux pour désarmer les protections.
    Driver,
    /// Trait faible : ne dit rien tout seul.
    Weak,
    /// Fichier d'essai, inoffensif, fait pour vérifier qu'une analyse réagit.
    Trial,
}

/// Ce qu'une signature a reconnu.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Known {
    pub class: Class,
    /// Ce que c'est, en clair : « rançongiciel WannaCry ».
    pub name: String,
    /// Qui a écrit la règle.
    pub list: &'static str,
}

impl Known {
    /// Suffit à classer le fichier comme dangereux.
    pub fn deadly(&self) -> bool {
        matches!(self.class, Class::Malware | Class::Trial)
    }
}

/// Le genre de menace, tel que les listes l'écrivent, et son nom en français.
const SORTS: [(&str, &str); 16] = [
    ("ransomware", "rançongiciel"),
    ("trojan", "cheval de Troie"),
    ("backdoor", "porte dérobée"),
    ("infostealer", "voleur de mots de passe"),
    ("rootkit", "programme caché dans Windows (rootkit)"),
    ("wiper", "effaceur de disque"),
    ("virus", "virus"),
    ("worm", "ver"),
    ("cryptominer", "mineur de cryptomonnaie"),
    ("downloader", "téléchargeur de virus"),
    ("exploit", "exploitation d'une faille"),
    ("shellcode", "code d'attaque"),
    ("clickfraud", "fraude au clic"),
    ("hacktool", "outil d'attaque"),
    ("pup", "logiciel indésirable"),
    ("pua", "logiciel indésirable"),
];

/// Met des espaces entre les mots collés d'un nom de famille : « BlackCat » reste tel quel, « Generic_Threat » devient lisible.
fn family(parts: &[&str]) -> String {
    parts.iter().filter(|p| !p.is_empty()).copied().collect::<Vec<_>>().join(" ")
}

/// Classe une règle d'après son nom, sa liste et la gravité que son auteur lui donne.
pub fn classify(list: &str, rule: &str, severity: i64) -> Known {
    let parts: Vec<&str> = rule.split('_').collect();
    let low: Vec<String> = parts.iter().map(|p| p.to_lowercase()).collect();
    let label = |sort: &str| SORTS.iter().find(|s| s.0 == sort).map(|s| s.1);
    match list {
        "optimiseur" => Known { class: Class::Trial, name: "faux virus d'essai de l'Optimiseur (inoffensif)".into(), list: "Optimiseur" },
        "elastic" => {
            // « Windows_Trojan_AgentTesla_d3ac2b2f » : système, genre, famille, numéro.
            let sort = low.get(1).map_or("", String::as_str);
            let end = if parts.last().is_some_and(|p| p.len() == 8 && p.bytes().all(|b| b.is_ascii_hexdigit())) { parts.len() - 1 } else { parts.len() };
            let who = family(parts.get(2..end).unwrap_or(&[]));
            let named = |what: &str| if who.is_empty() || who.eq_ignore_ascii_case("generic") { what.to_owned() } else { format!("{what} {who}") };
            let (class, name) = match sort {
                "eicar" => (Class::Trial, "fichier d'essai des antivirus EICAR (inoffensif)".to_owned()),
                "vulndriver" => (Class::Driver, named("pilote vulnérable")),
                "hacktool" => (Class::Tool, named("outil d'attaque")),
                "pup" => (Class::Unwanted, named("logiciel indésirable")),
                "remoteadmin" => (Class::Weak, named("outil de prise en main à distance")),
                "packer" => (Class::Weak, named("emballage qui cache le contenu")),
                "attacksimulation" => (Class::Weak, named("outil de simulation d'attaque")),
                "generic" if low.get(2).is_some_and(|p| p == "malcert") => (Class::Cert, "certificat utilisé pour signer des virus".to_owned()),
                "generic" => (if severity >= 80 { Class::Malware } else { Class::Likely }, "traits de programme malveillant".to_owned()),
                other => {
                    let what = label(other).unwrap_or("programme malveillant");
                    let class = match severity {
                        80.. => Class::Malware,
                        50.. => Class::Likely,
                        _ => Class::Weak,
                    };
                    (class, named(what))
                }
            };
            Known { class, name, list: "Elastic" }
        }
        _ => {
            // « cert_blocklist_… », ou « Win32_Ransomware_WannaCry », « ByteCode_MSIL_Backdoor_AgentRacoon ».
            if low.first().is_some_and(|p| p == "cert") {
                return Known { class: Class::Cert, name: "certificat volé ou utilisé pour signer des virus".into(), list: "ReversingLabs" };
            }
            let at = low.iter().position(|p| label(p).is_some());
            let what = at.and_then(|i| label(&low[i])).unwrap_or("programme malveillant");
            let who = family(at.and_then(|i| parts.get(i + 1..)).unwrap_or(&[]));
            let class = if at.is_some_and(|i| low[i] == "pua") { Class::Unwanted } else { Class::Malware };
            Known { class, name: if who.is_empty() { what.to_owned() } else { format!("{what} {who}") }, list: "ReversingLabs" }
        }
    }
}

struct Book {
    rules: yara_x::Rules,
    count: usize,
}

fn book() -> Option<&'static Book> {
    static BOOK: OnceLock<Option<Book>> = OnceLock::new();
    BOOK.get_or_init(|| {
        let plain = miniz_oxide::inflate::decompress_to_vec_zlib(&crate::marks::reveal(PACKED)).ok()?;
        let rules = yara_x::Rules::deserialize(&plain).ok()?;
        let count = rules.iter().count();
        Some(Book { rules, count })
    })
    .as_ref()
}

/// Nombre de signatures chargées. Zéro : la liste n'a pas pu être lue.
pub fn count() -> usize {
    book().map_or(0, |b| b.count)
}

/// Identité de la liste : change avec elle. La mémoire des fichiers déjà jugés ne vaut que pour elle.
pub fn version() -> u32 {
    static VERSION: OnceLock<u32> = OnceLock::new();
    *VERSION.get_or_init(|| PACKED.iter().fold(0x811C_9DC5u32, |h, b| (h ^ *b as u32).wrapping_mul(0x0100_0193)))
}

/// Compile des règles YARA. Sert à fabriquer la liste, et aux essais.
pub fn compile(sources: &[(&str, &str)]) -> Result<Vec<u8>, String> {
    let mut compiler = yara_x::Compiler::new();
    for (list, text) in sources {
        compiler.new_namespace(list);
        compiler.add_source(*text).map_err(|e| e.to_string())?;
    }
    compiler.build().serialize().map_err(|e| e.to_string())
}

/// Un lecteur de signatures. Un par fil de travail : il garde ses outils d'un fichier à l'autre.
pub struct Reader(yara_x::Scanner<'static>);

// Un lecteur n'est utilisé que par un fil à la fois.
unsafe impl Send for Reader {}

impl Reader {
    /// `None` : la liste de signatures n'a pas pu être chargée.
    pub fn open() -> Option<Reader> {
        let mut scanner = yara_x::Scanner::new(&book()?.rules);
        // Une règle qui ne demande que « présent ou non » s'arrête à la première occurrence.
        scanner.fast_scan(true).max_matches_per_pattern(10_000).set_timeout(Duration::from_secs(15));
        Some(Reader(scanner))
    }

    /// Ce que les signatures reconnaissent dans ces octets. `None` : l'examen a pris trop de temps.
    pub fn read(&mut self, data: &[u8]) -> Option<Vec<Known>> {
        let results = self.0.scan(data).ok()?;
        let mut out: Vec<Known> = Vec::new();
        for rule in results.matching_rules() {
            let severity = rule.metadata().into_iter().find_map(|(name, value)| match value {
                yara_x::MetaValue::Integer(n) if name == "severity" => Some(n),
                _ => None,
            });
            let known = classify(rule.namespace(), rule.identifier(), severity.unwrap_or(100));
            if !out.contains(&known) {
                out.push(known);
            }
        }
        // Le plus grave d'abord.
        out.sort_by_key(|k| match k.class {
            Class::Malware => 0,
            Class::Trial => 1,
            Class::Cert => 2,
            Class::Likely => 3,
            Class::Tool => 4,
            Class::Unwanted => 5,
            Class::Driver => 6,
            Class::Weak => 7,
        });
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_names_become_plain_words() {
        let k = |list, rule, severity| classify(list, rule, severity);
        assert_eq!(k("elastic", "Windows_Trojan_AgentTesla_d3ac2b2f", 100), Known { class: Class::Malware, name: "cheval de Troie AgentTesla".into(), list: "Elastic" });
        assert_eq!(k("elastic", "Multi_Ransomware_BlackCat_aaf312c3", 100).name, "rançongiciel BlackCat");
        assert_eq!(k("elastic", "Windows_Trojan_Generic_a681f24a", 50), Known { class: Class::Likely, name: "cheval de Troie".into(), list: "Elastic" });
        assert_eq!(k("elastic", "Windows_VulnDriver_360Hvm64_bf27076b", 50).class, Class::Driver);
        assert_eq!(k("elastic", "Windows_Hacktool_Mimikatz_1388212a", 100), Known { class: Class::Tool, name: "outil d'attaque Mimikatz".into(), list: "Elastic" });
        assert_eq!(k("elastic", "Windows_Generic_MalCert_ec4381c9", 50).class, Class::Cert);
        assert_eq!(k("elastic", "Windows_Generic_Threat_ec4381c9", 50).class, Class::Likely);
        assert_eq!(k("elastic", "Windows_Exploit_CVE_2022_38028_31fdb122", 100).name, "exploitation d'une faille CVE 2022 38028");
        assert_eq!(k("reversinglabs", "Win32_Ransomware_Wannacry", 100), Known { class: Class::Malware, name: "rançongiciel Wannacry".into(), list: "ReversingLabs" });
        assert_eq!(k("reversinglabs", "ByteCode_MSIL_Backdoor_AgentRacoon", 100).name, "porte dérobée AgentRacoon");
        assert_eq!(k("reversinglabs", "cert_blocklist_05e2e6a4cd09ea54d665b075fe22A256", 100).class, Class::Cert);
        assert_eq!(k("reversinglabs", "Win32_PUA_Domaiq", 100), Known { class: Class::Unwanted, name: "logiciel indésirable Domaiq".into(), list: "ReversingLabs" });
        assert!(k("optimiseur", "Essai_Optimiseur", 100).deadly() && !k("elastic", "Windows_Hacktool_X_00000000", 100).deadly());
    }

    #[test]
    fn the_embedded_list_loads_and_knows_its_trial_marker() {
        assert!(count() > 3000, "{} signatures", count());
        let mut reader = Reader::open().expect("liste lisible");
        assert_eq!(reader.read(b"un fichier banal, sans rien de particulier").unwrap(), []);
        let mut bad = vec![7u8; 5000];
        bad.extend_from_slice(crate::engine::FAKE);
        let found = reader.read(&bad).unwrap();
        assert_eq!(found.len(), 1);
        assert!(found[0].class == Class::Trial && found[0].deadly(), "{found:?}");
        // Le même lecteur sert pour le fichier suivant, sans rien garder du précédent.
        assert_eq!(reader.read(b"MZ rien").unwrap(), []);
        assert_ne!(version(), 0);
    }

    /// Les programmes de Windows ne sont reconnus par aucune signature.
    #[test]
    fn windows_own_programs_are_not_recognised() {
        let mut reader = Reader::open().unwrap();
        let windows = std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap());
        for name in ["explorer.exe", r"System32\notepad.exe", r"System32\cmd.exe", r"System32\kernel32.dll", r"System32\drivers\ntfs.sys"] {
            let data = std::fs::read(windows.join(name)).unwrap();
            assert_eq!(reader.read(&data).unwrap(), [], "{name}");
        }
    }
}
