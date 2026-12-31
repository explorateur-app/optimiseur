//! Lecture d'un programme Windows (format PE), sans jamais l'exécuter : ses morceaux, ce
//! qu'il importe, et les signes qu'il a été compressé ou gonflé pour passer sous les antivirus.
//!
//! Tout fichier peut mentir : chaque lecture vérifie qu'elle reste dans les octets reçus.

/// Fonctions surveillées dans les imports : écrire dans un autre programme (la première), y
/// lancer du code (les sept suivantes), écouter le clavier (les quatre dernières). Brouillées
/// dans le programme : en clair, cette liste ferait passer l'Optimiseur pour ce qu'il cherche.
fn watched() -> [&'static str; 12] {
    use crate::word;
    [
        word!("WriteProcessMemory"),
        word!("CreateRemoteThread"),
        word!("CreateRemoteThreadEx"),
        word!("NtCreateThreadEx"),
        word!("QueueUserAPC"),
        word!("SetThreadContext"),
        word!("NtUnmapViewOfSection"),
        word!("ZwUnmapViewOfSection"),
        word!("SetWindowsHookExA"),
        word!("SetWindowsHookExW"),
        word!("GetAsyncKeyState"),
        word!("GetKeyboardState"),
    ]
}

/// Noms de morceaux laissés par les outils qui compressent ou chiffrent un programme.
const PACKERS: [(&str, &str); 14] = [
    ("upx", "UPX"),
    (".aspack", "ASPack"),
    (".adata", "ASPack"),
    (".themida", "Themida"),
    (".winlice", "WinLicense"),
    (".vmp", "VMProtect"),
    (".enigma", "Enigma"),
    (".petite", "Petite"),
    (".mpress", "MPRESS"),
    ("mew", "MEW"),
    (".nsp", "NsPack"),
    ("pec2", "PECompact"),
    (".spack", "Simple Pack"),
    (".svkp", "SVK Protector"),
];

#[derive(Clone, Debug, PartialEq)]
pub struct Section {
    pub name: String,
    /// Place dans le fichier.
    pub at: u64,
    pub size: u64,
    pub code: bool,
    pub writable: bool,
    /// Désordre des octets, de 0 à 8. À partir de 7,6 : compressé ou chiffré.
    pub entropy: f32,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Pe {
    pub dll: bool,
    /// Pilote : il tourne dans le cœur de Windows.
    pub driver: bool,
    pub dotnet: bool,
    /// Une signature est rangée dans le fichier. Sa validité se vérifie ailleurs.
    pub signed: bool,
    pub sections: Vec<Section>,
    /// Bibliothèques importées, en minuscules.
    pub libraries: Vec<String>,
    pub functions: usize,
    watched: u16,
    /// Octets ajoutés après le programme, signature non comprise.
    pub overlay: u64,
    /// Désordre de ces octets, si le début du fichier en contient assez pour le dire.
    pub overlay_entropy: Option<f32>,
}

fn u16_at(d: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(d.get(at..at.checked_add(2)?)?.try_into().ok()?))
}

fn u32_at(d: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(d.get(at..at.checked_add(4)?)?.try_into().ok()?))
}

fn u64_at(d: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(d.get(at..at.checked_add(8)?)?.try_into().ok()?))
}

/// Texte terminé par un zéro, court et lisible.
fn text_at(d: &[u8], at: usize, most: usize) -> Option<&str> {
    let rest = d.get(at..)?;
    let end = rest.iter().take(most + 1).position(|&c| c == 0)?;
    let s = std::str::from_utf8(&rest[..end]).ok()?;
    (!s.is_empty() && s.bytes().all(|c| c.is_ascii_graphic())).then_some(s)
}

/// Désordre des octets : 0 pour un seul octet répété, 8 pour du hasard.
pub fn entropy(data: &[u8]) -> f32 {
    if data.is_empty() {
        return 0.0;
    }
    let mut seen = [0u32; 256];
    data.iter().for_each(|&b| seen[b as usize] += 1);
    let n = data.len() as f32;
    seen.iter().filter(|&&c| c > 0).map(|&c| c as f32 / n).map(|p| -p * p.log2()).sum()
}

/// Désordre d'une zone, mesuré sur des prélèvements répartis : assez pour juger, même sur un gros fichier.
fn sampled(d: &[u8], at: u64, size: u64) -> Option<f32> {
    const PIECE: usize = 64 * 1024;
    const PIECES: usize = 16;
    let from = usize::try_from(at).ok()?.min(d.len());
    let part = &d[from..from.saturating_add(usize::try_from(size).ok()?).min(d.len())];
    if part.len() <= PIECE * PIECES {
        return (!part.is_empty()).then(|| entropy(part));
    }
    let step = (part.len() - PIECE) / (PIECES - 1);
    let mut all = Vec::with_capacity(PIECE * PIECES);
    (0..PIECES).for_each(|i| all.extend_from_slice(&part[i * step..i * step + PIECE]));
    Some(entropy(&all))
}

/// Le début d'un fichier est-il celui d'un programme Windows ?
pub fn is_program(head: &[u8]) -> bool {
    let Some(at) = u32_at(head, 0x3C).map(|a| a as usize) else { return false };
    head.starts_with(b"MZ") && (at >= head.len() || head.get(at..at + 4) == Some(b"PE\0\0"))
}

struct Raw {
    va: u32,
    span: u32,
    at: u32,
    size: u32,
}

/// Place dans le fichier d'une adresse du programme une fois chargé.
fn offset(sections: &[Raw], rva: u32) -> Option<usize> {
    let s = sections.iter().find(|s| rva >= s.va && rva - s.va < s.span.max(s.size))?;
    (rva - s.va < s.size).then(|| (s.at as usize).checked_add((rva - s.va) as usize)).flatten()
}

/// Lit un programme. `d` peut n'être que le début du fichier, `file_size` est sa vraie taille.
pub fn parse(d: &[u8], file_size: u64) -> Option<Pe> {
    if !d.starts_with(b"MZ") {
        return None;
    }
    let pe = u32_at(d, 0x3C)? as usize;
    if d.get(pe..pe.checked_add(4)?)? != b"PE\0\0" {
        return None;
    }
    let count = u16_at(d, pe + 6)? as usize;
    let optional = pe + 24;
    let traits = u16_at(d, pe + 22)?;
    let wide = match u16_at(d, optional)? {
        0x10b => false,
        0x20b => true,
        _ => return None,
    };
    let dirs = optional + if wide { 112 } else { 96 };
    let known = u32_at(d, dirs - 4)?.min(16) as usize;
    let dir = |i: usize| (i < known).then(|| Some((u32_at(d, dirs + i * 8)?, u32_at(d, dirs + i * 8 + 4)?))).flatten().filter(|d| d.0 != 0 && d.1 != 0);
    let table = optional + u16_at(d, pe + 20)? as usize;
    if count == 0 || count > 96 {
        return None;
    }
    let mut raws = Vec::with_capacity(count);
    let mut out = Pe { dll: traits & 0x2000 != 0, driver: u16_at(d, optional + 68)? == 1, dotnet: dir(14).is_some(), ..Default::default() };
    let mut end = 0u64;
    for i in 0..count {
        let at = table + i * 40;
        let name = d.get(at..at + 8)?;
        let name = String::from_utf8_lossy(&name[..name.iter().position(|&c| c == 0).unwrap_or(8)]).into_owned();
        let raw = Raw { span: u32_at(d, at + 8)?, va: u32_at(d, at + 12)?, size: u32_at(d, at + 16)?, at: u32_at(d, at + 20)? };
        let flags = u32_at(d, at + 36)?;
        let code = flags & 0x2000_0020 != 0;
        if raw.size > 0 {
            end = end.max(raw.at as u64 + raw.size as u64);
        }
        let entropy = if code { sampled(d, raw.at as u64, raw.size as u64).unwrap_or(0.0) } else { 0.0 };
        out.sections.push(Section { name, at: raw.at as u64, size: raw.size as u64, code, writable: flags & 0x8000_0000 != 0, entropy });
        raws.push(raw);
    }
    // La signature est rangée tout au bout : elle ne compte pas dans les octets ajoutés.
    let signature = dir(4).map(|(at, size)| (at as u64, size as u64));
    out.signed = signature.is_some();
    let last = signature.filter(|s| s.0 >= end).map_or(file_size, |s| s.0.min(file_size));
    out.overlay = last.saturating_sub(end);
    if out.overlay >= 1 << 20 {
        out.overlay_entropy = sampled(d, end, out.overlay.min((d.len() as u64).saturating_sub(end))).filter(|_| (d.len() as u64) > end + (1 << 20));
    }
    if let Some((rva, _)) = dir(1) {
        imports(d, &raws, rva, wide, &mut out);
    }
    Some(out)
}

fn imports(d: &[u8], raws: &[Raw], rva: u32, wide: bool, out: &mut Pe) -> Option<()> {
    let start = offset(raws, rva)?;
    let watched = watched();
    for i in 0..256 {
        let at = start + i * 20;
        let (lookup, name, first) = (u32_at(d, at)?, u32_at(d, at + 12)?, u32_at(d, at + 16)?);
        if name == 0 && first == 0 {
            break;
        }
        if let Some(n) = offset(raws, name).and_then(|n| text_at(d, n, 96)) {
            out.libraries.push(n.to_ascii_lowercase());
        }
        let Some(mut thunk) = offset(raws, if lookup != 0 { lookup } else { first }) else { continue };
        for _ in 0..4096 {
            let (value, high) = if wide { (u64_at(d, thunk), 1u64 << 63) } else { (u32_at(d, thunk).map(u64::from), 1 << 31) };
            let Some(value) = value.filter(|v| *v != 0) else { break };
            thunk += if wide { 8 } else { 4 };
            out.functions += 1;
            if value & high != 0 || out.functions > 20_000 {
                continue;
            }
            let Some(name) = offset(raws, value as u32).and_then(|n| text_at(d, n + 2, 64)) else { continue };
            if let Some(w) = watched.iter().position(|w| *w == name) {
                out.watched |= 1 << w;
            }
        }
    }
    Some(())
}

impl Pe {
    /// Importe-t-il la fonction surveillée de ce rang ?
    fn uses(&self, rank: usize) -> bool {
        self.watched & (1 << rank) != 0
    }

    /// Sait écrire dans un autre programme et y lancer du code.
    pub fn injects(&self) -> bool {
        self.uses(0) && (1..8).any(|rank| self.uses(rank))
    }

    /// Sait écouter le clavier même quand il n'a pas la main.
    pub fn listens_to_keys(&self) -> bool {
        (self.uses(8) || self.uses(9)) && (self.uses(10) || self.uses(11))
    }

    /// Nom de l'outil qui a compressé ou chiffré ce programme, ou une description de ce qui le trahit.
    pub fn packed(&self) -> Option<&'static str> {
        for s in &self.sections {
            let low = s.name.to_ascii_lowercase();
            if let Some(p) = PACKERS.iter().find(|p| low.starts_with(p.0)) {
                return Some(p.1);
            }
        }
        // Du code plein de tables (conversions de caractères, calculs) monte jusqu'à 7,5 sans
        // rien cacher. Et un programme .NET range ses ressources avec son code : compressées,
        // comme le font d'innombrables logiciels honnêtes, elles y mettent le même désordre
        // qu'un chiffrement.
        if !self.dotnet && self.sections.iter().any(|s| s.code && s.size >= 32 * 1024 && s.entropy >= 7.6) {
            return Some("contenu chiffré");
        }
        // Un programme qui n'importe presque rien se déballe lui-même au lancement.
        let code = self.sections.iter().any(|s| s.code && s.size >= 16 * 1024);
        (code && !self.dotnet && !self.dll && !self.driver && self.libraries.len() <= 2 && self.functions > 0 && self.functions <= 6).then_some("déballage au lancement")
    }

    /// Gonflé avec du vide pour dépasser la taille que les antivirus acceptent d'analyser.
    pub fn inflated(&self, file_size: u64) -> bool {
        file_size >= 50 << 20 && self.overlay >= file_size / 4 * 3 && self.overlay_entropy.is_some_and(|e| e < 0.5)
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// Fabrique un petit programme 64 bits : des morceaux, et une table d'imports dans le dernier.
    pub fn build(sections: &[(&str, Vec<u8>, bool)], imports: &[(&str, &[&str])], dll: bool) -> Vec<u8> {
        const ALIGN: usize = 0x200;
        let pad = |v: &mut Vec<u8>| v.resize(v.len().div_ceil(ALIGN) * ALIGN, 0);
        let count = sections.len() + 1;
        let mut d = vec![0u8; 0x80];
        d[..2].copy_from_slice(b"MZ");
        d[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        d.extend_from_slice(b"PE\0\0");
        d.extend_from_slice(&0x8664u16.to_le_bytes());
        d.extend_from_slice(&(count as u16).to_le_bytes());
        d.extend_from_slice(&[0; 12]);
        d.extend_from_slice(&240u16.to_le_bytes());
        d.extend_from_slice(&(if dll { 0x2022u16 } else { 0x22 }).to_le_bytes());
        let optional = d.len();
        d.resize(optional + 240, 0);
        d[optional..optional + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        d[optional + 68..optional + 70].copy_from_slice(&2u16.to_le_bytes());
        d[optional + 108..optional + 112].copy_from_slice(&16u32.to_le_bytes());
        let table = d.len();
        d.resize(table + count * 40, 0);
        pad(&mut d);
        // Les imports : descripteurs, puis noms, puis listes de fonctions.
        let room = |len: usize| (len.max(1).div_ceil(0x1000) * 0x1000) as u32;
        let va = 0x1000 + sections.iter().map(|s| room(s.1.len())).sum::<u32>();
        let mut blob = vec![0u8; (imports.len() + 1) * 20];
        for (i, (lib, names)) in imports.iter().enumerate() {
            let name_at = blob.len() as u32;
            blob.extend_from_slice(lib.as_bytes());
            blob.push(0);
            let mut hints = Vec::new();
            for n in *names {
                hints.push(blob.len() as u32);
                blob.extend_from_slice(&[0, 0]);
                blob.extend_from_slice(n.as_bytes());
                blob.push(0);
            }
            blob.resize(blob.len().div_ceil(8) * 8, 0);
            let thunks = blob.len() as u32;
            hints.iter().for_each(|h| blob.extend_from_slice(&((va + h) as u64).to_le_bytes()));
            blob.extend_from_slice(&[0; 8]);
            blob[i * 20..i * 20 + 4].copy_from_slice(&(va + thunks).to_le_bytes());
            blob[i * 20 + 12..i * 20 + 16].copy_from_slice(&(va + name_at).to_le_bytes());
            blob[i * 20 + 16..i * 20 + 20].copy_from_slice(&(va + thunks).to_le_bytes());
        }
        let mut all: Vec<(&str, Vec<u8>, bool)> = sections.to_vec();
        all.push((".idata", blob, false));
        let mut place = 0x1000u32;
        for (i, (name, data, code)) in all.iter().enumerate() {
            let at = d.len();
            let s = table + i * 40;
            d[s..s + name.len()].copy_from_slice(name.as_bytes());
            d[s + 8..s + 12].copy_from_slice(&(data.len() as u32).to_le_bytes());
            d[s + 12..s + 16].copy_from_slice(&place.to_le_bytes());
            place += room(data.len());
            d[s + 16..s + 20].copy_from_slice(&(data.len().div_ceil(ALIGN) as u32 * ALIGN as u32).to_le_bytes());
            d[s + 20..s + 24].copy_from_slice(&(at as u32).to_le_bytes());
            d[s + 36..s + 40].copy_from_slice(&(if *code { 0x6000_0020u32 } else { 0x4000_0040 }).to_le_bytes());
            d.extend_from_slice(data);
            pad(&mut d);
        }
        if !imports.is_empty() {
            d[optional + 112 + 8..optional + 112 + 12].copy_from_slice(&va.to_le_bytes());
            d[optional + 112 + 12..optional + 112 + 16].copy_from_slice(&40u32.to_le_bytes());
        }
        d
    }

    /// Octets au hasard, toujours les mêmes d'un essai à l'autre.
    pub fn noise(len: usize, mut seed: u64) -> Vec<u8> {
        (0..len)
            .map(|_| {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                (seed >> 33) as u8
            })
            .collect()
    }

    pub fn plain() -> Vec<u8> {
        let code: Vec<u8> = (0..40_000).map(|i| [0x48, 0x89, 0xC3, 0x90][i % 4]).collect();
        let names: Vec<&str> = vec!["CreateFileW", "ReadFile", "CloseHandle", "GetLastError", "ExitProcess", "GetModuleHandleW", "Sleep", "WriteFile"];
        build(&[(".text", code, true)], &[("KERNEL32.dll", &names), ("USER32.dll", &["MessageBoxW"])], false)
    }

    #[test]
    fn reads_what_a_program_is_made_of() {
        let d = plain();
        assert!(is_program(&d) && is_program(&d[..64]) && !is_program(b"MZ pas un programme") && !is_program(b"PK\x03\x04"));
        let p = parse(&d, d.len() as u64).unwrap();
        assert_eq!(p.sections.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), [".text", ".idata"]);
        assert_eq!(p.libraries, ["kernel32.dll", "user32.dll"]);
        assert_eq!((p.functions, p.dll, p.dotnet, p.signed, p.overlay), (9, false, false, false, 0));
        assert!(p.sections[0].code && p.sections[0].entropy < 3.0 && !p.sections[1].code);
        assert!(p.packed().is_none() && !p.injects() && !p.listens_to_keys() && !p.inflated(d.len() as u64));
        assert!(parse(&build(&[], &[], true), 0).unwrap().dll);
    }

    #[test]
    fn spots_what_hides_or_spies() {
        let kernel: &[&str] = &["LoadLibraryA", "GetProcAddress"];
        let upx = build(&[("UPX0", vec![0; 600], true), ("UPX1", noise(40_000, 1), true)], &[("KERNEL32.dll", kernel)], false);
        assert_eq!(parse(&upx, upx.len() as u64).unwrap().packed(), Some("UPX"));
        let sealed = build(&[(".text", noise(60_000, 2), true)], &[("KERNEL32.dll", &["a", "b", "c", "d", "e", "f", "g", "h"])], false);
        assert_eq!(parse(&sealed, sealed.len() as u64).unwrap().packed(), Some("contenu chiffré"));
        let stub = build(&[(".text", vec![0x90; 20_000], true)], &[("KERNEL32.dll", kernel)], false);
        assert_eq!(parse(&stub, stub.len() as u64).unwrap().packed(), Some("déballage au lancement"));
        let spy = build(&[(".text", vec![0x90; 20_000], true)], &[("KERNEL32.dll", &["WriteProcessMemory", "CreateRemoteThread", "OpenProcess", "VirtualAllocEx", "a", "b", "c"]), ("USER32.dll", &["SetWindowsHookExW", "GetAsyncKeyState"])], false);
        let p = parse(&spy, spy.len() as u64).unwrap();
        assert!(p.injects() && p.listens_to_keys() && p.packed().is_none());
        // Un programme de 3 Mo suivi de 97 Mo de zéros : seul le début est lu.
        let mut fat = plain();
        fat.resize(3 << 20, 0);
        let p = parse(&fat, 100 << 20).unwrap();
        assert!(p.overlay > 90 << 20 && p.inflated(100 << 20) && !p.inflated(40 << 20));
        // Un installeur : beaucoup d'octets ajoutés, mais compressés.
        let mut setup = plain();
        setup.extend(noise(3 << 20, 3));
        assert!(!parse(&setup, 100 << 20).unwrap().inflated(100 << 20));
    }

    #[test]
    fn real_programs_and_broken_ones() {
        let windows = std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap());
        for name in ["explorer.exe", r"System32\notepad.exe", r"System32\kernel32.dll", r"System32\drivers\ntfs.sys"] {
            let d = std::fs::read(windows.join(name)).unwrap();
            let p = parse(&d, d.len() as u64).unwrap();
            assert!(p.sections.iter().any(|s| s.code && s.entropy > 4.0 && s.entropy < 7.2), "{name} {:?}", p.sections);
            assert!(p.packed().is_none() && !p.inflated(d.len() as u64) && p.functions > 10, "{name}");
            assert_eq!((p.dll, p.driver), (name.ends_with("dll"), name.ends_with("sys")), "{name}");
            // Seul le début du fichier : rien ne casse, et le résultat reste sensé.
            assert!(parse(&d[..d.len().min(4096)], d.len() as u64).is_some_and(|p| !p.sections.is_empty()));
        }
        // Un fichier abîmé ou piégé ne doit jamais faire planter la lecture.
        let good = plain();
        let mut seed = 7u64;
        for round in 0..4000 {
            let mut d = good.clone();
            for _ in 0..1 + round % 6 {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                let at = (seed >> 20) as usize % 0x400.min(d.len());
                d[at] = (seed >> 50) as u8;
            }
            d.truncate(64 + (seed >> 12) as usize % d.len());
            let _ = parse(&d, d.len() as u64).map(|p| (p.packed(), p.injects(), p.inflated(1 << 30)));
        }
        assert!(parse(b"", 0).is_none() && parse(&[0x4D, 0x5A], 2).is_none());
    }
}
