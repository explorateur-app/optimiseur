//! Lecture d'une archive zip, et de tout ce qui en est une (jar, documents Office récents),
//! à partir des octets déjà lus : la liste de ce qu'elle contient, puis le contenu des
//! fichiers qui peuvent porter du code. Rien n'est jamais écrit sur le disque.

/// Les octets connus d'un fichier : son début, et sa fin s'il est trop gros pour être lu en entier.
#[derive(Clone, Copy)]
pub struct View<'a> {
    pub head: &'a [u8],
    pub tail: &'a [u8],
    /// Taille du fichier entier.
    pub size: u64,
}

fn u16_at(d: &[u8], at: usize) -> Option<u16> {
    d.get(at..at.checked_add(2)?).map(|b| u16::from_le_bytes([b[0], b[1]]))
}

fn u32_at(d: &[u8], at: usize) -> Option<u32> {
    d.get(at..at.checked_add(4)?).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn u64_at(d: &[u8], at: usize) -> Option<u64> {
    d.get(at..at.checked_add(8)?).map(|b| u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
}

impl<'a> View<'a> {
    /// Un fichier lu en entier.
    pub fn whole(data: &'a [u8]) -> View<'a> {
        View { head: data, tail: &[], size: data.len() as u64 }
    }

    /// Où commence la fin lue, dans le fichier.
    fn tail_start(&self) -> u64 {
        self.size.saturating_sub(self.tail.len() as u64)
    }

    /// `len` octets à partir de `at`, s'ils ont tous été lus.
    fn get(&self, at: u64, len: usize) -> Option<&'a [u8]> {
        self.prefix(at, len as u64).filter(|s| s.len() == len)
    }

    /// Ce qui a été lu des `len` octets qui commencent à `at` : tout, ou seulement le début.
    fn prefix(&self, at: u64, len: u64) -> Option<&'a [u8]> {
        let (part, start) = if at < self.head.len() as u64 {
            (self.head, 0)
        } else if !self.tail.is_empty() && at >= self.tail_start() {
            (self.tail, self.tail_start())
        } else {
            return None;
        };
        let from = (at - start) as usize;
        let to = (from as u64).saturating_add(len).min(part.len() as u64) as usize;
        part.get(from..to)
    }

    /// Les derniers octets du fichier, et leur place dans celui-ci.
    fn end(&self) -> Option<(&'a [u8], u64)> {
        if !self.tail.is_empty() {
            Some((self.tail, self.tail_start()))
        } else if self.head.len() as u64 == self.size {
            Some((self.head, 0))
        } else {
            None
        }
    }
}

/// Un fichier rangé dans l'archive.
#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    pub name: String,
    /// Taille une fois déballé.
    pub size: u64,
    packed: u64,
    method: u16,
    /// Protégé par un mot de passe.
    pub locked: bool,
    offset: u64,
}

impl Entry {
    pub fn is_dir(&self) -> bool {
        self.name.ends_with(['/', '\\'])
    }

    /// Le nom sans les dossiers.
    pub fn short(&self) -> &str {
        self.name.trim_end_matches(['/', '\\']).rsplit(['/', '\\']).next().unwrap_or(&self.name)
    }
}

/// Au-delà, la liste est coupée : assez pour les plus grosses archives Java.
const MOST: usize = 30_000;

/// La liste de ce qu'une archive contient. `None` : ce n'est pas une archive zip lisible.
pub fn list(view: View) -> Option<Vec<Entry>> {
    let (end, base) = view.end()?;
    // La fin de la liste se trouve dans les 64 derniers Ko, commentaire compris.
    let last = end.len().checked_sub(22)?;
    let at = (last.saturating_sub(65_535)..=last).rev().find(|&i| end[i..].starts_with(b"PK\x05\x06"))?;
    let mut size = u32_at(end, at + 12)? as u64;
    let mut start = u32_at(end, at + 16)? as u64;
    // La liste est rangée juste avant sa fin : si l'archive suit autre chose (un programme qui
    // se déballe tout seul), tout est décalé d'autant.
    let mut shift = (base + at as u64).checked_sub(size).and_then(|real| real.checked_sub(start)).unwrap_or(0);
    // Grande archive : les vraies valeurs sont dans un en-tête étendu, annoncé juste avant.
    if (size == 0xFFFF_FFFF || start == 0xFFFF_FFFF || u16_at(end, at + 10)? == 0xFFFF)
        && let Some(locator) = at.checked_sub(20).filter(|&l| end[l..].starts_with(b"PK\x06\x07"))
        && let Some(record) = u64_at(end, locator + 8).and_then(|wide| view.get(wide, 56)).filter(|r| r.starts_with(b"PK\x06\x06"))
    {
        size = u64_at(record, 40)?;
        start = u64_at(record, 48)?;
        shift = 0;
    }
    let listing = match view.get(start + shift, usize::try_from(size).ok()?) {
        Some(all) => all,
        // Liste trop longue pour la partie lue : ce qu'on en a, à partir du premier fichier entier.
        None => {
            let known = &end[..at];
            &known[known.windows(4).position(|w| w == b"PK\x01\x02")?..]
        }
    };
    let mut entries = Vec::new();
    let mut i = 0;
    while entries.len() < MOST && listing.get(i..i + 4).is_some_and(|s| s == b"PK\x01\x02") {
        let field = |at: usize| u32_at(listing, i + at).map(u64::from);
        let (Some(flags), Some(method), Some(mut packed), Some(mut size), Some(mut offset)) = (u16_at(listing, i + 8), u16_at(listing, i + 10), field(20), field(24), field(42)) else { break };
        let (Some(n), Some(m), Some(k)) = (u16_at(listing, i + 28), u16_at(listing, i + 30), u16_at(listing, i + 32)) else { break };
        let (n, m, k) = (n as usize, m as usize, k as usize);
        let (Some(name), Some(extra)) = (listing.get(i + 46..i + 46 + n), listing.get(i + 46 + n..i + 46 + n + m)) else { break };
        // Champ étendu : les valeurs qui ne tiennent pas sur 32 bits, dans cet ordre.
        let mut e = 0;
        while let (Some(id), Some(len)) = (u16_at(extra, e), u16_at(extra, e + 2)) {
            if id == 1 {
                let mut at = e + 4;
                for value in [&mut size, &mut packed, &mut offset] {
                    if *value == 0xFFFF_FFFF
                        && let Some(wide) = u64_at(extra, at)
                    {
                        *value = wide;
                        at += 8;
                    }
                }
            }
            e += 4 + len as usize;
        }
        entries.push(Entry { name: String::from_utf8_lossy(name).into_owned(), size, packed, method, locked: flags & 1 != 0, offset: offset.saturating_add(shift) });
        i += 46 + n + m + k;
    }
    Some(entries)
}

/// Le contenu d'un fichier de l'archive, ou son début : au plus `most` octets. `None` : pas
/// lisible (protégé, compression inconnue, rangé hors de la partie lue).
pub fn open(view: View, e: &Entry, most: usize) -> Option<Vec<u8>> {
    if e.locked {
        return None;
    }
    let local = view.get(e.offset, 30).filter(|l| l.starts_with(b"PK\x03\x04"))?;
    let at = e.offset.checked_add(30 + u16_at(local, 26)? as u64 + u16_at(local, 28)? as u64)?;
    let packed = view.prefix(at, e.packed)?;
    match e.method {
        0 => Some(packed[..packed.len().min(most)].to_vec()),
        8 => match miniz_oxide::inflate::decompress_to_vec_with_limit(packed, most) {
            Ok(out) => Some(out),
            // Plus gros que la limite, ou coupé par la fin de la partie lue : le début suffit.
            Err(e) if !e.output.is_empty() => Some(e.output),
            Err(_) => None,
        },
        _ => None,
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// Fabrique une archive en mémoire. Chaque fichier : nom, contenu, protégé ou non.
    pub fn pack(files: &[(&str, &[u8], bool)]) -> Vec<u8> {
        let (mut out, mut listing) = (Vec::new(), Vec::new());
        for (i, (name, data, locked)) in files.iter().enumerate() {
            // Un fichier sur deux est rangé tel quel, l'autre compressé.
            let (method, packed) = if i % 2 == 0 { (8u16, miniz_oxide::deflate::compress_to_vec(data, 6)) } else { (0, data.to_vec()) };
            let offset = out.len() as u32;
            let mut common = Vec::new();
            common.extend_from_slice(&20u16.to_le_bytes());
            common.extend_from_slice(&(if *locked { 1u16 } else { 0 }).to_le_bytes());
            common.extend_from_slice(&method.to_le_bytes());
            common.extend_from_slice(&[0; 8]);
            common.extend_from_slice(&(packed.len() as u32).to_le_bytes());
            common.extend_from_slice(&(data.len() as u32).to_le_bytes());
            common.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(b"PK\x03\x04");
            out.extend_from_slice(&common);
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(&packed);
            listing.extend_from_slice(b"PK\x01\x02");
            listing.extend_from_slice(&20u16.to_le_bytes());
            listing.extend_from_slice(&common);
            listing.extend_from_slice(&[0; 12]);
            listing.extend_from_slice(&offset.to_le_bytes());
            listing.extend_from_slice(name.as_bytes());
        }
        let start = out.len() as u32;
        out.extend_from_slice(&listing);
        out.extend_from_slice(b"PK\x05\x06\0\0\0\0");
        out.extend_from_slice(&(files.len() as u16).to_le_bytes());
        out.extend_from_slice(&(files.len() as u16).to_le_bytes());
        out.extend_from_slice(&(listing.len() as u32).to_le_bytes());
        out.extend_from_slice(&start.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn an_archive_is_listed_and_opened_from_memory() {
        let text = "bonjour ".repeat(500);
        let zip = pack(&[("dossier/lettre.txt", text.as_bytes(), false), ("jeu.exe", b"MZ un programme", false), ("secret.exe", b"illisible", true), ("dossier/", b"", false)]);
        let view = View::whole(&zip);
        let entries = list(view).unwrap();
        assert_eq!(entries.iter().map(|e| (e.name.as_str(), e.short(), e.size, e.locked, e.is_dir())).collect::<Vec<_>>(), [
            ("dossier/lettre.txt", "lettre.txt", 4000, false, false),
            ("jeu.exe", "jeu.exe", 15, false, false),
            ("secret.exe", "secret.exe", 9, true, false),
            ("dossier/", "dossier", 0, false, true),
        ]);
        assert_eq!(open(view, &entries[0], 1 << 20).unwrap(), text.as_bytes());
        assert_eq!(open(view, &entries[1], 1 << 20).unwrap(), b"MZ un programme");
        // Seulement le début quand le contenu dépasse la limite.
        assert_eq!(open(view, &entries[0], 100).unwrap(), &text.as_bytes()[..100]);
        assert_eq!(open(view, &entries[1], 2).unwrap(), b"MZ");
        // Protégé par mot de passe : rien à lire.
        assert_eq!(open(view, &entries[2], 1 << 20), None);
    }

    #[test]
    fn an_archive_behind_a_program_or_cut_in_two_is_still_read() {
        let inner = pack(&[("a.txt", b"premier fichier", false), ("b.txt", b"second fichier", false)]);
        // Collée derrière un programme : tout est décalé.
        let mut stuck = vec![0x4D; 3000];
        stuck.extend_from_slice(&inner);
        let view = View::whole(&stuck);
        let entries = list(view).unwrap();
        assert_eq!((entries.len(), open(view, &entries[0], 100).unwrap().as_slice(), open(view, &entries[1], 100).unwrap().as_slice()), (2, b"premier fichier".as_slice(), b"second fichier".as_slice()));
        // Trop grosse pour être lue en entier : le début, la fin, et un trou entre les deux.
        let big = vec![7u8; 200_000];
        let zip = pack(&[("debut.bin", b"au debut", false), ("gros.bin", &big, false), ("fin.txt", b"tout au bout", false)]);
        let view = View { head: &zip[..100], tail: &zip[zip.len() - 400..], size: zip.len() as u64 };
        let entries = list(view).unwrap();
        assert_eq!(entries.len(), 3);
        assert_eq!(open(view, &entries[0], 100).unwrap(), b"au debut");
        // À cheval sur le trou : seulement ce qui a été lu de son début.
        assert!(open(view, &entries[1], 100).is_some_and(|d| !d.is_empty() && d.len() < 100 && d.iter().all(|b| *b == 7)));
        assert_eq!(open(view, &entries[2], 100).unwrap(), b"tout au bout");
        // Ni début ni fin : pas d'archive.
        assert_eq!(list(View { head: &zip[..100], tail: &[], size: zip.len() as u64 }), None);
        assert_eq!(list(View::whole(b"PK\x03\x04 pas une archive")), None);
        assert_eq!(list(View::whole(b"")), None);
    }

    #[test]
    fn a_broken_archive_does_not_break_the_reader() {
        let zip = pack(&[("a.txt", b"un", false), ("b.exe", b"MZ deux", false)]);
        // Chaque octet abîmé à son tour, chaque coupe possible : jamais de plantage.
        for i in 0..zip.len() {
            let mut bad = zip.clone();
            bad[i] ^= 0xFF;
            for view in [View::whole(&bad), View::whole(&zip[..i]), View { head: &zip[..i.min(40)], tail: &zip[i..], size: zip.len() as u64 }] {
                for e in list(view).unwrap_or_default() {
                    let _ = open(view, &e, 64);
                }
            }
        }
    }
}
