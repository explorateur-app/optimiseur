//! Les macros d'un document Office : leur texte, retrouvé et déballé sans ouvrir le document.
//!
//! Word et Excel rangent le texte de chaque macro compressé, dans le document lui-même
//! (.doc, .xls) ou dans le fichier `vbaProject.bin` d'un document récent (.docm, .xlsm).
//! Ce texte commence toujours par le mot « Attribute » : c'est ce qui permet de le repérer
//! sans rien connaître du reste du document.

/// Le début de tout texte de macro, tel qu'il apparaît une fois compressé : huit lettres
/// recopiées telles quelles.
const START: &[u8] = b"\x00Attribut";

/// Texte des macros trouvées dans ces octets, bout à bout : au plus `most` octets.
pub fn macros(data: &[u8], most: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut from = 0;
    while out.len() < most
        && let Some(found) = data[from..].windows(START.len()).position(|w| w == START)
    {
        let at = from + found;
        // Trois octets plus tôt : la marque d'un bloc compressé, puis l'en-tête de son premier morceau.
        if at >= 3 && data[at - 3] == 1 {
            unpack(&data[at - 3..], &mut out, most);
            out.push(b'\n');
        }
        from = at + START.len();
    }
    out
}

/// Déballe un bloc compressé à la façon de VBA : des morceaux de 4096 octets, chacun fait de
/// lettres recopiées et de renvois à ce qui a déjà été écrit.
fn unpack(data: &[u8], out: &mut Vec<u8>, most: usize) {
    let mut i = 1;
    while out.len() < most
        && let Some(header) = data.get(i..i + 2).map(|h| u16::from_le_bytes([h[0], h[1]]))
    {
        if header >> 12 & 0b111 != 0b011 {
            return;
        }
        let end = (i + (header & 0x0FFF) as usize + 3).min(data.len());
        let chunk = out.len();
        let mut p = i + 2;
        if header & 0x8000 == 0 {
            // Morceau rangé tel quel.
            out.extend_from_slice(&data[p.min(end)..end]);
        }
        while header & 0x8000 != 0 && p < end {
            let flags = data[p];
            p += 1;
            for bit in 0..8 {
                if p >= end {
                    break;
                }
                if flags >> bit & 1 == 0 {
                    out.push(data[p]);
                    p += 1;
                    continue;
                }
                let Some(token) = data.get(p..p + 2).filter(|_| p + 2 <= end).map(|t| u16::from_le_bytes([t[0], t[1]])) else { return };
                p += 2;
                // Plus le morceau avance, plus un renvoi peut pointer loin, et moins il peut être long.
                let done = out.len() - chunk;
                let mut bits = 4;
                while bits < 12 && (1usize << bits) < done {
                    bits += 1;
                }
                let length = (token & (0xFFFF >> bits)) as usize + 3;
                let back = (token >> (16 - bits)) as usize + 1;
                if back > done {
                    return;
                }
                for _ in 0..length {
                    out.push(out[out.len() - back]);
                }
            }
        }
        // Tous les morceaux font 4096 octets une fois déballés, sauf le dernier.
        if out.len() - chunk < 4096 {
            return;
        }
        i = end;
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// Compresse un texte comme VBA le ferait : des lettres, et des renvois à ce qui précède.
    pub fn pack(text: &[u8]) -> Vec<u8> {
        let mut out = vec![1u8];
        for part in text.chunks(4096) {
            let mut chunk = Vec::new();
            let mut i = 0;
            while i < part.len() {
                let flags = chunk.len();
                chunk.push(0);
                for bit in 0..8 {
                    if i >= part.len() {
                        break;
                    }
                    let mut bits = 4;
                    while bits < 12 && (1usize << bits) < i {
                        bits += 1;
                    }
                    let longest = ((0xFFFFusize >> bits) + 3).min(part.len() - i);
                    let (mut best, mut back) = (0, 0);
                    for start in i.saturating_sub(512)..i {
                        let len = (0..longest).take_while(|&k| part[start + k] == part[i + k]).count();
                        if len > best {
                            (best, back) = (len, i - start);
                        }
                    }
                    if best >= 3 {
                        chunk[flags] |= 1 << bit;
                        chunk.extend_from_slice(&((((back - 1) << (16 - bits)) | (best - 3)) as u16).to_le_bytes());
                        i += best;
                    } else {
                        chunk.push(part[i]);
                        i += 1;
                    }
                }
            }
            out.extend_from_slice(&(0xB000 | (chunk.len() as u16 + 2 - 3)).to_le_bytes());
            out.extend_from_slice(&chunk);
        }
        out
    }

    #[test]
    fn the_example_of_the_format_is_unpacked() {
        // L'exemple donné par Microsoft dans la description du format.
        let packed = [
            0x01, 0x2F, 0xB0, 0x00, 0x23, 0x61, 0x61, 0x61, 0x62, 0x63, 0x64, 0x65, 0x82, 0x66, 0x00, 0x70, 0x61, 0x67, 0x68, 0x69, 0x6A, 0x01, 0x38, 0x08, 0x61, 0x6B, 0x6C, 0x00, 0x30, 0x6D, 0x6E, 0x6F, 0x70,
            0x06, 0x71, 0x02, 0x70, 0x04, 0x10, 0x72, 0x73, 0x74, 0x75, 0x76, 0x10, 0x77, 0x78, 0x79, 0x7A, 0x00, 0x3C,
        ];
        let mut out = Vec::new();
        unpack(&packed, &mut out, 1 << 20);
        assert_eq!(String::from_utf8_lossy(&out), "#aaabcdefaaaaghijaaaaaklaaamnopqaaaaaaaaaaaarstuvwxyzaaa");
    }

    #[test]
    fn macros_are_found_inside_a_document() {
        let first = "Attribute VB_Name = \"ThisDocument\"\r\nSub AutoOpen()\r\n  Shell \"calc\"\r\nEnd Sub\r\n";
        // Plus long qu'un morceau : la suite doit être recollée.
        let second = format!("Attribute VB_Name = \"Module1\"\r\n{}Sub Fin()\r\nEnd Sub\r\n", "' une ligne de commentaire\r\n".repeat(300));
        let mut document = vec![0xD0, 0xCF, 0x11, 0xE0];
        document.extend_from_slice(&[9; 700]);
        document.extend_from_slice(&pack(first.as_bytes()));
        document.extend_from_slice(b"entre les deux, du code compile et d'autres choses \x00Attribut sans rien devant");
        document.extend_from_slice(&pack(second.as_bytes()));
        document.extend_from_slice(&[0; 300]);
        let text = String::from_utf8(macros(&document, 1 << 20)).unwrap();
        assert!(text.starts_with(first) && text.contains("Sub AutoOpen()") && text.trim_end().ends_with("Sub Fin()\r\nEnd Sub"), "{}", &text[..200]);
        assert_eq!(text.len(), first.len() + second.len() + 2);
        // Jamais plus que la limite demandée, à un bloc près.
        assert!(macros(&document, 50).len() < first.len() + 10);
        assert!(macros(b"un document sans macro", 1 << 20).is_empty());
    }

    #[test]
    fn a_damaged_document_does_not_break_the_reader() {
        let good = pack("Attribute VB_Name = \"A\"\r\nSub AutoOpen()\r\nEnd Sub\r\n".repeat(200).as_bytes());
        for i in 0..good.len().min(600) {
            let mut bad = good.clone();
            bad[i] ^= 0xFF;
            bad[(i * 7 + 3) % good.len()] = 0xFF;
            let _ = macros(&bad, 1 << 16);
            let _ = macros(&good[..i], 1 << 16);
        }
    }
}
