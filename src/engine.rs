//! Le deuxième avis : le moteur de l'antivirus installé sur le PC, celui de Windows ou celui
//! que tu as mis à la place.
//!
//! Windows le prête aux programmes par une porte prévue pour ça (AMSI). On lui tend le contenu
//! d'un fichier, il répond s'il le connaît comme dangereux. L'analyse ne dépend pas de lui :
//! elle ne lui montre que les fichiers que notre propre moteur a déjà signalés.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::time::{Duration, Instant};
use windows::Win32::System::Antimalware::*;
use windows::Win32::System::Com::{COINIT_MULTITHREADED, CoInitializeEx};
use windows::core::{PCWSTR, w};

/// Au-delà, seul le début d'un fichier est montré au moteur.
pub const MOST: usize = 32 << 20;

/// En essai, ce texte tient lieu de virus : inoffensif, et aucun antivirus ne le connaît.
pub const FAKE: &[u8] = b"OPTIMISEUR-FAUX-VIRUS-D-ESSAI";

/// En essai, un contenu que seul le faux antivirus reconnaît : nos signatures l'ignorent.
pub const ONLY: &[u8] = b"OPTIMISEUR-CONNU-DU-SEUL-ANTIVIRUS";

/// En essai, un contenu qui porte ce texte fait attendre le faux moteur : un fichier interminable.
pub const SLOW: &[u8] = b"OPTIMISEUR-FAUX-FICHIER-LENT";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Clean,
    /// Reconnu comme dangereux.
    Bad,
    /// Le moteur n'a pas répondu.
    Unknown,
}

enum Kind {
    Real(HAMSICONTEXT),
    Fake,
    Off,
}

/// Une ligne vers le moteur. Une par fil de travail.
pub struct Engine(Kind);

// La ligne n'est utilisée que par un fil à la fois.
unsafe impl Send for Engine {}

impl Engine {
    /// Ouvre la ligne. En essai, un faux moteur répond à la place du vrai.
    pub fn open(trial: bool) -> Engine {
        if trial {
            return Engine(Kind::Fake);
        }
        unsafe {
            let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
            match AmsiInitialize(w!("Optimiseur")) {
                Ok(context) if !context.0.is_null() => Engine(Kind::Real(context)),
                _ => Engine(Kind::Off),
            }
        }
    }

    /// Un moteur qui ne répond jamais : pour n'utiliser que nos propres vérifications.
    pub fn off() -> Engine {
        Engine(Kind::Off)
    }

    /// Le moteur est-il joignable ? On lui montre un contenu vide de tout danger.
    pub fn answers(&self) -> bool {
        self.check(b"Optimiseur : essai de la ligne.", Path::new("essai.txt")) == Verdict::Clean
    }

    pub fn check(&self, data: &[u8], name: &Path) -> Verdict {
        let data = &data[..data.len().min(MOST)];
        match &self.0 {
            Kind::Off => Verdict::Unknown,
            Kind::Fake => {
                if data.windows(SLOW.len()).any(|w| w == SLOW) {
                    std::thread::sleep(Duration::from_secs(3));
                }
                if data.windows(FAKE.len()).any(|w| w == FAKE) || data.windows(ONLY.len()).any(|w| w == ONLY) { Verdict::Bad } else { Verdict::Clean }
            }
            Kind::Real(_) if data.is_empty() => Verdict::Clean,
            Kind::Real(context) => unsafe {
                let name = crate::disk::wide(name);
                match AmsiScanBuffer(*context, data.as_ptr().cast(), data.len() as u32, PCWSTR(name.as_ptr()), None) {
                    Ok(r) if r.0 >= AMSI_RESULT_DETECTED.0 => Verdict::Bad,
                    // Entre les deux : contenu interdit par une règle d'entreprise, pas un virus.
                    Ok(r) if r.0 >= AMSI_RESULT_BLOCKED_BY_ADMIN_START.0 => Verdict::Unknown,
                    Ok(_) => Verdict::Clean,
                    Err(_) => Verdict::Unknown,
                }
            },
        }
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        if let Kind::Real(context) = self.0 {
            unsafe { AmsiUninitialize(context) }
        }
    }
}

/// Une ligne vers le moteur, tenue par un fil à part. Le moteur ne sait pas s'interrompre :
/// certaines archives l'occupent plusieurs minutes. Quand l'analyse s'arrête ou qu'il ne répond
/// plus, on laisse ce fil finir seul et on en ouvre un autre.
pub struct Line {
    ask: Sender<(Vec<u8>, PathBuf)>,
    answer: Receiver<(Verdict, Vec<u8>)>,
    trial: bool,
}

impl Line {
    pub fn open(trial: bool) -> Line {
        let (ask, jobs) = channel::<(Vec<u8>, PathBuf)>();
        let (reply, answer) = channel();
        std::thread::spawn(move || {
            let engine = Engine::open(trial);
            for (data, name) in jobs {
                let verdict = engine.check(&data, &name);
                if reply.send((verdict, data)).is_err() {
                    break;
                }
            }
        });
        Line { ask, answer, trial }
    }

    /// Montre `data` au moteur. `None` : pas de réponse au bout de `patience`, ou analyse arrêtée
    /// entre-temps. Le contenu de `data` est alors perdu : le fil abandonné le tient encore.
    pub fn check(&mut self, data: &mut Vec<u8>, name: &Path, patience: Duration, stop: &AtomicBool) -> Option<Verdict> {
        if let Err(back) = self.ask.send((std::mem::take(data), name.into())) {
            // Le fil de la ligne n'est plus là : on rend le contenu et on repart sur une ligne neuve.
            *data = back.0.0;
            *self = Line::open(self.trial);
            return Some(Verdict::Unknown);
        }
        let start = Instant::now();
        loop {
            match self.answer.recv_timeout(Duration::from_millis(25)) {
                Ok((verdict, back)) => {
                    *data = back;
                    return Some(verdict);
                }
                Err(RecvTimeoutError::Timeout) if start.elapsed() < patience && !stop.load(Ordering::Relaxed) => {}
                Err(_) => {
                    *self = Line::open(self.trial);
                    return None;
                }
            }
        }
    }

    /// Le moteur est-il joignable ? On lui montre un contenu vide de tout danger.
    pub fn answers(&mut self, stop: &AtomicBool) -> bool {
        let mut data = b"Optimiseur : essai de la ligne.".to_vec();
        self.check(&mut data, Path::new("essai.txt"), Duration::from_secs(20), stop) == Some(Verdict::Clean)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_fake_engine_only_knows_its_marker() {
        let e = Engine::open(true);
        assert!(e.answers());
        assert_eq!(e.check(b"un fichier banal", Path::new("a.txt")), Verdict::Clean);
        let mut bad = vec![7u8; 5000];
        bad.extend_from_slice(FAKE);
        bad.extend_from_slice(&[9; 100]);
        assert_eq!(e.check(&bad, Path::new("b.exe")), Verdict::Bad);
        assert_eq!(e.check(&bad[..5010], Path::new("b.exe")), Verdict::Clean);
        assert_eq!(Engine::off().check(&bad, Path::new("b.exe")), Verdict::Unknown);
        assert!(!Engine::off().answers());
    }

    #[test]
    fn a_line_gives_up_on_an_endless_file() {
        let (go, halt) = (AtomicBool::new(false), AtomicBool::new(true));
        let mut line = Line::open(true);
        assert!(line.answers(&go));
        let mut bad = FAKE.to_vec();
        assert_eq!(line.check(&mut bad, Path::new("a.exe"), Duration::from_secs(5), &go), Some(Verdict::Bad));
        assert_eq!(bad, FAKE, "le contenu revient intact");
        // Trop long : abandonné au bout du délai, et la ligne suivante répond aussitôt.
        let mut slow = SLOW.to_vec();
        let start = Instant::now();
        assert_eq!(line.check(&mut slow, Path::new("b.cab"), Duration::from_millis(120), &go), None);
        assert!(start.elapsed() < Duration::from_millis(1200) && slow.is_empty());
        let mut plain = b"rien".to_vec();
        assert_eq!(line.check(&mut plain, Path::new("c.txt"), Duration::from_secs(5), &go), Some(Verdict::Clean));
        assert!(start.elapsed() < Duration::from_millis(1600), "la nouvelle ligne n'attend pas l'ancienne");
        // Analyse arrêtée : on n'attend pas le moteur.
        let mut slow = SLOW.to_vec();
        let start = Instant::now();
        assert_eq!(line.check(&mut slow, Path::new("d.cab"), Duration::from_secs(60), &halt), None);
        assert!(start.elapsed() < Duration::from_millis(1200));
        // Avec de la patience, le même fichier finit par recevoir sa réponse.
        let mut slow = SLOW.to_vec();
        assert_eq!(line.check(&mut slow, Path::new("e.cab"), Duration::from_secs(10), &go), Some(Verdict::Clean));
    }

    /// Le vrai moteur, sur des fichiers de Windows seulement : rien ici ne déclenche une alerte.
    #[test]
    fn the_real_engine_answers_on_clean_files() {
        let e = Engine::open(false);
        if !e.answers() {
            eprintln!("aucun moteur antivirus ne répond sur ce PC : essai sauté");
            return;
        }
        let windows = std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap());
        for name in ["explorer.exe", r"System32\notepad.exe", r"System32\drivers\etc\hosts"] {
            let path = windows.join(name);
            let data = std::fs::read(&path).unwrap();
            assert_eq!(e.check(&data, &path), Verdict::Clean, "{name}");
        }
        assert_eq!(e.check(b"", Path::new("vide")), Verdict::Clean);
        // Plusieurs lignes en même temps, comme pendant une analyse.
        std::thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(|| {
                    let e = Engine::open(false);
                    let data = std::fs::read(windows.join(r"System32\cmd.exe")).unwrap();
                    assert_eq!(e.check(&data, Path::new("cmd.exe")), Verdict::Clean);
                });
            }
        });
    }
}
