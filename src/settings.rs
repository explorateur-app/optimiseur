//! Réglages, dans un petit fichier lisible.

use crate::theme::{ACCENTS, Mode};
use std::path::PathBuf;

#[derive(Clone, PartialEq, Debug)]
pub struct Settings {
    pub mode: Mode,
    pub accent: usize,
    /// Place libérée depuis l'installation, en octets.
    pub freed: u64,
    /// Date du dernier nettoyage.
    pub last: i64,
    /// Date de la dernière analyse de sécurité menée à son terme, et ce qu'elle avait signalé.
    pub scanned: i64,
    pub flagged: u32,
    /// Demander un deuxième avis à l'antivirus du PC sur ce que l'analyse signale.
    pub second: bool,
    /// Position et taille de la fenêtre, en pixels.
    pub window: Option<[i32; 4]>,
    pub maximized: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Settings { mode: Mode::Auto, accent: 0, freed: 0, last: 0, scanned: 0, flagged: 0, second: true, window: None, maximized: false }
    }
}

pub fn data_dir() -> PathBuf {
    let base = std::env::var_os("OPTIMISEUR_DONNEES").map(PathBuf::from);
    base.unwrap_or_else(|| PathBuf::from(std::env::var_os("APPDATA").unwrap_or_default()).join("Optimiseur"))
}

fn file() -> PathBuf {
    data_dir().join("reglages.ini")
}

const MODES: [Mode; 3] = [Mode::Auto, Mode::Dark, Mode::Light];

impl Settings {
    pub fn load() -> Settings {
        Settings::parse(&std::fs::read_to_string(file()).unwrap_or_default())
    }

    fn parse(text: &str) -> Settings {
        let mut s = Settings::default();
        for (key, value) in text.lines().filter_map(|l| l.split_once('=')) {
            match key {
                "theme" => s.mode = MODES[value.parse::<usize>().unwrap_or(0).min(2)],
                "accent" => s.accent = value.parse().unwrap_or(0).min(ACCENTS.len() - 1),
                "libere" => s.freed = value.parse().unwrap_or(0),
                "dernier" => s.last = value.parse().unwrap_or(0),
                "analyse" => {
                    let (when, found) = value.split_once(',').unwrap_or((value, "0"));
                    (s.scanned, s.flagged) = (when.parse().unwrap_or(0), found.parse().unwrap_or(0));
                }
                "agrandie" => s.maximized = value == "1",
                "avis" => s.second = value != "0",
                "fenetre" => {
                    let v: Vec<i32> = value.split(',').filter_map(|n| n.parse().ok()).collect();
                    s.window = v.try_into().ok();
                }
                _ => {}
            }
        }
        s
    }

    fn encode(&self) -> String {
        let mode = MODES.iter().position(|m| *m == self.mode).unwrap_or(0);
        let mut o = format!("theme={mode}\naccent={}\nlibere={}\ndernier={}\nagrandie={}\navis={}\n", self.accent, self.freed, self.last, self.maximized as u8, self.second as u8);
        if self.scanned > 0 {
            o += &format!("analyse={},{}\n", self.scanned, self.flagged);
        }
        if let Some([x, y, w, h]) = self.window {
            o += &format!("fenetre={x},{y},{w},{h}\n");
        }
        o
    }

    /// Écrit à côté puis remplace : une coupure ne laisse jamais un fichier à moitié écrit.
    pub fn save(&self) -> std::io::Result<()> {
        std::fs::create_dir_all(data_dir())?;
        let temp = data_dir().join(format!("reglages.{}.tmp", std::process::id()));
        std::fs::write(&temp, self.encode())?;
        std::fs::rename(temp, file())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_bad_values() {
        let s = Settings { mode: Mode::Light, accent: 3, freed: 1 << 40, last: 12, scanned: 34, flagged: 2, second: false, window: Some([-5, 6, 900, 700]), maximized: true };
        assert!(Settings::parse("theme=1").second, "le deuxième avis est demandé tant qu'on ne l'a pas coupé");
        assert_eq!(Settings::parse(&s.encode()), s);
        assert_eq!(Settings::parse("theme=9\naccent=900\nfenetre=1,2\nlibere=x\nn'importe quoi").window, None);
    }
}
