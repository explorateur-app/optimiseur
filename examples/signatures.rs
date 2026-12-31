//! Fabrique `signatures/compile.bin`, la liste de signatures rangée dans le programme.
//!
//!     cargo run --example signatures
//!
//! Lit `signatures/regles.bin` (les règles publiques récoltées par `signatures/recolte.py`,
//! brouillées), y ajoute nos propres règles, compile le tout avec `yara-x`, puis compresse et
//! brouille le résultat. À relancer après chaque récolte et à chaque changement de version de
//! `yara-x`. Rien de lisible n'est écrit sur le disque.

use optimiseur::{marks, sigs};
use std::path::Path;

fn main() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("signatures");
    let raw = std::fs::read(dir.join("regles.bin")).expect("signatures/regles.bin");
    assert_eq!(&raw[..4], b"OPSG", "fichier de règles inattendu");
    let plain = miniz_oxide::inflate::decompress_to_vec_zlib(&marks::reveal(&raw[12..])).expect("règles compressées");
    let mut files: Vec<(String, String)> = Vec::new();
    let mut at = 0;
    let take = |at: &mut usize| {
        let n = u32::from_le_bytes(plain[*at..*at + 4].try_into().unwrap()) as usize;
        let text = String::from_utf8_lossy(&plain[*at + 4..*at + 4 + n]).into_owned();
        *at += 4 + n;
        text
    };
    while at < plain.len() {
        let name = take(&mut at);
        files.push((name, take(&mut at)));
    }
    let mut compiler = yara_x::Compiler::new();
    let mut refused = 0;
    for (name, text) in &files {
        compiler.new_namespace(name.split('/').next().unwrap_or("autre"));
        if let Err(e) = compiler.add_source(text.as_str()) {
            refused += 1;
            eprintln!("refusé : {name} : {}", e.to_string().lines().next().unwrap_or(""));
        }
    }
    compiler.new_namespace("optimiseur");
    compiler.add_source(sigs::OWN).expect("nos propres règles");
    let rules = compiler.build();
    let mut classes: Vec<(String, usize)> = Vec::new();
    for rule in rules.iter() {
        let severity = rule.metadata().into_iter().find_map(|(name, value)| match value {
            yara_x::MetaValue::Integer(n) if name == "severity" => Some(n),
            _ => None,
        });
        let class = format!("{:?}", sigs::classify(rule.namespace(), rule.identifier(), severity.unwrap_or(100)).class);
        match classes.iter_mut().find(|c| c.0 == class) {
            Some(c) => c.1 += 1,
            None => classes.push((class, 1)),
        }
    }
    let blob = rules.serialize().expect("règles compilées");
    let packed = marks::reveal(&miniz_oxide::deflate::compress_to_vec_zlib(&blob, 9));
    std::fs::write(dir.join("compile.bin"), &packed).expect("signatures/compile.bin");
    classes.sort_by(|a, b| b.1.cmp(&a.1));
    println!("{} fichiers de règles, {refused} refusés, {} règles : {classes:?}", files.len(), rules.iter().count());
    println!("compile.bin : {} octets ({} avant compression)", packed.len(), blob.len());
}
