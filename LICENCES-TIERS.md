# Bibliothèques utilisées

Optimiseur est construit avec les bibliothèques Rust ci-dessous. Chacune garde sa licence ; son texte complet est fourni avec elle sur https://crates.io (page de la bibliothèque, lien vers son dépôt).

Les signatures et le moteur qui les lit ont leurs textes de licence dans [`signatures/`](signatures) :

- règles YARA de ReversingLabs : [MIT](signatures/LICENCE-ReversingLabs.txt)
- règles YARA d'Elastic : [Elastic License 2.0](signatures/LICENCE-Elastic.txt)
- YARA-X (VirusTotal) : [BSD-3-Clause](signatures/LICENCE-YARA-X.txt)

230 bibliothèques, pour Windows 64 bits :

| Bibliothèque | Version | Licence |
|---|---|---|
| [adler2](https://crates.io/crates/adler2) | 2.0.1 | 0BSD OR MIT OR Apache-2.0 |
| [aho-corasick](https://crates.io/crates/aho-corasick) | 1.1.5 | Unlicense OR MIT |
| [allocator-api2](https://crates.io/crates/allocator-api2) | 0.2.22 | MIT OR Apache-2.0 |
| [annotate-snippets](https://crates.io/crates/annotate-snippets) | 0.12.18 | MIT OR Apache-2.0 |
| [anstyle](https://crates.io/crates/anstyle) | 1.0.15 | MIT OR Apache-2.0 |
| [anyhow](https://crates.io/crates/anyhow) | 1.0.105 | MIT OR Apache-2.0 |
| [arbitrary](https://crates.io/crates/arbitrary) | 1.5.0 | MIT OR Apache-2.0 |
| [ascii_tree](https://crates.io/crates/ascii_tree) | 0.1.1 | MIT |
| [asn1-rs](https://crates.io/crates/asn1-rs) | 0.7.2 | MIT OR Apache-2.0 |
| [asn1-rs-derive](https://crates.io/crates/asn1-rs-derive) | 0.6.0 | MIT OR Apache-2.0 |
| [asn1-rs-impl](https://crates.io/crates/asn1-rs-impl) | 0.2.0 | MIT/Apache-2.0 |
| [async-trait](https://crates.io/crates/async-trait) | 0.1.95 | MIT OR Apache-2.0 |
| [autocfg](https://crates.io/crates/autocfg) | 1.5.2 | Apache-2.0 OR MIT |
| [base16ct](https://crates.io/crates/base16ct) | 1.0.0 | Apache-2.0 OR MIT |
| [base64](https://crates.io/crates/base64) | 0.23.1 | MIT OR Apache-2.0 |
| [base64ct](https://crates.io/crates/base64ct) | 1.8.3 | Apache-2.0 OR MIT |
| [bitflags](https://crates.io/crates/bitflags) | 2.13.4 | MIT OR Apache-2.0 |
| [bitvec](https://crates.io/crates/bitvec) | 1.1.1 | MIT |
| [block-buffer](https://crates.io/crates/block-buffer) | 0.10.4 | MIT OR Apache-2.0 |
| [block-buffer](https://crates.io/crates/block-buffer) | 0.12.3 | MIT OR Apache-2.0 |
| [bstr](https://crates.io/crates/bstr) | 1.14.0 | MIT OR Apache-2.0 |
| [bumpalo](https://crates.io/crates/bumpalo) | 3.20.4 | MIT OR Apache-2.0 |
| [cc](https://crates.io/crates/cc) | 1.16.0 | MIT OR Apache-2.0 |
| [cfg-if](https://crates.io/crates/cfg-if) | 1.0.5 | MIT OR Apache-2.0 |
| [cmov](https://crates.io/crates/cmov) | 0.5.4 | Apache-2.0 OR MIT |
| [cobs](https://crates.io/crates/cobs) | 0.3.0 | MIT OR Apache-2.0 |
| [const-oid](https://crates.io/crates/const-oid) | 0.10.3 | Apache-2.0 OR MIT |
| [countme](https://crates.io/crates/countme) | 3.0.1 | MIT OR Apache-2.0 |
| [cpubits](https://crates.io/crates/cpubits) | 0.1.1 | MIT OR Apache-2.0 |
| [cpufeatures](https://crates.io/crates/cpufeatures) | 0.2.17 | MIT OR Apache-2.0 |
| [cpufeatures](https://crates.io/crates/cpufeatures) | 0.3.2 | MIT OR Apache-2.0 |
| [cranelift-assembler-x64](https://crates.io/crates/cranelift-assembler-x64) | 0.135.12 | Apache-2.0 WITH LLVM-exception |
| [cranelift-assembler-x64-meta](https://crates.io/crates/cranelift-assembler-x64-meta) | 0.135.12 | Apache-2.0 WITH LLVM-exception |
| [cranelift-bforest](https://crates.io/crates/cranelift-bforest) | 0.135.12 | Apache-2.0 WITH LLVM-exception |
| [cranelift-bitset](https://crates.io/crates/cranelift-bitset) | 0.135.12 | Apache-2.0 WITH LLVM-exception |
| [cranelift-codegen](https://crates.io/crates/cranelift-codegen) | 0.135.12 | Apache-2.0 WITH LLVM-exception |
| [cranelift-codegen-meta](https://crates.io/crates/cranelift-codegen-meta) | 0.135.12 | Apache-2.0 WITH LLVM-exception |
| [cranelift-codegen-shared](https://crates.io/crates/cranelift-codegen-shared) | 0.135.12 | Apache-2.0 WITH LLVM-exception |
| [cranelift-control](https://crates.io/crates/cranelift-control) | 0.135.12 | Apache-2.0 WITH LLVM-exception |
| [cranelift-entity](https://crates.io/crates/cranelift-entity) | 0.135.12 | Apache-2.0 WITH LLVM-exception |
| [cranelift-frontend](https://crates.io/crates/cranelift-frontend) | 0.135.12 | Apache-2.0 WITH LLVM-exception |
| [cranelift-isle](https://crates.io/crates/cranelift-isle) | 0.135.12 | Apache-2.0 WITH LLVM-exception |
| [cranelift-native](https://crates.io/crates/cranelift-native) | 0.135.12 | Apache-2.0 WITH LLVM-exception |
| [cranelift-srcgen](https://crates.io/crates/cranelift-srcgen) | 0.135.12 | Apache-2.0 WITH LLVM-exception |
| [crc32fast](https://crates.io/crates/crc32fast) | 1.5.6 | MIT OR Apache-2.0 |
| [crossbeam-deque](https://crates.io/crates/crossbeam-deque) | 0.8.8 | MIT OR Apache-2.0 |
| [crossbeam-epoch](https://crates.io/crates/crossbeam-epoch) | 0.9.21 | MIT OR Apache-2.0 |
| [crossbeam-utils](https://crates.io/crates/crossbeam-utils) | 0.8.23 | MIT OR Apache-2.0 |
| [crypto-bigint](https://crates.io/crates/crypto-bigint) | 0.7.12 | Apache-2.0 OR MIT |
| [crypto-common](https://crates.io/crates/crypto-common) | 0.1.7 | MIT OR Apache-2.0 |
| [crypto-common](https://crates.io/crates/crypto-common) | 0.2.2 | MIT OR Apache-2.0 |
| [crypto-primes](https://crates.io/crates/crypto-primes) | 0.7.2 | Apache-2.0 OR MIT |
| [ctutils](https://crates.io/crates/ctutils) | 0.4.9 | Apache-2.0 OR MIT |
| [daachorse](https://crates.io/crates/daachorse) | 5.1.0 | MIT OR Apache-2.0 |
| [darling](https://crates.io/crates/darling) | 0.24.1 | MIT |
| [darling_core](https://crates.io/crates/darling_core) | 0.24.1 | MIT |
| [darling_macro](https://crates.io/crates/darling_macro) | 0.24.1 | MIT |
| [data-encoding](https://crates.io/crates/data-encoding) | 2.12.0 | MIT |
| [der](https://crates.io/crates/der) | 0.8.3 | Apache-2.0 OR MIT |
| [der-parser](https://crates.io/crates/der-parser) | 10.0.0 | MIT OR Apache-2.0 |
| [deranged](https://crates.io/crates/deranged) | 0.5.9 | MIT OR Apache-2.0 |
| [digest](https://crates.io/crates/digest) | 0.10.7 | MIT OR Apache-2.0 |
| [digest](https://crates.io/crates/digest) | 0.11.3 | MIT OR Apache-2.0 |
| [displaydoc](https://crates.io/crates/displaydoc) | 0.2.7 | MIT OR Apache-2.0 |
| [dsa](https://crates.io/crates/dsa) | 0.7.0 | Apache-2.0 OR MIT |
| [ecdsa](https://crates.io/crates/ecdsa) | 0.17.1 | Apache-2.0 OR MIT |
| [either](https://crates.io/crates/either) | 1.19.0 | MIT OR Apache-2.0 |
| [elliptic-curve](https://crates.io/crates/elliptic-curve) | 0.14.3 | Apache-2.0 OR MIT |
| [equivalent](https://crates.io/crates/equivalent) | 1.0.3 | Apache-2.0 OR MIT |
| [ff](https://crates.io/crates/ff) | 0.14.0 | MIT/Apache-2.0 |
| [find-msvc-tools](https://crates.io/crates/find-msvc-tools) | 0.1.18 | MIT OR Apache-2.0 |
| [fnv](https://crates.io/crates/fnv) | 1.0.7 | Apache-2.0 / MIT |
| [foldhash](https://crates.io/crates/foldhash) | 0.2.0 | Zlib |
| [funty](https://crates.io/crates/funty) | 2.0.0 | MIT |
| [generic-array](https://crates.io/crates/generic-array) | 0.14.7 | MIT |
| [getrandom](https://crates.io/crates/getrandom) | 0.4.4 | MIT OR Apache-2.0 |
| [gimli](https://crates.io/crates/gimli) | 0.33.0 | MIT OR Apache-2.0 |
| [gimli](https://crates.io/crates/gimli) | 0.34.1 | MIT OR Apache-2.0 |
| [globset](https://crates.io/crates/globset) | 0.4.22 | Unlicense OR MIT |
| [globwalk](https://crates.io/crates/globwalk) | 0.9.1 | MIT |
| [group](https://crates.io/crates/group) | 0.14.0 | MIT/Apache-2.0 |
| [hashbrown](https://crates.io/crates/hashbrown) | 0.14.5 | MIT OR Apache-2.0 |
| [hashbrown](https://crates.io/crates/hashbrown) | 0.16.1 | MIT OR Apache-2.0 |
| [hashbrown](https://crates.io/crates/hashbrown) | 0.17.2 | MIT OR Apache-2.0 |
| [heck](https://crates.io/crates/heck) | 0.5.0 | MIT OR Apache-2.0 |
| [hex](https://crates.io/crates/hex) | 0.4.3 | MIT OR Apache-2.0 |
| [hmac](https://crates.io/crates/hmac) | 0.13.0 | MIT OR Apache-2.0 |
| [hybrid-array](https://crates.io/crates/hybrid-array) | 0.4.16 | MIT OR Apache-2.0 |
| [id-arena](https://crates.io/crates/id-arena) | 2.3.0 | MIT/Apache-2.0 |
| [ident_case](https://crates.io/crates/ident_case) | 1.0.1 | MIT/Apache-2.0 |
| [ignore](https://crates.io/crates/ignore) | 0.4.35 | Unlicense OR MIT |
| [indexmap](https://crates.io/crates/indexmap) | 2.15.0 | Apache-2.0 OR MIT |
| [intaglio](https://crates.io/crates/intaglio) | 1.15.1 | Apache-2.0 OR MIT |
| [inventory](https://crates.io/crates/inventory) | 0.3.29 | MIT OR Apache-2.0 |
| [itertools](https://crates.io/crates/itertools) | 0.14.0 | MIT OR Apache-2.0 |
| [itertools](https://crates.io/crates/itertools) | 0.15.0 | MIT OR Apache-2.0 |
| [itoa](https://crates.io/crates/itoa) | 1.0.19 | MIT OR Apache-2.0 |
| [lazy_static](https://crates.io/crates/lazy_static) | 1.5.1 | MIT OR Apache-2.0 |
| [leb128fmt](https://crates.io/crates/leb128fmt) | 0.1.0 | MIT OR Apache-2.0 |
| [libc](https://crates.io/crates/libc) | 0.2.192 | MIT OR Apache-2.0 |
| [libm](https://crates.io/crates/libm) | 0.2.16 | MIT |
| [log](https://crates.io/crates/log) | 0.4.35 | MIT OR Apache-2.0 |
| [logos](https://crates.io/crates/logos) | 0.16.2 | MIT OR Apache-2.0 |
| [logos-codegen](https://crates.io/crates/logos-codegen) | 0.16.2 | MIT OR Apache-2.0 |
| [logos-derive](https://crates.io/crates/logos-derive) | 0.16.2 | MIT OR Apache-2.0 |
| [md-5](https://crates.io/crates/md-5) | 0.11.0 | MIT OR Apache-2.0 |
| [md2](https://crates.io/crates/md2) | 0.11.0 | MIT OR Apache-2.0 |
| [memchr](https://crates.io/crates/memchr) | 2.8.4 | Unlicense OR MIT |
| [memmap2](https://crates.io/crates/memmap2) | 0.9.12 | MIT OR Apache-2.0 |
| [memoffset](https://crates.io/crates/memoffset) | 0.9.1 | MIT |
| [minimal-lexical](https://crates.io/crates/minimal-lexical) | 0.2.1 | MIT/Apache-2.0 |
| [miniz_oxide](https://crates.io/crates/miniz_oxide) | 0.8.9 | MIT OR Zlib OR Apache-2.0 |
| [nom](https://crates.io/crates/nom) | 7.1.3 | MIT |
| [nom](https://crates.io/crates/nom) | 8.0.0 | MIT |
| [num-bigint](https://crates.io/crates/num-bigint) | 0.4.8 | MIT OR Apache-2.0 |
| [num-conv](https://crates.io/crates/num-conv) | 0.2.2 | MIT OR Apache-2.0 |
| [num-derive](https://crates.io/crates/num-derive) | 0.5.1 | MIT OR Apache-2.0 |
| [num-integer](https://crates.io/crates/num-integer) | 0.1.47 | MIT OR Apache-2.0 |
| [num-traits](https://crates.io/crates/num-traits) | 0.2.19 | MIT OR Apache-2.0 |
| [object](https://crates.io/crates/object) | 0.39.1 | Apache-2.0 OR MIT |
| [oid-registry](https://crates.io/crates/oid-registry) | 0.8.1 | MIT OR Apache-2.0 |
| [once_cell](https://crates.io/crates/once_cell) | 1.21.4 | MIT OR Apache-2.0 |
| [p256](https://crates.io/crates/p256) | 0.14.0 | Apache-2.0 OR MIT |
| [p384](https://crates.io/crates/p384) | 0.14.0 | Apache-2.0 OR MIT |
| [pem-rfc7468](https://crates.io/crates/pem-rfc7468) | 1.0.0 | Apache-2.0 OR MIT |
| [pkcs1](https://crates.io/crates/pkcs1) | 0.8.0 | Apache-2.0 OR MIT |
| [pkcs8](https://crates.io/crates/pkcs8) | 0.11.0 | Apache-2.0 OR MIT |
| [postcard](https://crates.io/crates/postcard) | 1.2.0 | MIT OR Apache-2.0 |
| [powerfmt](https://crates.io/crates/powerfmt) | 0.2.1 | MIT OR Apache-2.0 |
| [primefield](https://crates.io/crates/primefield) | 0.14.0 | Apache-2.0 OR MIT |
| [primeorder](https://crates.io/crates/primeorder) | 0.14.0 | Apache-2.0 OR MIT |
| [proc-macro2](https://crates.io/crates/proc-macro2) | 1.0.113 | MIT OR Apache-2.0 |
| [protobuf](https://crates.io/crates/protobuf) | 3.7.2 | MIT |
| [protobuf-support](https://crates.io/crates/protobuf-support) | 3.7.2 | MIT |
| [pulley-interpreter](https://crates.io/crates/pulley-interpreter) | 48.0.12 | Apache-2.0 WITH LLVM-exception |
| [pulley-macros](https://crates.io/crates/pulley-macros) | 48.0.12 | Apache-2.0 WITH LLVM-exception |
| [quote](https://crates.io/crates/quote) | 1.0.47 | MIT OR Apache-2.0 |
| [radium](https://crates.io/crates/radium) | 0.7.0 | MIT |
| [rand_core](https://crates.io/crates/rand_core) | 0.10.1 | MIT OR Apache-2.0 |
| [regalloc2](https://crates.io/crates/regalloc2) | 0.15.4 | Apache-2.0 WITH LLVM-exception |
| [regex](https://crates.io/crates/regex) | 1.13.2 | MIT OR Apache-2.0 |
| [regex-automata](https://crates.io/crates/regex-automata) | 0.4.19 | MIT OR Apache-2.0 |
| [regex-syntax](https://crates.io/crates/regex-syntax) | 0.8.12 | MIT OR Apache-2.0 |
| [rfc6979](https://crates.io/crates/rfc6979) | 0.6.0 | Apache-2.0 OR MIT |
| [rowan](https://crates.io/crates/rowan) | 0.17.0 | MIT OR Apache-2.0 |
| [rsa](https://crates.io/crates/rsa) | 0.10.0 | MIT OR Apache-2.0 |
| [rustc-demangle](https://crates.io/crates/rustc-demangle) | 0.1.28 | MIT/Apache-2.0 |
| [rustc-hash](https://crates.io/crates/rustc-hash) | 1.1.0 | Apache-2.0/MIT |
| [rustc-hash](https://crates.io/crates/rustc-hash) | 2.1.5 | Apache-2.0 OR MIT |
| [rusticata-macros](https://crates.io/crates/rusticata-macros) | 4.1.0 | MIT/Apache-2.0 |
| [same-file](https://crates.io/crates/same-file) | 1.0.6 | Unlicense/MIT |
| [sec1](https://crates.io/crates/sec1) | 0.8.1 | Apache-2.0 OR MIT |
| [semver](https://crates.io/crates/semver) | 1.0.28 | MIT OR Apache-2.0 |
| [serde](https://crates.io/crates/serde) | 1.0.230 | MIT OR Apache-2.0 |
| [serde_core](https://crates.io/crates/serde_core) | 1.0.230 | MIT OR Apache-2.0 |
| [serde_derive](https://crates.io/crates/serde_derive) | 1.0.230 | MIT OR Apache-2.0 |
| [serde_json](https://crates.io/crates/serde_json) | 1.0.158 | MIT OR Apache-2.0 |
| [serde_spanned](https://crates.io/crates/serde_spanned) | 1.1.3 | MIT OR Apache-2.0 |
| [sha1](https://crates.io/crates/sha1) | 0.11.0 | MIT OR Apache-2.0 |
| [sha2](https://crates.io/crates/sha2) | 0.10.9 | MIT OR Apache-2.0 |
| [sha2](https://crates.io/crates/sha2) | 0.11.3 | MIT OR Apache-2.0 |
| [shlex](https://crates.io/crates/shlex) | 2.0.1 | MIT OR Apache-2.0 |
| [signature](https://crates.io/crates/signature) | 3.0.0 | Apache-2.0 OR MIT |
| [smallvec](https://crates.io/crates/smallvec) | 1.16.7 | MIT OR Apache-2.0 |
| [spki](https://crates.io/crates/spki) | 0.8.1 | Apache-2.0 OR MIT |
| [stable_deref_trait](https://crates.io/crates/stable_deref_trait) | 1.2.1 | MIT OR Apache-2.0 |
| [strsim](https://crates.io/crates/strsim) | 0.11.1 | MIT |
| [strum_macros](https://crates.io/crates/strum_macros) | 0.28.0 | MIT |
| [subtle](https://crates.io/crates/subtle) | 2.6.1 | BSD-3-Clause |
| [syn](https://crates.io/crates/syn) | 2.0.119 | MIT OR Apache-2.0 |
| [syn](https://crates.io/crates/syn) | 3.0.12 | MIT OR Apache-2.0 |
| [synstructure](https://crates.io/crates/synstructure) | 0.13.2 | MIT |
| [tap](https://crates.io/crates/tap) | 1.0.1 | MIT |
| [target-lexicon](https://crates.io/crates/target-lexicon) | 0.13.6 | Apache-2.0 WITH LLVM-exception |
| [termcolor](https://crates.io/crates/termcolor) | 1.4.1 | Unlicense OR MIT |
| [text-size](https://crates.io/crates/text-size) | 1.1.1 | MIT OR Apache-2.0 |
| [thiserror](https://crates.io/crates/thiserror) | 1.0.69 | MIT OR Apache-2.0 |
| [thiserror](https://crates.io/crates/thiserror) | 2.0.28 | MIT OR Apache-2.0 |
| [thiserror-impl](https://crates.io/crates/thiserror-impl) | 1.0.69 | MIT OR Apache-2.0 |
| [thiserror-impl](https://crates.io/crates/thiserror-impl) | 2.0.28 | MIT OR Apache-2.0 |
| [time](https://crates.io/crates/time) | 0.3.55 | MIT OR Apache-2.0 |
| [time-core](https://crates.io/crates/time-core) | 0.1.9 | MIT OR Apache-2.0 |
| [time-macros](https://crates.io/crates/time-macros) | 0.2.32 | MIT OR Apache-2.0 |
| [toml](https://crates.io/crates/toml) | 1.2.3+spec-1.1.0 | MIT OR Apache-2.0 |
| [toml_datetime](https://crates.io/crates/toml_datetime) | 1.1.3+spec-1.1.0 | MIT OR Apache-2.0 |
| [toml_parser](https://crates.io/crates/toml_parser) | 1.1.7+spec-1.1.0 | MIT OR Apache-2.0 |
| [typenum](https://crates.io/crates/typenum) | 1.20.1 | MIT OR Apache-2.0 |
| [unicode-ident](https://crates.io/crates/unicode-ident) | 1.0.27 | (MIT OR Apache-2.0) AND Unicode-3.0 |
| [unicode-width](https://crates.io/crates/unicode-width) | 0.2.3 | MIT OR Apache-2.0 |
| [version_check](https://crates.io/crates/version_check) | 0.9.5 | MIT/Apache-2.0 |
| [walkdir](https://crates.io/crates/walkdir) | 2.5.1 | Unlicense/MIT |
| [walrus](https://crates.io/crates/walrus) | 0.29.1 | MIT/Apache-2.0 |
| [walrus-macro](https://crates.io/crates/walrus-macro) | 0.26.1 | MIT/Apache-2.0 |
| [wasm-encoder](https://crates.io/crates/wasm-encoder) | 0.245.1 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| [wasm-encoder](https://crates.io/crates/wasm-encoder) | 0.254.2 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| [wasmparser](https://crates.io/crates/wasmparser) | 0.245.1 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| [wasmparser](https://crates.io/crates/wasmparser) | 0.254.2 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| [wasmprinter](https://crates.io/crates/wasmprinter) | 0.254.2 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| [wasmtime](https://crates.io/crates/wasmtime) | 48.0.12 | Apache-2.0 WITH LLVM-exception |
| [wasmtime-environ](https://crates.io/crates/wasmtime-environ) | 48.0.12 | Apache-2.0 WITH LLVM-exception |
| [wasmtime-internal-component-util](https://crates.io/crates/wasmtime-internal-component-util) | 48.0.12 | Apache-2.0 WITH LLVM-exception |
| [wasmtime-internal-core](https://crates.io/crates/wasmtime-internal-core) | 48.0.12 | Apache-2.0 WITH LLVM-exception |
| [wasmtime-internal-cranelift](https://crates.io/crates/wasmtime-internal-cranelift) | 48.0.12 | Apache-2.0 WITH LLVM-exception |
| [wasmtime-internal-jit-icache-coherence](https://crates.io/crates/wasmtime-internal-jit-icache-coherence) | 48.0.12 | Apache-2.0 WITH LLVM-exception |
| [wasmtime-internal-unwinder](https://crates.io/crates/wasmtime-internal-unwinder) | 48.0.12 | Apache-2.0 WITH LLVM-exception |
| [wasmtime-internal-versioned-export-macros](https://crates.io/crates/wasmtime-internal-versioned-export-macros) | 48.0.12 | Apache-2.0 WITH LLVM-exception |
| [winapi-util](https://crates.io/crates/winapi-util) | 0.1.11 | Unlicense OR MIT |
| [windows](https://crates.io/crates/windows) | 0.62.2 | MIT OR Apache-2.0 |
| [windows-collections](https://crates.io/crates/windows-collections) | 0.3.2 | MIT OR Apache-2.0 |
| [windows-core](https://crates.io/crates/windows-core) | 0.62.2 | MIT OR Apache-2.0 |
| [windows-future](https://crates.io/crates/windows-future) | 0.3.2 | MIT OR Apache-2.0 |
| [windows-implement](https://crates.io/crates/windows-implement) | 0.60.2 | MIT OR Apache-2.0 |
| [windows-interface](https://crates.io/crates/windows-interface) | 0.59.3 | MIT OR Apache-2.0 |
| [windows-link](https://crates.io/crates/windows-link) | 0.2.1 | MIT OR Apache-2.0 |
| [windows-numerics](https://crates.io/crates/windows-numerics) | 0.3.1 | MIT OR Apache-2.0 |
| [windows-result](https://crates.io/crates/windows-result) | 0.4.1 | MIT OR Apache-2.0 |
| [windows-strings](https://crates.io/crates/windows-strings) | 0.5.1 | MIT OR Apache-2.0 |
| [windows-sys](https://crates.io/crates/windows-sys) | 0.61.2 | MIT OR Apache-2.0 |
| [windows-threading](https://crates.io/crates/windows-threading) | 0.2.1 | MIT OR Apache-2.0 |
| [winnow](https://crates.io/crates/winnow) | 1.0.5 | MIT |
| [winreg](https://crates.io/crates/winreg) | 0.56.0 | MIT |
| [winresource](https://crates.io/crates/winresource) | 0.1.34 | MIT |
| [wnaf](https://crates.io/crates/wnaf) | 0.14.1 | Apache-2.0 OR MIT |
| [wyz](https://crates.io/crates/wyz) | 0.5.1 | MIT |
| [x509-parser](https://crates.io/crates/x509-parser) | 0.18.1 | MIT OR Apache-2.0 |
| [yara-x](https://crates.io/crates/yara-x) | 1.25.0 | BSD-3-Clause |
| [yara-x-macros](https://crates.io/crates/yara-x-macros) | 1.25.0 | BSD-3-Clause |
| [yara-x-parser](https://crates.io/crates/yara-x-parser) | 1.25.0 | BSD-3-Clause |
| [zeroize](https://crates.io/crates/zeroize) | 1.9.2 | Apache-2.0 OR MIT |
| [zmij](https://crates.io/crates/zmij) | 1.0.23 | MIT |
