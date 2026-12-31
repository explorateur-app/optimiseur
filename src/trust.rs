//! Signature d'un programme : qui l'a signé, et le fichier est-il resté intact depuis ?
//!
//! Tout se vérifie avec ce qui est déjà sur le PC : aucune liste n'est demandée à internet.

use crate::disk::wide;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use windows::Win32::Foundation::{CloseHandle, GENERIC_READ, HANDLE, HWND};
use windows::Win32::Security::Cryptography::Catalog::*;
use windows::Win32::Security::Cryptography::{
    CERT_CHAIN_POLICY_FLAGS, CERT_CHAIN_POLICY_MICROSOFT_ROOT, CERT_CHAIN_POLICY_PARA, CERT_CHAIN_POLICY_STATUS, CERT_NAME_SIMPLE_DISPLAY_TYPE, CertGetNameStringW,
    CertVerifyCertificateChainPolicy, MICROSOFT_ROOT_CERT_CHAIN_POLICY_CHECK_APPLICATION_ROOT_FLAG,
};
use windows::Win32::Security::WinTrust::*;
use windows::Win32::Storage::FileSystem::*;
use windows::core::{GUID, PCWSTR, w};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trust {
    /// Signé par Microsoft : une pièce de Windows ou d'un de ses logiciels.
    Windows,
    /// Signature valide d'un éditeur que Windows connaît.
    Signed,
    /// Aucune signature.
    Unsigned,
    /// Signé par quelqu'un que Windows ne connaît pas : ne prouve rien.
    Unknown,
    /// Signé avec un certificat que Windows refuse.
    Refused,
    /// Signé, puis modifié : le contenu ne correspond plus à la signature.
    Broken,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sign {
    pub trust: Trust,
    /// Nom porté par la signature.
    pub maker: String,
}

impl Sign {
    pub const NONE: Sign = Sign { trust: Trust::Unsigned, maker: String::new() };

    /// La signature est valide.
    pub fn good(&self) -> bool {
        matches!(self.trust, Trust::Windows | Trust::Signed)
    }
}

const NO_SIGNATURE: [i32; 3] = [0x800B_0100u32 as i32, 0x800B_0003u32 as i32, 0x800B_0001u32 as i32];
const BAD_DIGEST: i32 = 0x8009_6010u32 as i32;
const REFUSED: [i32; 2] = [0x800B_0111u32 as i32, 0x800B_010Cu32 as i32];

/// Ni liste de révocation, ni certificat manquant : rien n'est téléchargé.
const OFFLINE: WINTRUST_DATA_PROVIDER_FLAGS = WINTRUST_DATA_PROVIDER_FLAGS(WTD_REVOCATION_CHECK_NONE.0 | WTD_CACHE_ONLY_URL_RETRIEVAL.0);

struct Closing(HANDLE);

impl Drop for Closing {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

/// Demande à Windows de vérifier, lit le nom du signataire, puis libère ce que Windows a gardé.
unsafe fn verify(data: &mut WINTRUST_DATA) -> (i32, String, bool) {
    unsafe {
        let mut action: GUID = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        data.cbStruct = size_of::<WINTRUST_DATA>() as u32;
        data.dwUIChoice = WTD_UI_NONE;
        data.fdwRevocationChecks = WTD_REVOKE_NONE;
        data.dwProvFlags = OFFLINE;
        data.dwStateAction = WTD_STATEACTION_VERIFY;
        let code = WinVerifyTrust(HWND::default(), &mut action, (data as *mut WINTRUST_DATA).cast());
        let (maker, microsoft) = signer(data.hWVTStateData);
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(HWND::default(), &mut action, (data as *mut WINTRUST_DATA).cast());
        (code, maker, microsoft)
    }
}

/// Nom du signataire, et si sa chaîne de certificats remonte à Microsoft.
unsafe fn signer(state: HANDLE) -> (String, bool) {
    unsafe {
        let data = WTHelperProvDataFromStateData(state);
        if state.is_invalid() || data.is_null() {
            return Default::default();
        }
        let s = WTHelperGetProvSignerFromChain(data, 0, false, 0);
        if s.is_null() {
            return Default::default();
        }
        let c = WTHelperGetProvCertFromChain(s, 0);
        if c.is_null() || (*c).pCert.is_null() {
            return Default::default();
        }
        let mut name = [0u16; 256];
        let len = CertGetNameStringW((*c).pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None, Some(&mut name)) as usize;
        let maker = String::from_utf16_lossy(&name[..len.saturating_sub(1).min(255)]).trim().to_owned();
        // Deux racines : celle de Windows, et celle des autres logiciels de Microsoft.
        let microsoft = !(*s).pChainContext.is_null()
            && [CERT_CHAIN_POLICY_FLAGS(0), MICROSOFT_ROOT_CERT_CHAIN_POLICY_CHECK_APPLICATION_ROOT_FLAG].into_iter().any(|flags| {
                let para = CERT_CHAIN_POLICY_PARA { cbSize: size_of::<CERT_CHAIN_POLICY_PARA>() as u32, dwFlags: flags, ..Default::default() };
                let mut status = CERT_CHAIN_POLICY_STATUS { cbSize: size_of::<CERT_CHAIN_POLICY_STATUS>() as u32, ..Default::default() };
                CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_MICROSOFT_ROOT, (*s).pChainContext, &para, &mut status).as_bool() && status.dwError == 0
            });
        (maker, microsoft)
    }
}

fn judge(code: i32, maker: String, microsoft: bool) -> Sign {
    // « Hardware Compatibility » : Microsoft a seulement validé le pilote d'un autre.
    let windows = microsoft && maker.starts_with("Microsoft") && !maker.contains("Hardware Compatibility") && !maker.contains("3rd Party") && !maker.contains("Third Party");
    let trust = match code {
        0 if windows => Trust::Windows,
        0 => Trust::Signed,
        BAD_DIGEST => Trust::Broken,
        c if REFUSED.contains(&c) => Trust::Refused,
        c if NO_SIGNATURE.contains(&c) => Trust::Unsigned,
        // Fichier absent ou illisible : rien à croire.
        c if (c as u32) >> 16 == 0x8007 || c as u32 == 0x8009_2003 => Trust::Unsigned,
        _ => Trust::Unknown,
    };
    Sign { trust, maker }
}

/// Signature rangée dans le fichier lui-même.
fn embedded(path: &[u16]) -> Sign {
    unsafe {
        let mut file = WINTRUST_FILE_INFO { cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32, pcwszFilePath: PCWSTR(path.as_ptr()), ..Default::default() };
        let mut data = WINTRUST_DATA { dwUnionChoice: WTD_CHOICE_FILE, Anonymous: WINTRUST_DATA_0 { pFile: &mut file }, ..Default::default() };
        let (code, maker, microsoft) = verify(&mut data);
        judge(code, maker, microsoft)
    }
}

/// Signature rangée à part, dans les catalogues de Windows : le cas de presque tous ses fichiers.
fn catalogued(path: &[u16]) -> Option<Sign> {
    unsafe {
        let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
        let file = Closing(CreateFileW(PCWSTR(path.as_ptr()), GENERIC_READ.0, share, None, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, None).ok()?);
        for algorithm in [w!("SHA256"), w!("SHA1")] {
            let mut admin = 0isize;
            if CryptCATAdminAcquireContext2(&mut admin, None, algorithm, None, None).is_err() {
                continue;
            }
            let mut hash = [0u8; 64];
            let mut size = hash.len() as u32;
            let _ = SetFilePointerEx(file.0, 0, None, FILE_BEGIN);
            let mut sign = None;
            if CryptCATAdminCalcHashFromFileHandle2(admin, file.0, &mut size, Some(hash.as_mut_ptr()), None).is_ok() && size as usize <= hash.len() {
                let found = CryptCATAdminEnumCatalogFromHash(admin, &hash[..size as usize], None, None);
                if found != 0 {
                    let mut info = CATALOG_INFO { cbStruct: size_of::<CATALOG_INFO>() as u32, ..Default::default() };
                    if CryptCATCatalogInfoFromContext(found, &mut info, 0).is_ok() {
                        let tag: Vec<u16> = hash[..size as usize].iter().flat_map(|b| format!("{b:02X}").encode_utf16().collect::<Vec<_>>()).chain([0]).collect();
                        let mut member = WINTRUST_CATALOG_INFO {
                            cbStruct: size_of::<WINTRUST_CATALOG_INFO>() as u32,
                            pcwszCatalogFilePath: PCWSTR(info.wszCatalogFile.as_ptr()),
                            pcwszMemberTag: PCWSTR(tag.as_ptr()),
                            pcwszMemberFilePath: PCWSTR(path.as_ptr()),
                            hMemberFile: file.0,
                            pbCalculatedFileHash: hash.as_mut_ptr(),
                            cbCalculatedFileHash: size,
                            hCatAdmin: admin,
                            ..Default::default()
                        };
                        let mut data = WINTRUST_DATA { dwUnionChoice: WTD_CHOICE_CATALOG, Anonymous: WINTRUST_DATA_0 { pCatalog: &mut member }, ..Default::default() };
                        let (code, maker, microsoft) = verify(&mut data);
                        sign = Some(judge(code, maker, microsoft)).filter(Sign::good);
                    }
                    let _ = CryptCATAdminReleaseCatalogContext(admin, found, 0);
                }
            }
            let _ = CryptCATAdminReleaseContext(admin, 0);
            if sign.is_some() {
                return sign;
            }
        }
        None
    }
}

/// Signature d'un fichier, sans mémoire des réponses.
pub fn of(path: &Path) -> Sign {
    let w = wide(path);
    let sign = embedded(&w);
    if sign.trust == Trust::Unsigned { catalogued(&w).unwrap_or(sign) } else { sign }
}

/// Garde les réponses le temps d'une analyse : un même programme revient souvent.
#[derive(Default)]
pub struct Trusts {
    seen: Mutex<HashMap<PathBuf, Sign>>,
}

impl Trusts {
    pub fn of(&self, path: &Path) -> Sign {
        let key = PathBuf::from(path.to_string_lossy().to_lowercase());
        if let Some(s) = self.seen.lock().unwrap_or_else(|e| e.into_inner()).get(&key) {
            return s.clone();
        }
        let sign = of(path);
        self.seen.lock().unwrap_or_else(|e| e.into_inner()).insert(key, sign.clone());
        sign
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn windows() -> PathBuf {
        PathBuf::from(std::env::var_os("SystemRoot").unwrap())
    }

    #[test]
    fn windows_knows_its_own_files() {
        for name in ["explorer.exe", r"System32\notepad.exe", r"System32\kernel32.dll", r"System32\ntoskrnl.exe", r"System32\drivers\ntfs.sys"] {
            let s = of(&windows().join(name));
            assert_eq!(s.trust, Trust::Windows, "{name} {s:?}");
            assert!(s.maker.starts_with("Microsoft"), "{name} {s:?}");
        }
        let trusts = Trusts::default();
        let exe = windows().join(r"System32\cmd.exe");
        assert_eq!(trusts.of(&exe), trusts.of(&PathBuf::from(exe.to_string_lossy().to_uppercase())));
        assert_eq!(trusts.seen.lock().unwrap().len(), 1);
    }

    #[test]
    fn a_changed_or_homemade_program_is_not_trusted() {
        let root = std::env::temp_dir().join(format!("opti-signature-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        // Fait maison : aucune signature.
        let plain = root.join("maison.exe");
        std::fs::write(&plain, crate::pe::tests::plain()).unwrap();
        assert_eq!(of(&plain), Sign::NONE);
        assert_eq!(of(&root.join("absent.exe")).trust, Trust::Unsigned);
        std::fs::write(root.join("texte.txt"), "bonjour").unwrap();
        assert_eq!(of(&root.join("texte.txt")).trust, Trust::Unsigned);
        // Un fichier de Windows signé dans le fichier même : copié, il reste bon ; modifié d'un octet, non.
        let signed = ["ntoskrnl.exe", "winload.exe", "ci.dll", "hal.dll"].iter().map(|n| windows().join("System32").join(n)).find(|p| {
            std::fs::read(p).ok().and_then(|d| crate::pe::parse(&d, d.len() as u64)).is_some_and(|pe| pe.signed) && embedded(&wide(p)).trust == Trust::Windows
        });
        let signed = signed.expect("aucun fichier de Windows signé dans le fichier même");
        let mut data = std::fs::read(&signed).unwrap();
        let copy = root.join("copie.exe");
        std::fs::write(&copy, &data).unwrap();
        assert_eq!(of(&copy).trust, Trust::Windows, "{signed:?}");
        let code = crate::pe::parse(&data, data.len() as u64).unwrap().sections.into_iter().find(|s| s.code).unwrap();
        data[(code.at + code.size / 2) as usize] ^= 0x55;
        let changed = root.join("modifie.exe");
        std::fs::write(&changed, &data).unwrap();
        let s = of(&changed);
        assert_eq!(s.trust, Trust::Broken, "{s:?}");
        assert!(s.maker.starts_with("Microsoft") && !s.good());
        let _ = std::fs::remove_dir_all(&root);
    }
}
