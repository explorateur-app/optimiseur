//! Les marques : ce que le contenu d'un fichier laisse voir de ce qu'il sait faire.
//!
//! Un voleur de comptes connaît par cœur les cachettes des navigateurs, un rançongiciel
//! efface les sauvegardes, un mineur parle à son bassin de minage. Ces chaînes sont rangées
//! par familles et cherchées toutes ensemble, en une seule passe sur les octets du fichier,
//! en lettres d'un octet comme de deux. Ce module ne juge pas : il relève. Les règles qui
//! combinent ces relevés sont dans `clues`.
//!
//! Les chaînes sont brouillées dans le programme et ne sont remises au clair qu'en mémoire :
//! sans cela, un antivirus prendrait l'Optimiseur lui-même pour ce qu'il cherche.

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, AhoCorasickKind};
use std::sync::OnceLock;

/// Version des marques et des règles. À augmenter à chaque changement : la mémoire des
/// fichiers déjà jugés ne vaut que pour la version qui les a jugés.
pub const VERSION: u32 = 1;

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Dossier de profil d'un navigateur courant.
    Browser,
    /// Dossier de profil d'un navigateur que presque personne n'utilise : seuls les voleurs en tiennent la liste.
    Obscure,
    /// Fichier où un navigateur range mots de passe et cookies.
    Store,
    /// Portefeuille de cryptomonnaie.
    Wallet,
    /// Extension de navigateur : portefeuille ou gestionnaire de mots de passe.
    Ext,
    /// Messagerie.
    Messenger,
    /// Jeton de connexion Discord.
    Token,
    /// Ce qui touche à Discord sans être un vol à coup sûr.
    Discord,
    /// Comptes de jeux, de VPN, de transfert de fichiers.
    Game,
    /// Noms des fichiers où un voleur range son butin.
    Loot,
    /// De quoi envoyer des fichiers ailleurs.
    Exfil,
    /// Sites qui disent l'adresse et le pays du PC.
    Recon,
    /// Commandes qui effacent les sauvegardes de Windows.
    Ransom,
    /// Phrases d'un message de rançon.
    Note,
    Miner,
    /// Marque propre à un logiciel malveillant connu.
    Family,
    /// Outil d'attaque connu.
    Tool,
    /// Le dossier où ses auteurs le rangent.
    Pdb,
    /// Commandes et réglages qui désarment l'antivirus de Windows.
    Evasion,
    /// De quoi aveugler le contrôle des scripts de Windows.
    Amsi,
    AmsiPatch,
    /// Machines virtuelles et outils d'analyse.
    AntiVm,
    /// Fonctions qui servent à écrire dans un autre programme.
    Hollow,
    /// Fonctions qui vident un programme pour s'y loger.
    Unmap,
    Reflect,
    /// Clés du registre qui font sauter la demande d'autorisation de Windows.
    Uac,
    UacTool,
    /// Outils de Windows détournés.
    Lolbin,
    /// S'efface lui-même après coup.
    Melt,
    /// Formes d'adresses de cryptomonnaie.
    Clip,
    Clipboard,
    Keys,
    Bot,
    Spread,
    /// Code d'attaque standard.
    Code,
    /// Programme entier écrit sous forme de texte.
    Encoded,
    /// Brouilleur de code .NET.
    Dotnet,
    /// Emballage : script transformé en programme.
    Pack,
    Sfx,
    PyCred,
    PyNet,
    PySpy,
    /// Pilote connu pour être détourné.
    Driver,
    Persist,
    /// Vol des mots de passe de Windows.
    Dump,
    Wipe,
    /// Adresses qui servent à piloter un PC à distance.
    Net,
    /// Liste d'antivirus.
    AvList,
    /// Macro qui se lance toute seule.
    Auto,
    /// Ce qu'une macro ne devrait pas faire.
    VbaRun,
    Smuggle,
    Rtf,
    Pdf,
    /// Un raccourci rangé dans un autre fichier.
    LnkIn,
    /// Un programme rangé dans un autre fichier.
    Mz,
    Url,
}

const KINDS: usize = Kind::Url as usize + 1;

struct Row {
    kind: Kind,
    text: &'static [u8],
    label: &'static [u8],
}

const fn veil<const N: usize>(plain: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        out[i] = plain[i] ^ 0x5A ^ (i as u8).wrapping_mul(7);
        i += 1;
    }
    out
}

/// Remet au clair une chaîne brouillée par `veiled!`.
///
/// La clé est lue d'une façon que le compilateur ne peut pas deviner. Sans cela, la version
/// optimisée fait le calcul à l'avance et range la chaîne en clair dans le programme : il se
/// signalerait lui-même, et d'autres antivirus avec lui.
#[inline(never)]
pub fn reveal(veiled: &[u8]) -> Vec<u8> {
    static KEY: u8 = 0x5A;
    // Lecture « volatile » : toujours faite pour de bon, jamais remplacée par sa valeur.
    let key = unsafe { std::ptr::read_volatile(&raw const KEY) };
    veiled.iter().enumerate().map(|(i, b)| b ^ key ^ (i as u8).wrapping_mul(7)).collect()
}

/// Range une chaîne dans le programme sous une forme brouillée.
#[macro_export]
macro_rules! veiled {
    ($text:expr) => {{
        const T: &[u8] = $text;
        const V: [u8; T.len()] = $crate::marks::veil_for::<{ T.len() }>(T);
        &V as &'static [u8]
    }};
}

#[doc(hidden)]
pub const fn veil_for<const N: usize>(plain: &[u8]) -> [u8; N] {
    veil::<N>(plain)
}

/// Une chaîne sensible, brouillée dans le programme, rendue en clair.
#[macro_export]
macro_rules! hidden {
    ($text:literal) => {
        String::from_utf8($crate::marks::reveal($crate::veiled!($text.as_bytes()))).unwrap_or_default()
    };
}

/// Un mot sensible, brouillé dans le programme et remis au clair une seule fois, au premier besoin.
#[macro_export]
macro_rules! word {
    ($text:literal) => {{
        static CLEAR: std::sync::OnceLock<String> = std::sync::OnceLock::new();
        CLEAR.get_or_init(|| $crate::hidden!($text)).as_str()
    }};
}

macro_rules! table {
    ($($kind:ident { $($text:literal $(=> $label:literal)?),+ $(,)? })+) => {
        const TABLE: &[Row] = &[$($(Row { kind: Kind::$kind, text: veiled!($text), label: table!(@label $($label)?) },)+)+];
    };
    (@label) => { &[] };
    (@label $label:literal) => { veiled!($label) };
}

table! {
    Browser {
        b"\\google\\chrome\\user data", b"\\microsoft\\edge\\user data", b"\\bravesoftware\\brave-browser", b"\\opera software\\opera stable",
        b"\\opera software\\opera gx stable", b"\\yandex\\yandexbrowser\\user data", b"\\vivaldi\\user data", b"\\mozilla\\firefox\\profiles",
        b"\\chromium\\user data", b"\\waterfox\\profiles", b"\\thunderbird\\profiles", b"\\moonchild productions\\pale moon", b"\\librewolf\\profiles",
        b"\\google\\chrome sxs\\user data", b"\\google\\chrome beta\\user data",
    }
    Obscure {
        b"\\amigo\\user data", b"\\kometa\\user data", b"\\orbitum\\user data", b"\\torch\\user data", b"\\7star\\7star\\user data",
        b"\\sputnik\\sputnik\\user data", b"\\centbrowser\\user data", b"\\uran\\user data", b"\\iridium\\user data",
        b"\\epic privacy browser\\user data", b"\\comodo\\dragon\\user data", b"\\coccoc\\browser\\user data", b"\\slimjet\\user data",
        b"\\liebao\\user data", b"\\elements browser\\user data", b"\\citrio\\user data", b"\\coowon\\coowon\\user data", b"\\chedot\\user data",
        b"\\360browser\\browser\\user data", b"\\8pecxstudios\\cyberfox", b"\\comodo\\icedragon", b"\\k-meleon\\", b"\\qip surf\\user data",
        b"\\maxthon3\\users", b"\\nichrome\\user data", b"\\mail.ru\\atom\\user data", b"\\cryptotab browser\\user data", b"\\superbird\\user data",
        b"\\mapleStudio\\chromeplus", b"\\netbox browser\\user data", b"\\ucozmedia\\uran", b"\\fenrir inc\\sleipnir",
    }
    Store {
        b"logins.json", b"key4.db", b"cookies.sqlite", b"signons.sqlite", b"formhistory.sqlite", b"\\login data", b"\\web data",
        b"\\network\\cookies", b"local extension settings", b"select origin_url, username_value, password_value",
        b"select host_key, name, encrypted_value", b"select name_on_card", b"from credit_cards", b"from logins", b"from moz_cookies",
        b"encryptedusername", b"password_value", b"card_number_encrypted",
    }
    Wallet {
        b"wallet.dat", b"\\ethereum\\keystore", b"exodus.wallet", b"\\electrum\\wallets", b"\\atomic\\local storage\\leveldb",
        b"\\coinomi\\coinomi\\wallets", b"\\guarda\\local storage", b"\\armory\\", b"\\bytecoin\\", b"\\com.liberty.jaxx", b"\\jaxx\\local storage",
        b"\\zcash\\", b"\\binance\\app-store.json", b"\\daedalus mainnet", b"\\monero\\wallets", b"\\walletwasabi\\client\\wallets",
        b"\\bitcoin\\wallets", b"\\dogecoin\\", b"\\dashcore\\", b"\\multibit", b"\\ledger live", b"\\trezor suite", b"\\electron cash\\wallets",
        b"\\mymonero\\", b"\\sparrow\\wallets", b"\\electrum-ltc\\wallets", b"\\exodus\\", b"\\tonkeeper", b"\\bitpay\\", b"\\coinbase wallet",
    }
    Ext {
        b"nkbihfbeogaeaoehlefnkodbefgpgknn", b"ejbalbakoplchlghecdalmeeeajnimhm", b"bfnaelmomeimhlpmgjnjophhpkkoljpa", b"ibnejdfjmmkpcnlpebklmnkoeoihofec",
        b"fhbohimaelbohpjbbldcngcnapndodjp", b"hnfanknocfeofbddgcijnmhnfnkdnaad", b"fnjhmkhhmkbjkkabndcnnogagogbneec", b"egjidjbpglichdcondbcbdnbeeppgdph",
        b"aholpfdialjgjfhomihkjbmgjidlcdno", b"dmkamcknogkgcdfhhbddcghachkejeap", b"bhhhlbepdkbapadjdnnojkbgioiodbic", b"acmacodkjbdgmoleebolmdjonilkdbch",
        b"mcohilncbfahbmgdjkbpemcciiolgcge", b"afbcbjpbpfadlkmhmclhkeeodmamcflc", b"ffnbelfdoeiohenkjibnmadjiehjhajb", b"jbdaocneiiinmjbjlgalhcelgbejmnid",
        b"hpglfhgfnhbgpjdenjgmdgoeiappafln", b"nngceckbapebfimnlniiiahkandclblb", b"gaedmjdfmmahhbjefcbgaolhhanlaolb", b"hdokiejnpimakedhajhdlcegeplioahd",
        b"aeblfdkhhhdcdjpifhhbdiojplfjncoa", b"bhghoamapcdpbohphigoooaddinpkbai", b"fdjamakpfbbddfjaooikfcpapjohcfmg",
    }
    Messenger {
        b"discord\\local storage\\leveldb", b"\\discordcanary\\", b"\\discordptb\\", b"\\lightcord\\", b"\\telegram desktop\\tdata", b"key_datas",
        b"\\signal\\sql", b"\\element\\local storage", b"\\whatsapp\\local storage", b"\\.purple\\accounts.xml", b"\\psi+\\profiles", b"\\psi\\profiles",
        b"\\skype for desktop\\", b"\\viberpc\\", b"\\tox\\", b"\\icq\\0001",
    }
    Token {
        b"dqw4w9wgxcq:", b"[\\w-]{24}\\.[\\w-]{6}\\.[\\w-]{27}", b"mfa\\.[\\w-]{84}", b"[\\w-]{24,26}\\.[\\w-]{6}\\.[\\w-]{25,110}",
        b"[\\w-]{26}\\.[\\w-]{6}\\.[\\w-]{38}", b"/users/@me/billing/payment-sources", b"/users/@me/outbound-promotions/codes",
        b"[\\w-]{24}\\.[\\w-]{6}\\.[\\w-]{25,110}",
    }
    Discord {
        b"discord.com/api/v9/users/@me", b"discord.com/api/v10/users/@me", b"discordapp.com/api/v6/users/@me", b"discordapp.com/api/v9/users/@me",
        b"discord_desktop_core", b"\\discord\\app-", b"discord\\local state", b"/users/@me/relationships", b"/users/@me/guilds",
    }
    Game {
        b"loginusers.vdf", b"\\steam\\ssfn", b"launcher_accounts.json", b"launcher_profiles.json", b"\\.lunarclient\\settings\\game\\accounts.json",
        b"\\growtopia\\save.dat", b".roblosecurity", b"\\riot games\\riot client\\data", b"\\battle.net\\", b"\\ubisoft game launcher",
        b"recentservers.xml", b"sitemanager.xml", b"martin prikryl\\winscp 2\\sessions", b"\\nordvpn\\", b"\\openvpn connect\\profiles", b"\\protonvpn\\",
        b"wcx_ftp.ini", b"simontatham\\putty\\sessions", b"\\microsoft\\protect\\", b"\\microsoft\\credentials\\", b"\\epicgameslauncher\\saved\\config",
        b"\\.feather\\accounts.json", b"\\essential\\microsoft_accounts.json", b"\\badlion client\\accounts", b"\\tlauncher\\tlauncherprofiles.json",
        b"\\meteor-client\\accounts.nbt", b"\\rockstar games\\", b"\\origin\\local", b"\\uplay\\",
    }
    Loot {
        b"passwords.txt", b"cookies.txt", b"autofill.txt", b"autofills.txt", b"creditcards.txt", b"credit cards.txt", b"\\cards.txt",
        b"system info.txt", b"systeminfo.txt", b"user information.txt", b"userinformation.txt", b"screenshot.png", b"screenshot.jpg", b"tokens.txt",
        b"discord tokens", b"wallets.txt", b"important files", b"processlist.txt", b"installed software.txt", b"installedsoftware.txt", b"webcam.jpg",
        b"keylogs.txt", b"clipboard.txt", b"browsers\\passwords", b"\\cookies\\", b"domaindetects.txt", b"installedbrowsers.txt", b"information.txt",
    }
    Exfil {
        b"api.telegram.org/bot", b"/senddocument", b"/sendmessage?chat_id=", b"discord.com/api/webhooks", b"discordapp.com/api/webhooks",
        b"canary.discord.com/api/webhooks", b"ptb.discord.com/api/webhooks", b"api.anonfiles.com/upload", b"api.gofile.io", b"gofile.io/uploadfile",
        b"transfer.sh/", b"api.bayfiles.com", b"catbox.moe/user/api.php", b"/api/webhooks/", b"file.io/?expires", b"oshi.at/", b"pixeldrain.com/api/file",
    }
    Recon {
        b"api.ipify.org", b"ip-api.com", b"ipinfo.io", b"geolocation-db.com", b"icanhazip.com", b"ifconfig.me", b"checkip.dyndns.org",
        b"checkip.amazonaws.com", b"myexternalip.com", b"wtfismyip.com", b"api.myip.com", b"ipwho.is", b"freegeoip", b"iplogger.org", b"grabify.link",
        b"ident.me", b"ipapi.co", b"api.db-ip.com",
    }
    Ransom {
        b"vssadmin delete shadows", b"vssadmin.exe delete shadows", b"shadowcopy delete", b"wbadmin delete catalog", b"wbadmin delete systemstatebackup",
        b"wbadmin delete backup", b"recoveryenabled no", b"bootstatuspolicy ignoreallfailures", b"delete shadows /all", b"resize shadowstorage",
        b"get-wmiobject win32_shadowcopy | foreach-object {$_.delete();}", b"win32_shadowcopy).delete()",
    }
    Note {
        b"your files have been encrypted", b"your files are encrypted", b"files have been encrypted", b"all of your files", b"decrypt your files",
        b"your personal files", b"your important files", b"have been locked", b"how to decrypt", b"how_to_decrypt", b"readme_for_decrypt",
        b"decrypt_instruction", b"recover your files", b"restore your files", b"read_it.txt", b"recover-files", b"restore-my-files", b"pay the ransom",
        b"send bitcoin", b"bitcoin address", b"decryption key", b"decryption tool", b"vos fichiers ont", b"your network has been", b"data will be published",
        b"all your files", b"files were encrypted", b"unique decryption",
    }
    Miner {
        b"stratum+tcp://", b"stratum+ssl://", b"stratum+tls://", b"stratum2+tcp://", b"donate-level", b"xmrig", b"randomx", b"cryptonight",
        b"cpu-max-threads-hint", b"nicehash", b"minexmr.com", b"supportxmr.com", b"nanopool.org", b"2miners.com", b"moneroocean.stream", b"hashvault.pro",
        b"herominers.com", b"f2pool.com", b"ethermine.org", b"unmineable.com", b"minergate.com", b"mining.subscribe", b"mining.authorize", b"xmr-stak",
        b"cpuminer", b"lolminer", b"nbminer", b"phoenixminer", b"teamredminer", b"kawpow", b"\"donate-over-proxy\"", b"\"rig-id\"",
    }
    Family {
        b"asyncmutex_6si8okpnk" => b"AsyncRAT", b"asyncrat" => b"AsyncRAT", b"dcratmutex_qwqdanchun" => b"DcRat", b"qwqdanchun" => b"DcRat",
        b"venomrat" => b"VenomRAT", b"xworm v" => b"XWorm", b"xwormmm" => b"XWorm", b"quasarrat" => b"Quasar", b"quasar.client" => b"Quasar",
        b"quasar client" => b"Quasar", b"remcos_mutex_inj" => b"Remcos", b"breaking-security.net" => b"Remcos", b"remcos v" => b"Remcos",
        b"remcos agent" => b"Remcos", b"nanocore client" => b"NanoCore", b"nanocore.clientplugin" => b"NanoCore", b"dc_mutex-" => b"DarkComet",
        b"darkcomet" => b"DarkComet", b"agenttesla" => b"Agent Tesla", b"agent tesla" => b"Agent Tesla", b"gh0st rat" => b"Gh0st",
        b"orcus.shared" => b"Orcus", b"orcus.plugins" => b"Orcus", b"warzone160" => b"Warzone", b"hostid-%rand%" => b"NetWire",
        b"pandorahvnc" => b"Pandora hVNC", b"pandora hvnc" => b"Pandora hVNC", b"luminositylink" => b"LuminosityLink", b"imminent-monitor" => b"Imminent Monitor",
        b"imminentmonitor" => b"Imminent Monitor", b"blackshades" => b"BlackShades", b"xtremerat" => b"Xtreme RAT", b"njrat v" => b"njRAT",
        b"njw0rm" => b"njRAT", b"limerat-" => b"LimeRAT", b"revenge-rat" => b"Revenge RAT", b"revengerat" => b"Revenge RAT", b"bitrat.exe" => b"BitRAT",
        b"silverrat" => b"SilverRAT", b"sectoprat" => b"SectopRAT", b"arrowrat" => b"ArrowRAT", b"crimsonrat" => b"Crimson RAT", b"babylonrat" => b"Babylon RAT",
        b"discord rat" => b"Discord RAT", b"discordrat" => b"Discord RAT", b"pysilon" => b"PySilon", b"blank grabber" => b"Blank Grabber",
        b"blankgrabber" => b"Blank Grabber", b"blank.aes" => b"Blank Grabber", b"bound.blank" => b"Blank Grabber", b"luna grabber" => b"Luna Grabber",
        b"luna-grabber" => b"Luna Grabber", b"creal stealer" => b"Creal", b"wasp stealer" => b"W4SP", b"w4sp stealer" => b"W4SP", b"w4sp-stealer" => b"W4SP",
        b"hazard token grabber" => b"Hazard Grabber", b"hazard-token-grabber" => b"Hazard Grabber", b"umbral stealer" => b"Umbral",
        b"umbral-stealer" => b"Umbral", b"phemedrone" => b"Phemedrone", b"whitesnake stealer" => b"WhiteSnake", b"stormkitty" => b"StormKitty",
        b"prynt stealer" => b"Prynt", b"worldwind stealer" => b"WorldWind", b"44caliber" => b"44Caliber", b"redline stealer" => b"RedLine", b"redlinestealer" => b"RedLine",
        b"lumma stealer" => b"Lumma", b"lummac2" => b"Lumma", b"vidar stealer" => b"Vidar", b"raccoon stealer" => b"Raccoon", b"raccoonstealer" => b"Raccoon",
        b"rhadamanthys" => b"Rhadamanthys", b"risepro" => b"RisePro", b"metastealer" => b"MetaStealer", b"mars stealer" => b"Mars", b"aurora stealer" => b"Aurora",
        b"azorult" => b"Azorult", b"predator the thief" => b"Predator", b"snakekeylogger" => b"Snake Keylogger", b"snake keylogger" => b"Snake Keylogger",
        b"404 keylogger" => b"404 Keylogger", b"404keylogger" => b"404 Keylogger", b"hawkeye keylogger" => b"HawkEye", b"lokibot" => b"LokiBot",
        b"formbook" => b"FormBook", b"exela stealer" => b"Exela", b"exelastealer" => b"Exela", b"stealerium" => b"Stealerium", b"doenerium" => b"Doenerium",
        b"skuld stealer" => b"Skuld", b"chaos ransomware" => b"Chaos", b"chaos builder" => b"Chaos", b"hiddentear" => b"Hidden Tear",
        b"hidden tear" => b"Hidden Tear", b"wanadecryptor" => b"WannaCry", b"wannacry" => b"WannaCry", b"wncry@2ol7" => b"WannaCry", b"lockbit black" => b"LockBit",
        b"lockbit 3.0" => b"LockBit", b"beacon.x64.dll" => b"Cobalt Strike", b"beacon.x86.dll" => b"Cobalt Strike", b"%s as %s\\%s: %d" => b"Cobalt Strike",
        b"downloadstring('http://127.0.0.1:%u/')" => b"Cobalt Strike", b"cobaltstrike" => b"Cobalt Strike",
        b"meterpreter" => b"Metasploit", b"metsrv.dll" => b"Metasploit", b"ext_server_stdapi" => b"Metasploit", b"priv_passwd_get_sam_hashes" => b"Metasploit",
        b"sliverpb" => b"Sliver", b"bishopfox/sliver" => b"Sliver", b"havocframework" => b"Havoc", b"bruteratel" => b"Brute Ratel",
        b"token grabber" => b"voleur de comptes Discord", b"tokengrabber" => b"voleur de comptes Discord", b"token-grabber" => b"voleur de comptes Discord",
        b"password stealer" => b"voleur de mots de passe", b"passwordstealer" => b"voleur de mots de passe", b"cookie stealer" => b"voleur de cookies",
        b"cookiestealer" => b"voleur de cookies", b"discord stealer" => b"voleur de comptes Discord", b"roblox cookie" => b"voleur de comptes Roblox",
        b"memz trojan" => b"MEMZ", b"geometry dash auto speedhack" => b"MEMZ",
    }
    Tool {
        b"mimikatz" => b"mimikatz", b"sekurlsa::" => b"mimikatz", b"lsadump::" => b"mimikatz", b"gentilkiwi" => b"mimikatz", b"benjamin delpy" => b"mimikatz",
        b"kuhl_m_sekurlsa" => b"mimikatz", b"invoke-mimikatz" => b"mimikatz", b"sharphound" => b"SharpHound",
        b"rubeus.exe" => b"Rubeus", b"rubeus.commands" => b"Rubeus", b"seatbelt.commands" => b"Seatbelt", b"safetykatz" => b"SafetyKatz", b"lazagne" => b"LaZagne",
        b"webbrowserpassview" => b"WebBrowserPassView", b"chromepass" => b"ChromePass", b"passwordfox" => b"PasswordFox", b"mailpassview" => b"Mail PassView",
        b"powersploit" => b"PowerSploit", b"invoke-shellcode" => b"PowerSploit", b"invoke-reflectivepeinjection" => b"PowerSploit",
        b"invoke-powershelltcp" => b"Nishang", b"invoke-kerberoast" => b"PowerView", b"invoke-bloodhound" => b"BloodHound", b"powerview.ps1" => b"PowerView",
        b"invoke-empire" => b"Empire", b"invoke-psinject" => b"Empire", b"sharpchrome" => b"SharpChrome", b"sharpdpapi" => b"SharpDPAPI",
        b"sharpkatz" => b"SharpKatz", b"nanodump" => b"NanoDump", b"pypykatz" => b"pypykatz", b"secretsdump" => b"secretsdump", b"crackmapexec" => b"CrackMapExec",
        b"uacme" => b"UACMe", b"hackbrowserdata" => b"HackBrowserData", b"chromelevator" => b"Chrome App-Bound Decryptor", b"chrome-app-bound-encryption-decryption" => b"Chrome App-Bound Decryptor",
        b"defender control" => b"Defender Control", b"defendercontrol" => b"Defender Control", b"dcontrol.exe" => b"Defender Control", b"disable-defender" => b"coupe-Defender",
        b"defender-remover" => b"Defender Remover", b"defender remover" => b"Defender Remover", b"edrsandblast" => b"EDRSandblast",
        b"terminator.sys" => b"Terminator", b"processhollowing" => b"injecteur", b"process hollowing" => b"injecteur", b"shellcodeloader" => b"chargeur de code d'attaque",
        b"shellcode loader" => b"chargeur de code d'attaque", b"shellcoderunner" => b"chargeur de code d'attaque",
    }
    Pdb {
        b"\\stealer\\" => b"stealer", b"\\ransomware\\" => b"ransomware", b"\\keylogger\\" => b"keylogger", b"\\backdoor\\" => b"backdoor", b"\\rootkit\\" => b"rootkit",
        b"\\crypter\\" => b"crypter", b"\\clipper\\" => b"clipper", b"\\grabber\\" => b"grabber", b"\\botnet\\" => b"botnet", b"\\trojan\\" => b"trojan",
        b"\\malware\\" => b"malware", b"\\ransom\\" => b"ransom", b"\\hvnc\\" => b"hvnc", b"\\runpe\\" => b"runpe", b"\\dropper\\" => b"dropper",
        b"\\cryptolocker\\" => b"cryptolocker", b"\\miner\\release\\" => b"miner", b"\\rat\\release\\" => b"rat", b"\\rat\\obj\\" => b"rat",
        b"\\stub\\obj\\release\\stub.pdb" => b"stub", b"\\client\\obj\\release\\client.pdb" => b"client", b"\\stealer.pdb" => b"stealer", b"\\keylogger.pdb" => b"keylogger",
        b"\\ransomware.pdb" => b"ransomware", b"\\loader\\obj\\release\\loader.pdb" => b"loader", b"\\uacbypass" => b"uacbypass", b"\\bypassuac" => b"bypassuac",
        b"\\amsibypass" => b"amsibypass", b"\\antivm\\" => b"antivm", b"\\injector\\release\\" => b"injector",
    }
    Evasion {
        b"add-mppreference", b"-exclusionpath", b"-exclusionprocess", b"-exclusionextension", b"set-mppreference", b"disablerealtimemonitoring",
        b"disablebehaviormonitoring", b"disableioavprotection", b"disableonaccessprotection", b"disablescanonrealtimeenable", b"disableblockatfirstseen",
        b"disablescriptscanning", b"-removedefinitions", b"sc stop windefend", b"net stop windefend", b"sc delete windefend",
        b"sc config windefend start= disabled", b"advfirewall set allprofiles state off", b"firewall set opmode disable",
        b"set-netfirewallprofile -enabled false", b"wevtutil cl ", b"clear-eventlog", b"usn deletejournal", b"tamperprotection\" /t reg_dword /d 0",
        b"disableantispyware\" /t reg_dword /d 1", b"disabletaskmgr\" /t reg_dword /d 1", b"-submitsamplesconsent 2", b"-mapsreporting 0",
        b"-puaprotection 0", b"uninstall-windowsfeature -name windows-defender", b"stop-service windefend", b"sc stop sense", b"sc stop wdnissvc",
        b"sc stop securityhealthservice", b"/v \"disableantispyware\"", b"/v disableantispyware", b"/v disablerealtimemonitoring", b"/v enablelua /t reg_dword /d 0",
        b"/v \"enablelua\" /t reg_dword /d \"0\"", b"consentpromptbehavioradmin /t reg_dword /d 0", b"/v disabletaskmgr", b"/v disableregistrytools",
    }
    Amsi { b"amsiinitfailed", b"amsiutils", b"amsiscanbuffer", b"amsi.dll" }
    AmsiPatch { b"\xb8\x57\x00\x07\x80\xc3", b"0xb8, 0x57, 0x00, 0x07, 0x80, 0xc3", b"0xb8,0x57,0x00,0x07,0x80,0xc3", b"b857000780c3" }
    AntiVm {
        b"sbiedll.dll", b"vboxservice", b"vboxtray", b"vmtoolsd", b"vmwaretray", b"vmwareuser", b"vmusrvc", b"qemu-ga", b"vboxguest", b"vboxmouse",
        b"vboxvideo", b"vmmouse", b"\\\\.\\vboxminirdrdn", b"hardware\\acpi\\dsdt\\vbox__", b"wine_get_unix_file_name", b"cuckoomon", b"snxhk.dll",
        b"cmdvrt32.dll", b"cmdvrt64.dll", b"pstorec.dll", b"vmcheck.dll", b"wpespy.dll", b"api_log.dll", b"dir_watch.dll", b"avghookx.dll", b"avghooka.dll",
        b"wireshark", b"procmon", b"procexp", b"x64dbg.exe", b"x32dbg.exe", b"ollydbg", b"ida64.exe", b"idaq.exe", b"processhacker", b"fiddler",
        b"httpdebugger", b"dnspy.exe", b"pestudio", b"tcpview", b"joeboxserver", b"joeboxcontrol", b"ksdumper", b"sandboxie", b"prl_cc.exe", b"prl_tools",
        b"xenservice", b"vgauthservice", b"df5serv.exe", b"immunitydebugger", b"windbg.exe", b"megadumper", b"extremedumper", b"charles.exe", b"burpsuite",
        b"httpanalyzer", b"systemexplorer", b"resourcehacker", b"de4dot.exe", b"ilspy.exe", b"scylla_x64", b"vmware svga", b"virtualbox graphics adapter",
        b"vmsrvc.exe", b"vmacthlp", b"hookexplorer", b"importrec", b"petools", b"lordpe", b"sysinspector", b"proc_analyzer", b"sysanalyzer", b"sniff_hit",
    }
    Hollow {
        b"virtualallocex", b"writeprocessmemory", b"readprocessmemory", b"setthreadcontext", b"wow64setthreadcontext", b"getthreadcontext",
        b"wow64getthreadcontext", b"resumethread", b"createremotethread", b"ntcreatethreadex", b"rtlcreateuserthread", b"queueuserapc", b"ntqueueapcthread",
        b"ntwritevirtualmemory", b"ntallocatevirtualmemory", b"ntprotectvirtualmemory", b"ntresumethread", b"ntmapviewofsection", b"ntcreatesection",
        b"virtualprotectex",
    }
    Unmap { b"ntunmapviewofsection", b"zwunmapviewofsection" }
    Reflect { b"reflectiveloader", b"_reflectiveloader@4", b"reflective_loader" }
    Uac {
        b"ms-settings\\shell\\open\\command", b"mscfile\\shell\\open\\command",
        b"{3e5fc7f9-9a51-4367-9063-a120244fbec7}", b"{d2e7041b-2927-42fb-8e9f-7ce93b6dc937}", b"appx82a6gwre4fdg3bt635tn5ctqjf8msdd2\\shell\\open\\command",
        b"classes\\ms-settings\\curver", b"\\environment\" /v windir", b"software\\classes\\.pwn",
    }
    UacTool { b"fodhelper.exe", b"computerdefaults.exe", b"eventvwr.exe", b"sdclt.exe", b"wsreset.exe", b"slui.exe", b"cmstp.exe", b"silentcleanup" }
    Lolbin {
        b"-executionpolicy bypass", b"-exec bypass", b"-ep bypass", b"-windowstyle hidden", b"-w hidden", b"-encodedcommand", b"downloadstring(",
        b"downloadfile(", b"net.webclient", b"invoke-expression", b"invoke-webrequest", b"start-bitstransfer", b"bitsadmin /transfer", b"certutil -urlcache",
        b"certutil.exe -urlcache", b"certutil -decode", b"regsvr32 /s /n /u /i:", b"rundll32.exe javascript:", b"mshta vbscript:", b"mshta javascript:",
        b"mshta http", b"wmic process call create", b"cmd.exe /c powershell", b"cmd /c powershell", b"powershell -nop", b"powershell.exe -nop",
        b"iex (new-object", b"iex(new-object", b"(new-object net.webclient)", b"[system.reflection.assembly]::load", b"[reflection.assembly]::load",
        b"schtasks /create", b"schtasks.exe /create", b"/sc onlogon", b"/sc minute", b"/rl highest", b"attrib +h +s", b"attrib +s +h",
        b"powershell -w hidden", b"powershell -windowstyle hidden", b"powershell.exe -windowstyle hidden", b"-noni -nop -w hidden", b"| iex (", b"|iex(",
    }
    Melt {
        b"> nul & del", b"choice /c y /n /d y /t", b"& del /f /q \"", b"ping 127.0.0.1 -n 3 > nul", b"ping 1.1.1.1 -n 1 -w 3000 > nul & del",
        b"timeout /t 3 /nobreak > nul & del", b"cmd.exe /c del \"", b"start /b \"\" cmd /c del",
    }
    Clip {
        b"[13][a-km-za-hj-np-z1-9]{25,34}", b"[a-km-za-hj-np-z1-9]{25,34}", b"bc1[a-za-hj-np-z0-9]", b"bc1[a-z0-9]{39,59}", b"0x[a-fa-f0-9]{40}",
        b"[48][0-9ab][1-9a-hj-np-za-km-z]{93}", b"t[a-za-z1-9]{33}", b"[lm3][a-km-za-hj-np-z1-9]{26,33}", b"d{1}[5-9a-hj-np-u]{1}[1-9a-hj-np-za-km-z]{32}",
        b"x[1-9a-hj-np-za-km-z]{33}", b"r[0-9a-za-z]{24,34}", b"(bitcoincash:)?(q|p)[a-z0-9]{41}", b"addr1[a-z0-9]+", b"[1-9a-hj-np-za-km-z]{32,44}",
        b"ltc1[a-z0-9]{39,59}", b"cosmos1[a-z0-9]{38}", b"bnb1[a-z0-9]{38}",
    }
    Clipboard { b"addclipboardformatlistener", b"setclipboardviewer", b"getclipboarddata", b"setclipboarddata", b"clipboard.settext", b"clipboard.gettext", b"pyperclip", b"win32clipboard" }
    Keys {
        b"[enter]", b"[backspace]", b"[capslock]", b"[caps lock]", b"[escape]", b"[shift]", b"[delete]", b"[space]", b"[pagedown]", b"[lwin]", b"[rshift]",
        b"[lcontrol]", b"[print screen]", b"keylogger", b"keylogs", b"key logger", b"lowlevelkeyboardproc", b"wh_keyboard_ll", b"getasynckeystate",
        b"[bksp]", b"[back space]", b"<enter>", b"<backspace>",
    }
    Bot {
        b"udpflood", b"udp flood", b"synflood", b"syn flood", b"httpflood", b"http flood", b"slowloris", b"ddos attack", b"botkiller", b"bot killer",
        b"privmsg #", b"hiddenvnc", b"hidden vnc", b"hidden desktop", b"reverse shell", b"reverseshell", b"reverse_tcp", b"bind_tcp", b"remoteshell",
        b"remote shell", b"tcpflood", b"tcp flood", b"icmpflood",
    }
    Spread { b"[autorun]", b"shellexecute=", b"\\autorun.inf", b"usb spread", b"usbspread", b"\\admin$\\", b"net use \\\\", b"wmic /node:", b"eternalblue", b"doublepulsar", b"ms17-010", b"lan spread" }
    Code {
        b"\x60\x89\xe5\x31\xc0\x64\x8b\x50\x30\x8b\x52\x0c\x8b\x52\x14\x8b\x72\x28\x0f\xb7\x4a\x26\x31\xff",
        b"\x60\x89\xe5\x31\xd2\x64\x8b\x52\x30\x8b\x52\x0c\x8b\x52\x14\x8b\x72\x28\x0f\xb7\x4a\x26\x31\xff",
        b"\x41\x51\x41\x50\x52\x51\x56\x48\x31\xd2\x65\x48\x8b\x52\x60\x48\x8b\x52\x18\x48\x8b\x52\x20",
        b"\\xfc\\xe8\\x82\\x00\\x00\\x00", b"\\xfc\\xe8\\x8f\\x00\\x00\\x00", b"\\xfc\\x48\\x83\\xe4\\xf0\\xe8", b"0xfc,0x48,0x83,0xe4,0xf0,0xe8",
        b"0xfc, 0x48, 0x83, 0xe4, 0xf0, 0xe8", b"0xfc,0xe8,0x82,0x00,0x00,0x00", b"0xfc, 0xe8, 0x82, 0x00, 0x00, 0x00", b"0xfc,0xe8,0x8f,0x00,0x00,0x00",
        b"0xfc, 0xe8, 0x8f, 0x00, 0x00, 0x00", b"/eid5pdowaaaaefr", b"/oicaaaayinl", b"/oipaaaayinl", b"fc4883e4f0e8c0000000415141505251", b"fce8820000006089e531c0648b5030",
        b"fce88f0000006089e531d2648b5230",
    }
    Encoded {
        b"tvqqaamaaaaeaaaa", b"tvpqaaiaaaaeaa8a", b"aaaaeaaaamaaqqvt", b"4d5a90000300000004000000ffff", b"4d 5a 90 00 03 00 00 00 04 00",
        b"0x4d,0x5a,0x90,0x00,0x03", b"0x4d, 0x5a, 0x90, 0x00, 0x03", b"77,90,144,0,3,0,0,0,4,0", b"77, 90, 144, 0, 3, 0, 0, 0, 4, 0", b"$4d$5a$90$00$03",
        b"h4siaaaaaaaea",
    }
    Dotnet {
        b"confusedbyattribute" => b"ConfuserEx", b"confuserex v" => b"ConfuserEx", b"confuser.core" => b"ConfuserEx", b"smartassembly.attributes" => b"SmartAssembly",
        b"babelobfuscatorattribute" => b"Babel", b"eazfuscator.net" => b"Eazfuscator", b"cryptoobfuscator" => b"Crypto Obfuscator",
        b"obfuscatedbygoliath" => b"Goliath", b"dotnetreactor" => b".NET Reactor", b".net reactor" => b".NET Reactor", b"agiledotnetrt" => b"Agile.NET",
        b"dnguard hvm" => b"DNGuard", b"yanoattribute" => b"Yano", b"xenocode.client.attributes" => b"Xenocode", b"netguard" => b"NetGuard",
        b"koivm" => b"KoiVM", b"beds-protector" => b"Beds Protector", b"dotwall" => b"DotWall", b"intensivedotnet" => b"Intensive", b"vmprotect.sdk" => b"VMProtect",
    }
    Pack {
        b"au3!ea06" => b"AutoIt", b">>>autoit script<<<" => b"AutoIt", b"pyi-windows-manifest-filename" => b"PyInstaller", b"_meipass" => b"PyInstaller",
        b"pyimod01_" => b"PyInstaller", b"nuitka_onefile_parent" => b"Nuitka", b"pytransform" => b"PyArmor", b"__pyarmor__" => b"PyArmor",
        b"pyarmor_runtime" => b"PyArmor", b"pkg/prelude/bootstrap.js" => b"pkg (Node.js)", b"bat to exe converter" => b"Bat To Exe Converter",
        b"bat2exe" => b"Bat To Exe", b"quick batch file compiler" => b"Quick Batch File Compiler", b"vbs to exe" => b"Vbs To Exe", b"ps2exe" => b"PS2EXE",
        b"wextract_cleanup" => b"IExpress", b"nexe~~sentinel" => b"nexe", b"py2exe" => b"py2exe", b"cx_freeze" => b"cx_Freeze",
    }
    Sfx { b"runprogram=\"hidcon:", b";!@install@!utf-8!", b"guimode=\"2\"", b";the comment below contains sfx script commands", b"silent=1", b"silent=2", b"tempmode", b"overwrite=1" }
    PyCred { b"win32crypt", b"crypto.cipher.aes", b"cryptodome.cipher.aes", b"crypto.cipher._mode_gcm", b"_sqlite3", b"browser_cookie3", b"sqlite3.dbapi2", b"cryptography.hazmat.primitives.ciphers.aead" }
    PyNet { b"requests.adapters", b"urllib3.connection", b"aiohttp.client", b"httpx._client", b"discord.http", b"telebot", b"telegram.bot", b"discord_webhook", b"dhooks" }
    PySpy { b"pynput", b"pyautogui", b"pil.imagegrab", b"pyscreeze", b"pyperclip", b"win32clipboard", b"sounddevice", b"cv2.cv2", b"browser_history", b"mss.windows" }
    Driver {
        b"rtcore64.sys" => b"RTCore64.sys", b"gdrv.sys" => b"gdrv.sys", b"dbutil_2_3.sys" => b"DBUtil_2_3.sys", b"iqvw64e.sys" => b"iqvw64e.sys",
        b"mhyprot2.sys" => b"mhyprot2.sys", b"aswarpot.sys" => b"aswArPot.sys", b"zamguard64.sys" => b"zamguard64.sys", b"zam64.sys" => b"zam64.sys",
        b"truesight.sys" => b"truesight.sys", b"kprocesshacker.sys" => b"kprocesshacker.sys", b"capcom.sys" => b"Capcom.sys", b"gmer64.sys" => b"gmer64.sys",
        b"physmem.sys" => b"physmem.sys", b"viragt64.sys" => b"viragt64.sys", b"blackbonedrv10.sys" => b"BlackBoneDrv10.sys", b"echo_driver.sys" => b"echo_driver.sys",
        b"wfshbr64.sys" => b"wfshbr64.sys", b"ksapi64.sys" => b"ksapi64.sys", b"probmon.sys" => b"probmon.sys", b"nseckrnl.sys" => b"NSecKrnl.sys",
    }
    Persist {
        b"image file execution options\\", b"silentprocessexit", b"__eventfilter", b"commandlineeventconsumer", b"__filtertoconsumerbinding",
        b"activescripteventconsumer", b"appinit_dlls", b"appcertdlls", b"netsh add helper", b"\\policies\\explorer\\run", b"winlogon\" /v shell",
        b"winlogon\" /v userinit", b"\\windows\\load", b"\\currentversion\\run\" /v", b"\\currentversion\\run /v",
    }
    Dump {
        b"comsvcs.dll", b"lsass.dmp", b"lsass.exe", b"sedebugprivilege", b"reg save hklm\\sam", b"reg save hklm\\system", b"reg save hklm\\security", b"ntds.dit",
        b"\\config\\sam", b"minidumpwritedump", b"procdump",
    }
    Wipe {
        b"\\\\.\\physicaldrive0", b"format c: /", b"rd /s /q c:\\", b"del /f /s /q c:\\", b"bcdedit /delete", b"ntraiseharderror", b"rtlsetprocessiscritical",
        b"ntsetinformationprocess", b"rmdir /s /q c:\\", b"del /s /q %systemdrive%", b"remove-item -recurse -force c:\\",
    }
    Net {
        b".ddns.net" => b"ddns.net", b".duckdns.org" => b"duckdns.org", b".no-ip.org" => b"no-ip.org", b".no-ip.biz" => b"no-ip.biz", b".hopto.org" => b"hopto.org",
        b".zapto.org" => b"zapto.org", b".sytes.net" => b"sytes.net", b".serveftp.com" => b"serveftp.com", b".servehttp.com" => b"servehttp.com",
        b".myftp.biz" => b"myftp.biz", b".dynu.net" => b"dynu.net", b"portmap.io" => b"portmap.io", b".ngrok.io" => b"ngrok.io", b"ngrok-free.app" => b"ngrok-free.app",
        b".trycloudflare.com" => b"trycloudflare.com", b".playit.gg" => b"playit.gg", b".serveo.net" => b"serveo.net", b"pastebin.com/raw" => b"pastebin.com/raw",
        b"paste.ee/r/" => b"paste.ee", b"cdn.discordapp.com/attachments" => b"cdn.discordapp.com", b"anonfiles.com" => b"anonfiles.com", b"catbox.moe" => b"catbox.moe",
        b"iplogger" => b"iplogger", b"grabify" => b"grabify", b".ddnsking.com" => b"ddnsking.com", b".gotdns.ch" => b"gotdns.ch", b".bounceme.net" => b"bounceme.net",
        b".redirectme.net" => b"redirectme.net", b".3utilities.com" => b"3utilities.com", b".tplinkdns.com" => b"tplinkdns.com", b".freemyip.com" => b"freemyip.com",
        b".loca.lt" => b"loca.lt", b".pagekite.me" => b"pagekite.me", b"rentry.co/" => b"rentry.co", b"hastebin.com/raw" => b"hastebin.com",
    }
    AvList {
        b"wrsa.exe", b"opssvc.exe", b"avastui.exe", b"avgui.exe", b"bdservicehost", b"nswscsvc.exe", b"sophoshealth", b"ekrn.exe", b"savservice", b"egui.exe",
        b"mbam.exe", b"mbamservice", b"avp.exe", b"mcshield", b"msmpeng.exe", b"avguard.exe", b"bdagent.exe", b"psuaservice", b"fsavgui", b"cylancesvc",
        b"sentinelagent", b"csfalconservice", b"cbdefense", b"xagt.exe", b"tmbmsrv", b"ntrtscan", b"coreserviceshell", b"k7tsecurity", b"quhlpsvc", b"clamtray",
        b"zatray.exe", b"avgsvc.exe", b"avastsvc.exe", b"aswidsagent", b"eset security", b"kaspersky lab", b"bitdefender", b"malwarebytes", b"windows defender",
    }
    Auto { b"autoopen", b"auto_open", b"document_open", b"workbook_open", b"autoexec", b"auto_close", b"document_close", b"autoclose", b"workbook_beforeclose", b"document_new" }
    VbaRun {
        b"wscript.shell", b"urldownloadtofile", b"shellexecutea", b"msxml2.xmlhttp", b"msxml2.serverxmlhttp", b"adodb.stream", b"winhttp.winhttprequest",
        b"callbyname", b"rtlmovememory", b"virtualalloc", b"createthread", b"shell.application", b"scripting.filesystemobject", b"powershell", b"cmd.exe /c",
        b"cmd /c ", b"mshta", b"regsvr32", b"wmi:win32_process", b"winmgmts:", b"getobject(", b"createobject(\"wscript", b"vba.shell", b"savetofile",
    }
    Smuggle { b"mssaveoropenblob", b"mssaveblob", b"createobjecturl", b"new blob(", b"window.atob", b"data:application/octet-stream;base64", b"data:application/x-msdownload", b"data:application/zip;base64", b"data:application/x-zip-compressed;base64" }
    Rtf { b"\\objupdate", b"\\objdata", b"equation.3", b"0002ce02", b"\\objemb", b"\\objautlink", b"\\objocx", b"d0cf11e0a1b11ae1" }
    Pdf { b"/openaction", b"/javascript", b"/launch", b"/embeddedfile", b"/richmedia", b"/submitform", b"/gotor", b"/jbig2decode" }
    LnkIn { b"\x4c\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46" }
    Mz { b"this program cannot be run in dos mode", b"this program must be run under win32" }
    Url { b"http://", b"https://" }
}

/// Familles faites de noms propres : un nom ne compte que s'il n'est pas un morceau d'un mot
/// plus long. « EnterpriseProbe » n'est pas RisePro, et le dictionnaire de Brotli, présent
/// dans des milliers de programmes, contient « …loveformbookplay… ».
fn named(kind: Kind) -> bool {
    matches!(kind, Kind::Family | Kind::Tool)
}

/// Le mot trouvé entre `start` et `end` tient-il debout tout seul ? `step` : 1 pour des
/// lettres d'un octet, 2 pour deux. Une majuscule après une minuscule ouvre un nouveau mot.
fn whole_word(data: &[u8], start: usize, end: usize, step: usize) -> bool {
    let letter = |i: usize| data.get(i).copied().filter(|c| c.is_ascii_alphabetic() && (step == 1 || data.get(i + 1) == Some(&0)));
    let (first, last) = (data[start], data[end - step]);
    let before = start >= step && first.is_ascii_alphabetic() && letter(start - step).is_some_and(|b| !(b.is_ascii_lowercase() && first.is_ascii_uppercase()));
    let after = last.is_ascii_alphabetic() && letter(end).is_some_and(|a| !(last.is_ascii_lowercase() && a.is_ascii_uppercase()));
    !before && !after
}

/// Familles dont les chaînes sont des octets bruts ou du texte codé : les lire sur deux octets n'aurait pas de sens.
fn raw_only(kind: Kind) -> bool {
    matches!(kind, Kind::Code | Kind::LnkIn | Kind::AmsiPatch | Kind::Encoded)
}

struct Finder {
    machine: AhoCorasick,
    /// Ligne de la table pour chaque motif de la machine.
    rows: Vec<u16>,
    /// Le motif est-il écrit sur deux octets par lettre ?
    wide: Vec<bool>,
}

fn finder() -> &'static Finder {
    static FINDER: OnceLock<Finder> = OnceLock::new();
    FINDER.get_or_init(|| {
        let (mut patterns, mut rows, mut wide) = (Vec::new(), Vec::new(), Vec::new());
        for (i, row) in TABLE.iter().enumerate() {
            let plain = reveal(row.text);
            if !raw_only(row.kind) {
                patterns.push(plain.iter().flat_map(|b| [*b, 0]).collect::<Vec<u8>>());
                rows.push(i as u16);
                wide.push(true);
            }
            patterns.push(plain);
            rows.push(i as u16);
            wide.push(false);
        }
        let build = |kind| AhoCorasickBuilder::new().ascii_case_insensitive(true).kind(Some(kind)).build(&patterns);
        let machine = build(AhoCorasickKind::DFA).or_else(|_| build(AhoCorasickKind::ContiguousNFA)).expect("table de marques");
        Finder { machine, rows, wide }
    })
}

/// Prépare la machine de recherche. Sans cet appel, elle se construit au premier fichier.
pub fn warm() {
    finder();
}

const WORDS: usize = TABLE.len().div_ceil(64);

/// Ce qui a été relevé dans un fichier.
#[derive(Clone, Debug, PartialEq)]
pub struct Hits {
    seen: [u64; WORDS],
    counts: [u8; KINDS],
    /// Adresses internet désignées par des chiffres, sans nom de site.
    pub bare: u8,
    /// Programmes rangés dans le fichier, lui-même compris.
    pub programs: u16,
}

impl Default for Hits {
    fn default() -> Self {
        Hits { seen: [0; WORDS], counts: [0; KINDS], bare: 0, programs: 0 }
    }
}

/// Suit-il une adresse faite de quatre nombres ? `step` : 1 pour des lettres d'un octet, 2 pour deux.
fn bare_address(data: &[u8], at: usize, step: usize) -> bool {
    let (mut parts, mut digits, mut i) = (0, 0, at);
    while let Some(&c) = data.get(i) {
        if step == 2 && data.get(i + 1) != Some(&0) {
            return false;
        }
        match c {
            b'0'..=b'9' if digits < 3 => digits += 1,
            b'.' if digits > 0 && parts < 3 => (parts, digits) = (parts + 1, 0),
            b'/' | b':' | b'"' | b'\'' | b' ' | 0 | b'\r' | b'\n' | b'<' | b')' => return parts == 3 && digits > 0 && !data[at..i].starts_with(b"127.") && !data[at..i].starts_with(b"1\x002\x007\x00."),
            _ => return false,
        }
        i += step;
    }
    parts == 3 && digits > 0
}

impl Hits {
    /// Relève les marques d'un bloc d'octets. S'appelle plusieurs fois pour un fichier lu en morceaux.
    pub fn read(&mut self, data: &[u8]) {
        let f = finder();
        for m in f.machine.find_overlapping_iter(data) {
            let id = m.pattern().as_usize();
            let row = f.rows[id] as usize;
            let kind = TABLE[row].kind;
            match kind {
                Kind::Url => {
                    if self.bare < u8::MAX && bare_address(data, m.end(), if f.wide[id] { 2 } else { 1 }) {
                        self.bare += 1;
                    }
                }
                Kind::Mz => self.programs = self.programs.saturating_add(1),
                kind if named(kind) && !whole_word(data, m.start(), m.end(), if f.wide[id] { 2 } else { 1 }) => continue,
                _ => {}
            }
            let (word, bit) = (row / 64, 1u64 << (row % 64));
            if self.seen[word] & bit == 0 {
                self.seen[word] |= bit;
                self.counts[kind as usize] = self.counts[kind as usize].saturating_add(1);
            }
        }
    }

    pub fn of(data: &[u8]) -> Hits {
        let mut hits = Hits::default();
        hits.read(data);
        hits
    }

    /// Nombre de marques différentes relevées dans une famille.
    pub fn count(&self, kind: Kind) -> usize {
        self.counts[kind as usize] as usize
    }

    pub fn has(&self, kind: Kind) -> bool {
        self.counts[kind as usize] > 0
    }

    /// La marque est-elle présente ? `mark` est écrite comme dans la table et brouillée de même
    /// (`veiled!`) : ces mots ne doivent pas se lire en clair dans le programme.
    pub fn holds(&self, kind: Kind, mark: &[u8]) -> bool {
        TABLE.iter().enumerate().any(|(i, row)| row.kind == kind && self.seen[i / 64] & (1 << (i % 64)) != 0 && row.text == mark)
    }

    /// Parmi les marques relevées dans une famille, combien sont plus qu'un simple mot : un nom
    /// de verrou, un chemin, une expression. Un mot seul peut sortir d'une liste de mots.
    pub fn exact(&self, kind: Kind) -> usize {
        TABLE.iter().enumerate().filter(|(i, row)| row.kind == kind && self.seen[i / 64] & (1 << (i % 64)) != 0 && reveal(row.text).iter().any(|b| !b.is_ascii_alphanumeric())).count()
    }

    /// Les noms portés par les marques relevées dans une famille, sans doublon.
    pub fn labels(&self, kind: Kind) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for (i, row) in TABLE.iter().enumerate() {
            if row.kind == kind && self.seen[i / 64] & (1 << (i % 64)) != 0 {
                let label = String::from_utf8(reveal(if row.label.is_empty() { row.text } else { row.label })).unwrap_or_default();
                if !out.contains(&label) {
                    out.push(label);
                }
            }
        }
        out
    }

    pub fn is_empty(&self) -> bool {
        self.seen.iter().all(|w| *w == 0)
    }

    /// Toutes les marques relevées, en clair : pour comprendre un verdict.
    pub fn seen(&self) -> Vec<(Kind, String)> {
        let found = |i: &usize| self.seen[i / 64] & (1 << (i % 64)) != 0;
        (0..TABLE.len()).filter(found).map(|i| (TABLE[i].kind, String::from_utf8_lossy(&reveal(TABLE[i].text)).into_owned())).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wide(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    #[test]
    fn marks_are_found_in_both_writings_whatever_the_case() {
        let mut data = b"...C:\\Users\\x\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Login Data...".to_vec();
        data.extend(wide("https://discord.com/api/webhooks/1/abc"));
        data.extend_from_slice(b"\0\0AsyncMutex_6SI8OkPnk\0");
        let hits = Hits::of(&data);
        assert_eq!((hits.count(Kind::Browser), hits.count(Kind::Store), hits.count(Kind::Exfil)), (1, 1, 2));
        assert_eq!(hits.labels(Kind::Family), ["AsyncRAT"]);
        assert!(hits.holds(Kind::Exfil, veiled!(b"discord.com/api/webhooks")) && !hits.holds(Kind::Exfil, veiled!(b"api.telegram.org/bot")));
        assert!(Hits::of(b"un fichier sans histoire, avec https://exemple.fr/page").is_empty() || !Hits::of(b"https://exemple.fr").has(Kind::Exfil));
    }

    #[test]
    fn a_name_inside_a_longer_word_is_not_a_name() {
        let families = |data: &[u8]| Hits::of(data).labels(Kind::Family);
        // Le dictionnaire de Brotli, une interface de GitHub : pas des virus.
        assert!(families(b"worktextyearoverbodyloveformbookplaylivelinehelp").is_empty());
        assert!(families(b"password\0IEnterpriseProbe\0IsTypeGeneric").is_empty());
        assert!(families(&wide("IEnterpriseProbe")).is_empty());
        // Le nom seul, ou en tête d'un mot composé.
        assert_eq!(families(b"\0FormBook\0"), ["FormBook"]);
        assert_eq!(families(b"Client.RisePro.Core"), ["RisePro"]);
        assert_eq!(families(b"class StormKittyBuilder"), ["StormKitty"]);
        assert_eq!(families(b"namespace MyAsyncRat_2"), ["AsyncRAT"]);
        assert_eq!(families(&wide("XWorm V5.6")), ["XWorm"]);
        assert_eq!(families(&wide(" lokibot ")), ["LokiBot"]);
        assert!(families(b"XLOKIBOTS").is_empty() && families(&wide("xlokibot")).is_empty());
        assert_eq!(Hits::of(b"sekurlsa::logonpasswords").labels(Kind::Tool), ["mimikatz"]);
    }

    #[test]
    fn the_same_mark_counts_once() {
        let hits = Hits::of(b"wallet.dat wallet.dat WALLET.DAT exodus.wallet");
        assert_eq!(hits.count(Kind::Wallet), 2);
    }

    #[test]
    fn bare_addresses_are_told_from_named_sites() {
        let mut hits = Hits::of(b"go http://185.12.3.44/a.exe and https://example.com/ and http://127.0.0.1:80/ and http://10.0.0.5:8080");
        assert_eq!(hits.bare, 2);
        hits.read(&wide("http://91.2.3.4/x"));
        assert_eq!(hits.bare, 3);
        assert_eq!(Hits::of(b"version http://1.2.3/ et http://1.2.3.4.5/").bare, 0);
    }

    #[test]
    fn programs_inside_are_counted() {
        let one = b"MZ.....!This program cannot be run in DOS mode.....";
        assert_eq!(Hits::of(&[one.as_slice(), one.as_slice(), one.as_slice()].concat()).programs, 3);
    }

    #[test]
    fn the_table_is_not_readable_in_the_program() {
        // Chaque chaîne brouillée diffère de son texte clair : rien de lisible ne reste dans le fichier.
        assert!(TABLE.iter().all(|row| reveal(row.text) != row.text && reveal(row.text).len() >= 5));
        assert!(TABLE.len() < u16::MAX as usize);
    }

    #[test]
    fn attack_code_is_recognised_in_its_usual_writings() {
        let raw = b"\xfc\x48\x83\xe4\xf0\xe8\xc0\x00\x00\x00\x41\x51\x41\x50\x52\x51\x56\x48\x31\xd2\x65\x48\x8b\x52\x60\x48\x8b\x52\x18\x48\x8b\x52\x20\x48\x8b\x72\x50";
        assert_eq!(Hits::of(raw).count(Kind::Code), 1);
        assert_eq!(Hits::of(b"$b = '/EiD5PDowAAAAEFRQVBSUVZIMdJlSItSYEiLUhhIi1Ig'").count(Kind::Code), 1);
        assert_eq!(Hits::of(b"byte[] buf = new byte[] { 0xfc, 0x48, 0x83, 0xe4, 0xf0, 0xe8, 0xc0 };").count(Kind::Code), 1);
    }
}
