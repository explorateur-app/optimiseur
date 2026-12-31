# Optimiseur

Un nettoyeur gratuit pour Windows 10 et 11, écrit en Rust, avec son propre moteur d'analyse de sécurité. Il montre tout avant d'effacer.

**[Le site](https://explorateur-app.github.io/optimiseur/)** · **[Télécharger Optimiseur-Setup.exe](https://github.com/explorateur-app/optimiseur/releases/latest/download/Optimiseur-Setup.exe)**

![L'accueil](https://explorateur-app.github.io/optimiseur/images/accueil.webp)

## Ce qu'il fait

- **Nettoyage** : fichiers temporaires, caches des navigateurs et des logiciels, rapports de plantage, restes de mises à jour de Windows. En option : corbeille, caches de jeux et de développement.
- **Sécurité** : analyse rapide, complète ou d'un dossier, par un moteur indépendant : 3 406 signatures publiques de virus connus, et des centaines de traits qui trahissent un piège inconnu, expliqués un par un. Quarantaine réversible.
- **Ce qui a grossi** : pèse tous les dossiers et nomme ceux qui ont pris de la place depuis 7 jours, 30 jours ou la pesée précédente.
- **Démarrage** : coupe ou rallume ce qui se lance avec Windows, avec la mémoire que ça prend.
- **Gros fichiers** de plus de 100 Mo et **doublons** de plus de 1 Mo, comparés par leur contenu.
- **Applications** triées par taille, avec leur désinstallation.
- **Accueil** : ce qui prend la mémoire, ce qui ralentit vraiment le PC, et les protections de Windows éteintes.

## Ce qu'il refuse de faire

- Vider la mémoire : Windows s'en sert pour aller plus vite.
- Nettoyer le registre : le gain ne se mesure pas, le risque si.
- Promettre des FPS.
- Remplacer ton antivirus : l'analyse se lance quand tu le demandes, lui surveille en continu. Garde-le allumé.
- Se connecter à internet.

## L'analyse de sécurité

Le moteur est celui d'Optimiseur. Chaque fichier est lu une seule fois, et jugé sur trois choses.

- **Les signatures** ([`src/sigs.rs`](src/sigs.rs)) : 3 406 règles YARA publiques, celles de [ReversingLabs](https://github.com/reversinglabs/reversinglabs-yara-rules) et d'[Elastic](https://github.com/elastic/protections-artifacts), lues par [YARA-X](https://github.com/VirusTotal/yara-x). Chacune décrit un virus, un outil d'attaque, un pilote vulnérable ou un certificat volé. Elles voyagent dans le programme : rien n'est téléchargé, leur âge est celui de la version installée.
- **Les marques** ([`src/marks.rs`](src/marks.rs)) : environ 700 chaînes que les programmes malveillants ont en commun (les cachettes des navigateurs que visent les voleurs de mots de passe, les commandes qui effacent les sauvegardes, les bassins de minage, les outils d'attaque…), cherchées toutes ensemble en une seule passe.
- **Les indices** ([`src/clues.rs`](src/clues.rs)) : des règles qui combinent ces marques et ce que le fichier laisse voir de lui. Double extension, nom volé à Windows, programme caché derrière une extension d'image, signature cassée, fichier gonflé de vide, script qui télécharge en cachette, raccourci piégé, macro qui se lance toute seule. Chaque indice a un poids et une phrase qui l'explique ; une tromperie ou un indice fort est nécessaire pour dire « dangereux ».

Et aussi :

- Ce qu'un fichier transporte est jugé sans rien déballer sur le disque ([`src/zip.rs`](src/zip.rs), [`src/office.rs`](src/office.rs)) : archives zip et jar (programmes, scripts, raccourcis et documents à macro rangés dedans), documents Office et leurs macros, images de disque.
- Tout ce qui se lance tout seul est examiné ([`src/launch.rs`](src/launch.rs)) : registre, dossier Démarrage, tâches planifiées, services, pilotes.
- Quinze réglages de Windows souvent détournés sont vérifiés et peuvent être remis d'origine ([`src/guard.rs`](src/guard.rs)).
- L'analyse ne modifie rien. La quarantaine garde une copie brouillée du fichier, que tu peux remettre à sa place ([`src/vault.rs`](src/vault.rs)).
- Un fichier déjà vérifié qui n'a pas changé n'est pas rouvert ([`src/memo.rs`](src/memo.rs)) : la deuxième analyse d'un même dossier prend quelques secondes. « Tout relire » repart de zéro.
- L'antivirus du PC n'est pas sur le chemin. Il donne seulement un deuxième avis sur les fichiers que l'analyse signale, et cela se coupe d'un interrupteur.
- Les signatures d'éditeur des programmes sont vérifiées sans connexion. Seul le bouton « Chercher sur VirusTotal » ouvre ton navigateur, sur l'empreinte du fichier.

### Vitesse

Mesure sur un PC portable (i5-11400H, SSD NVMe) : `C:\Program Files (x86)`, 139 000 fichiers dont 16 500 programmes examinés (10,8 Go), en **26 à 43 secondes**, selon que Windows a déjà ces fichiers en mémoire ou non. L'analyse personnalisée de Microsoft Defender sur le même dossier : 438 secondes. Un deuxième passage, grâce à la mémoire : 3 secondes.

La vitesse vient de trois choses : n'ouvrir que ce qui peut être dangereux, lire chaque fichier une seule fois sur tous les cœurs du processeur, et ne pas rouvrir ce qui n'a pas changé. Elle a un plancher : Windows revérifie lui-même chaque fichier qu'un programme ouvre, et Optimiseur ne demande jamais d'en être dispensé.

### Ses limites

- Pas de surveillance en continu, pas d'étude du comportement d'un programme qui tourne.
- Des milliers de signatures, pas les millions d'un antivirus, et elles vieillissent jusqu'à la version suivante.
- Les règles ont été réglées sur un vrai PC (1,5 million de fichiers croisés, 160 000 programmes, scripts et documents examinés) pour ne pas crier au loup. Le moteur n'a pas été mesuré sur une collection de vrais virus : aucun taux de détection n'est annoncé.
- Seuls les 32 premiers Mo d'un fichier passent devant les signatures ; au-delà, seule la fin du fichier est encore lue, pour les marques.
- Les archives .rar, .7z et .cab, une archive rangée dans une autre et une archive protégée par un mot de passe restent fermées.

## Ce qui protège tes fichiers

- Le nettoyage suit une liste fixe d'emplacements, lisible dans [`src/junk.rs`](src/junk.rs). Rien d'autre n'est effacé.
- Un fichier temporaire part seulement si rien n'y a touché depuis plus de 3 jours. Un dossier encore utilisé reste en place.
- Les liens vers d'autres dossiers ne sont jamais suivis.
- Le cache d'un logiciel ouvert n'est pas touché.
- Les gros fichiers et les doublons vont à la corbeille. Un exemplaire de chaque doublon reste toujours.
- Les droits d'administrateur sont demandés seulement pour les restes de Windows, au moment de nettoyer, ou pour remettre d'origine un réglage de Windows réservé à l'administrateur.

## Installer

Lance `Optimiseur-Setup.exe`. Le programme n'est pas signé : Windows affiche « Windows a protégé votre ordinateur » ; choisis **Informations complémentaires**, puis **Exécuter quand même**. L'empreinte SHA-256 est donnée avec chaque version.

Tout s'installe dans `%LOCALAPPDATA%\Programs\Optimiseur`, sans droits d'administrateur. Pour l'enlever : Paramètres de Windows, Applications installées.

## Compiler

```
cargo build --release
```

Il faut Rust stable et les outils C++ de Visual Studio. Renommé avec « setup » dans son nom, le programme obtenu devient l'installeur.

- `cargo test --lib` : les tests. Ils travaillent dans un dossier d'essai, jamais sur le PC.
- `examples/essai.rs` : pilote l'interface en mémoire, sans fenêtre, et enregistre des captures.
- `examples/analyse.rs` : l'analyse en ligne de commande, pour mesurer (`analyse dossier <chemin>`).
- `OPTIMISEUR_RACINE=<dossier>`, en développement : travaille sur un faux PC contenu dans ce dossier.

Les signatures sont dans [`signatures/`](signatures) : `regles.bin` (les règles d'origine) et `compile.bin` (les mêmes, compilées). Les deux sont brouillés, comme les marques dans le code : en clair, un antivirus prendrait le dépôt et le programme pour ce qu'ils décrivent. `signatures/recolte.py` refait `regles.bin` depuis les dépôts d'origine (les versions utilisées sont dans `sources.json`), et `cargo run --example signatures` refait `compile.bin`.

## Licences

Le code d'Optimiseur est sous licence [MIT](LICENSE). Projet indépendant, sans lien avec Microsoft.

Les signatures gardent la licence de leurs auteurs : ReversingLabs ([MIT](signatures/LICENCE-ReversingLabs.txt)) et Elastic ([Elastic License 2.0](signatures/LICENCE-Elastic.txt)). Le moteur YARA-X est sous licence [BSD-3-Clause](signatures/LICENCE-YARA-X.txt). Le bouton « Licences » de l'onglet Sécurité montre ces mêmes textes, et [`LICENCES-TIERS.md`](LICENCES-TIERS.md) liste toutes les bibliothèques Rust utilisées.

Polices du site : Bricolage Grotesque et Instrument Sans (SIL Open Font License).
