# Optimiseur

Un nettoyeur gratuit pour Windows 10 et 11, écrit en Rust, avec une analyse de sécurité. Il montre tout avant d'effacer.

**[Le site](https://explorateur-app.github.io/optimiseur/)** · **[Télécharger Optimiseur-Setup.exe](https://github.com/explorateur-app/optimiseur/releases/latest/download/Optimiseur-Setup.exe)**

![L'accueil](https://explorateur-app.github.io/optimiseur/images/accueil.webp)

## Ce qu'il fait

- **Nettoyage** : fichiers temporaires, caches des navigateurs et des logiciels, rapports de plantage, restes de mises à jour de Windows. En option : corbeille, caches de jeux et de développement.
- **Sécurité** : analyse rapide, complète ou d'un dossier. Chaque fichier est montré à l'antivirus du PC, puis jugé sur des indices expliqués un par un. Quarantaine réversible.
- **Ce qui a grossi** : pèse tous les dossiers et nomme ceux qui ont pris de la place depuis 7 jours, 30 jours ou la pesée précédente.
- **Démarrage** : coupe ou rallume ce qui se lance avec Windows, avec la mémoire que ça prend.
- **Gros fichiers** de plus de 100 Mo et **doublons** de plus de 1 Mo, comparés par leur contenu.
- **Applications** triées par taille, avec leur désinstallation.
- **Accueil** : ce qui prend la mémoire, ce qui ralentit vraiment le PC, et les protections de Windows éteintes.

## Ce qu'il refuse de faire

- Vider la mémoire : Windows s'en sert pour aller plus vite.
- Nettoyer le registre : le gain ne se mesure pas, le risque si.
- Promettre des FPS.
- Remplacer ton antivirus : l'analyse s'ajoute à lui, garde-le allumé.
- Se connecter à internet.

## L'analyse de sécurité

- Chaque fichier est montré au moteur de l'antivirus du PC, par la porte que Windows prévoit pour ça (AMSI). Optimiseur n'a pas sa propre base de virus : celle de ton antivirus est tenue à jour par son éditeur.
- S'y ajoutent des indices, lisibles dans [`src/clues.rs`](src/clues.rs) : double extension, nom volé à Windows, programme caché derrière une extension d'image, signature cassée, fichier gonflé de vide, script qui télécharge en cachette, raccourci piégé.
- Tout ce qui se lance tout seul est examiné ([`src/launch.rs`](src/launch.rs)) : registre, dossier Démarrage, tâches planifiées, services, pilotes.
- Quinze réglages de Windows souvent détournés sont vérifiés et peuvent être remis d'origine ([`src/guard.rs`](src/guard.rs)).
- L'analyse ne modifie rien. La quarantaine garde une copie brouillée du fichier, que tu peux remettre à sa place ([`src/vault.rs`](src/vault.rs)).
- L'analyse rapide retient les fichiers vérifiés qui n'ont pas changé et ne les rouvre qu'un jour sur sept ([`src/memo.rs`](src/memo.rs)). L'analyse complète rouvre tout.
- Les signatures des programmes sont vérifiées sans connexion. Seul le bouton « Chercher sur VirusTotal » ouvre ton navigateur, sur l'empreinte du fichier.

Ses limites : pas de surveillance en continu, pas d'étude du comportement d'un programme, seuls les 32 premiers Mo d'un fichier sont montrés au moteur, et une archive protégée par un mot de passe reste fermée.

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
- `OPTIMISEUR_RACINE=<dossier>`, en développement : travaille sur un faux PC contenu dans ce dossier.

## Licence

[MIT](LICENSE). Projet indépendant, sans lien avec Microsoft. Polices du site : Bricolage Grotesque et Instrument Sans (SIL Open Font License).
