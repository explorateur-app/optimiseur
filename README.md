# Optimiseur

Un nettoyeur gratuit pour Windows 10 et 11, écrit en Rust. Il montre tout avant d'effacer.

**[Le site](https://explorateur-app.github.io/optimiseur/)** · **[Télécharger Optimiseur-Setup.exe](https://github.com/explorateur-app/optimiseur/releases/latest/download/Optimiseur-Setup.exe)**

![L'accueil](https://explorateur-app.github.io/optimiseur/images/accueil.webp)

## Ce qu'il fait

- **Nettoyage** : fichiers temporaires, caches des navigateurs et des logiciels, rapports de plantage, restes de mises à jour de Windows. En option : corbeille, caches de jeux et de développement.
- **Ce qui a grossi** : pèse tous les dossiers et nomme ceux qui ont pris de la place depuis 7 jours, 30 jours ou la pesée précédente.
- **Démarrage** : coupe ou rallume ce qui se lance avec Windows, avec la mémoire que ça prend.
- **Gros fichiers** de plus de 100 Mo et **doublons** de plus de 1 Mo, comparés par leur contenu.
- **Applications** triées par taille, avec leur désinstallation.
- **Accueil** : ce qui prend la mémoire, et ce qui ralentit vraiment le PC.

## Ce qu'il refuse de faire

- Vider la mémoire : Windows s'en sert pour aller plus vite.
- Nettoyer le registre : le gain ne se mesure pas, le risque si.
- Promettre des FPS.
- Se connecter à internet.

## Ce qui protège tes fichiers

- Le nettoyage suit une liste fixe d'emplacements, lisible dans [`src/junk.rs`](src/junk.rs). Rien d'autre n'est effacé.
- Un fichier temporaire part seulement si rien n'y a touché depuis plus de 3 jours. Un dossier encore utilisé reste en place.
- Les liens vers d'autres dossiers ne sont jamais suivis.
- Le cache d'un logiciel ouvert n'est pas touché.
- Les gros fichiers et les doublons vont à la corbeille. Un exemplaire de chaque doublon reste toujours.
- Les droits d'administrateur sont demandés seulement pour les restes de Windows, au moment de nettoyer.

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
