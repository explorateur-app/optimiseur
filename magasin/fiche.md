# Fiche du Microsoft Store

À copier dans l'Espace partenaires. Les textes pour les testeurs sont en anglais : ce sont eux qui lisent.

## Propriétés

Catégorie : Utilitaires et outils. Gratuit, tous les marchés. Pas de données personnelles collectées.
Confidentialité : https://explorateur-app.github.io/optimiseur/confidentialite.html
Site : https://explorateur-app.github.io/optimiseur/
Assistance : https://github.com/explorateur-app/optimiseur/issues

## Description

Optimiseur retrouve la place perdue sur ton disque. Tu vois tout avant de cliquer, et rien ne part tout seul.

CE QU'IL FAIT
• Nettoyage : fichiers temporaires et caches des navigateurs et des logiciels courants. Chaque ligne dit ce qui part, combien ça pèse et ce qui reste
• « Ce qui a grossi » : il pèse tes dossiers et nomme ceux qui ont pris de la place, puis montre la différence avec la fois d'avant
• Gros fichiers : tout ce qui dépasse 100 Mo, du plus lourd au plus léger
• Doublons : comparés par leur contenu, pas par leur nom. Il en reste toujours un exemplaire
• Applications : de la plus lourde à la plus légère, avec un bouton pour lancer leur désinstallation
• La liste de ce qui se lance avec Windows et la mémoire que ça prend

CE QU'IL REFUSE DE FAIRE
• Nettoyer le registre : le gain ne se mesure pas, et une erreur peut coûter cher
• « Booster la RAM » : la vider de force ralentit le PC
• Promettre des FPS : un nettoyeur n'accélère pas une carte graphique

À SAVOIR
Tes documents, photos, mots de passe et sauvegardes ne sont pas dans la liste du nettoyage. Les gros fichiers et les doublons que tu choisis partent à la corbeille. Cette version ne demande jamais les droits d'administrateur : les restes de Windows lui-même se nettoient dans les paramètres de Windows.

GRATUIT ET PRIVÉ
Pas de publicité, pas de compte, pas de connexion à internet. Le code source est public.

Projet indépendant, sans lien avec Microsoft. Les captures montrent un PC inventé.

## Description courte

Retrouve la place perdue sur ton disque : caches, gros fichiers, doublons. Tu vois tout avant de cliquer. Gratuit, sans publicité ni compte.

## Nouveautés

Première version sur le Microsoft Store.

## Fonctionnalités

Nettoyage des caches et des fichiers temporaires
Les dossiers qui ont grossi depuis la dernière fois
Gros fichiers oubliés
Doublons comparés par leur contenu
Applications triées par taille
Tout est montré avant, rien ne part sans clic
Thèmes clair et sombre

## Mots clés

nettoyage
espace disque
doublons
gros fichiers
cache
fichiers temporaires
libérer de la place

## Copyright

© 2026 skylors. Licence MIT.

## Captures

`dist/store` : 1 à 6, PC inventé. Logo : `logo-300.png`.

## Pourquoi runFullTrust (500 caractères au plus)

Optimiseur is a classic Win32 disk cleanup tool written in Rust. It needs full trust to measure folders on every drive, delete the caches the user ticked, move the large or duplicate files the user picked to the recycle bin, and list installed programs. It runs at medium integrity, never asks for administrator rights and contains no network code. Source code: https://github.com/explorateur-app/optimiseur

## Notes pour la certification

No account is needed. The interface is in French.

Nothing is deleted without a click. The "Nettoyage" page lists temporary files older than 3 days and known caches (browsers and common apps) with their size; only the ticked lines are deleted. Caches of an app that is running are skipped. Large files and duplicates go to the recycle bin, and one copy of each duplicate is always kept.

The app does not touch the registry, does not claim any speed boost, does not ask for administrator rights and has no background task. Start-up apps are shown read-only, with a button that opens the Windows settings page.
