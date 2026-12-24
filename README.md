# Audit du pare-feu Windows (PowerShell)

Script PowerShell qui audite la configuration du pare-feu d'un poste Windows 10/11 et, si on le demande, désactive les règles entrantes inutiles sur un poste personnel. Avant toute modification, il fait une sauvegarde complète.

## Pourquoi ce script

Des outils d'IA permettent désormais de trouver et d'exploiter des failles logicielles beaucoup plus vite. Un pare-feu ne corrige pas ces failles : seules les mises à jour le font. Il limite en revanche ce qui est **exposé** sur le réseau. Ce script vérifie en une commande ce qui est réellement ouvert sur un poste, en particulier sur les Wi-Fi publics.

## Ce qu'il vérifie

| # | Contrôle | Alerte si… |
|---|---|---|
| 1 | Profils du pare-feu (Domaine / Privé / Public) | un profil est désactivé, autorise l'entrant par défaut ou est INCONNU |
| 2 | Catégorie du réseau connecté | (information) Public = le plus restrictif |
| 3 | Bureau à distance (RDP) et Assistance à distance | RDP est ACTIVÉ, ou l'un des deux est INCONNU |
| 4 | Règles entrantes d'autorisation | export CSV complet + nombre de règles exposées en Public ; INCONNU si la lecture échoue |
| 5 | Règles à risque | Assistance à distance, Teredo, AllJoyn, DIAL, Media Foundation, Wi-Fi Direct en Public |

Pour le contrôle 3, trois états sont possibles : **ACTIVÉ**, **DÉSACTIVÉ** ou **INCONNU** (réglage illisible, absent ou inattendu). Si Windows ne permet pas de lire les profils ou les règles, le résultat est aussi INCONNU, sans CSV ni correction dans le cas des règles. Un état INCONNU n'est jamais une bonne nouvelle : il compte comme point d'attention et doit être vérifié à la main.

## Utilisation

```powershell
# Audit seul, aucune modification (fonctionne sans droits admin, mais résultats partiels)
.\Audit-ParefeuWindows.ps1

# Simulation de la correction
.\Audit-ParefeuWindows.ps1 -Corriger -WhatIf

# Correction réelle (console administrateur requise)
.\Audit-ParefeuWindows.ps1 -Corriger
```

Le rapport `.txt` et l'export `.csv` sont enregistrés sur le Bureau. On peut choisir un autre dossier avec `-DossierSortie "C:\chemin"`.

### Si Windows bloque l'exécution du script

```powershell
Unblock-File .\Audit-ParefeuWindows.ps1
powershell -ExecutionPolicy Bypass -File .\Audit-ParefeuWindows.ps1
```

## Sécurité et réversibilité

- **Lecture seule par défaut** : rien n'est modifié sans `-Corriger`.
- **Sauvegarde automatique** avant correction : `sauvegarde_parefeu_<date>.wfw`. Si elle échoue, est vide ou est refusée avec `-Confirm`, aucune règle n'est modifiée.
- **Désactivation, jamais suppression** : une règle se réactive avec `Enable-NetFirewallRule`.
- **Vérification après coup** : chaque règle dont la désactivation a été tentée est relue dans Windows (une règle refusée avec `-Confirm` n'est ni modifiée ni relue). Le rapport indique `Desactivee`, `ECHEC` (toujours active) ou `INCONNU` (relecture impossible).
- **Restauration complète** :
  ```powershell
  netsh advfirewall import "<chemin>\sauvegarde_parefeu_<date>.wfw"
  ```
- Compatible `-WhatIf` et `-Confirm` (`SupportsShouldProcess`). En simulation, aucun fichier n'est créé, pas même le rapport.

## Compatibilité

- Windows 10 / 11, Windows PowerShell 5.1 et PowerShell 7.
- Motifs de règles en français et en anglais.

## Tests

Les tests utilisent [Pester](https://pester.dev) 5 et des commandes Windows **simulées** : ils ne touchent pas au pare-feu du poste.

```powershell
Install-Module Pester -MinimumVersion 5.6.1 -Scope CurrentUser -Force -SkipPublisherCheck
Invoke-Pester .\tests -Output Detailed
```

À chaque Pull Request, GitHub Actions les lance avec Windows PowerShell 5.1 et PowerShell 7, puis fait un court essai du script sur une machine Windows Server temporaire.

**Limites de ces tests** : ils ne remplacent pas un essai réel du pare-feu sur Windows 10 ou 11. Ils ne couvrent ni la restauration d'une sauvegarde, ni les réglages imposés par une GPO, ni les noms de règles d'un Windows en français. Avant une correction réelle, commencer par `-Corriger -WhatIf`.

## Compétences mises en œuvre

PowerShell (module `NetSecurity`, `CmdletBinding`, `ShouldProcess`), registre Windows, analyse de configuration réseau, export CSV, démarche de durcissement réversible (sauvegarde, simulation, puis application).

## Limites

- L'état RDP et Assistance à distance vient des réglages locaux du registre : une GPO peut imposer une autre valeur, que le script ne lit pas.
- Ce script ne remplace ni les mises à jour, ni l'antivirus, ni les sauvegardes de données.
- La liste des règles à risque convient à un **poste personnel**. En entreprise, une GPO peut gérer le pare-feu et écraser ces réglages.
