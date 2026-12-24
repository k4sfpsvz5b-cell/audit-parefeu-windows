<#
    Tests Pester 5 de Audit-ParefeuWindows.ps1.

    Toutes les commandes Windows (netsh, regles de pare-feu, registre) sont SIMULEES :
    lancer ces tests ne lit ni ne modifie le pare-feu du poste.
    Ils ne remplacent pas un essai reel du script sur Windows.
#>

BeforeAll {
    # Console simulee : elle note les messages et repond aux demandes de confirmation,
    # quelle que soit la langue de Windows.
    if (-not ('ConsoleSimulee' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Globalization;
using System.Management.Automation;
using System.Management.Automation.Host;
using System.Security;
using System.Text;

// Memes valeurs que le vrai type du module NetSecurity : False vaut 2, pas 0.
public enum EtatRegle { True = 1, False = 2 }

public class EcranSimule : PSHostRawUserInterface {
    public override ConsoleColor BackgroundColor { get; set; }
    public override ConsoleColor ForegroundColor { get; set; }
    public override Size BufferSize { get { return new Size(500, 100); } set { } }
    public override Coordinates CursorPosition { get; set; }
    public override int CursorSize { get; set; }
    public override bool KeyAvailable { get { return false; } }
    public override Size MaxPhysicalWindowSize { get { return new Size(500, 100); } }
    public override Size MaxWindowSize { get { return new Size(500, 100); } }
    public override Coordinates WindowPosition { get; set; }
    public override Size WindowSize { get { return new Size(500, 100); } set { } }
    public override string WindowTitle { get; set; }
    public override void FlushInputBuffer() { }
    public override BufferCell[,] GetBufferContents(Rectangle r) { throw new NotImplementedException(); }
    public override KeyInfo ReadKey(ReadKeyOptions o) { throw new NotImplementedException(); }
    public override void ScrollBufferContents(Rectangle s, Coordinates d, Rectangle c, BufferCell f) { }
    public override void SetBufferContents(Coordinates o, BufferCell[,] c) { }
    public override void SetBufferContents(Rectangle r, BufferCell f) { }
}

public class InterfaceSimulee : PSHostUserInterface {
    public StringBuilder Texte = new StringBuilder();
    public List<string> Questions = new List<string>();
    public List<string> Refus = new List<string>();
    private EcranSimule ecran = new EcranSimule();
    public override PSHostRawUserInterface RawUI { get { return ecran; } }
    public override void Write(string v) { Texte.Append(v); }
    public override void Write(ConsoleColor f, ConsoleColor b, string v) { Texte.Append(v); }
    public override void WriteLine(string v) { Texte.AppendLine(v); }
    public override void WriteDebugLine(string v) { }
    public override void WriteErrorLine(string v) { Texte.AppendLine(v); }
    public override void WriteVerboseLine(string v) { }
    public override void WriteWarningLine(string v) { }
    public override void WriteProgress(long id, ProgressRecord r) { }
    public override string ReadLine() { throw new NotImplementedException(); }
    public override SecureString ReadLineAsSecureString() { throw new NotImplementedException(); }
    public override Dictionary<string, PSObject> Prompt(string c, string m, Collection<FieldDescription> d) { throw new NotImplementedException(); }
    public override PSCredential PromptForCredential(string c, string m, string u, string t) { throw new NotImplementedException(); }
    public override PSCredential PromptForCredential(string c, string m, string u, string t, PSCredentialTypes a, PSCredentialUIOptions o) { throw new NotImplementedException(); }
    // Choix PowerShell : 0 = Oui, 2 = Non.
    public override int PromptForChoice(string c, string m, Collection<ChoiceDescription> d, int def) {
        Questions.Add(m);
        foreach (string r in Refus) { if (m.IndexOf(r, StringComparison.OrdinalIgnoreCase) >= 0) return 2; }
        return 0;
    }
}

public class ConsoleSimulee : PSHost {
    public InterfaceSimulee Interface = new InterfaceSimulee();
    private Guid id = Guid.NewGuid();
    public override CultureInfo CurrentCulture { get { return CultureInfo.InvariantCulture; } }
    public override CultureInfo CurrentUICulture { get { return CultureInfo.InvariantCulture; } }
    public override Guid InstanceId { get { return id; } }
    public override string Name { get { return "ConsoleSimulee"; } }
    public override PSHostUserInterface UI { get { return Interface; } }
    public override Version Version { get { return new Version(1, 0); } }
    public override void EnterNestedPrompt() { }
    public override void ExitNestedPrompt() { }
    public override void NotifyBeginApplication() { }
    public override void NotifyEndApplication() { }
    public override void SetShouldExit(int c) { }
}
'@
    }

    # Seul Test-Admin est remplace, dans une copie temporaire du script : le reste est le vrai code.
    $source = Join-Path (Split-Path $PSScriptRoot -Parent) 'Audit-ParefeuWindows.ps1'
    $erreursSyntaxe = $null
    $arbre = [Management.Automation.Language.Parser]::ParseFile($source, [ref]$null, [ref]$erreursSyntaxe)
    if ($erreursSyntaxe) { throw "Erreur de syntaxe : $($erreursSyntaxe[0].Message)" }
    $testAdmin = $arbre.Find({ $args[0] -is [Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq 'Test-Admin' }, $true)
    $script:Copie = Join-Path $TestDrive 'copie.ps1'
    [IO.File]::WriteAllText($script:Copie,
        $arbre.Extent.Text.Replace($testAdmin.Extent.Text, 'function Test-Admin { return $Sim.Admin }'),
        (New-Object Text.UTF8Encoding $true))

    $script:CommandesSimulees = {
        function Get-NetFirewallProfile {
            [CmdletBinding()] param()
            if ($Sim.Profils -eq 'introuvable') { throw 'Commande introuvable' }
            if ($Sim.Profils -eq 'erreur') { Write-Error 'Acces aux profils refuse'; return }
            if ($Sim.Profils -eq 'vide') { return }
            [pscustomobject]@{ Name = 'Public'; Enabled = 'True'; DefaultInboundAction = 'Block' }
            if ($Sim.Profils -eq 'partielle') { Write-Error 'Lecture interrompue' }
        }
        function Get-NetConnectionProfile { }
        function Get-NetFirewallRule {
            [CmdletBinding()] param($Name, $Direction, $Enabled, $Action)
            if ($Name) {
                $Sim.Appels.Add("relecture $Name")
                if ($Sim.Relecture -eq 'erreur') { Write-Error 'Relecture refusee'; return }
                if ($Sim.Relecture -eq 'vide') { return }
            } else {
                if ($Sim.Lecture -eq 'introuvable') { throw 'Commande introuvable' }
                if ($Sim.Lecture -eq 'erreur') { Write-Error 'Acces aux regles refuse'; return }
            }
            foreach ($n in $Sim.Regles.Keys) {
                if (-not $Name -or $n -eq $Name) {
                    [pscustomobject]@{ Name = $n; DisplayName = "Teredo $n"; DisplayGroup = 'Test'; Profile = 'Any'; Enabled = $Sim.Regles[$n] }
                }
            }
            if (-not $Name -and $Sim.Lecture -eq 'partielle') { Write-Error 'Lecture interrompue' }
        }
        function Disable-NetFirewallRule {
            [CmdletBinding()] param($Name)
            $Sim.Appels.Add("desactivation $Name")
            if ($Sim.EchecSilencieux -contains $Name) { return }
            if ($Sim.EchecErreur -contains $Name) { Write-Error 'Acces refuse'; return }
            $Sim.Regles[$Name] = [EtatRegle]::False
        }
        function netsh {
            $Sim.Appels.Add('sauvegarde')
            if ($Sim.Netsh -eq 'introuvable') { throw 'netsh introuvable' }
            if ($Sim.NetshContenu -ne $null) { [IO.File]::WriteAllText($args[2], $Sim.NetshContenu) }
            $global:LASTEXITCODE = $Sim.NetshCode
        }
        function Get-ItemProperty {
            [CmdletBinding()] param($Path)
            $v = if ($Path -like '*Terminal Server') { $Sim.Rdp } else { $Sim.Assistance }
            if ($v -is [string] -and $v -eq 'erreur') { Write-Error 'Lecture refusee'; return }
            if ($v -is [string] -and $v -eq 'absente') { return [pscustomobject]@{ AutreValeur = 1 } }
            [pscustomobject]@{ fDenyTSConnections = $v; fAllowToGetHelp = $v }
        }
    }

    function Invoke-Audit([hashtable]$Parametres = @{}, [hashtable]$Reglages = @{}, [string[]]$Refus = @(), [string]$Dossier) {
        if (-not $Dossier) {
            $Dossier = Join-Path $TestDrive ([guid]::NewGuid())
            [void][IO.Directory]::CreateDirectory($Dossier)
        }
        $sim = @{
            Admin = $true; Appels = New-Object Collections.Generic.List[string]
            Regles = [ordered]@{ r1 = [EtatRegle]::True }
            EchecErreur = @(); EchecSilencieux = @(); Relecture = 'ok'; Profils = 'ok'; Lecture = 'ok'
            Netsh = 'ok'; NetshCode = 0; NetshContenu = 'contenu'
            Rdp = 1; Assistance = 0
        }
        foreach ($k in $Reglages.Keys) { $sim[$k] = $Reglages[$k] }

        $console = New-Object ConsoleSimulee
        foreach ($r in $Refus) { $console.Interface.Refus.Add($r) }
        $espace = [runspacefactory]::CreateRunspace($console)
        $espace.Open()
        try {
            $espace.SessionStateProxy.SetVariable('Sim', $sim)
            $ps = [powershell]::Create()
            $ps.Runspace = $espace
            [void]$ps.AddScript($script:CommandesSimulees.ToString()).Invoke()
            $ps.Commands.Clear()
            $Parametres = $Parametres.Clone()
            $Parametres.DossierSortie = $Dossier
            [void]$ps.AddScript('param($s, $p) $global:LASTEXITCODE = 0; & $s @p; $global:CodeSortie = $LASTEXITCODE').AddArgument($script:Copie).AddArgument($Parametres)
            [void]$ps.Invoke()
            $code = $espace.SessionStateProxy.GetVariable('CodeSortie')
            $ps.Dispose()
        } finally { $espace.Dispose() }

        $fichiers = @(if ([IO.Directory]::Exists($Dossier)) { [IO.Directory]::GetFiles($Dossier) })
        $txt = $fichiers | Where-Object { $_ -like '*.txt' } | Select-Object -First 1
        [pscustomobject]@{
            Texte = $console.Interface.Texte.ToString(); Questions = $console.Interface.Questions
            Appels = $sim.Appels; Regles = $sim.Regles; Code = $code; Dossier = $Dossier; Fichiers = $fichiers
            Rapport = $(if ($txt) { [IO.File]::ReadAllText($txt) } else { '' })
        }
    }

    function Assert-AucuneModification($r) {
        @($r.Appels | Where-Object { $_ -like 'desactivation*' }).Count | Should -Be 0
        foreach ($e in $r.Regles.Values) { $e | Should -Be ([EtatRegle]::True) }
        $r.Texte | Should -Not -Match 'Desactivee :'
        $r.Texte | Should -Not -Match 'Restauration possible'
    }
}

Describe 'Sauvegarde du pare-feu' {
    It 'bloque toute modification si <Cas>' -TestCases @(
        @{ Cas = 'netsh echoue sans creer de fichier'; Reglages = @{ NetshCode = 1; NetshContenu = $null } }
        @{ Cas = 'netsh echoue mais laisse un fichier'; Reglages = @{ NetshCode = 1 } }
        @{ Cas = 'netsh annonce un succes sans fichier'; Reglages = @{ NetshContenu = $null } }
        @{ Cas = 'le fichier cree est vide'; Reglages = @{ NetshContenu = '' } }
        @{ Cas = 'netsh est introuvable'; Reglages = @{ Netsh = 'introuvable' } }
    ) {
        $r = Invoke-Audit @{ Corriger = $true } $Reglages
        Assert-AucuneModification $r
        $r.Code | Should -Be 1
        $r.Texte | Should -Match 'Echec de la sauvegarde : aucune modification effectuee'
        $r.Texte | Should -Not -Match '(?m)^  Sauvegarde :'
    }

    It 'refuse un fichier de sauvegarde deja present, sans l''ecraser' {
        $dossier = Join-Path $TestDrive 'deja-present'
        [void][IO.Directory]::CreateDirectory($dossier)
        # Deux minutes couvertes, au cas ou l'heure change pendant le test.
        $anciens = 0..1 | ForEach-Object { Join-Path $dossier "sauvegarde_parefeu_$((Get-Date).AddMinutes($_).ToString('yyyy-MM-dd_HHmm')).wfw" }
        $anciens | ForEach-Object { [IO.File]::WriteAllText($_, 'ancienne') }
        $r = Invoke-Audit @{ Corriger = $true } -Dossier $dossier
        Assert-AucuneModification $r
        $r.Code | Should -Be 1
        $anciens | ForEach-Object { [IO.File]::ReadAllText($_) | Should -Be 'ancienne' }
    }

    It 'sauvegarde avant de desactiver quand tout se passe bien' {
        $r = Invoke-Audit @{ Corriger = $true }
        ($r.Appels -join ' > ') | Should -Be 'sauvegarde > desactivation r1 > relecture r1'
        $r.Code | Should -Be 0
        $r.Rapport | Should -Match '(?m)^  Sauvegarde :'
        $r.Rapport | Should -Match 'Restauration possible'
    }
}

Describe 'Desactivation des regles' {
    It 'annonce un succes confirme par la relecture' {
        $r = Invoke-Audit @{ Corriger = $true }
        $r.Regles['r1'] | Should -Be ([EtatRegle]::False)
        $r.Rapport | Should -Match 'Desactivee : Teredo r1'
        $r.Rapport | Should -Not -Match 'ECHEC|INCONNU'
    }

    It 'annonce un ECHEC si la commande echoue (<Cas>)' -TestCases @(
        @{ Cas = 'avec erreur'; Reglages = @{ EchecErreur = @('r1') } }
        @{ Cas = 'sans erreur affichee'; Reglages = @{ EchecSilencieux = @('r1') } }
    ) {
        $r = Invoke-Audit @{ Corriger = $true } $Reglages
        $r.Rapport | Should -Match 'ECHEC : Teredo r1'
        $r.Rapport | Should -Not -Match 'Desactivee :'
    }

    It 'annonce INCONNU si la relecture est impossible (<Relecture>)' -TestCases @(
        @{ Relecture = 'erreur' }
        @{ Relecture = 'vide' }
    ) {
        $r = Invoke-Audit @{ Corriger = $true } @{ Relecture = $Relecture }
        $r.Rapport | Should -Match 'INCONNU : Teredo r1'
        $r.Rapport | Should -Not -Match 'Desactivee :|ECHEC'
    }

    It 'continue avec les regles suivantes apres un echec' {
        $regles = [ordered]@{ r1 = [EtatRegle]::True; r2 = [EtatRegle]::True }
        $r = Invoke-Audit @{ Corriger = $true } @{ Regles = $regles; EchecErreur = @('r1') }
        $r.Rapport | Should -Match 'ECHEC : Teredo r1'
        $r.Rapport | Should -Match 'Desactivee : Teredo r2'
    }
}

Describe 'Lecture du registre' {
    It 'RDP : <Valeur> donne <Etat>' -TestCases @(
        @{ Valeur = 0; Etat = 'ACTIVÉ'; Points = 1 }
        @{ Valeur = 1; Etat = 'DÉSACTIVÉ'; Points = 0 }
        @{ Valeur = 2; Etat = 'INCONNU'; Points = 1 }
        @{ Valeur = 'erreur'; Etat = 'INCONNU'; Points = 1 }
        @{ Valeur = 'absente'; Etat = 'INCONNU'; Points = 1 }
    ) {
        $r = Invoke-Audit @{} @{ Rdp = $Valeur; Regles = @{} }
        $r.Rapport | Should -Match "Bureau a distance \(RDP\) : $Etat\b"
        $r.Rapport | Should -Match "BILAN : $Points point"
        ($r.Rapport -match 'OK Bureau a distance') | Should -Be ($Etat -eq 'DÉSACTIVÉ')
        ($r.Rapport -match 'INCONNU') | Should -Be ($Etat -eq 'INCONNU')
    }

    It 'Assistance a distance : <Valeur> donne <Etat>' -TestCases @(
        @{ Valeur = 1; Etat = 'ACTIVÉ'; Points = 0 }
        @{ Valeur = 0; Etat = 'DÉSACTIVÉ'; Points = 0 }
        @{ Valeur = 2; Etat = 'INCONNU'; Points = 1 }
        @{ Valeur = 'erreur'; Etat = 'INCONNU'; Points = 1 }
        @{ Valeur = 'absente'; Etat = 'INCONNU'; Points = 1 }
    ) {
        $r = Invoke-Audit @{} @{ Assistance = $Valeur; Regles = @{} }
        $r.Rapport | Should -Match "Assistance a distance : $Etat\b"
        $r.Rapport | Should -Match "BILAN : $Points point"
        ($r.Rapport -match 'OK Assistance a distance :') | Should -Be ($Etat -eq 'DÉSACTIVÉ')
        ($r.Rapport -match 'controle\(s\) INCONNU') | Should -Be ($Etat -eq 'INCONNU')
    }
}

Describe 'Lecture des regles impossible' {
    It 'aucun OK, aucun CSV, aucune modification (<Lecture>, <Mode>)' -TestCases @(
        foreach ($l in @{ Lecture = 'erreur'; Message = 'Acces aux regles refuse' },
                       @{ Lecture = 'partielle'; Message = 'Lecture interrompue' },
                       @{ Lecture = 'introuvable'; Message = 'Commande introuvable' }) {
            @{ Lecture = $l.Lecture; Message = $l.Message; Mode = 'audit'; Parametres = @{} }
            @{ Lecture = $l.Lecture; Message = $l.Message; Mode = '-Corriger'; Parametres = @{ Corriger = $true } }
        }
    ) {
        $r = Invoke-Audit $Parametres @{ Lecture = $Lecture }
        Assert-AucuneModification $r
        $r.Appels.Count | Should -Be 0
        $r.Rapport | Should -Match "Regles entrantes : INCONNU .*$Message"
        foreach ($famille in 'Assistance a distance', 'Teredo', 'Routeur AllJoyn', 'Serveur DIAL', 'Media Foundation reseau', 'Wi-Fi Direct \(Public\)') {
            $r.Rapport | Should -Match "(?m)^  \?\? $famille : INCONNU"
            $r.Rapport | Should -Not -Match "(?m)^  OK $famille\r?$"
        }
        $r.Rapport | Should -Not -Match 'Total :|Liste complete exportee'
        $r.Rapport | Should -Match 'Liste complete non exportee'
        @($r.Fichiers | Where-Object { $_ -like '*.csv' }).Count | Should -Be 0
        $r.Rapport | Should -Match 'BILAN : 1 point'
        $r.Rapport | Should -Match '1 controle\(s\) INCONNU'
        ($r.Rapport -match 'Correction impossible : aucune modification effectuee') | Should -Be ($Mode -eq '-Corriger')
    }
}

Describe 'Lecture des profils impossible' {
    It 'donne INCONNU, jamais OK (<Profils>)' -TestCases @(
        @{ Profils = 'erreur'; Message = 'Acces aux profils refuse' }
        @{ Profils = 'partielle'; Message = 'Lecture interrompue' }
        @{ Profils = 'introuvable'; Message = 'Commande introuvable' }
        @{ Profils = 'vide'; Message = 'aucun profil' }
    ) {
        $r = Invoke-Audit @{} @{ Profils = $Profils; Regles = @{} }
        $r.Rapport | Should -Match "Profils du pare-feu : INCONNU .*$Message"
        $r.Rapport | Should -Not -Match 'OK +Public'
        $r.Rapport | Should -Match 'BILAN : 1 point'
        $r.Rapport | Should -Match '1 controle\(s\) INCONNU'
    }

    It 'compte chaque controle impossible' {
        $r = Invoke-Audit @{ Corriger = $true } @{ Profils = 'erreur'; Lecture = 'erreur'; Rdp = 'erreur'; Assistance = 'erreur' }
        Assert-AucuneModification $r
        $r.Rapport | Should -Match 'BILAN : 4 point'
        $r.Rapport | Should -Match '4 controle\(s\) INCONNU'
    }
}

Describe 'Simulation -WhatIf' {
    It 'ne modifie rien, n''ecrit rien et n''annonce aucun fichier' {
        $r = Invoke-Audit @{ Corriger = $true; WhatIf = $true }
        Assert-AucuneModification $r
        $r.Appels.Count | Should -Be 0
        $r.Fichiers.Count | Should -Be 0
        $r.Texte | Should -Not -Match 'Liste complete exportee|Rapport enregistre|(?m)^  Sauvegarde :'
        $r.Texte | Should -Match 'Desactiver la regle'
    }
}

Describe 'Refus avec -Confirm' {
    It 'refuser la sauvegarde bloque toute modification, meme si la suite est acceptee' {
        $r = Invoke-Audit @{ Corriger = $true; Confirm = $true } -Refus 'Sauvegarde vers'
        Assert-AucuneModification $r
        $r.Appels.Count | Should -Be 0
        ($r.Questions -join "`n") | Should -Not -Match 'Desactiver la regle'
        $r.Rapport | Should -Match 'Sauvegarde refusee : aucune modification effectuee'
    }

    It 'refuser une regle ne modifie pas cette regle' {
        $r = Invoke-Audit @{ Corriger = $true; Confirm = $true } -Refus 'Desactiver la regle'
        ($r.Appels -join ' > ') | Should -Be 'sauvegarde'
        $r.Regles['r1'] | Should -Be ([EtatRegle]::True)
        $r.Texte | Should -Not -Match 'Desactivee :'
    }

    It 'refuser les fichiers <Extension> ne les cree pas et ne les annonce pas' -TestCases @(
        @{ Extension = 'csv'; Annonce = 'Liste complete exportee' }
        @{ Extension = 'txt'; Annonce = 'Rapport enregistre' }
    ) {
        $r = Invoke-Audit @{ Confirm = $true } -Refus ".$Extension"
        @($r.Fichiers | Where-Object { $_ -like "*.$Extension" }).Count | Should -Be 0
        $r.Texte | Should -Not -Match $Annonce
        $r.Fichiers.Count | Should -Be 1
    }

    It 'tout accepter effectue la correction' {
        $r = Invoke-Audit @{ Corriger = $true; Confirm = $true }
        $r.Rapport | Should -Match 'Desactivee : Teredo r1'
        $r.Questions.Count | Should -Be 4
    }
}

Describe 'Comportements conserves' {
    It 'sans -Corriger : lecture seule, rapport et CSV crees et annonces' {
        $r = Invoke-Audit
        Assert-AucuneModification $r
        $r.Appels.Count | Should -Be 0
        ($r.Fichiers | ForEach-Object { [IO.Path]::GetExtension($_) } | Sort-Object) -join ' ' | Should -Be '.csv .txt'
        $r.Texte | Should -Match 'Liste complete exportee'
        $r.Texte | Should -Match 'Rapport enregistre'
    }

    It 'sans droits administrateur : -Corriger s''arrete avant tout' {
        $r = Invoke-Audit @{ Corriger = $true } @{ Admin = $false }
        Assert-AucuneModification $r
        $r.Code | Should -Be 1
        $r.Fichiers.Count | Should -Be 0
    }

    It 'dossier de sortie inexistant : aucun fichier annonce' {
        $r = Invoke-Audit -Dossier (Join-Path $TestDrive 'inexistant')
        $r.Fichiers.Count | Should -Be 0
        $r.Texte | Should -Not -Match 'Liste complete exportee|Rapport enregistre :'
    }
}
