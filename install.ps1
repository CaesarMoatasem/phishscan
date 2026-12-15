# Copyright 2026 Moatasem Morsy
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

<#
.SYNOPSIS
    One-command installer for PhishScan.

.DESCRIPTION
    Installs PhishScan into its own folder (default: %USERPROFILE%\PhishScan)
    so it runs independently of the folder you downloaded or cloned:

        PhishScan\
            src\phishscan\     program code
            .venv\             Python + libraries
            data\              training datasets
            models\            trained model
            reports\figures\   charts
            reports\logs\      training reports
            reports\pdf\       a PDF report of every scan
            reports\json\      the same reports as JSON
            LICENSE, NOTICE, README.md

    Then it downloads the datasets, trains the model and adds a `phishscan`
    command to your PowerShell profile (Windows PowerShell 5.1 and 7).

    The command is a PowerShell function instead of an .exe, so it also
    works where Smart App Control blocks the .exe launchers pip creates.

    Running it again updates the program code and keeps your data,
    model and reports.

.PARAMETER InstallDir
    Where to install. Default: %USERPROFILE%\PhishScan

.PARAMETER CommandName
    Name of the command to add. Default: phishscan

.PARAMETER SkipTraining
    Don't download data or train the model now (later: `phishscan train`).

.PARAMETER SkipProfile
    Don't add the command to your PowerShell profile.

.PARAMETER Uninstall
    Remove the command and delete the install folder (asks first).
    Easier: run `phishscan uninstall`, or uninstall.ps1 in the install
    folder. A folder containing .git (a source checkout) is never deleted.

.PARAMETER Force
    With -Uninstall: don't ask before deleting the install folder.

.EXAMPLE
    .\install.ps1

.EXAMPLE
    .\install.ps1 -InstallDir D:\Tools\PhishScan

.EXAMPLE
    .\install.ps1 -Uninstall
#>
[CmdletBinding()]
param(
    [string]$InstallDir = (Join-Path $HOME "PhishScan"),
    [string]$CommandName = "phishscan",
    [switch]$SkipTraining,
    [switch]$SkipProfile,
    [switch]$Uninstall,
    [switch]$Force
)

$ErrorActionPreference = "Stop"

$SourceDir   = $PSScriptRoot
$InstallDir  = [IO.Path]::GetFullPath($InstallDir)
$InPlace     = ($InstallDir.TrimEnd('\') -eq ([IO.Path]::GetFullPath($SourceDir)).TrimEnd('\'))
$VenvDir     = Join-Path $InstallDir ".venv"
$VenvPython  = Join-Path $VenvDir "Scripts\python.exe"
$ModelPath   = Join-Path $InstallDir "models\model.pkl"
$RawDataPath = Join-Path $InstallDir "data\phishing_links.csv"   # the newest dataset
$StartMarker = "# >>> phishscan >>>"
$EndMarker   = "# <<< phishscan <<<"

# Files and folders that make up the installed program.
$ProgramFiles = @("pyproject.toml", "requirements.txt", "LICENSE", "NOTICE", "README.md", "install.ps1", "uninstall.ps1")
$DataFolders  = @("data", "models", "reports\figures", "reports\logs", "reports\pdf", "reports\json")

# Profiles for both Windows PowerShell 5.1 and PowerShell 7, so the
# command works in whichever one you open.
$Documents = [Environment]::GetFolderPath("MyDocuments")
if ($env:PHISHSCAN_PROFILE_ROOT) { $Documents = $env:PHISHSCAN_PROFILE_ROOT }   # for testing
$ProfilePaths = @(
    (Join-Path $Documents "WindowsPowerShell\profile.ps1"),
    (Join-Path $Documents "PowerShell\profile.ps1")
)

function Write-Step([string]$Message) {
    Write-Host ""
    Write-Host "==> $Message" -ForegroundColor Cyan
}

function Invoke-Checked {
    param([string]$Exe, [string[]]$Arguments)
    & $Exe @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "Command failed (exit code $LASTEXITCODE): $Exe $($Arguments -join ' ')"
    }
}

function Remove-ProfileBlock([string]$Path) {
    if (-not (Test-Path $Path)) { return $false }
    $text = [IO.File]::ReadAllText($Path)
    $pattern = "(?s)(\r?\n)?" + [regex]::Escape($StartMarker) + ".*?" + [regex]::Escape($EndMarker) + "(\r?\n)?"
    if ($text -notmatch $pattern) { return $false }
    $newText = [regex]::Replace($text, $pattern, "`r`n").Trim()
    if ($newText) { $newText += "`r`n" }
    [IO.File]::WriteAllText($Path, $newText, (New-Object Text.UTF8Encoding $true))
    return $true
}

function Find-Python {
    # Returns @{Exe; Args} for a Python 3.9+ interpreter, or $null.
    $candidates = @(
        @{ Exe = "py";      Args = @("-3") },
        @{ Exe = "python";  Args = @() },
        @{ Exe = "python3"; Args = @() }
    )
    foreach ($c in $candidates) {
        if (-not (Get-Command $c.Exe -ErrorAction SilentlyContinue)) { continue }
        try {
            $out = & $c.Exe @($c.Args + @("--version")) 2>&1 | Out-String
        } catch { continue }
        if ($out -match "Python 3\.(\d+)" -and [int]$Matches[1] -ge 9) { return $c }
    }
    return $null
}

function Copy-IfMissing([string]$From, [string]$To) {
    # Copies every file under $From into $To, skipping files that already
    # exist there (so a reinstall never overwrites your data or reports).
    if (-not (Test-Path $From)) { return 0 }
    $count = 0
    $fromFull = (Resolve-Path $From).Path.TrimEnd('\')
    Get-ChildItem -LiteralPath $fromFull -Recurse -File -Force | ForEach-Object {
        if ($_.Name -eq ".gitkeep") { return }
        $target = Join-Path $To $_.FullName.Substring($fromFull.Length + 1)
        if (-not (Test-Path -LiteralPath $target)) {
            New-Item -ItemType Directory -Force -Path (Split-Path $target -Parent) | Out-Null
            Copy-Item -LiteralPath $_.FullName -Destination $target
            $count++
        }
    }
    return $count
}

# ---------------------------------------------------------------- uninstall
if ($Uninstall) {
    # Safety: never delete a source checkout (your cloned project).
    $isCheckout   = Test-Path (Join-Path $InstallDir ".git")
    $deleteFolder = (-not $isCheckout) -and (Test-Path $InstallDir)

    Write-Host "PhishScan - uninstall" -ForegroundColor Green
    Write-Host "This will:"
    Write-Host "  - remove the '$CommandName' command from PowerShell"
    if ($deleteFolder) {
        Write-Host "  - DELETE $InstallDir" -ForegroundColor Yellow
        Write-Host "    (the program, its data, trained model, reports and the .env file with your API keys)" -ForegroundColor Yellow
    } elseif ($isCheckout) {
        Write-Host "  (keep $InstallDir - it's a source checkout with .git)"
    }

    if (-not $Force) {
        $answer = Read-Host "Continue? [y/N]"
        if ($answer -notmatch "^(y|yes)$") {
            Write-Host "Cancelled - nothing was changed."
            return
        }
    }

    Write-Step "Removing the '$CommandName' command"
    $removed = $false
    foreach ($p in $ProfilePaths) {
        if (Remove-ProfileBlock $p) { Write-Host "    removed from $p"; $removed = $true }
    }
    if (-not $removed) { Write-Host "    not found in your profile" }
    # PowerShell can't delete a function while it is running (this runs
    # from inside `phishscan uninstall`), so replace it for this window.
    # New windows won't have the command at all.
    if (Test-Path "function:global:$CommandName") {
        Set-Item -Path "function:global:$CommandName" -Value {
            Write-Host "PhishScan has been uninstalled."
        }
    }

    if ($deleteFolder) {
        Write-Step "Deleting $InstallDir"
        Set-Location $HOME   # can't delete the folder we're standing in
        Remove-Item -LiteralPath $InstallDir -Recurse -Force
        Write-Host "    deleted"
    }

    Write-Host ""
    Write-Host "PhishScan has been uninstalled." -ForegroundColor Green
    return
}

# ------------------------------------------------------------------ install
Write-Host "PhishScan - installer" -ForegroundColor Green
Write-Host "Installing into: $InstallDir"

# 1. Program files
if ($InPlace) {
    Write-Step "Installing in the source folder itself - nothing to copy"
} else {
    Write-Step "Copying program files"
    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

    # Replace the code completely, so files deleted upstream don't linger.
    $destSrc = Join-Path $InstallDir "src"
    if (Test-Path $destSrc) { Remove-Item -LiteralPath $destSrc -Recurse -Force }
    Copy-Item -LiteralPath (Join-Path $SourceDir "src") -Destination $destSrc -Recurse
    Get-ChildItem -LiteralPath $destSrc -Recurse -Directory -Force |
        Where-Object { $_.Name -eq "__pycache__" -or $_.Name -like "*.egg-info" } |
        Remove-Item -Recurse -Force
    Write-Host "    src\"

    foreach ($f in $ProgramFiles) {
        $from = Join-Path $SourceDir $f
        if (Test-Path $from) { Copy-Item -LiteralPath $from -Destination $InstallDir -Force; Write-Host "    $f" }
    }
}

foreach ($d in $DataFolders) {
    New-Item -ItemType Directory -Force -Path (Join-Path $InstallDir $d) | Out-Null
}

if (-not $InPlace) {
    # Reuse datasets, a trained model and earlier reports from the source
    # folder, if it has them, instead of downloading/training again.
    foreach ($d in @("data", "models", "reports")) {
        $n = Copy-IfMissing (Join-Path $SourceDir $d) (Join-Path $InstallDir $d)
        if ($n -gt 0) { Write-Host "    $d\ ($n file(s) reused from the source folder)" }
    }
}

# 2. Virtual environment
if (Test-Path $VenvPython) {
    Write-Step "Virtual environment already exists - skipping"
} else {
    Write-Step "Creating virtual environment (.venv)"
    $py = Find-Python
    if (-not $py) {
        throw ("Python 3.9 or newer was not found.`n" +
               "Install it with:  winget install Python.Python.3.11`n" +
               "then open a NEW terminal and run this installer again.")
    }
    Invoke-Checked $py.Exe ($py.Args + @("-m", "venv", $VenvDir))
}

# 3. pip. pip older than 24.2 doesn't use the Windows certificate store by
#    default, which breaks downloads behind antivirus HTTPS scanning or
#    university/company networks ("self-signed certificate in chain").
Write-Step "Updating pip"
# Out-String joins pip's output into one string: it prints more than one
# line, and -match on an array doesn't set $Matches.
$pipVersionText = (& $VenvPython -m pip --version) | Out-String
$pipVersion = [version]"0.0"
if ($pipVersionText -match "pip (\d+\.\d+)") { $pipVersion = [version]$Matches[1] }
$pipArgs = @("-m", "pip", "install", "--upgrade", "pip", "--disable-pip-version-check")
if ($pipVersion -lt [version]"24.2") { $pipArgs += "--use-feature=truststore" }
Invoke-Checked $VenvPython $pipArgs

# 4. The program + libraries (through python.exe, never pip.exe, so Smart
#    App Control can't block it). Editable install from the install
#    folder's own src\, so the program finds data\, models\ and reports\
#    right next to it.
Write-Step "Installing PhishScan and its libraries (first time takes a few minutes)"
Invoke-Checked $VenvPython @("-m", "pip", "install", "--disable-pip-version-check", "-e", $InstallDir)

# Settings and API keys: one .env file in the install folder (never overwritten).
Write-Step "Settings file for API keys"
Invoke-Checked $VenvPython @("-m", "phishscan", "config", "init")

# 5. Data + model
if ($SkipTraining) {
    Write-Step "Skipping data download and training (-SkipTraining)"
} else {
    if (Test-Path $RawDataPath) {
        Write-Step "Datasets already in data\ - skipping download"
    } else {
        Write-Step "Downloading the training datasets"
        Invoke-Checked $VenvPython @("-m", "phishscan", "download")
    }
    if (Test-Path $ModelPath) {
        Write-Step "Model already trained (models\model.pkl) - skipping"
    } else {
        Write-Step "Training the model (takes a few minutes)"
        Invoke-Checked $VenvPython @("-m", "phishscan", "train")
    }
}

# 6. The one-word command
$escapedPython    = $VenvPython.Replace("'", "''")
$escapedUninstall = (Join-Path $InstallDir "uninstall.ps1").Replace("'", "''")
# `phishscan uninstall` is handled here in PowerShell, not in Python: the
# folder can't be deleted while Python is running from its .venv.
$functionBody = "if (`$args.Count -gt 0 -and `$args[0] -eq 'uninstall') { & '$escapedUninstall'; return }; " +
                "& '$escapedPython' -m phishscan @args"

if ($SkipProfile) {
    Write-Step "Not adding the command to your profile (-SkipProfile)"
} else {
    Write-Step "Adding the '$CommandName' command to your PowerShell profile"
    $block = @(
        $StartMarker,
        "# Added by the PhishScan installer. Remove with: phishscan uninstall",
        "function $CommandName { $functionBody }",
        $EndMarker
    ) -join "`r`n"

    foreach ($p in $ProfilePaths) {
        [void](Remove-ProfileBlock $p)    # replace an older block, if any
        $dir = Split-Path $p -Parent
        if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
        $existing = ""
        if (Test-Path $p) { $existing = [IO.File]::ReadAllText($p).TrimEnd() }
        $content = if ($existing) { "$existing`r`n`r`n$block`r`n" } else { "$block`r`n" }
        [IO.File]::WriteAllText($p, $content, (New-Object Text.UTF8Encoding $true))
        Write-Host "    $p"
    }

    # Make the command work in this window right away, too.
    Set-Item -Path "function:global:$CommandName" -Value ([scriptblock]::Create($functionBody))

    # Profiles only load if the execution policy allows local scripts.
    $policy = Get-ExecutionPolicy
    if ($policy -in @("Restricted", "AllSigned", "Undefined")) {
        Write-Host ""
        Write-Host "NOTE: your PowerShell execution policy is '$policy', so new windows" -ForegroundColor Yellow
        Write-Host "won't load the '$CommandName' command. To allow your own scripts, run:" -ForegroundColor Yellow
        Write-Host "    Set-ExecutionPolicy -Scope CurrentUser RemoteSigned" -ForegroundColor Yellow
    }
}

Write-Host ""
Write-Host "All done! PhishScan is installed in $InstallDir" -ForegroundColor Green
Write-Host "  $CommandName                 start the website"
Write-Host "  $CommandName <url>           check a URL in the terminal"
Write-Host "  $CommandName help            all commands"
Write-Host "  $CommandName doctor          check that everything works"
Write-Host "  $CommandName config          settings and API keys"
Write-Host "  $CommandName uninstall       remove PhishScan from this computer"
Write-Host ""
Write-Host "Settings and API keys: $(Join-Path $InstallDir '.env')"
Write-Host "  (edit it, or use '$CommandName config', or the website's Settings page)"
Write-Host ""
