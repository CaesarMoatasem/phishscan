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
    One-command installer for the Phishing URL Detector.

.DESCRIPTION
    Creates the .venv virtual environment, installs the project and its
    libraries, downloads the datasets and trains the model if they are
    missing, and adds a `phishscan` command to your PowerShell profile
    (Windows PowerShell 5.1 and PowerShell 7).

    The command is added as a PowerShell function instead of an .exe,
    so it also works on PCs where Smart App Control blocks the small
    .exe launchers that pip normally creates.

    Running it again is safe: finished steps are skipped.

.PARAMETER CommandName
    Name of the command to add. Default: phishscan

.PARAMETER SkipTraining
    Don't download data or train the model now (do it later with
    `phishscan train`).

.PARAMETER Uninstall
    Remove the command from your PowerShell profile. The project folder
    and .venv are left untouched.

.EXAMPLE
    .\install.ps1

.EXAMPLE
    .\install.ps1 -Uninstall
#>
[CmdletBinding()]
param(
    [string]$CommandName = "phishscan",
    [switch]$SkipTraining,
    [switch]$Uninstall
)

$ErrorActionPreference = "Stop"

$Root        = $PSScriptRoot
$VenvDir     = Join-Path $Root ".venv"
$VenvPython  = Join-Path $VenvDir "Scripts\python.exe"
$ModelPath   = Join-Path $Root "models\model.pkl"
$RawDataPath = Join-Path $Root "data\raw_urls.csv"
$StartMarker = "# >>> phishing-url-detector >>>"
$EndMarker   = "# <<< phishing-url-detector <<<"

# Profiles for both Windows PowerShell 5.1 and PowerShell 7, so the
# command works in whichever one you open.
$Documents = [Environment]::GetFolderPath("MyDocuments")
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
    # Returns @(exe, extra args) for a Python 3.9+ interpreter, or $null.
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

# ---------------------------------------------------------------- uninstall
if ($Uninstall) {
    Write-Step "Removing the '$CommandName' command from your PowerShell profile"
    $removed = $false
    foreach ($p in $ProfilePaths) {
        if (Remove-ProfileBlock $p) { Write-Host "    removed from $p"; $removed = $true }
    }
    if (Test-Path "function:global:$CommandName") { Remove-Item "function:global:$CommandName" }
    if (-not $removed) { Write-Host "    nothing to remove" }
    Write-Host ""
    Write-Host "Done. To delete everything, delete the project folder." -ForegroundColor Green
    return
}

# ------------------------------------------------------------------ install
Write-Host "Phishing URL Detector - installer" -ForegroundColor Green
Write-Host "Project folder: $Root"

# 1. Virtual environment
if (Test-Path $VenvPython) {
    Write-Step "Virtual environment already exists (.venv) - skipping"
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

# 2. pip. pip older than 24.2 doesn't use the Windows certificate store by
#    default, which breaks downloads behind antivirus HTTPS scanning or
#    university/company networks ("self-signed certificate in chain").
Write-Step "Updating pip"
$pipVersionText = & $VenvPython -m pip --version
$pipVersion = [version]"0.0"
if ($pipVersionText -match "^pip (\d+\.\d+)") { $pipVersion = [version]$Matches[1] }
$pipArgs = @("-m", "pip", "install", "--upgrade", "pip", "--disable-pip-version-check")
if ($pipVersion -lt [version]"24.2") { $pipArgs += "--use-feature=truststore" }
Invoke-Checked $VenvPython $pipArgs

# 3. Project + libraries (run through python.exe, never pip.exe, so
#    Smart App Control can't block it)
Write-Step "Installing the project and its libraries (first time takes a few minutes)"
Invoke-Checked $VenvPython @("-m", "pip", "install", "--disable-pip-version-check", "-e", ("{0}[dev]" -f $Root))

# 4. Data + model
if ($SkipTraining) {
    Write-Step "Skipping data download and training (-SkipTraining)"
} else {
    if (Test-Path $RawDataPath) {
        Write-Step "Datasets already in data\ - skipping download"
    } else {
        Write-Step "Downloading the training datasets"
        Invoke-Checked $VenvPython @("-m", "phishing_detector", "download")
    }
    if (Test-Path $ModelPath) {
        Write-Step "Model already trained (models\model.pkl) - skipping"
    } else {
        Write-Step "Training the model (takes a few minutes)"
        Invoke-Checked $VenvPython @("-m", "phishing_detector", "train")
    }
}

# 5. The one-word command
Write-Step "Adding the '$CommandName' command to your PowerShell profile"
$escapedPython = $VenvPython.Replace("'", "''")
$functionBody  = "& '$escapedPython' -m phishing_detector @args"
$block = @(
    $StartMarker,
    "# Added by install.ps1 (Phishing URL Detector). Remove with: install.ps1 -Uninstall",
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

Write-Host ""
Write-Host "All done!" -ForegroundColor Green
Write-Host "  $CommandName                 start the website"
Write-Host "  $CommandName <url>           check a URL in the terminal"
Write-Host "  $CommandName help            all commands"
Write-Host ""
