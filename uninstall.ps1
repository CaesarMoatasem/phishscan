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
    Uninstalls PhishScan.

.DESCRIPTION
    Removes the `phishscan` command from your PowerShell profile and
    deletes this PhishScan folder (program, data, trained model and
    reports). Asks before deleting anything.

    Same as running:  phishscan uninstall

    A source checkout (a folder with .git, i.e. your cloned project) is
    never deleted - only the command is removed.

.PARAMETER Force
    Don't ask before deleting the folder.

.EXAMPLE
    .\uninstall.ps1
#>
[CmdletBinding()]
param([switch]$Force)

& (Join-Path $PSScriptRoot "install.ps1") -Uninstall -InstallDir $PSScriptRoot -Force:$Force
