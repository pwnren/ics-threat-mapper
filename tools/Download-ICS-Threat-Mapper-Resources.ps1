#requires -Version 5.1
<#
.SYNOPSIS
Downloads public sample files and optional offline reference resources for ICS Threat Mapper.
.DESCRIPTION
Windows PowerShell 5.1 / PowerShell 7. No automatic application imports,
archive extraction, installation, model inference or industrial device interaction.
.EXAMPLE
.\Download-ICS-Threat-Mapper-Resources.ps1
.EXAMPLE
.\Download-ICS-Threat-Mapper-Resources.ps1 -IncludeCollections -IncludeCveBaseline -Models Advanced
#>
[CmdletBinding()]
param(
    [string]$Destination = (Join-Path $HOME 'Downloads\ICS-Threat-Mapper-Resources'),
    [string]$ApplicationPath = '',
    [ValidateSet('None','Standard','Advanced')][string]$Models = 'None',
    [switch]$IncludeCollections,
    [switch]$IncludeCveBaseline,
    [switch]$Overwrite
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
if ($PSVersionTable.PSEdition -eq 'Desktop') {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
}
$Destination = [IO.Path]::GetFullPath($Destination)
New-Item -ItemType Directory -Path $Destination -Force | Out-Null
$script:results = New-Object 'System.Collections.Generic.List[object]'

function Add-Result {
    param([string]$Source, [string]$RelativePath, [string]$Status, [string]$Detail = '')
    $hash = ''; $size = ''
    if ($Status -in @('Downloaded','Copied','Existing')) {
        $p = Join-Path $Destination $RelativePath
        if (Test-Path -LiteralPath $p -PathType Leaf) {
            $hash = (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant()
            $size = (Get-Item -LiteralPath $p).Length
        }
    }
    $script:results.Add([pscustomobject]@{
        Status=$Status; File=$RelativePath; Bytes=$size; SHA256=$hash; Source=$Source; Detail=$Detail
    })
}

function Test-SampleFormat {
    param([string]$File, [string]$Extension)
    if ((Get-Item -LiteralPath $File).Length -eq 0) { throw 'Empty file.' }
    $stream = [IO.File]::OpenRead($File)
    try {
        $bytes = New-Object byte[] 512
        $n = $stream.Read($bytes,0,$bytes.Length)
    } finally { $stream.Dispose() }
    $head = [Text.Encoding]::UTF8.GetString($bytes,0,$n).TrimStart([char]0xFEFF).TrimStart()
    if ($head -match '^(?i:<!doctype\s+html|<html\b)') { throw 'Unexpected HTML response.' }
    switch ($Extension.ToLowerInvariant()) {
        '.json' { if ($head -notmatch '^[\[{]') { throw 'Expected JSON.' } }
        '.l5x'  { if ($head -notmatch '^(<\?xml|<RSLogix5000Content)') { throw 'Expected L5X XML.' } }
        '.pdf'  { if ($head -notmatch '^%PDF-') { throw 'Expected PDF.' } }
        '.zip'  { if ($n -lt 4 -or $bytes[0] -ne 80 -or $bytes[1] -ne 75) { throw 'Expected ZIP.' } }
    }
}

function Get-Sample {
    param([string]$Url, [string]$RelativePath)
    $p = Join-Path $Destination $RelativePath
    New-Item -ItemType Directory -Path (Split-Path -Parent $p) -Force | Out-Null
    $ext = [IO.Path]::GetExtension($p)
    if ((Test-Path -LiteralPath $p -PathType Leaf) -and -not $Overwrite) {
        try {
            Test-SampleFormat $p $ext
            Add-Result $Url $RelativePath 'Existing' 'Existing bytes hashed; source not independently verified.'
            Write-Host "[EXISTS] $RelativePath"
        } catch {
            Add-Result $Url $RelativePath 'Failed' "Existing file invalid: $($_.Exception.Message). Rerun with -Overwrite."
            Write-Warning "Existing file invalid: $RelativePath. Use -Overwrite to replace it."
        }
        return
    }
    $tmp = "$p.$([Guid]::NewGuid().ToString('N')).part"
    $lastError = ''
    for ($attempt = 1; $attempt -le 3; $attempt++) {
        try {
            Write-Host "[DOWNLOAD] $RelativePath (attempt $attempt)"
            Invoke-WebRequest -UseBasicParsing -Uri $Url -OutFile $tmp -UserAgent 'ICS-Sample-Downloader/1.0' -TimeoutSec 600
            Test-SampleFormat $tmp $ext
            Move-Item -LiteralPath $tmp -Destination $p -Force
            Add-Result $Url $RelativePath 'Downloaded' 'Basic format check; SHA-256 records downloaded bytes.'
            Write-Host "[OK] $RelativePath" -ForegroundColor Green
            return
        } catch {
            $lastError = $_.Exception.Message
            if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force }
            if ($attempt -lt 3) { Start-Sleep -Seconds (2 * $attempt) }
        }
    }
    Write-Warning "Failed: $RelativePath -- $lastError"
    Add-Result $Url $RelativePath 'Failed' $lastError
}

$raw = 'https://raw.githubusercontent.com'
$rockwell = "$raw/RockwellAutomation/ra-logix-cicd/main/1-production-files/L5Xs"
$custom = "$raw/RockwellAutomation/ra-logix-designer-vcs-custom-tools/main/e2e_tests/fixtures"
$batfish = "$raw/batfish/pybatfish/master/docs/networks"
$csaf = "$raw/cisagov/CSAF/develop/csaf_files/OT/white"
$attack = "$raw/mitre-attack/attack-stix-data/master"
# Keep the public demo fixtures compatible with the published v3.1 baseline.
$project = "$raw/pwnren/ics-threat-mapper/ad2f3a5960725e67cc2876ef45f7efe45543e6ca"
$cve = "$raw/CVEProject/cvelistV5/main/cves"
$public = @(
    @{Url="$rockwell/ExampleForCICD_L85E.L5X"; Path='01-Rockwell-L5X\ExampleForCICD_L85E.L5X'},
    @{Url="$rockwell/DelayedSum_AOI.L5X"; Path='01-Rockwell-L5X\DelayedSum_AOI.L5X'},
    @{Url="$rockwell/WetBulbTemperature.L5X"; Path='01-Rockwell-L5X\WetBulbTemperature.L5X'},
    @{Url="$custom/sample_with_dependencies.L5X"; Path='01-Rockwell-L5X\sample_with_dependencies.L5X'},
    @{Url="$batfish/example-filters/current/configs/rtr-with-acl.cfg"; Path='02-Network-Configs\rtr-with-acl.cfg'},
    @{Url="$batfish/aristaevpn/configs/DC1-LEAF1A.cfg"; Path='02-Network-Configs\DC1-LEAF1A.cfg'},
    @{Url="$csaf/2026/icsa-26-244-03.json"; Path='03-CSAF-Advisories\icsa-26-244-03.json'},
    @{Url="$csaf/2026/icsa-26-195-04.json"; Path='03-CSAF-Advisories\icsa-26-195-04.json'},
    @{Url="$csaf/2025/icsa-25-352-07.json"; Path='03-CSAF-Advisories\icsa-25-352-07.json'},
    @{Url="$csaf/2024/icsa-24-107-03.json"; Path='03-CSAF-Advisories\icsa-24-107-03.json'},
    @{Url="$csaf/2024/icsa-24-107-03.json.sha512"; Path='03-CSAF-Advisories\icsa-24-107-03.json.sha512'},
    @{Url="$attack/LICENSE.txt"; Path='04-MITRE-STIX\LICENSE.txt'},
    @{Url="$attack/ics-attack/ics-attack.json"; Path='04-MITRE-STIX\ics-attack.json'},
    @{Url="$attack/enterprise-attack/enterprise-attack.json"; Path='04-MITRE-STIX\enterprise-attack.json'},
    @{Url="$project/LICENSE"; Path='06-Project-Samples\LICENSE'},
    @{Url="$project/LICENSE-MITRE.txt"; Path='06-Project-Samples\LICENSE-MITRE.txt'},
    @{Url="$project/THIRD-PARTY-NOTICES.md"; Path='06-Project-Samples\THIRD-PARTY-NOTICES.md'},
    @{Url="$project/samples/README.md"; Path='06-Project-Samples\README.md'},
    @{Url="$project/samples/demo-projects/steel-mill.json"; Path='06-Project-Samples\demo-projects\steel-mill.json'},
    @{Url="$project/samples/demo-projects/water-treatment.json"; Path='06-Project-Samples\demo-projects\water-treatment.json'},
    @{Url="$project/samples/demo-projects/electric-substation.json"; Path='06-Project-Samples\demo-projects\electric-substation.json'},
    @{Url="$project/samples/assets-example.csv"; Path='06-Project-Samples\assets-example.csv'},
    @{Url="$project/samples/events.csv"; Path='06-Project-Samples\events.csv'},
    @{Url="$project/samples/config-example.txt"; Path='06-Project-Samples\config-example.txt'},
    @{Url="$project/samples/mapping-corpus.json"; Path='06-Project-Samples\mapping-corpus.json'},
    @{Url="$cve/2021/44xxx/CVE-2021-44228.json"; Path='05-CVE-Mirror\records\CVE-2021-44228.json'},
    @{Url="$cve/2023/46xxx/CVE-2023-46141.json"; Path='05-CVE-Mirror\records\CVE-2023-46141.json'},
    @{Url="$raw/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"; Path='09-Reference-Data\known_exploited_vulnerabilities.json'},
    @{Url='https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-82r3.pdf'; Path='09-Reference-Data\NIST.SP.800-82r3.pdf'}
)
Write-Host "Saving resources to $Destination"
foreach ($item in $public) { Get-Sample $item.Url $item.Path }

if ($IncludeCollections) {
    $collections = @(
        @{Repo='RockwellAutomation/ra-logix-cicd'; Branch='main'; Name='ra-logix-cicd'},
        @{Repo='RockwellAutomation/ra-logix-designer-vcs-custom-tools'; Branch='main'; Name='ra-logix-designer-vcs-custom-tools'},
        @{Repo='JeremyMedders/LogixLibraries'; Branch='main'; Name='LogixLibraries'},
        @{Repo='batfish/pybatfish'; Branch='master'; Name='pybatfish'},
        @{Repo='cisagov/CSAF'; Branch='develop'; Name='CISA-CSAF'},
        @{Repo='mitre-attack/attack-stix-data'; Branch='master'; Name='MITRE-ATTACK-STIX'}
    )
    foreach ($item in $collections) {
        Get-Sample "https://codeload.github.com/$($item.Repo)/zip/refs/heads/$($item.Branch)" "07-Repository-Archives\$($item.Name).zip"
    }
}

if ($IncludeCveBaseline) {
    try {
        $releases = @(Invoke-RestMethod -Uri 'https://api.github.com/repos/CVEProject/cvelistV5/releases?per_page=30' -UserAgent 'ICS-Sample-Downloader/1.0' -TimeoutSec 60)
        $assets = @($releases | Where-Object { -not $_.draft } | ForEach-Object { $_.assets } | Where-Object { $_.name -match '^\d{4}-\d{2}-\d{2}_all_CVEs_at_midnight\.zip$' } | Sort-Object created_at -Descending)
        if ($assets.Count -eq 0) { throw 'No full baseline found. See https://github.com/CVEProject/cvelistV5/releases' }
        $asset = $assets[0]
        Get-Sample $asset.browser_download_url (Join-Path '05-CVE-Mirror' $asset.name)
    } catch {
        Write-Warning "CVE baseline lookup failed: $($_.Exception.Message)"
        Add-Result 'https://github.com/CVEProject/cvelistV5/releases' '05-CVE-Mirror' 'Failed' $_.Exception.Message
    }
}

# Optional copying of selected fixtures from an existing local application checkout.
# No private GitHub access, tokens or automatic cloning.
if ($ApplicationPath) {
    $root = Join-Path ([IO.Path]::GetFullPath($ApplicationPath)) 'samples'
    if (Test-Path -LiteralPath $root -PathType Container) {
        $localSamples = @(
            'README.md','demo-projects\steel-mill.json','demo-projects\water-treatment.json','demo-projects\electric-substation.json',
            'vendor\vendor-rulepack-insecure.json','vendor\vendor-rulepack-hardened.json','assets-example.csv','events.csv','config-example.txt',
            'csaf\README.md','csaf\icsa-24-107-03.json','csaf\icsa-24-107-03.json.sha512',
            'cve\README.md','cve\LICENSE-CVE-TOU.txt','cve\records\CVE-2021-44228.json','cve\records\CVE-2023-46141.json',
            'cve\records\CVE-2023-46156.json','cve\records\CVE-2023-46702.json','cve\records\CVE-2024-3493.json',
            'ai\configs\ele-sw.cfg','ai\configs\stl-fw.set','ai\configs\stl-sw.cfg','ai\configs\wtr-sw.eos',
            'ocr\scanned-flate-gray.pdf','ocr\scanned-jpeg.pdf'
        )
        foreach ($file in $localSamples) {
            $src = Join-Path $root $file
            if (-not (Test-Path -LiteralPath $src -PathType Leaf)) { continue }
            $relative = Join-Path '08-Local-Application-Samples' $file
            $dst = Join-Path $Destination $relative
            try {
                New-Item -ItemType Directory -Path (Split-Path -Parent $dst) -Force | Out-Null
                if ((Test-Path -LiteralPath $dst -PathType Leaf) -and -not $Overwrite) {
                    Add-Result "local:$file" $relative 'Existing' 'Existing file not replaced.'
                } else {
                    Copy-Item -LiteralPath $src -Destination $dst -Force
                    Add-Result "local:$file" $relative 'Copied'
                }
            } catch {
                Add-Result "local:$file" $relative 'Failed' $_.Exception.Message
                Write-Warning $_.Exception.Message
            }
        }
    } else {
        Add-Result 'local application' '08-Local-Application-Samples' 'Failed' 'ApplicationPath must contain a samples directory.'
        Write-Warning 'Local samples directory not found.'
    }
}

# Opt-in model provisioning with an already installed local runtime.
if ($Models -ne 'None') {
    $ollama = Get-Command ollama -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    $wanted = @('llama3.1:8b','nomic-embed-text:v1.5')
    if ($Models -eq 'Advanced') { $wanted += 'qwen2.5:14b' }
    if (-not $ollama) {
        Write-Warning 'Install Ollama from https://ollama.com/download and rerun the selected model option.'
        foreach ($model in $wanted) {
            Add-Result 'https://ollama.com/download' "Ollama:$model" 'Failed' 'Ollama CLI not found.'
        }
    } else {
        $oldHost = $env:OLLAMA_HOST
        try {
            $env:OLLAMA_HOST = 'http://127.0.0.1:11434'
            foreach ($model in $wanted) {
                try {
                    Write-Host "[MODEL] $model (stored in the runtime model directory)"
                    & $ollama.Source pull $model
                    if ($LASTEXITCODE -ne 0) { throw "Model pull exited with code $LASTEXITCODE" }
                    Add-Result "https://ollama.com/library/$model" "Ollama:$model" 'ModelPulled' 'Runtime-managed; outside destination folder.'
                } catch {
                    Add-Result "https://ollama.com/library/$model" "Ollama:$model" 'Failed' $_.Exception.Message
                    Write-Warning $_.Exception.Message
                }
            }
        } finally {
            $env:OLLAMA_HOST = $oldHost
        }
    }
}

$script:results | Export-Csv -LiteralPath (Join-Path $Destination 'download-manifest.csv') -NoTypeInformation -Encoding UTF8
$guide = @'
ICS Threat Mapper optional resource guide
========================================
Public v3.1: load demo project JSON, asset CSV, event CSV, supported network
configuration text, matching ICS/Enterprise STIX bundles and KEV feed through
the corresponding application import tools. Check the published README for
supported formats and size limits. A newer bundle may exceed those limits.

Resources for newer versions / future evaluation:
01-Rockwell-L5X: full controller and partial component XML exports. Native L5X
  engineering analysis requires a later version; component exports are not
  complete controller inventories.
02-Network-Configs: choose the correct Cisco/Arista format and sanitize first.
03-CSAF-Advisories: use the installed version's CSAF importer; advanced product
  and firmware matching is version-dependent. Keep checksum sidecars where supplied.
04-MITRE-STIX: select matching importer; retain LICENSE.txt and MITRE notices.
05-CVE-Mirror: individual CVE JSON records or optional baseline ZIP. A dedicated
  offline CVE mirror importer is not included in public v3.1.
06-Project-Samples: public v3.1 fictional projects and samples, pinned to a commit.
07-Repository-Archives: extract manually, inspect contents and licenses, select
  individual supported files; these are not application import packages.
08-Local-Application-Samples: optional local copies of known sample paths.
09-Reference-Data: KEV JSON and NIST SP 800-82r3; document indexing requires a
  later version. Review licensing and avoid duplicate knowledge sources.

Use a trusted internet-connected staging computer. Review files and licenses
before transferring them to an offline workstation. Never execute imported PLC
logic, apply network configurations, run scripts from downloaded archives, or
connect to live OT devices. Public samples may contain credentials or identifying
details; sanitize before assessment. Do not assume findings establish safety,
reachability, exploitability or compliance.

Source branches and release assets may change. The manifest records URLs,
sizes and local SHA-256 hashes, not publisher signatures or proof of authenticity.
Preserve source licenses, attribution and notices; the script does not grant
redistribution rights. See https://www.cve.org/Legal/TermsOfUse and
https://attack.mitre.org/resources/legal-and-branding/terms-of-use/.

Model pulls require a running local Ollama service. They access the internet
during provisioning and are stored in the runtime's model directory. Models
are optional resources for later application versions, not required by public
v3.1. Configure and validate offline runtime operation before using sensitive data.
No automatic installation, archive extraction, import, inference or device interaction.
'@
Set-Content -LiteralPath (Join-Path $Destination 'IMPORT-GUIDE.txt') -Value $guide -Encoding UTF8
Write-Host ''
Write-Host 'Download summary:'
$script:results | Group-Object Status | Select-Object Name,Count | Format-Table -AutoSize
Write-Host "Manifest: $(Join-Path $Destination 'download-manifest.csv')"
Write-Host "Guide: $(Join-Path $Destination 'IMPORT-GUIDE.txt')"
if (@($script:results | Where-Object Status -eq 'Failed').Count -gt 0) {
    Write-Warning 'Some items failed. Review the manifest and rerun; use -Overwrite for invalid existing files.'
    exit 1
}
