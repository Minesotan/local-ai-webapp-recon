<#
.SYNOPSIS
    End-to-end web-app recon: probe -> content discovery -> nuclei scan ->
    optional SQLi -> local-AI triage -> report.
    For AUTHORIZED testing of systems you own or have written permission to test.

.EXAMPLE
    .\Invoke-WebAppRecon.ps1 -Target https://staging.yourapp.com

.EXAMPLE
    .\Invoke-WebAppRecon.ps1 -Target https://staging.yourapp.com -Severity critical,high -Model whiterabbitneo

.EXAMPLE
    # Add SQLi testing against specific URLs you know take a parameter:
    .\Invoke-WebAppRecon.ps1 -Target https://staging.yourapp.com `
        -SqlmapUrls "https://staging.yourapp.com/item?id=1","https://staging.yourapp.com/user?u=5"
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$Target,

    # nuclei severities to include
    [string[]]$Severity = @("critical","high","medium"),

    # model used for triage (qwen3:14b = better reasoning; whiterabbitneo = security-tuned)
    [string]$Model = "qwen3:14b",

    # wordlist for content discovery (hidden paths like wp-admin, .git, .env).
    # Resolution order: -Wordlist > $env:RECON_WORDLIST > the bundled starter list.
    # Set RECON_WORDLIST to a SecLists file (e.g. raft-medium-directories.txt) for
    # much deeper coverage. See the README for a one-line SecLists install.
    [string]$Wordlist = $(if ($env:RECON_WORDLIST) { $env:RECON_WORDLIST } else { Join-Path $PSScriptRoot "wordlists\common-paths.txt" }),

    # ffuf concurrency. Lower it to be gentler on the target.
    [int]$Threads = 40,

    # where to write results (defaults to a folder next to this script)
    [string]$OutRoot = (Join-Path $PSScriptRoot "recon-runs"),

    # EXPLICIT list of URLs with a parameter to test for SQLi, e.g.
    #   -SqlmapUrls "https://staging.app/item?id=1","https://staging.app/user?u=5"
    # sqlmap runs ONLY against these. Empty = sqlmap stage is skipped.
    [string[]]$SqlmapUrls = @(),

    # sqlmap depth/aggressiveness. Defaults are low: risk 1 never runs
    # queries that could modify data. Raise only with explicit permission.
    [ValidateRange(1,5)][int]$SqlmapLevel = 1,
    [ValidateRange(1,3)][int]$SqlmapRisk  = 1,

    # Path to sqlmap.py (only needed for the SQLi stage if 'sqlmap' is not on PATH).
    # Falls back to the SQLMAP_PATH environment variable.
    [string]$SqlmapPath = $env:SQLMAP_PATH,

    # skip the authorization prompt (for unattended runs you've already scoped)
    [switch]$IAmAuthorized
)

# Native tools (httpx/nuclei/sqlmap/ollama) write progress and warnings to stderr.
# Under 'Stop', PowerShell 5.1 turns that stderr into a fatal error and aborts.
# Use 'Continue' so those are non-fatal; explicit checks below catch real failures,
# and 'throw'/type-cast errors still terminate the script.
$ErrorActionPreference = "Continue"

function Resolve-Tool($name) {
    $c = Get-Command $name -ErrorAction SilentlyContinue
    if ($c) { return $c.Source }
    throw "$name not found on PATH. Install it or add it to PATH, then open a fresh terminal."
}

# ---- Resolve tools (from PATH only) ----
$httpx  = Resolve-Tool "httpx"
$nuclei = Resolve-Tool "nuclei"
$ollama = Resolve-Tool "ollama"
# ffuf is soft-resolved: if it's missing, the content-discovery stage is skipped
# rather than aborting the whole run.
$ffuf = (Get-Command "ffuf" -ErrorAction SilentlyContinue).Source

# sqlmap is resolved only if the SQLi stage will run.
$sqlmapExe = $null       # executable to invoke
$sqlmapPre = @()         # leading args (e.g. the .py path when run via python)
if ($SqlmapUrls.Count -gt 0) {
    if ($SqlmapPath) {
        if (-not (Test-Path $SqlmapPath)) { throw "sqlmap.py not found at -SqlmapPath '$SqlmapPath'." }
        $sqlmapExe = Resolve-Tool "python"
        $sqlmapPre = @($SqlmapPath)
    } else {
        $sqlmapExe = Resolve-Tool "sqlmap"   # a 'sqlmap' launcher on PATH
    }
}

# ---- Scope / authorization gate ----
Write-Host ""
Write-Host "  TARGET: $Target" -ForegroundColor Cyan
Write-Host "  This will send active scan traffic to the target above." -ForegroundColor Yellow
if (-not $IAmAuthorized) {
    $ans = Read-Host "  Type the target's hostname again to confirm you are authorized to scan it"
    $host2 = ([System.Uri]$Target).Host
    if ($ans.Trim() -ne $host2) {
        Write-Host "  Confirmation did not match ('$host2'). Aborting." -ForegroundColor Red
        exit 1
    }
}

# ---- Output folder ----
$stamp = Get-Date -Format "yyyyMMdd-HHmmss"
$safeHost = ([System.Uri]$Target).Host -replace "[^a-zA-Z0-9.-]","_"
$runDir = Join-Path $OutRoot "$safeHost-$stamp"
New-Item -ItemType Directory -Force $runDir | Out-Null
Write-Host "  Output: $runDir`n" -ForegroundColor DarkGray

# ---- Step counter ----
$totalSteps = 5 + $(if ($SqlmapUrls.Count -gt 0) { 1 } else { 0 })
$script:stepNo = 0
function Step($text) { $script:stepNo++; Write-Host "`n[$script:stepNo/$totalSteps] $text" -ForegroundColor Green }

# ---- Probe ----
Step "Probing target with httpx..."
$probeFile = Join-Path $runDir "probe.txt"
& $httpx -u $Target -silent -status-code -title -tech-detect -web-server 2>$null | Tee-Object $probeFile
if (-not (Get-Content $probeFile -ErrorAction SilentlyContinue)) {
    Write-Host "  Target did not respond. Check the URL and that it is reachable. Aborting." -ForegroundColor Red
    exit 1
}

# ---- Content discovery (ffuf): find hidden paths like wp-admin, .git, .env ----
Step "Discovering hidden paths with ffuf..."
$contentFile = Join-Path $runDir "content-discovery.txt"
$contentSummary = "(content discovery skipped)"
$discovered = @()

# If the configured wordlist is missing, fall back to the bundled starter list
# rather than skipping the whole stage.
$bundledWl = Join-Path $PSScriptRoot "wordlists\common-paths.txt"
if (-not (Test-Path $Wordlist) -and (Test-Path $bundledWl)) {
    Write-Host "  configured wordlist not found ($Wordlist)" -ForegroundColor DarkYellow
    Write-Host "  -> falling back to bundled list: $bundledWl" -ForegroundColor DarkYellow
    $Wordlist = $bundledWl
}

if (-not $ffuf) {
    Write-Host "  ffuf not found on PATH - skipping content discovery." -ForegroundColor DarkYellow
    $contentSummary = "(skipped: ffuf not installed)"
} elseif (-not (Test-Path $Wordlist)) {
    Write-Host "  no usable wordlist found - skipping content discovery." -ForegroundColor DarkYellow
    $contentSummary = "(skipped: no wordlist available)"
} else {
    Write-Host "  wordlist: $Wordlist" -ForegroundColor DarkGray
    $base = $Target.TrimEnd('/')
    $ffufJson = Join-Path $runDir "content-discovery.json"
    # -ac auto-calibrates to filter soft-404s/wildcards; -mc keeps interesting codes
    # (incl. 401/403, which often reveal a protected admin area exists).
    & $ffuf -u "$base/FUZZ" -w $Wordlist -ac -t $Threads `
        -mc 200,204,301,302,307,401,403,405,500 -of json -o $ffufJson -s 2>$null
    if (Test-Path $ffufJson) {
        try {
            $j = Get-Content $ffufJson -Raw | ConvertFrom-Json
            $discovered = @($j.results | Sort-Object status, url | ForEach-Object {
                "{0,-4} {1}" -f $_.status, $_.url
            })
        } catch {}
    }
    if ($discovered.Count -gt 0) {
        $discovered | Out-File $contentFile -Encoding utf8
        $contentSummary = $discovered -join "`n"
        Write-Host "  found $($discovered.Count) path(s). Top hits:" -ForegroundColor DarkGray
        $discovered | Select-Object -First 8 | ForEach-Object { Write-Host "    $_" -ForegroundColor DarkGray }
    } else {
        "(no interesting paths found)" | Out-File $contentFile -Encoding utf8
        $contentSummary = "(none found)"
        Write-Host "  no interesting paths found." -ForegroundColor DarkGray
    }
}

# ---- nuclei scan ----
Step "Scanning with nuclei (severity: $($Severity -join ','))..."
$nucleiFile = Join-Path $runDir "nuclei.txt"
& $nuclei -u $Target -severity ($Severity -join ",") -o $nucleiFile -stats -no-color 2>$null
if (-not (Test-Path $nucleiFile)) { "" | Out-File $nucleiFile }
$findingCount = (Get-Content $nucleiFile | Where-Object { $_.Trim() }).Count
Write-Host "  nuclei reported $findingCount finding(s)." -ForegroundColor DarkGray

# ---- Step 3: sqlmap (only against explicitly supplied URLs) ----
$sqlmapSummary = "(sqlmap stage skipped - no -SqlmapUrls supplied)"
if ($SqlmapUrls.Count -gt 0) {
    Step "SQLi testing with sqlmap (level $SqlmapLevel, risk $SqlmapRisk)..."
    if ($SqlmapRisk -ge 3) {
        Write-Host "  WARNING: risk 3 can run OR-based/time queries that may modify data. Staging only." -ForegroundColor Yellow
    }
    $sqlmapDir = Join-Path $runDir "sqlmap"
    New-Item -ItemType Directory -Force $sqlmapDir | Out-Null
    $sqlmapLines = @()

    foreach ($u in $SqlmapUrls) {
        # Only test URLs the operator explicitly listed, and only ones with a parameter.
        if ($u -notmatch "[?&].+=") {
            Write-Host "  skipping (no testable parameter): $u" -ForegroundColor DarkYellow
            $sqlmapLines += "- SKIPPED (no parameter): $u"
            continue
        }
        Write-Host "  testing: $u" -ForegroundColor DarkGray
        $safe = ($u -replace "[^a-zA-Z0-9]","_")
        if ($safe.Length -gt 60) { $safe = $safe.Substring(0,60) }
        $outFile = Join-Path $sqlmapDir "$safe.txt"
        # --batch = non-interactive; low level/risk by default; no data dumped automatically.
        & $sqlmapExe @sqlmapPre -u $u --batch --level $SqlmapLevel --risk $SqlmapRisk `
            --technique=BEUST --flush-session 2>&1 | Tee-Object $outFile | Out-Null
        $verdict = if (Select-String -Path $outFile -Pattern "is vulnerable|appears to be .+ injectable|parameter .+ is .+ injectable" -Quiet) {
            "INJECTABLE - review $([System.IO.Path]::GetFileName($outFile))"
        } else { "no injection found" }
        Write-Host "    -> $verdict" -ForegroundColor DarkGray
        $sqlmapLines += "- $u -> $verdict"
    }
    $sqlmapSummary = $sqlmapLines -join "`n"
}

# ---- AI triage ----
Step "Triaging findings with $Model (local)..."
$triageFile = Join-Path $runDir "ai-triage.md"

$probeTxt   = (Get-Content $probeFile -Raw)
$nucleiTxt  = if ($findingCount -gt 0) { Get-Content $nucleiFile -Raw } else { "(no nuclei findings at the selected severities)" }

$prompt = @"
You are assisting with an AUTHORIZED web application penetration test. Analyze the scan output below.

TARGET PROBE:
$probeTxt

DISCOVERED PATHS (content discovery):
$contentSummary

NUCLEI FINDINGS:
$nucleiTxt

SQLMAP RESULTS:
$sqlmapSummary

Produce a concise triage in Markdown:
1. A ranked table of findings: severity, what it is, and whether it is likely a true positive or noise.
2. Flag any discovered paths that are sensitive or should not be publicly reachable (admin panels like wp-admin, exposed .git/.env, backups, debug/status endpoints) and how to confirm each.
3. For the top 3 findings, how to MANUALLY confirm each one on a staging system.
4. Any obvious gaps this automated scan would have missed (e.g. access-control / IDOR, business logic) that a human should check by hand.
Be specific and practical. Do not invent findings that are not in the data.
"@

$env:OLLAMA_CONTEXT_LENGTH = 32768
$header = "# AI Triage - $Target`n`n_Model: $Model  |  Generated: $(Get-Date)_`n`n"
$header | Out-File $triageFile -Encoding utf8
$prompt | & $ollama run $Model --think=false 2>$null | Tee-Object -Append $triageFile

# ---- Summary report ----
Step "Writing summary report..."
$report = Join-Path $runDir "REPORT.md"
@"
# Web-App Recon Report

- **Target:** $Target
- **Date:** $(Get-Date)
- **Severities scanned:** $($Severity -join ", ")
- **Hidden paths found:** $($discovered.Count)
- **nuclei findings:** $findingCount
- **sqlmap:** $(if ($SqlmapUrls.Count -gt 0) { "$($SqlmapUrls.Count) URL(s) tested (level $SqlmapLevel / risk $SqlmapRisk)" } else { "not run" })

## Discovered paths
$contentSummary

## sqlmap summary
$sqlmapSummary

## Files
- Probe output: ``probe.txt``
- Content discovery: ``content-discovery.txt`` / ``content-discovery.json``
- Raw nuclei findings: ``nuclei.txt``
- sqlmap output: ``sqlmap\`` (per-URL files)
- AI triage: ``ai-triage.md``

## Reminder
Automated scans miss access-control / IDOR and business-logic flaws. Use the AI triage's
"gaps" section as a manual checklist. Verify every finding by hand before reporting it.
"@ | Out-File $report -Encoding utf8

Write-Host "`nDone. Open the results:" -ForegroundColor Cyan
Write-Host "  $runDir" -ForegroundColor White
Write-Host "  -> REPORT.md, ai-triage.md, content-discovery.txt, nuclei.txt, probe.txt`n" -ForegroundColor DarkGray
