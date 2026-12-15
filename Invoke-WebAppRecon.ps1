<#
.SYNOPSIS
    End-to-end web-app recon: probe -> nuclei scan -> local-AI triage -> report.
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

# ---- Step 1: probe ----
Write-Host "[1/4] Probing target with httpx..." -ForegroundColor Green
$probeFile = Join-Path $runDir "probe.txt"
& $httpx -u $Target -silent -status-code -title -tech-detect -web-server 2>$null | Tee-Object $probeFile
if (-not (Get-Content $probeFile -ErrorAction SilentlyContinue)) {
    Write-Host "  Target did not respond. Check the URL and that it is reachable. Aborting." -ForegroundColor Red
    exit 1
}

# ---- Step 2: nuclei scan ----
Write-Host "`n[2/4] Scanning with nuclei (severity: $($Severity -join ','))..." -ForegroundColor Green
$nucleiFile = Join-Path $runDir "nuclei.txt"
& $nuclei -u $Target -severity ($Severity -join ",") -o $nucleiFile -stats -no-color 2>$null
if (-not (Test-Path $nucleiFile)) { "" | Out-File $nucleiFile }
$findingCount = (Get-Content $nucleiFile | Where-Object { $_.Trim() }).Count
Write-Host "  nuclei reported $findingCount finding(s)." -ForegroundColor DarkGray

# ---- Step 3: sqlmap (only against explicitly supplied URLs) ----
$sqlmapSummary = "(sqlmap stage skipped - no -SqlmapUrls supplied)"
if ($SqlmapUrls.Count -gt 0) {
    Write-Host "`n[3/5] SQLi testing with sqlmap (level $SqlmapLevel, risk $SqlmapRisk)..." -ForegroundColor Green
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

# ---- Step 4: AI triage ----
$triageStep = if ($SqlmapUrls.Count -gt 0) { "[4/5]" } else { "[3/4]" }
Write-Host "`n$triageStep Triaging findings with $Model (local)..." -ForegroundColor Green
$triageFile = Join-Path $runDir "ai-triage.md"

$probeTxt   = (Get-Content $probeFile -Raw)
$nucleiTxt  = if ($findingCount -gt 0) { Get-Content $nucleiFile -Raw } else { "(no nuclei findings at the selected severities)" }

$prompt = @"
You are assisting with an AUTHORIZED web application penetration test. Analyze the scan output below.

TARGET PROBE:
$probeTxt

NUCLEI FINDINGS:
$nucleiTxt

SQLMAP RESULTS:
$sqlmapSummary

Produce a concise triage in Markdown:
1. A ranked table of findings: severity, what it is, and whether it is likely a true positive or noise.
2. For the top 3 findings, how to MANUALLY confirm each one on a staging system.
3. Any obvious gaps this automated scan would have missed (e.g. access-control / IDOR, business logic) that a human should check by hand.
Be specific and practical. Do not invent findings that are not in the data.
"@

$env:OLLAMA_CONTEXT_LENGTH = 32768
$header = "# AI Triage - $Target`n`n_Model: $Model  |  Generated: $(Get-Date)_`n`n"
$header | Out-File $triageFile -Encoding utf8
$prompt | & $ollama run $Model --think=false 2>$null | Tee-Object -Append $triageFile

# ---- Step 5: summary report ----
$reportStep = if ($SqlmapUrls.Count -gt 0) { "[5/5]" } else { "[4/4]" }
Write-Host "`n$reportStep Writing summary report..." -ForegroundColor Green
$report = Join-Path $runDir "REPORT.md"
@"
# Web-App Recon Report

- **Target:** $Target
- **Date:** $(Get-Date)
- **Severities scanned:** $($Severity -join ", ")
- **nuclei findings:** $findingCount
- **sqlmap:** $(if ($SqlmapUrls.Count -gt 0) { "$($SqlmapUrls.Count) URL(s) tested (level $SqlmapLevel / risk $SqlmapRisk)" } else { "not run" })

## sqlmap summary
$sqlmapSummary

## Files
- Probe output: ``probe.txt``
- Raw nuclei findings: ``nuclei.txt``
- sqlmap output: ``sqlmap\`` (per-URL files)
- AI triage: ``ai-triage.md``

## Reminder
Automated scans miss access-control / IDOR and business-logic flaws. Use the AI triage's
"gaps" section as a manual checklist. Verify every finding by hand before reporting it.
"@ | Out-File $report -Encoding utf8

Write-Host "`nDone. Open the results:" -ForegroundColor Cyan
Write-Host "  $runDir" -ForegroundColor White
Write-Host "  -> REPORT.md, ai-triage.md, nuclei.txt, probe.txt`n" -ForegroundColor DarkGray
