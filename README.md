# Local AI Web-App Recon

An end-to-end PowerShell workflow for **authorized** web-application security
testing that keeps everything local. It chains a probe, a vulnerability scan, an
optional SQL-injection check, and triage by a locally-run LLM, then writes a
report — no data leaves your machine.

> **Authorized testing only.** Run this against systems you own or have explicit
> written permission to test. The scanners send real attack traffic. Use staging,
> not production.

## Pipeline

```
httpx  ->  ffuf  ->  nuclei  ->  sqlmap (optional)  ->  local LLM triage  ->  report
```

1. **Probe** — `httpx` confirms the target is live and fingerprints it.
2. **Content discovery** — `ffuf` brute-forces a wordlist of common hidden paths
   (`wp-admin`, `.git`, `.env`, admin panels, backups, debug/status endpoints).
3. **Scan** — `nuclei` runs templates at the chosen severities.
4. **SQLi (optional)** — `sqlmap` tests *only* URLs you explicitly pass, at low
   risk by default so it will not modify data.
5. **Triage** — a local model (via [Ollama](https://ollama.com)) ranks findings
   as true-positive vs. noise, flags sensitive exposed paths, and lists
   manual-verification steps plus gaps the automated tools miss (IDOR, logic).
6. **Report** — results are written to a timestamped folder.

## Requirements

- Windows + PowerShell
- [Ollama](https://ollama.com) with a model pulled, e.g.
  `ollama pull qwen3:14b` (reasoning) or a security-tuned model for triage
- [`httpx`](https://github.com/projectdiscovery/httpx) and
  [`nuclei`](https://github.com/projectdiscovery/nuclei) on `PATH`
- Python + [`sqlmap`](https://github.com/sqlmapproject/sqlmap) (only for the SQLi stage)

All tools are resolved from `PATH`. For the SQLi stage, either put a `sqlmap`
launcher on `PATH`, pass `-SqlmapPath <path to sqlmap.py>`, or set the
`SQLMAP_PATH` environment variable.

### Optional: deeper wordlists (SecLists)

Content discovery ships with a 148-path starter list. For real coverage, install
[SecLists](https://github.com/danielmiessler/SecLists) and point the tool at one
of its lists. A sparse checkout avoids the multi-GB full clone:

```bash
git clone --filter=blob:none --sparse --depth 1 \
    https://github.com/danielmiessler/SecLists.git SecLists
cd SecLists && git sparse-checkout set Discovery/Web-Content
```

Then either pass `-Wordlist <path>` per run, or set it as the default:

```powershell
# PowerShell (persist for future shells)
[Environment]::SetEnvironmentVariable("RECON_WORDLIST",
    "C:\path\to\SecLists\Discovery\Web-Content\raft-medium-directories.txt", "User")
```

The wordlist is resolved in this order: `-Wordlist` > `$env:RECON_WORDLIST` >
the bundled `wordlists/common-paths.txt`.

## Usage

```powershell
# Probe + scan + AI triage
.\Invoke-WebAppRecon.ps1 -Target https://staging.yourapp.com

# Add SQLi testing against specific URLs that take a parameter
.\Invoke-WebAppRecon.ps1 -Target https://staging.yourapp.com `
    -SqlmapUrls "https://staging.yourapp.com/item?id=1","https://staging.yourapp.com/user?u=5"

# Narrower scan, security-tuned triage model
.\Invoke-WebAppRecon.ps1 -Target https://staging.yourapp.com `
    -Severity critical,high -Model whiterabbitneo
```

### Parameters

| Parameter | Default | Description |
|---|---|---|
| `-Target` | *(required)* | URL to probe and scan. |
| `-Severity` | `critical,high,medium` | nuclei severities to include. |
| `-Model` | `qwen3:14b` | Ollama model used for triage. |
| `-Wordlist` | bundled `common-paths.txt` | Content-discovery wordlist. Point at a bigger list (e.g. SecLists) for deeper coverage. |
| `-Threads` | `40` | ffuf concurrency. Lower it to be gentler on the target. |
| `-SqlmapUrls` | *(none)* | Explicit URLs to SQLi-test. Empty = stage skipped. |
| `-SqlmapLevel` | `1` | sqlmap depth (1–5). |
| `-SqlmapRisk` | `1` | sqlmap risk (1–3). Risk 1 never runs data-modifying queries. |
| `-SqlmapPath` | `$env:SQLMAP_PATH` | Path to `sqlmap.py` if `sqlmap` isn't on `PATH`. |
| `-IAmAuthorized` | off | Skip the interactive authorization prompt. |

## Safety design

- **Authorization gate** — refuses to scan unless you re-type the hostname
  (or pass `-IAmAuthorized`).
- **Single target** — no mass or list-based scanning.
- **sqlmap is opt-in and scoped** — it only runs against URLs you list, skips any
  URL without a testable parameter, and defaults to non-destructive settings.
- The AI triage explicitly flags what automated scans miss, so output reads as a
  starting point for manual work, not a finished assessment.

## License

Apache License 2.0 — see [LICENSE](LICENSE) and [NOTICE](NOTICE).
