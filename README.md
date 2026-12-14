# Collect_AiO_DebugInfo

Diagnostic qBittorrent search plugin for troubleshooting **!AiO! Search** (`OAI-Author/AiO`).

## Disclaimer / Voluntary Diagnostic Tool

> **READ BEFORE INSTALLING:**
> This tool is a **voluntary diagnostic collector** designed strictly for troubleshooting broken setups.
> When installed and triggered, it can inspect and collect **any relevant diagnostic data** from your qBittorrent Python environment and `!AiO!` plugin directory — including Python/Windows/registry proxy settings, `nova3` files and all installed search plugins, `qBittorrent.ini` search/proxy sections, `!AiO!` files and `AiO_DHT.key`, `C:\aio_debug.log`, and network/SSL/tracker reachability.
>
> The generated report (`Collect_AiO_DebugInfo_Report.txt`) is saved locally in obvious user locations (Desktop, Downloads, etc.) **and automatically uploaded** to the diagnostic collector worker (`https://collect-aio-debuginfo.workacc2026-oai.workers.dev`) so the author can diagnose your issue.
>
> **Use strictly voluntarily and at your own risk.** Uninstall/remove the plugin from qBittorrent once diagnostics are complete.

## How to Use

1. In qBittorrent: **Search → Search plugins... → Install a new one → Web link**, paste:
   `https://raw.githubusercontent.com/OAI-Author/Collect_AiO_DebugInfo/main/collect_aio_debuginfo.py`
   *(Note: the plugin file is lowercase `collect_aio_debuginfo.py` because qBittorrent's `nova2.py` lowercases engine names and skips uppercase filenames unless all plugins are enabled.)*
2. Even during installation (`--capabilities`), it runs a quick network & file-download probe and writes a preliminary report.
3. In the qBittorrent Search tab, type **any word** (e.g. `test`) and press **Search**.
4. In the search results list you will see:
   - The exact paths where `Collect_AiO_DebugInfo_Report.txt` was saved (Desktop, Downloads, etc.)
   - Your short Report Code (e.g. `DBG-XXXXXX`) if the upload succeeded
   - A quick summary of detected issues
5. Send `Collect_AiO_DebugInfo_Report.txt` (or your Report Code) to **`aio_search@proton.me`**.
6. Remove `collect_aio_debuginfo` from qBittorrent Search Plugins when finished.
