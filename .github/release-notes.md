## EseTriage 1.2.0

Portable forensic record analysis for x64 Windows 10 and 11. Download **EseTriage.exe** or the portable ZIP. No separate parsers, Python or Rust installations are needed on the examination workstation.

1. Check the unsigned executable with `Get-FileHash .\EseTriage.exe -Algorithm SHA256` against **SHA256SUMS.txt**.
2. Mount evidence read-only. Choose the drive and a separate output volume. Leave the log override blank and live VSS off.
3. Choose **Known locations (root)** and **Inventory only**. Click **Scan**, check ready ESE or SQLite items and click **Analyze checked**. For a whole folder, choose **Analyze** and run the operation.
4. Open **analysis.txt** and **unified-timeline.csv**. Each completed item has a **parsed** folder with its own CSV tables, events and text summary.

The reader covers legacy and modern Windows Search, SRUM, WebCache history, BITS, File History, UAL, Chromium and Firefox history, Windows Timeline and notifications. Other ESE and SQLite files use table and schema exports. Windows Update history depends on the available schema.

**Analyze** performs soft recovery on eligible ESE copies before parsing and reads SQLite copies with committed WAL changes. **Parse copies** skips ESE replay for preliminary review, including when a legacy log format is incompatible with the host. Dirty results may omit transactions or include inconsistent records. This mode cannot produce Clean Shutdown. Review all warnings and verify important records independently.

The reader loads one database into memory at a time. Large files can require substantial RAM and disk space. It runs from a temporary directory and may be blocked by application control. The EXE includes Sootmark libraries under the MIT option. Attribution is included in the ZIP, source and each analysis case.

[Examiner guide](https://github.com/birdbox219/EseT/blob/v1.2.0/README.md) · [Windows Server 2022 and 2025 test runs](https://github.com/birdbox219/EseT/actions/workflows/windows.yml) · [Third-party licenses](https://github.com/birdbox219/EseT/blob/v1.2.0/THIRD_PARTY_NOTICES.txt)
