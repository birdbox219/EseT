## EseTriage 1.1.0

Portable GUI and CLI for forensic ESE discovery and recovery on Windows 10/11. Download **EseTriage.exe** or the portable ZIP. Source, tests and build instructions are included in the source archive.

This release adds an artifact dashboard with checkbox recovery, known-location scans, offline Windows version and profile SID lookup, SQLite detection, parser suggestions and a combined metadata timeline. The timeline covers filesystem and ESE header events. SQLite databases and their sidecars are inventoried only.

1. Verify the unsigned executable with `Get-FileHash .\EseTriage.exe -Algorithm SHA256` and compare against **SHA256SUMS.txt**.
2. Select a read-only mounted drive, extracted folder or individual database. Use a separate output volume.
3. Leave the log override blank. Choose **Known locations (root)** for a mounted volume or **Common file types** for extracted folders. Start **Inventory only**, check eligible rows and select **Recover checked**.
4. Review the HTML report, CSV tables, JSON manifest and native command transcripts. Preserve the case directory.

Live VSS is an explicit elevated option. Lossy recovery and hard repair require single-file confirmation. ESE format support depends on the installed Windows engine. Clean Shutdown alone does not establish record completeness.

[Windows verification runs](https://github.com/birdbox219/EseT/actions/workflows/windows.yml) · [Examiner guide](https://github.com/birdbox219/EseT/blob/v1.1.0/README.md)

Built with the Windows .NET Framework compiler on the Windows Server 2025 runner. The Windows Server 2022 and 2025 tests use synthetic ESE data. Test on representative lab data before casework.
