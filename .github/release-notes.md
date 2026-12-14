## EseTriage 1.3.0

Download **EseTriage.exe** for x64 Windows 10 and 11. Verify the unsigned executable against **SHA256SUMS.txt** with `Get-FileHash .\EseTriage.exe -Algorithm SHA256`. The portable ZIP includes instructions and third-party notices.

- **Windows Update** exports dated history, KB references, update IDs, results, catalog entries and localized titles.
- **Security configuration** decodes stored policy settings, section names, selected audit flags and privilege assignments, Group Policy references and available timestamps. Check effective policy separately.
- **Other ESE and SQLite databases** include a table inventory, column statistics and conservative timestamp candidates. Verify application-specific semantics using the raw data.
- **SRUM diagnostics** show expected paths and failures in coverage.csv and the report. All scan problems are listed in issues.txt. Stopped scans retain partial inventory.
- The ESE reader handles mixed compressed and plain long-value segments with length checks. Raw tables remain available alongside the new Windows exports.

Select **Analyze** for soft recovery and record exports. **Parse copies** skips ESE replay and flags dirty results for review. **Inventory only** leaves the source unparsed. Check analysis.csv and the parsed folders. Use a separate output directory. For a mounted image, mount read-only and leave VSS off. On an authorized live PC, use elevation and optional VSS for locked files. VSS changes the live system and cannot override permissions.

[Examiner guide](https://github.com/birdbox219/EseT/blob/v1.3.0/README.md) · [Windows verification](https://github.com/birdbox219/EseT/actions/workflows/windows.yml) · [Third-party notices](https://github.com/birdbox219/EseT/blob/v1.3.0/THIRD_PARTY_NOTICES.txt)
