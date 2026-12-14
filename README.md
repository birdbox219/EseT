# EseTriage 1.3

A portable Windows GUI and command-line tool for finding Microsoft Extensible Storage Engine (ESE) databases, matching transaction logs and attempting soft recovery on separate working copies. Recovery uses the Microsoft engine installed on the examiner’s workstation. The bundled offline reader exports forensic records from ESE and SQLite copies to CSV and text.

Record analysis targets x64 Windows 10 and 11 with .NET Framework 4.5 or later. No service, installer, telemetry or internet connection is needed. The EXE is unsigned. Verify the SHA-256 digest from the release before use.

[Download the latest release](https://github.com/birdbox219/EseT/releases/latest) · [Windows verification](https://github.com/birdbox219/EseT/actions/workflows/windows.yml)

## First examination

1. Mount the image read-only in your imaging tool, with a drive letter. Alternatively, use an extracted directory or one database. Keep original names and sidecars together.
2. Start **EseTriage.exe**. Browse to the evidence source or drop a path into the field. Choose a short, trusted, writable output directory on a separate investigator volume. Leave **Log override** blank unless the log folder is known. Enter a case ID if useful.
3. Leave **Operation** on **Inventory only**. Select **Known locations (root)** for a quick pass over a mounted Windows volume. Use **Common file types** for recursive scans of extracted folders or **Every file signature** to include renamed files and unusual extensions. Click **Scan**.
4. Review the **Artifacts** dashboard. Select a row for a description, source path, profile association and parser suggestion. Click **Analyze checked** to parse selected ESE and SQLite artifacts. For recovery alone, select only ESE databases and click **Recover checked**. For ESE, only rows marked **Ready** or **Clean header** are eligible. A clean database is verified and copied without replay.
5. Open **View report**. Each run has a unique case directory. Keep both the initial inventory and the recovery report. Examine working copies in numbered folders and verify important records independently.

To process every ESE file in one pass, select **Soft recovery** before scanning. Changing the source, log override, scope, snapshot setting or operation invalidates the checkbox selection. Checked recovery starts a fresh scan and compares each selected path and database identity. For live VSS this means a second point-in-time snapshot. An unchanged database identity does not guarantee unchanged contents.

For example, a Search database may require generation 14 (0xE). Archived logs ending in B, C and D hold generations 11–13. EseTriage checks the actual header of MSS.log for generation 14, the binary log signature and the database page size. It will not substitute an unrelated edb.log or a reserved .jrs file.

## Offline record analysis

For a mounted Windows volume use **Inventory only**, **Known locations (root)**, then **Scan**. Check the relevant ready ESE and SQLite rows and choose **Analyze checked**. For a single file or a whole folder, choose an operation and click **Run operation**.

| Operation | Behavior |
| --- | --- |
| Analyze / soft recovery + parse | Hash and copy, use standard soft recovery on eligible dirty ESE copies, then parse verified clean copies. Block on missing logs or failed verification. Read SQLite copies with committed WAL changes. |
| Parse copies / no ESE replay | Hash and copy, read a valid ESE copy as found, including a dirty copy with missing logs. Read SQLite with its WAL. No esentutl calls. |
| Inventory only / Soft recovery | Preserve the original inventory and ESE recovery workflows without exporting database records. |

**If Windows 11 cannot replay an older Windows.edb**, use **Parse copies** on the original acquisition for preliminary leads. Dirty ESE exports receive **Review** and exit code 2. They can omit committed transactions, include inconsistent data or fail entirely. To obtain Clean Shutdown, repeat soft recovery with matching logs on a compatible Windows system. Keep both results.

### What gets exported

| Artifact | Record CSVs and coverage |
| --- | --- |
| Windows Search | IndexedItems, Properties, Gathered when present. Legacy SystemIndex_0A, later ESE property stores and SQLite Windows.db. Index references can survive file deletion. |
| SRUM | Provider-specific tables for application, network, energy and other counters with available application and user mappings. |
| WebCache, Chromium History, Firefox Places | Visits and available downloads. WebCache coverage focuses on history. No complete cache, bookmark or deleted-record reconstruction. |
| BITS qmgr.db | Transfers and TransferFiles. Transfer details alone cannot establish execution. |
| File History | FileVersions, BackupSets, LibraryFolders. |
| User Access Logging | System identity, roles, clients, daily counts, DNS and virtual machines where present. |
| Windows Timeline and notifications | Activity and operation rows, notification content and registered handlers. |
| Windows Update | UpdateEvents, UpdateCatalog and UpdateTitles alongside raw tables. |
| Security configuration | Stored settings, policy sections, Group Policy references and available policy timestamps. |
| Other ESE and SQLite files | Raw tables, schema, table inventory, column statistics and timestamp candidates. |

The readers export available live records and a selection of timestamped events. Filename and path choose a decoder. Unsupported schemas may fall back to generic tables with a warning. Review **Summary.txt** for skipped data and decoding problems. A successful parse does not certify coverage. Row totals exclude schema and event rows. Zero data rows trigger review.

- Start at **analysis.txt** and **analysis.csv** in the case directory. Each item links to a folder such as **0001/parsed/** (ESE) or **S0001/parsed/** (SQLite). Each contains **Summary.txt**, **Events.csv** and the datasets recovered for that item. Folders named **partial** contain unfinished work and are excluded from the timeline.
- **unified-timeline.csv** combines inventory metadata for the scanned scope with successfully exported record events for the selected items. Review the status column to spot warnings. Follow **Item**, **Dataset** and **RecordNumber** to the corresponding CSV in the item's parsed folder. Count data rows from 1, excluding the header. Use a CSV reader because a quoted field can span lines. Event context is limited to 512 characters. Times with unknown local offsets follow UTC entries and must be interpreted separately.
- Import UTF-8 CSV columns as text to preserve long identifiers and times. Formula-like fields receive a leading apostrophe. Empty values can include nulls. Binary fields in table exports use hex, embedded NUL characters become a literal \0 and multivalued ESE fields use a pipe separator. Retain original files for verification.
- The reader is compiled into the EXE. EseTriage extracts it to a unique temporary directory, verifies it against the embedded bytes, runs it on copies and attempts cleanup at the end. Application control policies may block it. Use a trusted, isolated workstation with enough memory for the database, WAL and decoded records, plus disk space for working files, CSVs and temporary timeline sorting. Large databases can exhaust memory. Limit scope with checked items or --select.
- The reader uses [Sootmark](https://github.com/Sootmark) libraries under the MIT option. See [THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt) for attribution, also embedded in the executable and written to each analysis case. See [Cargo.lock](parser/Cargo.lock) and the [local ESE changes](parser/vendor/sootmark-ese/README.md) for dependency details.

### Windows Update, security policy and unknown schemas

Read **UpdateEvents.csv** for recorded Windows Update history. It includes the event ID, OLE date interpreted as UTC, title, KB references found in the title, outcome, original status, mapped and unmapped HRESULTs, update GUID, optional revision, client and service. Status 1 and 2 map to success and failure. Other codes remain unknown. **UpdateCatalog.csv** and **UpdateTitles.csv** share a local ID and describe available update metadata. A catalog row alone cannot establish installation. Check **UpdateHistory.csv** for the original history fields.

**PolicySettings.csv** joins stored values to **PolicySections.csv** and, when available, **GroupPolicies.csv**. It covers SmTblSmp, SmTblScp, SmTblScp2 and SmTblTattoo. The reader interprets selected system access settings, event audit flags and privilege assignments. **PolicyMetadata.csv** includes analysis and configuration times when available. Stored templates and prior policy records may differ from the active policy. Verify binary fields in the raw tables. **RawDataset**, **RawRow** and **Page** connect these Windows exports to source records. A database renamed after acquisition can still be recognized by matching table names.

For other ESE and SQLite databases, start at **Tables.csv**. It gives the table name, root page, dataset, record count and warning count. **ColumnStats.csv** distinguishes empty text, unavailable or null cells and binary values. It lists the number and range of recognized timestamps. **Schema.csv** maps column names and types to the raw CSVs. Unsupported virtual tables and unreadable rows can leave gaps.

Generic events are timestamp candidates. The reader recognizes UTC ISO 8601 strings ending in Z, ESE DateTime with unknown offset and integer fields named with explicit FILETIME, Unix seconds, milliseconds or microseconds suffixes. For instance, created_unix_ms identifies a millisecond field. It skips ambiguous numeric IDs. Verify units, meaning and time zone independently. Raw and derived CSVs can contain different views of the same record. Row totals count exported data rows, excluding schema, statistics and event lists.

## Command line

Use PowerShell or Command Prompt. These examples assume an evidence volume mounted as E: and a separate output volume D:.

```powershell
.\EseTriage.exe scan --source E:\ --out D:\Cases --known
.\EseTriage.exe recover --source E:\ --out D:\Cases --known --select Windows\System32\sru\SRUDB.dat --select Windows\SoftwareDistribution\DataStore\DataStore.edb
.\EseTriage.exe scan --source E:\ --out D:\Cases --case INV-001 --deep
.\EseTriage.exe recover --source "E:\ProgramData\Microsoft\Search\Data\Applications\Windows" --out D:\Cases --case INV-001
.\EseTriage.exe recover --source E:\Extract\Windows.edb --logs E:\Extract\Logs --out D:\Cases
.\EseTriage.exe analyze --source E:\ --known --out D:\Cases --case INV-003
.\EseTriage.exe parse --source E:\Extract\Windows.edb --out D:\Cases --case INV-004
.\EseTriage.exe --help
```

Repeat `--select` to restrict recover, analyze or parse to exact paths. Paths can be absolute or relative to the source. Missing selections are reported. Unselected files receive no engine operations or working copies. The CLI uses the paths supplied at invocation. GUI selections additionally check ESE database identity and the SQLite signature against the preceding inventory.

The source accepts a file, directory or drive root. A single file searches its sibling logs. A directory searches recursively. An explicit log override restricts the search to the immediate files in that folder. Do not include a trailing backslash **inside a quoted path** in Windows command lines. Use E:\ unquoted or "E:\.".

| Exit | Meaning |
| --- | --- |
| 0 | All recognized items passed the chosen operation, no recorded scan errors |
| 1 | Invalid arguments or fatal error |
| 2 | Review required, including missing logs, failed verification, access problems or no recognized database |
| 3 | Cancelled, partial results may exist |

Stop or Ctrl+C requests a stop between operations. Let an engine operation finish. Do not forcibly terminate the program during live acquisition.

## What the inventory covers

| Candidate | Known location below the source root | Suggested review |
| --- | --- | --- |
| Windows Search | ProgramData/Microsoft/Search/Data/Applications/Windows | ESE or SQLite index properties and paths |
| SRUM | Windows/System32/sru | Application resource and network counters |
| BITS | ProgramData/Microsoft/Network/Downloader | Transfers and endpoint references |
| Windows Update | Windows/SoftwareDistribution/DataStore and Logs | Update history and status |
| User Access Logging | Windows/System32/LogFiles/Sum | Server usage and client references |
| Security configuration | Windows/security/Database | Policy metadata |
| WebCache, File History, notifications | Users/*/AppData/Local/Microsoft/Windows under their standard folders | Legacy history, backup catalogs, notifications |
| Windows Timeline | Users/*/AppData/Local/ConnectedDevicesPlatform/* | Activity database |
| Chrome, Edge and Firefox | Standard user profile directories | History and places databases |
| File History on a backup volume | FileHistory/*/*/Configuration | Historical backup paths |

Known-location mode checks standard directory patterns without crawling the rest of the volume. Redirected profiles, nonstandard layouts, older applications and inaccessible directories can be missed. Run a broader scan when completeness matters. The other two scopes recurse and recognize additional ESE and SQLite files outside the table. The program identifies database families by signatures and suggests artifact types by filename and path. Verify the schema. Parser recommendations are guidance only. The bundled reader runs only in analysis modes.

### Image version and profile context

Select the drive root or an extracted Windows tree containing **Windows/System32/config/SOFTWARE**. EseTriage reads CurrentVersion and ProfileList from the offline hive without registering it, replaying hive logs or consulting the examiner's registry. The display uses ProductName and build metadata, correcting a Windows 10 product label for client builds 22000 and above. The original product string is retained in the manifest. Hive sequence mismatches are reported. A missing, unreadable or incomplete hive may leave the version unknown. The ESE header's recorded OS is separate from the detected image version.

SID associations match the database's volume-relative profile path to one ProfileList entry. This is a path correlation. It cannot establish who performed an action, especially with relocated profiles or multiple volumes. Ambiguities leave the SID blank. Folder-only attribution is labeled separately and uses only paths below the chosen root. Select the volume root for full context. Direct file selection intentionally leaves profile details blank.

### SQLite and timeline scope

SQLite detection uses the 16-byte file signature. WAL, SHM and rollback-journal sidecars are listed when present. Analysis acquires and hashes the main database and its available sidecars. The reader applies validated committed WAL frames in memory. SHM is retained. A possible active rollback journal blocks parsing. SQLite never goes to esentutl. Use a consistent snapshot because hashes cannot establish that files from different acquisitions belong together. A SQLite-only inventory can succeed. A recovery with no ESE results returns 2.

**timeline.csv** combines source file creation and modification times, SQLite sidecar metadata and ESE header events such as attach, detach, last consistency, repair and matching log generation creation. It records provenance, file path, byte offset where applicable, profile, SID and case. UTC rows are chronological. ESE local times with unknown offsets form a separate ordered group with no assumed time zone. Source filesystem metadata can reflect copying or mounting. These are database and file events only. Use unified-timeline.csv for record events in analysis modes.

## Live Windows

### Finding SRUM on a live PC

The usual path is **C:\Windows\System32\sru\SRUDB.dat**. For a focused acquisition on an authorized live computer, open an elevated PowerShell window in the executable folder. Choose a separate output location accessible to the elevated process.

~~~powershell
.\EseTriage.exe analyze --source "$env:windir\System32\sru" --out D:\Cases --vss
~~~

In the existing window, the equivalent choices are the **sru** folder, **Common file types**, **Analyze**, and **Create live snapshot**. The **Known locations (root)** scope expects a volume root, not the sru folder. A snapshot can resolve file locks. It changes the live machine, requires elevation and does not override access controls. Keep VSS off for mounted evidence. Use a readable, read-only acquisition if access is still denied.

Check **coverage.csv** and **issues.txt**. At a Windows volume root the report shows expected locations for SRUM, Windows Update, security configuration and BITS. A missing observation, a denied read and a discovered database have separate statuses. Cancelled scans preserve the signatures already seen and label incomplete findings. **Inventory only** does not parse any records. After analysis, look up the SRUM item in **analysis.csv**, then open its parsed folder. The available providers vary by Windows build and activity. A failed ESE replay may require matching logs or separate **Parse copies** triage.

VSS changes the live host. It creates a client-accessible shadow copy, temporarily assigns an unused drive letter and removes the mapping and snapshot at the end. Only use it with authorization on a supported live local volume. VSS requires free space and provider support. The source and logs must be in the same scanned tree for this mode. After an interruption check the printed shadow ID and temporary drive mapping. Never enable VSS on a mounted evidence image. Use a write blocker or read-only mount to control filesystem metadata changes.

## How to read the results

| Status | Interpretation |
| --- | --- |
| Parsed | Completed record export. Check the CSV and summary. |
| Read-only copy | ESE copied without replay. Check the separate analysis status. |
| Detection only | SQLite signature. Review sidecars and use a compatible SQLite reader. |
| Not selected / Changed | Outside the checked set or the ESE identity changed. No recovery performed. |
| Ready / Clean header | Header inventory only. No engine validation, full-file hashing or copying. |
| Already clean | Verified clean copy. No replay. |
| Recovered | Soft recovery returned success. A fresh header check found Clean Shutdown, matching database identity and zero required generations. |
| Blocked / Review | Check for parser warnings, dirty input, missing or ambiguous logs, invalid headers or unsupported state. Reacquire from the same snapshot. |
| Failed / Unverified | Consult the report and engine transcript. Treat working files as incomplete. |
| Lossy recovery / Hard repaired | Separate derivatives with potential data loss. Retain the primary acquisition and failed soft-recovery attempts. |

Every run creates a unique ESE-* directory. Files may contain sensitive names, paths, host details and evidence. Restrict access. Nothing is uploaded by the tool.

- **artifacts.csv** includes classification, parser suggestions, profile context, status and sidecars across both families. **timeline.csv** contains ordered source metadata events. See the scope above.
- **report.html** is an offline examination summary. **databases.csv** lists individual outcomes. **hashes.csv** records SHA-256, size and timestamps of acquired inputs and final working hashes. A missing working log after replay is recorded separately.
- **manifest.json** preserves header values, selected stream and file metadata. **activity.txt** summarizes processed items. **SHA256SUMS.txt** covers completed analysis exports, reports and engine transcripts that exist at completion. These checksums are not digital signatures.
- **0001/work/** contains the first working copy. **0001/engine.txt** records native commands, exit codes and output. Keep the whole case folder. Do not use it as the input for another attempt.

## Method and limits

- The fast scan checks common extensions including .edb, .db, .dat, .mdb, .wdb, .dit and extensionless files. Deep mode probes all regular files. Identification uses the ESE primary header, page size, magic, file type and XOR checksum. This covers common Windows Search, WebCache, SRUM and other ESE files, without relying on a specific application schema. A SQLite Windows.db uses the bundled SQLite reader in analysis modes.
- Recovery accepts standard three-character alphanumeric/underscore log bases and five- or eight-digit hexadecimal archives (.log or .jtx). Matching uses the 28-byte stream signature, generation sequence and page size. A matching local stream takes priority. The program refuses ambiguous streams. It includes a matching local .chk or .jcp when available. Reserved logs are excluded.
- For recovery the tool SHA-256 hashes and copies the source database, verifies the copy and acquires the selected sidecars before replay. It verifies the original inputs again after processing. All engine calls use Windows System32 esentutl.exe with a working-copy directory. Normal replay uses /mh, /ml, /r BASE /d and a new /mh check. It does not edit header flags manually. An invalid primary header, unsupported layout or inaccessible file may prevent acquisition.
- Use a trusted output location with enough room for full copies and engine temporary files. Reparse points are skipped. Raw E01, VHD and disk images must first be mounted. UNC and device paths are unsupported. A deep scan can be slow. Access restrictions, path lengths, locked files and skipped links limit completeness.
- Windows versions differ in the log formats they can replay. The source OS recorded in an ESE header is a clue, not proof of provenance. Compatibility with every Windows build is not guaranteed. For an incompatible engine, try fresh copies on an isolated compatible Windows system using its own ESE tools. Do not replace Windows system DLLs. Renamed databases, applications sharing a log stream across multiple databases and server-specific recovery may require application-aware tools.
- Clean Shutdown is a database state. It does not prove that all historical records survived or that every page is healthy. Validate independently before relying on results. Handle untrusted images in an isolated, patched examination environment.

## Exceptional operations

Use the GUI or specify a **single file** and the explicit CLI flag `--confirm ACCEPT-DATA-LOSS`. Neither operation is an automatic fallback.

- `lossy` requests /r BASE /d /a. Required generations must still be available. A missing current log may be tolerated only when the matching archives cover the required range.
- `repair` requests /p on a separate copy of a recognizable database with a valid header. Windows may display an additional confirmation. This may discard records and rebuild structures. It cannot recover missing transactions. Do not automate unattended hard repair.

## Build and verification

From Windows PowerShell in a trusted checkout, run `.\build.ps1` to build **bin/EseTriage.exe** and the checksum. Building requires stable Rust for x86_64-pc-windows-msvc, Visual Studio C++ Build Tools and the Windows SDK. Cargo downloads the locked dependencies on the first build. Testing also requires Python 3.10+ on PATH. The portable application needs none of these build tools. Use `.\build.ps1 -Test` for the synthetic tests. On a disposable elevated Windows test machine, add `-TestVss` to exercise snapshot creation and cleanup and test the offline hive reader. This test creates a disposable synthetic HKCU branch, exports it with reg.exe and removes that branch. Test fixtures are generated under the system temporary directory.

The security test imports a disposable template into a new database using secedit /import and checks decoded values and raw links. It never applies settings to the host. The Windows CI workflow compiles the source with the .NET Framework compiler, exercises the GUI, creates a synthetic 32 KiB-page ESE database with committed rows and multiple logs, exits without closing it normally, and checks native recovery, original digests, 1,400 parsed rows and reopening a recovered record. SQLite tests cover WAL, selection, timeline references, spreadsheet escaping, integrity and malformed input. It tests Windows Server runner builds. Validate against representative case data and the intended workstation before deployment.

Reference layouts are available in Microsoft's [DBFILEHDR](https://github.com/microsoft/Extensible-Storage-Engine/blob/main/dev/ese/src/inc/daedef.hxx), [LGFILEHDR and CHECKPOINT](https://github.com/microsoft/Extensible-Storage-Engine/blob/main/dev/ese/src/inc/log.hxx) and [utility source](https://github.com/microsoft/Extensible-Storage-Engine/blob/main/dev/ese/src/eseutil/eseutil.cxx).

The Windows field mappings were checked against the [Windows Update](https://github.com/libyal/esedb-kb/blob/main/documentation/Windows%20Update.asciidoc) and [Windows Security](https://github.com/libyal/esedb-kb/blob/main/documentation/Windows%20Security.asciidoc) format notes by Joachim Metz, a locally generated security template and the public [Dissect Windows Update fixture and expected results](https://github.com/fox-it/dissect.target/blob/main/tests/plugins/os/windows/test_wua_history.py). These reference datasets are not distributed in the executable.
