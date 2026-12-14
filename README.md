# EseTriage 1.1

A portable Windows GUI and command-line tool for finding Microsoft Extensible Storage Engine (ESE) databases, matching transaction logs and attempting soft recovery on separate working copies. It uses the Microsoft engine installed on the examiner’s workstation.

Designed for Windows 10 and 11 with .NET Framework 4.5 or later. No service, installer, telemetry or internet connection is needed. The EXE is unsigned. Verify the SHA-256 digest from the release before use.

[Download the latest release](https://github.com/birdbox219/EseT/releases/latest) · [Windows verification](https://github.com/birdbox219/EseT/actions/workflows/windows.yml)

## First examination

1. Mount the image read-only in your imaging tool, with a drive letter. Alternatively, use an extracted directory or one database. Keep original names and sidecars together.
2. Start **EseTriage.exe**. Browse to the evidence source or drop a path into the field. Choose a short, trusted, writable output directory on a separate investigator volume. Leave **Log override** blank unless the log folder is known. Enter a case ID if useful.
3. Leave **Operation** on **Inventory only**. Select **Known locations (root)** for a quick pass over a mounted Windows volume. Use **Common file types** for recursive scans of extracted folders or **Every file signature** to include renamed files and unusual extensions. Click **Scan**.
4. Review the **Artifacts** dashboard. Select a row for a description, source path, profile association and parser suggestion. Check the ESE databases you want, then click **Recover checked**. Only rows marked **Ready** or **Clean header** are eligible. A clean database is verified and copied without replay.
5. Open **View report**. Each run has a unique case directory. Keep both the initial inventory and the recovery report. Examine working copies in numbered folders and verify important records independently.

To process every ESE file in one pass, select **Soft recovery** before scanning. Changing the source, log override, scope, snapshot setting or operation invalidates the checkbox selection. Checked recovery starts a fresh scan and compares each selected path and database identity. For live VSS this means a second point-in-time snapshot. An unchanged database identity does not guarantee unchanged contents.

For example, a Search database may require generation 14 (0xE). Archived logs ending in B, C and D hold generations 11–13. EseTriage checks the actual header of MSS.log for generation 14, the binary log signature and the database page size. It will not substitute an unrelated edb.log or a reserved .jrs file.

## Command line

Use PowerShell or Command Prompt. These examples assume an evidence volume mounted as E: and a separate output volume D:.

```powershell
.\EseTriage.exe scan --source E:\ --out D:\Cases --known
.\EseTriage.exe recover --source E:\ --out D:\Cases --known --select Windows\System32\sru\SRUDB.dat --select Windows\SoftwareDistribution\DataStore\DataStore.edb
.\EseTriage.exe scan --source E:\ --out D:\Cases --case INV-001 --deep
.\EseTriage.exe recover --source "E:\ProgramData\Microsoft\Search\Data\Applications\Windows" --out D:\Cases --case INV-001
.\EseTriage.exe recover --source E:\Extract\Windows.edb --logs E:\Extract\Logs --out D:\Cases
.\EseTriage.exe --help
```

Repeat `--select` to restrict soft recovery to exact ESE paths. Paths can be absolute or relative to the source. Missing selections are reported. Unselected files receive no engine operations or working copies. The CLI uses the paths supplied at invocation. GUI selections additionally check database identity against the preceding inventory.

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

Known-location mode checks standard directory patterns without crawling the rest of the volume. Redirected profiles, nonstandard layouts, older applications and inaccessible directories can be missed. Run a broader scan when completeness matters. The other two scopes recurse and recognize additional ESE and SQLite files outside the table. The program identifies database families by signatures and suggests artifact types by filename and path. Verify the schema. Parser recommendations are guidance only. No third-party parsers are bundled or launched.

### Image version and profile context

Select the drive root or an extracted Windows tree containing **Windows/System32/config/SOFTWARE**. EseTriage reads CurrentVersion and ProfileList from the offline hive without registering it, replaying hive logs or consulting the examiner's registry. The display uses ProductName and build metadata, correcting a Windows 10 product label for client builds 22000 and above. The original product string is retained in the manifest. Hive sequence mismatches are reported. A missing, unreadable or incomplete hive may leave the version unknown. The ESE header's recorded OS is separate from the detected image version.

SID associations match the database's volume-relative profile path to one ProfileList entry. This is a path correlation. It cannot establish who performed an action, especially with relocated profiles or multiple volumes. Ambiguities leave the SID blank. Folder-only attribution is labeled separately and uses only paths below the chosen root. Select the volume root for full context. Direct file selection intentionally leaves profile details blank.

### SQLite and timeline scope

SQLite detection uses the 16-byte file signature. WAL, SHM and rollback-journal sidecars are listed when present. SQLite inputs are never passed to esentutl, copied or repaired. Acquire the whole set independently for record-level analysis. A SQLite-only inventory can succeed. A recovery with no ESE results returns 2.

**timeline.csv** combines source file creation and modification times, SQLite sidecar metadata and ESE header events such as attach, detach, last consistency, repair and matching log generation creation. It records provenance, file path, byte offset where applicable, profile, SID and case. UTC rows are chronological. ESE local times with unknown offsets form a separate ordered group with no assumed time zone. Source filesystem metadata can reflect copying or mounting. These are database and file events only. For browsing, execution, network or other user actions, parse the underlying records separately.

## Live Windows

Direct reads work when files are accessible. For a locked database on a live host, open as administrator and explicitly opt into **Create live snapshot** or use the following example.

```powershell
.\EseTriage.exe recover --source C:\Windows\System32\sru --out D:\Cases --case INV-002 --vss
```

VSS changes the live host. It creates a client-accessible shadow copy, temporarily assigns an unused drive letter and removes the mapping and snapshot at the end. Only use it with authorization on a supported live local volume. VSS requires free space and provider support. The source and logs must be in the same scanned tree for this mode. After an interruption check the printed shadow ID and temporary drive mapping. Never enable VSS on a mounted evidence image. Use a write blocker or read-only mount to control filesystem metadata changes.

## How to read the results

| Status | Interpretation |
| --- | --- |
| Detection only | SQLite signature. Review sidecars and use a compatible SQLite reader. |
| Not selected / Changed | Outside the checked set or the ESE identity changed. No recovery performed. |
| Ready / Clean header | Header inventory only. No engine validation, full-file hashing or copying. |
| Already clean | Verified clean copy. No replay. |
| Recovered | Soft recovery returned success. A fresh header check found Clean Shutdown, matching database identity and zero required generations. |
| Blocked / Review | Missing or ambiguous logs, invalid headers or unsupported state. Reacquire from the same snapshot. |
| Failed / Unverified | Consult the report and engine transcript. Treat working files as incomplete. |
| Lossy recovery / Hard repaired | Separate derivatives with potential data loss. Retain the primary acquisition and failed soft-recovery attempts. |

Every run creates a unique ESE-* directory. Files may contain sensitive names, paths, host details and evidence. Restrict access. Nothing is uploaded by the tool.

- **artifacts.csv** includes classification, parser suggestions, profile context, status and sidecars across both families. **timeline.csv** contains ordered source metadata events. See the scope above.
- **report.html** is an offline examination summary. **databases.csv** lists individual outcomes. **hashes.csv** records SHA-256, size and timestamps of acquired inputs and final working hashes. A missing working log after replay is recorded separately.
- **manifest.json** preserves header values, selected stream and file metadata. **activity.txt** summarizes processed items. **SHA256SUMS.txt** covers the reports and engine transcripts that exist at completion. These checksums are not digital signatures.
- **0001/work/** contains the first working copy. **0001/engine.txt** records native commands, exit codes and output. Keep the whole case folder. Do not use it as the input for another attempt.

## Method and limits

- The fast scan checks common extensions including .edb, .db, .dat, .mdb, .wdb, .dit and extensionless files. Deep mode probes all regular files. Identification uses the ESE primary header, page size, magic, file type and XOR checksum. This covers common Windows Search, WebCache, SRUM and other ESE files, without relying on a specific application schema. A SQLite Windows.db requires SQLite tooling.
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

From Windows PowerShell in a trusted checkout, run `.\build.ps1` to build **bin/EseTriage.exe** and the checksum. No external packages are required. Use `.\build.ps1 -Test` for the synthetic tests. On a disposable elevated Windows test machine, add `-TestVss` to exercise snapshot creation and cleanup and test the offline hive reader. This test creates a disposable synthetic HKCU branch, exports it with reg.exe and removes that branch. Test fixtures are generated under the system temporary directory.

The Windows CI workflow compiles the source with the .NET Framework compiler, exercises the GUI, creates a synthetic 32 KiB-page ESE database with committed rows and multiple logs, exits without closing it normally, and checks native recovery, original digests and reopening a recovered record. It tests Windows Server runner builds. Validate against representative case data and the intended workstation before deployment.

Reference layouts are available in Microsoft's [DBFILEHDR](https://github.com/microsoft/Extensible-Storage-Engine/blob/main/dev/ese/src/inc/daedef.hxx), [LGFILEHDR and CHECKPOINT](https://github.com/microsoft/Extensible-Storage-Engine/blob/main/dev/ese/src/inc/log.hxx) and [utility source](https://github.com/microsoft/Extensible-Storage-Engine/blob/main/dev/ese/src/eseutil/eseutil.cxx).
