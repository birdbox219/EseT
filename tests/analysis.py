"""Integration checks. Uses only the standard library and generated data."""
import csv
import hashlib
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile

exe = Path("bin/EseTriage.exe").resolve()


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest().upper()


def read(path):
    with path.open(encoding="utf-8-sig", newline="") as handle:
        return list(csv.DictReader(handle))


def execute(source, *options, expected=0):
    output = source.parent / "output"
    before = set(output.glob("ESE-*"))
    hashes = {p: digest(p) for p in source.iterdir()}
    run = subprocess.run([*sys.argv[1:], exe, "analyze", "--source", source, "--out", output,
                          "--case", "=Lab", *options], timeout=90)
    assert run.returncode == expected, run.returncode
    assert hashes == {p: digest(p) for p in source.iterdir()}
    case, = set(output.glob("ESE-*")) - before
    sums = (case / "SHA256SUMS.txt").read_text(encoding="ascii").splitlines()
    for line in sums:
        checksum, filename = line.split("  ", 1)
        assert digest(case / filename) == checksum
    assert any("unified-timeline.csv" in s for s in sums)
    return case


with tempfile.TemporaryDirectory() as temp:
    path = Path(temp)
    src = path / "test input"
    src.mkdir()
    db = sqlite3.connect(path / "source.db")
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("CREATE TABLE sample(id INTEGER PRIMARY KEY, title TEXT, raw BLOB)")
    db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    db.execute("INSERT INTO sample VALUES (1,?,?)", ('=1,"Ω"\n2', b'\x00\xaa'))
    db.commit()
    for ext in ("", "-wal", "-shm"):
        shutil.copyfile(path / ("source.db" + ext), src / ("data.db" + ext))
    db.close()
    db = sqlite3.connect(src / "History")
    db.executescript("""
        CREATE TABLE urls(id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, typed_count INTEGER, hidden INTEGER);
        CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER, from_visit INTEGER, transition INTEGER, visit_duration INTEGER);
        INSERT INTO urls VALUES(1,'https://example.invalid/','test',2,1,0);
        INSERT INTO visits VALUES(1,1,13348540800000000,0,1,9000);
        INSERT INTO visits VALUES(2,1,13348540799000000,1,1,8000);
    """)
    db.close()
    case = execute(src)
    assert len(read(case / "analysis.csv")) == 2
    row, = read(next(case.glob("*/parsed/Table0001.csv")))
    assert row["title"] == "'=1,\"Ω\"\n2" and row["raw"] == "0x00AA", row
    hashes = read(case / "hashes.csv")
    assert len(hashes) == 4
    assert all(r["SourceSHA256"] == r["SourceAfterSHA256"] == r["WorkAfterSHA256"] for r in hashes)
    timeline = read(case / "unified-timeline.csv")
    assert [r["Time"] for r in timeline] == sorted(r["Time"] for r in timeline)
    events = [r for r in timeline if r["Origin"] == "Database record"]
    assert len(events) == 2
    for event in events:
        assert event["Case"] == "'=Lab"
        visit = read(case / event["Item"] / "parsed/Visits.csv")[int(event["RecordNumber"]) - 1]
        assert event["Time"] == visit["Time"] and visit["URL"] == "https://example.invalid/"
    case = execute(src, "--select", "data.db")
    assert len(read(case / "analysis.csv")) == 1 and not list(case.glob("*/work/History"))
    (src / "data.db-journal").write_bytes(b"unsettled")
    case = execute(src, "--select", "data.db", expected=2)
    assert read(case / "analysis.csv")[0]["Status"] == "Blocked"
    assert not list(case.glob("*/parsed"))
    generic = sqlite3.connect(src / "custom.db")
    generic.executescript("""
        CREATE TABLE samples(id INTEGER PRIMARY KEY, when_unix_ms INTEGER, seen TEXT, code INTEGER, raw BLOB, note TEXT);
        INSERT INTO samples VALUES(1,1700000000000,'2024-07-13T16:49:09Z',1700000000,x'0000',NULL);
        INSERT INTO samples VALUES(2,0,'2024-02-30T00:00:00Z',1700000000,NULL,'');
    """)
    generic.close()
    case = execute(src, "--select", "custom.db")
    folder, = case.glob("*/parsed")
    table, = read(folder / "Tables.csv")
    assert table["Rows"] == "2" and table["TimestampCandidates"] == "2"
    stats = {r["Column"]: r for r in read(folder / "ColumnStats.csv")}
    assert stats["raw"]["BinaryValues"] == "1"
    assert stats["note"]["NullOrUnreadable"] == stats["note"]["EmptyText"] == "1"
    events = read(folder / "Events.csv")
    assert [e["Time"] for e in events] == ["2023-11-14T22:13:20.0000000Z","2024-07-13T16:49:09.0000000Z"]
    assert all(e["Dataset"] == table["Dataset"] and e["RecordNumber"] == "1" for e in events)
    empty = sqlite3.connect(src / "empty.db")
    empty.execute("CREATE TABLE sample(id INTEGER PRIMARY KEY)")
    empty.close()
    case = execute(src, "--select", "empty.db", expected=2)
    review, = read(case / "analysis.csv")
    assert review["Status"] == "Review" and review["Rows"] == "0"
    (src / "broken.db").write_bytes(b"SQLite format 3\x00")
    case = execute(src, "--select", "broken.db", expected=2)
    assert read(case / "analysis.csv")[0]["Status"] == "Failed"
    assert not list(case.glob("*/parsed"))
    print("PASS SQLite WAL, history, source integrity, spreadsheet escaping, timeline, selection and failure handling")
