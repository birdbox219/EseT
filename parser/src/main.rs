// Offline database reader. The host supplies a verified private copy and a fresh output folder.
// No database runtime, plugins, network access, repair or schema SQL execution.
#![forbid(unsafe_code)]
use common::time::Ts;
use std::collections::BTreeMap;
use std::env;
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
mod artifacts;
mod profile;
mod tables;
mod windows;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
fn val<T: ToString>(v: &Option<T>) -> String {
    v.as_ref().map(ToString::to_string).unwrap_or_default()
}
fn desc<T: std::fmt::Debug>(v: &Option<T>) -> String {
    v.as_ref().map(|x| format!("{x:?}")).unwrap_or_default()
}
fn when(t: Option<Ts>) -> String {
    t.and_then(|t| t.to_iso8601()).unwrap_or_default()
}
fn hex(b: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::from("0x");
    for x in b {
        write!(s, "{x:02X}").unwrap();
    }
    s
}

struct Csv {
    file: BufWriter<File>,
    count: u64,
}
impl Csv {
    fn new(path: &Path, header: &str) -> Result<Self> {
        let file = File::options().write(true).create_new(true).open(path)?;
        let mut csv = Self {
            file: BufWriter::new(file),
            count: 0,
        };
        csv.file.write_all(b"\xef\xbb\xbf")?;
        csv.write(header.split('|'))?;
        csv.count = 0;
        Ok(csv)
    }
    fn write<S: AsRef<str>>(&mut self, values: impl IntoIterator<Item = S>) -> Result<()> {
        for (n, s) in values.into_iter().enumerate() {
            let s = s.as_ref();
            if n > 0 {
                self.file.write_all(b",")?;
            }
            self.file.write_all(b"\"")?;
            // Quote strings with a potential spreadsheet formula prefix.
            if s.trim_start().starts_with(['=', '+', '@', '-']) {
                self.file.write_all(b"'")?;
            }
            self.file
                .write_all(s.replace('"', "\"\"").replace('\0', "\\0").as_bytes())?;
            self.file.write_all(b"\"")?;
        }
        self.file.write_all(b"\r\n")?;
        self.count += 1;
        Ok(())
    }
}

struct Export {
    dir: PathBuf,
    sheets: BTreeMap<String, Csv>,
    events: Csv,
    summary: BufWriter<File>,
    warnings: usize,
}
impl Export {
    fn new(dir: &Path) -> Result<Self> {
        Ok(Self {
            dir: dir.to_owned(),
            sheets: BTreeMap::new(),
            events: Csv::new(
                &dir.join("Events.csv"),
                "Time|TimeBasis|Event|Dataset|RecordNumber|Precision|Context",
            )?,
            summary: BufWriter::new(File::create_new(dir.join("Summary.txt"))?),
            warnings: 0,
        })
    }
    fn sheet(&mut self, name: &str, cols: &str) -> Result<&mut Csv> {
        if !self.sheets.contains_key(name) {
            self.sheets.insert(
                name.into(),
                Csv::new(&self.dir.join(format!("{name}.csv")), cols)?,
            );
        }
        Ok(self.sheets.get_mut(name).unwrap())
    }
    fn event(&mut self, ts: Option<Ts>, label: &str, dataset: &str, context: &str) -> Result<()> {
        if let Some(t) = ts {
            if let Some(stamp) = t.to_iso8601() {
                let zone = if stamp.ends_with('Z') {
                    "UTC"
                } else {
                    "Local offset unknown"
                };
                let text: String = context.chars().take(512).collect();
                self.events.write([
                    stamp,
                    zone.into(),
                    label.into(),
                    dataset.into(),
                    self.sheets[dataset].count.to_string(),
                    format!("{:?}", t.precision()),
                    text.replace(['\r', '\n'], " "),
                ])?;
            }
        }
        Ok(())
    }
    fn warn(&mut self, msg: &str) -> Result<()> {
        self.warnings += 1;
        if self.warnings <= 100 {
            writeln!(self.summary, "Review: {}", msg.replace(['\r', '\n'], " "))?;
        }
        Ok(())
    }
    fn problems(&mut self, problems: &[String]) -> Result<()> {
        for msg in problems {
            self.warn(msg)?;
        }
        Ok(())
    }
    fn finish(mut self) -> Result<()> {
        self.events.file.flush()?;
        let mut count = 0;
        if !self.sheets.iter().any(|(name, csv)| {
            !matches!(name.as_str(), "Schema" | "Tables" | "ColumnStats") && csv.count > 0
        }) {
            self.warn(
                "No data rows exported. The database may be empty or use an unsupported schema.",
            )?;
        }
        for (name, csv) in &mut self.sheets {
            csv.file.flush()?;
            if !matches!(name.as_str(), "Schema" | "Tables" | "ColumnStats") {
                count += csv.count;
            }
            writeln!(self.summary, "{name}.csv  {} rows", csv.count)?;
        }
        writeln!(
            self.summary,
            "{} events. {} warnings (first 100 listed).",
            self.events.count, self.warnings
        )?;
        writeln!(self.summary,"Event record numbers count data rows from 1, excluding the header. Context is limited to 512 characters. Blank values may be missing or empty. Binary fields use hexadecimal. Formula-like fields have a leading apostrophe.")?;
        self.summary.flush()?;
        println!("{} {} {}", count, self.events.count, self.warnings);
        Ok(())
    }
}

fn run() -> Result<()> {
    let args = env::args_os().collect::<Vec<_>>();
    if args.len() != 5 {
        return Err("Expected database, WAL or dash, output folder and artifact type".into());
    }
    let path = Path::new(&args[1]);
    let data = fs::read(path)?;
    let wal = if args[2] == "-" {
        Vec::new()
    } else {
        fs::read(&args[2])?
    };
    let mut out = Export::new(Path::new(&args[3]))?;
    let kind = args[4].to_string_lossy();
    writeln!(
        out.summary,
        "EseTriage {} | {} | {}",
        env!("CARGO_PKG_VERSION"),
        kind,
        path.file_name().unwrap().to_string_lossy()
    )?;
    let sql = data.starts_with(b"SQLite format 3\0");
    if sql {
        let db = sqlite::Database::open_with_wal(&data, &wal)?;
        if let Some(w) = &db.wal {
            writeln!(
                out.summary,
                "WAL frames: {} total, {} valid, {} committed",
                w.total_frames, w.valid_frames, w.committed_frames
            )?;
            if w.valid_frames < w.total_frames {
                out.warn("WAL has trailing invalid or stale frames. Only validated commits were included.")?;
            }
        } else if !wal.is_empty() {
            return Err("A nonempty WAL could not be validated".into());
        }
    } else {
        ese::Database::open(&data)?;
    }
    let specialized = match kind.as_ref() {
        "Windows Search" => artifacts::search_index(&data, &wal, &mut out),
        "SRUM" => artifacts::srum_records(&data, &mut out),
        "WebCache"
        | "Chrome history"
        | "Edge history"
        | "Browser history candidate"
        | "Firefox Places" => artifacts::history(&data, &wal, &mut out),
        "Windows Timeline" => artifacts::activities(&data, &wal, &mut out),
        "Windows Notifications" => artifacts::notifications(&data, &wal, &mut out),
        "BITS" => artifacts::jobs(&data, &mut out),
        "File History" => artifacts::catalog(&data, &mut out),
        "User Access Logging" => artifacts::ual_records(&data, &mut out),
        _ => return tables::export(&data, &wal, sql, &kind, &mut out).and_then(|_| out.finish()),
    };
    if let Err(e) = specialized {
        if !out.sheets.is_empty() {
            return Err(e);
        }
        out.warn(&format!(
            "Specialized decoder unavailable ({e}). Exported generic tables."
        ))?;
        tables::export(&data, &wal, sql, &kind, &mut out)?;
    }
    out.finish()
}
fn main() {
    if let Err(err) = run() {
        eprintln!("Reader error: {err}");
        std::process::exit(1);
    }
}
