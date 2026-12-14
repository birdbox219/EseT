// Generic ESE and SQLite triage. Do not infer timestamp units from magnitude alone.
use super::*;

#[derive(Default, Clone)]
struct Stats {
    missing: u64,
    empty: u64,
    binary: u64,
    times: u64,
    first: Option<String>,
    last: Option<String>,
}

pub struct Profile {
    fields: Vec<(String, Stats)>,
    events: u64,
    warnings: usize,
}
pub fn ole_local(days: f64) -> Option<Ts> {
    let t = Ts::from_ole_date(days);
    t.ticks().map(|n| Ts::from_local_ticks(n, t.precision()))
}

fn timestamp(column: &str, text: Option<&str>, number: Option<i64>) -> Option<Ts> {
    if let Some(s) = text {
        if s.len() >= 20 && s.len() <= 28 && s.ends_with('Z') {
            return Ts::parse_iso8601_utc(s);
        }
    }
    let n = number?;
    if n == 0 {
        return None;
    }
    let key = column.to_ascii_lowercase().replace('_', "");
    Some(if key.ends_with("filetime") && n > 0 {
        Ts::from_filetime(n as u64)
    } else if key.ends_with("unixseconds") || key.ends_with("unixs") {
        Ts::from_unix_seconds(n)
    } else if key.ends_with("unixmillis")
        || key.ends_with("unixms")
        || key.ends_with("unixmilliseconds")
    {
        Ts::from_unix_millis(n)
    } else if key.ends_with("unixmicros")
        || key.ends_with("unixus")
        || key.ends_with("unixmicroseconds")
    {
        Ts::from_unix_micros(n)
    } else {
        return None;
    })
}
impl Profile {
    pub fn new<'a>(cols: impl Iterator<Item = &'a str>, out: &Export) -> Self {
        Self {
            fields: cols.map(|s| (s.to_owned(), Stats::default())).collect(),
            events: 0,
            warnings: out.warnings,
        }
    }
    pub fn row<'a>(
        &mut self,
        out: &mut Export,
        dataset: &str,
        table: &str,
        cells: impl Iterator<Item = Cell<'a>>,
    ) -> Result<()> {
        for ((col, stats), c) in self.fields.iter_mut().zip(cells) {
            stats.missing += u64::from(c.missing);
            stats.empty += u64::from(c.text == Some(""));
            stats.binary += u64::from(c.binary);
            let ts = c.date.or_else(|| timestamp(col, c.text, c.int));
            if let Some(t) = ts.filter(|x| x.year_within(1602, 2200)) {
                let Some(s) = t.to_iso8601() else { continue };
                if stats.first.as_ref().is_none_or(|v| s < *v) {
                    stats.first = Some(s.clone());
                }
                if stats.last.as_ref().is_none_or(|v| s > *v) {
                    stats.last = Some(s);
                }
                stats.times += 1;
                self.events += 1;
                out.event(
                    Some(t),
                    "Database timestamp candidate",
                    dataset,
                    &format!("{table} / {col}"),
                )?;
            }
        }
        Ok(())
    }
    pub fn finish(self, out: &mut Export, name: &str, table: &str, page: u32) -> Result<()> {
        let n = out.sheets.get(name).map(|s| s.count).unwrap_or(0);
        let problems = out.warnings - self.warnings;
        out.sheet(
            "Tables",
            "Dataset|Table|RootPage|Columns|Rows|TimestampCandidates|Warnings",
        )?
        .write([
            name,
            table,
            &page.to_string(),
            &self.fields.len().to_string(),
            &n.to_string(),
            &self.events.to_string(),
            &problems.to_string(),
        ])?;
        for (i, (col, s)) in self.fields.into_iter().enumerate() {
            out.sheet("ColumnStats","Dataset|ColumnNumber|Column|NullOrUnreadable|EmptyText|BinaryValues|TimestampCandidates|FirstCandidate|LastCandidate")?
                .write([name,&(i+1).to_string(),&col,&s.missing.to_string(),&s.empty.to_string(),&s.binary.to_string(),&s.times.to_string(),&val(&s.first),&val(&s.last)])?;
        }
        Ok(())
    }
}
#[derive(Default)]
pub struct Cell<'a> {
    missing: bool,
    binary: bool,
    text: Option<&'a str>,
    int: Option<i64>,
    pub date: Option<Ts>,
}
impl<'a> From<&'a sqlite::Value> for Cell<'a> {
    fn from(v: &'a sqlite::Value) -> Self {
        use sqlite::Value::*;
        let mut c = Cell::default();
        match v {
            Null => c.missing = true,
            Text(s) => c.text = Some(s),
            Integer(n) => c.int = Some(*n),
            Blob(_) => c.binary = true,
            _ => {}
        }
        c
    }
}
impl<'a> From<&'a ese::Value> for Cell<'a> {
    fn from(v: &'a ese::Value) -> Self {
        let date = if let ese::Value::DateTime(x) = v {
            ole_local(*x)
        } else {
            None
        };
        Self {
            missing: v.is_null(),
            binary: v.as_bytes().is_some(),
            text: v.as_text(),
            int: v.as_i64(),
            date,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn timestamps_require_explicit_units() {
        assert!(timestamp("id", None, Some(1700000000)).is_none());
        assert!(timestamp("time", Some("2024-02-30T00:00:00Z"), None).is_none());
        assert_eq!(
            when(timestamp("start_unix_ms", None, Some(1700000000000))),
            "2023-11-14T22:13:20.0000000Z"
        );
        assert_eq!(
            when(ole_local(45486.70079861111)),
            "2024-07-13T16:49:09.0000000"
        );
    }
}
