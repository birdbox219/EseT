use super::*;
use profile::{Cell, Profile};
pub fn ese_text(v: &ese::Value) -> String {
    use ese::Value::*;
    match v {
        Null => String::new(),
        Bool(x) => x.to_string(),
        U8(x) => x.to_string(),
        I16(x) => x.to_string(),
        U16(x) => x.to_string(),
        I32(x) => x.to_string(),
        U32(x) => x.to_string(),
        I64(x) => x.to_string(),
        Currency(x) => x.to_string(),
        F32(x) => x.to_string(),
        F64(x) | DateTime(x) => x.to_string(),
        Text(x) => x.clone(),
        Guid(x) => common::win::guid_to_string(x),
        Binary(x) => hex(x),
        MultiValue(x) => x.iter().map(ese_text).collect::<Vec<_>>().join(" | "),
    }
}
fn sql_text(v: &sqlite::Value) -> String {
    use sqlite::Value::*;
    match v {
        Null => String::new(),
        Integer(x) => x.to_string(),
        Real(x) => x.to_string(),
        Text(x) => x.clone(),
        Blob(x) => hex(x),
    }
}
fn columns(
    out: &mut Export,
    name: &str,
    table: &str,
    cols: Vec<(&str, String)>,
    rowid: bool,
) -> Result<()> {
    let mut header = String::from("_Page");
    if rowid {
        header.push_str("|_Rowid");
    }
    for (i, (col, ty)) in cols.iter().enumerate() {
        out.sheet("Schema", "Dataset|Table|ColumnNumber|Name|Type")?
            .write([name, table, &(i + 1).to_string(), col, ty])?;
        header.push('|');
        header.push_str(&col.replace('|', "¦"));
    }
    out.sheet(name, &header)?;
    Ok(())
}
pub fn export(bytes: &[u8], wal: &[u8], sql: bool, kind: &str, out: &mut Export) -> Result<()> {
    writeln!(out.summary,"Table export. See Tables.csv for row counts, Schema.csv for types and ColumnStats.csv for nulls, binary values and timestamp candidates. Generic date events are candidates only. ESE Currency and DateTime columns retain native units.")?;
    if sql {
        let db = sqlite::Database::open_with_wal(bytes, wal)?;
        out.problems(&db.problems)?;
        for (i, t) in db.tables.iter().enumerate() {
            let name = format!("Table{:04}", i + 1);
            let profile = Profile::new(t.columns.iter().map(|c| c.name.as_str()), out);
            if t.root_page == 0 {
                out.warn(&format!("Virtual table {} skipped", t.name))?;
                profile.finish(out, &name, &t.name, t.root_page)?;
                continue;
            }
            let mut profile = profile;
            let rowid = matches!(t.kind, sqlite::TableKind::Rowid);
            columns(
                out,
                &name,
                &t.name,
                t.columns
                    .iter()
                    .map(|c| (c.name.as_str(), c.declared_type.clone()))
                    .collect(),
                rowid,
            )?;
            let mut rows = match db.rows(&t.name) {
                Ok(r) => r,
                Err(e) => {
                    out.warn(&format!("{}: {e}", t.name))?;
                    profile.finish(out, &name, &t.name, t.root_page)?;
                    continue;
                }
            };
            for r in rows.by_ref() {
                let mut values = vec![r.page.to_string()];
                if rowid {
                    values.push(r.rowid.to_string());
                }
                values.extend(r.values.iter().map(sql_text));
                out.sheets.get_mut(&name).unwrap().write(values)?;
                profile.row(out, &name, &t.name, r.values.iter().map(Cell::from))?;
            }
            out.problems(rows.problems())?;
            profile.finish(out, &name, &t.name, t.root_page)?;
        }
    } else {
        let db = ese::Database::open(bytes)?;
        out.problems(&db.problems)?;
        let decoder = windows::Decoder::open(&db, kind, out)?;
        for (i, t) in db.tables.iter().enumerate() {
            if t.name.starts_with("MSys") {
                continue;
            }
            let update = decoder.update && t.name.eq_ignore_ascii_case("tbHistory");
            let mut profile = Profile::new(t.columns.iter().map(|c| c.name.as_str()), out);
            let name = if update {
                "UpdateHistory".into()
            } else {
                format!("Table{:04}", i + 1)
            };
            columns(
                out,
                &name,
                &t.name,
                t.columns
                    .iter()
                    .map(|c| (c.name.as_str(), format!("{:?}", c.column_type)))
                    .collect(),
                false,
            )?;
            let mut rows = match db.rows(&t.name) {
                Ok(r) => r,
                Err(e) => {
                    out.warn(&format!("{}: {e}", t.name))?;
                    profile.finish(out, &name, &t.name, t.root_page)?;
                    continue;
                }
            };
            for row in rows.by_ref() {
                out.sheets.get_mut(&name).unwrap().write(
                    std::iter::once(row.page.to_string()).chain(row.values.iter().map(ese_text)),
                )?;
                decoder.record(t, &row, &name, out)?;
                profile.row(
                    out,
                    &name,
                    &t.name,
                    row.values.iter().map(|v| {
                        let mut cell = Cell::from(v);
                        if update {
                            cell.date = None;
                        }
                        cell
                    }),
                )?;
            }
            out.problems(rows.problems())?;
            profile.finish(out, &name, &t.name, t.root_page)?;
        }
    }
    Ok(())
}
