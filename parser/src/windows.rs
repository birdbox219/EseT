// Source field names follow the Windows ESE catalogs. The raw tables remain available.
use super::*;
use ese::{Database, Row, Table, Value};
use tables::ese_text;

fn utf16(bytes: &[u8]) -> Option<String> {
    if bytes.len() % 2 != 0 {
        return None;
    }
    let words: Vec<_> = bytes
        .chunks_exact(2)
        .map(|x| u16::from_le_bytes([x[0], x[1]]))
        .collect();
    let s = String::from_utf16(&words).ok()?;
    if s.chars()
        .any(|c| c.is_control() && !matches!(c, '\0' | '\r' | '\n' | '\t'))
    {
        return None;
    }
    Some(s.trim_end_matches('\0').replace('\0', " | "))
}
fn policy_text(v: Option<&Value>) -> String {
    match v {
        None => String::new(),
        Some(Value::Binary(b)) => utf16(b).unwrap_or_else(|| hex(b)),
        Some(v) => ese_text(v),
    }
}
fn filetime(v: Option<&Value>) -> Option<Ts> {
    let ticks = match v? {
        Value::Binary(b) => u64::from_le_bytes(b.as_slice().try_into().ok()?),
        x => u64::try_from(x.as_i64()?).ok()?,
    };
    Some(Ts::from_filetime(ticks)).filter(|t| t.year_within(1602, 2200))
}
fn identity(b: &[u8]) -> (String, String) {
    if b.len() != 16 && b.len() != 20 {
        return (String::new(), String::new());
    }
    let id = common::win::guid_to_string(b[..16].try_into().unwrap());
    let revision = if b.len() == 20 {
        u32::from_le_bytes(b[16..].try_into().unwrap()).to_string()
    } else {
        String::new()
    };
    (id, revision)
}
fn guid(v: Option<&Value>) -> String {
    match v {
        Some(Value::Guid(b)) => common::win::guid_to_string(b),
        Some(Value::Binary(b)) => identity(b).0,
        _ => String::new(),
    }
}
fn hresult(v: Option<&Value>) -> String {
    v.and_then(Value::as_i64)
        .map(|n| format!("0x{:08X}", n as u32))
        .unwrap_or_default()
}
fn kb(title: &str) -> String {
    title
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|word| {
            let b = word.as_bytes();
            b.len() >= 6
                && b[..2].eq_ignore_ascii_case(b"KB")
                && b[2..].iter().all(u8::is_ascii_digit)
        })
        .map(str::to_ascii_uppercase)
        .collect::<Vec<_>>()
        .join(" | ")
}
fn service(id: &str) -> &'static str {
    match id.trim_matches(['{', '}']).to_ascii_lowercase().as_str() {
        "9482f4b4-e343-43b6-b170-9a65bc822c77" => "Windows Update",
        "7971f918-a847-4430-9279-4a52d1efe18d" => "Microsoft Update",
        "3da21691-e39d-4da6-8a4b-b43877bcb1b7" => "Managed update service",
        _ => "",
    }
}
fn interpretation(section: &str, name: &str, value: &str) -> String {
    let n = name.to_ascii_lowercase();
    match section.to_ascii_lowercase().as_str() {
        "event audit" => match value {
            "0" => "No auditing",
            "1" => "Success",
            "2" => "Failure",
            "3" => "Success and failure",
            _ => "",
        }
        .to_string(),
        "privilege rights" => value
            .split(" | ")
            .map(|s| s.trim_start_matches('*'))
            .collect::<Vec<_>>()
            .join(" | "),
        "system access" => match n.as_str() {
            "passwordcomplexity" | "cleartextpassword" | "enableadminaccount"
            | "enableguestaccount" => match value {
                "1" => "Enabled",
                "0" => "Disabled",
                _ => "",
            }
            .into(),
            "minimumpasswordlength" => format!("{value} characters"),
            "maximumpasswordage" if value == "-1" => "No expiration".into(),
            "minimumpasswordage" | "maximumpasswordage" => format!("{value} days"),
            _ => String::new(),
        },
        _ => String::new(),
    }
}

#[derive(Default)]
pub struct Decoder {
    security: bool,
    pub update: bool,
    sections: BTreeMap<String, String>,
    gpos: BTreeMap<String, String>,
}
impl Decoder {
    pub fn open(db: &Database, kind: &str, out: &mut Export) -> Result<Self> {
        let mut s = Self::default();
        let table = |key: &str| db.tables.iter().find(|t| t.name.eq_ignore_ascii_case(key));
        s.update = kind == "Windows Update"
            || table("tbHistory").is_some() && table("tbUpdates").is_some();
        s.security = kind == "Security configuration"
            || table("SmTblSection").is_some() && table("SmTblVersion").is_some();
        if s.security {
            writeln!(out.summary,"Security configuration. Settings describe stored profiles. Verify effective policy separately. Unrecognized values retain raw hex in source tables.")?;
            if table("SmTblSection").is_none() {
                out.warn("Missing SmTblSection. Security profile structure not confirmed.")?;
            }
            for key in ["SmTblSection", "SmTblGpo"] {
                let Some(t) = table(key) else { continue };
                // Diagnostic messages are collected on the full pass through these tables.
                let Ok(rows) = db.rows(&t.name) else { continue };
                for r in rows {
                    let field = |k| policy_text(r.get(t, k));
                    if key == "SmTblSection" {
                        s.sections.insert(field("SectionID"), field("Name"));
                    } else {
                        let display = field("DisplayName");
                        s.gpos.insert(
                            field("GpoID"),
                            if display.is_empty() {
                                field("Name")
                            } else {
                                display
                            },
                        );
                    }
                }
            }
        }
        if s.update {
            writeln!(out.summary,"Windows Update. History reports stored outcomes. Catalog entries alone cannot establish installation. KB tokens come from titles. Verify unknown statuses against raw codes.")?;
            if table("tbHistory").is_none() {
                out.warn("Missing tbHistory. No update history can be confirmed.")?;
            }
        }
        Ok(s)
    }
    pub fn record(&self, t: &Table, r: &Row, raw: &str, out: &mut Export) -> Result<()> {
        let table = t.name.to_ascii_lowercase();
        let get = |key| r.get(t, key);
        let text = |key| get(key).map(ese_text).unwrap_or_default();
        let field = |key| policy_text(get(key));
        let row = out.sheets[raw].count.to_string();
        let page = r.page.to_string();
        match table.as_str() {
            "tbhistory" if self.update => {
                let id = guid(get("UpdateId"));
                let revision = get("UpdateId")
                    .and_then(Value::as_bytes)
                    .map(|b| identity(b).1)
                    .unwrap_or_default();
                let title = text("Title");
                let server = guid(get("ServerId"));
                let status = text("Status");
                let outcome = match status.as_str() {
                    "1" => "Success",
                    "2" => "Failure",
                    _ => "Unknown",
                };
                let date = get("Date")
                    .and_then(Value::as_f64)
                    .map(Ts::from_ole_date)
                    .filter(|t| t.year_within(1990, 2200));
                if date.is_none() {
                    out.warn(&format!("tbHistory data row {row} has no usable Date."))?;
                }
                out.sheet("UpdateEvents","RawDataset|RawRow|Page|EventID|TimeUTC|Title|KBFromTitle|Status|Outcome|MappedHRESULT|UnmappedHRESULT|UpdateID|Revision|ServiceID|Service|ServerSelectionRaw|Flags|Client|UserID|Classification|Categories|Description|SupportURL|MoreInfoURL")?.write([
                    raw,&row,&page,&text("IdEvent"),&when(date),&title,&kb(&title),&status,outcome,&hresult(get("MappedResult")),&hresult(get("UnmappedResult")),&id,&revision,&server,service(&server),&text("ServerSelection"),&text("Flags"),&text("ClientId"),&text("IdUser"),&text("Classification"),&text("Categories"),&text("Description"),&text("SupportUrl"),&text("MoreInfoUrl")
                ])?;
                out.event(
                    date,
                    "Windows Update history",
                    "UpdateEvents",
                    &format!("{outcome} | {title}"),
                )?;
            }
            "tbupdates" if self.update => {
                out.sheet("UpdateCatalog","RawDataset|RawRow|Page|LocalID|UpdateID|Revision|KBArticleIDs|CVEIDs|Severity|ProductName|Mandatory|Beta|InstallFailCount|SupportURL")?.write([
                    raw,&row,&page,&text("IdLocal"),&guid(get("UpdateId")),&text("RevisionNumber"),&text("KBArticleIds"),&text("CveIds"),&text("MsrcSeverity"),&text("ProductName"),&text("IsMandatory"),&text("IsBeta"),&text("InstallFailCount"),&text("SupportUrl")
                ])?;
            }
            "tbupdatelocalizedprops" if self.update => {
                out.sheet(
                    "UpdateTitles",
                    "RawDataset|RawRow|Page|LocalID|Language|Title|Description",
                )?
                .write([
                    raw,
                    &row,
                    &page,
                    &text("IdLocal"),
                    text("Language").trim_end_matches(['\0', ' ']),
                    &text("Title"),
                    &text("Description"),
                ])?;
            }
            "smtblversion" if self.security => {
                let analyzed = filetime(get("AnalyzeTimeStamp"));
                let configured = filetime(get("ConfigTimeStamp"));
                let label = field("ProfileDescription");
                out.sheet("PolicyMetadata","RawDataset|RawRow|Page|Version|MergeTable|Description|AnalyzedUTC|ConfiguredUTC")?.write([
                    raw,&row,&page,&text("Version"),&text("LastUsedMergeTable"),&label,&when(analyzed),&when(configured)
                ])?;
                out.event(
                    analyzed,
                    "Security profile analyzed",
                    "PolicyMetadata",
                    &label,
                )?;
                out.event(
                    configured,
                    "Security profile configured",
                    "PolicyMetadata",
                    &label,
                )?;
            }
            "smtblsection" if self.security => {
                out.sheet("PolicySections", "RawDataset|RawRow|Page|SectionID|Section")?
                    .write([raw, &row, &page, &text("SectionID"), &field("Name")])?;
            }
            "smtblgpo" if self.security => {
                out.sheet(
                    "GroupPolicies",
                    "RawDataset|RawRow|Page|GpoID|Name|DisplayName",
                )?
                .write([
                    raw,
                    &row,
                    &page,
                    &text("GpoID"),
                    &field("Name"),
                    &field("DisplayName"),
                ])?;
            }
            "smtblscp" | "smtblsmp" | "smtblscp2" | "smtbltattoo" if self.security => {
                let section_id = text("SectionID");
                let gpo = text("GpoID");
                let section = self
                    .sections
                    .get(&section_id)
                    .map(String::as_str)
                    .unwrap_or("");
                let group = self.gpos.get(&gpo).map(String::as_str).unwrap_or("");
                let name = field("Name");
                let value = field("Value");
                let meaning = if value.is_empty() || value.starts_with("0x") {
                    String::new()
                } else {
                    interpretation(section, &name, &value)
                };
                out.sheet("PolicySettings","RawDataset|RawRow|Page|Table|SectionID|Section|GpoID|GroupPolicy|Setting|StoredValue|Interpretation")?.write([
                    raw,&row,&page,&t.name,&section_id,section,&gpo,group,&name,&value,&meaning
                ])?;
            }
            _ => {}
        }
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn windows_binary_fields() {
        let bytes = [
            0x14, 0x62, 0x15, 0x71, 0xb8, 0x2c, 0x44, 0x4c, 0xb1, 0x1c, 0x3e, 0xc1, 0xa0, 0x36,
            0x6f, 0x55, 200, 0, 0, 0,
        ];
        let (id, revision) = identity(&bytes);
        assert_eq!(id.to_lowercase(), "71156214-2cb8-4c44-b11c-3ec1a0366f55");
        assert_eq!(revision, "200");
        assert_eq!(kb("Update (KB1234567)"), "KB1234567");
        assert_eq!(hresult(Some(&Value::I32(-2147024891))), "0x80070005");
        assert_eq!(utf16(&[49, 0, 51, 0, 0, 0]).unwrap(), "13");
        assert_eq!(utf16(&[0, 216]), None);
        assert_eq!(
            interpretation("event audit", "auditlogonevents", "3"),
            "Success and failure"
        );
    }
}
