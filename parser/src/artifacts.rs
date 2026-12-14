use super::*;
use tables::ese_text;
macro_rules! row {
 ($out:expr,$name:expr,$columns:expr,$($cell:expr),+ $(,)?)=>{
    $out.sheet($name,$columns)?.write([$($cell.to_string()),+])?
 };
}
macro_rules! events {
 ($out:expr,$sheet:expr,$context:expr,$($label:literal=>$ts:expr),+ $(,)?)=>{
    $( $out.event($ts,$label,$sheet,$context)?; )+
 };
}
pub fn search_index(data: &[u8], wal: &[u8], out: &mut Export) -> Result<()> {
    let db = search::read_with_log(data, wal)?;
    writeln!(out.summary,"Search layout {:?}. Property table {:?}. Indexed references do not prove current file existence.",db.layout,db.table)?;
    out.problems(&db.problems)?;
    for x in db.items {
        let path = val(&x.path);
        let url = val(&x.url);
        row!(out,"IndexedItems","WorkID|Path|FileName|Folder|URL|Title|Type|Kind|Size|Attributes|Owner|Computer|Created|Modified|Accessed|Gathered|Summary",
        val(&x.work_id),path,val(&x.file_name),val(&x.folder),url,val(&x.title),val(&x.item_type),x.kind.join(" | "),val(&x.size),val(&x.attributes),val(&x.owner),val(&x.computer),when(x.created),when(x.modified),when(x.accessed),when(x.gather_time),val(&x.summary));
        let ctx = if path.is_empty() { &url } else { &path };
        events!(out,"IndexedItems",ctx,"Indexed item created"=>x.created,"Indexed item modified"=>x.modified,"Indexed item accessed"=>x.accessed,"Item gathered"=>x.gather_time);
        for (key, v) in x.other {
            row!(
                out,
                "Properties",
                "WorkID|Property|TypedValue",
                val(&x.work_id),
                key,
                format!("{v:?}")
            );
        }
    }
    for g in db.gathered {
        row!(
            out,
            "Gathered",
            "DocumentID|Scope|Path|Indexed|Modified",
            val(&g.document_id),
            val(&g.scope),
            val(&g.path()),
            g.indexed,
            when(g.modified)
        );
    }
    Ok(())
}
pub fn srum_records(data: &[u8], out: &mut Export) -> Result<()> {
    let db = srum::read(data)?;
    out.problems(&db.problems)?;
    // A single provider may have extra columns on newer Windows builds.
    let mut cols: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for x in &db.entries {
        let name = desc(&x.kind);
        let fields = cols.entry(name).or_default();
        for (k, _) in &x.values {
            if !fields.contains(k) {
                fields.push(k.clone());
            }
        }
    }
    for x in db.entries {
        let key = desc(&x.kind);
        let name = if key.is_empty() {
            "OtherProviders"
        } else {
            &key
        };
        let mut header = String::from("Table|RecordID|SampleTime|AppID|Application|UserID|User");
        let mut cells = vec![
            x.table,
            val(&x.id),
            when(x.time),
            val(&x.app_id),
            val(&x.app),
            val(&x.user_id),
            val(&x.user),
        ];
        for k in &cols[&key] {
            header.push('|');
            header.push_str(&k.replace('|', "¦"));
            cells.push(
                x.values
                    .iter()
                    .find(|(n, _)| n == k)
                    .map(|(_, v)| ese_text(v))
                    .unwrap_or_default(),
            );
        }
        out.sheet(name, &header)?.write(cells)?;
        out.event(
            x.time,
            "SRUM provider sample",
            name,
            &format!("{} | {}", val(&x.app), val(&x.user)),
        )?;
    }
    Ok(())
}
pub fn history(data: &[u8], wal: &[u8], out: &mut Export) -> Result<()> {
    let db = browser::read(data, wal)?;
    writeln!(
        out.summary,
        "Browser format {:?}. Live history rows only. Carved candidates excluded.",
        db.kind
    )?;
    out.problems(&db.problems)?;
    for v in db.visits {
        row!(out,"Visits","Table|ID|Time|URL|Title|User|Transition|FromVisit|DurationMicros|VisitCount|Typed|Hidden",
         v.table,v.id,when(v.time),v.url,v.title,val(&v.user),format!("{:?}",v.transition),val(&v.from_visit),
         val(&v.duration.map(|x|x.as_micros())),val(&v.visit_count),v.typed,v.hidden);
        out.event(v.time, "Browser history entry", "Visits", &v.url)?;
    }
    for x in db.downloads {
        row!(out,"Downloads","ID|URL|URLChain|Target|CurrentPath|Start|End|ReceivedBytes|TotalBytes|State|Danger|Interrupt|Referrer|TabURL|MimeType|Opened|Deleted",
         x.id,x.url,x.url_chain.join(" | "),x.target_path,val(&x.current_path),when(x.start),when(x.end),val(&x.received_bytes),
         val(&x.total_bytes),desc(&x.state),val(&x.danger_type),val(&x.interrupt_reason),val(&x.referrer),val(&x.tab_url),val(&x.mime_type),val(&x.opened),val(&x.deleted));
        events!(out,"Downloads",&x.target_path,"Download start"=>x.start,"Download end"=>x.end);
    }
    Ok(())
}
pub fn activities(data: &[u8], wal: &[u8], out: &mut Export) -> Result<()> {
    let db = wintimeline::read(data, wal)?;
    out.problems(&db.problems)?;
    for (name, items) in [("Activities", db.activities), ("Operations", db.operations)] {
        for x in items {
            let p = &x.payload;
            let apps = x
                .app_ids
                .iter()
                .map(|a| format!("{}: {}", a.platform, a.application))
                .collect::<Vec<_>>()
                .join(" | ");
            let op = x.operation.as_ref().and_then(|op| op.created);
            row!(out,name,"RowID|ID|Type|Status|Apps|AppDisplayName|DisplayText|ContentURI|Start|End|Modified|ClientModified|CreatedInCloud|OperationCreated|Expiration|ActiveSeconds|DeviceID|Payload",
            x.rowid,val(&x.id),desc(&x.activity_type),desc(&x.status),apps,val(&p.app_display_name),val(&p.display_text),val(&p.content_uri),
            when(x.start),when(x.end),when(x.last_modified),when(x.last_modified_on_client),when(x.created_in_cloud),when(op),when(x.expiration),
            val(&p.active_duration_seconds),val(&x.platform_device_id),val(&p.text));
            let ctx = format!("{} | {}", apps, val(&p.display_text));
            events!(out,name,&ctx,"Activity start"=>x.start,"Activity end"=>x.end,"Activity modified"=>x.last_modified,"Operation created"=>op);
        }
    }
    Ok(())
}
pub fn notifications(data: &[u8], wal: &[u8], out: &mut Export) -> Result<()> {
    let db = notifications::read(data, wal)?;
    out.problems(&db.problems)?;
    for x in db.notifications {
        row!(out,"Notifications","Order|ID|HandlerID|App|Kind|Arrival|Expiry|Tag|Group|ActivityID|PayloadType|Text|PayloadHex",
      x.order,val(&x.id),val(&x.handler_id),val(&x.app),x.kind,when(x.arrival),when(x.expiry),val(&x.tag),val(&x.group),val(&x.activity_id),x.payload_type,x.texts.join(" | "),hex(&x.payload));
        out.event(
            x.arrival,
            "Notification arrived",
            "Notifications",
            &val(&x.app),
        )?;
    }
    for x in db.handlers {
        row!(
            out,
            "Handlers",
            "ID|Application|Type|ContainerSID|Created|Modified",
            x.id,
            x.app_id,
            val(&x.kind),
            val(&x.container_sid),
            when(x.created),
            when(x.modified)
        );
        events!(out,"Handlers",&x.app_id,"Handler created"=>x.created,"Handler modified"=>x.modified);
    }
    Ok(())
}
pub fn catalog(data: &[u8], out: &mut Export) -> Result<()> {
    let db = filehistory::read(data)?;
    out.problems(&db.problems)?;
    for x in db.entries {
        row!(out,"FileVersions","ID|Path|Folder|Name|Status|Attributes|Created|Modified|USN|CreatedIn|VisibleUntil|FileRecordID",
      x.id,val(&x.path),val(&x.folder),val(&x.name),val(&x.status),val(&x.attributes),when(x.created),when(x.modified),val(&x.usn),val(&x.created_in),val(&x.visible_until),val(&x.file_record_id));
        events!(out,"FileVersions",&val(&x.path),"Cataloged file created"=>x.created,"Cataloged file modified"=>x.modified);
    }
    for x in db.backup_sets {
        row!(out, "BackupSets", "ID|Time", x.id, when(x.time));
        out.event(
            x.time,
            "File History backup",
            "BackupSets",
            &x.id.to_string(),
        )?;
    }
    for x in db.library_folders {
        row!(
            out,
            "LibraryFolders",
            "ID|Library|Folder|CreatedIn|VisibleUntil",
            x.id,
            val(&x.library),
            val(&x.folder),
            val(&x.created_in),
            val(&x.visible_until)
        );
    }
    Ok(())
}
pub fn jobs(data: &[u8], out: &mut Export) -> Result<()> {
    let db = bits::read(data)?;
    out.problems(&db.problems)?;
    writeln!(
        out.summary,
        "Queue format {:?}. Carved candidates excluded. Transfer times do not establish execution.",
        db.format
    )?;
    let file = |out: &mut Export, id: &str, x: bits::File| -> Result<()> {
        row!(out,"TransferFiles","JobID|ID|RemoteURL|LocalPath|TempPath|BytesTransferred|BytesTotal|RemoteModified|Damaged|Origin",
        id,val(&x.id),val(&x.remote_url),val(&x.local_path),val(&x.temp_path),x.bytes_transferred,val(&x.bytes_total),when(x.remote_modified),x.damaged,format!("{:?}",x.origin));
        Ok(())
    };
    for x in db.jobs {
        let id = val(&x.id);
        row!(out,"Transfers","JobID|Name|Description|Owner|Type|State|Priority|Created|Modified|Completed|Expires|Files|Errors|Origin",
        id,val(&x.name),val(&x.description),val(&x.owner),desc(&x.kind),desc(&x.state),desc(&x.priority),when(x.created),when(x.modified),when(x.completed),when(x.expires),val(&x.file_count),x.error_count,format!("{:?}",x.origin));
        events!(out,"Transfers",&id,"BITS job created"=>x.created,"BITS job modified"=>x.modified,"BITS job completed"=>x.completed);
        for x in x.files {
            file(out, &id, x)?;
        }
    }
    for x in db.orphan_files {
        file(out, "", x)?;
    }
    Ok(())
}
pub fn ual_records(data: &[u8], out: &mut Export) -> Result<()> {
    if ese::Database::open(data)?
        .table("SYSTEM_IDENTITY")
        .is_some()
    {
        let db = ual::read_identity(data)?;
        out.problems(&db.problems)?;
        for x in db.systems {
            row!(
                out,
                "Systems",
                "Created|Hostname|Domain|OS|Manufacturer|Product|Serial",
                when(x.created),
                val(&x.host_name),
                val(&x.domain),
                val(&x.os_version),
                val(&x.manufacturer),
                val(&x.product),
                val(&x.serial)
            );
            out.event(
                x.created,
                "UAL system identity created",
                "Systems",
                &val(&x.host_name),
            )?;
        }
        for x in db.roles {
            row!(
                out,
                "RoleNames",
                "RoleID|Product|Name",
                x.id,
                val(&x.product),
                val(&x.name)
            );
        }
        for (year, name) in db.years {
            row!(out, "Databases", "Year|File", year, name);
        }
    } else {
        let db = ual::read_year(data)?;
        out.problems(&db.problems)?;
        for x in db.clients {
            row!(
                out,
                "Clients",
                "RoleID|Tenant|User|Client|Address|TotalAccesses|FirstAccess|LastAccess",
                x.role,
                val(&x.tenant),
                val(&x.user),
                val(&x.client_name),
                val(&x.address),
                x.total_accesses,
                when(x.first_access),
                when(x.last_access)
            );
            let ctx = format!("{} | {} | {}", val(&x.user), val(&x.address), x.role);
            events!(out,"Clients",&ctx,"UAL first access"=>x.first_access,"UAL last access"=>x.last_access);
            for (day, count) in x.days {
                row!(
                    out,
                    "DailyCounts",
                    "RoleID|User|Address|DayOfYear|Count",
                    x.role,
                    val(&x.user),
                    val(&x.address),
                    day,
                    count
                );
            }
        }
        for r in db.roles {
            row!(
                out,
                "RoleAccess",
                "RoleID|FirstSeen|LastSeen",
                r.role,
                when(r.first_seen),
                when(r.last_seen)
            );
        }
        for r in db.resolutions {
            row!(
                out,
                "DNS",
                "Address|Host|LastSeen",
                r.address,
                r.host,
                when(r.last_seen)
            );
        }
        for v in db.virtual_machines {
            row!(
                out,
                "VirtualMachines",
                "ID|Created|LastActive|BIOS|Serial",
                val(&v.id),
                when(v.created),
                when(v.last_active),
                val(&v.bios),
                val(&v.serial)
            );
        }
    }
    Ok(())
}
