using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Globalization;

namespace EseTriage {
    public class Stamp {
        public string Time, Zone, Event, Origin, File;
        public long Offset;
        public static Stamp Decode(byte[] b,int pos,string name,string source,string path) {
            if(b==null || pos+8>b.Length || b[pos+3]==0)return null;
            int ms=(b[pos+6]>>1)|(((b[pos+7]>>1)&7)<<7);
            bool utc=(b[pos+6]&1)!=0;
            try {
                var time=new DateTime(1900+b[pos+5],b[pos+4],b[pos+3],b[pos+2],b[pos+1],b[pos],ms);
                return new Stamp{Time=time.ToString("yyyy-MM-dd'T'HH:mm:ss.fffffff",CultureInfo.InvariantCulture)+(utc?"Z":""),
                    Zone=utc?"UTC":"Local offset unknown",Event=name,Origin=source,File=path,Offset=pos};
            } catch(ArgumentOutOfRangeException){return null;}
        }
    }

    public class Finding {
        public string Source, Family, Kind, Description, Parser, Profile="", Sid="", Association="", Status="", Detail="", ItemId="", State="", DatabaseId="";
        public long Bytes;
        public List<string> Sidecars=new List<string>();
        public List<Stamp> Events=new List<Stamp>();
        public bool Eligible {get {return Family=="ESE" && (Status=="Ready"||Status=="Clean header");}}
        void Set(string kind,string description,string parser) {Kind=kind;Description=description;Parser=parser;}
        internal void Classify(string path) {
            string name=Path.GetFileName(path).ToLowerInvariant();
            string full=path.Replace('/','\\').ToLowerInvariant();
            const string ese="libesedb / ESEDatabaseView";
            const string sql="SQLite forensic reader with WAL support";
            if(Family=="SQLite") {
                switch(name) {
                    case "windows.db":case "windows-gather.db":
                        Set("Windows Search","Index entries and indexing metadata. Preserve related index files.",sql);break;
                    case "history":
                        Set(full.Contains(@"\microsoft\edge\")?"Edge history":full.Contains(@"\google\chrome\")?"Chrome history":"Browser history candidate","Visited URLs and download metadata.","Hindsight or "+sql);break;
                    case "places.sqlite":Set("Firefox Places","History, visits and bookmarks.","Firefox Places parser or "+sql);break;
                    case "activitiescache.db":Set("Windows Timeline","Activity and application history where enabled.","WxTCmd or "+sql);break;
                    case "wpndatabase.db":Set("Windows Notifications","Notification payloads and application identifiers.",sql);break;
                    default:Set("Other SQLite","SQLite signature detected. Review the schema before interpretation.",sql);break;
                }
                return;
            }
            switch(name) {
                case "windows.edb":case "windows.db":
                    Set("Windows Search","Indexed paths, properties and searchable content. Index entries can outlive files.","SIDR or Windows Search Index Examiner");break;
                case "srudb.dat":
                    Set("SRUM","Application resource usage and network counters. Preserve SOFTWARE for identity mapping.","SrumECmd or srum-dump");break;
                case "webcachev01.dat":case "webcachev24.dat":case "webcachev32.dat":
                    Set("WebCache","WinINet and legacy browser history, cache containers and download references.","WebCacheV01 parser or "+ese);break;
                case "datastore.edb":Set("Windows Update","Update history and deployment metadata. Check the Logs subfolder.",ese);break;
                case "qmgr.db":Set("BITS","Transfer jobs, file paths and endpoints. Verify completion separately.","BitsParser or "+ese);break;
                case "catalog1.edb":case "catalog2.edb":Set("File History","Backup catalog entries and historical paths.",ese);break;
                case "current.mdb":case "systemidentity.mdb":Set("User Access Logging","Windows Server role usage and client references.","SumECmd or "+ese);break;
                case "secedit.sdb":Set("Security configuration","Local security configuration and policy metadata.",ese);break;
                default:
                    Guid yearId;
                    if(full.Contains(@"\logfiles\sum\") || (name.EndsWith(".mdb") && Guid.TryParseExact(Path.GetFileNameWithoutExtension(name),"B",out yearId)))Set("User Access Logging","Server access and role usage candidates.",ese);
                    else Set("Other ESE","Inspect table names and schema to identify the application.",ese);
                    break;
            }
        }
        void FileTimes(string p) {
            var file=new FileInfo(p);
            foreach(var pair in new[]{new {Event="File created",Time=file.CreationTimeUtc},new {Event="File modified",Time=file.LastWriteTimeUtc}}) {
                if(pair.Time.Year<=1601)continue;
                Events.Add(new Stamp{Time=pair.Time.ToString("o",CultureInfo.InvariantCulture),Zone="UTC",Origin="Filesystem",File=p,Event=pair.Event,Offset=-1});
            }
        }
        void Add(Stamp stamp){if(stamp!=null)Events.Add(stamp);}
        public static Finding Describe(string path,Header h,ImageInfo image) {
            var f=new Finding{Source=path,Family=h==null?"SQLite":"ESE",Bytes=new FileInfo(path).Length};
            f.Classify(path);image.Associate(path,f);f.FileTimes(path);
            if(h==null) {
                f.Status="Detection only";f.State="SQLite signature";
                f.Detail="Preserve the database with any WAL, SHM and journal files. No ESE operations.";
                foreach(string ext in new[]{"-wal","-shm","-journal"}) {
                    string file=path+ext;
                    if(File.Exists(file)&&ImageInfo.Plain(file)){f.Sidecars.Add(file);f.FileTimes(file);}
                }
            } else {
                f.State=h.State; f.DatabaseId=h.DatabaseId;
                if(h.Valid) {
                    var b=h.TimeFields;
                    foreach(var entry in new Dictionary<int,string>{{28,"Database signature created"},{64,"Last consistent"},{72,"Last attach"},{88,"Last detach"},{112,"Log stream created"},{244,"Last repair"}})
                        f.Add(Stamp.Decode(b,entry.Key,entry.Value,"ESE database header",path));
                }
            }
            return f;
        }
        internal void AddLogs(Plan p) {
            if(p==null)return;
            foreach(var l in p.Logs.Where(l=>l.NameOK)) {
                if(l.Created!=null)Add(l.Created);
            }
        }
    }

    public static class Locations {
        // Paths are relative to the selected volume. Wildcards match a single directory.
        static readonly string[] paths={
            "ProgramData/Microsoft/Search/Data/Applications/Windows",
            "ProgramData/Microsoft/Network/Downloader","Windows/System32/sru","Windows/SoftwareDistribution/DataStore",
            "Windows/SoftwareDistribution/DataStore/Logs","Windows/System32/LogFiles/Sum","Windows/security/Database",
            "Users/*/AppData/Local/Microsoft/Windows/WebCache","Users/*/AppData/Local/Microsoft/Windows/FileHistory/Configuration",
            "Users/*/AppData/Local/Microsoft/Windows/Notifications","Users/*/AppData/Local/ConnectedDevicesPlatform/*",
            "Users/*/AppData/Local/Google/Chrome/User Data/*","Users/*/AppData/Local/Microsoft/Edge/User Data/*",
            "Users/*/AppData/Roaming/Mozilla/Firefox/Profiles/*","FileHistory/*/*/Configuration"
        };
        public static IEnumerable<string> Find(string root,Catalog catalog,Func<bool> stop) {
            var dirs=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach(string pattern in paths) {
                var level=new List<string>{root};
                foreach(string segment in pattern.Split('/')) {
                    var next=new List<string>();
                    foreach(string parent in level) {
                        if(stop())throw new OperationCanceledException();
                        try {
                            var subs=segment=="*"?Directory.EnumerateDirectories(parent):new[]{Path.Combine(parent,segment)};
                            foreach(string child in subs) {
                                try {
                                    var attr=File.GetAttributes(child);
                                    if((attr&FileAttributes.ReparsePoint)!=0){catalog.SkippedLinks++;continue;}
                                    if((attr&FileAttributes.Directory)!=0)next.Add(child);
                                } catch(FileNotFoundException){}
                                  catch(DirectoryNotFoundException){}
                                  catch(Exception e){catalog.Issues.Add(child+"  |  "+e.Message);}
                            }
                        } catch(Exception ex){catalog.Issues.Add(parent+"  |  "+ex.Message);}
                    }
                    level=next;
                    if(level.Count==0)break;
                }
                foreach(var dir in level)if(dirs.Add(dir))yield return dir;
            }
        }
    }
}
