using System;
using System.IO;
using System.Linq;
using System.Collections.Generic;

namespace EseTriage {
    public class LocationCheck {
        public string Artifact,Path,Status,Detail;
    }
    public partial class Job {
        public List<LocationCheck> Coverage=new List<LocationCheck>();
        // A stopped enumeration has signatures but may not have reached the reporting loop.
        // Retain the names and header state without starting any recovery or new file reads.
        void PreserveInventory() {
            var recorded=new HashSet<string>(Findings.Select(f=>f.Source),StringComparer.OrdinalIgnoreCase);
            foreach(string p in Catalog.Databases.Keys.Concat(Catalog.Sqlite)) {
                if(recorded.Contains(Original(p)))continue;
                Header h;
                Catalog.Databases.TryGetValue(p,out h);
                var f=new Finding{Source=p,Family=h==null?"SQLite":"ESE",State=h==null?"SQLite signature":h.State,
                    Status="Incomplete",Detail="Signature seen before interruption. No completed examination."};
                f.Classify(p);
                Record(f);
            }
        }
        void CheckLocations(string source) {
            if(source==null || File.Exists(source))return;
            bool root=Options.Known || Directory.Exists(Path.Combine(source,"Windows"));
            if(!root) {
                if(Path.GetFileName(source).Equals("sru",StringComparison.OrdinalIgnoreCase))
                    CheckLocation("SRUM",Path.Combine(source,"SRUDB.dat"));
                return;
            }
            CheckLocation("SRUM",Path.Combine(source,"Windows","System32","sru","SRUDB.dat"));
            CheckLocation("Windows Update",Path.Combine(source,"Windows","SoftwareDistribution","DataStore","DataStore.edb"));
            CheckLocation("Security configuration",Path.Combine(source,"Windows","security","Database","secedit.sdb"));
            CheckLocation("BITS",Path.Combine(source,"ProgramData","Microsoft","Network","Downloader","qmgr.db"));
        }
        void CheckLocation(string kind,string path) {
            var check=new LocationCheck{Artifact=kind,Path=Original(path),Status="Not observed",
                Detail="No matching ESE signature observed at this path. Absence is not established."};
            var f=Findings.Find(x=>x.Source.Equals(check.Path,StringComparison.OrdinalIgnoreCase) && x.Family=="ESE");
            if(f!=null) {
                check.Status=f.Status;
                check.Detail=f.Detail;
            } else {
                string issue=Catalog.Issues.FirstOrDefault(i=>{
                    int split=i.IndexOf("  |  ",StringComparison.Ordinal);
                    if(split<=0)return false;
                    string part=i.Substring(0,split);
                    return path.Equals(part,StringComparison.OrdinalIgnoreCase) ||
                        path.StartsWith(part.TrimEnd(Path.DirectorySeparatorChar)+Path.DirectorySeparatorChar,StringComparison.OrdinalIgnoreCase);
                });
                if(issue!=null) {
                    check.Status="Inaccessible or unreadable";
                    check.Detail=Original(issue)+" For an authorized live PC, run elevated and consider a VSS snapshot for locked files. On mounted evidence use a readable, read-only acquisition.";
                } else if(Cancelled) {
                    check.Status="Incomplete";check.Detail="Scan stopped before coverage could be established.";
                }
            }
            Coverage.Add(check);
            Say(kind+"  |  "+check.Status+"  |  "+check.Path+"  |  "+check.Detail);
        }
    }
}
