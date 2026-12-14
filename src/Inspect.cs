using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;

namespace EseTriage {
    // Little-endian DBFILEHDR, LGFILEHDR_FIXED and CHECKPOINT_FIXED from Microsoft's ESE.
    // Never infer a generation from the date, filename sequence or a reserved .jrs file.
    public class Header {
        public string Format, OS, State, Signature, DatabaseId;
        public uint Page, Min, Max, Repairs;
        public bool Valid;
        internal byte[] TimeFields;
        internal static uint U(byte[] b, int n) { return BitConverter.ToUInt32(b,n); }
        internal static string Sig(byte[] b, int n) {
            string s = BitConverter.ToString(b,n,28).Replace("-","");
            return s.Trim('0').Length == 0 ? "" : s;
        }
        internal static byte[] Read(string path, int count, bool probe) {
            using (var f = new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete)) {
                if (f.Length < (probe ? 16 : count)) return null;
                var b = new byte[count];
                int i=0;
                while (i<count) {
                    int n=f.Read(b,i,probe && i==0 ? 16 : count-i);
                    if (n==0) return null;
                    i+=n;
                    if (probe && i>=16 && (U(b,4)!=0x89abcdef || U(b,12)!=0)) return null;
                }
                return b;
            }
        }
        public static Header Inspect(string path) {
            var b=Read(path, 2048, true);
            if (b==null || U(b,667)>1) return null;
            uint p=U(b,236),state=U(b,52);
            if(p==0) p=4096;
            var h = new Header {
                Page=p, Format=String.Format("0x{0:X},{1}",U(b,8),U(b,232)),
                OS=String.Format("{0}.{1}.{2} SP{3}",U(b,216),U(b,220),U(b,224),U(b,228)),
                Min=U(b,296), Max=U(b,300), Repairs=U(b,240), Signature=Sig(b,108), DatabaseId=Sig(b,24),
                State=state==3 ? "Clean Shutdown" : state==2 ? "Dirty Shutdown" : "Other ("+state+")"
            };
            if(p!=2048 && p!=4096 && p!=8192 && p!=16384 && p!=32768) return h;
            if(p>2048) b=Read(path,(int)p,true);
            if(b==null) return h;
            uint check=0x89abcdef;
            for(int i=4;i<b.Length;i+=4) check^=U(b,i);
            long size=new FileInfo(path).Length;
            h.Valid=check==U(b,0) && size>=2*p && size%p==0 && h.DatabaseId!="";
            // Keep time fields from the same verified page, even if a live source changes later.
            if(h.Valid)h.TimeFields=b.Take(252).ToArray();
            return h;
        }
    }

    public class Log {
        public string Path, Base, Extension, Signature;
        public uint Generation, Page;
        public Stamp Created;
        public bool Current, NameOK;
        static readonly Regex pattern=new Regex(@"^([A-Za-z0-9_]{3})([a-fA-F0-9]{5}|[a-fA-F0-9]{8})?\.(log|jtx)$",RegexOptions.IgnoreCase|RegexOptions.CultureInvariant);
        public static Log Parse(string file) {
            var m=pattern.Match(System.IO.Path.GetFileName(file));
            if(!m.Success) return null;
            byte[] b=Header.Read(file,4096,false);
            if(b==null || Header.U(b,4)==0 || Header.Sig(b,44)=="") return null;
            uint gen=Header.U(b,4),page=BitConverter.ToUInt16(b,14);
            bool active=m.Groups[2].Value.Length==0;
            return new Log { Path=file, Base=m.Groups[1].Value, Extension=m.Groups[3].Value,
                Signature=Header.Sig(b,44), Generation=gen, Page=page==0 ? 4096 : page, Current=active,
                Created=Stamp.Decode(b,16,"Generation "+gen+" created","ESE log header",file),
                NameOK=active || Convert.ToUInt32(m.Groups[2].Value,16)==gen };
        }
    }

    public class Plan {
        public string Prefix="", Folder="", Problem="", Checkpoint="", Generations="";
        public List<Log> Logs=new List<Log>();
        public bool AllowLossy=false;
        public static Plan Match(Header db, IEnumerable<Log> all, string dbDir) {
            var p=new Plan();
            if(!db.Valid) { p.Problem="Invalid database header checksum, length, page size or signature. Reacquire a complete copy."; return p; }
            if(db.State=="Clean Shutdown") {
                if(db.Min!=0 || db.Max!=0) p.Problem="Inconsistent clean header with required logs. Review the database manually.";
                return p;
            }
            if(db.State!="Dirty Shutdown") {p.Problem="Unsupported shutdown state. Inspect with the originating ESE version.";return p;}
            if(db.Signature=="") {p.Problem="Database has no log signature.";return p;}
            var groups=all.Where(l=>l.Signature==db.Signature)
              .GroupBy(l=>Path.Combine(Path.GetDirectoryName(l.Path),l.Base+"."+l.Extension),StringComparer.OrdinalIgnoreCase).ToList();
            var local=groups.Where(g=>String.Equals(Path.GetDirectoryName(g.Key),dbDir,StringComparison.OrdinalIgnoreCase)).ToList();
            if(local.Count>0) groups=local;
            if(groups.Count!=1) {
                p.Problem=groups.Count==0 ? "No matching log signature. Locate the original .log or .jtx set, or select a log folder." :
                    "Multiple matching streams. Specify a single, isolated log folder.";return p;
            }
            p.Logs=groups[0].OrderBy(l=>l.Generation).ToList();
            var first=p.Logs.First();
            p.Prefix=first.Base; p.Folder=Path.GetDirectoryName(first.Path);
            p.Generations=String.Join(", ",p.Logs.Select(l=>l.Generation+(l.Current?" (current)":"")));
            foreach(string ext in new[]{".chk",".jcp"}) {
                string cp=Path.Combine(p.Folder,p.Prefix+ext);
                if(!File.Exists(cp) || (File.GetAttributes(cp)&FileAttributes.ReparsePoint)!=0) continue;
                byte[] c=Header.Read(cp,48,false);
                if(c!=null && Header.Sig(c,20)==db.Signature) {p.Checkpoint=cp;break;}
            }
            if(p.Logs.Any(l=>!l.NameOK||l.Page!=db.Page)) p.Problem="Log filename or page size mismatch. Check original files.";
            else if(p.Logs.Select(l=>l.Generation).Distinct().Count()!=p.Logs.Count) p.Problem="Duplicate log generations. Isolate one stream.";
            else if(db.Min==0 || db.Max<db.Min) p.Problem="Unknown required log range. Review manually.";
            else {
                var current=p.Logs.Where(l=>l.Current).ToList();
                if(current.Count>1 || (current.Count==1 && current[0]!=p.Logs.Last())) {
                    p.Problem="Inconsistent current log ordering.";return p;
                }
                ulong next=db.Min;
                foreach(Log l in p.Logs.Where(l=>l.Generation>=db.Min)) {
                    if(l.Generation!=next) break;
                    next++;
                }
                if(next<=db.Max) p.Problem="Missing required generation "+next+" (0x"+next.ToString("X")+"). Reacquire the log set.";
                else if(next<=p.Logs.Last().Generation) p.Problem="Gap after required logs. Reacquire a continuous stream.";
                else if(current.Count==0) {
                    p.Problem="Current log absent. Reacquire it before soft recovery."; p.AllowLossy=true;
                }
            }
            return p;
        }
    }

    public class Catalog {
        public SortedDictionary<string,Header> Databases=new SortedDictionary<string,Header>(StringComparer.OrdinalIgnoreCase);
        public List<Log> Logs=new List<Log>();
        public List<string> Issues=new List<string>();
        public int Visited, SkippedLinks;
        public SortedSet<string> Sqlite=new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
        static readonly string[] extensions={".sqlite",".sqlite3",".db3",".sdb",".edb",".db",".dat",".mdb",".wdb",".dit",".jdb",".sdf",".dbx",".esedb",".ese",".db1",".db2",""};
        public void Scan(string root,bool deep,bool logsOnly,bool includeLogs,Action<string> status,Func<bool> stop,bool flat=false) {
            bool single=File.Exists(root);
            var pending=new Stack<string>();
            pending.Push(single?Path.GetDirectoryName(root):root);
            while(pending.Count>0) {
                string dir=pending.Pop();
                try {
                    foreach(var f in Directory.EnumerateFileSystemEntries(dir)) {
                        if(stop()) throw new OperationCanceledException();
                        try {
                            var a=File.GetAttributes(f);
                            if((a&FileAttributes.ReparsePoint)!=0){SkippedLinks++;continue;}
                            if((a&FileAttributes.Directory)!=0) {
                                if(!single && !logsOnly && !flat) pending.Push(f);
                                continue;
                            }
                            if(++Visited%2000==0) status("Checked "+Visited+" entries  |  "+Databases.Count+" ESE databases");
                            if(includeLogs) {
                                var l=Log.Parse(f);
                                if(l!=null) {Logs.Add(l); continue;}
                            }
                            if(logsOnly || (single && !String.Equals(f,root,StringComparison.OrdinalIgnoreCase))) continue;
                            if(!single && !deep && !extensions.Contains(Path.GetExtension(f).ToLowerInvariant())) continue;
                            var preamble=Header.Read(f,16,false);
                            if(preamble!=null && Encoding.ASCII.GetString(preamble)=="SQLite format 3\0") {
                                Sqlite.Add(f);
                                status("SQLite  |  "+f);
                                continue;
                            }
                            var h=preamble!=null && Header.U(preamble,4)==0x89abcdef ? Header.Inspect(f):null;
                            if(h!=null) {Databases.Add(f,h);status("Found "+f+"  |  "+h.State);}
                            else if(single || Path.GetFileName(f).Equals("SRUDB.dat",StringComparison.OrdinalIgnoreCase)
                                || Path.GetFileName(f).Equals("secedit.sdb",StringComparison.OrdinalIgnoreCase)
                                || Path.GetExtension(f).Equals(".edb",StringComparison.OrdinalIgnoreCase)
                                || Path.GetFileName(f).Equals("Windows.db",StringComparison.OrdinalIgnoreCase))
                                Issues.Add(f+"  |  No recognizable database header. Check format or truncation.");
                        } catch(Exception ex) { Issues.Add(f+"  |  "+ex.Message); }
                    }
                } catch(OperationCanceledException) {throw;}
                  catch(Exception ex) {Issues.Add(dir+"  |  "+ex.Message);}
            }
        }
    }
}
