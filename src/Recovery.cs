using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace EseTriage {
    public class Options {
        public string Source="", Output="", Mode="recover", Logs="", CaseId="", Confirmation="";
        public bool Deep, Snapshot, Known;
        // Empty selection means batch mode. A GUI selection also pins the ESE database ID.
        public Dictionary<string,string> Selected=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
        public bool Analysis {get {return Mode=="analyze"||Mode=="parse";}}
        public bool Risky {get {return Mode=="lossy" || Mode=="repair";}}
        public static string Normalize(string path) {
            if(String.IsNullOrWhiteSpace(path)) throw new ArgumentException("Choose an input and a separate output folder.");
            path=Path.GetFullPath(path);
            return path.Length>Path.GetPathRoot(path).Length ? path.TrimEnd(Path.DirectorySeparatorChar) : path;
        }
        static bool Inside(string path,string top) {
            return (path.TrimEnd(Path.DirectorySeparatorChar)+Path.DirectorySeparatorChar)
                .StartsWith(top.TrimEnd(Path.DirectorySeparatorChar)+Path.DirectorySeparatorChar,StringComparison.OrdinalIgnoreCase);
        }
        static void CheckPath(string path) {
            if(Path.DirectorySeparatorChar=='\\' && (path.StartsWith(@"\\") || path.IndexOf(':',2)>=0))
                throw new ArgumentException("Use local paths and drive-letter mounts. Device paths, alternate streams and UNC paths are unsupported.");
            for(string p=path;p!=null;p=Path.GetDirectoryName(p)) {
                if((File.Exists(p)||Directory.Exists(p)) && (File.GetAttributes(p)&FileAttributes.ReparsePoint)!=0)
                    throw new ArgumentException("Reparse point in path. Mount as a drive letter or choose a normal directory: "+p);
            }
        }
        public void Validate() {
            if(!new[]{"scan","recover","analyze","parse","lossy","repair"}.Contains(Mode)) throw new ArgumentException("Unknown mode.");
            Source=Normalize(Source);Output=Normalize(Output);
            CheckPath(Source);CheckPath(Output);
            bool single=File.Exists(Source);
            if(!single && !Directory.Exists(Source)) throw new IOException("Input unavailable: "+Source);
            if(Known && (single || Deep))throw new ArgumentException("Known locations requires a directory and cannot be combined with deep scanning.");
            if(Selected.Count>0) {
                if(Mode!="recover" && !Analysis)throw new ArgumentException("Use --select with recover, analyze or parse.");
                var resolved=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
                foreach(var entry in Selected) {
                    if(String.IsNullOrWhiteSpace(entry.Key))throw new ArgumentException("Empty selection.");
                    string path=Normalize(Path.Combine(Source,entry.Key));
                    if(!Inside(path,Source))throw new ArgumentException("Selection outside source: "+path);
                    resolved[path]=entry.Value;
                }
                Selected=resolved;
            }
            if(Inside(Output,single?Path.GetDirectoryName(Source):Source))
                throw new IOException("Place output outside the evidence directory. For a drive root, choose another drive.");
            if(Logs!="") {
                Logs=Normalize(Logs); CheckPath(Logs);
                if(!Directory.Exists(Logs)||Inside(Output,Logs)) throw new IOException("Select an existing separate log directory.");
            }
            if(Risky && (!single||Confirmation!="ACCEPT-DATA-LOSS"))
                throw new ArgumentException("Lossy recovery and hard repair require one database file and --confirm ACCEPT-DATA-LOSS.");
            if(Snapshot && (Logs!="" || Path.DirectorySeparatorChar!='\\'))
                throw new ArgumentException("Live snapshot requires Windows and logs within the input tree.");
        }
    }

    public class Artifact {
        public string Source, Name, ModifiedUtc, SHA256, SourceAfter, WorkAfter;
        public long Bytes;
        public static string Hash(string file) {
            using(var stream=new FileStream(file,FileMode.Open,FileAccess.Read,FileShare.Read))
            using(var sha=System.Security.Cryptography.SHA256.Create()) return BitConverter.ToString(sha.ComputeHash(stream)).Replace("-","");
        }
        public static Artifact Acquire(string path,string work) {
            string name=Path.GetFileName(path),target=Path.Combine(work,name);
            if((File.GetAttributes(path)&FileAttributes.ReparsePoint)!=0) throw new IOException("Input link rejected.");
            if(Regex.IsMatch(name,@"\.(dll|exe|com|bat|cmd|config|manifest|scr|cpl|ps1|ocx|sys)$",RegexOptions.IgnoreCase))
                throw new IOException("Unsafe executable filename. Acquire under an ESE database filename.");
            var a=new Artifact{Source=path,Name=name,ModifiedUtc=File.GetLastWriteTimeUtc(path).ToString("o")};
            using(var src=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read))
            using(var sha=System.Security.Cryptography.SHA256.Create()) {
                a.Bytes=src.Length;
                a.SHA256=BitConverter.ToString(sha.ComputeHash(src)).Replace("-","");
                src.Position=0;
                using(var dst=new FileStream(target,FileMode.CreateNew,FileAccess.Write,FileShare.None)) src.CopyTo(dst);
            }
            if(Hash(target)!=a.SHA256) throw new IOException("Copy digest mismatch. Recovery blocked.");
            return a;
        }
    }
    public class Item {
        public string Source, Work, Status="Pending", Note="", StartedUtc, EndedUtc;
        public Header Before, After;
        public Plan Stream;
        public List<Artifact> Files=new List<Artifact>();
        public bool Passed;
    }
    public interface IEngine {
        string Version {get;}
        void Run(string folder,string args);
    }
    public class Engine:IEngine {
        static string Tool {get { return Path.Combine(Environment.SystemDirectory,"esentutl.exe"); }}
        public string Version {get {return File.Exists(Tool)? FileVersionInfo.GetVersionInfo(Tool).FileVersion : "Unavailable";}}
        public static string Explain(int code) {
            switch(code) {
                case -514:case -1209:return "Incompatible ESE version. Retry a fresh copy in an isolated VM with a compatible Windows build.";
                case -528:case -543:case -550:return "Incomplete replay. Check current log, required generations and original filenames.";
                case -530:case -531:case -539:return "Signature mismatch. Reacquire logs and databases from the same snapshot.";
                case -501:return "Log corruption. Acquire another copy from the original snapshot.";
                case -546:return "Sector size differs. Try a compatible working volume.";
                case -1032:return "File in use or access denied. Close viewers and check permissions.";
                case -1811:return "File missing. Check for additional attached databases and renamed files.";
                default:return "Inspect engine.txt. Preserve the originals and retry only from a fresh copy.";
            }
        }
        public void Run(string folder,string args) {
            if(Path.DirectorySeparatorChar!='\\' || !File.Exists(Tool)) throw new IOException("Windows system esentutl.exe is required for recovery.");
            var psi=new ProcessStartInfo(Tool,args){UseShellExecute=false,WorkingDirectory=folder,
                CreateNoWindow=true,RedirectStandardOutput=true,RedirectStandardError=true};
            psi.EnvironmentVariables["TEMP"]=folder; psi.EnvironmentVariables["TMP"]=folder;
            string journal=Path.Combine(Path.GetDirectoryName(folder),"engine.txt");
            File.AppendAllText(journal,"\r\n"+DateTime.UtcNow.ToString("o")+"  "+Tool+" "+args+"\r\n");
            using(var proc=Process.Start(psi)) {
                var stdout=proc.StandardOutput.ReadToEndAsync();
                var stderr=proc.StandardError.ReadToEndAsync();
                proc.WaitForExit();
                string body=stdout.Result+"\r\n"+stderr.Result;
                File.AppendAllText(journal,body+"\r\nExit "+proc.ExitCode+"\r\n");
                if(proc.ExitCode!=0) {
                    int code=proc.ExitCode;
                    var m=Regex.Match(body,@"(?<!\d)-\d{3,5}\s*\(JET_");
                    if(m.Success) code=Int32.Parse(Regex.Match(m.Value,@"-\d+").Value);
                    throw new IOException("esentutl "+args+" failed ("+code+"). "+Explain(code));
                }
            }
        }
    }
    public partial class Job {
        public Options Options;
        public Catalog Catalog=new Catalog();
        public List<Item> Results=new List<Item>();
        public List<Finding> Findings=new List<Finding>();
        public ImageInfo Image=new ImageInfo();
        public Action<Finding> OnFinding;
        public string Root="", StartUtc, EndUtc, SnapshotId="", Machine=Environment.MachineName, Host=Environment.OSVersion.VersionString;
        public string Version="1.3.0", EngineVersion;
        public bool Cancelled;
        string snapshotRoot;
        string Original(string path) {
            if(String.IsNullOrEmpty(snapshotRoot) || String.IsNullOrEmpty(path) || !path.StartsWith(snapshotRoot,StringComparison.OrdinalIgnoreCase))return path;
            return Path.GetPathRoot(Options.Source)+path.Substring(snapshotRoot.Length);
        }
        public volatile bool Stop;
        internal IEngine Engine;
        internal Action<string> Say;
        public Job(Options opts,IEngine engine,Action<string> status){Options=opts;Engine=engine;Say=status;EngineVersion=engine.Version;}
        public static string Now(){return DateTime.UtcNow.ToString("o");}
        public int Run() {
            Options.Validate();StartUtc=Now();
            string id="ESE-"+DateTime.UtcNow.ToString("yyyyMMdd-HHmmss")+"-"+Guid.NewGuid().ToString("N").Substring(0,10);
            Root=Path.Combine(Options.Output,id);
            if(Directory.Exists(Root)) throw new IOException("Output collision.");
            Directory.CreateDirectory(Root);
            Say("Case folder  |  "+Root);
            Snapshot snapshot=null;
            string examined=null;
            try {
                string source=Options.Source;
                if(Options.Snapshot) {
                    Say("Creating a temporary VSS snapshot of the live volume...");
                    snapshot=new Snapshot(); source=snapshot.Open(source); SnapshotId=snapshot.Id; snapshotRoot=Path.GetPathRoot(source);
                    Say("Snapshot "+SnapshotId+"  |  "+source);
                }
                examined=source;
                Image=ImageInfo.Inspect(source);
                Image.HivePath=Original(Image.HivePath);
                Say("Image Windows  |  "+Image.Windows);
                if(Image.Note!="")Say(Image.Note);
                if(Options.Known) {
                    Say("Checking known system and profile locations...");
                    int found=0;
                    foreach(string dir in Locations.Find(source,Catalog,()=>Stop)) {
                        found++;
                        Catalog.Scan(dir,false,false,Options.Logs=="",Say,()=>Stop,true);
                    }
                    if(found==0)Catalog.Issues.Add("No known locations found. Select the Windows volume root or switch to a recursive scan.");
                } else Catalog.Scan(source,Options.Deep,false,Options.Logs=="",Say,()=>Stop);
                if(Options.Logs!="") Catalog.Scan(Options.Logs,false,true,true,Say,()=>Stop);
                var pending=new HashSet<string>(Options.Selected.Keys,StringComparer.OrdinalIgnoreCase);
                foreach(string path in Catalog.Sqlite) {
                    if(Stop)throw new OperationCanceledException();
                    try {
                        var f=Finding.Describe(path,null,Image);
                        if(Options.Analysis) {
                            string expected;
                            if(Options.Selected.Count>0 && !Options.Selected.TryGetValue(Original(path),out expected))
                                f.Status="Not selected";
                            else if(Options.Selected.TryGetValue(Original(path),out expected) && expected!="" && expected!="SQLite")
                                f.Status="Changed";
                            else {
                                pending.Remove(Original(path));
                                f.ItemId="S"+(Analyses.Count+1).ToString("D4");
                                Analyze(f,null);
                            }
                        }
                        Record(f);
                    } catch(Exception ex){Catalog.Issues.Add(path+" | "+ex.Message);}
                }
                foreach(var pair in Catalog.Databases) {
                    if(Stop) throw new OperationCanceledException();
                    string original=Original(pair.Key);
                    Finding f;
                    try{ f=Finding.Describe(pair.Key,pair.Value,Image); }
                    catch(Exception ex){Catalog.Issues.Add(pair.Key+" | "+ex.Message);continue;}
                    if(Options.Selected.Count>0) {
                        string expected;
                        if(!Options.Selected.TryGetValue(original,out expected)){
                            f.Status="Not selected";Record(f);continue;
                        }
                        pending.Remove(original);
                        if(expected!="" && expected!=pair.Value.DatabaseId) {
                            f.Status="Changed";f.Detail="Database identity changed after inventory. Scan again.";
                            Catalog.Issues.Add(original+" | "+f.Detail);Record(f);continue;
                        }
                    }
                    var item=new Item{Source=pair.Key, Before=pair.Value, StartedUtc=Now(),Work=(Results.Count+1).ToString("D4")};
                    Results.Add(item);
                    try { ProcessOne(item); }
                    catch(Exception e) {item.Status="Failed";item.Note=e.Message;item.Passed=false;}
                    finally {Finish(item);}
                    f.ItemId=item.Work; f.Status=item.Status;f.Detail=item.Note;f.AddLogs(item.Stream);
                    if(Options.Analysis)Analyze(f,item);
                    Record(f);
                    Say(item.Work+"  |  "+item.Status+"  |  "+item.Note);
                    File.AppendAllText(Path.Combine(Root,"activity.txt"),Now()+" "+item.Work+" "+item.Status+" "+item.Source+"\r\n");
                }
                foreach(var path in pending)Catalog.Issues.Add("Selected database missing or changed: "+path);
            } catch(OperationCanceledException){Cancelled=true;Say("Stopped. Partial results retained.");}
              catch(Exception ex){Catalog.Issues.Add("Run failed: "+ex.Message);Say(ex.Message);}
            finally {
                if(Stop)Cancelled=true;
                try {
                    if(Cancelled)PreserveInventory();
                    CheckLocations(examined);
                } catch(Exception e){Catalog.Issues.Add("Inventory summary: "+e.Message);}
                if(snapshotRoot!=null) {
                    foreach(var l in Catalog.Logs)l.Path=Original(l.Path);
                    for(int i=0;i<Catalog.Issues.Count;i++)Catalog.Issues[i]=Original(Catalog.Issues[i]);
                }
                if(snapshot!=null) try{snapshot.Dispose();}catch(Exception e){Catalog.Issues.Add("Snapshot cleanup: "+e.Message);Say(e.Message);}
                CleanupReader();
                EndUtc=Now();Reports.Save(this);
            }
            Say("SQLite detections  |  "+Catalog.Sqlite.Count);
            Say(String.Format("{0} ESE database(s)  |  {1} passed  |  {2} scan issues",Results.Count,Results.Count(x=>x.Passed),Catalog.Issues.Count));
            foreach(var issue in Catalog.Issues)Say("Review  |  "+issue);
            Say("Report  |  "+Path.Combine(Root,"report.html"));
            if(Options.Analysis)Say("Analysis  |  "+Path.Combine(Root,"analysis.txt"));
            bool empty=Options.Analysis?Analyses.Count==0:Options.Mode=="scan"?Findings.Count==0:Results.Count==0;
            return Cancelled?3:empty||Analyses.Any(a=>a.Status!="Parsed")||Results.Any(r=>!r.Passed)||Catalog.Issues.Count>0?2:0;
        }
        void Record(Finding f) {
            f.Source=Original(f.Source);
            f.Sidecars=f.Sidecars.Select(Original).ToList();
            foreach(var stamp in f.Events)stamp.File=Original(stamp.File);
            Findings.Add(f);
            if(OnFinding!=null)OnFinding(f);
        }
        void ProcessOne(Item x) {
            var h=x.Before;
            if(Environment.OSVersion.Platform==PlatformID.Win32NT && Options.Mode!="scan" && Path.Combine(Root,x.Work,"work",Path.GetFileName(x.Source)).Length>=250)
                throw new IOException("Working path too long for Windows ESE. Choose a shorter output path.");
            var plan=x.Stream=Plan.Match(h,Catalog.Logs,Path.GetDirectoryName(x.Source));
            Say(x.Work+"  |  "+x.Source+"  |  "+h.State+"  |  "+h.Page+" bytes  |  "+plan.Prefix+"  "+plan.Generations);
            if(Options.Mode=="scan") {
                x.Status=plan.Problem!=""?"Review":h.State=="Clean Shutdown"?"Clean header":"Ready";
                x.Note=plan.Problem!=""?plan.Problem:"Header inspection only. No replay performed.";
                x.Passed=plan.Problem=="";return;
            }
            string folder=Path.Combine(Root,x.Work,"work");
            Directory.CreateDirectory(folder);
            string file=Path.GetFileName(x.Source), copy=Path.Combine(folder,file);
            Say("Hashing and verifying the database copy...");
            x.Files.Add(Artifact.Acquire(x.Source,folder));
            var hc=Header.Inspect(copy);
            if(hc==null || hc.State!=h.State || hc.DatabaseId!=h.DatabaseId || hc.Signature!=h.Signature ||
                hc.Min!=h.Min || hc.Max!=h.Max || hc.Page!=h.Page || hc.Valid!=h.Valid)
                throw new IOException("Header changed after discovery. Acquire a consistent snapshot.");
            if(Options.Mode=="parse" && h.Valid) {
                x.Passed=true;x.Status="Read-only copy";x.Note="No log replay. Database state unchanged.";return;
            }
            if(!h.Valid || (h.State=="Clean Shutdown" && plan.Problem!="") || (plan.Problem!="" && Options.Mode!="repair" && !(Options.Mode=="lossy"&&plan.AllowLossy))) {
                x.Status="Blocked";x.Note=plan.Problem;return;
            }
            string quoted="\".\\"+file+"\"";
            Engine.Run(folder,"/mh "+quoted);
            if(h.State=="Clean Shutdown") {
                x.Status="Already clean";x.Note="Verified header. No replay or repair.";x.Passed=true;return;
            }
            if(Options.Mode=="repair") {
                Say("Hard repair requested. Review any confirmation from Windows.");
                Engine.Run(folder,"/p "+quoted);
            } else {
                foreach(var l in plan.Logs) {
                    var a=Artifact.Acquire(l.Path,folder);x.Files.Add(a);
                    var check=Log.Parse(Path.Combine(folder,a.Name));
                    if(check==null||check.Generation!=l.Generation||check.Signature!=h.Signature||check.Page!=h.Page)
                        throw new IOException("Log changed after discovery. Use a snapshot.");
                }
                if(plan.Checkpoint!="") {
                    var cp=Artifact.Acquire(plan.Checkpoint,folder);x.Files.Add(cp);
                    if(Header.Sig(Header.Read(Path.Combine(folder,cp.Name),48,false),20)!=h.Signature)
                        throw new IOException("Checkpoint changed after discovery.");
                }
                Say("Validating "+plan.Logs.Count+" log(s) with Windows ESE...");
                foreach(var l in plan.Logs) Engine.Run(folder,"/ml \""+Path.GetFileName(l.Path)+"\"");
                Say("Replaying "+plan.Prefix+" on the copy...");
                Engine.Run(folder,"/r "+plan.Prefix+" /d"+(Options.Mode=="lossy"?" /a":""));
            }
            Engine.Run(folder,"/mh "+quoted);
            var after=Header.Inspect(copy);
            if(after==null || !after.Valid || after.State!="Clean Shutdown" || after.Min!=0 || after.Max!=0 ||
                (Options.Mode!="repair" && after.DatabaseId!=h.DatabaseId))
                throw new IOException("Post-check failed. Expected a valid clean database, no required logs and matching identity after replay.");
            x.Passed=true;
            x.Status=Options.Mode=="repair"?"Hard repaired":Options.Mode=="lossy"?"Lossy recovery":"Recovered";
            x.Note=Options.Risky?"Data loss possible. Treat as a separate derivative.":"Clean Shutdown verified after soft recovery.";
        }
        void Finish(Item x) {
            string folder=Path.Combine(Root,x.Work,"work");
            foreach(var a in x.Files) {
                try {
                    string path=Path.Combine(folder,a.Name);
                    a.WorkAfter=File.Exists(path)?Artifact.Hash(path):"Absent after engine run";
                    if(a==x.Files[0]) {
                        x.After=Header.Inspect(path);
                        if(x.Passed && (x.After==null||!x.After.Valid||(Options.Mode!="parse" && x.After.State!="Clean Shutdown")||
                          ((x.Status=="Already clean" || Options.Mode=="parse") && a.WorkAfter!=a.SHA256))) throw new IOException("Final database verification failed.");
                    }
                    a.SourceAfter=Artifact.Hash(a.Source);
                    if(a.SHA256!=a.SourceAfter) throw new IOException("Source changed. Reacquire from a snapshot.");
                } catch(Exception e) {x.Status="Unverified";x.Note+=" "+e.Message;x.Passed=false;}
            }
            // Store the original volume path, since the temporary VSS mapping is removed.
            x.Source=Original(x.Source);
            foreach(var a in x.Files)a.Source=Original(a.Source);
            if(x.Stream!=null) {
                x.Stream.Folder=Original(x.Stream.Folder);
                x.Stream.Checkpoint=Original(x.Stream.Checkpoint);
            }
            x.EndedUtc=Now();
        }
    }
}
