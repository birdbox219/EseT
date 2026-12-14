using System;
using System.IO;
using System.Collections.Generic;
using System.Linq;
using EseTriage;

class Tests {
    static int n;
    static void Assert(bool ok,string label) {
        if(!ok) throw new Exception("FAILED: "+label);
        Console.WriteLine("PASS "+label); n++;
    }
    static void U(byte[] b,int off,uint v) { Array.Copy(BitConverter.GetBytes(v),0,b,off,4); }
    static void DB(string f,bool clean) {
        var b=new byte[65536];
        U(b,4,0x89abcdef); U(b,8,0x620); U(b,24,99); U(b,52,clean?3u:2u);U(b,108,55);U(b,236,32768);
        U(b,296,clean?0u:14u);U(b,300,clean?0u:14u);U(b,667,1);
        uint check=0x89abcdef; for(int i=4;i<32768;i+=4)check^=BitConverter.ToUInt32(b,i);
        U(b,0,check);File.WriteAllBytes(f,b);
    }
    static Log MakeLog(string f,uint gen,uint sig) {
        var b=new byte[4096]; U(b,4,gen);U(b,14,32768);U(b,44,sig);
        File.WriteAllBytes(f,b);return Log.Parse(f);
    }
    class Simulated:IEngine {
        public string Version {get{return "test";}}
        public List<string> Calls=new List<string>();
        public bool Change=true;
        public void Run(string folder,string args) {
            Calls.Add(args);
            if(Change && (args.StartsWith("/r ")||args.StartsWith("/p ")))DB(Path.Combine(folder,"Windows.edb"),true);
        }
    }
    static bool Rejected(Options opts) {
        try {opts.Validate();return false;}catch{return true;}
    }
    static void Main() {
        var root=Path.Combine(Path.GetTempPath(),Guid.NewGuid().ToString("N"));
        string src=Path.Combine(root,"input"),dest=Path.Combine(root,"results");
        Directory.CreateDirectory(src);
        string db=Path.Combine(src,"Windows.edb"); DB(db,false);
        var header=Header.Inspect(db);
        Assert(header.Valid && header.Min==14 && header.Max==14 && header.Page==32768,"32 KiB dirty header");
        var l=MakeLog(Path.Combine(src,"MSS.log"),14,55);
        var old=MakeLog(Path.Combine(src,"MSS0000D.log"),13,55);
        var wrong=MakeLog(Path.Combine(src,"edb.log"),14,73);
        Assert(Plan.Match(header,new[]{l,old,wrong},src).Prefix=="MSS","MSS over unrelated edb");
        Assert(Plan.Match(header,new[]{old,wrong},src).Problem.Contains("14"),"missing generation");
        Assert(Plan.Match(header,new[]{l,l},src).Problem.Contains("Duplicate"),"duplicate generations");
        Assert(Plan.Match(header,new[]{wrong},src).Logs.Count==0,"foreign signature");
        Assert(Rejected(new Options{Source=src,Output=Path.Combine(src,"out")}),"output inside evidence");
        Assert(Rejected(new Options{Source=db,Output=dest,Mode="repair"}),"no implicit hard repair");
        Assert(Rejected(new Options{Source=src,Output=dest,Mode="lossy",Confirmation="ACCEPT-DATA-LOSS"}),"no batch lossy mode");
        string before=Artifact.Hash(db);
        var opts=new Options{Source=src,Output=dest,CaseId="=1+2<script>"};
        var engine=new Simulated();var job=new Job(opts,engine,s=>{});
        Assert(job.Run()==0 && job.Results[0].Status=="Recovered","soft replay orchestration");
        Assert(engine.Calls.Contains("/r MSS /d") && engine.Calls.Count==5,"logs checked and recovery confined");
        Assert(job.Results[0].Files.Count==3 && Artifact.Hash(db)==before,"only matching inputs copied, original unchanged");
        Assert(!File.ReadAllText(Path.Combine(job.Root,"report.html")).Contains("<script>"),"HTML escaped");
        Assert(File.ReadAllText(Path.Combine(job.Root,"databases.csv")).Contains("'=1+2"),"formula escaped");
        engine.Change=false;
        Assert(new Job(opts,engine,s=>{}).Run()==2,"zero exit with dirty header rejected");
        engine.Change=true;
        string archive=Path.Combine(src,"MSS0000E.log");File.Move(l.Path,archive);
        engine.Calls.Clear();
        Assert(new Job(opts,engine,s=>{}).Run()==2 && engine.Calls.Count==0,"current log missing blocks default");
        opts.Source=db;opts.Mode="lossy";opts.Confirmation="ACCEPT-DATA-LOSS";
        Assert(new Job(opts,engine,s=>{}).Run()==0 && engine.Calls.Contains("/r MSS /d /a"),"explicit lossy mode");
        opts.Mode="repair";
        Assert(new Job(opts,engine,s=>{}).Run()==0 && engine.Calls.Last().StartsWith("/mh"),"hard repair post-check");
        DB(db,true);opts.Mode="recover";engine.Calls.Clear();
        Assert(new Job(opts,engine,s=>{}).Run()==0 && engine.Calls.Count==1,"clean file bypasses replay");
        string alt=Path.Combine(src,"index.weird");File.Copy(db,alt);
        var cat=new Catalog();cat.Scan(src,true,false,true,s=>{},()=>false);
        Assert(cat.Databases.Count==2,"extension-independent scan");
        var corrupt=File.ReadAllBytes(db);corrupt[0]^=4;File.WriteAllBytes(db,corrupt);
        Assert(!Header.Inspect(db).Valid,"bad checksum");
        string sqlite=Path.Combine(src,"Windows.db");
        File.WriteAllBytes(sqlite,System.Text.Encoding.ASCII.GetBytes("SQLite format 3\0"));
        var inspect=new Catalog();inspect.Scan(sqlite,false,false,true,s=>{},()=>false);
        Assert(inspect.Databases.Count==0 && inspect.Sqlite.Contains(sqlite) && inspect.Issues.Count==0,"SQLite index detected separately");
        var wrongName=MakeLog(Path.Combine(src,"V010000D.log"),14,55);
        Assert(Plan.Match(header,new[]{wrongName},src).Problem.Contains("mismatch"),"misnamed archive");
        var stream=MakeLog(Path.Combine(src,"V01.jtx"),14,55);
        Assert(Plan.Match(header,new[]{stream},src).Problem=="","JTX current file");
        Assert(Plan.Match(header,new[]{stream,l},src).Problem.Contains("Multiple"),"ambiguous stream");
        stream.Page=4096;
        Assert(Plan.Match(header,new[]{stream},src).Problem.Contains("mismatch"),"page size mismatch");
        string cp=Path.Combine(src,"MSS.chk");
        var bytes=new byte[8192];U(bytes,20,73);File.WriteAllBytes(cp,bytes);
        Assert(Plan.Match(header,new[]{l},src).Checkpoint=="","unrelated checkpoint excluded");
        U(bytes,20,55);File.WriteAllBytes(cp,bytes);
        Assert(Plan.Match(header,new[]{l},src).Checkpoint==cp,"matching checkpoint");
        var evidence=Path.Combine(root,"Users","Examiner","image");
        var web=Path.Combine(evidence,"Users","Lab","AppData","Local","Microsoft","Windows","WebCache");
        var sru=Path.Combine(evidence,"Windows","System32","sru");
        var moz=Path.Combine(evidence,"Users","Lab","AppData","Roaming","Mozilla","Firefox","Profiles","a.default");
        foreach(var dir in new[]{web,sru,moz})Directory.CreateDirectory(dir);
        var srudb=Path.Combine(sru,"SRUDB.dat");var places=Path.Combine(moz,"places.sqlite");
        DB(srudb,true);DB(Path.Combine(web,"WebCacheV01.dat"),true);DB(Path.Combine(evidence,"Outside.edb"),true);
        File.Copy(sqlite,places);File.WriteAllText(places+"-wal","fixture");
        var inventory=new Job(new Options{Source=evidence,Output=dest,Known=true,Mode="scan"},engine,s=>{});
        Assert(inventory.Run()==0 && inventory.Results.Count==2 && inventory.Findings.Count==3,"known location scope excludes unrelated directories");
        Assert(inventory.Coverage.Single(c=>c.Artifact=="SRUM").Status=="Clean header","SRUM explicitly visible in system coverage");
        Job stopped=null;
        stopped=new Job(new Options{Source=evidence,Output=dest,Known=true,Mode="scan"},engine,line=>{
            if(line.Contains("SRUDB.dat"))stopped.Stop=true;
        });
        Assert(stopped.Run()==3 && stopped.Findings.Any(f=>f.Kind=="SRUM" && f.Status=="Incomplete") &&
            stopped.Results.Count==0 && File.ReadAllText(Path.Combine(stopped.Root,"artifacts.csv")).Contains("SRUDB.dat"),"cancelled discovery retains partial inventory without replay");
        using(var locked=File.Open(srudb,FileMode.Open,FileAccess.Read,FileShare.None)) {
            var lockedScan=new Job(new Options{Source=evidence,Output=dest,Known=true,Mode="scan"},engine,s=>{});
            Assert(lockedScan.Run()==2 && lockedScan.Coverage.Any(c=>c.Artifact=="SRUM" && c.Status.Contains("Inaccessible"))
                && File.ReadAllText(Path.Combine(lockedScan.Root,"issues.txt")).Contains("SRUDB.dat"),"locked SRUM path reported, not silently missed");
        }
        var firefox=inventory.Findings.Single(f=>f.Kind=="Firefox Places");
        Assert(firefox.Sidecars.Count==1 && firefox.Profile=="Lab" && firefox.Sid=="" && !firefox.Eligible,"SQLite sidecars and non-attributed profile");
        Assert(inventory.Findings.Any(f=>f.Kind=="SRUM" && f.Parser.Contains("SrumECmd")) &&
               inventory.Findings.Any(f=>f.Kind=="WebCache" && f.Profile=="Lab"),"artifact classification and recommendations");
        Assert(File.ReadAllText(Path.Combine(inventory.Root,"timeline.csv")).Contains("places.sqlite-wal") &&
               File.ReadAllText(Path.Combine(inventory.Root,"SHA256SUMS.txt")).Contains("artifacts.csv"),"timeline and report hashes");
        var subset=new Options{Source=evidence,Output=dest,Known=true};
        subset.Selected.Add(Path.Combine("Windows","System32","sru","SRUDB.dat"),"");
        engine.Calls.Clear();
        var selected=new Job(subset,engine,s=>{});
        Assert(selected.Run()==0 && engine.Calls.Count==1 && selected.Results.Single().Source==srudb &&
               selected.Findings.Count(f=>f.Status=="Not selected")==1 && !Directory.Exists(Path.Combine(selected.Root,"0002")),"only selected ESE copied");
        engine.Calls.Clear();
        subset.Selected[srudb]="DifferentIdentity";
        Assert(new Job(subset,engine,s=>{}).Run()==2 && engine.Calls.Count==0,"selection identity mismatch blocked");
        subset.Selected.Clear();subset.Selected[places]="";
        Assert(new Job(subset,engine,s=>{}).Run()==2 && engine.Calls.Count==0,"SQLite selection cannot invoke ESE");
        subset.Selected.Clear();subset.Selected[Path.Combine("..","escape.edb")]="";
        Assert(Rejected(subset),"selection cannot escape root");
        Assert(Rejected(new Options{Source=evidence,Output=dest,Known=true,Deep=true}),"mutually exclusive scopes");
        var time=new byte[]{3,2,1,31,12,124,3,0};
        Assert(Stamp.Decode(time,0,"","","").Time=="2024-12-31T01:02:03.0010000Z","UTC LOGTIME and milliseconds");
        time[6]=0;
        Assert(!Stamp.Decode(time,0,"","","").Time.EndsWith("Z"),"local ESE time has no invented UTC offset");
        time[4]=13;Assert(Stamp.Decode(time,0,"","","")==null,"invalid calendar fields ignored");
        var config=Path.Combine(evidence,"Windows","System32","config");Directory.CreateDirectory(config);
        File.WriteAllText(Path.Combine(config,"SOFTWARE"),"truncated");
        var broken=ImageInfo.Inspect(evidence);
        Assert(broken.Windows=="Unknown" && broken.Note.Length>0,"malformed hive handled");
        var one=new Job(new Options{Source=places,Output=dest,Mode="scan"},engine,s=>{});
        Assert(one.Run()==0 && one.Findings.Single().Profile=="" && one.Findings.Single().Sid=="","direct files never inherit examiner profile paths");
        var users=new Job(new Options{Source=Path.Combine(evidence,"Users"),Output=dest,Mode="scan"},engine,s=>{});
        Assert(users.Run()==0 && users.Findings.All(f=>f.Profile=="Lab"),"Users-root scan ignores the outer examiner path");
        Assert(inventory.Findings.Single(f=>f.Kind=="SRUM").Profile=="","system artifact has no examiner profile");
        Console.WriteLine(n+" checks passed");
        Directory.Delete(root,true);
    }
}
