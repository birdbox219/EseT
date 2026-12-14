using System;
using System.IO;
using System.Text;
using System.Diagnostics;
using System.Linq;
using System.Collections.Generic;

namespace EseTriage {
    public class AnalysisResult {
        public string Item, Source, Kind, InputState, Status="Blocked", Note="";
        public long Rows, Events, Warnings;
        public bool Exported;
        // ESE acquisition hashes are already in Results.
        public List<Artifact> SQLiteFiles=new List<Artifact>();
    }

    public partial class Job {
        public List<AnalysisResult> Analyses=new List<AnalysisResult>();
        string reader;
        FileStream readerLock;
        internal static void Extract(string resource,string path) {
            using(var input=typeof(Job).Assembly.GetManifestResourceStream("EseTriage."+resource)) {
                if(input==null)throw new IOException("Missing bundled "+resource);
                using(var output=new FileStream(path,FileMode.CreateNew,FileAccess.Write,FileShare.None))
                    input.CopyTo(output);
            }
        }
        string PrepareReader() {
            if(readerLock!=null)return reader;
            string temp=Path.Combine(Path.GetTempPath(),"EseTriage-"+Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(temp);
            reader=Path.Combine(temp,"reader.exe");
            Extract("Reader",reader);
            using(var sha=System.Security.Cryptography.SHA256.Create())
            using(var input=typeof(Job).Assembly.GetManifestResourceStream("EseTriage.Reader")) {
                var locked=File.Open(reader,FileMode.Open,FileAccess.Read,FileShare.Read);
                try {
                    if(!sha.ComputeHash(input).SequenceEqual(sha.ComputeHash(locked)))
                        throw new IOException("Bundled reader verification failed.");
                    readerLock=locked;
                } catch {locked.Dispose();throw;}
            }
            return reader;
        }
        void CleanupReader() {
            if(reader==null)return;
            if(readerLock!=null)readerLock.Dispose();
            try {File.Delete(reader);Directory.Delete(Path.GetDirectoryName(reader));}
            catch(Exception e){Catalog.Issues.Add("Reader cleanup: "+e.Message);}
        }
        void RunReader(AnalysisResult a,string database,string wal,string output) {
            if(Stop)throw new OperationCanceledException();
            var args=new[]{database,wal,output,a.Kind};
            var psi=new ProcessStartInfo(PrepareReader(),String.Join(" ",args.Select(s=>"\""+s+"\""))){
                UseShellExecute=false,WorkingDirectory=Path.GetDirectoryName(reader),CreateNoWindow=true,
                RedirectStandardOutput=true,RedirectStandardError=true,StandardErrorEncoding=Encoding.UTF8};
            using(var child=Process.Start(psi)) {
                var stdout=child.StandardOutput.ReadToEndAsync();
                var stderr=child.StandardError.ReadToEndAsync();
                while(!child.WaitForExit(200)) {
                    if(!Stop)continue;
                    try{child.Kill();}catch(InvalidOperationException){}
                    child.WaitForExit();
                    throw new OperationCanceledException();
                }
                if(child.ExitCode!=0)throw new IOException("Reader exit "+child.ExitCode+" "+stderr.Result.Trim());
                var counts=stdout.Result.Trim().Split(' ');
                if(counts.Length!=3 || !Int64.TryParse(counts[0],out a.Rows) || !Int64.TryParse(counts[1],out a.Events)
                    || !Int64.TryParse(counts[2],out a.Warnings))throw new IOException("Reader did not confirm output.");
            }
        }
        static void CheckSidecars(Finding f) {
            foreach(string ext in new[]{"-wal","-shm","-journal"}) {
                string p=f.Source+ext;
                bool exists=true;
                try {
                    if((File.GetAttributes(p)&(FileAttributes.Directory|FileAttributes.ReparsePoint))!=0)
                        throw new IOException("Unsafe SQLite sidecar: "+p);
                } catch(FileNotFoundException){exists=false;}
                if(exists!=f.Sidecars.Contains(p))throw new IOException("SQLite sidecars changed. Reacquire a snapshot.");
            }
        }
        static string AcquireSqlite(Finding f,AnalysisResult a,string folder) {
            Directory.CreateDirectory(folder);
            CheckSidecars(f);
            foreach(string path in new[]{f.Source}.Concat(f.Sidecars))
                a.SQLiteFiles.Add(Artifact.Acquire(path,folder));
            string wal="-";
            foreach(var file in a.SQLiteFiles) {
                string path=Path.Combine(folder,file.Name);
                file.SourceAfter=Artifact.Hash(file.Source);
                file.WorkAfter=Artifact.Hash(path);
                if(file.SHA256!=file.SourceAfter || file.SHA256!=file.WorkAfter)
                    throw new IOException("SQLite files changed. Acquire from a consistent snapshot.");
                if(file.Source==f.Source+"-wal")wal=path;
                if(file.Source==f.Source+"-journal" && file.Bytes>0 && Header.Read(path,(int)Math.Min(8,file.Bytes),false).Any(b=>b!=0))
                    throw new IOException("Possible active SQLite rollback journal. Preserved without interpreting the database.");
            }
            CheckSidecars(f);
            if(Encoding.ASCII.GetString(Header.Read(Path.Combine(folder,a.SQLiteFiles[0].Name),16,false))!="SQLite format 3\0")
                throw new IOException("SQLite signature changed after discovery.");
            return wal;
        }
        void Analyze(Finding f,Item ese) {
            var a=new AnalysisResult{Item=f.ItemId,Kind=f.Kind,Source=Original(f.Source),
                InputState=ese!=null && ese.After!=null?ese.After.State:f.State};
            Analyses.Add(a);
            string dir=Path.Combine(Root,a.Item),work=Path.Combine(dir,"work"),partial=Path.Combine(dir,"partial");
            try {
                if(ese!=null && !ese.Passed) {a.Note=ese.Status+" | "+ese.Note;return;}
                Say(a.Item+"  |  Reading "+f.Kind+"  |  "+a.Source);
                string wal=ese==null?AcquireSqlite(f,a,work):"-";
                var files=ese==null?a.SQLiteFiles:ese.Files.Take(1).ToList();
                string db=Path.Combine(work,files[0].Name);
                Directory.CreateDirectory(partial);
                a.Status="Failed";
                try {RunReader(a,db,wal,partial);}
                finally {
                    foreach(var file in files) {
                        string after=Artifact.Hash(Path.Combine(work,file.Name));
                        if(after!=file.WorkAfter) {
                            file.WorkAfter=after;
                            throw new IOException("Working copy changed during parsing. Discard partial results.");
                        }
                    }
                }
                if(ese!=null && a.InputState!="Clean Shutdown") {
                    if(!File.ReadLines(Path.Combine(partial,"Summary.txt")).Any(line=>line.StartsWith("Review: dirty shutdown",StringComparison.OrdinalIgnoreCase)))a.Warnings++;
                    File.AppendAllText(Path.Combine(partial,"Summary.txt"),"Host warning: ESE state "+a.InputState+". No replay. Records may be incomplete or inconsistent.\r\n");
                }
                Directory.Move(partial,Path.Combine(dir,"parsed"));
                a.Exported=true;a.Status=a.Warnings==0?"Parsed":"Review";
                a.Note=a.Rows+" rows, "+a.Events+" events, "+a.Warnings+" warnings. See "+a.Item+@"\parsed\Summary.txt";
            } catch(OperationCanceledException){Cancelled=true;a.Status="Stopped";a.Note="Incomplete export.";}
              catch(Exception e){a.Note=e.Message;}
            finally {
                foreach(var file in a.SQLiteFiles)file.Source=Original(file.Source);
                if(ese==null || ese.Passed) {f.Status=a.Status;f.Detail=a.Note;}
                Say(a.Item+"  |  "+a.Status+"  |  "+a.Note);
            }
        }
    }
}
