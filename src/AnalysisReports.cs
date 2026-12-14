using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Collections.Generic;

namespace EseTriage {
    static partial class Reports {
        // The reader emits a single physical CSV line per event, with ISO time and basis first.
        // Sort in chunks to limit memory even when several databases produce millions of events.
        sealed class Timeline {
            readonly List<string> chunk=new List<string>(),runs=new List<string>();
            readonly string root;
            int serial;
            public Timeline(string folder){root=folder;}
            string Next(){return Path.Combine(root,"timeline-"+(++serial)+".tmp");}
            public void Add(string line) {
                int end=line.IndexOf("\",\"",StringComparison.Ordinal);
                if(end<1)throw new IOException("Invalid event timestamp.");
                chunk.Add((line.IndexOf("\",\"UTC\",",StringComparison.Ordinal)==end?"0":"1")+line);
                if(chunk.Count>=16000)Flush();
            }
            void Flush() {
                if(chunk.Count==0)return;
                chunk.Sort(StringComparer.Ordinal);
                var name=Next();
                File.WriteAllLines(name,chunk,Encoding.UTF8);chunk.Clear();
                runs.Add(name);
            }
            string Merge(string left,string right) {
                var path=Next();
                using(var a=File.OpenText(left))
                using(var b=File.OpenText(right))
                using(var dest=new StreamWriter(path,false,Encoding.UTF8)) {
                    string x=a.ReadLine(),y=b.ReadLine();
                    while(x!=null || y!=null) {
                        if(y==null || (x!=null && String.CompareOrdinal(x,y)<=0)){dest.WriteLine(x);x=a.ReadLine();}
                        else {dest.WriteLine(y);y=b.ReadLine();}
                    }
                }
                File.Delete(left);File.Delete(right);
                return path;
            }
            public void Save() {
                Flush();
                var queue=new Queue<string>(runs);
                while(queue.Count>1)queue.Enqueue(Merge(queue.Dequeue(),queue.Dequeue()));
                using(var w=new StreamWriter(Path.Combine(root,"unified-timeline.csv"),false,Encoding.UTF8)) {
                    Row(w,"Time","TimeBasis","Event","Dataset","RecordNumber","Precision","Context","Origin","SourceFile","ByteOffset","Item","Database","Artifact","Family","Profile","SID","Case","AnalysisStatus");
                    if(queue.Count==0)return;
                    foreach(string line in File.ReadLines(queue.Peek()))w.WriteLine(line.Substring(1));
                }
                File.Delete(queue.Dequeue());
            }
        }
        static string Line(params object[] cells) {
            return String.Join(",",cells.Select(Field)).Replace('\r',' ').Replace('\n',' ');
        }
        static void AnalysisReport(Job j) {
            Job.Extract("Notices",Path.Combine(j.Root,"THIRD_PARTY_NOTICES.txt"));
            using(var csv=new StreamWriter(Path.Combine(j.Root,"analysis.csv"),false,Encoding.UTF8))
            using(var txt=new StreamWriter(Path.Combine(j.Root,"analysis.txt"),false,Encoding.UTF8)) {
                Row(csv,"Item","Artifact","Database","ParserInputState","Status","Rows","Events","Warnings","Notes");
                txt.WriteLine("EseTriage "+j.Version+" | "+j.Options.Mode+" | "+j.Options.CaseId);
                txt.WriteLine(j.Cancelled?"Stopped. Partial results only.":"See analysis.csv for the original paths and parser input state.");
                txt.WriteLine("Only completed exports are in parsed folders. Disregard partial folders. Review warnings in each Summary.txt.");
                txt.WriteLine("unified-timeline.csv includes inventory metadata. Record numbers start at 1 after the CSV header. Unknown local offsets sort last.");
                txt.WriteLine("Profile association alone cannot identify an actor. Verify records against the acquired files.");
                foreach(var a in j.Analyses) {
                    Row(csv,a.Item,a.Kind,a.Source,a.InputState,a.Status,a.Rows,a.Events,a.Warnings,a.Note);
                    txt.WriteLine(a.Item+" | "+a.Kind+" | "+a.InputState+" | "+a.Status+" | "+a.Note);
                }
                foreach(string issue in j.Catalog.Issues)txt.WriteLine("Review | "+issue);
            }
            var timeline=new Timeline(j.Root);
            var exports=j.Analyses.Where(a=>a.Exported).ToDictionary(a=>a.Item);
            foreach(var f in j.Findings) {
                string suffix=","+Line(f.ItemId,f.Source,f.Kind,f.Family,f.Profile,f.Sid,j.Options.CaseId,f.Status);
                foreach(var t in f.Events)
                    timeline.Add(Line(t.Time,t.Zone,t.Event,"","","","",t.Origin,t.File,t.Offset<0?"":t.Offset.ToString())+suffix);
                AnalysisResult result;
                if(!exports.TryGetValue(f.ItemId,out result))continue;
                long count=0;
                string origin=","+Line("Database record",f.Source,"")+suffix;
                foreach(string line in File.ReadLines(Path.Combine(j.Root,f.ItemId,"parsed","Events.csv")).Skip(1)) {
                    timeline.Add(line+origin);count++;
                }
                if(count!=result.Events)throw new IOException("Event count mismatch for "+f.ItemId);
            }
            timeline.Save();
        }
        static IEnumerable<string> Exports(Job j) {
            if(!j.Options.Analysis)yield break;
            yield return "analysis.csv";yield return "analysis.txt";
            yield return "unified-timeline.csv";yield return "THIRD_PARTY_NOTICES.txt";
            foreach(var a in j.Analyses.Where(a=>a.Exported)) {
                string rel=Path.Combine(a.Item,"parsed");
                foreach(string p in Directory.GetFiles(Path.Combine(j.Root,rel)).OrderBy(s=>s,StringComparer.Ordinal))
                    yield return Path.Combine(rel,Path.GetFileName(p));
            }
        }
    }
}
