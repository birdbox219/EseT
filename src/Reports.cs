using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;
using System.Web.Script.Serialization;

namespace EseTriage {
    static partial class Reports {
        static string H(object x){return WebUtility.HtmlEncode(Convert.ToString(x));}
        static string Field(object x) {
            string s=Convert.ToString(x)??"";
            if(s.TrimStart().Length>0 && "=+-@".IndexOf(s.TrimStart()[0])>=0)s="'"+s;
            return "\""+s.Replace("\"","\"\"")+"\"";
        }
        static void Row(StreamWriter w,params object[] fields){w.WriteLine(String.Join(",",fields.Select(Field)));}
        static void Pair(StringBuilder b,string key,object value){
            b.Append("<dt>"+H(key)+"</dt><dd>"+H(value)+"</dd>");
        }
        static void Triage(Job j,StringBuilder b) {
            var found=j.Findings;
            var entries=found.SelectMany(f=>f.Events.Select(t=>new{F=f,T=t}))
                .OrderBy(x=>x.T.Zone=="UTC"?0:1).ThenBy(x=>x.T.Time,StringComparer.Ordinal)
                .ThenBy(x=>x.T.File,StringComparer.OrdinalIgnoreCase).ToList();
            using(var timeline=new StreamWriter(Path.Combine(j.Root,"timeline.csv"),false,Encoding.UTF8)) {
                Row(timeline,"Time","TimeBasis","Event","Origin","SourceFile","ByteOffset","Database","Artifact","Family","Profile","SID","Case");
                foreach(var x in entries)Row(timeline,x.T.Time,x.T.Zone,x.T.Event,x.T.Origin,x.T.File,
                    x.T.Offset<0?"":x.T.Offset.ToString(),x.F.Source,x.F.Kind,x.F.Family,x.F.Profile,x.F.Sid,j.Options.CaseId);
            }
            b.Append("<article><h2>Artifact dashboard</h2><div class='stats'>");
            foreach(var group in found.GroupBy(f=>f.Status).OrderBy(g=>g.Key))
                b.Append("<span><b>"+group.Count()+"</b> "+H(group.Key)+"</span>");
            if(found.Count==0)b.Append(j.Cancelled||j.Catalog.Issues.Count>0?"<p>Incomplete coverage. No database signatures recorded.</p>":"<p>No database signatures found in this scope.</p>");
            b.Append("</div><dl>");Pair(b,"Image Windows",j.Image.Windows);
            if(j.Image.HivePath!="")Pair(b,"Offline SOFTWARE",j.Image.HivePath);
            if(j.Image.Note!="")Pair(b,"Metadata note",j.Image.Note);
            Pair(b,"Timeline",entries.Count+" source metadata events in timeline.csv");
            b.Append("</dl><p>Timeline entries reflect file metadata and ESE headers before recovery. Local times with no recorded offset follow UTC entries. They do not establish user activity.</p>");
            b.Append("<p>Artifact names and parser suggestions are inferred from signatures and names. Profile paths indicate association, not authorship.</p></article>");
            using(var table=new StreamWriter(Path.Combine(j.Root,"artifacts.csv"),false,Encoding.UTF8)) {
                Row(table,"Case","Source","Family","Artifact","Bytes","State","Status","Item","Profile","SID","Association","ImageWindows","Description","SuggestedParser","Sidecars","Notes");
                foreach(var f in found) {
                    Row(table,j.Options.CaseId,f.Source,f.Family,f.Kind,f.Status=="Incomplete"?"":f.Bytes.ToString(),f.State,f.Status,f.ItemId,f.Profile,f.Sid,f.Association,
                        j.Image.Windows,f.Description,f.Parser,String.Join(" | ",f.Sidecars),f.Detail);
                    if(f.ItemId!="" && f.Family=="ESE")continue;
                    b.Append("<article><h2>"+H(f.Kind)+" &nbsp; / &nbsp; "+H(f.Status)+"</h2><dl>");
                    Pair(b,"Source",f.Source);Pair(b,"Format",f.Family+" · "+f.State);Describe(b,f);
                    if(f.Sidecars.Count>0)Pair(b,"Sidecars",String.Join(" · ",f.Sidecars));
                    b.Append("</dl><p>"+H(f.Detail)+"</p></article>");
                }
            }
        }
        static void Describe(StringBuilder b,Finding f) {
            Pair(b,"Artifact",f.Kind+" · "+f.Description);Pair(b,"Suggested parser",f.Parser);
            if(f.Profile!="" || f.Association!="")Pair(b,"Profile",f.Profile+" "+f.Sid+" · "+f.Association);
        }
        public static void Save(Job j) {
            var opts=j.Options;
            if(opts.Analysis)AnalysisReport(j);
            var json=new JavaScriptSerializer{MaxJsonLength=Int32.MaxValue};
            File.WriteAllText(Path.Combine(j.Root,"manifest.json"),json.Serialize(new {
                j.Version,j.EngineVersion,j.Machine,j.Host,j.StartUtc,j.EndUtc,j.SnapshotId,j.Cancelled,
                opts.Source,opts.Logs,opts.CaseId,opts.Mode,opts.Snapshot,opts.Deep,opts.Known,opts.Selected,j.Image,j.Findings,j.Catalog.Visited,
                j.Catalog.SkippedLinks,j.Catalog.Issues,j.Results,j.Analyses,j.Coverage
            }),new UTF8Encoding(false));
            var b=new StringBuilder(@"<!doctype html><html lang='en'><meta charset='utf-8'>
<meta name='viewport' content='width=device-width,initial-scale=1'><meta http-equiv='Content-Security-Policy' content=""default-src 'none'; style-src 'unsafe-inline'"">
<title>EseTriage | Case report</title><style>
.stats{display:flex;gap:9px;flex-wrap:wrap}.stats span{background:#edf6f5;padding:9px 17px;border-radius:8px}.stats b{font-size:21px;color:#00675a;margin-right:6px}
body{font:15px/1.55 'Segoe UI',sans-serif;color:#18293b;background:#f2f5f8;margin:0}
main{max-width:1020px;margin:auto;padding:32px 4%}article,header{padding:22px 28px;background:white;border-radius:10px;margin-bottom:18px;border:1px solid #dbe3ec}
header{background:#10263d;color:white}h1,h2,p{margin:0 0 10px}small{color:#5fe0c5;letter-spacing:2px;font-weight:bold}
h2{font-size:18px}dl{display:grid;grid-template-columns:170px auto;gap:6px}dt{font-weight:bold}dd{margin:0}
div,dd,p,td,h2,li{overflow-wrap:anywhere}table{width:100%;table-layout:fixed;border-collapse:collapse}
td,th{padding:7px;text-align:left;border-top:1px solid #dde5ec}td{font:12px Consolas,monospace}strong{color:#00735e}em{color:#ab450f;font-style:normal;font-weight:bold}
@media print{body,header,small{background:white;color:black}article{break-inside:avoid}}
</style><main><header><small>ESETRIAGE / "+H(j.Version)+"</small><h1>"+H(opts.CaseId==""?"Database examination":opts.CaseId)+"</h1><p>"+
                H(opts.Mode.ToUpperInvariant())+" &nbsp; · &nbsp; "+H(j.StartUtc)+"</p><div>"+H(opts.Source)+"</div></header>");
            b.Append("<article><h2>"+j.Findings.Count+" artifacts &nbsp; / &nbsp; "+j.Results.Count+" ESE results &nbsp; / &nbsp; "+j.Results.Count(x=>x.Passed)+" passed &nbsp; / &nbsp; "+j.Catalog.Issues.Count+" scan issues</h2>");
            if(j.Cancelled)b.Append("<em>Cancelled. Partial results only.</em>");
            if(opts.Risky)b.Append("<em>Data loss permitted. Derivatives may be incomplete.</em>");
            b.Append("<dl>");Pair(b,"Completed UTC",j.EndUtc);Pair(b,"Examiner host",j.Machine+" · "+j.Host);Pair(b,"esentutl",j.EngineVersion);
            Pair(b,"Scope",(opts.Known?"Known locations":opts.Deep?"All file signatures":"Common extensions")+" · "+j.Catalog.Visited+" files · "+j.Catalog.SkippedLinks+" skipped links");
            if(opts.Snapshot)Pair(b,"Temporary VSS ID",j.SnapshotId);
            b.Append("</dl><p>"+(opts.Mode=="scan"?"Inventory only. No file copies, full hashes or engine validation.":"Clean Shutdown describes the ESE header. It does not establish record completeness or factual accuracy.")+"</p></article>");
            if(opts.Analysis)b.Append("<article><h2>Record exports</h2><p>See analysis.txt, analysis.csv and unified-timeline.csv for parsed records, warnings and errors. ESE verification and parsing are separate checks.</p></article>");
            using(var coverage=new StreamWriter(Path.Combine(j.Root,"coverage.csv"),false,Encoding.UTF8)) {
                Row(coverage,"Artifact","ExpectedPath","Status","Details");
                if(j.Coverage.Count>0)b.Append("<article><h2>System database coverage</h2><dl>");
                foreach(var check in j.Coverage) {
                    Row(coverage,check.Artifact,check.Path,check.Status,check.Detail);
                    Pair(b,check.Artifact,check.Status+" | "+check.Path+" | "+check.Detail);
                }
                if(j.Coverage.Count>0)b.Append("</dl></article>");
            }
            using(var issues=new StreamWriter(Path.Combine(j.Root,"issues.txt"),false,Encoding.UTF8)) {
                if(j.Image.Note!="")issues.WriteLine(j.Image.Note);
                foreach(var issue in j.Catalog.Issues)issues.WriteLine(issue);
            }
            Triage(j,b);
            var info=j.Findings.Where(f=>f.ItemId!="").ToDictionary(f=>f.ItemId);
            using(var csv=new StreamWriter(Path.Combine(j.Root,"databases.csv"),false,Encoding.UTF8))
            using(var files=new StreamWriter(Path.Combine(j.Root,"hashes.csv"),false,Encoding.UTF8)) {
                Row(csv,"Case","Mode","Item","Source","Format","Windows","PageBytes","Before","MinGen","MaxGen","Prefix","Generations","After","Result","Details","StartUTC","EndUTC");
                Row(files,"Item","Source","Bytes","ModifiedUTC","SourceSHA256","SourceAfterSHA256","WorkAfterSHA256");
                foreach(var analysis in j.Analyses)
                    foreach(var file in analysis.SQLiteFiles)
                        Row(files,analysis.Item,file.Source,file.Bytes,file.ModifiedUtc,file.SHA256,file.SourceAfter,file.WorkAfter);
                foreach(var x in j.Results) {
                    var h=x.Before;var p=x.Stream??new Plan();
                    string after=x.After==null?"":x.After.State;
                    Row(csv,opts.CaseId,opts.Mode,x.Work,x.Source,h.Format,h.OS,h.Page,h.State,h.Min,h.Max,p.Prefix,p.Generations,after,x.Status,x.Note,x.StartedUtc,x.EndedUtc);
                    string tag=x.Passed&&!opts.Risky?"strong":"em";
                    b.Append("<article><h2>"+x.Work+" &nbsp; "+H(Path.GetFileName(x.Source))+" &nbsp; <"+tag+">"+H(x.Status)+"</"+tag+"></h2><p>"+H(x.Note)+"</p><dl>");
                    Pair(b,"Input",x.Source);if(info.ContainsKey(x.Work))Describe(b,info[x.Work]);Pair(b,"Format",h.Format+" · "+h.Page+" byte pages · Windows "+h.OS);
                    Pair(b,"Header",h.State+" · "+(h.Valid?"valid":"invalid")+" · prior repairs "+h.Repairs);
                    Pair(b,"Required logs",h.Min+" – "+h.Max); Pair(b,"Matched stream",p.Prefix+" "+p.Generations);
                    if(x.After!=null)Pair(b,"Final header",after+" · required "+x.After.Min+" – "+x.After.Max);
                    if(x.Files.Count>0)Pair(b,"Working folder",x.Work+@"\work");
                    b.Append("</dl>");
                    if(x.Files.Count>0)b.Append("<table><tr><th>File</th><th>Source SHA-256</th><th>Working SHA-256 after</th></tr>");
                    foreach(var a in x.Files) {
                        Row(files,x.Work,a.Source,a.Bytes,a.ModifiedUtc,a.SHA256,a.SourceAfter,a.WorkAfter);
                        b.Append("<tr><td>"+H(a.Name)+(a.SHA256==a.SourceAfter?"":" <em>Source unverified</em>")+"</td><td>"+H(a.SHA256)+"</td><td>"+H(a.WorkAfter)+"</td></tr>");
                    }
                    if(x.Files.Count>0)b.Append("</table>");
                    b.Append("</article>");
                }
            }
            if(j.Catalog.Issues.Count>0){
                b.Append("<article><h2>Scan and acquisition issues</h2><ul>");
                foreach(string s in j.Catalog.Issues)b.Append("<li>"+H(s)+"</li>");
                b.Append("</ul></article>");
            }
            File.WriteAllText(Path.Combine(j.Root,"report.html"),b.Append("</main></html>").ToString(),new UTF8Encoding(false));
            using(var sums=new StreamWriter(Path.Combine(j.Root,"SHA256SUMS.txt"),false,Encoding.ASCII))
                foreach(string f in new[]{"manifest.json","report.html","databases.csv","hashes.csv","artifacts.csv","timeline.csv","activity.txt","coverage.csv","issues.txt"}
                    .Concat(Exports(j)).Concat(j.Results.Select(r=>Path.Combine(r.Work,"engine.txt"))).Where(f=>File.Exists(Path.Combine(j.Root,f))))
                    sums.WriteLine(Artifact.Hash(Path.Combine(j.Root,f))+"  "+f);
        }
    }
}
