using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;
using System.Web.Script.Serialization;

namespace EseTriage {
    static class Reports {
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
        public static void Save(Job j) {
            var opts=j.Options;
            var json=new JavaScriptSerializer{MaxJsonLength=Int32.MaxValue};
            File.WriteAllText(Path.Combine(j.Root,"manifest.json"),json.Serialize(new {
                j.Version,j.EngineVersion,j.Machine,j.Host,j.StartUtc,j.EndUtc,j.SnapshotId,j.Cancelled,
                opts.Source,opts.Logs,opts.CaseId,opts.Mode,opts.Snapshot,opts.Deep,j.Catalog.Visited,
                j.Catalog.SkippedLinks,j.Catalog.Issues,j.Results
            }),new UTF8Encoding(false));
            var b=new StringBuilder(@"<!doctype html><html lang='en'><meta charset='utf-8'>
<meta name='viewport' content='width=device-width,initial-scale=1'><meta http-equiv='Content-Security-Policy' content=""default-src 'none'; style-src 'unsafe-inline'"">
<title>EseTriage | Case report</title><style>
body{font:15px/1.55 'Segoe UI',sans-serif;color:#18293b;background:#f2f5f8;margin:0}
main{max-width:1020px;margin:auto;padding:32px 4%}article,header{padding:22px 28px;background:white;border-radius:10px;margin-bottom:18px;border:1px solid #dbe3ec}
header{background:#10263d;color:white}h1,h2,p{margin:0 0 10px}small{color:#5fe0c5;letter-spacing:2px;font-weight:bold}
h2{font-size:18px}dl{display:grid;grid-template-columns:170px auto;gap:6px}dt{font-weight:bold}dd{margin:0}
div,dd,p,td,h2,li{overflow-wrap:anywhere}table{width:100%;table-layout:fixed;border-collapse:collapse}
td,th{padding:7px;text-align:left;border-top:1px solid #dde5ec}td{font:12px Consolas,monospace}strong{color:#00735e}em{color:#ab450f;font-style:normal;font-weight:bold}
@media print{body,header,small{background:white;color:black}article{break-inside:avoid}}
</style><main><header><small>ESETRIAGE / "+H(j.Version)+"</small><h1>"+H(opts.CaseId==""?"Database examination":opts.CaseId)+"</h1><p>"+
                H(opts.Mode.ToUpperInvariant())+" &nbsp; · &nbsp; "+H(j.StartUtc)+"</p><div>"+H(opts.Source)+"</div></header>");
            b.Append("<article><h2>"+j.Results.Count+" databases &nbsp; / &nbsp; "+j.Results.Count(x=>x.Passed)+" passed &nbsp; / &nbsp; "+j.Catalog.Issues.Count+" scan issues</h2>");
            if(j.Cancelled)b.Append("<em>Cancelled. Partial results only.</em>");
            if(opts.Risky)b.Append("<em>Data loss permitted. Derivatives may be incomplete.</em>");
            b.Append("<dl>");Pair(b,"Completed UTC",j.EndUtc);Pair(b,"Host",j.Machine+" · "+j.Host);Pair(b,"esentutl",j.EngineVersion);
            Pair(b,"Scope",(opts.Deep?"All file signatures":"Common extensions")+" · "+j.Catalog.Visited+" files · "+j.Catalog.SkippedLinks+" skipped links");
            if(opts.Snapshot)Pair(b,"Temporary VSS ID",j.SnapshotId);
            b.Append("</dl><p>"+(opts.Mode=="scan"?"Inventory only. No file copies, full hashes or engine validation.":"Clean Shutdown describes the ESE header. It does not establish record completeness or factual accuracy.")+"</p></article>");
            using(var csv=new StreamWriter(Path.Combine(j.Root,"databases.csv"),false,Encoding.UTF8))
            using(var files=new StreamWriter(Path.Combine(j.Root,"hashes.csv"),false,Encoding.UTF8)) {
                Row(csv,"Case","Mode","Item","Source","Format","Windows","PageBytes","Before","MinGen","MaxGen","Prefix","Generations","After","Result","Details","StartUTC","EndUTC");
                Row(files,"Item","Source","Bytes","ModifiedUTC","SourceSHA256","SourceAfterSHA256","WorkAfterSHA256");
                foreach(var x in j.Results) {
                    var h=x.Before;var p=x.Stream??new Plan();
                    string after=x.After==null?"":x.After.State;
                    Row(csv,opts.CaseId,opts.Mode,x.Work,x.Source,h.Format,h.OS,h.Page,h.State,h.Min,h.Max,p.Prefix,p.Generations,after,x.Status,x.Note,x.StartedUtc,x.EndedUtc);
                    string tag=x.Passed&&!opts.Risky?"strong":"em";
                    b.Append("<article><h2>"+x.Work+" &nbsp; "+H(Path.GetFileName(x.Source))+" &nbsp; <"+tag+">"+H(x.Status)+"</"+tag+"></h2><p>"+H(x.Note)+"</p><dl>");
                    Pair(b,"Input",x.Source);Pair(b,"Format",h.Format+" · "+h.Page+" byte pages · Windows "+h.OS);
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
                foreach(string f in new[]{"manifest.json","report.html","databases.csv","hashes.csv","activity.txt"}
                    .Concat(j.Results.Select(r=>Path.Combine(r.Work,"engine.txt"))).Where(f=>File.Exists(Path.Combine(j.Root,f))))
                    sums.WriteLine(Artifact.Hash(Path.Combine(j.Root,f))+"  "+f);
        }
    }
}
