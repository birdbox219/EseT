using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;

namespace EseTriage {
    // Only the named keys in an offline SOFTWARE hive are read. Never load or replay a hive.
    internal sealed class Hive : IDisposable {
        FileStream file;
        int root, budget=100000;
        public bool Dirty;
        byte[] Read(long at,int length) {
            if(--budget<0 || at<0 || length<0 || length>1048576 || at+length>file.Length)
                throw new InvalidDataException("Registry bounds exceeded.");
            file.Position=at;
            var b=new byte[length];
            int done=0;
            while(done<length) {
                int n=file.Read(b,done,length-done);
                if(n==0)throw new EndOfStreamException();
                done+=n;
            }
            return b;
        }
        static int I(byte[] b,int n){return BitConverter.ToInt32(b,n);}
        static int S(byte[] b,int n){return BitConverter.ToUInt16(b,n);}
        static string Tag(byte[] b){return Encoding.ASCII.GetString(b,0,2);}
        byte[] Cell(int id,int need) {
            if(id<0 || (id&7)!=0)throw new InvalidDataException("Invalid registry offset.");
            long at=4096L+id;
            int size=I(Read(at,4),0);
            if(size>=-4 || -1L*size<need+4L || at-size>file.Length)throw new InvalidDataException("Invalid registry cell.");
            return Read(at+4,need);
        }
        public Hive(string path) {
            file=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete);
            try {
                var b=Read(0,512);
                if(Encoding.ASCII.GetString(b,0,4)!="regf")throw new InvalidDataException("Invalid SOFTWARE hive.");
                Dirty=I(b,4)!=I(b,8);
                root=I(b,36);
            } catch {Dispose();throw;}
        }
        public void Dispose(){file.Dispose();}
        IEnumerable<int> Index(int id,int depth) {
            if(depth>4)throw new InvalidDataException("Nested hive index limit.");
            var b=Cell(id,4);string t=Tag(b);
            int count=S(b,2),stride=t=="lh"||t=="lf"?8:4;
            if(stride==4 && t!="ri" && t!="li")throw new InvalidDataException("Unknown hive index.");
            b=Cell(id,4+stride*count);
            for(int n=0;n<count;n++) {
                int child=I(b,4+n*stride);
                if(t=="ri"){foreach(var sub in Index(child,depth+1))yield return sub;}
                else yield return child;
            }
        }
        public IEnumerable<KeyValuePair<string,int>> Children(int id) {
            if(id<0)yield break;
            var b=Cell(id,76);
            if(Tag(b)!="nk")throw new InvalidDataException("Bad hive key.");
            if(I(b,20)==0)yield break;
            foreach(int child in Index(I(b,28),0)) {
                var c=Cell(child,76);
                if(Tag(c)!="nk")throw new InvalidDataException("Invalid subkey.");
                int len=S(c,72);
                var enc=(S(c,2)&32)!=0 ? Encoding.GetEncoding(28591):Encoding.Unicode;
                yield return new KeyValuePair<string,int>(enc.GetString(Cell(child,76+len),76,len),child);
            }
        }
        public int Key(params string[] parts) {
            int key=root;
            foreach(var name in parts) {
                var child=Children(key).FirstOrDefault(x=>name.Equals(x.Key,StringComparison.OrdinalIgnoreCase));
                if(child.Key==null)return -1;
                key=child.Value;
            }
            return key;
        }
        public Dictionary<string,string> Values(int id,params string[] wanted) {
            var result=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
            if(id<0)return result;
            var key=Cell(id,76);
            int count=I(key,36);
            if(count<1 || count>16384)return result;
            var list=Cell(I(key,40),4*count);
            for(int i=0;i<count;i++) {
                int vid=I(list,i*4);
                var v=Cell(vid,20);
                if(Tag(v)!="vk")continue;
                int n=S(v,2);
                string name=((S(v,16)&1)!=0?Encoding.ASCII:Encoding.Unicode).GetString(Cell(vid,20+n),20,n);
                if(!wanted.Contains(name,StringComparer.OrdinalIgnoreCase))continue;
                int len=I(v,4)&Int32.MaxValue,type=I(v,12);
                if(len<1 || len>16344)continue;
                bool inline=I(v,4)<0;
                if(inline && len>4)continue;
                byte[] data=inline?v:Cell(I(v,8),len);
                if(type==1||type==2)result[name]=Encoding.Unicode.GetString(data,inline?8:0,len).TrimEnd('\0');
                else if(type==4 && len==4)result[name]=BitConverter.ToUInt32(data,inline?8:0).ToString();
            }
            return result;
        }
    }

    public class ImageInfo {
        public string Windows="Unknown", Product="", Build="", Release="", HivePath="", Note="";
        public Dictionary<string,string> Profiles=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
        internal string Root;
        internal static bool Plain(string path) {
            return (File.GetAttributes(path)&FileAttributes.ReparsePoint)==0;
        }
        public static ImageInfo Inspect(string root) {
            var info=new ImageInfo{Root=root};
            if(!Directory.Exists(root))return info;
            try {
                string path=root;
                foreach(var part in new[]{"Windows","System32","config","SOFTWARE"}) {
                    path=Path.Combine(path,part);
                    if(!(File.Exists(path)||Directory.Exists(path))||!Plain(path))return info;
                }
                info.HivePath=path;
                using(var hive=new Hive(path)) {
                    if(hive.Dirty)info.Note="Hive sequence numbers differ. Values may be stale. No registry logs replayed.";
                    int key=hive.Key("Microsoft","Windows NT","CurrentVersion");
                    if(key<0)throw new InvalidDataException("CurrentVersion key unavailable.");
                    var values=hive.Values(key,"ProductName","CurrentBuildNumber","CurrentBuild","DisplayVersion","ReleaseId","UBR","InstallationType");
                    Func<string,string> get=n=>values.ContainsKey(n)?values[n]:"";
                    info.Build=get("CurrentBuildNumber");
                    if(info.Build=="")info.Build=get("CurrentBuild");
                    info.Release=get("DisplayVersion")!=""?get("DisplayVersion"):get("ReleaseId");
                    info.Product=get("ProductName");
                    int build;
                    string product=info.Product;
                    if(Int32.TryParse(info.Build,out build) && build>=22000 &&
                       String.Equals(get("InstallationType"),"Client",StringComparison.OrdinalIgnoreCase))
                        product=product.Replace("Windows 10","Windows 11");
                    if(get("UBR")!="")info.Build+="."+get("UBR");
                    info.Windows=(product+" "+info.Release+(info.Build==""?"":" (build "+info.Build+")")).Trim();
                    if(info.Windows=="")info.Windows="Unknown";
                    var list=hive.Key("Microsoft","Windows NT","CurrentVersion","ProfileList");
                    foreach(var entry in hive.Children(list)) {
                        if(!Regex.IsMatch(entry.Key,@"^S-1-\d+(?:-\d+)+$"))continue;
                        string value;
                        if(hive.Values(entry.Value,"ProfileImagePath").TryGetValue("ProfileImagePath",out value))
                            info.Profiles[entry.Key]=value;
                    }
                }
            } catch(Exception e){info.Note+=" Image metadata incomplete. "+e.Message;}
            return info;
        }
        internal void Associate(string path,Finding f) {
            string relative=path.Substring(Root.Length).Replace('/','\\').TrimStart('\\');
            // Never attribute a file to a profile above the selected evidence root.
            string rootName=Path.GetFileName(Root);
            bool profilesRoot=String.Equals(rootName,"Users",StringComparison.OrdinalIgnoreCase) ||
                              String.Equals(rootName,"Documents and Settings",StringComparison.OrdinalIgnoreCase);
            var parts=(profilesRoot?rootName+"\\"+relative:relative).Split('\\');
            int i=Array.FindIndex(parts,x=>x.Equals("Users",StringComparison.OrdinalIgnoreCase)||
                                            x.Equals("Documents and Settings",StringComparison.OrdinalIgnoreCase));
            if(i>=0 && i+2<parts.Length)f.Profile=parts[i+1];
            var matches=new List<string>();
            foreach(var pair in Profiles) {
                string raw=pair.Value.Replace('/','\\');
                if(!Regex.IsMatch(raw,@"^(?:[A-Za-z]:|%SystemDrive%)\\",RegexOptions.IgnoreCase))continue;
                string profile=raw.Substring(raw.IndexOf('\\')+1).TrimEnd('\\');
                if(profile!="" && relative.StartsWith(profile+"\\",StringComparison.OrdinalIgnoreCase))matches.Add(pair.Key);
            }
            if(matches.Count==1) {
                f.Sid=matches[0];
                f.Profile=Profiles[f.Sid].TrimEnd('\\').Split('\\').Last();
                f.Association="ProfileList path match (relative to volume)";
            } else if(matches.Count>1)f.Association="Ambiguous ProfileList match";
            else if(f.Profile!="")f.Association="Folder name only";
        }
    }
}
